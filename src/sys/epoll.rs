//! Linux `epoll` driver: the fallback when io_uring is unavailable.
//!
//! A reactor adapted to the completion contract. Reads and writes on
//! pollable descriptors (pipes, sockets, terminals) wait for readiness with
//! a one-shot registration and then transfer with `RWF_NOWAIT`, so the
//! engine thread never blocks; a transfer that would block re-arms the
//! registration. Accepts wait for a readable listener, and connects start
//! at once and wait for a writable socket. Regular files cannot be polled (`epoll_ctl` refuses them
//! with `EPERM`), so they are declined and go to the blocking pool.
//!
//! Each accepted operation holds its own duplicate of the descriptor, and
//! deregisters it before closing it: epoll keys registrations by open file
//! description, so closing a duplicate alone would leave a stale entry.

use alloc::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::event::Timespec;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::io::Errno;

use super::unix::Readiness;
use super::{
    Attempt, Direction, Driver as DriverTrait, Event, HeldDescriptor, Request, Start, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::op::SyscallOpKind;
use crate::slots::BySlot;
use crate::timers::Timers;

/// Tag of the eventfd registration.
const WAKE: u8 = 1;

/// Most events taken from the kernel per wait: the length of the array on
/// `poll`'s stack the kernel fills, so no buffer is allocated or kept.
const EVENTS: usize = 64;

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending<'env> {
    descriptor: HeldDescriptor,
    attempt: Attempt,
    /// An accept's or connect's share in the socket's non-blocking mode,
    /// released when the operation ends, however it ends.
    hold: Option<super::unix::Hold<'env>>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(hold) = self.hold.take() {
            // Should restoring fail, the socket stays non-blocking and
            // counted, as a registration's failed restore leaves it.
            hold.release(self.descriptor.borrow()).ok();
        }
    }
}

impl Pending<'_> {
    fn flags(&self) -> EventFlags {
        let interest = match self.attempt.direction() {
            Direction::Read => EventFlags::IN,
            Direction::Write => EventFlags::OUT,
        };
        interest | EventFlags::ONESHOT
    }

    fn attempt(&self) -> Result<super::Ready, Errno> {
        super::unix::attempt_ready(&self.attempt, self.descriptor.borrow(), None)
    }
}

/// The epoll driver.
pub(crate) struct Driver<'env> {
    epoll: OwnedFd,
    eventfd: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending<'env>>,
    timers: Timers,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    /// The process's table of sockets charon made non-blocking.
    modes: &'env super::modes::Lock,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("epoll::Driver")
            .field("epoll", &self.epoll)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn readiness_fd(&self) -> Result<OwnedFd, Error> {
        Ok(self.epoll.try_clone()?)
    }

    pub(crate) fn readiness_timeout(&mut self) -> Option<core::time::Duration> {
        self.timers.next_timeout()
    }

    pub(crate) fn new(
        eventfd: BorrowedFd<'env>,
        capacity: usize,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Error> {
        let epoll = epoll::create(CreateFlags::CLOEXEC)?;
        epoll::add(
            &epoll,
            eventfd,
            EventData::new_u64(CompletionCookie::internal(WAKE).raw_value()),
            EventFlags::IN,
        )?;
        Ok(Self {
            epoll,
            eventfd,
            pending: BySlot::new(capacity),
            timers: Timers::new(capacity),
            ready: VecDeque::with_capacity(capacity),
            modes,
        })
    }

    fn drain_wake(&self) {
        let mut count = [0_u8; 8];
        while rustix::io::read(self.eventfd, &mut count).is_ok() {}
    }

    /// Ends a pending transfer: deregister, then close the duplicate.
    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
        // Failure means the registration is already gone; either way the
        // duplicate is closed next, with no entry left behind.
        epoll::delete(&self.epoll, pending.descriptor.borrow()).ok();
        Some(pending)
    }

    /// Starts the connect of an accepted, registered `Connect`. Its result
    /// is known at once unless the connect is in progress.
    fn connect(&mut self, cookie: CompletionCookie, address: &crate::net::SocketAddress<'_>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match super::unix::start_connect(pending.descriptor.borrow(), address) {
            Err(Errno::INPROGRESS) => return,
            Ok(()) => Ok(0),
            Err(errno) => Err(errno.into()),
        };
        self.finish(cookie);
        self.ready.push_back(Event::new(cookie, result));
    }

    fn on_ready(&mut self, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match pending.attempt() {
            Err(Errno::AGAIN) => {
                // Not ready after all: wait again.
                let flags = pending.flags();
                match epoll::modify(
                    &self.epoll,
                    pending.descriptor.borrow(),
                    EventData::new_u64(cookie.raw_value()),
                    flags,
                ) {
                    Ok(()) => return,
                    Err(errno) => Err(errno.into()),
                }
            }
            Ok(transferred) => Ok(transferred),
            Err(errno) => Err(errno.into()),
        };
        self.finish(cookie);
        out.push_back(Event::readiness(cookie, result));
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::LinuxEpoll
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(Backend::LinuxEpoll, Os::Linux).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if let Request::Timeout { duration } = *request {
            return if self.timers.add(cookie, duration) {
                Start::Accepted
            } else {
                Start::Rejected(Error::new(ErrorKind::Busy))
            };
        }
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        // On the duplicate the pending operation keeps, which its hold
        // is released through; the mode is the same open file's.
        let hold = match super::unix::ready_check(descriptor.borrow(), &attempt, self.modes) {
            Ok(Readiness::Ready(hold)) => hold,
            Ok(Readiness::Forbidden) => {
                self.ready.push_back(Event::new(cookie, Err(Errno::BADF.into())));
                return Start::Accepted;
            }
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending { descriptor, attempt, hold };
        let registered = epoll::add(
            &self.epoll,
            pending.descriptor.borrow(),
            EventData::new_u64(cookie.raw_value()),
            pending.flags(),
        );
        match registered {
            Ok(()) => match self.pending.insert(cookie, pending) {
                Ok(()) if let Request::Connect { address, .. } = *request => {
                    self.connect(cookie, &address);
                    Start::Accepted
                }
                Ok(()) => Start::Accepted,
                Err(pending) => {
                    // The engine never reuses a live slot; undo and refuse.
                    epoll::delete(&self.epoll, pending.descriptor.borrow()).ok();
                    Start::Rejected(Error::new(ErrorKind::Busy))
                }
            },
            // Not pollable (a regular file): someone else's job.
            Err(Errno::PERM) => Start::Declined,
            Err(errno) => Start::Rejected(errno.into()),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        // A readiness transfer that has not happened yet, or a timer that
        // has not fired, can be stopped without side effects.
        if self.finish(cookie).is_some() || self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        self.timers.expire(out);
        let timeout = if wait == Wait::Yes && out.is_empty() {
            self.timers.next_timeout()
        } else {
            Some(core::time::Duration::ZERO)
        };
        let timeout = timeout.map(|timeout| Timespec {
            tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(timeout.subsec_nanos()),
        });

        // On the stack, so the handlers can borrow the driver mutably.
        let mut buffer = [const { core::mem::MaybeUninit::<epoll::Event>::uninit() }; EVENTS];
        let events: &[epoll::Event] =
            match epoll::wait(self.epoll.as_fd(), &mut buffer, timeout.as_ref()) {
                Ok((events, _)) => events,
                Err(Errno::INTR) => &[],
                Err(errno) => return Err(errno.into()),
            };
        for event in events {
            let cookie = CompletionCookie::new_with_raw_value(event.data.u64());
            if cookie.is_internal() {
                self.drain_wake();
            } else {
                self.on_ready(cookie, out);
            }
        }
        self.timers.expire(out);
        Ok(())
    }
}
