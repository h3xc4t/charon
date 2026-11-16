//! Linux `epoll` driver: the fallback when io_uring is unavailable.
//!
//! A reactor adapted to the completion contract. Reads and writes on
//! pollable descriptors (pipes, sockets, terminals) wait for readiness with
//! a one-shot registration and then transfer with `RWF_NOWAIT`, so the
//! engine thread never blocks; a transfer that would block re-arms the
//! registration. Regular files cannot be polled (`epoll_ctl` refuses them
//! with `EPERM`), so they are declined and go to the blocking pool.
//!
//! Each accepted operation holds its own duplicate of the descriptor, and
//! deregisters it before closing it: epoll keys registrations by open file
//! description, so closing a duplicate alone would leave a stale entry.

use alloc::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::buffer::spare_capacity;
use rustix::event::Timespec;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::io::Errno;

use super::{
    Direction, Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Target, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::SyscallOpKind;
use crate::slots::BySlot;
use crate::timers::Timers;

/// Tag of the eventfd registration.
const WAKE: u8 = 1;

/// Most events taken from the kernel per wait.
const EVENTS: usize = 64;

/// A transfer waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending {
    descriptor: HeldDescriptor,
    direction: Direction,
    buf: RawBuf,
    offset: Option<u64>,
}

impl Pending {
    fn flags(&self) -> EventFlags {
        let interest = match self.direction {
            Direction::Read => EventFlags::IN,
            Direction::Write => EventFlags::OUT,
        };
        interest | EventFlags::ONESHOT
    }

    fn attempt(&self) -> Result<u32, Errno> {
        let target = Target { descriptor: self.descriptor.borrow(), registered: None };
        let request = match self.direction {
            Direction::Read => Request::Read { target, buf: self.buf, offset: self.offset },
            Direction::Write => Request::Write { target, buf: self.buf, offset: self.offset },
        };
        super::unix::perform_ready(&request, self.descriptor.borrow(), None)
    }
}

/// The epoll driver.
pub(crate) struct Driver<'env> {
    epoll: OwnedFd,
    eventfd: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending>,
    timers: Timers,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    events: Vec<epoll::Event>,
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
    pub(crate) fn new(eventfd: BorrowedFd<'env>, capacity: usize) -> Result<Self, Error> {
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
            events: Vec::with_capacity(EVENTS),
        })
    }

    fn drain_wake(&self) {
        let mut count = [0_u8; 8];
        while rustix::io::read(self.eventfd, &mut count).is_ok() {}
    }

    /// Ends a pending transfer: deregister, then close the duplicate.
    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending> {
        let pending = self.pending.remove(cookie)?;
        // Failure means the registration is already gone; either way the
        // duplicate is closed next, with no entry left behind.
        epoll::delete(&self.epoll, pending.descriptor.borrow()).ok();
        Some(pending)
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
        out.push_back(Event { cookie, result });
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::LinuxEpoll
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        matches!(
            kind,
            SyscallOpKind::Read
                | SyscallOpKind::Write
                | SyscallOpKind::Timeout
                | SyscallOpKind::AsyncCancel
        )
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, direction, buf, offset) = match *request {
            Request::Read { target, buf, offset } => (target, Direction::Read, buf, offset),
            Request::Write { target, buf, offset } => (target, Direction::Write, buf, offset),
            Request::Timeout { duration } => {
                return if self.timers.add(cookie, duration) {
                    Start::Accepted
                } else {
                    Start::Rejected(Error::new(ErrorKind::Busy))
                };
            }
            Request::FsSync { .. } => return Start::Declined,
        };
        // A transfer the descriptor's access mode forbids would never become
        // ready; fail it the way the kernel would.
        match super::unix::allows(target.descriptor, direction) {
            Ok(true) => {}
            Ok(false) => {
                self.ready.push_back(Event { cookie, result: Err(Errno::BADF.into()) });
                return Start::Accepted;
            }
            Err(error) => return Start::Rejected(error),
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending { descriptor, direction, buf, offset };
        let registered = epoll::add(
            &self.epoll,
            pending.descriptor.borrow(),
            EventData::new_u64(cookie.raw_value()),
            pending.flags(),
        );
        match registered {
            Ok(()) => match self.pending.insert(cookie, pending) {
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

        self.events.clear();
        match epoll::wait(self.epoll.as_fd(), spare_capacity(&mut self.events), timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        // Taken out so the handlers can borrow the driver mutably; the
        // allocation is reused across waits.
        let events = core::mem::take(&mut self.events);
        for event in &events {
            let cookie = CompletionCookie::new_with_raw_value(event.data.u64());
            if cookie.is_internal() {
                self.drain_wake();
            } else {
                self.on_ready(cookie, out);
            }
        }
        self.events = events;
        self.timers.expire(out);
        Ok(())
    }
}
