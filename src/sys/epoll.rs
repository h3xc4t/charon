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

use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::buffer::spare_capacity;
use rustix::event::Timespec;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::io::Errno;

use super::{Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Target, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::Error;
use crate::op::SyscallOpKind;
use crate::timers::Timers;

/// Tag of the eventfd registration.
const WAKE: u8 = 1;

/// Most events taken from the kernel per wait.
const EVENTS: usize = 64;

#[derive(Debug, Clone, Copy)]
enum Direction {
    Read,
    Write,
}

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
        let target = Target {
            descriptor: self.descriptor.borrow(),
            registered: None,
        };
        let request = match self.direction {
            Direction::Read => Request::Read {
                target,
                buf: self.buf,
                offset: self.offset,
            },
            Direction::Write => Request::Write {
                target,
                buf: self.buf,
                offset: self.offset,
            },
        };
        super::unix::perform_ready(&request, self.descriptor.borrow(), None)
    }
}

/// The epoll driver.
pub(crate) struct Driver<'env> {
    epoll: OwnedFd,
    eventfd: BorrowedFd<'env>,
    /// Keyed by raw cookie.
    pending: HashMap<u64, Pending>,
    timers: Timers,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    events: Vec<epoll::Event>,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("epoll::Driver")
            .field("epoll", &self.epoll)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(eventfd: BorrowedFd<'env>) -> Result<Self, Error> {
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
            pending: HashMap::new(),
            timers: Timers::default(),
            ready: VecDeque::new(),
            events: Vec::with_capacity(EVENTS),
        })
    }

    fn drain_wake(&self) {
        let mut count = [0_u8; 8];
        while rustix::io::read(self.eventfd, &mut count).is_ok() {}
    }

    /// Ends a pending transfer: deregister, then close the duplicate.
    fn finish(&mut self, cookie: u64) -> Option<Pending> {
        let pending = self.pending.remove(&cookie)?;
        let _ = epoll::delete(&self.epoll, pending.descriptor.borrow());
        Some(pending)
    }

    fn on_ready(&mut self, raw: u64, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(&raw) else {
            return;
        };
        let result = match pending.attempt() {
            Err(Errno::AGAIN) => {
                // Not ready after all: wait again.
                let flags = pending.flags();
                match epoll::modify(
                    &self.epoll,
                    pending.descriptor.borrow(),
                    EventData::new_u64(raw),
                    flags,
                ) {
                    Ok(()) => return,
                    Err(errno) => Err(errno.into()),
                }
            }
            Ok(transferred) => Ok(transferred),
            Err(errno) => Err(errno.into()),
        };
        self.finish(raw);
        out.push_back(Event {
            cookie: CompletionCookie::new_with_raw_value(raw),
            result,
        });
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
            Request::Read {
                target,
                buf,
                offset,
            } => (target, Direction::Read, buf, offset),
            Request::Write {
                target,
                buf,
                offset,
            } => (target, Direction::Write, buf, offset),
            Request::Timeout { duration } => {
                self.timers.add(cookie, duration);
                return Start::Accepted;
            }
            Request::FsSync { .. } => return Start::Declined,
        };
        // A transfer the descriptor's access mode forbids would never become
        // ready; fail it the way the kernel would.
        match super::unix::allows(target.descriptor, matches!(direction, Direction::Write)) {
            Ok(true) => {}
            Ok(false) => {
                self.ready.push_back(Event {
                    cookie,
                    result: Err(Errno::BADF.into()),
                });
                return Start::Accepted;
            }
            Err(error) => return Start::Rejected(error),
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending {
            descriptor,
            direction,
            buf,
            offset,
        };
        let raw = cookie.raw_value();
        match epoll::add(
            &self.epoll,
            pending.descriptor.borrow(),
            EventData::new_u64(raw),
            pending.flags(),
        ) {
            Ok(()) => {
                self.pending.insert(raw, pending);
                Start::Accepted
            }
            // Not pollable (a regular file): someone else's job.
            Err(Errno::PERM) => Start::Declined,
            Err(errno) => Start::Rejected(errno.into()),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        // A readiness transfer that has not happened yet, or a timer that
        // has not fired, can be stopped without side effects.
        if self.finish(cookie.raw_value()).is_some() || self.timers.cancel(cookie) {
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
        match epoll::wait(
            self.epoll.as_fd(),
            spare_capacity(&mut self.events),
            timeout.as_ref(),
        ) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        let ready: Vec<u64> = self.events.iter().map(|event| event.data.u64()).collect();
        for raw in ready {
            let cookie = CompletionCookie::new_with_raw_value(raw);
            if cookie.is_internal() {
                self.drain_wake();
            } else {
                self.on_ready(raw, out);
            }
        }
        self.timers.expire(out);
        Ok(())
    }
}
