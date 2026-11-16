//! kqueue driver for macOS, FreeBSD and DragonFly.
//!
//! A reactor adapted to the completion contract, like the epoll driver.
//! Reads and writes on pollable descriptors wait with a one-shot
//! `EVFILT_READ`/`EVFILT_WRITE` registration and then transfer at most the
//! amount the event reports available, so the call cannot block. Storage
//! descriptors always report ready and would block on the disk instead, so
//! they are declined and go to the blocking pool.
//!
//! Timers are `EVFILT_TIMER` registrations and wakeups an `EVFILT_USER`
//! trigger: neither uses a descriptor. kqueue removes a descriptor's
//! registrations when it is closed, so dropping an operation's duplicate
//! descriptor also deregisters it.
//!
//! Type-checked for macOS and FreeBSD; not executed by the test suite,
//! which runs on Linux.

use core::ptr;
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::buffer::spare_capacity;
use rustix::event::kqueue::{
    Event as KEvent, EventFilter, EventFlags, UserDefinedFlags, UserFlags, kevent, kqueue,
};
use rustix::io::Errno;

use super::{Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Target, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::Error;
use crate::op::SyscallOpKind;

/// Identifier of the wakeup `EVFILT_USER` registration.
const WAKE: isize = 0;

/// Most events taken from the kernel per wait.
const EVENTS: usize = 64;

/// Creates the kqueue and its wakeup registration.
pub(crate) fn notifier() -> Result<OwnedFd, Error> {
    let kq = kqueue()?;
    let change = KEvent::new(
        EventFilter::User {
            ident: WAKE,
            flags: UserFlags::empty(),
            user_flags: UserDefinedFlags::new(0),
        },
        EventFlags::ADD | EventFlags::CLEAR,
        ptr::null_mut(),
    );
    // SAFETY: the change references no descriptor.
    unsafe { kevent::<_, &mut [KEvent; 0]>(&kq, &[change], &mut [], None) }?;
    Ok(kq)
}

/// Triggers the wakeup registration. Safe to call from any thread.
pub(crate) fn notify(kq: &OwnedFd) {
    let change = KEvent::new(
        EventFilter::User {
            ident: WAKE,
            flags: UserFlags::TRIGGER,
            user_flags: UserDefinedFlags::new(0),
        },
        EventFlags::empty(),
        ptr::null_mut(),
    );
    // SAFETY: the change references no descriptor.
    let _ = unsafe { kevent::<_, &mut [KEvent; 0]>(kq, &[change], &mut [], None) };
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Read,
    Write,
}

/// A transfer waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending {
    cookie: CompletionCookie,
    descriptor: HeldDescriptor,
    direction: Direction,
    buf: RawBuf,
    offset: Option<u64>,
}

impl Pending {
    fn filter(&self) -> EventFilter {
        let fd = self.descriptor.borrow().as_raw_fd();
        match self.direction {
            Direction::Read => EventFilter::Read(fd),
            Direction::Write => EventFilter::Write(fd),
        }
    }

    fn attempt(&self, available: usize) -> Result<u32, Errno> {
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
        // A read with nothing available but end-of-file still has to run
        // once to report it, so never limit below one byte.
        super::unix::perform_ready(&request, self.descriptor.borrow(), Some(available.max(1)))
    }
}

/// The kqueue driver.
pub(crate) struct Driver<'env> {
    kq: BorrowedFd<'env>,
    /// Readiness transfers, keyed by their duplicate descriptor.
    pending: HashMap<RawFd, Pending>,
    /// Raw cookie to descriptor, for cancellation.
    by_cookie: HashMap<u64, RawFd>,
    /// Timers, keyed by the operation's slot index (their kqueue ident).
    timers: HashMap<isize, CompletionCookie>,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    events: Vec<KEvent>,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("kqueue::Driver")
            .field("kq", &self.kq)
            .field("pending", &self.pending.len())
            .field("timers", &self.timers.len())
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(kq: BorrowedFd<'env>) -> Self {
        Self {
            kq,
            pending: HashMap::new(),
            by_cookie: HashMap::new(),
            timers: HashMap::new(),
            ready: VecDeque::new(),
            events: Vec::with_capacity(EVENTS),
        }
    }

    fn change(&self, filter: EventFilter, flags: EventFlags) -> Result<(), Errno> {
        let change = KEvent::new(filter, flags, ptr::null_mut());
        // SAFETY: a registered descriptor stays open until it has been
        // deleted from the kqueue or its event has fired (one-shot).
        unsafe { kevent::<_, &mut [KEvent; 0]>(self.kq, &[change], &mut [], None) }.map(drop)
    }

    fn on_ready(&mut self, fd: RawFd, available: usize, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(&fd) else {
            return;
        };
        let result = match pending.attempt(available) {
            // Not ready after all (another reader won the race): wait again.
            Err(Errno::AGAIN) => {
                let filter = pending.filter();
                match self.change(filter, EventFlags::ADD | EventFlags::ONESHOT) {
                    Ok(()) => return,
                    Err(errno) => Err(errno.into()),
                }
            }
            Ok(transferred) => Ok(transferred),
            Err(errno) => Err(errno.into()),
        };
        let Some(pending) = self.pending.remove(&fd) else {
            return;
        };
        self.by_cookie.remove(&pending.cookie.raw_value());
        out.push_back(Event {
            cookie: pending.cookie,
            result,
        });
    }
}

/// A timer's kqueue identifier: its operation's slot, unique among the
/// operations in flight.
fn timer_ident(cookie: CompletionCookie) -> isize {
    (cookie.slot().value() as usize).cast_signed()
}

/// Rounds a timer up to whole milliseconds. rustix encodes a duration
/// whose millisecond part is zero as whole seconds, which would drop
/// sub-millisecond parts; rounding up keeps the timer from firing early.
fn timer_duration(duration: Duration) -> Duration {
    let nanos = duration.subsec_nanos() % 1_000_000;
    let rounded = if nanos == 0 {
        duration
    } else {
        duration.saturating_add(Duration::from_nanos(u64::from(1_000_000 - nanos)))
    };
    rounded.max(Duration::from_millis(1))
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        if cfg!(target_vendor = "apple") {
            Backend::DarwinKqueue
        } else {
            Backend::BsdKqueue
        }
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
                let ident = timer_ident(cookie);
                let filter = EventFilter::Timer {
                    ident,
                    timer: Some(timer_duration(duration)),
                };
                return match self.change(filter, EventFlags::ADD | EventFlags::ONESHOT) {
                    Ok(()) => {
                        self.timers.insert(ident, cookie);
                        Start::Accepted
                    }
                    Err(errno) => Start::Rejected(errno.into()),
                };
            }
            Request::FsSync { .. } => return Start::Declined,
        };
        // Storage always reports ready; it belongs to the blocking pool.
        match super::unix::is_disk(target.descriptor) {
            Ok(false) => {}
            Ok(true) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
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
            cookie,
            descriptor,
            direction,
            buf,
            offset,
        };
        let fd = pending.descriptor.borrow().as_raw_fd();
        match self.change(pending.filter(), EventFlags::ADD | EventFlags::ONESHOT) {
            Ok(()) => {
                self.by_cookie.insert(cookie.raw_value(), fd);
                self.pending.insert(fd, pending);
                Start::Accepted
            }
            Err(Errno::INVAL | Errno::NODEV) => Start::Declined,
            Err(errno) => Start::Rejected(errno.into()),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(fd) = self.by_cookie.remove(&cookie.raw_value()) {
            if let Some(pending) = self.pending.remove(&fd) {
                let _ = self.change(pending.filter(), EventFlags::DELETE);
                self.ready.push_back(Event::canceled(cookie));
            }
            return;
        }
        let ident = timer_ident(cookie);
        if self.timers.get(&ident) == Some(&cookie) {
            self.timers.remove(&ident);
            let filter = EventFilter::Timer { ident, timer: None };
            let _ = self.change(filter, EventFlags::DELETE);
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        let timeout = if wait == Wait::Yes && out.is_empty() {
            None
        } else {
            Some(Duration::ZERO)
        };
        self.events.clear();
        // SAFETY: as in `change`.
        match unsafe { kevent(self.kq, &[], spare_capacity(&mut self.events), timeout) } {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        let events: Vec<(EventFilter, EventFlags, i64)> = self
            .events
            .iter()
            .map(|event| (event.filter(), event.flags(), event.data()))
            .collect();
        for (filter, flags, data) in events {
            match filter {
                EventFilter::Timer { ident, .. } => {
                    if let Some(cookie) = self.timers.remove(&ident) {
                        out.push_back(Event {
                            cookie,
                            result: Ok(0),
                        });
                    }
                }
                EventFilter::Read(fd) | EventFilter::Write(fd) => {
                    if flags.contains(EventFlags::ERROR) {
                        let errno = i32::try_from(data).unwrap_or(i32::MAX);
                        if let Some(pending) = self.pending.remove(&fd) {
                            self.by_cookie.remove(&pending.cookie.raw_value());
                            out.push_back(Event {
                                cookie: pending.cookie,
                                result: Err(Errno::from_raw_os_error(errno).into()),
                            });
                        }
                    } else {
                        let available = usize::try_from(data).unwrap_or(0);
                        self.on_ready(fd, available, out);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
