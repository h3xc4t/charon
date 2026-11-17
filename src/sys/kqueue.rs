//! kqueue driver for macOS, FreeBSD and DragonFly.
//!
//! A reactor adapted to the completion contract, like the epoll driver.
//! Reads and writes on pollable descriptors wait with a one-shot
//! `EVFILT_READ`/`EVFILT_WRITE` registration and then transfer at most the
//! amount the event reports available, so the call cannot block. Storage
//! descriptors always report ready and would block on the disk instead, so
//! they are declined and go to the blocking pool.
//!
//! Every registration carries its operation's engine slot in `udata`, and
//! timers use the slot as their identifier, so an event leads straight to
//! the slot-indexed state. Timers are `EVFILT_TIMER` registrations and
//! wakeups an `EVFILT_USER` trigger: neither uses a descriptor. kqueue
//! removes a descriptor's registrations when it is closed, so dropping an
//! operation's duplicate descriptor also deregisters it.
//!
//! Type-checked for macOS and FreeBSD; not executed by the test suite,
//! which runs on Linux.
#![allow(unsafe_code, reason = "kevent system calls")]

use alloc::collections::VecDeque;
use core::ptr;
use core::time::Duration;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

use rustix::buffer::spare_capacity;
use rustix::event::kqueue::{
    Event as KEvent, EventFilter, EventFlags, UserDefinedFlags, UserFlags, kevent, kqueue,
};
use rustix::io::Errno;

use super::{
    Attempt, Direction, Driver as DriverTrait, Event, HeldDescriptor, Request, Start, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::SyscallOpKind;
use crate::slots::BySlot;

/// Identifier of the wakeup `EVFILT_USER` registration.
const WAKE: isize = 0;

/// Most events taken from the kernel per wait.
const EVENTS: usize = 64;

/// Applies `changes` to `kq` without collecting events.
fn apply(kq: BorrowedFd<'_>, changes: &[KEvent]) -> Result<(), Errno> {
    // SAFETY: every descriptor named in `changes` stays open until it is
    // deleted from the kqueue or its one-shot event has fired; closing it
    // removes its registrations.
    unsafe { kevent::<_, &mut [KEvent; 0]>(kq, changes, &mut [], None) }.map(drop)
}

/// The wakeup registration with the given flags.
fn wake_event(flags: UserFlags, action: EventFlags) -> KEvent {
    KEvent::new(
        EventFilter::User { ident: WAKE, flags, user_flags: UserDefinedFlags::new(0) },
        action,
        ptr::null_mut(),
    )
}

/// Creates the kqueue and its wakeup registration.
pub(crate) fn notifier() -> Result<OwnedFd, Error> {
    use std::os::fd::AsFd as _;
    let kq = kqueue()?;
    let change = wake_event(UserFlags::empty(), EventFlags::ADD | EventFlags::CLEAR);
    apply(kq.as_fd(), &[change])?;
    Ok(kq)
}

/// Triggers the wakeup registration. Safe to call from any thread.
pub(crate) fn notify(kq: &OwnedFd) {
    use std::os::fd::AsFd as _;
    // A failed trigger means the kqueue itself is broken, and the waiting
    // thread's own `kevent` reports that.
    apply(kq.as_fd(), &[wake_event(UserFlags::TRIGGER, EventFlags::empty())]).ok();
}

/// The `udata` that carries an operation's slot through the kernel.
const fn slot_data(cookie: CompletionCookie) -> *mut core::ffi::c_void {
    ptr::without_provenance_mut(usize_from(cookie.slot().value()))
}

/// A timer's kqueue identifier: its operation's slot, unique among the
/// operations in flight.
const fn timer_ident(cookie: CompletionCookie) -> isize {
    usize_from(cookie.slot().value()).cast_signed()
}

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending {
    descriptor: HeldDescriptor,
    attempt: Attempt,
}

impl Pending {
    fn filter(&self) -> EventFilter {
        let fd = self.descriptor.borrow().as_raw_fd();
        match self.attempt.direction() {
            Direction::Read => EventFilter::Read(fd),
            Direction::Write => EventFilter::Write(fd),
        }
    }

    fn attempt(&self, available: usize) -> Result<u32, Errno> {
        // A read with nothing available but end-of-file still has to run
        // once to report it, so never limit below one byte.
        super::unix::attempt_ready(self.attempt, self.descriptor.borrow(), Some(available.max(1)))
    }
}

/// The kqueue driver.
pub(crate) struct Driver<'env> {
    kq: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending>,
    /// Timers, by engine slot (also their kqueue identifier).
    timers: BySlot<()>,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    events: Vec<KEvent>,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("kqueue::Driver")
            .field("kq", &self.kq)
            .field("pending", &self.pending)
            .field("timers", &self.timers)
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(kq: BorrowedFd<'env>, capacity: usize) -> Self {
        Self {
            kq,
            pending: BySlot::new(capacity),
            timers: BySlot::new(capacity),
            ready: VecDeque::with_capacity(capacity),
            events: Vec::with_capacity(EVENTS),
        }
    }

    fn register(&self, filter: EventFilter, cookie: CompletionCookie) -> Result<(), Errno> {
        let change = KEvent::new(filter, EventFlags::ADD | EventFlags::ONESHOT, slot_data(cookie));
        apply(self.kq, &[change])
    }

    fn deregister(&self, filter: EventFilter) {
        // Fails only if the event already fired; nothing is left to remove.
        apply(self.kq, &[KEvent::new(filter, EventFlags::DELETE, ptr::null_mut())]).ok();
    }

    fn start_timer(&mut self, cookie: CompletionCookie, duration: Duration) -> Start {
        let filter = EventFilter::Timer {
            ident: timer_ident(cookie),
            timer: Some(crate::num::round_up_to_millis(duration)),
        };
        if self.timers.insert(cookie, ()).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        match self.register(filter, cookie) {
            Ok(()) => Start::Accepted,
            Err(errno) => {
                self.timers.remove(cookie);
                Start::Rejected(errno.into())
            }
        }
    }

    /// Handles one readiness event for the transfer in slot `index`.
    fn on_ready(&mut self, index: usize, flags: EventFlags, data: i64, out: &mut VecDeque<Event>) {
        let Some((cookie, pending)) = self.pending.get_slot(index) else {
            return;
        };
        let result = if flags.contains(EventFlags::ERROR) {
            Err(Errno::from_raw_os_error(i32::try_from(data).unwrap_or(i32::MAX)).into())
        } else {
            match pending.attempt(usize::try_from(data).unwrap_or(0)) {
                // Not ready after all (another reader won the race): wait
                // again.
                Err(Errno::AGAIN) => match self.register(pending.filter(), cookie) {
                    Ok(()) => return,
                    Err(errno) => Err(errno.into()),
                },
                Ok(transferred) => Ok(transferred),
                Err(errno) => Err(errno.into()),
            }
        };
        self.pending.remove_slot(index);
        out.push_back(Event::new(cookie, result));
    }

    /// Starts the connect of an accepted, registered `Connect`. Its result
    /// is known at once unless the connect is in progress.
    fn connect(&mut self, cookie: CompletionCookie, address: &core::net::SocketAddr) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match super::unix::start_connect(pending.descriptor.borrow(), address) {
            Err(Errno::INPROGRESS) => return,
            Ok(()) => Ok(0),
            Err(errno) => Err(errno.into()),
        };
        if let Some(pending) = self.pending.remove(cookie) {
            self.deregister(pending.filter());
        }
        self.ready.push_back(Event::new(cookie, result));
    }

    fn on_timer(&mut self, index: usize, out: &mut VecDeque<Event>) {
        if let Some((cookie, ())) = self.timers.remove_slot(index) {
            out.push_back(Event::new(cookie, Ok(0)));
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        if cfg!(target_vendor = "apple") { Backend::DarwinKqueue } else { Backend::BsdKqueue }
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        matches!(
            kind,
            SyscallOpKind::Read
                | SyscallOpKind::Write
                | SyscallOpKind::Recv
                | SyscallOpKind::Accept
                | SyscallOpKind::Connect
                | SyscallOpKind::Timeout
                | SyscallOpKind::AsyncCancel
        ) || (kind == SyscallOpKind::Send && !cfg!(target_vendor = "apple"))
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if let Request::Timeout { duration } = *request {
            return self.start_timer(cookie, duration);
        }
        // `supports` keeps `Send` away where it could raise `SIGPIPE`.
        if !self.supports(request.kind()) {
            return Start::Declined;
        }
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        // Storage always reports ready; it belongs to the blocking pool.
        match super::unix::is_disk(target.descriptor) {
            Ok(false) => {}
            Ok(true) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
        match super::unix::ready_check(target.descriptor, attempt) {
            Ok(true) => {}
            Ok(false) => {
                self.ready.push_back(Event::new(cookie, Err(Errno::BADF.into())));
                return Start::Accepted;
            }
            Err(error) => return Start::Rejected(error),
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending { descriptor, attempt };
        let filter = pending.filter();
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        match self.register(filter, cookie) {
            Ok(()) => {
                if let Request::Connect { address, .. } = *request {
                    self.connect(cookie, &address);
                }
                Start::Accepted
            }
            Err(errno) => {
                self.pending.remove(cookie);
                match errno {
                    Errno::INVAL | Errno::NODEV => Start::Declined,
                    errno => Start::Rejected(errno.into()),
                }
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(pending) = self.pending.remove(cookie) {
            self.deregister(pending.filter());
            self.ready.push_back(Event::canceled(cookie));
        } else if self.timers.remove(cookie).is_some() {
            self.deregister(EventFilter::Timer { ident: timer_ident(cookie), timer: None });
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "rustix's `EventFilter` is foreign and non-exhaustive"
    )]
    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        let timeout = if wait == Wait::Yes && out.is_empty() { None } else { Some(Duration::ZERO) };
        self.events.clear();
        // SAFETY: as in `apply`.
        match unsafe { kevent(self.kq, &[], spare_capacity(&mut self.events), timeout) } {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        // Taken out so the handlers can borrow the driver mutably; the
        // allocation is reused across waits.
        let events = core::mem::take(&mut self.events);
        for event in &events {
            let index = event.udata().addr();
            match event.filter() {
                EventFilter::Timer { .. } => self.on_timer(index, out),
                EventFilter::Read(_) | EventFilter::Write(_) => {
                    self.on_ready(index, event.flags(), event.data(), out);
                }
                // The wakeup, or filters this driver never registers.
                _ => {}
            }
        }
        self.events = events;
        Ok(())
    }
}
