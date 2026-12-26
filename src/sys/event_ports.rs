//! illumos and Solaris event-port readiness driver.
//!
//! A reactor adapted to the completion contract, like the epoll and
//! kqueue drivers. An operation waits with a `PORT_SOURCE_FD` association,
//! which the port removes when it delivers the event, so every association
//! is one-shot; a transfer that would still block associates again.
//!
//! Event ports report neither an amount nor a per-call "do not wait" flag
//! for `read(2)` and `write(2)`, so only transfers that cannot block are
//! taken: reads and writes on descriptors already in non-blocking mode,
//! socket and datagram receives and sends (`MSG_DONTWAIT`, with
//! `MSG_NOSIGNAL`), and
//! accepts and connects, which need a non-blocking socket anyway
//! (`unix::ready_check`). A blocking pipe or terminal, and storage, which
//! always polls ready and would block on the disk, are declined and go to
//! the blocking pool.
//!
//! Every association carries its operation's whole cookie in `portev_user`,
//! so an event for an operation that has since ended finds no slot with
//! that generation and is dropped. Wakeups are `port_send` user events and
//! timers the deadline queue that bounds `port_getn`.
#![allow(unsafe_code, reason = "port_associate and port_dissociate name a raw descriptor")]

use alloc::collections::VecDeque;
use core::time::Duration;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::event::Timespec;
use rustix::event::port::{self, PollFlags};
use rustix::io::Errno;

mod children;
mod files;

use super::pending::{Lines, Pending, Refusal, Tried};
use super::{Driver as DriverTrait, Event, Request, Start, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::op::{SyscallOpKind, VnodeEvents};
use crate::quirks::Quirks;
use crate::slots::BySlot;
use crate::timers::Timers;

/// Tag of the wakeup user event.
const WAKE: u8 = 1;

/// Most events taken from the kernel per wait: the length of the array on
/// `poll`'s stack the kernel fills, so no buffer is allocated or kept.
const EVENTS: usize = 64;

/// The `portev_user` value that carries `cookie` through the kernel. A
/// plain integer: the kernel hands it back and nothing dereferences it.
const fn user_data(cookie: CompletionCookie) -> *mut core::ffi::c_void {
    core::ptr::without_provenance_mut(crate::num::usize_from_u64(cookie.raw_value()))
}

/// Creates the port, which is also the engine's notifier.
///
/// # Errors
///
/// If `port_create` fails.
pub(crate) fn notifier() -> Result<OwnedFd, Error> {
    Ok(port::create()?)
}

/// Queues a wakeup user event. Safe to call from any thread. A full port
/// (`EAGAIN`) already holds events that end the wait, and any other
/// failure means the port is broken, which the waiting `port_getn` reports.
pub(crate) fn notify(port: &OwnedFd) {
    port::send(port, 0, user_data(CompletionCookie::internal(WAKE))).ok();
}

/// Takes the queued wakeups of a port that `poll(2)` waits on.
pub(super) fn drain(port: BorrowedFd<'_>) -> Result<(), Error> {
    let mut buffer = [const { core::mem::MaybeUninit::<port::Event>::uninit() }; EVENTS];
    let now = Timespec { tv_sec: 0, tv_nsec: 0 };
    match port::getn(port, &mut buffer, 1, Some(&now)) {
        Ok(_) | Err(Errno::TIME | Errno::INTR) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// The poll events that end the wait of `pending`.
fn poll_events(pending: &Pending<'_>) -> PollFlags {
    super::unix::poll_flags(pending.interest())
}

/// The event-port driver.
pub(crate) struct Driver<'env> {
    port: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending<'env>>,
    /// What of it waits on each registered descriptor.
    lines: Lines,
    watches: BySlot<files::Watch>,
    /// Waits for children. One between two associations also has a timer.
    children: BySlot<children::ChildWait>,
    /// `Quirks::WATCH_MISSES_TRUNCATION`.
    watching: bool,
    timers: Timers,
    /// Results known without asking the kernel (cancellations, refusals).
    ready: VecDeque<Event>,
    /// The process's table of sockets charon made non-blocking.
    modes: &'env super::modes::Lock,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("event_ports::Driver")
            .field("port", &self.port)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn readiness_fd(&self) -> Result<OwnedFd, Error> {
        Ok(self.port.try_clone_to_owned()?)
    }

    pub(crate) fn readiness_timeout(&mut self) -> Option<Duration> {
        self.timers.next_timeout()
    }

    pub(crate) fn new(
        port: BorrowedFd<'env>,
        capacity: usize,
        files: u32,
        modes: &'env super::modes::Lock,
        quirks: Quirks,
    ) -> Result<Self, Error> {
        let watching = quirks.contains(Quirks::WATCH_MISSES_TRUNCATION);
        Ok(Self {
            port,
            pending: BySlot::new(capacity)?,
            lines: Lines::new(files)?,
            watches: BySlot::new(if watching { capacity } else { 0 })?,
            watching,
            children: BySlot::new(capacity)?,
            timers: Timers::new(capacity)?,
            ready: crate::fallible::deque(capacity)?,
            modes,
        })
    }

    fn associate(&self, pending: &Pending<'_>, cookie: CompletionCookie) -> Result<(), Errno> {
        // SAFETY: the descriptor is the pending operation's own duplicate,
        // which stays open until `finish` dissociates it; closing it would
        // dissociate it too.
        unsafe {
            port::associate_fd(
                self.port,
                pending.descriptor.borrow(),
                poll_events(pending),
                user_data(cookie),
            )
        }
    }

    /// Ends a pending transfer: dissociate, which also drops an event the
    /// port has queued for it, then close the duplicate.
    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
        self.lines.leave(&pending.place);
        // `ENOENT` means the port delivered the event and removed the
        // association already.
        // SAFETY: the duplicate is still open; it was associated here.
        unsafe { port::dissociate_fd(self.port, pending.descriptor.borrow()) }.ok();
        Some(pending)
    }

    /// Starts the connect of an accepted, associated `Connect`. Its result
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

    /// Watches the file `target` refers to, once.
    fn watch(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        events: VnodeEvents,
    ) -> Result<(), Error> {
        let watch = files::Watch::new(target.duplicate()?, events)?;
        let busy = || Error::new(ErrorKind::Busy);
        self.watches.insert(cookie, watch).map_err(|_| busy())?;
        // Associated in its slot, whose address names it.
        let watch = self.watches.get_mut(cookie).ok_or_else(busy)?;
        let result = watch.associate(self.port, cookie);
        if result.is_err() {
            self.watches.remove(cookie);
        }
        result
    }

    /// Ends a watch the port has not reported.
    fn unwatch(&mut self, cookie: CompletionCookie) -> bool {
        let Some(watch) = self.watches.get(cookie) else {
            return false;
        };
        watch.dissociate(self.port);
        self.watches.remove(cookie).is_some()
    }

    /// Completes a watch with what the port saw. The event ended the
    /// association.
    fn on_change(&mut self, cookie: CompletionCookie, events: i32, out: &mut VecDeque<Event>) {
        if let Some(watch) = self.watches.remove(cookie) {
            out.push_back(Event::new(cookie, Ok(watch.seen(events).bits())));
        }
    }

    /// Waits for the child `pid`, which may have ended already.
    fn wait_child(
        &mut self,
        cookie: CompletionCookie,
        pid: u32,
        mode: crate::process::WaitMode,
    ) -> Result<(), Error> {
        let child = children::ChildWait::new(pid, mode)?;
        child.associate(self.port, cookie)?;
        // One that does not fit closes its file, which dissociates it.
        self.children.insert(cookie, child).map_err(|_| Error::new(ErrorKind::Busy))
    }

    /// Ends a child wait that has no result yet.
    fn unwait(&mut self, cookie: CompletionCookie) -> bool {
        let Some(child) = self.children.remove(cookie) else {
            return false;
        };
        child.dissociate(self.port);
        self.timers.cancel(cookie);
        true
    }

    /// Completes a child wait if the hangup was the end of the child.
    fn on_hangup(&mut self, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        let Some(child) = self.children.get(cookie) else {
            return;
        };
        let result = match child.ended() {
            Ok(None) if self.timers.add(cookie, children::RETRY) => return,
            Ok(None) => Err(Error::new(ErrorKind::Busy)),
            Ok(Some(status)) => Ok(status.encode()),
            Err(error) => Err(error),
        };
        self.children.remove(cookie);
        out.push_back(Event::new(cookie, result));
    }

    /// Completes the timers that are due, and associates the child waits
    /// whose pause is over.
    fn expire(&mut self, out: &mut VecDeque<Event>) {
        let now = std::time::Instant::now();
        while let Some(cookie) = self.timers.due(now) {
            let result = match self.children.get(cookie) {
                None => Ok(0),
                Some(child) => match child.associate(self.port, cookie) {
                    Ok(()) => continue,
                    Err(errno) => Err(errno.into()),
                },
            };
            self.children.remove(cookie);
            out.push_back(Event::new(cookie, result));
        }
    }

    /// Runs the attempt an event (readiness, hangup or error) unblocked.
    fn on_ready(&mut self, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match pending.attempt() {
            // Not ready after all: the delivered event removed the
            // association, so wait again with a new one.
            Err(Errno::AGAIN) => match self.associate(pending, cookie) {
                Ok(()) => return,
                Err(errno) => Err(errno.into()),
            },
            Ok(transferred) => Ok(transferred),
            Err(errno) => Err(errno.into()),
        };
        self.finish(cookie);
        out.push_back(Event::readiness(cookie, result));
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::SolarisEventPorts
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        super::pending::takes(coverage::native(Backend::SolarisEventPorts, Os::Solaris), kind)
            || kind == SyscallOpKind::WaitChild
            || (kind == SyscallOpKind::WatchVnode && self.watching)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if let Request::Timeout { duration } = *request {
            return if self.timers.add(cookie, duration) {
                Start::Accepted
            } else {
                Start::Rejected(Error::new(ErrorKind::Busy))
            };
        }
        if !self.supports(request.kind()) {
            return Start::Declined;
        }
        if let Request::WatchVnode { target, events } = *request {
            return match self.watch(cookie, target, events) {
                Ok(()) => Start::Accepted,
                Err(error) => Start::Rejected(error),
            };
        }
        if let Request::WaitChild { pid, mode } = *request {
            return match self.wait_child(cookie, pid, mode) {
                Ok(()) => Start::Accepted,
                Err(error) => Start::Rejected(error),
            };
        }
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        if let Tried::Ended(result) = self.lines.try_first(&target, &attempt) {
            self.ready.push_back(Event::readiness(cookie, result.map_err(Error::from)));
            return Start::Accepted;
        }
        let pending = match Pending::admit(&target, &attempt, &mut self.lines, self.modes) {
            Ok(pending) => pending,
            Err(Refusal::Declined) => return Start::Declined,
            Err(Refusal::Rejected(error)) => return Start::Rejected(error),
            Err(Refusal::Failed(errno)) => {
                self.ready.push_back(Event::new(cookie, Err(errno.into())));
                return Start::Accepted;
            }
        };
        if let Err(errno) = self.associate(&pending, cookie) {
            return Start::Rejected(errno.into());
        }
        match self.pending.insert(cookie, pending) {
            Ok(()) if let Request::Connect { address, .. } = *request => {
                self.connect(cookie, &address);
                Start::Accepted
            }
            Ok(()) => Start::Accepted,
            Err(pending) => {
                // The engine never reuses a live slot; undo and refuse.
                // SAFETY: associated just above; the duplicate is open.
                unsafe { port::dissociate_fd(self.port, pending.descriptor.borrow()) }.ok();
                Start::Rejected(Error::new(ErrorKind::Busy))
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        // A readiness transfer that has not happened yet, a wait for a child
        // or a timer that has not fired can be stopped without side effects.
        if self.finish(cookie).is_some()
            || self.unwatch(cookie)
            || self.unwait(cookie)
            || self.timers.cancel(cookie)
        {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.expire(out);
        Ok(())
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.expire(out);
        let timeout = if wait == Wait::Yes && out.is_empty() {
            self.timers.next_timeout()
        } else {
            Some(Duration::ZERO)
        };
        let timeout = timeout.map(|timeout| Timespec {
            tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(timeout.subsec_nanos()),
        });

        // On the stack, so the handlers can borrow the driver mutably.
        let mut buffer = [const { core::mem::MaybeUninit::<port::Event>::uninit() }; EVENTS];
        // At least one event ends the wait, so a timeout or signal comes
        // back as `ETIME` or `EINTR` with none taken; an empty port with a
        // zero timeout succeeds with none.
        let events: &[port::Event] = match port::getn(self.port, &mut buffer, 1, timeout.as_ref()) {
            Ok((events, _)) => events,
            Err(Errno::TIME | Errno::INTR) => &[],
            Err(errno) => return Err(errno.into()),
        };
        for event in events {
            let raw = crate::num::u64_from_usize(event.userdata().addr());
            let cookie = CompletionCookie::new_with_raw_value(raw);
            // The wakeup only ends the wait; nothing is left to drain.
            if !cookie.is_internal() {
                self.on_ready(cookie, out);
                self.on_change(cookie, event.events(), out);
                self.on_hangup(cookie, out);
            }
        }
        self.expire(out);
        Ok(())
    }
}
