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
use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

mod files;

use super::unix::Readiness;
use super::{
    Attempt, Direction, Driver as DriverTrait, Event, HeldDescriptor, Request, Start, Transfer,
    Wait,
};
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
    const fn events(&self) -> PollFlags {
        match self.attempt.direction() {
            Direction::Read => PollFlags::IN,
            Direction::Write => PollFlags::OUT,
        }
    }

    fn attempt(&self) -> Result<super::Ready, Errno> {
        super::unix::attempt_ready(&self.attempt, self.descriptor.borrow(), None)
    }
}

/// Whether `attempt` on `fd` returns without waiting once it is started:
/// the socket calls pass `MSG_DONTWAIT`, accepts and connects are checked
/// by `ready_check`, and anything else needs the descriptor non-blocking.
fn bounded(fd: BorrowedFd<'_>, attempt: &Attempt) -> Result<bool, Error> {
    match *attempt {
        Attempt::Transfer(Transfer::Recv | Transfer::Send, _)
        | Attempt::SendMsg(_)
        | Attempt::RecvMsg(_)
        | Attempt::Accept
        | Attempt::Connect => Ok(true),
        Attempt::Transfer(Transfer::Read { .. } | Transfer::Write { .. }, _)
        | Attempt::Vectored { .. } => super::unix::is_nonblocking(fd),
    }
}

/// The event-port driver.
pub(crate) struct Driver<'env> {
    port: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending<'env>>,
    watches: BySlot<files::Watch>,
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
        modes: &'env super::modes::Lock,
        quirks: Quirks,
    ) -> Result<Self, Error> {
        let watching = quirks.contains(Quirks::WATCH_MISSES_TRUNCATION);
        Ok(Self {
            port,
            pending: BySlot::new(capacity)?,
            watches: BySlot::new(if watching { capacity } else { 0 })?,
            watching,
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
                pending.events(),
                user_data(cookie),
            )
        }
    }

    /// Ends a pending transfer: dissociate, which also drops an event the
    /// port has queued for it, then close the duplicate.
    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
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
        // The engine serves streams from the one-shot kinds.
        if matches!(
            kind,
            SyscallOpKind::AcceptMultishot
                | SyscallOpKind::RecvMultishot
                | SyscallOpKind::ReadMultishot
        ) {
            return false;
        }
        coverage::native(Backend::SolarisEventPorts, Os::Solaris).contains(kind)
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
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        // Storage always polls ready; it belongs to the blocking pool.
        let stat = match fstat(target.descriptor) {
            Ok(stat) => stat,
            Err(error) => return Start::Rejected(error.into()),
        };
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if matches!(file_type, FileType::RegularFile | FileType::BlockDevice | FileType::Directory)
        {
            return Start::Declined;
        }
        match bounded(target.descriptor, &attempt) {
            Ok(true) => {}
            Ok(false) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        // On the duplicate the pending operation keeps, which its hold
        // is released through; the mode is the same open file's.
        let hold = match super::unix::ready_check(descriptor.borrow(), &attempt, Some(self.modes)) {
            Ok(Readiness::Ready(hold)) => hold,
            Ok(Readiness::Forbidden) => {
                self.ready.push_back(Event::new(cookie, Err(Errno::BADF.into())));
                return Start::Accepted;
            }
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending { descriptor, attempt, hold };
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
        // A readiness transfer that has not happened yet, or a timer that
        // has not fired, can be stopped without side effects.
        if self.finish(cookie).is_some() || self.unwatch(cookie) || self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        self.timers.expire(out);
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
            }
        }
        self.timers.expire(out);
        Ok(())
    }
}
