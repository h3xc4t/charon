//! kqueue driver for macOS, FreeBSD, NetBSD, OpenBSD and DragonFly.
//!
//! A reactor adapted to the completion contract, like the epoll driver.
//! Reads and writes on pollable descriptors wait with a one-shot
//! `EVFILT_READ`/`EVFILT_WRITE` registration. Pipe I/O is limited to the
//! amount the event reports available, with a further cap for blocking
//! pipe writes on FreeBSD. Socket I/O uses `MSG_DONTWAIT` so
//! readiness byte estimates cannot cut datagrams short. Storage
//! descriptors always report ready and would block on the disk instead, so
//! they are declined and go to the blocking pool.
//!
//! An operation on a registered socket is tried first if nothing waits before
//! it. It then waits for a change that an `EV_CLEAR` registration of the
//! engine's descriptor reports, which stays for later operations and carries
//! the descriptor's place in the engine's table.
//!
//! Every other registration carries its operation's engine slot in `udata`, and
//! timers use the slot as their identifier, so an event leads straight to
//! the slot-indexed state. Signal waits are the exception: one
//! `EVFILT_SIGNAL` registration per signal serves every wait for it, and
//! its event, which only says the signal came, wakes the waits for it,
//! which take it through `sys::signal::take`. Apple also checks pending
//! signals periodically while a wait is active because `EVFILT_SIGNAL`
//! does not report thread-directed delivery there. Timers are `EVFILT_TIMER`
//! registrations and wakeups an `EVFILT_USER` trigger: neither uses a
//! descriptor. kqueue
//! removes a descriptor's registrations when it is closed, so dropping an
//! operation's duplicate descriptor also deregisters it.
//!
//! The native timer test exercises cancellation and slot reuse on kqueue hosts.
#![allow(unsafe_code, reason = "kevent system calls")]

use alloc::collections::VecDeque;
use core::ptr;
use core::time::Duration;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

use rustix::event::kqueue::{Event as KEvent, EventFilter, EventFlags, kevent, kqueue};
#[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
use rustix::event::kqueue::{UserDefinedFlags, UserFlags};
use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

use super::pending::{self, Lines, Place, Sides, Tried};
use super::signal::{self, Taken};
use super::unix::Readiness;
use super::{
    Attempt, Driver as DriverTrait, Event, HeldDescriptor, Moved, RawBuf, Request, Start, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{
    AnySignal, PollEvents, PollInterest, SignalInfo, SignalSet, SyscallOpKind, VnodeEvents,
};
use crate::quirks::Quirks;
use crate::slots::BySlot;

/// Identifier of the wakeup `EVFILT_USER` registration.
const WAKE: isize = 0;

/// Most events taken from the kernel per wait: the length of the array on
/// `poll`'s stack the kernel fills, so no buffer is allocated or kept.
const EVENTS: usize = 64;

/// Applies `changes` to `kq` without collecting events.
fn apply(kq: BorrowedFd<'_>, changes: &[KEvent]) -> Result<(), Errno> {
    // SAFETY: every descriptor named in `changes` stays open until it is
    // deleted from the kqueue or its one-shot event has fired; closing it
    // removes its registrations.
    unsafe { kevent::<_, &mut [KEvent; 0]>(kq, changes, &mut [], None) }.map(drop)
}

/// What a change to the wakeup registration does.
#[derive(Clone, Copy, Debug)]
enum Wake {
    /// Adds the registration, cleared as each wait reports it.
    Register,
    /// Triggers the registration.
    Trigger,
}

/// Applies `wake` to the wakeup registration of `kq`.
#[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
fn wake(kq: BorrowedFd<'_>, change: Wake) -> Result<(), Errno> {
    let (flags, action) = match change {
        Wake::Register => (UserFlags::empty(), EventFlags::ADD | EventFlags::CLEAR),
        Wake::Trigger => (UserFlags::TRIGGER, EventFlags::empty()),
    };
    let event = KEvent::new(
        EventFilter::User { ident: WAKE, flags, user_flags: UserDefinedFlags::new(0) },
        action,
        ptr::null_mut(),
    );
    apply(kq, &[event])
}

/// Applies `wake` to the wakeup registration of `kq`. rustix has no
/// `EVFILT_USER` here, so the change goes through libc; the driver never
/// collects the event, which `poll` skips as an unknown filter.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
fn wake(kq: BorrowedFd<'_>, change: Wake) -> Result<(), Errno> {
    let (action, note) = match change {
        Wake::Register => (libc::EV_ADD | libc::EV_CLEAR, 0),
        Wake::Trigger => (0, libc::NOTE_TRIGGER),
    };
    let change = libc::kevent {
        ident: WAKE.cast_unsigned(),
        filter: libc::EVFILT_USER,
        flags: action,
        fflags: note,
        data: 0,
        udata: ptr::null_mut(),
    };
    // SAFETY: `change` is one initialized change record; no event list is
    // passed, so the kernel writes nothing back.
    let result = unsafe {
        libc::kevent(kq.as_raw_fd(), &raw const change, 1, ptr::null_mut(), 0, ptr::null())
    };
    if result < 0 {
        Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO))
    } else {
        Ok(())
    }
}

/// Creates the kqueue and its wakeup registration.
pub(crate) fn notifier() -> Result<OwnedFd, Error> {
    use std::os::fd::AsFd as _;
    let kq = kqueue()?;
    wake(kq.as_fd(), Wake::Register)?;
    Ok(kq)
}

/// Triggers the wakeup registration. Safe to call from any thread.
pub(crate) fn notify(kq: &OwnedFd) {
    use std::os::fd::AsFd as _;
    // A failed trigger means the kqueue itself is broken, and the waiting
    // thread's own `kevent` reports that.
    wake(kq.as_fd(), Wake::Trigger).ok();
}

/// Takes the pending wakeup of a kqueue that `poll(2)` waits on.
pub(super) fn drain(kq: BorrowedFd<'_>) -> Result<(), Error> {
    let mut buffer = [const { core::mem::MaybeUninit::<KEvent>::uninit() }; 8];
    // SAFETY: no change is made, so no descriptor is named.
    match unsafe { kevent(kq, &[], &mut buffer, Some(Duration::ZERO)) } {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// The `udata` that carries an operation's slot through the kernel.
const fn slot_data(cookie: CompletionCookie) -> *mut core::ffi::c_void {
    ptr::without_provenance_mut(usize_from(cookie.slot().value()))
}

/// Added to the place of a registered descriptor in the `udata` of its watch:
/// more than any slot, and with the place less than the AIO queue's.
const FILE: usize = 1 << 25;

const _: () = assert!(FILE > usize_from(CompletionCookie::MAX_SLOT));

/// The change `action` of the watch on one direction of a registered
/// descriptor. Once added it reports each change, until it is deleted.
fn watch_event(file: u32, fd: i32, side: Sides, action: EventFlags) -> KEvent {
    let filter = if side == Sides::READ { EventFilter::Read(fd) } else { EventFilter::Write(fd) };
    let data = ptr::without_provenance_mut(FILE.saturating_add(usize_from(file)));
    KEvent::new(filter, action, data)
}

/// The longest timer, 34 years. rustix casts a much longer one to a negative number of
/// nanoseconds, which macOS ends at once and FreeBSD refuses. FreeBSD adds the time since boot
/// and ends a timer at once if the sum reaches 2^31 seconds.
const LONGEST_TIMER: Duration = Duration::from_secs(1 << 30);

/// A timer's kqueue identifier: its operation's slot, unique among the
/// operations in flight.
const fn timer_ident(cookie: CompletionCookie) -> isize {
    usize_from(cookie.slot().value()).cast_signed()
}

/// One past the highest signal number of any kqueue target (FreeBSD's
/// `_SIG_MAXSIG`, 128): the length of the count of waits per signal.
const SIGNALS: usize = 129;

/// The registration watching signal `signo`. Not one-shot: it serves every
/// wait for the signal until the last one ends. `CLEAR` resets it once
/// reported, so a signal that came is reported once.
fn signal_event(signo: libc::c_int, action: EventFlags) -> KEvent {
    // SAFETY: `signo` is a signal number the C library names
    // (`signal::number`), never zero, and this `Signal` only watches it:
    // it never sends, takes or blocks one, or changes a handler.
    let signal = unsafe { rustix::process::Signal::from_raw_unchecked(signo) };
    KEvent::new(EventFilter::Signal { signal, times: 0 }, action, ptr::null_mut())
}

/// A signal wait: the signals it takes, and the room for the record of the
/// one it takes, which the engine keeps until the terminal event.
#[derive(Debug)]
struct Waiter {
    signals: SignalSet,
    out: RawBuf,
}

/// Writes `info` to `out` and returns its length, or 0 for a signal the
/// process does not name (which the engine reports as no record).
const fn write_record(out: RawBuf, info: Option<SignalInfo>) -> u32 {
    let Some(info) = info else {
        return 0;
    };
    // SAFETY: `out` is a `SignalBuf`'s record, allocated for one
    // `signal::Record` (`SignalInfo`) and so aligned for it, which the
    // engine keeps alive and nothing else touches while the wait is in
    // flight.
    unsafe { out.ptr.cast::<signal::Record>().write(info) };
    const { crate::num::const_u32(signal::RECORD_LEN) }
}

// `VnodeEvents` uses the `NOTE_*` bits of `sys/event.h` as they are.
const _: () = {
    use rustix::event::kqueue::VnodeEvents as Note;
    assert!(VnodeEvents::DELETE.bits() == Note::DELETE.bits());
    assert!(VnodeEvents::WRITE.bits() == Note::WRITE.bits());
    assert!(VnodeEvents::EXTEND.bits() == Note::EXTEND.bits());
    assert!(VnodeEvents::ATTRIB.bits() == Note::ATTRIBUTES.bits());
    assert!(VnodeEvents::LINK.bits() == Note::LINK.bits());
    assert!(VnodeEvents::RENAME.bits() == Note::RENAME.bits());
    assert!(VnodeEvents::REVOKE.bits() == Note::REVOKE.bits());
};

/// A vnode watch: the duplicate its registration is keyed by, which keeps
/// the key unique among watches, and the events it waits for.
#[derive(Debug)]
struct Watch {
    descriptor: HeldDescriptor,
    events: VnodeEvents,
}

impl Watch {
    fn filter(&self) -> EventFilter {
        EventFilter::Vnode {
            vnode: self.descriptor.borrow().as_raw_fd(),
            flags: rustix::event::kqueue::VnodeEvents::from_bits_retain(
                self.events.union(VnodeEvents::REVOKE).bits(),
            ),
        }
    }
}

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending<'env> {
    descriptor: HeldDescriptor,
    place: Place,
    attempt: Attempt,
    max_transfer: usize,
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
    /// The filters to register: two only for a poll of both directions.
    fn filters(&self) -> impl Iterator<Item = EventFilter> + use<> {
        let fd = self.descriptor.borrow().as_raw_fd();
        let interest = self.attempt.interest();
        let read = interest.contains(PollInterest::IN).then_some(EventFilter::Read(fd));
        let write = interest.contains(PollInterest::OUT).then_some(EventFilter::Write(fd));
        read.into_iter().chain(write)
    }

    fn attempt(&self, available: usize) -> Result<super::Ready, Errno> {
        // A read with nothing available but end-of-file still has to run
        // once to report it, so never limit below one byte.
        let limit = available.max(1).min(self.max_transfer);
        super::unix::attempt_ready(&self.attempt, self.descriptor.borrow(), Some(limit))
    }
}

/// What the filter that reported `seen` says in the terms of `poll(2)`.
fn filter_events(seen: PollEvents, flags: EventFlags) -> PollEvents {
    if flags.contains(EventFlags::EOF) { seen | PollEvents::HUP } else { seen }
}

/// The most bytes one transfer on `fd` may move, or `None` for storage,
/// which always reports ready and belongs to the blocking pool.
fn transfer_limit(fd: BorrowedFd<'_>, interest: PollInterest) -> Result<Option<usize>, Error> {
    let file_type = FileType::from_raw_mode(fstat(fd)?.st_mode);
    if matches!(file_type, FileType::RegularFile | FileType::BlockDevice) {
        return Ok(None);
    }
    if cfg!(target_os = "freebsd")
        && file_type == FileType::Fifo
        && interest.contains(PollInterest::OUT)
        && !super::unix::is_nonblocking(fd)?
    {
        // FreeBSD's sys/kern/sys_pipe.c may wait for a reader during a direct
        // write above PIPE_BUF, even if kevent reports enough buffered space.
        return Ok(Some(512));
    }
    Ok(Some(usize::MAX))
}

/// The kqueue driver.
pub(crate) struct Driver<'env> {
    kq: BorrowedFd<'env>,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending<'env>>,
    /// What of it waits on each registered descriptor.
    lines: Lines,
    /// Timers, by engine slot (also their kqueue identifier).
    timers: BySlot<()>,
    /// Signal waits, by engine slot.
    waiters: BySlot<Waiter>,
    /// Vnode watches, by engine slot.
    watches: BySlot<Watch>,
    /// Child-process waits (`EVFILT_PROC` `NOTE_EXIT`), by engine slot.
    proc_waits: BySlot<(u32, crate::process::WaitMode)>,
    /// The waits for each signal, by number: its registration exists while
    /// this is above zero. `SIGNALS` long, allocated at start-up.
    watched: Box<[u32]>,
    /// From [`Config::quirks`](crate::engine::Config::quirks).
    quirks: Quirks,
    /// The process's table of sockets charon made non-blocking.
    modes: &'env super::modes::Lock,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    /// The queue of the POSIX AIO driver has events. The kernel reports that
    /// again until they are taken.
    #[cfg(posix_aio)]
    aio_ready: bool,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("kqueue::Driver")
            .field("kq", &self.kq)
            .field("pending", &self.pending)
            .field("timers", &self.timers)
            .field("waiters", &self.waiters)
            .field("watches", &self.watches)
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn readiness_fd(&self) -> Result<OwnedFd, Error> {
        Ok(self.kq.try_clone_to_owned()?)
    }

    pub(crate) fn readiness_timeout(&self) -> Option<Duration> {
        self.check_pending_signals().then_some(Duration::from_millis(10))
    }

    fn check_pending_signals(&self) -> bool {
        cfg!(target_vendor = "apple")
            && self.waits_for_signals()
            && self.watched.iter().any(|&count| count != 0)
    }

    pub(crate) fn new(
        kq: BorrowedFd<'env>,
        capacity: usize,
        files: u32,
        quirks: Quirks,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Error> {
        Ok(Self {
            kq,
            pending: BySlot::new(capacity)?,
            lines: Lines::new(files)?,
            timers: BySlot::new(capacity)?,
            waiters: BySlot::new(capacity)?,
            watches: BySlot::new(capacity)?,
            proc_waits: BySlot::new(capacity)?,
            watched: crate::fallible::boxed_slice(SIGNALS, |_| 0)?,
            quirks,
            modes,
            ready: crate::fallible::deque(capacity)?,
            #[cfg(posix_aio)]
            aio_ready: false,
        })
    }

    /// Whether a poll has reported events of the POSIX AIO driver since the
    /// last call.
    #[cfg(posix_aio)]
    pub(super) const fn take_aio_ready(&mut self) -> bool {
        core::mem::replace(&mut self.aio_ready, false)
    }

    fn register(&self, filter: EventFilter, cookie: CompletionCookie) -> Result<(), Errno> {
        let change = KEvent::new(filter, EventFlags::ADD | EventFlags::ONESHOT, slot_data(cookie));
        apply(self.kq, &[change])
    }

    /// Tries the operation that waits for what kqueue reports of a registered
    /// descriptor. If none does, kqueue need not report more: a socket that
    /// is written to becomes writable with every answer of the peer.
    fn on_change(&mut self, side: Sides, event: &KEvent, fd: i32, out: &mut VecDeque<Event>) {
        let Some(file) = event.udata().addr().checked_sub(FILE).and_then(|it| it.try_into().ok())
        else {
            return;
        };
        if let Some(cookie) = self.lines.first(file, side) {
            let seen = if side == Sides::READ { PollEvents::IN } else { PollEvents::OUT };
            let (flags, data) = (event.flags(), event.data());
            self.on_ready(usize_from(cookie.slot().value()), seen, flags, data, out);
        } else if !self.lines.unwatch(file, side).is_empty() {
            apply(self.kq, &[watch_event(file, fd, side, EventFlags::DELETE)]).ok();
        }
    }

    /// Ends the watch of a descriptor that leaves the engine. A caller that
    /// gets it back could register it with a kqueue of its own.
    pub(super) fn forget(&mut self, file: u32, descriptor: BorrowedFd<'_>) {
        for side in self.lines.unwatch(file, Sides::all()).iter() {
            let event = watch_event(file, descriptor.as_raw_fd(), side, EventFlags::DELETE);
            apply(self.kq, &[event]).ok();
        }
    }

    /// Ends the wait of a transfer.
    fn take_pending(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
        self.lines.leave(&pending.place);
        Some(pending)
    }

    /// Registers every filter of `pending`, or none.
    fn arm(&self, pending: &Pending<'_>, cookie: CompletionCookie) -> Result<(), Errno> {
        if pending.place.is_watched() {
            return Ok(());
        }
        for filter in pending.filters() {
            if let Err(errno) = self.register(filter, cookie) {
                self.disarm(pending);
                return Err(errno);
            }
        }
        Ok(())
    }

    fn disarm(&self, pending: &Pending<'_>) {
        if pending.place.is_watched() {
            return;
        }
        for filter in pending.filters() {
            self.deregister(filter);
        }
    }

    fn deregister(&self, filter: EventFilter) {
        // Fails only if the event already fired; nothing is left to remove.
        apply(self.kq, &[KEvent::new(filter, EventFlags::DELETE, ptr::null_mut())]).ok();
    }

    fn start_timer(&mut self, cookie: CompletionCookie, duration: Duration) -> Start {
        let filter = EventFilter::Timer {
            ident: timer_ident(cookie),
            timer: Some(crate::num::round_up_to_millis(duration).min(LONGEST_TIMER)),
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
    fn on_ready(
        &mut self,
        index: usize,
        seen: PollEvents,
        flags: EventFlags,
        data: i64,
        out: &mut VecDeque<Event>,
    ) {
        let Some((cookie, pending)) = self.pending.get_slot(index) else {
            return;
        };
        let mut moved = Moved::Nothing;
        let result = if flags.contains(EventFlags::ERROR) {
            Err(Errno::from_raw_os_error(i32::try_from(data).unwrap_or(i32::MAX)).into())
        } else {
            match pending.attempt(usize::try_from(data).unwrap_or(0)) {
                // `poll` disagrees with the filter, or cannot poll the
                // descriptor: the filter's word stands, since waiting again
                // could fire at once for ever.
                Err(Errno::AGAIN | Errno::OPNOTSUPP)
                    if matches!(pending.attempt, Attempt::PollReady(_)) =>
                {
                    Ok(super::Ready::from(filter_events(seen, flags).bits()))
                }
                // Not ready after all (another reader won the race): wait
                // again.
                Err(Errno::AGAIN) => match self.arm(pending, cookie) {
                    Ok(()) => return,
                    Err(errno) => Err(errno.into()),
                },
                Ok(transferred) => Ok(transferred),
                // FreeBSD may consume the message before failing to
                // install its descriptors; macOS is unverified.
                Err(errno @ (Errno::MFILE | Errno::NFILE))
                    if cfg!(any(target_os = "freebsd", target_vendor = "apple"))
                        && cookie.kind() == Some(SyscallOpKind::RecvHandles) =>
                {
                    moved = Moved::Unknown;
                    Err(errno.into())
                }
                Err(errno) => Err(errno.into()),
            }
        };
        // The other filter of a poll of both directions is still registered.
        if let Some(pending) = self.take_pending(cookie)
            && matches!(pending.attempt, Attempt::PollReady(_))
        {
            self.disarm(&pending);
        }
        out.push_back(Event { moved, ..Event::readiness(cookie, result) });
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
        if let Some(pending) = self.take_pending(cookie) {
            self.disarm(&pending);
        }
        self.ready.push_back(Event::new(cookie, result));
    }

    fn on_timer(&mut self, index: usize, out: &mut VecDeque<Event>) {
        if let Some((cookie, ())) = self.timers.remove_slot(index) {
            out.push_back(Event::new(cookie, Ok(0)));
        }
    }

    /// Starts a vnode watch on a duplicate of `target`. A socket or pipe
    /// has no vnode: the kernel refuses it with `EINVAL`, which rejects
    /// the watch rather than declining it, as no other driver can take it.
    fn start_wait_child(
        &mut self,
        cookie: CompletionCookie,
        pid: u32,
        mode: crate::process::WaitMode,
    ) -> Start {
        let Some(rpid) = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        let filter =
            EventFilter::Proc { pid: rpid, flags: rustix::event::kqueue::ProcessEvents::EXIT };
        if self.proc_waits.insert(cookie, (pid, mode)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        match self.register(filter, cookie) {
            Ok(()) => Start::Accepted,
            Err(Errno::SRCH) => {
                // The child ended before the registration.
                self.proc_waits.remove(cookie);
                match super::unix::wait_ended_pid(pid, mode) {
                    Ok(Some(status)) => {
                        self.ready.push_back(Event::new(cookie, Ok(status.encode())));
                        Start::Accepted
                    }
                    Ok(None) => Start::Rejected(Errno::SRCH.into()),
                    Err(err) => Start::Rejected(err),
                }
            }
            Err(errno) => {
                self.proc_waits.remove(cookie);
                Start::Rejected(errno.into())
            }
        }
    }

    fn on_proc(
        &mut self,
        index: usize,
        event: &rustix::event::kqueue::Event,
        out: &mut VecDeque<Event>,
    ) {
        let Some((cookie, (pid, mode))) = self.proc_waits.remove_slot(index) else {
            return;
        };
        let result = match super::unix::wait_ended_pid(pid, mode) {
            Ok(Some(status)) => Ok(status.encode()),
            Ok(None) => {
                let raw = i32::try_from(event.data()).unwrap_or(0);
                Ok(crate::process::ExitStatus::from_wait_status(raw).encode())
            }
            Err(err) => Err(err),
        };
        out.push_back(Event::new(cookie, result));
    }

    fn start_watch(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        events: VnodeEvents,
    ) -> Start {
        if !self.supports(SyscallOpKind::WatchVnode) {
            return Start::Declined;
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let watch = Watch { descriptor, events };
        let filter = watch.filter();
        if self.watches.insert(cookie, watch).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        match self.register(filter, cookie) {
            Ok(()) => Start::Accepted,
            Err(errno) => {
                self.watches.remove(cookie);
                Start::Rejected(errno.into())
            }
        }
    }

    /// Ends the watch in slot `index` with the events reported on `fd`:
    /// the requested ones, plus a revocation, which ends any watch. The
    /// kernel also reports events that came with a requested one.
    fn on_vnode(&mut self, index: usize, fd: i32, event: &KEvent, out: &mut VecDeque<Event>) {
        let Some((cookie, watch)) = self.watches.get_slot(index) else {
            return;
        };
        // A registration outlives its slot only until the slot's duplicate
        // is closed, but check that the event is the slot's own.
        if watch.descriptor.borrow().as_raw_fd() != fd {
            return;
        }
        let EventFilter::Vnode { flags, .. } = event.filter() else {
            return;
        };
        let wanted = watch.events.union(VnodeEvents::REVOKE);
        let mut seen = VnodeEvents::from_bits_truncate(flags.bits()).intersection(wanted);
        if event.flags().contains(EventFlags::EOF) {
            seen = seen.union(VnodeEvents::REVOKE);
        }
        let result = if event.flags().contains(EventFlags::ERROR) {
            Err(Errno::from_raw_os_error(i32::try_from(event.data()).unwrap_or(i32::MAX)).into())
        } else if seen.is_empty() {
            // Nothing this watch asked for: wait on.
            match self.register(watch.filter(), cookie) {
                Ok(()) => return,
                Err(errno) => Err(errno.into()),
            }
        } else {
            Ok(seen.bits())
        };
        self.watches.remove_slot(index);
        out.push_back(Event::new(cookie, result));
    }

    /// Whether this driver takes signal waits: everywhere but on Apple
    /// systems and OpenBSD, which lack `sigtimedwait`, where only the
    /// `SIGNAL_WAIT_MAY_BLOCK` opt-in (Q2) lets it.
    const fn waits_for_signals(&self) -> bool {
        !cfg!(any(target_vendor = "apple", target_os = "openbsd"))
            || self.quirks.contains(Quirks::SIGNAL_WAIT_MAY_BLOCK)
    }

    /// Starts a signal wait: watches its signals, then takes one already
    /// pending, which no event would report.
    fn start_signal_wait(
        &mut self,
        cookie: CompletionCookie,
        signals: SignalSet,
        out: RawBuf,
    ) -> Start {
        if !self.waits_for_signals() {
            return Start::Declined;
        }
        if self.waiters.insert(cookie, Waiter { signals, out }).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if let Err(error) = self.watch(signals) {
            self.waiters.remove(cookie);
            return Start::Rejected(error);
        }
        if let Some(event) = self.take(cookie, true) {
            self.ready.push_back(event);
        }
        Start::Accepted
    }

    /// Counts a wait for each of `signals`, registering a signal's event
    /// for its first. On an error nothing is counted or registered.
    fn watch(&mut self, signals: SignalSet) -> Result<(), Error> {
        let mut done = SignalSet::EMPTY;
        for signal in signals.iter() {
            if let Err(error) = self.watch_one(signal) {
                self.unwatch(done);
                return Err(error);
            }
            done = done.with_any(signal);
        }
        Ok(())
    }

    fn watch_one(&mut self, signal: AnySignal) -> Result<(), Error> {
        let signo = signal::number(signal)?;
        let kq = self.kq;
        let count = usize::try_from(signo)
            .ok()
            .and_then(|index| self.watched.get_mut(index))
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let more = count.checked_add(1).ok_or(Error::new(ErrorKind::Busy))?;
        if *count == 0 {
            apply(kq, &[signal_event(signo, EventFlags::ADD | EventFlags::CLEAR)])?;
        }
        *count = more;
        Ok(())
    }

    /// Ends a wait for each of `signals`, deleting a signal's event after
    /// its last.
    fn unwatch(&mut self, signals: SignalSet) {
        let kq = self.kq;
        for signal in signals.iter() {
            let Ok(signo) = signal::number(signal) else {
                continue;
            };
            let Some(count) =
                usize::try_from(signo).ok().and_then(|index| self.watched.get_mut(index))
            else {
                continue;
            };
            *count = count.saturating_sub(1);
            if *count == 0 {
                // Fails only if the registration is already gone.
                apply(kq, &[signal_event(signo, EventFlags::DELETE)]).ok();
            }
        }
    }

    /// Ends the wait `cookie` with a signal of its set, if one is pending
    /// for this thread or, with `process`, for the process.
    fn take(&mut self, cookie: CompletionCookie, process: bool) -> Option<Event> {
        let waiter = self.waiters.get(cookie)?;
        let taken = match signal::take(waiter.signals) {
            Ok(None) if process => signal::take_from_process(waiter.signals),
            taken => taken,
        };
        let result = match taken {
            Ok(None) => return None,
            Ok(Some(Taken(info))) => Ok(write_record(waiter.out, info)),
            Err(error) => Err(error),
        };
        let waiter = self.waiters.remove(cookie)?;
        self.unwatch(waiter.signals);
        Some(Event::new(cookie, result))
    }

    /// Lets waits take a pending signal. A kqueue signal event limits
    /// the check to its reported set. Apple also checks all active waits.
    fn on_signals(&mut self, woken: Option<SignalSet>, out: &mut VecDeque<Event>) {
        for index in 0..self.waiters.capacity() {
            let Some((cookie, waiter)) = self.waiters.get_slot(index) else {
                continue;
            };
            if woken.is_some_and(|woken| !waiter.signals.intersects(woken)) {
                continue;
            }
            if let Some(event) = self.take(cookie, woken.is_some()) {
                out.push_back(event);
            }
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        if cfg!(target_vendor = "apple") { Backend::DarwinKqueue } else { Backend::BsdKqueue }
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        if matches!(
            kind,
            SyscallOpKind::AcceptMultishot
                | SyscallOpKind::RecvMultishot
                | SyscallOpKind::ReadMultishot
        ) {
            return false;
        }
        // Older Apple deployment ABIs cannot suppress SIGPIPE on a send.
        if matches!(kind, SyscallOpKind::Send | SyscallOpKind::SendMsg | SyscallOpKind::SendHandles)
            && cfg!(all(target_vendor = "apple", not(darwin_msg_nosignal)))
        {
            return false;
        }
        if matches!(kind, SyscallOpKind::SendMsg | SyscallOpKind::RecvMsg)
            && !cfg!(any(target_os = "macos", bsd_dstaddr))
        {
            return false;
        }
        if kind == SyscallOpKind::SendHandles
            && !cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal))
        {
            return false;
        }
        // macOS receives behind the engine's Q13 gate.
        if kind == SyscallOpKind::RecvHandles {
            return cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal));
        }
        // The BSD table counts signal waits native, but OpenBSD has no
        // `sigtimedwait`; the driver decides.
        if kind == SyscallOpKind::SignalWait {
            return self.waits_for_signals();
        }
        coverage::native(self.backend(), Os::CURRENT).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if let Request::Timeout { duration } = *request {
            return self.start_timer(cookie, duration);
        }
        if let Request::SignalWait { signals, out } = *request {
            return self.start_signal_wait(cookie, signals, out);
        }
        if let Request::WatchVnode { target, events } = *request {
            return self.start_watch(cookie, target, events);
        }
        if let Request::WaitChild { pid, mode, .. } = *request {
            return self.start_wait_child(cookie, pid, mode);
        }
        // `supports` keeps `Send` away where it could raise `SIGPIPE`.
        if !self.supports(request.kind()) {
            return Start::Declined;
        }
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        // No filter reports priority data on every kqueue system.
        if attempt.interest().contains(PollInterest::PRI) {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let tried = self.lines.try_first(&target, &attempt);
        if let Tried::Ended(result) = tried {
            self.ready.push_back(Event::readiness(cookie, result.map_err(Error::from)));
            return Start::Accepted;
        }
        let limit = if pending::is_socket(&target) {
            Ok(Some(usize::MAX))
        } else {
            transfer_limit(target.descriptor, attempt.interest())
        };
        let max_transfer = match limit {
            Ok(Some(limit)) => limit,
            Ok(None) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        };
        let entered = if matches!(tried, Tried::NotReady) {
            let fd = target.descriptor.as_raw_fd();
            let watch = |file, _, sides| {
                apply(self.kq, &[watch_event(file, fd, sides, EventFlags::ADD | EventFlags::CLEAR)])
            };
            self.lines.enter_watched(&target, attempt.interest(), cookie, watch)
        } else {
            self.lines.enter_apart(&target, attempt.interest())
        };
        let (descriptor, place) = match entered {
            Ok(entered) => entered,
            Err(error) => return Start::Rejected(error),
        };
        // On the descriptor the pending operation keeps, which its hold
        // is released through; the mode is the same open file's.
        let hold = match pending::check(&target, descriptor.borrow(), &attempt, self.modes) {
            Ok(Readiness::Ready(hold)) => hold,
            Ok(Readiness::Forbidden) => {
                self.lines.leave(&place);
                self.ready.push_back(Event::new(cookie, Err(Errno::BADF.into())));
                return Start::Accepted;
            }
            Err(error) => {
                self.lines.leave(&place);
                return Start::Rejected(error);
            }
        };
        let pending = Pending { descriptor, place, attempt, max_transfer, hold };
        let writes = attempt.interest().contains(PollInterest::OUT);
        let armed = self.arm(&pending, cookie);
        if let Err(pending) = self.pending.insert(cookie, pending) {
            self.lines.leave(&pending.place);
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        match armed {
            Ok(()) if let Request::Connect { address, .. } = *request => {
                self.connect(cookie, &address);
                Start::Accepted
            }
            Ok(()) => Start::Accepted,
            Err(errno) => {
                let pending = self.take_pending(cookie);
                // FreeBSD and NetBSD refuse a write filter on a pipe whose
                // reader is gone; `poll` reports it.
                if matches!(attempt, Attempt::PollReady(_))
                    && let Some(Ok(ready)) = pending.map(|pending| pending.attempt(0))
                {
                    self.ready.push_back(Event::readiness(cookie, Ok(ready)));
                    return Start::Accepted;
                }
                match errno {
                    Errno::INVAL | Errno::NODEV => Start::Declined,
                    // NetBSD's `pipe_kqfilter` refuses a write filter on a
                    // pipe whose reader is gone with `EBADF`; the descriptor
                    // was just duplicated, so this is the broken pipe.
                    Errno::BADF if cfg!(target_os = "netbsd") && writes => {
                        Start::Rejected(Errno::PIPE.into())
                    }
                    errno => Start::Rejected(errno.into()),
                }
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(pending) = self.take_pending(cookie) {
            self.disarm(&pending);
            self.ready.push_back(Event::canceled(cookie));
        } else if self.timers.remove(cookie).is_some() {
            self.deregister(EventFilter::Timer { ident: timer_ident(cookie), timer: None });
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some(waiter) = self.waiters.remove(cookie) {
            self.unwatch(waiter.signals);
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some(watch) = self.watches.remove(cookie) {
            self.deregister(watch.filter());
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some((pid, _)) = self.proc_waits.remove(cookie) {
            if let Some(rpid) = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw) {
                self.deregister(EventFilter::Proc {
                    pid: rpid,
                    flags: rustix::event::kqueue::ProcessEvents::EXIT,
                });
            }
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        Ok(())
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "rustix's `EventFilter` is foreign and non-exhaustive"
    )]
    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        let check_pending = self.check_pending_signals();
        let timeout = if wait == Wait::No || !out.is_empty() {
            Some(Duration::ZERO)
        } else {
            // pthread_kill makes a signal pending without waking kqueue on Apple.
            check_pending.then_some(Duration::from_millis(10))
        };
        // On the stack, so the handlers can borrow the driver mutably.
        let mut buffer = [const { core::mem::MaybeUninit::<KEvent>::uninit() }; EVENTS];
        // SAFETY: as in `apply`.
        let events: &[KEvent] = match unsafe { kevent(self.kq, &[], &mut buffer, timeout) } {
            Ok((events, _)) => events,
            Err(Errno::INTR) => &[],
            Err(errno) => return Err(errno.into()),
        };
        let mut woken = SignalSet::EMPTY;
        let range = signal::Realtime::current();
        for event in events {
            let index = event.udata().addr();
            #[cfg(posix_aio)]
            if index == super::posix_aio::WATCH {
                self.aio_ready = true;
                continue;
            }
            match event.filter() {
                EventFilter::Timer { .. } => self.on_timer(index, out),
                EventFilter::Read(fd) if index >= FILE => {
                    self.on_change(Sides::READ, event, fd, out);
                }
                EventFilter::Write(fd) if index >= FILE => {
                    self.on_change(Sides::WRITE, event, fd, out);
                }
                EventFilter::Read(_) => {
                    self.on_ready(index, PollEvents::IN, event.flags(), event.data(), out);
                }
                EventFilter::Write(_) => {
                    self.on_ready(index, PollEvents::OUT, event.flags(), event.data(), out);
                }
                EventFilter::Vnode { vnode, .. } => self.on_vnode(index, vnode, event, out),
                EventFilter::Proc { .. } => self.on_proc(index, event, out),
                EventFilter::Signal { signal, .. } => {
                    woken = range.signal(signal.as_raw()).map_or(woken, |it| woken.with_any(it));
                }
                // The wakeup, or filters this driver never registers.
                _ => {}
            }
        }
        if !woken.is_empty() {
            self.on_signals(Some(woken), out);
        }
        if check_pending {
            self.on_signals(None, out);
        }
        Ok(())
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/kqueue/sys/kqueue.rs"]
mod tests;
