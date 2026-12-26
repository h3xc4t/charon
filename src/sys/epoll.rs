//! Linux `epoll` readiness driver, also usable behind io_uring.
//!
//! A reactor adapted to the completion contract. Reads and writes on
//! pollable descriptors (pipes, sockets, terminals) wait for readiness with
//! a one-shot registration and then transfer with `RWF_NOWAIT`, so the
//! engine thread never blocks; a transfer that would block re-arms the
//! registration. Accepts wait for a readable listener, and connects start
//! at once and wait for a writable socket. Regular files cannot be polled (`epoll_ctl` refuses them
//! with `EPERM`), so they are declined and go to the blocking pool.
//!
//! A splice or tee is tried at once with `SPLICE_F_NONBLOCK`, then waits
//! for one end at a time. The flag covers pipes only: a socket end must
//! itself be non-blocking, and any other end is declined, since a file's
//! side of a splice can wait for its disk.
//!
//! An operation on a registered socket is tried first if nothing waits before
//! it. It then waits for a change that one edge-triggered registration of the
//! engine's descriptor reports, which lasts until the descriptor leaves the
//! engine. Every other operation holds its own duplicate of the descriptor,
//! and deregisters it before closing it: epoll keys registrations by open file
//! description, so closing a duplicate alone would leave a stale entry.

use alloc::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::event::Timespec;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::io::Errno;
use rustix::pipe::SpliceFlags;
use rustix::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, timerfd_create, timerfd_settime,
};

use super::pending::{self, Lines, Place, Sides, Tried};
use super::unix::{PipeMove, Readiness};
use super::{
    Attempt, Direction, Driver as DriverTrait, Event, HeldDescriptor, Medium, Request, Start,
    Target, Wait,
};
use arbitrary_int::u24;

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::op::{PollInterest, SyscallOpKind};
use crate::slots::BySlot;
use crate::timers::Timers;

/// Tag of the registrations of registered descriptors, whose place is the slot.
const FILE: u8 = 4;
/// Tag of the eventfd registration.
const WAKE: u8 = 1;
const TIMER: u8 = 2;
const INOTIFY: u8 = 3;

/// Most events taken from the kernel per wait: the length of the array on
/// `poll`'s stack the kernel fills, so no buffer is allocated or kept.
const EVENTS: usize = 64;

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
struct Pending<'env> {
    descriptor: HeldDescriptor,
    place: Place,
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

/// A splice or tee waiting for one of its ends.
#[derive(Debug)]
struct Moving<'env> {
    pipes: PipeMove,
    /// The end registered with epoll.
    armed: Direction,
    /// The socket end and its share, as for [`Pending::hold`].
    hold: Option<(Direction, super::unix::Hold<'env>)>,
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        if let Some((socket, hold)) = self.hold.take() {
            // As for `Pending`.
            hold.release(self.pipes.end(socket)).ok();
        }
    }
}

impl Moving<'_> {
    /// Tries the move, and registers the end it lacks if it would wait.
    fn step(&mut self, epoll: &OwnedFd, cookie: CompletionCookie) -> Option<Result<u32, Error>> {
        match self.pipes.attempt(SpliceFlags::NONBLOCK) {
            Err(Errno::AGAIN) => {}
            result => return Some(result.map_err(Error::from)),
        }
        let now = Timespec { tv_sec: 0, tv_nsec: 0 };
        self.armed = match self.pipes.ready(Direction::Read, Some(&now)) {
            Ok(true) => Direction::Write,
            Ok(false) => Direction::Read,
            Err(errno) => return Some(Err(errno.into())),
        };
        let data = EventData::new_u64(cookie.raw_value());
        let interest = match self.armed {
            Direction::Read => PollInterest::IN,
            Direction::Write => PollInterest::OUT,
        };
        epoll::add(epoll, self.pipes.end(self.armed), data, one_shot(interest))
            .err()
            .map(|errno| Err(errno.into()))
    }

    fn disarm(&self, epoll: &OwnedFd) {
        epoll::delete(epoll, self.pipes.end(self.armed)).ok();
    }
}

/// Has epoll report each change of a registered descriptor in the directions
/// `watched` and `more`, until it leaves the engine.
fn watch(
    epoll: &OwnedFd,
    target: &Target<'_>,
    file: u32,
    watched: Sides,
    more: Sides,
) -> Result<(), Errno> {
    let sides = watched.union(more);
    let mut flags = EventFlags::ET | EventFlags::RDHUP;
    flags.set(EventFlags::IN, sides.contains(Sides::READ));
    flags.set(EventFlags::OUT, sides.contains(Sides::WRITE));
    let slot = u24::try_new(file).map_err(|_| Errno::OVERFLOW)?;
    let cookie = CompletionCookie::internal(FILE).with_slot(slot);
    let data = EventData::new_u64(cookie.raw_value());
    if watched.is_empty() {
        epoll::add(epoll, target.descriptor, data, flags)
    } else {
        epoll::modify(epoll, target.descriptor, data, flags)
    }
}

fn one_shot(interest: PollInterest) -> EventFlags {
    // The kernel gives `EPOLL*` the values of `POLL*`.
    EventFlags::from_bits_truncate(interest.bits()) | EventFlags::ONESHOT
}

const _: () = {
    assert!(EventFlags::IN.bits() == PollInterest::IN.bits());
    assert!(EventFlags::PRI.bits() == PollInterest::PRI.bits());
    assert!(EventFlags::OUT.bits() == PollInterest::OUT.bits());
};

impl Pending<'_> {
    fn flags(&self) -> EventFlags {
        one_shot(self.attempt.interest())
    }

    fn attempt(&self) -> Result<super::Ready, Errno> {
        super::unix::attempt_ready(&self.attempt, self.descriptor.borrow(), None)
    }
}

/// The epoll driver.
pub(crate) struct Driver<'env> {
    epoll: OwnedFd,
    eventfd: BorrowedFd<'env>,
    timerfd: Option<OwnedFd>,
    timer_armed: bool,
    /// Readiness transfers, by engine slot.
    pending: BySlot<Pending<'env>>,
    /// What of it waits on each registered descriptor.
    lines: Lines,
    /// Child-process pidfd waits, by engine slot.
    child_waits: BySlot<(OwnedFd, crate::process::WaitMode)>,
    /// Splices and tees, by engine slot.
    moves: BySlot<Moving<'env>>,
    timers: Timers,
    inotify: Option<super::inotify::Inotify>,
    capacity: usize,
    /// Results known without asking the kernel (cancellations).
    ready: VecDeque<Event>,
    /// The process's table of sockets charon made non-blocking.
    modes: &'env super::modes::Lock,
    #[cfg(test)]
    pub(crate) declined: coverage::KindSet,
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
        files: u32,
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
            timerfd: None,
            timer_armed: false,
            pending: BySlot::new(capacity)?,
            lines: Lines::new(files)?,
            child_waits: BySlot::new(capacity)?,
            moves: BySlot::new(capacity)?,
            timers: Timers::new(capacity)?,
            inotify: None,
            capacity,
            ready: crate::fallible::deque(capacity)?,
            modes,
            #[cfg(test)]
            declined: coverage::KindSet::EMPTY,
        })
    }

    pub(crate) fn new_secondary(
        eventfd: BorrowedFd<'env>,
        capacity: usize,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Error> {
        // The primary runs the usual operations on registered descriptors,
        // which can leave the engine while one waits here.
        let mut driver = Self::new(eventfd, capacity, 0, modes)?;
        let timerfd = timerfd_create(
            TimerfdClockId::Monotonic,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
        )?;
        epoll::add(
            &driver.epoll,
            &timerfd,
            EventData::new_u64(CompletionCookie::internal(TIMER).raw_value()),
            EventFlags::IN,
        )?;
        driver.timerfd = Some(timerfd);
        Ok(driver)
    }

    /// A secondary timer must make the epoll fd readable even when no
    /// I/O completes. A zero `it_value` disarms timerfd, so use one ns for
    /// a deadline that became due between expire and rearm.
    fn arm_timer(&mut self) -> Result<(), Error> {
        let Some(fd) = &self.timerfd else {
            return Ok(());
        };
        let delay = self.timers.next_timeout().map_or(core::time::Duration::ZERO, |delay| {
            delay.clamp(
                core::time::Duration::from_nanos(1),
                core::time::Duration::from_nanos(i64::MAX.unsigned_abs()),
            )
        });
        if delay.is_zero() && !self.timer_armed {
            return Ok(());
        }
        let spec = Itimerspec {
            it_interval: Timespec { tv_sec: 0, tv_nsec: 0 },
            it_value: Timespec {
                tv_sec: i64::try_from(delay.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(delay.subsec_nanos()),
            },
        };
        timerfd_settime(fd, TimerfdTimerFlags::empty(), &spec)?;
        self.timer_armed = !delay.is_zero();
        Ok(())
    }

    /// Whether a poll would report nothing and leave nothing readable
    /// behind. An inotify descriptor may hold events of ended watches, which
    /// only a poll takes.
    pub(super) fn is_idle(&self) -> bool {
        self.pending.is_empty()
            && self.child_waits.is_empty()
            && self.moves.is_empty()
            && self.timers.is_empty()
            && !self.timer_armed
            && self.inotify.is_none()
            && self.ready.is_empty()
    }

    fn ensure_inotify(&mut self) -> Result<&mut super::inotify::Inotify, Error> {
        if self.inotify.is_none() {
            let created = super::inotify::Inotify::new(self.capacity)?;
            epoll::add(
                &self.epoll,
                created.fd(),
                EventData::new_u64(CompletionCookie::internal(INOTIFY).raw_value()),
                EventFlags::IN,
            )?;
            self.inotify = Some(created);
        }
        self.inotify.as_mut().ok_or_else(|| Error::new(ErrorKind::Unsupported))
    }

    fn drain_wake(&self) {
        let mut count = [0_u8; 8];
        while rustix::io::read(self.eventfd, &mut count).is_ok() {}
    }

    /// Ends a pending transfer: deregister, then close the duplicate.
    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
        self.end(&pending);
        Some(pending)
    }

    fn end(&mut self, pending: &Pending<'_>) {
        if !pending.place.is_watched() {
            // Failure means the registration is already gone; either way the
            // duplicate is closed next, with no entry left behind.
            epoll::delete(&self.epoll, pending.descriptor.borrow()).ok();
        }
        self.lines.leave(&pending.place);
    }

    /// Tries the operations that wait for what epoll reports of a registered
    /// descriptor. One that finds the socket not ready after all waits on:
    /// the next change is reported again.
    fn on_change(&mut self, file: u32, flags: EventFlags, out: &mut VecDeque<Event>) {
        let failed = EventFlags::HUP | EventFlags::ERR;
        let reading = flags.intersects(EventFlags::IN | EventFlags::RDHUP | failed);
        let writing = flags.intersects(EventFlags::OUT | failed);
        for (side, is_ready) in [(Sides::READ, reading), (Sides::WRITE, writing)] {
            if is_ready && let Some(cookie) = self.lines.first(file, side) {
                self.on_ready(cookie, out);
            }
        }
    }

    /// Ends the watch of a descriptor that leaves the engine. A duplicate of
    /// it would keep the registration in the kernel.
    pub(super) fn forget(&mut self, file: u32, descriptor: BorrowedFd<'_>) {
        if !self.lines.unwatch(file, Sides::all()).is_empty() {
            epoll::delete(&self.epoll, descriptor).ok();
        }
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

    /// Starts a splice or tee between two pipes, or a pipe and a
    /// non-blocking socket.
    fn start_move(&mut self, cookie: CompletionCookie, pipes: PipeMove) -> Result<Start, Error> {
        let medium = |end| super::unix::medium(pipes.end(end));
        let socket = match (medium(Direction::Read)?, medium(Direction::Write)?) {
            (Medium::Pipe, Medium::Pipe) => None,
            (Medium::Socket, Medium::Pipe) => Some(Direction::Read),
            (Medium::Pipe, Medium::Socket) => Some(Direction::Write),
            _ => return Ok(Start::Declined),
        };
        let hold = match socket {
            Some(end) if !super::unix::is_nonblocking(pipes.end(end))? => {
                return Ok(Start::Declined);
            }
            Some(end) => {
                super::unix::hold_nonblocking(pipes.end(end), self.modes)?.map(|hold| (end, hold))
            }
            None => None,
        };
        let mut moving = Moving { pipes, armed: Direction::Read, hold };
        if let Some(result) = moving.step(&self.epoll, cookie) {
            self.ready.push_back(Event::new(cookie, result));
        } else if let Err(moving) = self.moves.insert(cookie, moving) {
            // The engine never reuses a live slot; undo and refuse.
            moving.disarm(&self.epoll);
            return Err(Error::new(ErrorKind::Busy));
        }
        Ok(Start::Accepted)
    }

    fn start_wait_child(
        &mut self,
        cookie: CompletionCookie,
        pidfd: BorrowedFd<'_>,
        mode: crate::process::WaitMode,
    ) -> Start {
        let dup = match pidfd.try_clone_to_owned() {
            Ok(fd) => fd,
            Err(err) => return Start::Rejected(err.into()),
        };
        let registered = epoll::add(
            &self.epoll,
            &dup,
            EventData::new_u64(cookie.raw_value()),
            EventFlags::IN | EventFlags::ONESHOT,
        );
        match registered {
            Ok(()) => match self.child_waits.insert(cookie, (dup, mode)) {
                Ok(()) => Start::Accepted,
                Err((dup, _)) => {
                    epoll::delete(&self.epoll, &dup).ok();
                    Start::Rejected(Error::new(ErrorKind::Busy))
                }
            },
            Err(errno) => Start::Rejected(errno.into()),
        }
    }

    fn on_ready(&mut self, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        if let Some(moving) = self.moves.get_mut(cookie) {
            moving.disarm(&self.epoll);
            if let Some(result) = moving.step(&self.epoll, cookie) {
                self.moves.remove(cookie);
                out.push_back(Event::new(cookie, result));
            }
            return;
        }
        if let Some((pidfd, mode)) = self.child_waits.remove(cookie) {
            epoll::delete(&self.epoll, &pidfd).ok();
            let result = super::unix::waitid_pidfd(pidfd.as_fd(), mode)
                .map(crate::process::ExitStatus::encode);
            out.push_back(Event::new(cookie, result));
            return;
        }
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match pending.attempt() {
            Err(Errno::AGAIN) if pending.place.is_watched() => return,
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
        if matches!(
            kind,
            SyscallOpKind::AcceptMultishot
                | SyscallOpKind::RecvMultishot
                | SyscallOpKind::ReadMultishot
        ) {
            return false;
        }
        coverage::native(Backend::LinuxEpoll, Os::Linux).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        #[cfg(test)]
        if self.declined.contains(request.kind()) {
            return Start::Declined;
        }
        if let Request::Timeout { duration } = *request {
            return if self.timers.add(cookie, duration) {
                Start::Accepted
            } else {
                Start::Rejected(Error::new(ErrorKind::Busy))
            };
        }
        if let Request::WatchVnode { target, events } = *request {
            return match self.ensure_inotify() {
                Ok(inotify) => inotify.start(cookie, target, events),
                Err(err) => Start::Rejected(err),
            };
        }
        if let Request::WaitChild { pidfd, mode, .. } = *request {
            return self.start_wait_child(cookie, pidfd, mode);
        }
        match PipeMove::of(request, Target::duplicate) {
            Ok(Some(pipes)) => {
                return self.start_move(cookie, pipes).unwrap_or_else(Start::Rejected);
            }
            Ok(None) => {}
            Err(error) => return Start::Rejected(error),
        }
        let Some((target, attempt)) = request.readiness() else {
            return Start::Declined;
        };
        let interest = attempt.interest();
        let entered = match self.lines.try_first(&target, &attempt) {
            Tried::Ended(result) => {
                self.ready.push_back(Event::readiness(cookie, result.map_err(Error::from)));
                return Start::Accepted;
            }
            Tried::NotReady => {
                let watch = |file, watched, more| watch(&self.epoll, &target, file, watched, more);
                self.lines.enter_watched(&target, interest, cookie, watch)
            }
            Tried::No => self.lines.enter_apart(&target, interest),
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
        let pending = Pending { descriptor, place, attempt, hold };
        let registered = if pending.place.is_watched() {
            Ok(())
        } else {
            let data = EventData::new_u64(cookie.raw_value());
            epoll::add(&self.epoll, pending.descriptor.borrow(), data, pending.flags())
        };
        match registered {
            Ok(()) => match self.pending.insert(cookie, pending) {
                Ok(()) if let Request::Connect { address, .. } = *request => {
                    self.connect(cookie, &address);
                    Start::Accepted
                }
                Ok(()) => Start::Accepted,
                Err(pending) => {
                    // The engine never reuses a live slot; undo and refuse.
                    self.end(&pending);
                    Start::Rejected(Error::new(ErrorKind::Busy))
                }
            },
            // A character device without poll support is always ready, as
            // `poll` and io_uring report it, but never for priority data.
            Err(Errno::PERM) if matches!(pending.attempt, Attempt::PollReady(_)) => {
                self.lines.leave(&pending.place);
                match pending.attempt() {
                    Err(Errno::AGAIN) => Start::Rejected(Errno::INVAL.into()),
                    result => {
                        let event = Event::readiness(cookie, result.map_err(Error::from));
                        self.ready.push_back(event);
                        Start::Accepted
                    }
                }
            }
            Err(errno) => {
                self.lines.leave(&pending.place);
                if errno == Errno::PERM {
                    // Not pollable (a regular file): someone else's job.
                    return Start::Declined;
                }
                Start::Rejected(errno.into())
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(event) = self.inotify.as_mut().and_then(|i| i.cancel(cookie)) {
            self.ready.push_back(event);
            return;
        }
        if let Some((pidfd, _)) = self.child_waits.remove(cookie) {
            epoll::delete(&self.epoll, &pidfd).ok();
            self.ready.push_back(Event::canceled(cookie));
            return;
        }
        if let Some(moving) = self.moves.remove(cookie) {
            moving.disarm(&self.epoll);
            self.ready.push_back(Event::canceled(cookie));
            return;
        }
        // A readiness transfer that has not happened yet, or a timer that
        // has not fired, can be stopped without side effects.
        if self.finish(cookie).is_some() || self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        Ok(())
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        let timeout = if wait == Wait::Yes && out.is_empty() && self.timerfd.is_none() {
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
            if !cookie.is_internal() {
                self.on_ready(cookie, out);
            } else if cookie.kind_index() == FILE {
                self.on_change(cookie.slot().value(), event.flags, out);
            } else if cookie.kind_index() == INOTIFY
                && let Some(inotify) = &mut self.inotify
            {
                inotify.drain(out);
            } else if cookie.kind_index() == TIMER
                && let Some(fd) = &self.timerfd
            {
                rustix::io::read(fd, &mut [0_u8; 8]).ok();
            } else if self.timerfd.is_none() {
                // With a ring, the ring owns the shared eventfd reset.
                self.drain_wake();
            }
        }
        self.timers.expire(out);
        self.arm_timer()
    }
}
