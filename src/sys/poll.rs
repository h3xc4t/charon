//! The `poll(2)` driver, the portable primary where the system's own one is
//! unavailable or not wanted.
//!
//! The kernel keeps no state between waits: each wait hands it every waiting
//! descriptor, so it costs time in proportion to the engine's capacity.
//! The wakeup is the platform's own notifier (an eventfd, a kqueue or an event
//! port), which polls readable once triggered. Timers are the deadline queue
//! that bounds the wait, to the next millisecond.
//!
//! On illumos and Solaris the same driver can wait on a
//! [`/dev/poll`](super::devpoll) set, as the backend `SolarisDevPoll`.
#![allow(unsafe_code, reason = "poll takes an array that outlives the borrowed descriptors")]

use alloc::collections::VecDeque;
use core::time::Duration;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::io::Errno;

use super::pending::{Lines, Pending, Refusal, Tried};
use super::{Driver as DriverTrait, Event, Request, Start, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::op::{PollInterest, SyscallOpKind};
use crate::slots::BySlot;
use crate::timers::Timers;

/// The operating system, for its row in the coverage tables.
const OS: Os = core::cfg_select! {
    target_os = "linux" => { Os::Linux }
    target_vendor = "apple" => { Os::Apple }
    event_ports => { Os::Solaris }
    _ => { Os::Bsd }
};

pub(crate) struct Driver<'env> {
    notifier: BorrowedFd<'env>,
    pending: BySlot<Pending<'env>>,
    /// What of it waits on each registered descriptor.
    lines: Lines,
    /// The array of one wait: the notifier, then the waiting descriptors.
    /// Sized at startup.
    polled: Vec<libc::pollfd>,
    /// The operation of each entry after the first; after a wait, those
    /// whose descriptors are ready.
    cookies: Vec<CompletionCookie>,
    /// The set to wait on in place of `polled`.
    #[cfg(event_ports)]
    devpoll: Option<super::devpoll::Set>,
    timers: Timers,
    /// Results known without asking the kernel (cancellations, refusals).
    ready: VecDeque<Event>,
    /// The process's table of sockets charon made non-blocking.
    modes: &'env super::modes::Lock,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("poll::Driver")
            .field("notifier", &self.notifier)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

/// The entry that waits for `interest` on `fd`.
fn entry(fd: BorrowedFd<'_>, interest: PollInterest) -> libc::pollfd {
    libc::pollfd { fd: fd.as_raw_fd(), events: events(interest), revents: 0 }
}

/// The events that show priority data, as `unix::PRIORITY`.
const PRIORITY: libc::c_short = core::cfg_select! {
    event_ports => { libc::POLLPRI | libc::POLLRDBAND }
    _ => { libc::POLLPRI }
};

/// `interest` as an entry's events.
pub(super) const fn events(interest: PollInterest) -> libc::c_short {
    let read = if interest.contains(PollInterest::IN) { libc::POLLIN } else { 0 };
    let priority = if interest.contains(PollInterest::PRI) { PRIORITY } else { 0 };
    let write = if interest.contains(PollInterest::OUT) { libc::POLLOUT } else { 0 };
    read | priority | write
}

/// `timeout` in milliseconds, -1 for none. Rounded up, so that a timer has
/// expired when its wait ends. A wait cut short at the longest one the call
/// takes is repeated.
fn millis(timeout: Option<Duration>) -> libc::c_int {
    timeout.map_or(-1, |timeout| {
        libc::c_int::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX)
    })
}

/// Waits until an entry is ready or `timeout` has passed; `None` waits
/// without bound. A signal ends the wait with nothing ready.
fn wait(polled: &mut [libc::pollfd], timeout: Option<Duration>) -> Result<(), Errno> {
    let count = libc::nfds_t::try_from(polled.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: `polled` is writable for `count` entries, whose descriptors are
    // open: the pending operations and the engine own them.
    if unsafe { libc::poll(polled.as_mut_ptr(), count, millis(timeout)) } >= 0 {
        return Ok(());
    }
    match Errno::from_io_error(&std::io::Error::last_os_error()) {
        Some(Errno::INTR) => {
            // The entries keep what they said before the call.
            for entry in polled {
                entry.revents = 0;
            }
            Ok(())
        }
        Some(errno) => Err(errno),
        None => Err(Errno::IO),
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(
        notifier: BorrowedFd<'env>,
        capacity: usize,
        files: u32,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Error> {
        let entries = capacity.checked_add(1).ok_or(Error::new(ErrorKind::InvalidInput))?;
        Ok(Self {
            notifier,
            pending: BySlot::new(capacity)?,
            lines: Lines::new(files)?,
            polled: crate::fallible::vec(entries)?,
            cookies: crate::fallible::vec(capacity)?,
            #[cfg(event_ports)]
            devpoll: None,
            timers: Timers::new(capacity)?,
            ready: crate::fallible::deque(capacity)?,
            modes,
        })
    }

    /// The same driver, waiting on a `/dev/poll` set.
    #[cfg(event_ports)]
    pub(crate) fn with_devpoll(
        notifier: BorrowedFd<'env>,
        capacity: usize,
        files: u32,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Error> {
        let devpoll = Some(super::devpoll::Set::new(notifier, capacity)?);
        Ok(Self { devpoll, ..Self::new(notifier, capacity, files, modes)? })
    }

    /// Takes a waiting operation out, and its descriptor out of the set that
    /// waits for it.
    fn take(&mut self, cookie: CompletionCookie) -> Option<Pending<'env>> {
        let pending = self.pending.remove(cookie)?;
        self.lines.leave(&pending.place);
        #[cfg(event_ports)]
        if let Some(set) = &mut self.devpoll {
            set.remove(pending.descriptor.borrow());
        }
        Some(pending)
    }

    /// Waits, and leaves in `cookies` the operations whose descriptors are
    /// ready. Returns whether the notifier is.
    fn wait(&mut self, timeout: Option<Duration>) -> Result<bool, Errno> {
        self.cookies.clear();
        #[cfg(event_ports)]
        if let Some(set) = &self.devpoll {
            return set.wait(millis(timeout), &mut self.cookies);
        }
        self.polled.clear();
        self.polled.push(entry(self.notifier, PollInterest::IN));
        for (cookie, pending) in (0..self.pending.capacity())
            .filter_map(|i| self.pending.get_slot(i))
            .take(self.pending.len())
        {
            self.polled.push(entry(pending.descriptor.borrow(), pending.interest()));
            self.cookies.push(cookie);
        }
        wait(&mut self.polled, timeout)?;
        let mut ready = self.polled.iter().map(|entry| entry.revents != 0);
        let notified = ready.next() == Some(true);
        self.cookies.retain(|_| ready.next() == Some(true));
        Ok(notified)
    }

    /// Starts the connect of an accepted `Connect`. Its result is known at
    /// once unless the connect is in progress.
    fn connect(&mut self, cookie: CompletionCookie, address: &crate::net::SocketAddress<'_>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match super::unix::start_connect(pending.descriptor.borrow(), address) {
            Err(Errno::INPROGRESS) => return,
            Ok(()) => Ok(0),
            Err(errno) => Err(errno.into()),
        };
        self.take(cookie);
        self.ready.push_back(Event::new(cookie, result));
    }

    /// Runs the attempt of an operation whose descriptor `poll` reported.
    fn on_ready(&mut self, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        let result = match pending.attempt() {
            // Not ready after all: the next wait asks again.
            Err(Errno::AGAIN) => return,
            Ok(transferred) => Ok(transferred),
            Err(errno) => Err(errno.into()),
        };
        self.take(cookie);
        out.push_back(Event::readiness(cookie, result));
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        #[cfg(event_ports)]
        if self.devpoll.is_some() {
            return Backend::SolarisDevPoll;
        }
        Backend::PosixPoll
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        super::pending::takes(coverage::native(self.backend(), OS), kind)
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
        // Some devices cannot be polled, macOS terminals among them. Such an
        // entry would end every wait at once.
        let mut probe = [entry(pending.descriptor.borrow(), pending.interest())];
        if let Err(errno) = wait(&mut probe, Some(Duration::ZERO)) {
            return Start::Rejected(errno.into());
        }
        if probe.iter().any(|entry| entry.revents & libc::POLLNVAL != 0) {
            return Start::Declined;
        }
        #[cfg(event_ports)]
        if let Some(set) = &mut self.devpoll
            && let Err(error) = set.add(pending.descriptor.borrow(), pending.interest(), cookie)
        {
            return Start::Rejected(error);
        }
        match self.pending.insert(cookie, pending) {
            Ok(()) => {
                if let Request::Connect { address, .. } = *request {
                    self.connect(cookie, &address);
                }
                Start::Accepted
            }
            // The engine never reuses a live slot.
            Err(_) => Start::Rejected(Error::new(ErrorKind::Busy)),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        // A readiness transfer that has not happened yet, or a timer that
        // has not fired, can be stopped without side effects.
        if self.take(cookie).is_some() || self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        Ok(())
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, waiting: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        let timeout = if waiting == Wait::Yes && out.is_empty() {
            self.timers.next_timeout()
        } else {
            Some(Duration::ZERO)
        };
        if self.wait(timeout)? {
            super::drain_notifier(self.notifier)?;
        }
        for index in 0..self.cookies.len() {
            if let Some(&cookie) = self.cookies.get(index) {
                self.on_ready(cookie, out);
            }
        }
        self.timers.expire(out);
        Ok(())
    }
}
