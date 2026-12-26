//! Operations waiting for a descriptor to become ready, shared by the drivers
//! that ask for one readiness event at a time.

use std::os::fd::BorrowedFd;

use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

use super::unix::Readiness;
use super::{Attempt, HeldDescriptor, Medium, Target, Transfer};
use crate::cookie::CompletionCookie;
use crate::coverage::KindSet;
use crate::error::Error;
use crate::num::usize_from;
use crate::op::{PollInterest, SyscallOpKind};

bitflags::bitflags! {
    /// The directions an operation waits for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub(super) struct Sides: u8 {
        const READ = 1;
        const WRITE = 1 << 1;
    }
}

impl Sides {
    const EACH: [Self; 2] = [Self::READ, Self::WRITE];

    fn of(interest: PollInterest) -> Self {
        let mut sides = Self::empty();
        sides.set(Self::READ, interest.intersects(PollInterest::IN.union(PollInterest::PRI)));
        sides.set(Self::WRITE, interest.contains(PollInterest::OUT));
        sides
    }
}

/// Whether a driver that waits through poll runs `kind`, one the coverage
/// table calls `native` for it or one behind an engine gate.
pub(super) const fn takes(native: KindSet, kind: SyscallOpKind) -> bool {
    use SyscallOpKind as K;
    // The engine serves streams from the one-shot kinds.
    if matches!(kind, K::AcceptMultishot | K::RecvMultishot | K::ReadMultishot) {
        return false;
    }
    // Older Apple deployment ABIs cannot suppress SIGPIPE on a send.
    if cfg!(all(target_vendor = "apple", not(darwin_msg_nosignal)))
        && matches!(kind, K::Send | K::SendMsg | K::SendHandles | K::RecvHandles)
    {
        return false;
    }
    // Received behind the engine's Q13 gate on Apple systems and Solaris.
    matches!(kind, K::RecvHandles) || native.contains(kind)
}

/// What waits on the registered descriptors, by their place in the engine's
/// table. An operation that is the first in its direction is tried before it
/// waits, and then waits on the engine's own descriptor instead of a
/// duplicate if no other does.
#[derive(Debug)]
pub(super) struct Lines(Box<[Line]>);

#[derive(Debug, Clone, Copy)]
struct Line {
    /// Operations waiting to read and to write. Bounded by the slot table.
    waiting: [u32; 2],
    /// Which of them waits on the engine's own descriptor, where `own` says
    /// that one does.
    first: [CompletionCookie; 2],
    own: Sides,
    /// The directions the poller reports without being asked again.
    watched: Sides,
}

impl Line {
    const EMPTY: Self = Self {
        waiting: [0; 2],
        first: [CompletionCookie::DEFAULT; 2],
        own: Sides::empty(),
        watched: Sides::empty(),
    };

    fn count(&mut self, sides: Sides, change: impl Fn(u32) -> u32) {
        for (side, waiting) in Sides::EACH.into_iter().zip(&mut self.waiting) {
            if sides.contains(side) {
                *waiting = change(*waiting);
            }
        }
    }

    /// Whether an operation waits in one of the directions `sides`.
    fn is_busy(&self, sides: Sides) -> bool {
        Sides::EACH
            .into_iter()
            .zip(self.waiting)
            .any(|(side, waiting)| sides.contains(side) && waiting != 0)
    }
}

/// What came of an operation before it waits.
pub(super) enum Tried {
    /// It has ended.
    Ended(Result<super::Ready, Errno>),
    /// The socket is not ready, and nothing waits before the operation.
    #[cfg_attr(event_ports, expect(dead_code, reason = "event ports report once"))]
    NotReady,
    /// Not tried: it could wait, or overtake another.
    No,
}

/// The place of a waiting operation, to be given back with [`Lines::leave`].
#[derive(Debug)]
#[must_use = "a place that is not given back keeps later operations waiting"]
pub(super) struct Place {
    /// The registered descriptor, if it is one.
    file: Option<u32>,
    sides: Sides,
    own: Sides,
}

impl Place {
    /// Whether the operation waits for what the poller watches anyway, so
    /// that it needs no registration of its own.
    #[cfg(any(target_os = "linux", kqueue))]
    pub(super) const fn is_watched(&self) -> bool {
        !self.own.is_empty()
    }
}

impl Lines {
    /// Room for `files` registered descriptors, as many as the engine takes.
    pub(super) fn new(files: u32) -> Result<Self, Error> {
        crate::fallible::boxed_slice(usize_from(files), |_| Line::EMPTY).map(Self)
    }

    fn line(&mut self, target: &Target<'_>) -> Option<(u32, &mut Line)> {
        let index = target.registered?.index;
        self.0.get_mut(usize_from(index)).map(|line| (index, line))
    }

    /// Performs `attempt` if it cannot wait and overtakes no earlier
    /// operation.
    pub(super) fn try_first(&mut self, target: &Target<'_>, attempt: &Attempt) -> Tried {
        let sides = Sides::of(attempt.interest());
        let is_first = is_socket(target)
            && self.line(target).is_some_and(|(_, line)| !line.is_busy(sides))
            && never_waits(target, attempt);
        if !is_first {
            return Tried::No;
        }
        match super::unix::attempt_ready(attempt, target.descriptor, None) {
            Err(Errno::AGAIN) => Tried::NotReady,
            result => Tried::Ended(result),
        }
    }

    /// Counts an operation that waits on `target`, and finds the descriptor
    /// to register for it alone: the engine's own if no other operation waits
    /// on that, as the poller knows one registration of a descriptor.
    ///
    /// # Errors
    ///
    /// If the descriptor cannot be duplicated; nothing is then counted.
    pub(super) fn enter(
        &mut self,
        target: &Target<'_>,
        interest: PollInterest,
    ) -> Result<(HeldDescriptor, Place), Error> {
        let sides = Sides::of(interest);
        let Some((file, line)) = self.line(target).filter(|(_, line)| line.own.is_empty()) else {
            return self.enter_apart(target, interest);
        };
        let descriptor = target.persist()?;
        line.own = Sides::all();
        line.count(sides, |waiting| waiting.saturating_add(1));
        Ok((descriptor, Place { file: Some(file), sides, own: Sides::all() }))
    }

    /// Like [`enter`](Self::enter), on a duplicate.
    ///
    /// # Errors
    ///
    /// If the descriptor cannot be duplicated; nothing is then counted.
    pub(super) fn enter_apart(
        &mut self,
        target: &Target<'_>,
        interest: PollInterest,
    ) -> Result<(HeldDescriptor, Place), Error> {
        let sides = Sides::of(interest);
        let descriptor = target.duplicate()?;
        let file = self.line(target).map(|(file, line)| {
            line.count(sides, |waiting| waiting.saturating_add(1));
            file
        });
        Ok((descriptor, Place { file, sides, own: Sides::empty() }))
    }

    /// Counts the operation `cookie`, which was just [tried](Self::try_first)
    /// and found the socket not ready. The poller reports the next change of
    /// the socket, so the operation needs no registration of its own once
    /// `watch` has the poller report `sides`, given with those it reports
    /// already.
    ///
    /// # Errors
    ///
    /// That of `watch`, or if the descriptor cannot be duplicated, for want
    /// of a free place. Nothing is then counted.
    #[cfg(any(target_os = "linux", kqueue))]
    pub(super) fn enter_watched(
        &mut self,
        target: &Target<'_>,
        interest: PollInterest,
        cookie: CompletionCookie,
        watch: impl FnOnce(u32, Sides, Sides) -> Result<(), Errno>,
    ) -> Result<(HeldDescriptor, Place), Error> {
        let sides = Sides::of(interest);
        let free = self
            .line(target)
            .filter(|(file, line)| *file <= WATCHED_FILES && !line.own.intersects(sides));
        let Some((file, line)) = free else {
            return self.enter_apart(target, interest);
        };
        let descriptor = target.persist()?;
        if !line.watched.contains(sides) {
            watch(file, line.watched, sides)?;
            line.watched.insert(sides);
        }
        line.own.insert(sides);
        for (side, first) in Sides::EACH.into_iter().zip(&mut line.first) {
            if sides.contains(side) {
                *first = cookie;
            }
        }
        line.count(sides, |waiting| waiting.saturating_add(1));
        Ok((descriptor, Place { file: Some(file), sides, own: sides }))
    }

    /// The operation to try now that the poller reports `side` of `file`.
    #[cfg(any(target_os = "linux", kqueue))]
    pub(super) fn first(&self, file: u32, side: Sides) -> Option<CompletionCookie> {
        let line = self.0.get(usize_from(file)).filter(|line| line.own.contains(side))?;
        Sides::EACH.into_iter().zip(line.first).find(|(each, _)| *each == side).map(|(_, it)| it)
    }

    /// Takes note that the poller no longer reports `sides` of `file`, and
    /// returns those of them that it did.
    #[cfg(any(target_os = "linux", kqueue))]
    pub(super) fn unwatch(&mut self, file: u32, sides: Sides) -> Sides {
        let Some(line) = self.0.get_mut(usize_from(file)) else {
            return Sides::empty();
        };
        let ended = line.watched.intersection(sides);
        line.watched.remove(ended);
        ended
    }

    /// Counts an operation out that no longer waits.
    pub(super) fn leave(&mut self, place: &Place) {
        let line = place.file.and_then(|file| self.0.get_mut(usize_from(file)));
        if let Some(line) = line {
            line.own.remove(place.own);
            line.count(place.sides, |waiting| waiting.saturating_sub(1));
        }
    }
}

/// The last registered descriptor that a poller can report by its place: the
/// room in a cookie. Operations on later ones wait on a duplicate.
#[cfg(any(target_os = "linux", kqueue))]
const WATCHED_FILES: u32 = CompletionCookie::MAX_SLOT;

/// Whether `attempt` on a registered socket returns at once, ready or not,
/// and what `ready_check` would refuse is left to it.
fn never_waits(target: &Target<'_>, attempt: &Attempt) -> bool {
    if let Some(checked) = message_check(target, attempt) {
        return checked.is_ok();
    }
    // The registration keeps the socket in the mode found here.
    if matches!(attempt, Attempt::Accept) {
        return super::unix::is_nonblocking(target.descriptor).unwrap_or(false);
    }
    matches!(attempt, Attempt::Transfer(Transfer::Recv | Transfer::Send, _))
}

/// `ready_check` on the descriptor `held` for `target`. A socket is open in
/// both directions, so a transfer on one that was registered as such needs no
/// system call.
pub(super) fn check<'m>(
    target: &Target<'_>,
    held: BorrowedFd<'_>,
    attempt: &Attempt,
    modes: &'m super::modes::Lock,
) -> Result<Readiness<'m>, Error> {
    if is_socket(target) && matches!(attempt, Attempt::Transfer(Transfer::Recv | Transfer::Send, _))
    {
        return Ok(Readiness::Ready(None));
    }
    match message_check(target, attempt) {
        Some(checked) => checked.map(|()| Readiness::Ready(None)),
        None => super::unix::ready_check(held, attempt, Some(modes)),
    }
}

/// Whether the socket takes a datagram message, or `None` for any other
/// attempt.
fn message_check(target: &Target<'_>, attempt: &Attempt) -> Option<Result<(), Error>> {
    match attempt {
        #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
        Attempt::SendMsg(message) => Some(
            target
                .udp_domain()
                .and_then(|domain| super::unix::message::check(target.descriptor, domain, message)),
        ),
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        Attempt::RecvMsg(_) => Some(target.udp_domain().map(drop)),
        _ => None,
    }
}

/// Whether `target` was a socket when it was registered.
pub(super) fn is_socket(target: &Target<'_>) -> bool {
    target.registered.is_some_and(|file| file.medium == Medium::Socket)
}

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
pub(super) struct Pending<'env> {
    pub(super) descriptor: HeldDescriptor,
    pub(super) place: Place,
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

/// Why a request does not wait.
#[derive(Debug)]
pub(super) enum Refusal {
    /// Another backend may serve it.
    Declined,
    /// Rejected at submission.
    Rejected(Error),
    /// Accepted, and failed at once.
    Failed(Errno),
}

impl<'env> Pending<'env> {
    /// Takes `request` if its attempt cannot wait once started.
    pub(super) fn admit(
        target: &Target<'_>,
        attempt: &Attempt,
        lines: &mut Lines,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Refusal> {
        if !is_socket(target) {
            // Storage always polls ready; it belongs to the blocking pool.
            let stat = fstat(target.descriptor).map_err(|errno| Refusal::Rejected(errno.into()))?;
            let file_type = FileType::from_raw_mode(stat.st_mode);
            let is_storage = matches!(
                file_type,
                FileType::RegularFile | FileType::BlockDevice | FileType::Directory
            );
            if is_storage {
                return Err(Refusal::Declined);
            }
        }
        if !bounded(target.descriptor, attempt).map_err(Refusal::Rejected)? {
            return Err(Refusal::Declined);
        }
        let (descriptor, place) =
            lines.enter(target, attempt.interest()).map_err(Refusal::Rejected)?;
        // On the descriptor the pending operation keeps, which its hold
        // is released through; the mode is the same open file's.
        let refusal = match check(target, descriptor.borrow(), attempt, modes) {
            Ok(Readiness::Ready(hold)) => {
                return Ok(Self { descriptor, place, attempt: *attempt, hold });
            }
            Ok(Readiness::Forbidden) => Refusal::Failed(Errno::BADF),
            Err(error) => Refusal::Rejected(error),
        };
        lines.leave(&place);
        Err(refusal)
    }

    pub(super) const fn interest(&self) -> PollInterest {
        self.attempt.interest()
    }

    pub(super) fn attempt(&self) -> Result<super::Ready, Errno> {
        super::unix::attempt_ready(&self.attempt, self.descriptor.borrow(), None)
    }
}

/// Whether `attempt` on `fd` returns without waiting once it is started:
/// the socket calls pass `MSG_DONTWAIT`, accepts and connects are checked
/// by `ready_check`, a poll does not wait, and anything else needs the descriptor
/// non-blocking.
fn bounded(fd: BorrowedFd<'_>, attempt: &Attempt) -> Result<bool, Error> {
    match *attempt {
        Attempt::Transfer(Transfer::Recv | Transfer::Send, _)
        | Attempt::PollReady(_)
        | Attempt::Accept
        | Attempt::Connect => Ok(true),
        #[cfg(target_os = "linux")]
        Attempt::FenceWait => Ok(true),
        #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
        Attempt::SendMsg(_) => Ok(true),
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        Attempt::RecvMsg(_) => Ok(true),
        // An engine routes a graph to kernel TLS whatever its primary is.
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Attempt::TlsSend { .. } | Attempt::TlsRecv { .. } => Ok(true),
        Attempt::Transfer(Transfer::Read { .. } | Transfer::Write { .. }, _)
        | Attempt::Vectored { .. } => super::unix::is_nonblocking(fd),
        #[cfg(any(
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        ))]
        Attempt::SendHandles(_) | Attempt::RecvHandles(_) => Ok(true),
    }
}
