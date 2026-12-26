//! Operations waiting for a descriptor to become ready, shared by the drivers
//! that ask for one readiness event at a time.

use std::os::fd::BorrowedFd;

use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

use super::unix::Readiness;
use super::{Attempt, HeldDescriptor, Medium, Target, Transfer};
use crate::coverage::KindSet;
use crate::error::Error;
use crate::num::usize_from;
use crate::op::{PollInterest, SyscallOpKind};

bitflags::bitflags! {
    /// The directions an operation waits for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct Sides: u8 {
        const READ = 1;
        const WRITE = 1 << 1;
    }
}

impl Sides {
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

/// How many registrations of one descriptor number the poller tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keys {
    /// One, whatever it waits for: epoll, event ports and `/dev/poll`.
    Descriptor,
    /// One for each direction: the filters of kqueue.
    #[cfg(kqueue)]
    Direction,
}

/// What waits on the registered descriptors, by their place in the engine's
/// table. An operation that is the first in its direction is tried before it
/// waits, and waits on the engine's own descriptor instead of a duplicate if
/// the poller has no other registration of it.
#[derive(Debug)]
pub(super) struct Lines(Box<[Line]>);

#[derive(Debug, Clone, Copy, Default)]
struct Line {
    /// Operations waiting to read and to write. Bounded by the slot table.
    waiting: [u32; 2],
    /// The directions in which one waits on the engine's own descriptor.
    own: Sides,
}

impl Line {
    fn count(&mut self, sides: Sides, change: impl Fn(u32) -> u32) {
        for (side, waiting) in [Sides::READ, Sides::WRITE].into_iter().zip(&mut self.waiting) {
            if sides.contains(side) {
                *waiting = change(*waiting);
            }
        }
    }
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

impl Lines {
    /// Room for `files` registered descriptors, as many as the engine takes.
    pub(super) fn new(files: u32) -> Result<Self, Error> {
        crate::fallible::boxed_slice(usize_from(files), |_| Line::default()).map(Self)
    }

    /// Performs `attempt` if it cannot wait and overtakes no earlier
    /// operation. `None` if it is to wait for readiness first.
    pub(super) fn try_first(
        &self,
        target: &Target<'_>,
        attempt: &Attempt,
    ) -> Option<Result<super::Ready, Errno>> {
        let file = target.registered.filter(|file| file.medium == Medium::Socket)?;
        let line = self.0.get(usize_from(file.index))?;
        let mut before = *line;
        let sides = Sides::of(attempt.interest());
        before.count(Sides::all().difference(sides), |_| 0);
        if before.waiting != [0; 2] || !never_waits(target.descriptor, attempt) {
            return None;
        }
        match super::unix::attempt_ready(attempt, target.descriptor, None) {
            Err(Errno::AGAIN) => None,
            result => Some(result),
        }
    }

    /// Counts an operation that waits on `target`, and finds the descriptor
    /// it waits on.
    ///
    /// # Errors
    ///
    /// If the descriptor cannot be duplicated; nothing is then counted.
    pub(super) fn enter(
        &mut self,
        target: &Target<'_>,
        interest: PollInterest,
        keys: Keys,
    ) -> Result<(HeldDescriptor, Place), Error> {
        let sides = Sides::of(interest);
        let Some((file, line)) = target
            .registered
            .and_then(|file| Some((file.index, self.0.get_mut(usize_from(file.index))?)))
        else {
            let place = Place { file: None, sides, own: Sides::empty() };
            return Ok((target.duplicate()?, place));
        };
        let wanted = match keys {
            Keys::Descriptor => Sides::all(),
            #[cfg(kqueue)]
            Keys::Direction => sides,
        };
        let (descriptor, own) = if line.own.intersects(wanted) {
            (target.duplicate()?, Sides::empty())
        } else {
            (target.persist()?, wanted)
        };
        line.own.insert(own);
        line.count(sides, |waiting| waiting.saturating_add(1));
        Ok((descriptor, Place { file: Some(file), sides, own }))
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

/// Whether `attempt` on a registered socket returns at once, ready or not,
/// and what `ready_check` would refuse is left to it.
fn never_waits(fd: BorrowedFd<'_>, attempt: &Attempt) -> bool {
    match *attempt {
        Attempt::Transfer(Transfer::Recv | Transfer::Send, _) => true,
        // The registration keeps the socket in the mode found here.
        Attempt::Accept => super::unix::is_nonblocking(fd).unwrap_or(false),
        #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
        Attempt::SendMsg(_) => super::unix::ready_check(fd, attempt, None).is_ok(),
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        Attempt::RecvMsg(_) => super::unix::ready_check(fd, attempt, None).is_ok(),
        _ => false,
    }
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
    super::unix::ready_check(held, attempt, Some(modes))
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
            lines.enter(target, attempt.interest(), Keys::Descriptor).map_err(Refusal::Rejected)?;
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
