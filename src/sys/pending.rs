//! Operations waiting for a descriptor to become ready, shared by the drivers
//! that ask for one readiness event at a time.

use std::os::fd::BorrowedFd;

use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

use super::unix::Readiness;
use super::{Attempt, HeldDescriptor, Request, Transfer};
use crate::coverage::KindSet;
use crate::error::Error;
use crate::op::{PollInterest, SyscallOpKind};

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

/// An operation waiting for its descriptor to become ready.
#[derive(Debug)]
pub(super) struct Pending<'env> {
    pub(super) descriptor: HeldDescriptor,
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
        request: &Request<'_>,
        modes: &'env super::modes::Lock,
    ) -> Result<Self, Refusal> {
        let (target, attempt) = request.readiness().ok_or(Refusal::Declined)?;
        // Storage always polls ready; it belongs to the blocking pool.
        let stat = fstat(target.descriptor).map_err(|errno| Refusal::Rejected(errno.into()))?;
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if matches!(file_type, FileType::RegularFile | FileType::BlockDevice | FileType::Directory)
            || !bounded(target.descriptor, &attempt).map_err(Refusal::Rejected)?
        {
            return Err(Refusal::Declined);
        }
        let descriptor = target.duplicate().map_err(Refusal::Rejected)?;
        // On the duplicate the pending operation keeps, which its hold
        // is released through; the mode is the same open file's.
        match super::unix::ready_check(descriptor.borrow(), &attempt, Some(modes)) {
            Ok(Readiness::Ready(hold)) => Ok(Self { descriptor, attempt, hold }),
            Ok(Readiness::Forbidden) => Err(Refusal::Failed(Errno::BADF)),
            Err(error) => Err(Refusal::Rejected(error)),
        }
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
