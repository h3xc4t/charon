//! Typed child-process waits, pipes, and futex wait words.
//!
//! * [`ChildHandle`]: owned child-process identity separating non-reaping exit
//!   observation ([`WaitMode::Observe`]) from reaping ([`WaitMode::Reap`]).
//! * [`PipeSetup`]: explicit inheritance policy for [`SyscallOp::Pipe`](crate::op::SyscallOp::Pipe).
//! * [`FutexWord`]: heap-pinned 32-bit atomic word with a stable address owned
//!   across in-flight [`SyscallOp::FutexWait`](crate::op::SyscallOp::FutexWait)
//!   and [`SyscallOp::FutexWake`](crate::op::SyscallOp::FutexWake) operations.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::process::Child;

use crate::error::{Error, ErrorKind};

/// Kernel-shared atomic word backing [`FutexWord`].
#[expect(clippy::disallowed_types, reason = "futex words are read by the kernel")]
pub(crate) type KernelAtomicU32 = core::sync::atomic::AtomicU32;

/// Explicit inheritance policy for [`SyscallOp::Pipe`](crate::op::SyscallOp::Pipe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PipeSetup {
    /// Whether the created endpoints may be inherited by child processes
    /// (`false` sets `O_CLOEXEC` on Unix and `bInheritHandle = FALSE` on Windows).
    pub inherit: bool,
}

impl PipeSetup {
    /// Non-inheritable endpoints (`O_CLOEXEC` / `bInheritHandle = FALSE`).
    #[must_use]
    pub const fn new() -> Self {
        Self { inherit: false }
    }

    /// Sets whether created endpoints may be inherited by child processes.
    #[must_use]
    pub const fn with_inherit(mut self, inherit: bool) -> Self {
        self.inherit = inherit;
        self
    }
}

/// Whether [`SyscallOp::WaitChild`](crate::op::SyscallOp::WaitChild) only
/// observes exit or also reaps the child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitMode {
    /// Wait until the child exits without reaping it. The [`ChildHandle`]
    /// stays valid for a later reap or duplicate observation.
    Observe,
    /// Wait until the child exits and reap it. Subsequent waits on the same
    /// [`ChildHandle`] are rejected with [`ErrorKind::InvalidInput`].
    Reap,
}

/// Decoded exit status reported by [`SyscallOp::WaitChild`](crate::op::SyscallOp::WaitChild).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitStatus {
    /// The child exited normally with this status code.
    Exited(i32),
    /// The child was terminated by this Unix signal number.
    #[cfg(unix)]
    Signaled(i32),
}

impl ExitStatus {
    #[cfg(unix)]
    pub(crate) fn from_std(status: std::process::ExitStatus) -> Self {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(code) = status.code() {
            Self::Exited(code)
        } else if let Some(sig) = status.signal() {
            Self::Signaled(sig)
        } else {
            Self::Exited(status.into_raw())
        }
    }

    #[cfg(windows)]
    pub(crate) fn from_std(status: std::process::ExitStatus) -> Self {
        Self::Exited(status.code().unwrap_or(0))
    }

    #[cfg(kqueue)]
    pub(crate) const fn from_wait_status(raw: i32) -> Self {
        let sig = raw & 0x7f;
        if sig == 0 { Self::Exited((raw >> 8) & 0xff) } else { Self::Signaled(sig) }
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn from_siginfo(si_code: i32, si_status: i32) -> Self {
        // `CLD_EXITED` is 1 in Linux `<asm-generic/siginfo.h>`.
        if si_code == 1 { Self::Exited(si_status) } else { Self::Signaled(si_status) }
    }

    /// Encodes `self` into the completion outcome's `u32` payload for transport
    /// between driver and engine.
    #[must_use]
    #[cfg_attr(
        any(target_os = "illumos", target_os = "solaris"),
        expect(dead_code, reason = "illumos and Solaris have no wait route yet")
    )]
    pub(crate) const fn encode(self) -> u32 {
        match self {
            Self::Exited(code) => code.cast_unsigned() & 0x7fff_ffff,
            #[cfg(unix)]
            Self::Signaled(sig) => 0x8000_0000 | (sig.cast_unsigned() & 0x7fff_ffff),
        }
    }

    /// Decodes a value produced by [`Self::encode`].
    #[must_use]
    pub(crate) const fn decode(raw: u32) -> Self {
        #[cfg(unix)]
        if raw & 0x8000_0000 != 0 {
            return Self::Signaled((raw & 0x7fff_ffff).cast_signed());
        }
        Self::Exited((raw & 0x7fff_ffff).cast_signed())
    }
}

/// Owned handle to a child process.
///
/// Linear authority: neither `Copy` nor `Clone`, so only one wait can act on a
/// child at a time. On Linux, holds a `pidfd` opened from the child so PID
/// reuse cannot redirect a wait to an unrelated process.
#[derive(Debug)]
pub struct ChildHandle {
    child: Child,
    pid: u32,
    #[cfg(target_os = "linux")]
    pidfd: OwnedFd,
    reaped: bool,
}

impl ChildHandle {
    /// Takes ownership of a spawned [`std::process::Child`].
    ///
    /// On Linux, opens a `pidfd` (`pidfd_open(2)`) bound to the child before
    /// returning so subsequent waits are immune to PID reuse.
    ///
    /// # Errors
    ///
    /// On Linux, returns an OS error if `pidfd_open(2)` fails.
    pub fn from_child(child: Child) -> Result<Self, Error> {
        let pid = child.id();
        #[cfg(target_os = "linux")]
        let pidfd = open_pidfd(pid)?;
        Ok(Self {
            child,
            pid,
            #[cfg(target_os = "linux")]
            pidfd,
            reaped: false,
        })
    }

    /// OS process identifier of this child.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.pid
    }

    /// Whether this child has already been reaped.
    #[must_use]
    pub const fn is_reaped(&self) -> bool {
        self.reaped
    }

    /// The Linux `pidfd` bound to this child.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// The Windows process handle bound to this child.
    #[cfg(windows)]
    #[must_use]
    pub fn as_handle(&self) -> BorrowedHandle<'_> {
        self.child.as_handle()
    }

    /// Non-blocking synchronous reap, useful after [`WaitMode::Observe`].
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if the child was already reaped.
    /// * OS error if polling the child fails.
    pub fn try_reap(&mut self) -> Result<Option<ExitStatus>, Error> {
        if self.reaped {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                Ok(Some(ExitStatus::from_std(status)))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub(crate) const fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "pidfd_open(2) syscall")]
fn open_pidfd(pid: u32) -> Result<OwnedFd, Error> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int)` with no pointers.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    let fd = i32::try_from(raw).map_err(|_| Error::new(ErrorKind::Other))?;
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `pidfd_open` returned a fresh owned file descriptor (`O_CLOEXEC`).
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Heap-pinned 32-bit atomic word with a stable address for futex operations.
///
/// Cloning shares the same underlying word. The engine retains a clone until
/// terminal completion, so the address stays valid even if the caller drops its
/// handle or cancels an in-flight wait.
///
/// Memory ordering: callers pairing a store with [`SyscallOp::FutexWake`](crate::op::SyscallOp::FutexWake)
/// should store with [`Ordering::Release`] and observe state after
/// [`SyscallOp::FutexWait`](crate::op::SyscallOp::FutexWait) with [`Ordering::Acquire`].
#[derive(Debug, Clone)]
pub struct FutexWord {
    inner: Arc<KernelAtomicU32>,
}

impl FutexWord {
    /// Allocates a new heap-pinned futex word initialised to `initial`.
    #[must_use]
    pub fn new(initial: u32) -> Self {
        Self { inner: Arc::new(KernelAtomicU32::new(initial)) }
    }

    /// Loads the current value with `ordering`.
    #[must_use]
    pub fn load(&self, ordering: Ordering) -> u32 {
        self.inner.load(ordering)
    }

    /// Stores `value` with `ordering`.
    pub fn store(&self, value: u32, ordering: Ordering) {
        self.inner.store(value, ordering);
    }

    /// Atomically adds `delta`, returning the previous value.
    #[must_use]
    pub fn fetch_add(&self, delta: u32, ordering: Ordering) -> u32 {
        self.inner.fetch_add(delta, ordering)
    }

    /// Stable address of the underlying 32-bit word.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only Linux futex drivers read the word pointer")
    )]
    #[must_use]
    pub(crate) fn as_ptr(&self) -> *const u32 {
        self.inner.as_ptr().cast_const()
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only Linux io_uring retains futex words in flight")
    )]
    pub(crate) fn share(&self) -> Arc<KernelAtomicU32> {
        Arc::clone(&self.inner)
    }
}
