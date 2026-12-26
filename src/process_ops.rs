//! Typed child-process waits, pipes, and futex wait words.
//!
//! * [`ChildHandle`]: owned child-process identity separating non-reaping exit
//!   observation ([`WaitMode::Observe`]) from reaping ([`WaitMode::Reap`]).
//!   [`SyscallOp::Spawn`](crate::op::SyscallOp::Spawn) makes one.
//! * [`PipeSetup`]: explicit inheritance policy for [`SyscallOp::Pipe`](crate::op::SyscallOp::Pipe).
//! * [`FutexWord`]: heap-pinned 32-bit atomic word with a stable address owned
//!   across in-flight [`SyscallOp::FutexWait`](crate::op::SyscallOp::FutexWait)
//!   and [`SyscallOp::FutexWake`](crate::op::SyscallOp::FutexWake) operations.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
#[cfg(target_os = "freebsd")]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::process::Child;
#[cfg(not(target_os = "linux"))]
use std::sync::{Condvar, Mutex, PoisonError};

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
    #[cfg(all(unix, not(target_os = "linux")))]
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
        not(any(target_os = "linux", kqueue, event_ports, windows)),
        expect(dead_code, reason = "this target has no child wait route")
    )]
    pub(crate) const fn encode(self) -> u32 {
        match self {
            // All 32 bits: a crash reports an NTSTATUS with the top bit set.
            #[cfg(windows)]
            Self::Exited(code) => code.cast_unsigned(),
            #[cfg(unix)]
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
        Self::Exited(raw.cast_signed())
    }
}

/// Owned handle to a child process.
///
/// Linear authority: neither `Copy` nor `Clone`, so only one wait can act on a
/// child at a time. On Linux it holds a pidfd, on FreeBSD the process
/// descriptor of a child [`SyscallOp::Spawn`](crate::op::SyscallOp::Spawn)
/// started, and on Windows the process handle. Elsewhere, and for a child
/// adopted on FreeBSD, it holds the PID alone. The system keeps that PID for
/// the child until it is reaped, so it names another process only if the
/// program ignores `SIGCHLD` or waits for children outside this handle.
///
/// Dropping the handle neither ends nor reaps the child, as for
/// [`std::process::Child`].
#[derive(Debug)]
pub struct ChildHandle {
    pid: u32,
    #[cfg(target_os = "linux")]
    pidfd: OwnedFd,
    /// `None` for an adopted child, which has none.
    #[cfg(target_os = "freebsd")]
    descriptor: Option<OwnedFd>,
    #[cfg(windows)]
    process: OwnedHandle,
    reaped: bool,
    /// Keeps the piped standard handles of an adopted child open.
    _adopted: Option<Child>,
}

impl ChildHandle {
    /// Takes ownership of a spawned [`std::process::Child`].
    ///
    /// On Linux, opens a `pidfd` (`pidfd_open(2)`) bound to the child before
    /// returning so subsequent waits are immune to PID reuse.
    ///
    /// # Errors
    ///
    /// On Linux, returns an OS error if `pidfd_open(2)` fails; on Windows,
    /// if the process handle cannot be duplicated.
    pub fn from_child(child: Child) -> Result<Self, Error> {
        let pid = child.id();
        Ok(Self {
            pid,
            #[cfg(target_os = "linux")]
            pidfd: open_pidfd(pid)?,
            #[cfg(target_os = "freebsd")]
            descriptor: None,
            #[cfg(windows)]
            process: child.as_handle().try_clone_to_owned()?,
            reaped: false,
            _adopted: Some(child),
        })
    }

    /// The child `sys::os::spawn` just started.
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    pub(crate) const fn spawned(
        pid: u32,
        #[cfg(target_os = "linux")] pidfd: OwnedFd,
        #[cfg(target_os = "freebsd")] descriptor: OwnedFd,
        #[cfg(windows)] process: OwnedHandle,
    ) -> Self {
        Self {
            pid,
            #[cfg(target_os = "linux")]
            pidfd,
            #[cfg(target_os = "freebsd")]
            descriptor: Some(descriptor),
            #[cfg(windows)]
            process,
            reaped: false,
            _adopted: None,
        }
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
        self.process.as_handle()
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
        let status = crate::sys::os::reap_child(self, false)?;
        self.reaped = status.is_some();
        Ok(status)
    }

    /// Ends the child at once: `SIGKILL`, or `TerminateProcess` with exit
    /// code 1. Succeeds if the child has ended but is not reaped yet. The
    /// child still has to be reaped.
    ///
    /// [`SyscallOp::WaitChild`](crate::op::SyscallOp::WaitChild) owns the
    /// handle while it waits. To end a child then, cancel the wait, which
    /// returns the handle.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if the child was already reaped.
    /// * OS error if the system refuses, as for a child that changed user.
    pub fn kill(&self) -> Result<(), Error> {
        if self.reaped {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        #[cfg(unix)]
        return crate::sys::os::signal_child(self, libc::SIGKILL);
        #[cfg(windows)]
        crate::sys::os::terminate_child(self)
    }

    /// Sends `signal` to the child.
    ///
    /// # Errors
    ///
    /// As for [`kill`](Self::kill).
    #[cfg(any(target_os = "linux", kqueue))]
    pub fn signal(&self, signal: crate::op::Signal) -> Result<(), Error> {
        if self.reaped {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        crate::sys::os::signal_child(self, crate::sys::signal::standard_number(signal))
    }

    /// Kills and reaps a child nobody will get the handle of. Waits for its
    /// end, which `SIGKILL` and `TerminateProcess` bring about.
    pub(crate) fn end(self) {
        if !self.reaped {
            // Nobody is left to tell. The wait fails if the kill did not
            // reach a child of ours.
            if self.kill().is_ok() {
                crate::sys::os::reap_child(&self, true).ok();
            }
        }
    }

    #[cfg(target_os = "freebsd")]
    pub(crate) const fn descriptor(&self) -> Option<&OwnedFd> {
        self.descriptor.as_ref()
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
    #[cfg(target_os = "linux")]
    inner: Arc<KernelAtomicU32>,
    #[cfg(not(target_os = "linux"))]
    inner: Arc<Watched>,
}

/// A word and the threads that wait on it, for systems other than Linux.
///
/// Their kernels have no such call, or one that does not count the waiters
/// it wakes. No thread outside this process and no kernel queue sees the word,
/// so the list can live beside it.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
struct Watched {
    word: KernelAtomicU32,
    waiters: Mutex<Waiters>,
    woken: Condvar,
}

/// Every waiter takes the next ticket. The waiters below `woken` may go, so
/// they leave in the order they came, and each wake knows its number.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
struct Waiters {
    next: u64,
    woken: u64,
}

#[cfg(not(target_os = "linux"))]
impl core::ops::Deref for Watched {
    type Target = KernelAtomicU32;

    fn deref(&self) -> &KernelAtomicU32 {
        &self.word
    }
}

impl FutexWord {
    /// Allocates a new heap-pinned futex word initialised to `initial`.
    #[must_use]
    pub fn new(initial: u32) -> Self {
        let word = KernelAtomicU32::new(initial);
        #[cfg(not(target_os = "linux"))]
        let word = Watched { word, waiters: Mutex::default(), woken: Condvar::new() };
        Self { inner: Arc::new(word) }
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
    #[cfg(target_os = "linux")]
    pub(crate) fn as_ptr(&self) -> *const u32 {
        self.inner.as_ptr().cast_const()
    }

    /// Sleeps while the word equals `expected`, until a wake.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::WouldBlock`] if it already differs.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn wait(&self, expected: u32) -> Result<u32, Error> {
        let Watched { word, waiters, woken } = &*self.inner;
        let mut list = waiters.lock().unwrap_or_else(PoisonError::into_inner);
        // A waker stores before it takes the lock. So either this sees the
        // new value, or that wake finds the ticket.
        if word.load(Ordering::Acquire) != expected {
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        let ticket = list.next;
        list.next = ticket.wrapping_add(1);
        drop(
            woken
                .wait_while(list, |list| list.woken <= ticket)
                .unwrap_or_else(PoisonError::into_inner),
        );
        Ok(0)
    }

    /// Wakes the `max_waiters` longest waiters at most, and returns how many.
    #[cfg(not(target_os = "linux"))]
    #[expect(clippy::unnecessary_wraps, reason = "the Linux call can fail")]
    pub(crate) fn wake(&self, max_waiters: u32) -> Result<u32, Error> {
        let Watched { waiters, woken, .. } = &*self.inner;
        let mut list = waiters.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting = list.next.wrapping_sub(list.woken);
        let count = u32::try_from(waiting).map_or(max_waiters, |waiting| waiting.min(max_waiters));
        list.woken = list.woken.wrapping_add(u64::from(count));
        drop(list);
        if count > 0 {
            woken.notify_all();
        }
        Ok(count)
    }

    /// Sleeps while the word equals `expected`, until a wake.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::WouldBlock`] if it already differs.
    #[cfg(target_os = "linux")]
    pub(crate) fn wait(&self, expected: u32) -> Result<u32, Error> {
        crate::sys::os::futex_wait(self, expected)
    }

    /// Wakes up to `max_waiters` waiters and returns how many.
    #[cfg(target_os = "linux")]
    pub(crate) fn wake(&self, max_waiters: u32) -> Result<u32, Error> {
        crate::sys::os::futex_wake(self, max_waiters)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn share(&self) -> Arc<KernelAtomicU32> {
        Arc::clone(&self.inner)
    }
}
