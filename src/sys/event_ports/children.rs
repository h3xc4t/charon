//! Child waits of the event-port driver, through `/proc`.
//!
//! A port has no source for processes. It can watch the `psinfo` file of
//! one, which anyone may open, and `poll(2)` reports `POLLHUP` there once
//! the process ends. Reading, which a stopped process allows, is not asked for.
//!
//! The hangup alone proves nothing. The kernel also reports it when the
//! process executes a set-user-ID program, and at the start of an exit,
//! which can take long for a process with much memory. So `waitid(2)`
//! decides, and the driver asks again after [`RETRY`].

use core::time::Duration;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use rustix::event::port::{self, PollFlags};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::process::{ExitStatus, WaitMode};

/// How long the driver waits between a hangup before the end and the next
/// association. An associated file that has hung up reports it at once, so
/// without this the driver would spin until the exit is over.
pub(super) const RETRY: Duration = Duration::from_millis(1);

/// A child and its open `psinfo` file.
#[derive(Debug)]
pub(super) struct ChildWait {
    file: OwnedFd,
    pid: libc::pid_t,
    mode: WaitMode,
}

impl ChildWait {
    /// Opens the file of `pid`, which exists until the child is reaped.
    ///
    /// # Errors
    ///
    /// `ECHILD` for a child reaped elsewhere, otherwise that of `open(2)`.
    pub(super) fn new(pid: u32, mode: WaitMode) -> Result<Self, Error> {
        let pid = libc::pid_t::try_from(pid).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut path = [0_u8; 32];
        // The longest name, with ten digits, takes 23 bytes.
        write!(path.as_mut_slice(), "/proc/{pid}/psinfo")?;
        let path = path.split(|byte| *byte == 0).next().unwrap_or_default();
        let file = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty());
        let file =
            file.map_err(|errno| if errno == Errno::NOENT { Errno::CHILD } else { errno })?;
        Ok(Self { file, pid, mode })
    }

    /// Waits for the next hangup, once.
    pub(super) fn associate(
        &self,
        port: BorrowedFd<'_>,
        cookie: CompletionCookie,
    ) -> Result<(), Errno> {
        // SAFETY: the file stays open until `dissociate`, or closes with
        // `self`, which dissociates it too.
        unsafe {
            port::associate_fd(
                port,
                self.file.as_fd(),
                PollFlags::empty(),
                super::user_data(cookie),
            )
        }
    }

    /// Ends the association, if there is one, and drops its queued event.
    pub(super) fn dissociate(&self, port: BorrowedFd<'_>) {
        // `ENOENT` means there is none.
        // SAFETY: the file is open.
        unsafe { port::dissociate_fd(port, self.file.as_fd()) }.ok();
    }

    /// The status of the child if it has ended, reaping it if asked to.
    ///
    /// # Errors
    ///
    /// The system's, as `ECHILD` for a child reaped elsewhere.
    pub(super) fn ended(&self) -> Result<Option<ExitStatus>, Error> {
        let observe = match self.mode {
            WaitMode::Observe => libc::WNOWAIT,
            WaitMode::Reap => 0,
        };
        let options = libc::WEXITED | libc::WNOHANG | observe;
        let id = libc::id_t::from(self.pid);
        // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        rustix::io::retry_on_intr(|| {
            // SAFETY: `info` is valid writable storage.
            let result = unsafe { libc::waitid(libc::P_PID, id, &raw mut info, options) };
            (result == 0).then_some(()).ok_or_else(super::super::unix::last_errno)
        })?;
        // SAFETY: `waitid` succeeded, so `info` is a child's or still zero.
        let pid = unsafe { info.si_pid() };
        // SAFETY: as above.
        let status = unsafe { info.si_status() };
        if pid == 0 {
            return Ok(None);
        }
        Ok(Some(match info.si_code {
            libc::CLD_EXITED => ExitStatus::Exited(status),
            _ => ExitStatus::Signaled(status),
        }))
    }
}
