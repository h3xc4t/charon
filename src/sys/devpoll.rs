//! The waiting set of illumos and Solaris `/dev/poll`, which the
//! [`poll`](super::poll) driver can wait on in place of `poll(2)`.
//!
//! The kernel keeps the set between waits, so a wait costs time in
//! proportion to the descriptors that are ready. It knows an entry by its
//! descriptor number alone: each operation waits on a duplicate of its own,
//! and that number leaves the set before the duplicate closes.
#![allow(unsafe_code, reason = "rustix and libc do not wrap DP_POLL")]

use core::ptr;
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;

use rustix::io::Errno;

use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::PollInterest;

/// `DPIOC | 1` from `<sys/devpoll.h>`.
const DP_POLL: libc::c_int = 0xD001;
/// `POLLREMOVE` from `<sys/poll.h>`.
const POLLREMOVE: libc::c_short = 0x0800;
/// Most ready descriptors one wait reports. The kernel starts the next wait
/// after the last one reported.
const REPORTED: usize = 64;

/// `struct dvpoll` from `<sys/devpoll.h>`. `DP_POLL` ignores the signal set,
/// which older systems lack.
#[repr(C)]
struct DvPoll {
    fds: *mut libc::pollfd,
    nfds: libc::nfds_t,
    timeout: libc::c_int,
    setp: *mut libc::sigset_t,
}

const _: () = {
    assert!(size_of::<DvPoll>() == 32 || cfg!(not(target_pointer_width = "64")));
    assert!(size_of::<libc::pollfd>() == 8);
};

#[derive(Debug)]
pub(super) struct Set {
    device: OwnedFd,
    notifier: RawFd,
    /// The operation waiting on each descriptor, by descriptor number.
    waiting: Vec<(RawFd, CompletionCookie)>,
}

impl Set {
    /// Opens a set of at most `capacity` operations that also waits for
    /// `notifier`.
    pub(super) fn new(notifier: BorrowedFd<'_>, capacity: usize) -> Result<Self, Error> {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/poll")?;
        let set = Self {
            device: device.into(),
            notifier: notifier.as_raw_fd(),
            waiting: crate::fallible::vec(capacity)?,
        };
        set.write(set.notifier, libc::POLLIN)?;
        Ok(set)
    }

    /// Changes the kernel's entry for `fd`.
    fn write(&self, fd: RawFd, events: libc::c_short) -> Result<(), Errno> {
        let entry = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: `entry` is readable for its size; the kernel copies it.
        let written = unsafe {
            libc::write(self.device.as_raw_fd(), (&raw const entry).cast(), size_of_val(&entry))
        };
        if usize::try_from(written) == Ok(size_of_val(&entry)) { Ok(()) } else { Err(errno()) }
    }

    /// Adds the operation `cookie`, waiting on `fd`, a descriptor no other
    /// operation waits on.
    pub(super) fn add(
        &mut self,
        fd: BorrowedFd<'_>,
        interest: PollInterest,
        cookie: CompletionCookie,
    ) -> Result<(), Error> {
        let fd = fd.as_raw_fd();
        let Err(at) = self.waiting.binary_search_by_key(&fd, |&(fd, _)| fd) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        if self.waiting.len() == self.waiting.capacity() {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.write(fd, super::poll::events(interest))?;
        self.waiting.insert(at, (fd, cookie));
        Ok(())
    }

    /// Takes `fd` out of the set. Call it before `fd` closes.
    pub(super) fn remove(&mut self, fd: BorrowedFd<'_>) {
        let fd = fd.as_raw_fd();
        if let Ok(at) = self.waiting.binary_search_by_key(&fd, |&(fd, _)| fd) {
            self.waiting.remove(at);
            // Fails only for a device the process closed or a forked child.
            // A leftover entry matches no operation in `wait`.
            self.write(fd, POLLREMOVE).ok();
        }
    }

    /// Waits at most `timeout` milliseconds, or without bound if negative,
    /// and appends the operations whose descriptors are ready to `ready`.
    /// Returns whether the notifier is ready.
    pub(super) fn wait(
        &self,
        timeout: libc::c_int,
        ready: &mut Vec<CompletionCookie>,
    ) -> Result<bool, Errno> {
        let mut reported = [libc::pollfd { fd: -1, events: 0, revents: 0 }; REPORTED];
        let mut request = DvPoll {
            fds: reported.as_mut_ptr(),
            nfds: const { crate::num::const_u32(REPORTED) }.into(),
            timeout,
            setp: ptr::null_mut(),
        };
        // SAFETY: `request` names `REPORTED` writable entries, and both
        // outlive the call.
        let count = unsafe { libc::ioctl(self.device.as_raw_fd(), DP_POLL, &raw mut request) };
        let Ok(count) = usize::try_from(count) else {
            // A signal ends the wait with nothing ready.
            return match errno() {
                Errno::INTR => Ok(false),
                errno => Err(errno),
            };
        };
        let mut notified = false;
        for entry in reported.iter().take(count) {
            notified |= entry.fd == self.notifier;
            if let Ok(at) = self.waiting.binary_search_by_key(&entry.fd, |&(fd, _)| fd)
                && let Some(&(_, cookie)) = self.waiting.get(at)
            {
                ready.push(cookie);
            }
        }
        Ok(notified)
    }
}

fn errno() -> Errno {
    Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)
}
