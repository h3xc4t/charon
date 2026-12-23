//! relibc calls not exposed by rustix on Redox.

use core::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::sys::{Direction, RawBuf};

use crate::error::Error;
use crate::op::{Symlinks, UnlinkKind};
use crate::process::FutexWord;

pub(super) fn open_at(
    dir: BorrowedFd<'_>,
    path: &CStr,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Error> {
    // SAFETY: the directory is borrowed, the path is NUL-terminated, and
    // the mode has the type relibc reads from the variadic argument.
    let fd = unsafe {
        libc::openat(dir.as_raw_fd(), path.as_ptr(), flags.bits().cast_signed(), mode.bits())
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn status(result: libc::c_int) -> Result<(), Error> {
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(super) fn mkdir_at(dir: BorrowedFd<'_>, path: &CStr, mode: Mode) -> Result<(), Error> {
    // SAFETY: the descriptor is borrowed and the path is NUL-terminated.
    status(unsafe { libc::mkdirat(dir.as_raw_fd(), path.as_ptr(), mode.bits()) })
}

pub(super) fn unlink_at(dir: BorrowedFd<'_>, path: &CStr, kind: UnlinkKind) -> Result<(), Error> {
    let flags = match kind {
        UnlinkKind::File => 0,
        UnlinkKind::Directory => libc::AT_REMOVEDIR,
    };
    // SAFETY: the descriptor is borrowed and the path is NUL-terminated.
    status(unsafe { libc::unlinkat(dir.as_raw_fd(), path.as_ptr(), flags) })
}

pub(super) fn symlink_at(target: &CStr, dir: BorrowedFd<'_>, link: &CStr) -> Result<(), Error> {
    // SAFETY: the descriptor is borrowed and both paths are NUL-terminated.
    status(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), link.as_ptr()) })
}

pub(super) fn link_at(
    old_dir: BorrowedFd<'_>,
    old_path: &CStr,
    new_dir: BorrowedFd<'_>,
    new_path: &CStr,
    symlinks: Symlinks,
) -> Result<(), Error> {
    let flags = match symlinks {
        Symlinks::Follow => libc::AT_SYMLINK_FOLLOW,
        Symlinks::DoNotFollow => 0,
    };
    // SAFETY: both descriptors are borrowed and both paths are NUL-terminated.
    status(unsafe {
        libc::linkat(
            old_dir.as_raw_fd(),
            old_path.as_ptr(),
            new_dir.as_raw_fd(),
            new_path.as_ptr(),
            flags,
        )
    })
}

/// Scalar data goes to the kernel by address. relibc's read/write functions
/// form Rust byte references, which are invalid for arbitrary `KernelSource`
/// memory. The caller retains the buffer through the synchronous syscall.
pub(super) fn transfer(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    offset: Option<u64>,
    direction: Direction,
) -> Result<usize, Errno> {
    use syscall::{SYS_READ, SYS_READ2, SYS_WRITE, SYS_WRITE2, syscall3, syscall5};

    let fd = usize::try_from(fd.as_raw_fd()).map_err(|_| Errno::BADF)?;
    let address = buf.ptr.as_ptr().expose_provenance();
    let len = crate::num::usize_from(buf.len);
    let (sequential, positioned) = match direction {
        Direction::Read => (SYS_READ, SYS_READ2),
        Direction::Write => (SYS_WRITE, SYS_WRITE2),
    };
    let result = if let Some(offset) = offset {
        let position = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
        let position = usize::try_from(position).map_err(|_| Errno::INVAL)?;
        // SAFETY: fd is borrowed and the in-flight buffer is retained;
        // the kernel checks the byte range. !0 keeps the descriptor's flags.
        unsafe { syscall5(positioned, fd, address, len, position, usize::MAX) }
    } else {
        // SAFETY: fd is borrowed and the in-flight buffer is retained;
        // the kernel checks the byte range.
        unsafe { syscall3(sequential, fd, address, len) }
    };
    result.map_err(|error| Errno::from_raw_os_error(error.errno))
}

/// Wakes up to `max_waiters` futex waiters on `word`.
pub(crate) fn futex_wake(word: &FutexWord, max_waiters: u32) -> Result<u32, Error> {
    // SAFETY: the word is live and aligned; `FUTEX_WAKE` reads no other memory.
    let woken = unsafe { futex(word, syscall::FUTEX_WAKE, max_waiters) }?;
    Ok(u32::try_from(woken).unwrap_or(u32::MAX))
}

/// Blocks while `word` holds `expected`, until a wake or a signal
/// (`EINTR`). `EAGAIN` reports another value. An interrupted wait is not
/// retried: the kernel may have counted it as woken.
pub(crate) fn futex_wait(word: &FutexWord, expected: u32) -> Result<u32, Error> {
    // SAFETY: the word is live and aligned, and the null fourth argument
    // means no deadline.
    unsafe { futex(word, syscall::FUTEX_WAIT, expected) }.map(|_| 0)
}

/// # Safety
/// `op` must need no memory besides the word.
unsafe fn futex(word: &FutexWord, op: usize, value: u32) -> Result<usize, Error> {
    let address = word.as_ptr().expose_provenance();
    let value = crate::num::usize_from(value);
    // SAFETY: the borrowed word outlives the call, which touches only it.
    unsafe { syscall::syscall5(syscall::SYS_FUTEX, address, op, value, 0, 0) }
        .map_err(|error| Errno::from_raw_os_error(error.errno).into())
}

/// One nonblocking transfer without changing the open file's mode or position.
pub(in crate::sys) fn transfer_nowait(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    direction: Direction,
) -> Result<usize, Errno> {
    use syscall::{RwFlags, SYS_READ2, SYS_WRITE2, syscall5};
    let fd = usize::try_from(fd.as_raw_fd()).map_err(|_| Errno::BADF)?;
    let address = buf.ptr.as_ptr().expose_provenance();
    let len = crate::num::usize_from(buf.len);
    let op = match direction {
        Direction::Read => SYS_READ2,
        Direction::Write => SYS_WRITE2,
    };
    // SAFETY: fd is borrowed, the engine retains the buffer, and the kernel
    // checks the range. The sentinel offset leaves sequential positioning to the scheme.
    let result = unsafe {
        syscall5(op, fd, address, len, usize::MAX, crate::num::usize_from(RwFlags::NONBLOCK.bits()))
    };
    result.map_err(|error| Errno::from_raw_os_error(error.errno))
}
