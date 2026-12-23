//! Reading extended attributes on illumos and Solaris, where each one is a
//! file in a hidden directory of its owner (`fsattr(7)`).
//!
//! Setting one has no route: writing the file lets a reader see a value
//! half replaced, which the calls of other systems never do.

use core::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::error::Error;
use crate::sys::RawBuf;

/// Opening never waits and never takes a controlling terminal.
const READ: OFlags =
    OFlags::RDONLY.union(OFlags::CLOEXEC).union(OFlags::NONBLOCK).union(OFlags::NOCTTY);

/// Reads extended attribute `name` on `path` into `buf`. Only files and
/// directories are opened: opening a device may act on it.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
pub(crate) unsafe fn getxattr(path: &CStr, name: &CStr, buf: RawBuf) -> Result<usize, Error> {
    let stat = rustix::fs::statat(rustix::fs::CWD, path, AtFlags::empty())?;
    let (FileType::RegularFile | FileType::Directory) = FileType::from_raw_mode(stat.st_mode)
    else {
        return Err(Errno::OPNOTSUPP.into());
    };
    let file = rustix::fs::open(path, READ, Mode::empty())?;
    // SAFETY: the caller's contract.
    unsafe { fgetxattr(std::os::fd::AsFd::as_fd(&file), name, buf) }
}

/// Reads extended attribute `name` on open `fd` into `buf`: `ENODATA` if
/// there is none, `ERANGE` if it is longer than the buffer. An empty `buf`
/// asks for the length alone.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
pub(super) unsafe fn fgetxattr(
    fd: BorrowedFd<'_>,
    name: &CStr,
    buf: RawBuf,
) -> Result<usize, Error> {
    // Path syntax would leave the attribute directory.
    let bytes = name.to_bytes();
    if matches!(bytes, b"" | b"." | b"..") || bytes.contains(&b'/') {
        return Err(Errno::INVAL.into());
    }
    let flags = READ.union(OFlags::from_bits_retain(libc::O_XATTR.cast_unsigned()));
    let value = rustix::fs::openat(fd, name, flags, Mode::empty())
        .map_err(|errno| if errno == Errno::NOENT { Errno::NODATA } else { errno })?;
    let len = crate::num::usize_from(buf.len);
    if len == 0 {
        let size = rustix::fs::fstat(&value)?.st_size;
        return usize::try_from(size).map_err(|_| Errno::OVERFLOW.into());
    }
    // One call, so a writer cannot come between the value and its length;
    // the byte to spare is what a longer value fills.
    let mut spare = 0_u8;
    let parts = [
        libc::iovec { iov_base: buf.ptr.as_ptr().cast(), iov_len: len },
        libc::iovec { iov_base: (&raw mut spare).cast(), iov_len: 1 },
    ];
    // SAFETY: both parts are writable for their lengths, `buf` by the
    // caller's contract, and `value` is open for the call.
    let read = unsafe { libc::readv(value.as_raw_fd(), parts.as_ptr(), 2) };
    let read = usize::try_from(read).map_err(|_| Error::from(std::io::Error::last_os_error()))?;
    if read > len { Err(Errno::RANGE.into()) } else { Ok(read) }
}
