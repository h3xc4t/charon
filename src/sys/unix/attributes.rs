//! Extended attributes on illumos and Solaris, where each one is a file in a
//! hidden directory of its owner (`fsattr(7)`).
//!
//! Writing such a file in place would let a reader see half a value. So a new
//! value goes to a file beside it, which then takes the name in one step.

use core::ffi::CStr;
use core::sync::atomic::Ordering;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};

use portable_atomic::AtomicU32;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::error::{Error, ErrorKind};
use crate::op::XattrFlags;
use crate::sys::RawBuf;

const XATTR: OFlags = OFlags::from_bits_retain(libc::O_XATTR.cast_unsigned());

/// Opening never waits and never takes a controlling terminal.
const READ: OFlags =
    OFlags::RDONLY.union(OFlags::CLOEXEC).union(OFlags::NONBLOCK).union(OFlags::NOCTTY);

/// Opens the file or directory whose attributes `path` names. Nothing else is
/// opened: opening a device may act on it.
fn owner(path: &CStr) -> Result<OwnedFd, Error> {
    let stat = rustix::fs::statat(CWD, path, AtFlags::empty())?;
    let (FileType::RegularFile | FileType::Directory) = FileType::from_raw_mode(stat.st_mode)
    else {
        return Err(Errno::OPNOTSUPP.into());
    };
    Ok(rustix::fs::open(path, READ, Mode::empty())?)
}

/// Refuses path syntax, which would leave the attribute directory.
fn validate_name(name: &CStr) -> Result<(), Error> {
    let bytes = name.to_bytes();
    if matches!(bytes, b"" | b"." | b"..") || bytes.contains(&b'/') {
        return Err(Errno::INVAL.into());
    }
    Ok(())
}

/// Reads extended attribute `name` on `path` into `buf`.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
pub(crate) unsafe fn getxattr(path: &CStr, name: &CStr, buf: RawBuf) -> Result<usize, Error> {
    let file = owner(path)?;
    // SAFETY: the caller's contract.
    unsafe { fgetxattr(file.as_fd(), name, buf) }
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
    validate_name(name)?;
    let value = rustix::fs::openat(fd, name, READ.union(XATTR), Mode::empty())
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

/// Sets extended attribute `name` on `path` to `value`.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
pub(crate) unsafe fn setxattr(
    path: &CStr,
    name: &CStr,
    value: RawBuf,
    flags: XattrFlags,
) -> Result<(), Error> {
    let file = owner(path)?;
    // SAFETY: the caller's contract.
    unsafe { fsetxattr(file.as_fd(), name, value, flags) }
}

/// Sets extended attribute `name` on open `fd` to `value`, all of it or none.
///
/// A process that dies in between leaves an attribute named
/// `charon-tmp.PID.N` behind.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
pub(super) unsafe fn fsetxattr(
    fd: BorrowedFd<'_>,
    name: &CStr,
    value: RawBuf,
    flags: XattrFlags,
) -> Result<(), Error> {
    static NEXT: AtomicU32 = AtomicU32::new(0);

    validate_name(name)?;
    let directory = rustix::fs::openat(fd, c".", READ.union(XATTR), Mode::empty())?;
    let mut bytes = [0_u8; 40];
    // Only its uniqueness within the process matters.
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    write!(&mut bytes[..], "charon-tmp.{}.{serial}\0", std::process::id())
        .map_err(|_| Errno::OVERFLOW)?;
    let staged = CStr::from_bytes_until_nul(&bytes).map_err(|_| Errno::OVERFLOW)?;
    let create = OFlags::WRONLY.union(OFlags::CREATE).union(OFlags::EXCL).union(OFlags::CLOEXEC);
    let mode = Mode::RUSR.union(Mode::WUSR).union(Mode::RGRP).union(Mode::ROTH);
    let file = rustix::fs::openat(&directory, staged, create, mode)?;
    // SAFETY: the caller's contract.
    let result = unsafe { write_whole(file.as_fd(), value) }.and_then(|()| match flags {
        XattrFlags::ReplaceOrCreate => {
            Ok(rustix::fs::renameat(&directory, staged, &directory, name)?)
        }
        // Fails with `EEXIST` if the name is taken.
        XattrFlags::Create => {
            Ok(rustix::fs::linkat(&directory, staged, &directory, name, AtFlags::empty())?)
        }
        // The engine refuses it: no call takes only a name that exists.
        XattrFlags::Replace => Err(Error::new(ErrorKind::Unsupported)),
    });
    if result.is_err() || flags == XattrFlags::Create {
        // The attribute is set or not by now; a leftover name changes neither.
        rustix::fs::unlinkat(&directory, staged, AtFlags::empty()).ok();
    }
    result
}

/// Writes all of `value` to a new file.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
unsafe fn write_whole(file: BorrowedFd<'_>, value: RawBuf) -> Result<(), Error> {
    let len = crate::num::usize_from(value.len);
    let mut done = 0_usize;
    while done < len {
        // SAFETY: `done < len`, so this stays inside the caller's buffer.
        let rest = unsafe { value.ptr.as_ptr().add(done) };
        // SAFETY: the rest of the caller's buffer is readable.
        let written =
            unsafe { libc::write(file.as_raw_fd(), rest.cast(), len.saturating_sub(done)) };
        match usize::try_from(written) {
            Ok(0) => return Err(Errno::IO.into()),
            Ok(count) => done = done.saturating_add(count),
            Err(_) => return Err(std::io::Error::last_os_error().into()),
        }
    }
    Ok(())
}
