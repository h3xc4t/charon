//! Calls only some of the BSDs have: extended attributes on FreeBSD and
//! NetBSD, `fsync_range(2)` on NetBSD, and the futex of NetBSD and OpenBSD.

#[cfg(any(xattr, target_os = "netbsd"))]
use std::os::fd::{AsRawFd as _, BorrowedFd};

use crate::error::{Error, ErrorKind};
#[cfg(xattr)]
use {crate::op::XattrFlags, crate::sys::RawBuf, core::ffi::CStr, rustix::io::Errno};

/// A call's result, or `errno` for a negative one.
#[cfg(xattr)]
fn result(raw: libc::ssize_t) -> Result<usize, Error> {
    usize::try_from(raw).map_err(|_| std::io::Error::last_os_error().into())
}

/// Checks an attribute read before a worker runs it. [`read_whole`] may copy
/// the value, so the buffer must be one the CPU may store to.
#[cfg(xattr)]
pub(crate) const fn validate_get(view: crate::buf::CpuView) -> Result<(), Error> {
    use crate::buf::CpuView;
    match view {
        CpuView::ReadWrite => Ok(()),
        CpuView::Read | CpuView::Kernel => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Reads a whole attribute into `buf` with `get`, which fills the memory it
/// is given and cuts a longer value short without saying so. A full buffer
/// is therefore read again with a byte to spare, which a longer value fills:
/// `ERANGE`, as Linux and Apple systems report it.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
#[cfg(xattr)]
unsafe fn read_whole(
    buf: RawBuf,
    get: impl Fn(*mut libc::c_void, usize) -> Result<usize, Error>,
) -> Result<usize, Error> {
    let len = crate::num::usize_from(buf.len);
    if len == 0 {
        // No memory asks for the length alone.
        return get(core::ptr::null_mut(), 0);
    }
    let read = get(buf.ptr.as_ptr().cast(), len)?;
    if read < len {
        return Ok(read);
    }
    let room = len.checked_add(1).ok_or(Errno::RANGE)?;
    let mut whole = crate::fallible::vec::<u8>(room)?;
    let read = get(whole.as_mut_ptr().cast(), room)?;
    if read > len {
        return Err(Errno::RANGE.into());
    }
    // SAFETY: `get` wrote `read` bytes, which fit in `buf`, the caller's own.
    unsafe { core::ptr::copy_nonoverlapping(whole.as_ptr(), buf.ptr.as_ptr(), read) };
    Ok(read)
}

/// The namespace a Linux-style name starts with, and the rest of it.
#[cfg(target_os = "freebsd")]
fn attribute(name: &CStr) -> Result<(libc::c_int, *const libc::c_char), Error> {
    let bytes = name.to_bytes_with_nul();
    let (space, name) = if let Some(name) = bytes.strip_prefix(b"user.") {
        (libc::EXTATTR_NAMESPACE_USER, name)
    } else if let Some(name) = bytes.strip_prefix(b"system.") {
        (libc::EXTATTR_NAMESPACE_SYSTEM, name)
    } else {
        return Err(Errno::OPNOTSUPP.into());
    };
    Ok((space, name.as_ptr().cast()))
}

/// `extattr_set_*(2)` returns the bytes it stored.
#[cfg(target_os = "freebsd")]
fn stored(raw: libc::ssize_t, value: RawBuf) -> Result<(), Error> {
    if result(raw)? == crate::num::usize_from(value.len) { Ok(()) } else { Err(Errno::IO.into()) }
}

/// Reads extended attribute `name` on `path` into `buf`.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
#[cfg(xattr)]
pub(crate) unsafe fn getxattr(path: &CStr, name: &CStr, buf: RawBuf) -> Result<usize, Error> {
    #[cfg(target_os = "freebsd")]
    let (space, name) = attribute(name)?;
    let get = |data, len| {
        // SAFETY: `path` and `name` are NUL-terminated, and `read_whole`
        // passes `len` writable bytes.
        result(unsafe {
            core::cfg_select! {
                target_os = "freebsd" => libc::extattr_get_file(path.as_ptr(), space, name, data, len),
                _ => libc::getxattr(path.as_ptr(), name.as_ptr(), data, len),
            }
        })
    };
    // SAFETY: the caller's contract.
    unsafe { read_whole(buf, get) }
}

/// Reads extended attribute `name` on open `fd` into `buf`.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
#[cfg(xattr)]
pub(super) unsafe fn fgetxattr(
    fd: BorrowedFd<'_>,
    name: &CStr,
    buf: RawBuf,
) -> Result<usize, Error> {
    let fd = fd.as_raw_fd();
    #[cfg(target_os = "freebsd")]
    let (space, name) = attribute(name)?;
    let get = |data, len| {
        // SAFETY: as for `getxattr`; `fd` is borrowed for the calls.
        result(unsafe {
            core::cfg_select! {
                target_os = "freebsd" => libc::extattr_get_fd(fd, space, name, data, len),
                _ => libc::fgetxattr(fd, name.as_ptr(), data, len),
            }
        })
    };
    // SAFETY: the caller's contract.
    unsafe { read_whole(buf, get) }
}

/// `setxattr`'s flags. FreeBSD has none, so the engine refuses the policies
/// that need one.
#[cfg(target_os = "netbsd")]
const fn flags_raw(flags: XattrFlags) -> libc::c_int {
    match flags {
        XattrFlags::ReplaceOrCreate => 0,
        XattrFlags::Create => libc::XATTR_CREATE,
        XattrFlags::Replace => libc::XATTR_REPLACE,
    }
}

#[cfg(target_os = "netbsd")]
unsafe extern "C" {
    /// `<sys/xattr.h>`; `libc` leaves the flags out.
    #[link_name = "setxattr"]
    fn setxattr_flags(
        path: *const libc::c_char,
        name: *const libc::c_char,
        value: *const libc::c_void,
        size: libc::size_t,
        flags: libc::c_int,
    ) -> libc::c_int;
}

/// Sets extended attribute `name` on `path` to `value`.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
#[cfg(xattr)]
pub(crate) unsafe fn setxattr(
    path: &CStr,
    name: &CStr,
    value: RawBuf,
    flags: XattrFlags,
) -> Result<(), Error> {
    let (data, len) = (value.ptr.as_ptr().cast(), crate::num::usize_from(value.len));
    core::cfg_select! {
        target_os = "freebsd" => {
            let XattrFlags::ReplaceOrCreate = flags else {
                return Err(Error::new(ErrorKind::Unsupported));
            };
            let (space, name) = attribute(name)?;
            // SAFETY: `path` and `name` are NUL-terminated, and `value` is
            // readable for its length.
            let raw = unsafe { libc::extattr_set_file(path.as_ptr(), space, name, data, len) };
            stored(raw, value)
        }
        _ => {
            // SAFETY: `path` and `name` are NUL-terminated, and `value` is
            // readable for its length.
            let raw = unsafe {
                setxattr_flags(path.as_ptr(), name.as_ptr(), data, len, flags_raw(flags))
            };
            checked(raw)
        }
    }
}

/// Sets extended attribute `name` on open `fd` to `value`.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
#[cfg(xattr)]
pub(super) unsafe fn fsetxattr(
    fd: BorrowedFd<'_>,
    name: &CStr,
    value: RawBuf,
    flags: XattrFlags,
) -> Result<(), Error> {
    let fd = fd.as_raw_fd();
    let (data, len) = (value.ptr.as_ptr().cast(), crate::num::usize_from(value.len));
    core::cfg_select! {
        target_os = "freebsd" => {
            let XattrFlags::ReplaceOrCreate = flags else {
                return Err(Error::new(ErrorKind::Unsupported));
            };
            let (space, name) = attribute(name)?;
            // SAFETY: as for `setxattr`; `fd` is borrowed for the call.
            stored(unsafe { libc::extattr_set_fd(fd, space, name, data, len) }, value)
        }
        _ => {
            // SAFETY: as for `setxattr`; `fd` is borrowed for the call.
            checked(unsafe { libc::fsetxattr(fd, name.as_ptr(), data, len, flags_raw(flags)) })
        }
    }
}

/// Zero, or `errno`.
#[cfg(target_os = "netbsd")]
fn checked(raw: libc::c_int) -> Result<(), Error> {
    if raw == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().into()) }
}

/// Writes a range back and waits for it (`fsync_range(2)` with `FDATASYNC`
/// and no `FDISKSYNC`, so no disk cache is flushed). The range ends at the
/// file's: a longer one is refused by some file systems, and an empty one
/// would mean the whole file.
#[cfg(target_os = "netbsd")]
pub(super) fn sync_file_range(fd: BorrowedFd<'_>, offset: u64, len: u64) -> Result<(), Error> {
    /// `<sys/fcntl.h>`; `libc` has neither.
    const FDATASYNC: libc::c_int = 0x0010;
    unsafe extern "C" {
        fn fsync_range(
            fd: libc::c_int,
            how: libc::c_int,
            start: libc::off_t,
            length: libc::off_t,
        ) -> libc::c_int;
    }
    let size = u64::try_from(rustix::fs::fstat(fd)?.st_size).map_err(|_| Errno::IO)?;
    let end = if len == 0 { size } else { size.min(offset.saturating_add(len)) };
    if offset >= end {
        return Ok(());
    }
    let invalid = |_| Error::new(ErrorKind::InvalidInput);
    let start = libc::off_t::try_from(offset).map_err(invalid)?;
    let length = libc::off_t::try_from(end.saturating_sub(offset)).map_err(invalid)?;
    // SAFETY: `fd` is borrowed for the call, which takes integers only.
    checked(unsafe { fsync_range(fd.as_raw_fd(), FDATASYNC, start, length) })
}

/// The futex call on `word`, private to this process, without a timeout.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
fn futex(
    word: &crate::process::FutexWord,
    op: libc::c_int,
    value: libc::c_int,
) -> Result<usize, Error> {
    let op = op | libc::FUTEX_PRIVATE_FLAG;
    #[cfg(target_os = "netbsd")]
    // SAFETY: `word` is a live, pinned 32-bit word, and neither operation
    // uses the null timeout or second address.
    let raw = unsafe {
        /// `<sys/syscall.h>`; the C library has no wrapper.
        const SYS_FUTEX: libc::c_int = 166;
        let null = core::ptr::null::<libc::c_void>();
        libc::syscall(SYS_FUTEX, word.as_ptr(), op, value, null, null, 0_i32, 0_i32)
    };
    #[cfg(target_os = "openbsd")]
    // SAFETY: as above.
    let raw = unsafe {
        libc::futex(word.as_ptr().cast_mut(), op, value, core::ptr::null(), core::ptr::null_mut())
    };
    usize::try_from(raw).map_err(|_| std::io::Error::last_os_error().into())
}

/// Sleeps while `word` equals `expected`, until a wake.
///
/// # Errors
///
/// [`ErrorKind::WouldBlock`] if it already differs.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
pub(crate) fn futex_wait(word: &crate::process::FutexWord, expected: u32) -> Result<u32, Error> {
    let mut slept = false;
    loop {
        match futex(word, libc::FUTEX_WAIT, expected.cast_signed()) {
            Ok(_) => return Ok(0),
            // A signal ended the sleep: sleep on unless the word changed.
            Err(error) if error.os_code() == libc::EINTR => slept = true,
            Err(error) if slept && error.kind() == ErrorKind::WouldBlock => return Ok(0),
            Err(error) => return Err(error),
        }
    }
}

/// Wakes up to `max_waiters` waiters on `word` and returns how many.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
pub(crate) fn futex_wake(word: &crate::process::FutexWord, max_waiters: u32) -> Result<u32, Error> {
    let most = i32::try_from(max_waiters).unwrap_or(i32::MAX);
    let woken = futex(word, libc::FUTEX_WAKE, most)?;
    u32::try_from(woken).map_err(|_| Error::new(ErrorKind::Other))
}
