//! Writeback, read-ahead and NTFS extended attributes, on pool workers.

use core::ffi::CStr;
use core::mem::offset_of;
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_FULL_EA_INFORMATION, FILE_GET_EA_INFORMATION, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
    NtFlushBuffersFileEx, NtQueryEaFile, NtSetEaFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, NTSTATUS, RtlNtStatusToDosError, STATUS_NO_EAS_ON_FILE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_EA, FILE_WRITE_EA, SYNCHRONIZE};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::FLUSH_FLAGS_FILE_DATA_ONLY;

use super::{Direction, Local, is_synchronous, open_relative, probe_direct, transfer_at};
use crate::buf::CpuView;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{FileAdvice, SyncRangeFlags, XattrFlags};
use crate::path::KernelPath;
use crate::sys::RawBuf;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

fn nt(status: NTSTATUS) -> Result<(), Error> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: pure translation of a returned NT status.
    Err(Error::from_win32(unsafe { RtlNtStatusToDosError(status) }))
}

/// Writes the file's dirty cached data back and waits for it, without
/// metadata and without flushing the device's cache. Windows takes no
/// range: the whole file includes the one asked for, and a completed
/// write-back includes each step `flags` can name.
pub(crate) fn sync_range(handle: BorrowedHandle<'_>, flags: SyncRangeFlags) -> Result<(), Error> {
    if flags.is_empty() {
        return Ok(());
    }
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for the call, `status` is writable, and no
    // parameters are passed. The call is synchronous.
    nt(unsafe {
        NtFlushBuffersFileEx(
            handle.as_raw_handle(),
            FLUSH_FLAGS_FILE_DATA_ONLY,
            ptr::null(),
            0,
            &raw mut status,
        )
    })
}

/// The most [`will_need`] reads, so that one hint does not hold a worker for
/// the length of a large file.
const READ_AHEAD_MAX: u64 = 64 << 20;
const READ_AHEAD_CHUNK: u32 = 256 << 10;

/// Refuses all but [`FileAdvice::WillNeed`]: Windows fixes the access
/// pattern when it opens a file and drops cached pages on no request.
pub(crate) const fn validate_advice(advice: FileAdvice) -> Result<(), Error> {
    match advice {
        FileAdvice::WillNeed => Ok(()),
        FileAdvice::Normal
        | FileAdvice::Random
        | FileAdvice::Sequential
        | FileAdvice::DontNeed
        | FileAdvice::NoReuse => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Whether [`will_need`] helps `handle` and leaves it as it was: a read
/// moves a synchronous handle's file pointer, and one that bypasses the
/// cache fills nothing.
pub(crate) fn reads_ahead(handle: BorrowedHandle<'_>) -> bool {
    is_synchronous(handle.as_raw_handle()) == Some(false)
        && matches!(probe_direct(handle), Ok(None))
}

/// Fills the file cache by reading the start of the range, up to
/// [`READ_AHEAD_MAX`]. A mapping with `PrefetchVirtualMemory` would copy
/// nothing, but fails other users' truncation while it exists.
pub(crate) fn will_need(
    handle: BorrowedHandle<'_>,
    offset: u64,
    len: u64,
    local: &Local,
) -> Result<(), Error> {
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    let event = local.event().ok_or(Error::new(ErrorKind::Other))?;
    // Allocated for the job: a hint is rare, and a buffer kept for each
    // worker would stay idle.
    let mut scratch = crate::fallible::boxed_slice(usize_from(READ_AHEAD_CHUNK), |_| 0_u8)?;
    let ptr = NonNull::from(&mut *scratch).cast::<u8>();
    let mut left = if len == 0 { READ_AHEAD_MAX } else { len.min(READ_AHEAD_MAX) };
    let mut at = offset;
    while left > 0 {
        let want = left.min(u64::from(READ_AHEAD_CHUNK));
        let want = usize::try_from(want).map_err(|_| invalid())?;
        let read = match transfer_at(
            handle.as_raw_handle(),
            RawBuf::new(ptr, want),
            at,
            Direction::Read,
            event,
        ) {
            // The end of the file.
            Ok(0) => break,
            Ok(read) => u64::from(read),
            // Another handle locked part of the range: a hint gives way.
            Err(error) if error.os_code() == ERROR_LOCK_VIOLATION.cast_signed() => break,
            Err(error) => return Err(error),
        };
        left = left.saturating_sub(read);
        at = at.checked_add(read).ok_or_else(invalid)?;
    }
    Ok(())
}

/// The fixed part of `FILE_FULL_EA_INFORMATION` (`wdm.h`). The name, its NUL
/// and the value follow.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct EaHeader {
    next: u32,
    flags: u8,
    name_len: u8,
    value_len: u16,
}

const EA_NAME: usize = offset_of!(FILE_FULL_EA_INFORMATION, EaName);
const EA_LIST_NAME: usize = offset_of!(FILE_GET_EA_INFORMATION, EaName);
const _: () = {
    assert!(size_of::<EaHeader>() == EA_NAME);
    assert!(offset_of!(EaHeader, next) == offset_of!(FILE_FULL_EA_INFORMATION, NextEntryOffset));
    assert!(offset_of!(EaHeader, flags) == offset_of!(FILE_FULL_EA_INFORMATION, Flags));
    assert!(offset_of!(EaHeader, name_len) == offset_of!(FILE_FULL_EA_INFORMATION, EaNameLength));
    assert!(offset_of!(EaHeader, value_len) == offset_of!(FILE_FULL_EA_INFORMATION, EaValueLength));
    assert!(offset_of!(FILE_GET_EA_INFORMATION, NextEntryOffset) == 0);
    assert!(offset_of!(FILE_GET_EA_INFORMATION, EaNameLength) == 4);
    assert!(EA_LIST_NAME == 5);
};

/// The longest name [MS-FSCC] 2.4.16 allows.
const EA_NAME_MAX: usize = 254;
/// One entry of any size, in the words its alignment asks for. Allocated
/// for each call: at 64 KiB it is too large for a worker's stack, and
/// attribute calls are too rare to keep one for each worker.
const EA_ENTRY_WORDS: usize = (EA_NAME + EA_NAME_MAX + 1 + 0xFFFF).div_ceil(4);

/// The name's bytes and length, if [MS-FSCC] 2.4.16 allows them.
fn ea_name(name: &CStr) -> Result<(&[u8], u8), Error> {
    let bytes = name.to_bytes();
    let banned = |byte: &u8| !(b' '..=b'~').contains(byte) || br#"\/:*?"<>|,+=[];"#.contains(byte);
    if bytes.is_empty() || bytes.len() > EA_NAME_MAX || bytes.iter().any(banned) {
        return Err(invalid());
    }
    Ok((bytes, u8::try_from(bytes.len()).map_err(|_| invalid())?))
}

/// Checks an attribute read before a worker runs it. The kernel's record
/// goes through this process, so the buffer must be one the CPU may store to.
pub(crate) fn validate_get(name: &KernelPath, view: CpuView) -> Result<(), Error> {
    ea_name(name.as_c_str())?;
    match view {
        CpuView::ReadWrite => Ok(()),
        CpuView::Read | CpuView::Kernel => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Checks an attribute write before a worker runs it. Windows sets a value
/// whether or not there was one, and deletes the attribute for an empty
/// one, so it cannot express the other policies or an empty value.
pub(crate) fn validate_set(
    name: &KernelPath,
    view: CpuView,
    len: u32,
    flags: XattrFlags,
) -> Result<(), Error> {
    ea_name(name.as_c_str())?;
    if u16::try_from(len).is_err() {
        return Err(invalid());
    }
    match (view, flags) {
        (CpuView::Read | CpuView::ReadWrite, XattrFlags::ReplaceOrCreate) if len != 0 => Ok(()),
        (
            CpuView::Read | CpuView::ReadWrite | CpuView::Kernel,
            XattrFlags::ReplaceOrCreate | XattrFlags::Create | XattrFlags::Replace,
        ) => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// The drive letter and the rest of a path like `C:\dir\file`. Any other
/// form names a server, a device or this process's current directory.
fn split_drive(path: &CStr) -> Result<(u8, &str), Error> {
    let path = path.to_str().map_err(|_| invalid())?;
    let (drive, rest) = match path.as_bytes() {
        [drive, b':', b'\\' | b'/', _, ..] if drive.is_ascii_alphabetic() => {
            (*drive, path.get(3..).ok_or_else(invalid)?)
        }
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    for name in rest.split(['\\', '/']) {
        super::check_name(name)?;
    }
    Ok((drive, rest))
}

/// Refuses a path [`open_path`] does not open.
pub(crate) fn validate_path(path: &KernelPath) -> Result<(), Error> {
    split_drive(path.as_c_str()).map(drop)
}

/// Opens an existing file by its drive path on a local disk, for the EA
/// right `access`. No reparse point on the way is followed.
fn open_path(path: &CStr, access: u32) -> Result<OwnedHandle, Error> {
    use std::os::windows::io::FromRawHandle as _;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, GetDriveTypeW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOTE;

    let (drive, rest) = split_drive(path)?;
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // Asked first, so that opening the root never waits for a server.
    // SAFETY: the root is NUL-terminated.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    // SAFETY: the root is NUL-terminated, and nothing else is passed.
    let raw = unsafe {
        CreateFileW(
            root.as_ptr(),
            FILE_TRAVERSE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(Error::from_win32(super::last_error()));
    }
    // SAFETY: a new handle that nothing else owns.
    let root = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut wide = crate::fallible::vec(rest.len())?;
    // At most one unit for each UTF-8 byte: no growth.
    wide.extend(
        rest.encode_utf16()
            .map(|unit| if unit == u16::from(b'/') { u16::from(b'\\') } else { unit }),
    );
    let access = access | SYNCHRONIZE;
    open_relative(
        root.as_handle(),
        &mut wide,
        access,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT,
        super::Opening::SHARED,
    )
}

/// Reads the attribute `name` into `buf` and returns its length, which is
/// all an empty `buf` asks for.
///
/// # Safety
///
/// `buf` must be exclusively owned, valid for `buf.len` bytes and storable
/// by the CPU ([`validate_get`]).
pub(crate) unsafe fn fgetxattr(
    handle: BorrowedHandle<'_>,
    name: &CStr,
    buf: RawBuf,
) -> Result<u32, Error> {
    let (name, name_len) = ea_name(name)?;
    let mut list = [0_u32; (EA_LIST_NAME + EA_NAME_MAX + 1).div_ceil(4)];
    let list_bytes: &mut [u8] = bytemuck::cast_slice_mut(&mut list);
    // `NextEntryOffset` stays zero: one entry.
    *list_bytes.get_mut(4).ok_or_else(invalid)? = name_len;
    list_bytes
        .get_mut(EA_LIST_NAME..)
        .and_then(|rest| rest.get_mut(..name.len()))
        .ok_or_else(invalid)?
        .copy_from_slice(name);
    let list_len = u32::try_from(EA_LIST_NAME).map_err(|_| invalid())?;
    let list_len = list_len.checked_add(u32::from(name_len) + 1).ok_or_else(invalid)?;

    let mut entry = crate::fallible::boxed_slice(EA_ENTRY_WORDS, |_| 0_u32)?;
    let entry_bytes: &mut [u8] = bytemuck::cast_slice_mut(&mut entry);
    let entry_len = u32::try_from(entry_bytes.len()).map_err(|_| invalid())?;
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for the call, which is synchronous; the
    // entry is aligned and writable for its length, the list readable.
    let result = unsafe {
        NtQueryEaFile(
            handle.as_raw_handle(),
            &raw mut status,
            entry_bytes.as_mut_ptr().cast(),
            entry_len,
            1,
            list.as_ptr().cast(),
            list_len,
            ptr::null(),
            1,
        )
    };
    if result == STATUS_NO_EAS_ON_FILE {
        return Err(Error::new(ErrorKind::NotFound));
    }
    nt(result)?;
    let malformed = || Error::new(ErrorKind::Other);
    let header: EaHeader =
        bytemuck::pod_read_unaligned(entry_bytes.get(..EA_NAME).ok_or_else(malformed)?);
    // NTFS reports a name it does not have with an empty value, which no
    // attribute can hold.
    if header.value_len == 0 {
        return Err(Error::new(ErrorKind::NotFound));
    }
    let value = entry_bytes
        .get(EA_NAME..)
        .and_then(|rest| rest.get(usize::from(header.name_len).checked_add(1)?..))
        .and_then(|rest| rest.get(..usize::from(header.value_len)))
        .ok_or_else(malformed)?;
    if buf.len != 0 {
        if value.len() > usize_from(buf.len) {
            return Err(Error::from_win32(ERROR_INSUFFICIENT_BUFFER));
        }
        // SAFETY: the caller's contract covers `buf`, checked to be long
        // enough; the entry is this call's own allocation.
        unsafe { ptr::copy_nonoverlapping(value.as_ptr(), buf.ptr.as_ptr(), value.len()) };
    }
    Ok(u32::from(header.value_len))
}

/// Sets the attribute `name` to `value`, replacing any it had.
///
/// # Safety
///
/// `value` must be valid for `value.len` initialized bytes the CPU may load
/// ([`validate_set`]), which nothing writes during the call.
pub(crate) unsafe fn fsetxattr(
    handle: BorrowedHandle<'_>,
    name: &CStr,
    value: RawBuf,
) -> Result<(), Error> {
    let (name, name_len) = ea_name(name)?;
    let value_len = u16::try_from(value.len).map_err(|_| invalid())?;
    let header = EaHeader { next: 0, flags: 0, name_len, value_len };
    let mut entry = crate::fallible::boxed_slice(EA_ENTRY_WORDS, |_| 0_u32)?;
    let entry_bytes: &mut [u8] = bytemuck::cast_slice_mut(&mut entry);
    let value_at = (EA_NAME + 1).checked_add(name.len()).ok_or_else(invalid)?;
    let end = value_at.checked_add(usize::from(value_len)).ok_or_else(invalid)?;
    entry_bytes
        .get_mut(..EA_NAME)
        .ok_or_else(invalid)?
        .copy_from_slice(bytemuck::bytes_of(&header));
    entry_bytes
        .get_mut(EA_NAME..)
        .and_then(|rest| rest.get_mut(..name.len()))
        .ok_or_else(invalid)?
        .copy_from_slice(name);
    let room = entry_bytes.get_mut(value_at..end).ok_or_else(invalid)?;
    // SAFETY: the caller's contract covers `value`; `room` has its length
    // and is this call's own allocation.
    unsafe {
        ptr::copy_nonoverlapping(value.ptr.as_ptr(), room.as_mut_ptr(), usize::from(value_len));
    }
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for the call, which is synchronous; the
    // entry is aligned and readable for `end` bytes.
    nt(unsafe {
        NtSetEaFile(
            handle.as_raw_handle(),
            &raw mut status,
            entry_bytes.as_ptr().cast(),
            u32::try_from(end).map_err(|_| invalid())?,
        )
    })
}

/// [`fgetxattr`] on the file at `path` ([`validate_path`]).
///
/// # Safety
///
/// As for [`fgetxattr`].
pub(crate) unsafe fn getxattr(path: &CStr, name: &CStr, buf: RawBuf) -> Result<u32, Error> {
    let file = open_path(path, FILE_READ_EA)?;
    // SAFETY: the caller's contract.
    unsafe { fgetxattr(file.as_handle(), name, buf) }
}

/// [`fsetxattr`] on the file at `path` ([`validate_path`]).
///
/// # Safety
///
/// As for [`fsetxattr`].
pub(crate) unsafe fn setxattr(path: &CStr, name: &CStr, value: RawBuf) -> Result<(), Error> {
    let file = open_path(path, FILE_WRITE_EA)?;
    // SAFETY: the caller's contract.
    unsafe { fsetxattr(file.as_handle(), name, value) }
}
