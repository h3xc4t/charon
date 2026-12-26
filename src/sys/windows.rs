//! Direct Win32 calls: shared helpers, and the operations blocking-pool
//! workers perform.
//!
//! Run by the native Windows suites (`docs/native-runs.md`).
#![allow(unsafe_code, reason = "Win32 system calls")]

use core::ptr::{self, NonNull};
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, BorrowedHandle, BorrowedSocket, FromRawHandle, OwnedHandle, RawHandle,
};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, GetLastError, HANDLE,
};
use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SEGMENT_ELEMENT, FILE_TYPE_DISK, FlushFileBuffers, GetFileType, ReadFile, ReadFileScatter,
    WriteFile, WriteFileGather,
};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::core::BOOL;

use super::{RawBuf, RawBufs, Request};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::resource::ResourceKind;
pub(crate) mod files;
pub(crate) mod handles;
pub(crate) use handles::peer_identity;
pub(crate) mod links;
pub(crate) mod message;
pub(crate) mod readiness;
pub(crate) mod serial;
pub(crate) use serial::drain_serial;
pub(crate) mod spawn;
use crate::slab::PageSize;

/// Commits `len` zeroed, readable and writable bytes for a slab.
pub(crate) fn map_anonymous(len: usize, pages: PageSize) -> Result<NonNull<u8>, Error> {
    use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualAlloc};
    if pages == PageSize::Giant {
        return vm::map_nonpaged(len, pages, None);
    }
    let flags = slab_allocation_flags(pages)?;
    // SAFETY: a new allocation at an address the system chooses replaces
    // nothing that exists.
    let address = unsafe { VirtualAlloc(ptr::null(), len, flags, PAGE_READWRITE) };
    NonNull::new(address.cast()).ok_or_else(|| Error::from_win32(last_error()))
}

fn slab_allocation_flags(pages: PageSize) -> Result<u32, Error> {
    use windows_sys::Win32::System::Memory::{
        GetLargePageMinimum, MEM_COMMIT, MEM_LARGE_PAGES, MEM_RESERVE,
    };
    Ok(match pages {
        PageSize::Base => MEM_RESERVE | MEM_COMMIT,
        PageSize::Huge | PageSize::Giant => {
            // SAFETY: this query has no pointer or process-state side effects.
            let minimum = unsafe { GetLargePageMinimum() };
            if minimum != pages.bytes() {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES
        }
    })
}

/// Maps a slab with Windows' NUMA-node preference.
pub(crate) fn map_anonymous_on_node(
    len: usize,
    pages: PageSize,
    node: u32,
) -> Result<NonNull<u8>, Error> {
    use windows_sys::Win32::System::{
        Memory::{PAGE_READWRITE, VirtualAllocExNuma},
        Threading::GetCurrentProcess,
    };
    if pages == PageSize::Giant {
        return vm::map_nonpaged(len, pages, Some(node));
    }
    let flags = slab_allocation_flags(pages)?;
    // SAFETY: GetCurrentProcess returns a process pseudohandle requiring no close.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the OS chooses the address of a new mapping in our process.
    let address =
        unsafe { VirtualAllocExNuma(process, ptr::null(), len, flags, PAGE_READWRITE, node) };
    NonNull::new(address.cast()).ok_or_else(|| Error::from_win32(last_error()))
}

/// The system's page size.
pub(crate) fn page_size() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is writable.
    unsafe { GetSystemInfo(&raw mut info) };
    usize::try_from(info.dwPageSize).unwrap_or(usize::MAX)
}

/// Hints that the process will need the pages in `buf`.
///
/// # Safety
///
/// `buf` spans whole accessible pages kept alive throughout the call.
pub(crate) unsafe fn prefetch(buf: RawBuf) -> Result<u32, Error> {
    use windows_sys::Win32::System::Memory::{PrefetchVirtualMemory, WIN32_MEMORY_RANGE_ENTRY};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let range = WIN32_MEMORY_RANGE_ENTRY {
        VirtualAddress: buf.ptr.as_ptr().cast(),
        NumberOfBytes: usize_from(buf.len),
    };
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the one range record and its checked pages outlive the call.
    let result = unsafe { PrefetchVirtualMemory(process, 1, &raw const range, 0) };
    check(result).map(|()| 0).map_err(Error::from_win32)
}

/// Discards the contents of the pages in `buf` (`DiscardVirtualMemory`):
/// each page then reads back as its old bytes or as zero.
///
/// # Safety
///
/// `buf` spans whole committed pages kept alive throughout the call, and
/// nothing reads their old contents afterwards: the buffer's memory
/// belongs to the operation, and memory beside it in a rounded range is
/// the caller's to discard ([`AdviseVouch`](crate::op::AdviseVouch)).
pub(crate) unsafe fn discard(buf: RawBuf) -> Result<u32, Error> {
    use windows_sys::Win32::System::Memory::DiscardVirtualMemory;

    // SAFETY: the caller's contract; the call reads and writes no Rust
    // memory and returns a Win32 error code.
    let code = unsafe { DiscardVirtualMemory(buf.ptr.as_ptr().cast(), usize_from(buf.len)) };
    if code == 0 { Ok(0) } else { Err(Error::from_win32(code)) }
}

pub(crate) mod vm;
pub(crate) use vm::{Left, commit, decommit, map_file, placeholders, reserve, unmap_file};

/// Releases what [`map_anonymous`] committed or [`reserve`] reserved:
/// every allocation, view and placeholder lying wholly inside the range
/// ([`vm::release`]).
///
/// # Safety
///
/// `address` and `len` are what one `map_anonymous` or `reserve` call
/// returned and was given, or a page-aligned range inside it, not
/// released yet, and nothing (no reference, no in-flight operation) uses
/// any of it any more.
pub(crate) unsafe fn unmap(address: NonNull<u8>, len: usize) -> Result<(), Error> {
    // SAFETY: the caller's contract.
    unsafe { vm::release(address, len) }
}

/// The calling thread's last Win32 error code.
pub(crate) fn last_error() -> u32 {
    // SAFETY: reads thread-local state only.
    unsafe { GetLastError() }
}

/// Turns a Win32 `BOOL` result into the last error code on failure.
pub(crate) fn check(result: BOOL) -> Result<(), u32> {
    if result == 0 { Err(last_error()) } else { Ok(()) }
}

/// Splits a file offset into the low and high halves `OVERLAPPED` wants.
pub(crate) fn split_offset(offset: u64) -> (u32, u32) {
    crate::num::split_u64(offset)
}

/// A socket viewed as the file handle it is, for as long as the socket is
/// borrowed.
pub(crate) fn socket_as_handle(socket: BorrowedSocket<'_>) -> BorrowedHandle<'_> {
    let raw: RawHandle =
        ptr::without_provenance_mut(usize::try_from(socket.as_raw_socket()).unwrap_or(usize::MAX));
    // SAFETY: a socket is a valid file handle for as long as the socket
    // borrow lives, and the returned borrow carries that lifetime.
    unsafe { BorrowedHandle::borrow_raw(raw) }
}

/// What `handle` is, for registration: `GetFileType`, the
/// directory attribute of a disk file, and for a socket `SO_TYPE` and
/// `SO_ACCEPTCONN`. A pipe that is not a socket is
/// [`Sequential`](ResourceKind::Sequential), and so is a handle of no type
/// Windows knows (`FILE_TYPE_UNKNOWN`: a device such as a TAP adapter),
/// as on Unix. Asking whether a pipe is a socket starts Winsock
/// (`winsock`): before `WSAStartup` every handle would answer
/// `WSANOTINITIALISED`.
///
/// # Errors
///
/// If `GetFileType` or `GetFileInformationByHandle` fails, if Winsock
/// cannot start, or if a socket's options cannot be read.
pub(crate) fn classify(
    handle: BorrowedHandle<'_>,
    winsock: &super::lookup::Winsock,
) -> Result<ResourceKind, Error> {
    use windows_sys::Win32::Foundation::{NO_ERROR, SetLastError};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_TYPE_CHAR, FILE_TYPE_PIPE,
        FILE_TYPE_UNKNOWN, GetFileInformationByHandle,
    };
    // SAFETY: writes thread-local state only. Cleared so that an unknown
    // type is not mistaken for a failure left over from an earlier call.
    unsafe { SetLastError(NO_ERROR) };
    // SAFETY: the handle is valid for the duration of the borrow.
    let file_type = unsafe { GetFileType(handle.as_raw_handle()) };
    if file_type == FILE_TYPE_UNKNOWN {
        // Unknown is also how `GetFileType` fails; only the last error
        // tells the two apart.
        let code = last_error();
        return if code == NO_ERROR {
            Ok(ResourceKind::Sequential)
        } else {
            Err(Error::from_win32(code))
        };
    }
    if file_type == FILE_TYPE_DISK {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is valid for the duration of the borrow, and
        // `info` is writable for the call.
        check(unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) })
            .map_err(Error::from_win32)?;
        return Ok(if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            ResourceKind::Seekable
        } else {
            ResourceKind::Directory
        });
    }
    if file_type == FILE_TYPE_CHAR {
        return Ok(ResourceKind::Sequential);
    }
    if file_type == FILE_TYPE_PIPE {
        winsock.start()?;
        return classify_pipe(handle);
    }
    // `FILE_TYPE_REMOTE`, unused by Windows, or a type newer than this
    // code: no offset is known, so no positional transfer is offered.
    Ok(ResourceKind::Sequential)
}

/// Classifies a pipe, IP UDP socket, IP, `AF_UNIX` or Hyper-V stream, or
/// another connected stream whose peer process is known. Only IP, `AF_UNIX`
/// and Hyper-V streams can be registered as listeners.
fn classify_pipe(handle: BorrowedHandle<'_>) -> Result<ResourceKind, Error> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_ACCEPTCONN, SO_TYPE, SOCK_DGRAM, SOL_SOCKET, WSAENOTSOCK,
    };
    match socket_option(handle, SOL_SOCKET, SO_TYPE) {
        Ok(SOCK_DGRAM) => {
            return message::udp_domain(handle)
                .map(|_| ResourceKind::Datagram)
                .ok_or(Error::new(ErrorKind::Unsupported));
        }
        Ok(_) => {}
        Err(error) if error.os_code() == WSAENOTSOCK => return Ok(ResourceKind::Sequential),
        Err(error) => return Err(error),
    }
    let local = matches!(
        stream_domain(handle),
        Some(crate::op::SocketDomain::Unix | crate::op::SocketDomain::HyperV)
    );
    if !ip_stream(handle) && !local {
        return handles::peer_pid(handle)
            .map(|_| ResourceKind::Sequential)
            .map_err(|_| Error::new(ErrorKind::Unsupported));
    }
    if socket_option(handle, SOL_SOCKET, SO_ACCEPTCONN)? != 0 {
        return Ok(ResourceKind::Listener);
    }
    Ok(ResourceKind::Sequential)
}

/// What a zero-byte receive on `handle` means, by `SO_TYPE`.
///
/// Anything that is not a message socket, including a handle that is
/// not a socket or whose type cannot be read, reads zero bytes only at
/// its end; that answer is the one that never loops.
pub(crate) fn zero_read(handle: BorrowedHandle<'_>) -> super::ZeroRead {
    use windows_sys::Win32::Networking::WinSock::{
        SO_TYPE, SOCK_DGRAM, SOCK_RAW, SOCK_RDM, SOL_SOCKET,
    };
    match socket_option(handle, SOL_SOCKET, SO_TYPE) {
        Ok(kind) if kind == SOCK_DGRAM || kind == SOCK_RAW || kind == SOCK_RDM => {
            super::ZeroRead::EmptyMessage
        }
        Ok(_) | Err(_) => super::ZeroRead::EndOfStream,
    }
}

/// Whether `handle` is a socket, by whether it has a `SO_TYPE`. Winsock
/// must have started, or every handle reads as not a socket.
pub(crate) fn is_socket(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{SO_TYPE, SOL_SOCKET};
    socket_option(handle, SOL_SOCKET, SO_TYPE).is_ok()
}

/// Whether both handles name one kernel object, as duplicates do.
pub(crate) fn same_object(first: BorrowedHandle<'_>, second: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Foundation::CompareObjectHandles;
    // SAFETY: both handles are open for their borrows.
    unsafe { CompareObjectHandles(first.as_raw_handle(), second.as_raw_handle()) != 0 }
}

/// `getsockopt(level, option)` for an integer option.
fn socket_option(handle: BorrowedHandle<'_>, level: i32, option: i32) -> Result<i32, Error> {
    use windows_sys::Win32::Networking::WinSock::{WSAGetLastError, getsockopt};
    let mut value: i32 = 0;
    let mut len = i32::try_from(size_of::<i32>()).unwrap_or(i32::MAX);
    // SAFETY: the handle is valid for the duration of the borrow; `value`
    // and `len` are writable for the call, and `len` is `value`'s size.
    let result = unsafe {
        getsockopt(
            handle.as_raw_handle().addr(),
            level,
            option,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    if result != 0 {
        // SAFETY: reads Winsock's thread-local last error.
        let code = unsafe { WSAGetLastError() };
        return Err(Error::from_win32(code.cast_unsigned()));
    }
    Ok(value)
}

/// Whether `handle`, classified as `found`, may be registered as `wanted`:
/// only the same kind, since Windows tells every kind apart.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) fn accepts(
    _handle: BorrowedHandle<'_>,
    found: ResourceKind,
    wanted: ResourceKind,
) -> Result<bool, Error> {
    Ok(found == wanted)
}

/// Whether `handle` is a file on disk, not a directory, that reaches
/// `end`: the check a view on the caller's word needs, whose word keeps
/// it so.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if it is not, or the system's error.
pub(crate) fn reaches(handle: BorrowedHandle<'_>, end: u64) -> Result<(), Error> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
        GetFileSizeEx,
    };
    let invalid = || Error::new(ErrorKind::InvalidInput);
    is_disk(handle)?.ok_or(invalid())?;
    // SAFETY: an all-zero record is a valid value of this plain C struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: the handle is open for the borrow and `info` is writable.
    check(unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) })
        .map_err(Error::from_win32)?;
    (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0).ok_or(invalid())?;
    let mut size = 0_i64;
    // SAFETY: as above, for `size`.
    check(unsafe { GetFileSizeEx(handle.as_raw_handle(), &raw mut size) })
        .map_err(Error::from_win32)?;
    if u64::try_from(size).is_ok_and(|size| size >= end) { Ok(()) } else { Err(invalid()) }
}

/// Windows has no sealed files, so no view is sealed.
pub(crate) const fn sealed_for_reading(
    _handle: BorrowedHandle<'_>,
    _end: u64,
) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// Whether `handle` refers to storage, where an operation ends in bounded
/// time. Pipes, sockets and consoles can block indefinitely.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) fn is_disk(handle: BorrowedHandle<'_>) -> Result<bool, Error> {
    // SAFETY: the handle is valid for the duration of the borrow.
    Ok(unsafe { GetFileType(handle.as_raw_handle()) } == FILE_TYPE_DISK)
}

/// Only proven synchronous pipe handles can wait on a pool worker.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) fn pool_wait_descriptor(handle: BorrowedHandle<'_>) -> Result<bool, Error> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeInfo;
    // SAFETY: the handle is live and every output is optional.
    let pipe = unsafe {
        GetNamedPipeInfo(
            handle.as_raw_handle(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    Ok(pipe != 0 && is_synchronous(handle.as_raw_handle()) == Some(true))
}

/// A single Windows child name, in UTF-8 and at most 255 UTF-16 units.
fn child_name(path: &core::ffi::CStr) -> Result<&str, Error> {
    let invalid = Error::new(ErrorKind::InvalidInput);
    if path.to_bytes().len() > 255 * 3 {
        return Err(invalid);
    }
    let name = path.to_str().map_err(|_| invalid)?;
    check_name(name)?;
    Ok(name)
}

/// Refuses what is not a plain name of one directory entry.
fn check_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.ends_with(['.', ' '])
        || name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        || name.bytes().any(|byte| byte < b' ')
        || name.encode_utf16().count() > 255
    {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// Refuses unanchored paths, namespace syntax and non-disk handles.
pub(crate) fn validate_child(
    dir: Option<super::Target<'_>>,
    path: &crate::path::KernelPath,
) -> Result<(), Error> {
    let dir = dir.ok_or_else(|| Error::new(ErrorKind::Unsupported))?;
    child_name(path.as_c_str())?;
    if !is_disk(dir.descriptor)? {
        return Err(Error::new(ErrorKind::BadDescriptor));
    }
    Ok(())
}

/// Validates a `Statx` target: empty path describes `dir` itself; non-empty
/// path must be a single valid child name on a disk directory handle.
pub(crate) fn validate_stat_target(
    dir: Option<super::Target<'_>>,
    path: &crate::path::KernelPath,
) -> Result<(), Error> {
    let dir = dir.ok_or_else(|| Error::new(ErrorKind::Unsupported))?;
    if !path.as_c_str().to_bytes().is_empty() {
        child_name(path.as_c_str())?;
    }
    if !is_disk(dir.descriptor)? {
        return Err(Error::new(ErrorKind::BadDescriptor));
    }
    Ok(())
}

/// Rejects network redirectors and non-filesystem disk objects.
fn require_local_volume(directory: BorrowedHandle<'_>) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileFsDeviceInformation, NtQueryVolumeInformationFile,
    };
    use windows_sys::Wdk::System::SystemServices::{
        FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE, FILE_REMOTE_DEVICE_VSMB,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::Storage::FileSystem::FILE_DEVICE_DISK;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::Ioctl::FILE_DEVICE_DISK_FILE_SYSTEM;

    let mut status = IO_STATUS_BLOCK::default();
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    let size = u32::try_from(size_of::<FILE_FS_DEVICE_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: the live directory is borrowed, and both output objects are writable.
    let result = unsafe {
        NtQueryVolumeInformationFile(
            directory.as_raw_handle(),
            &raw mut status,
            (&raw mut device).cast(),
            size,
            FileFsDeviceInformation,
        )
    };
    if result < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(result) }));
    }
    if !matches!(device.DeviceType, FILE_DEVICE_DISK | FILE_DEVICE_DISK_FILE_SYSTEM)
        || device.Characteristics & (FILE_REMOTE_DEVICE | FILE_REMOTE_DEVICE_VSMB) != 0
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(())
}

/// How an entry is opened beside its access.
#[derive(Debug, Clone, Copy)]
struct Opening {
    /// Whether reparse points are traversed (without `OBJ_DONT_REPARSE`).
    follow_reparse: bool,
    /// What others may do with the entry meanwhile (`FILE_SHARE_*`).
    share: u32,
}

impl Opening {
    const SHARED: Self = Self {
        follow_reparse: false,
        share: windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
            | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
            | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
    };
    const FOLLOWING: Self = Self { follow_reparse: true, ..Self::SHARED };
    const EXCLUSIVE: Self = Self { share: 0, ..Self::SHARED };
}

/// Opens a child on a local disk without waiting for an oplock owner to
/// acknowledge a break.
fn open_child_mode(
    directory: BorrowedHandle<'_>,
    path: &core::ffi::CStr,
    access: u32,
    disposition: u32,
    options: u32,
    opening: Opening,
) -> Result<OwnedHandle, Error> {
    let name = child_name(path)?;
    let mut wide = [0; 255];
    for (unit, out) in name.encode_utf16().zip(&mut wide) {
        *out = unit;
    }
    let units = name.encode_utf16().count();
    let wide = wide.get_mut(..units).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    open_relative(directory, wide, access, disposition, options, opening)
}

/// [`open_child_mode`] for checked names joined by backslashes.
fn open_relative(
    directory: BorrowedHandle<'_>,
    path: &mut [u16],
    access: u32,
    disposition: u32,
    options: u32,
    opening: Opening,
) -> Result<OwnedHandle, Error> {
    require_local_volume(directory)?;
    open_named(Some(directory), path, access, disposition, options, opening)
}

/// Opens `path` from `directory`, or from the root of the NT namespace.
fn open_named(
    directory: Option<BorrowedHandle<'_>>,
    path: &mut [u16],
    access: u32,
    disposition: u32,
    options: u32,
    opening: Opening,
) -> Result<OwnedHandle, Error> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_COMPLETE_IF_OPLOCKED, NtCreateFile};
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let len = u16::try_from(path.len())
        .ok()
        .and_then(|len| len.checked_mul(2))
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    let name = UNICODE_STRING { Length: len, MaximumLength: len, Buffer: path.as_mut_ptr() };
    let obj_flags =
        OBJ_CASE_INSENSITIVE | if opening.follow_reparse { 0 } else { OBJ_DONT_REPARSE };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?,
        RootDirectory: directory.map_or(ptr::null_mut(), |directory| directory.as_raw_handle()),
        ObjectName: &raw const name,
        Attributes: obj_flags,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut status = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the attributes borrow the directory and UTF-16 buffer for
    // this call. Both output objects are writable. No optional buffers
    // are supplied.
    let result = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            opening.share,
            disposition,
            options | FILE_COMPLETE_IF_OPLOCKED,
            ptr::null(),
            0,
        )
    };
    if result < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(result) }));
    }
    // SAFETY: a successful NtCreateFile returned a new owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Opens a child on a local disk without following a reparse point or
/// waiting for an oplock owner to acknowledge a break.
fn open_child(
    directory: BorrowedHandle<'_>,
    path: &core::ffi::CStr,
    access: u32,
    disposition: u32,
    options: u32,
) -> Result<OwnedHandle, Error> {
    open_child_mode(directory, path, access, disposition, options, Opening::SHARED)
}

/// Creates a directory with inherited security. `FILE_CREATE` makes an
/// existing entry a collision, including a reparse point.
pub(crate) fn mkdir_at(directory: BorrowedHandle<'_>, path: &core::ffi::CStr) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    open_child(
        directory,
        path,
        SYNCHRONIZE,
        FILE_CREATE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )
    .map(drop)
}

/// Opens or creates a file with an overlapped, non-inheritable handle.
pub(crate) fn open_at(
    directory: BorrowedHandle<'_>,
    path: &core::ffi::CStr,
    access: crate::op::FileAccess,
    disposition: crate::op::Disposition,
    setup: crate::options::OpenSetup,
) -> Result<u32, Error> {
    use std::os::windows::io::IntoRawHandle as _;

    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_NO_INTERMEDIATE_BUFFERING, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_RANDOM_ACCESS, FILE_SEQUENTIAL_ONLY,
    };
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    use crate::op::{Disposition, FileAccess};
    use crate::options::{AccessPattern, CacheMode};

    // Directories can be read, as on Unix, and neither written nor created here.
    let kind = match (access, disposition) {
        (FileAccess::Read, Disposition::OpenExisting) => 0,
        _ => FILE_NON_DIRECTORY_FILE,
    };
    let access = match access {
        FileAccess::Read => GENERIC_READ,
        // `CreateFileW` adds this right too. `classify` needs it to register the handle.
        FileAccess::Write => GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FileAccess::ReadWrite => GENERIC_READ | GENERIC_WRITE,
    };
    let create_disp = match disposition {
        Disposition::OpenExisting => FILE_OPEN,
        Disposition::OpenOrCreate => FILE_OPEN_IF,
        Disposition::CreateNew => FILE_CREATE,
        Disposition::TruncateExisting => FILE_OVERWRITE,
        Disposition::CreateOrTruncate => FILE_OVERWRITE_IF,
    };
    let options =
        kind | match setup.cache {
            CacheMode::Cached => 0,
            CacheMode::Direct => FILE_NO_INTERMEDIATE_BUFFERING,
        } | match setup.pattern {
            AccessPattern::Unspecified => 0,
            AccessPattern::Sequential => FILE_SEQUENTIAL_ONLY,
            AccessPattern::Random => FILE_RANDOM_ACCESS,
        };
    let handle = open_child(directory, path, access, create_disp, options)?;
    // Normal file handles fit in the driver's existing 32-bit result.
    // Keep ownership until the conversion succeeds.
    let encoded = u32::try_from(handle.as_raw_handle().addr())
        .map_err(|_| Error::new(ErrorKind::Unsupported))?;
    let _raw = handle.into_raw_handle();
    Ok(encoded)
}

/// Raw NTFS metadata collected by [`statx`] and decoded by [`decode_metadata`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct WinStat {
    file_attributes: u32,
    reparse_tag: u32,
    end_of_file: i64,
    number_of_links: u32,
    index_number: i64,
    last_write_time: i64,
}

/// Queries basic, standard, internal and optional reparse-tag metadata on `handle`.
fn query_win_stat(handle: BorrowedHandle<'_>) -> Result<WinStat, Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_BASIC_INFORMATION, FILE_INTERNAL_INFORMATION, FILE_STANDARD_INFORMATION,
        FileBasicInformation, FileInternalInformation, FileStandardInformation,
        NtQueryInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo,
        GetFileInformationByHandleEx,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let raw = handle.as_raw_handle();
    let mut status = IO_STATUS_BLOCK::default();
    let mut basic = FILE_BASIC_INFORMATION::default();
    let basic_len = u32::try_from(size_of::<FILE_BASIC_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `raw` is borrowed live; `status` and `basic` are writable.
    let res = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut status,
            (&raw mut basic).cast(),
            basic_len,
            FileBasicInformation,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    let mut standard = FILE_STANDARD_INFORMATION::default();
    let std_len = u32::try_from(size_of::<FILE_STANDARD_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `raw` is borrowed live; `status` and `standard` are writable.
    let res = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut status,
            (&raw mut standard).cast(),
            std_len,
            FileStandardInformation,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    let mut internal = FILE_INTERNAL_INFORMATION::default();
    let int_len = u32::try_from(size_of::<FILE_INTERNAL_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `raw` is borrowed live; `status` and `internal` are writable.
    let res = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut status,
            (&raw mut internal).cast(),
            int_len,
            FileInternalInformation,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    let mut reparse_tag = 0;
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        let tag_len = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `raw` is borrowed live; `tag` is writable for `tag_len` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(raw, FileAttributeTagInfo, (&raw mut tag).cast(), tag_len)
        };
        if ok != 0 {
            reparse_tag = tag.ReparseTag;
        }
    }
    Ok(WinStat {
        file_attributes: basic.FileAttributes,
        reparse_tag,
        end_of_file: standard.EndOfFile,
        number_of_links: standard.NumberOfLinks,
        index_number: internal.IndexNumber,
        last_write_time: basic.LastWriteTime,
    })
}

/// Queries metadata for `directory` (when `path` is empty) or a child entry.
pub(crate) fn statx(
    directory: BorrowedHandle<'_>,
    path: &core::ffi::CStr,
    symlinks: crate::op::Symlinks,
) -> Result<WinStat, Error> {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};

    require_local_volume(directory)?;
    if path.to_bytes().is_empty() {
        return query_win_stat(directory);
    }
    let (opening, options) = match symlinks {
        crate::op::Symlinks::Follow => (Opening::FOLLOWING, 0),
        crate::op::Symlinks::DoNotFollow => (Opening::SHARED, FILE_OPEN_REPARSE_POINT),
    };
    let handle = open_child_mode(
        directory,
        path,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        options,
        opening,
    )?;
    query_win_stat(handle.as_handle())
}

/// Removes a child entry under `directory` using POSIX unlink semantics.
pub(crate) fn unlink_at(
    directory: BorrowedHandle<'_>,
    path: &core::ffi::CStr,
    kind: crate::op::UnlinkKind,
) -> Result<(), Error> {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        SYNCHRONIZE,
    };

    let handle = open_child(
        directory,
        path,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT,
    )?;
    let stat = query_win_stat(handle.as_handle())?;
    let is_dir = (stat.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
        && (stat.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0);
    match kind {
        crate::op::UnlinkKind::Directory if !is_dir => {
            return Err(Error::new(ErrorKind::NotADirectory));
        }
        crate::op::UnlinkKind::File if is_dir => {
            return Err(Error::new(ErrorKind::IsADirectory));
        }
        crate::op::UnlinkKind::Directory | crate::op::UnlinkKind::File => {}
    }
    delete(handle.as_handle())
}

/// Removes the name of the entry `handle`, which has `DELETE` access.
fn delete(handle: BorrowedHandle<'_>) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DISPOSITION_DELETE, FILE_DISPOSITION_INFORMATION_EX, FILE_DISPOSITION_POSIX_SEMANTICS,
        FileDispositionInformationEx, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let info = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    };
    let len = u32::try_from(size_of::<FILE_DISPOSITION_INFORMATION_EX>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is live; `status` is writable and `info` is valid for `len` bytes.
    let res = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &raw mut status,
            (&raw const info).cast(),
            len,
            FileDispositionInformationEx,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    Ok(())
}

/// Renames a child entry from `from_dir/from` to `to_dir/to` using POSIX rename semantics.
pub(crate) fn rename_at(
    from_dir: BorrowedHandle<'_>,
    from: &core::ffi::CStr,
    to_dir: BorrowedHandle<'_>,
    to: &core::ffi::CStr,
) -> Result<(), Error> {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_POSIX_SEMANTICS,
        FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformationEx,
    };
    use windows_sys::Win32::Storage::FileSystem::{DELETE, SYNCHRONIZE};

    require_local_volume(to_dir)?;
    let handle =
        open_child(from_dir, from, DELETE | SYNCHRONIZE, FILE_OPEN, FILE_OPEN_REPARSE_POINT)?;
    set_name(
        handle.as_handle(),
        FileRenameInformationEx,
        FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS,
        to_dir,
        to,
    )
}

/// Creates the hard link `new_dir/new` to the file `old_dir/old`. An entry
/// already there is a collision, as with `linkat(2)`. A symbolic link at
/// `old` is followed, or linked to itself, as `symlinks` says.
pub(crate) fn link_at(
    old_dir: BorrowedHandle<'_>,
    old: &core::ffi::CStr,
    new_dir: BorrowedHandle<'_>,
    new: &core::ffi::CStr,
    symlinks: crate::op::Symlinks,
) -> Result<(), Error> {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_OPEN, FILE_OPEN_REPARSE_POINT, FileLinkInformation,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_WRITE_ATTRIBUTES, SYNCHRONIZE};

    require_local_volume(new_dir)?;
    let (follow, options) = match symlinks {
        crate::op::Symlinks::Follow => (Opening::FOLLOWING, 0),
        crate::op::Symlinks::DoNotFollow => (Opening::SHARED, FILE_OPEN_REPARSE_POINT),
    };
    let access = FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    let handle = open_child_mode(old_dir, old, access, FILE_OPEN, options, follow)?;
    // No flags: `ReplaceIfExists` is false.
    set_name(handle.as_handle(), FileLinkInformation, 0, new_dir, new)
}

/// Gives the file `handle` the name `name` in `directory`, by the rename or
/// link information `class`: both take the same record.
fn set_name(
    handle: BorrowedHandle<'_>,
    class: windows_sys::Wdk::Storage::FileSystem::FILE_INFORMATION_CLASS,
    flags: u32,
    directory: BorrowedHandle<'_>,
    name: &core::ffi::CStr,
) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_LINK_INFORMATION, FILE_RENAME_INFORMATION, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    const NAME_OFFSET: usize = core::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    const ROOT_OFFSET: usize = core::mem::offset_of!(FILE_RENAME_INFORMATION, RootDirectory);
    /// The fixed part of `FILE_RENAME_INFORMATION` and
    /// `FILE_LINK_INFORMATION` (`ntifs.h`), the directory handle as its
    /// bits and the padding before it named.
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
    struct NameHeader {
        flags: u32,
        pad: [u8; ROOT_OFFSET - 4],
        root: [u8; size_of::<usize>()],
        name_len: u32,
    }
    const _: () = {
        use core::mem::offset_of;
        assert!(size_of::<NameHeader>() == NAME_OFFSET);
        assert!(offset_of!(NameHeader, flags) == offset_of!(FILE_RENAME_INFORMATION, Anonymous));
        assert!(offset_of!(NameHeader, root) == ROOT_OFFSET);
        assert!(
            offset_of!(NameHeader, name_len) == offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
        );
        assert!(offset_of!(FILE_LINK_INFORMATION, Anonymous) == offset_of!(NameHeader, flags));
        assert!(offset_of!(FILE_LINK_INFORMATION, RootDirectory) == ROOT_OFFSET);
        assert!(
            offset_of!(FILE_LINK_INFORMATION, FileNameLength) == offset_of!(NameHeader, name_len)
        );
        assert!(offset_of!(FILE_LINK_INFORMATION, FileName) == NAME_OFFSET);
    };
    #[repr(C, align(8))]
    struct NameBuf {
        bytes: [u8; NAME_OFFSET + 255 * 2],
    }

    let name = child_name(name)?;
    let mut buf = NameBuf { bytes: [0u8; NAME_OFFSET + 255 * 2] };
    let mut units: u32 = 0;
    let Some(name_dst) = buf.bytes.get_mut(NAME_OFFSET..) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let (chunks, _) = name_dst.as_chunks_mut::<2>();
    for (unit, chunk) in name.encode_utf16().zip(chunks) {
        *chunk = unit.to_ne_bytes();
        units = units.checked_add(1).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    }
    let name_bytes = units.checked_mul(2).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    let header = NameHeader {
        flags,
        pad: [0; ROOT_OFFSET - 4],
        root: directory.as_raw_handle().addr().to_ne_bytes(),
        name_len: name_bytes,
    };
    let Some(header_dst) = buf.bytes.get_mut(..NAME_OFFSET) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    header_dst.copy_from_slice(bytemuck::bytes_of(&header));
    // Windows refuses less than the whole record, which has room for more than one letter.
    let total_len = u32::try_from(NAME_OFFSET)
        .ok()
        .and_then(|off| off.checked_add(name_bytes))
        .zip(u32::try_from(size_of::<FILE_RENAME_INFORMATION>()).ok())
        .map(|(used, record)| used.max(record))
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is live, `status` is writable, and `buf` holds at least `total_len` bytes.
    let res = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &raw mut status,
            buf.bytes.as_ptr().cast(),
            total_len,
            class,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    Ok(())
}

fn set_file_allocation(raw: RawHandle, new_alloc: i64) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_ALLOCATION_INFORMATION, FileAllocationInformation, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let info = FILE_ALLOCATION_INFORMATION { AllocationSize: new_alloc };
    let info_len = u32::try_from(size_of::<FILE_ALLOCATION_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `raw` is borrowed live; `iosb` is writable and `info` is valid for `info_len`.
    let r = unsafe {
        NtSetInformationFile(
            raw,
            &raw mut iosb,
            (&raw const info).cast(),
            info_len,
            FileAllocationInformation,
        )
    };
    if r < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(r) }));
    }
    Ok(())
}

fn set_file_eof(raw: RawHandle, new_eof: i64) -> Result<(), Error> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_END_OF_FILE_INFO, FileEndOfFileInfo, SetFileInformationByHandle,
    };

    let info = FILE_END_OF_FILE_INFO { EndOfFile: new_eof };
    let info_len = u32::try_from(size_of::<FILE_END_OF_FILE_INFO>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `raw` is borrowed live and `info` is valid for `info_len` bytes.
    check(unsafe {
        SetFileInformationByHandle(raw, FileEndOfFileInfo, (&raw const info).cast(), info_len)
    })
    .map_err(Error::from_win32)
}

fn zero_file_range(raw: RawHandle, from: i64, beyond: i64) -> Result<(), Error> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};

    let range = FILE_ZERO_DATA_INFORMATION { FileOffset: from, BeyondFinalZero: beyond };
    let range_len = u32::try_from(size_of::<FILE_ZERO_DATA_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut returned = 0u32;
    // SAFETY: `raw` is borrowed live; `range` is valid for `range_len` and `returned` is writable.
    check(unsafe {
        DeviceIoControl(
            raw,
            FSCTL_SET_ZERO_DATA,
            (&raw const range).cast(),
            range_len,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    })
    .map_err(Error::from_win32)
}

/// Allocates or zeroes a range on a local disk file without shrinking EOF.
fn fallocate(
    handle: BorrowedHandle<'_>,
    offset: u64,
    len: core::num::NonZeroU64,
    mode: crate::op::Allocation,
) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_STANDARD_INFORMATION, FileStandardInformation, NtQueryInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SPARSE_FILE;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    require_local_volume(handle)?;
    let start = i64::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let end = offset
        .checked_add(len.get())
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    let raw = handle.as_raw_handle();
    let mut status = IO_STATUS_BLOCK::default();
    let mut standard = FILE_STANDARD_INFORMATION::default();
    let std_len = u32::try_from(size_of::<FILE_STANDARD_INFORMATION>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `raw` is borrowed live; `status` and `standard` are writable.
    let res = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut status,
            (&raw mut standard).cast(),
            std_len,
            FileStandardInformation,
        )
    };
    if res < 0 {
        // SAFETY: pure translation of a returned NT status.
        return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(res) }));
    }
    let current_eof = standard.EndOfFile;
    let current_alloc = standard.AllocationSize;

    match mode {
        crate::op::Allocation::Reserve => {
            // Never shrink AllocationSize below EndOfFile or current allocation.
            let target_alloc = current_alloc.max(current_eof).max(end);
            if target_alloc > current_alloc {
                set_file_allocation(raw, target_alloc)?;
            }
            if end > current_eof {
                set_file_eof(raw, end)?;
            }
            Ok(())
        }
        crate::op::Allocation::ReserveKeepSize => {
            let target_alloc = current_alloc.max(current_eof).max(end);
            if target_alloc > current_alloc {
                set_file_allocation(raw, target_alloc)?;
            }
            Ok(())
        }
        crate::op::Allocation::ZeroRange => {
            if end > current_eof {
                set_file_eof(raw, end)?;
            }
            zero_file_range(raw, start, end)
        }
        crate::op::Allocation::PunchHole => {
            let meta = query_win_stat(handle)?;
            if meta.file_attributes & FILE_ATTRIBUTE_SPARSE_FILE == 0 {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            if start < current_eof {
                zero_file_range(raw, start, end.min(current_eof))?;
            }
            Ok(())
        }
    }
}

/// Takes the file handle reported by a successful `OpenAt`.
///
/// # Safety
///
/// `raw` represents a live file handle from `open_at` which has no other owner.
pub(crate) unsafe fn adopt_file(raw: u32) -> crate::op::OwnedDescriptor {
    // SAFETY: the caller takes this handle's single ownership.
    crate::op::OwnedDescriptor::Handle(unsafe {
        OwnedHandle::from_raw_handle(ptr::without_provenance_mut(usize_from(raw)))
    })
}

/// Probes whether `handle` was opened with `FILE_FLAG_NO_BUFFERING`
/// (`FILE_NO_INTERMEDIATE_BUFFERING`) and returns sector/device alignment
/// from `FileStorageInfo` and `FileAlignmentInformation`.
pub(crate) fn probe_direct(
    handle: BorrowedHandle<'_>,
) -> Result<Option<crate::direct::DirectAlign>, Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_ALIGNMENT_INFORMATION, FILE_MODE_INFORMATION, FILE_NO_INTERMEDIATE_BUFFERING,
        FileAlignmentInformation, FileModeInformation, NtQueryInformationFile,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STORAGE_INFO, FileStorageInfo, GetFileInformationByHandleEx,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    if !is_disk(handle)? {
        return Ok(None);
    }
    let raw = handle.as_raw_handle();
    let mut status = IO_STATUS_BLOCK::default();
    let mut mode = FILE_MODE_INFORMATION::default();
    // SAFETY: `status` and `mode` are writable for `NtQueryInformationFile`.
    let nt = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut status,
            (&raw mut mode).cast(),
            u32::try_from(size_of::<FILE_MODE_INFORMATION>()).unwrap_or(u32::MAX),
            FileModeInformation,
        )
    };
    if nt < 0 || (mode.Mode & FILE_NO_INTERMEDIATE_BUFFERING) == 0 {
        return Ok(None);
    }

    let mut storage = FILE_STORAGE_INFO::default();
    // SAFETY: `storage` is writable for `GetFileInformationByHandleEx`.
    let has_storage = unsafe {
        GetFileInformationByHandleEx(
            raw,
            FileStorageInfo,
            (&raw mut storage).cast(),
            u32::try_from(size_of::<FILE_STORAGE_INFO>()).unwrap_or(u32::MAX),
        )
    } != 0;
    let sector = if has_storage && storage.LogicalBytesPerSector != 0 {
        usize_from(storage.LogicalBytesPerSector)
    } else {
        page_size().max(512)
    };

    let mut align_status = IO_STATUS_BLOCK::default();
    let mut align_info = FILE_ALIGNMENT_INFORMATION::default();
    // SAFETY: `align_status` and `align_info` are writable for `NtQueryInformationFile`.
    let align_nt = unsafe {
        NtQueryInformationFile(
            raw,
            &raw mut align_status,
            (&raw mut align_info).cast(),
            u32::try_from(size_of::<FILE_ALIGNMENT_INFORMATION>()).unwrap_or(u32::MAX),
            FileAlignmentInformation,
        )
    };
    let req_mem = if align_nt >= 0 {
        usize_from(align_info.AlignmentRequirement).saturating_add(1)
    } else {
        sector
    };
    let mem_align = req_mem.max(sector);
    crate::direct::DirectAlign::from_usize(mem_align, sector, sector).map(Some).map_err(Error::new)
}

/// Whether a handle was opened for synchronous I/O, or `None` if its mode
/// cannot be read.
pub(crate) fn is_synchronous(handle: HANDLE) -> Option<bool> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_MODE_INFORMATION, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
        FileModeInformation, NtQueryInformationFile,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let mut status = IO_STATUS_BLOCK::default();
    let mut info = FILE_MODE_INFORMATION::default();
    // SAFETY: both out-parameters are valid for writes of their size.
    let result = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut status,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_MODE_INFORMATION>()).unwrap_or(u32::MAX),
            FileModeInformation,
        )
    };
    (result >= 0)
        .then_some(info.Mode & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0)
}

/// Removes a handle's completion-port association, so that it can be
/// associated again, with the same port or another. Needs Windows 8.1 or
/// later (`FileReplaceCompletionInformation`) and nothing in flight.
///
/// # Errors
///
/// The status `NtSetInformationFile` returns, as a Win32 error.
pub(crate) fn dissociate(handle: BorrowedHandle<'_>) -> Result<(), Error> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_COMPLETION_INFORMATION, FileReplaceCompletionInformation, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let mut status = IO_STATUS_BLOCK::default();
    // A null port removes the association.
    let info = FILE_COMPLETION_INFORMATION { Port: ptr::null_mut(), Key: ptr::null_mut() };
    let len = u32::try_from(size_of::<FILE_COMPLETION_INFORMATION>()).unwrap_or(u32::MAX);
    // SAFETY: the handle is valid for the duration of the borrow; `status`
    // is writable and `info` readable for `len` bytes.
    let result = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &raw mut status,
            (&raw const info).cast(),
            len,
            FileReplaceCompletionInformation,
        )
    };
    if result >= 0 {
        return Ok(());
    }
    // SAFETY: a pure status-code translation.
    Err(Error::from_win32(unsafe { RtlNtStatusToDosError(result) }))
}

/// Number of bytes in the `USHORT` returned by `FSCTL_GET_COMPRESSION`.
#[cfg(charon_hazmat)]
pub(crate) const COMPRESSION_SIZE: u32 = 2;

/// Whether an immediate success certainly posts a completion packet:
/// false if `SetFileCompletionNotificationModes` set
/// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, which cannot be cleared, or the
/// query failed.
#[cfg(charon_hazmat)]
pub(super) fn posts_control_completion(handle: HANDLE) -> bool {
    skips_port_on_success(handle) == Some(false)
}

/// Whether the file skips the port when a call succeeds at once, or `None`
/// if the query failed.
pub(super) fn skips_port_on_success(handle: HANDLE) -> Option<bool> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileIoCompletionNotificationInformation, NtQueryInformationFile,
    };
    use windows_sys::Wdk::System::SystemServices::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;

    let mut status = IO_STATUS_BLOCK::default();
    let mut info = FILE_IO_COMPLETION_NOTIFICATION_INFORMATION::default();
    let len = crate::num::size_u32::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>();
    // SAFETY: both out-parameters are writable for the size the query expects.
    let result = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut status,
            (&raw mut info).cast(),
            len,
            FileIoCompletionNotificationInformation,
        )
    };
    (result == 0).then_some(info.Flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0)
}

/// Whether the pool may run a transfer with this position: "the current
/// position" exists only on handles opened for synchronous I/O. Without an
/// `OVERLAPPED`, Windows does not wait for a transfer on an overlapped
/// handle, which would hand the buffer back while the kernel still uses it.
pub(crate) fn pool_position_ok(
    descriptor: BorrowedHandle<'_>,
    offset: Option<u64>,
) -> Result<(), Error> {
    if offset.is_none() && is_synchronous(descriptor.as_raw_handle()) != Some(true) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// End of file reads as zero bytes, as on Unix.
pub(crate) fn eof_as_zero(code: u32) -> Result<u32, Error> {
    match code {
        ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE => Ok(0),
        code => Err(Error::from_win32(code)),
    }
}

/// What one thread's blocking calls reuse: a manual-reset event for
/// positioned transfers, made the first time one needs it. Each pool worker
/// (and the `Inline` backend) owns one and hands it to
/// [`perform_blocking`], instead of a `thread_local!` (AGENTS.md §11).
#[derive(Debug, Default)]
pub(crate) struct Local {
    event: core::cell::OnceCell<Option<OwnedHandle>>,
}

impl Local {
    /// Nothing made yet.
    pub(crate) const fn new() -> Self {
        Self { event: core::cell::OnceCell::new() }
    }

    /// The event, made on first use; `None` if the system refused it.
    fn event(&self) -> Option<&OwnedHandle> {
        self.event.get_or_init(new_event).as_ref()
    }
}

pub(super) fn new_event() -> Option<OwnedHandle> {
    // SAFETY: no security attributes, no name.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return None;
    }
    // SAFETY: a non-null result is a new handle owned by nobody else.
    Some(unsafe { OwnedHandle::from_raw_handle(event) })
}

/// What carries `handle`'s bytes: a socket is
/// [`Socket`](super::Medium::Socket), so a transfer through it is a
/// `Send` or `Recv` that any socket route runs; everything else is
/// [`Other`](super::Medium::Other), since nothing splices on Windows.
#[expect(clippy::unnecessary_wraps, reason = "same signature as Unix's")]
pub(crate) fn medium(handle: BorrowedHandle<'_>) -> Result<super::Medium, Error> {
    Ok(if is_socket(handle) { super::Medium::Socket } else { super::Medium::Other })
}

/// Whether `handle` is a device whose transfers finish at once. None is
/// proven on Windows yet (`NUL` would need its device object checked, not
/// its name), so nothing runs inline here.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) const fn is_inline_device(_handle: BorrowedHandle<'_>) -> Result<bool, Error> {
    Ok(false)
}

/// Performs `request` on `handle`, blocking until it is done. Used by pool
/// workers, which receive disk handles and, for a shutdown or a bind to a
/// Unix-domain path, registered sockets.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per request kind: exhaustive match (AGENTS.md §3)"
)]
pub(crate) fn perform_blocking(
    request: &Request<'_>,
    handle: BorrowedHandle<'_>,
    local: &Local,
) -> Result<u32, Error> {
    let raw = handle.as_raw_handle();
    match *request {
        Request::Read { buf, offset, .. } => transfer(raw, buf, offset, Direction::Read, local),
        Request::Write { buf, offset, .. } => transfer(raw, buf, offset, Direction::Write, local),
        Request::ReadDirect { buf, offset, .. } => {
            transfer(raw, buf, Some(offset), Direction::Read, local)
        }
        Request::WriteDirect { buf, offset, .. } => {
            transfer(raw, buf, Some(offset), Direction::Write, local)
        }
        Request::Readv { ref bufs, offset, .. } => {
            transferv_buffered(raw, bufs, offset, Direction::Read, local)
        }
        Request::Writev { ref bufs, offset, .. } => {
            transferv_buffered(raw, bufs, offset, Direction::Write, local)
        }
        Request::ReadvDirect { ref bufs, offset, .. } => {
            transferv(raw, bufs, offset, super::Direction::Read, local)
        }
        Request::WritevDirect { ref bufs, offset, .. } => {
            transferv(raw, bufs, offset, super::Direction::Write, local)
        }
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "compression")]
        Request::Compression(_) => Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => Err(Error::new(ErrorKind::InvalidInput)),
        Request::FsSync { .. } => {
            // SAFETY: the handle is valid for the duration of the borrow.
            check(unsafe { FlushFileBuffers(raw) }).map_err(Error::from_win32)?;
            Ok(0)
        }
        Request::Fallocate { offset, len, mode, .. } => {
            fallocate(handle, offset, len, mode)?;
            Ok(0)
        }
        Request::Truncate { len, .. } => {
            require_local_volume(handle)?;
            let new_eof = i64::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            set_file_eof(raw, new_eof)?;
            Ok(0)
        }
        #[cfg(all(windows, charon_hazmat))]
        Request::DeviceIoControl { .. } => Err(Error::new(ErrorKind::Unsupported)),
        // No `fcntl(2)` on Windows: refused at submit (the table is empty).
        Request::RawFcntl { .. } | Request::RawIoctl { .. } | Request::RawUringCmd { .. } => {
            Err(Error::new(ErrorKind::Unsupported))
        }
        Request::Shutdown { how, .. } => shutdown(handle, how).map(|()| 0),
        Request::SyncFileRange { flags, .. } => files::sync_range(handle, flags).map(|()| 0),
        Request::FileAdvise { offset, len, .. } => {
            files::will_need(handle, offset, len, local).map(|()| 0)
        }
        Request::FGetXattr { name, buf, .. } => {
            // SAFETY: the engine holds `name` until this job reports its result.
            let name = unsafe { name.as_c_str() };
            // SAFETY: the engine holds `buf` exclusively until then, and
            // admitted only memory the CPU may store to.
            unsafe { files::fgetxattr(handle, name, buf) }
        }
        Request::FSetXattr { name, value, .. } => {
            // SAFETY: the engine holds `name` until this job reports its result.
            let name = unsafe { name.as_c_str() };
            // SAFETY: the engine holds `value` exclusively until then, and
            // admitted only initialized memory the CPU may load.
            unsafe { files::fsetxattr(handle, name, value) }.map(|()| 0)
        }
        // A bind that creates a Unix-domain socket file.
        Request::Bind { address: crate::net::SocketAddress::Unix(address), .. } => {
            bind_unix(handle, address).map(|()| 0)
        }
        // The pool takes no other sockets, paths, pipes or allocations here, and
        // timeouts never reach it.
        Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::WatchVnode { .. }
        | Request::Splice { .. }
        | Request::Tee { .. }
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::Bind { address: crate::net::SocketAddress::Ip(_), .. }
        | Request::Bind { address: crate::net::SocketAddress::Bluetooth(_), .. }
        | Request::Bind { address: crate::net::SocketAddress::HyperV(_), .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::I2cControl { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. } => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

/// Windows has no kTLS offload route here; always reports [`KernelTls::Off`].
pub(crate) const fn probe_descriptor_tls(
    _handle: crate::op::BorrowedDescriptor<'_>,
) -> crate::graph::KernelTls {
    crate::graph::KernelTls::Off
}

/// Decodes NTFS metadata written by [`statx`].
///
/// # Safety
///
/// `buf` was filled by a completed `Statx` operation and is no longer
/// written by any worker.
#[expect(clippy::unnecessary_wraps, reason = "signature matches Unix targets")]
pub(crate) unsafe fn decode_metadata(
    buf: &crate::path::MetadataBuf,
) -> Option<crate::op::Metadata> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    // `IO_REPARSE_TAG_SYMLINK` from `winnt.h`.
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    // 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
    const EPOCH_DIFF_TICKS: i64 = 116_444_736_000_000_000;
    const TICKS_PER_SEC: i64 = 10_000_000;

    // SAFETY: forwarded from the caller.
    let raw = unsafe { buf.read() };
    let kind = if raw.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if raw.reparse_tag == IO_REPARSE_TAG_SYMLINK {
            crate::op::FileKind::Symlink
        } else {
            crate::op::FileKind::Other
        }
    } else if raw.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        crate::op::FileKind::Directory
    } else {
        crate::op::FileKind::File
    };
    let modified = (raw.last_write_time != 0)
        .then(|| raw.last_write_time.checked_sub(EPOCH_DIFF_TICKS))
        .flatten()
        .map(|unix_ticks| {
            let seconds = unix_ticks.div_euclid(TICKS_PER_SEC);
            let rem = unix_ticks.rem_euclid(TICKS_PER_SEC);
            let nanoseconds =
                rem.checked_mul(100).and_then(|ns| u32::try_from(ns).ok()).unwrap_or(0);
            crate::op::Timestamp { seconds, nanoseconds }
        });
    Some(crate::op::Metadata {
        kind: Some(kind),
        permissions: None,
        size: u64::try_from(raw.end_of_file).ok(),
        links: Some(raw.number_of_links),
        inode: Some(u64::from_ne_bytes(raw.index_number.to_ne_bytes())),
        modified,
    })
}

/// Admits an owned disk handle for closing on the pool.
pub(crate) fn close_target(
    descriptor: &crate::op::OwnedDescriptor,
) -> Result<super::RawDescriptor, Error> {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_PROTECT_FROM_CLOSE};

    let crate::op::OwnedDescriptor::Handle(handle) = descriptor else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    if !is_disk(handle.as_handle())? {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let raw = handle.as_raw_handle();
    let mut flags = 0;
    // SAFETY: the owner keeps the handle live and flags is writable.
    check(unsafe { GetHandleInformation(raw, &raw mut flags) }).map_err(Error::from_win32)?;
    if flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(raw)
}

/// Releases an admitted NT disk handle. On failure it remains owned by the caller.
///
/// # Safety
///
/// The handle is live and exclusively owned. A successful close consumes it.
pub(crate) unsafe fn close(handle: super::RawDescriptor) -> Result<(), Error> {
    use windows_sys::Win32::Foundation::CloseHandle;
    // SAFETY: the caller passes a uniquely owned handle, and stops using it
    // after success.
    check(unsafe { CloseHandle(handle) }).map_err(Error::from_win32)
}

/// Takes ownership of a socket an operation created, which a driver
/// reported as its result ([`release`]). File handles use [`adopt_file`].
///
/// # Safety
///
/// `raw` is the result of a successful `Socket` or `Accept`: a socket
/// this process opened, that nothing else owns or will close.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) unsafe fn adopt(raw: u32) -> Option<crate::op::OwnedDescriptor> {
    use std::os::windows::io::{FromRawSocket as _, OwnedSocket};
    // SAFETY: the caller's contract.
    Some(crate::op::OwnedDescriptor::Socket(unsafe { OwnedSocket::from_raw_socket(raw.into()) }))
}

/// Hands a created socket's ownership over to the engine, as a result the
/// engine [`adopt`]s. Windows keeps handle values within 32 bits so that
/// 32-bit processes can share them; one that is not closes and fails.
pub(crate) fn release(socket: std::os::windows::io::OwnedSocket) -> Result<u32, Error> {
    use std::os::windows::io::{FromRawSocket as _, IntoRawSocket as _, OwnedSocket};
    let raw = socket.into_raw_socket();
    u32::try_from(raw).map_err(|_| {
        // SAFETY: `raw` left an `OwnedSocket` just now; this closes it.
        drop(unsafe { OwnedSocket::from_raw_socket(raw) });
        Error::new(ErrorKind::Unsupported)
    })
}

/// Creates an overlapped, non-inheritable IPv4/IPv6 TCP, RFCOMM or Hyper-V socket,
/// or `None` for any other domain and type, which no Windows backend
/// creates. L2CAP is not supported. Never blocks. Winsock must have started.
///
/// # Errors
///
/// `WSASocketW`'s error.
pub(crate) fn new_socket(
    domain: crate::op::SocketDomain,
    kind: crate::op::SocketType,
) -> Option<Result<std::os::windows::io::OwnedSocket, Error>> {
    use windows_sys::Win32::Networking::WinSock::{
        WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED,
    };
    new_socket_with_flags(domain, kind, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT)
}

/// A socket of `domain` and `kind` flagged for Windows Registered I/O
/// (`WSA_FLAG_REGISTERED_IO`), for `AcceptEx` on a flagged listener.
pub(crate) fn new_rio_socket(
    domain: crate::op::SocketDomain,
    kind: crate::op::SocketType,
) -> Option<Result<std::os::windows::io::OwnedSocket, Error>> {
    use windows_sys::Win32::Networking::WinSock::{
        WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSA_FLAG_REGISTERED_IO,
    };
    new_socket_with_flags(
        domain,
        kind,
        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
    )
}

/// The address family and protocol [`new_socket`] creates `domain` and
/// `kind` with, or `None` where no Windows backend creates one.
pub(crate) const fn creatable(
    domain: crate::op::SocketDomain,
    kind: crate::op::SocketType,
) -> Option<(u16, i32)> {
    use crate::op::{SocketDomain, SocketType};
    use windows_sys::Win32::Devices::Bluetooth::{AF_BTH, BTHPROTO_RFCOMM};
    use windows_sys::Win32::Networking::WinSock::{
        AF_HYPERV, AF_INET, AF_INET6, AF_UNIX, IPPROTO_TCP,
    };
    use windows_sys::Win32::System::Hypervisor::HV_PROTOCOL_RAW;
    // Windows `AF_UNIX` takes no protocol and has only stream sockets.
    Some(match (domain, kind) {
        (SocketDomain::Ipv4, SocketType::Stream) => (AF_INET, IPPROTO_TCP),
        (SocketDomain::Ipv6, SocketType::Stream) => (AF_INET6, IPPROTO_TCP),
        (SocketDomain::Unix, SocketType::Stream) => (AF_UNIX, 0),
        (SocketDomain::Bluetooth(crate::net::BluetoothProtocol::Rfcomm), SocketType::Stream) => {
            (AF_BTH, const { crate::num::const_i32(BTHPROTO_RFCOMM) })
        }
        (SocketDomain::HyperV, SocketType::Stream) => {
            (AF_HYPERV, const { crate::num::const_i32(HV_PROTOCOL_RAW) })
        }
        _ => return None,
    })
}

fn new_socket_with_flags(
    domain: crate::op::SocketDomain,
    kind: crate::op::SocketType,
    flags: u32,
) -> Option<Result<std::os::windows::io::OwnedSocket, Error>> {
    use std::os::windows::io::{FromRawSocket as _, OwnedSocket};
    use windows_sys::Win32::Networking::WinSock::{INVALID_SOCKET, SOCK_STREAM, WSASocketW};
    let (family, protocol) = creatable(domain, kind)?;
    // SAFETY: no protocol info is passed; the arguments are plain values.
    let raw = unsafe { WSASocketW(family.into(), SOCK_STREAM, protocol, ptr::null(), 0, flags) };
    if raw == INVALID_SOCKET {
        return Some(Err(wsa_error()));
    }
    // SAFETY: `WSASocketW` returned a new socket that nothing else owns.
    Some(Ok(unsafe { OwnedSocket::from_raw_socket(crate::num::u64_from_usize(raw)) }))
}

/// Whether a listening IP TCP socket was created with
/// `WSA_FLAG_REGISTERED_IO`. On a listening socket, a zero-byte `MSG_PEEK`
/// `recv` never blocks or mutates state: Winsock rejects an unflagged
/// listener with `WSAENOTCONN` and a flagged one with `WSAENOTSOCK`.
pub(crate) fn is_rio_flagged_listener(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{MSG_PEEK, WSAENOTSOCK, WSAGetLastError, recv};
    let mut byte = 0_u8;
    // SAFETY: `handle` is a live listening socket; zero-byte peek reads nothing.
    let code = unsafe { recv(handle.as_raw_handle().addr(), (&raw mut byte).cast(), 0, MSG_PEEK) };
    // SAFETY: reads Winsock's thread-local last error.
    code < 0 && unsafe { WSAGetLastError() } == WSAENOTSOCK
}

/// Winsock's last error on this thread.
fn wsa_error() -> Error {
    use windows_sys::Win32::Networking::WinSock::WSAGetLastError;
    // SAFETY: reads Winsock's thread-local last error.
    let code = unsafe { WSAGetLastError() };
    Error::from_win32(code.cast_unsigned())
}

/// Whether `handle` is an IPv4 or IPv6 stream socket, on which `bind` to
/// an IP address and `listen` never wait: they touch no file system and
/// send nothing. Anything that is not, or whose protocol cannot be read,
/// is not.
pub(crate) fn ip_stream(handle: BorrowedHandle<'_>) -> bool {
    ip_stream_domain(handle).is_some()
}

/// The domain of an IPv4 or IPv6 stream socket, or `None` as for
/// [`ip_stream`].
pub(crate) fn ip_stream_domain(handle: BorrowedHandle<'_>) -> Option<crate::op::SocketDomain> {
    ip_socket_domain(handle, windows_sys::Win32::Networking::WinSock::SOCK_STREAM, None)
}

/// The domain of an IPv4, IPv6, Unix-domain, RFCOMM or Hyper-V stream socket, read
/// from `SO_PROTOCOL_INFOW` without changing the socket.
pub(crate) fn stream_domain(handle: BorrowedHandle<'_>) -> Option<crate::op::SocketDomain> {
    use windows_sys::Win32::Devices::Bluetooth::{AF_BTH, BTHPROTO_RFCOMM};
    use windows_sys::Win32::Networking::WinSock::{AF_HYPERV, AF_UNIX, SOCK_STREAM};
    let info = socket_protocol(handle).ok()?;
    if info.iAddressFamily == i32::from(AF_HYPERV) && info.iSocketType == SOCK_STREAM {
        return Some(crate::op::SocketDomain::HyperV);
    }
    if info.iAddressFamily == i32::from(AF_UNIX) && info.iSocketType == SOCK_STREAM {
        return Some(crate::op::SocketDomain::Unix);
    }
    if info.iAddressFamily == i32::from(AF_BTH)
        && info.iSocketType == SOCK_STREAM
        && info.iProtocol == const { crate::num::const_i32(BTHPROTO_RFCOMM) }
    {
        return Some(crate::op::SocketDomain::Bluetooth(crate::net::BluetoothProtocol::Rfcomm));
    }
    ip_stream_domain(handle)
}

/// Whether `handle` is a Unix-domain stream socket.
pub(crate) fn unix_stream(handle: BorrowedHandle<'_>) -> bool {
    stream_domain(handle) == Some(crate::op::SocketDomain::Unix)
}

/// Whether the peer of the socket `handle` has closed or shut down its
/// sending side. Does not wait.
pub(crate) fn hung_up(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{POLLHUP, POLLRDNORM, WSAPOLLFD, WSAPoll};
    let mut poll = WSAPOLLFD {
        fd: handle.as_raw_handle().expose_provenance(),
        events: POLLRDNORM,
        revents: 0,
    };
    // SAFETY: `poll` is one live record, and the borrow keeps the socket open.
    unsafe { WSAPoll(&raw mut poll, 1, 0) > 0 && poll.revents & POLLHUP != 0 }
}

/// Whether `handle` is an IPv4 or IPv6 TCP stream, read from
/// `SO_PROTOCOL_INFOW` without changing the socket.
pub(crate) fn ip_tcp_stream(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, SOCK_STREAM};
    ip_socket_domain(handle, SOCK_STREAM, Some(IPPROTO_TCP)).is_some()
}

fn ip_socket_domain(
    handle: BorrowedHandle<'_>,
    kind: i32,
    protocol: Option<i32>,
) -> Option<crate::op::SocketDomain> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let info = socket_protocol(handle).ok()?;
    if info.iSocketType != kind || protocol.is_some_and(|protocol| protocol != info.iProtocol) {
        return None;
    }
    if info.iAddressFamily == i32::from(AF_INET) {
        Some(crate::op::SocketDomain::Ipv4)
    } else if info.iAddressFamily == i32::from(AF_INET6) {
        Some(crate::op::SocketDomain::Ipv6)
    } else {
        None
    }
}

fn socket_protocol(
    handle: BorrowedHandle<'_>,
) -> Result<windows_sys::Win32::Networking::WinSock::WSAPROTOCOL_INFOW, Error> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_PROTOCOL_INFOW, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW, getsockopt,
    };
    let mut info = WSAPROTOCOL_INFOW::default();
    let mut len =
        i32::try_from(size_of::<WSAPROTOCOL_INFOW>()).map_err(|_| Error::new(ErrorKind::Other))?;
    // SAFETY: the handle is valid for the duration of the borrow; the
    // outputs are writable and len is the buffer size.
    let result = unsafe {
        getsockopt(
            handle.as_raw_handle().addr(),
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if result != 0 {
        // SAFETY: reads thread-local state only.
        return Err(Error::from_win32(unsafe { WSAGetLastError() }.cast_unsigned()));
    }
    if usize::try_from(len).ok() != Some(size_of::<WSAPROTOCOL_INFOW>()) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(info)
}

/// A peer-dependent socket call the blocking pool runs on one of the
/// engine's own workers, behind `Quirks::POOL_MAY_WAIT`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PeerCall {
    /// `recv` into the buffer.
    Recv(RawBuf),
    /// `send` from the buffer.
    Send(RawBuf),
    /// `accept`; the result is the new socket ([`release`]).
    Accept,
    /// `connect` to an IP address.
    Connect(core::net::SocketAddr),
    /// `connect` to a Unix-domain path ([`connect_unix`]).
    ConnectUnix(crate::net::UnixAddress),
}

/// Runs `call` on `handle`, a registered socket no completion port holds,
/// waiting for the peer without bound: a blocking socket waits in the
/// call, a non-blocking one in `WSAPoll` between attempts, and a receive on
/// a Unix-domain socket in `WSAPoll` first. Changes no
/// socket mode.
///
/// # Safety
///
/// A buffer in `call` stays alive and the engine's alone until this
/// returns.
///
/// # Errors
///
/// Winsock's error for the call or the wait; for a connect, the
/// connection's.
pub(crate) unsafe fn wait_peer(handle: BorrowedHandle<'_>, call: PeerCall) -> Result<u32, Error> {
    use std::os::windows::io::{FromRawSocket as _, OwnedSocket};
    use windows_sys::Win32::Networking::WinSock::{
        INVALID_SOCKET, POLLRDNORM, POLLWRNORM, SO_ERROR, SOL_SOCKET, WSAEWOULDBLOCK, WSAPOLLFD,
        WSAPoll, accept, connect, recv, send,
    };
    let socket = handle.as_raw_handle().addr();
    let wait = |events| {
        let mut poll = WSAPOLLFD { fd: socket, events, revents: 0 };
        // SAFETY: `poll` is one writable entry; -1 waits for the peer,
        // which the opt-in admits.
        if unsafe { WSAPoll(&raw mut poll, 1, -1) } < 0 { Err(wsa_error()) } else { Ok(()) }
    };
    let would_block = |error: &Error| error.os_code() == WSAEWOULDBLOCK;
    match call {
        PeerCall::ConnectUnix(address) => return connect_unix(handle, &address).map(|()| 0),
        PeerCall::Connect(address) => {
            let (raw, len) = sockaddr(address);
            // SAFETY: the handle is live for the borrow, and `raw` holds
            // `len` bytes of socket address.
            if unsafe { connect(socket, (&raw const raw).cast(), len) } == 0 {
                return Ok(0);
            }
            let error = wsa_error();
            if !would_block(&error) {
                return Err(error);
            }
            wait(POLLWRNORM)?;
            return match socket_option(handle, SOL_SOCKET, SO_ERROR)? {
                0 => Ok(0),
                code => Err(Error::from_win32(code.cast_unsigned())),
            };
        }
        // A receive that starts to wait while the peer of a Unix-domain socket
        // closes never ends; `WSAPoll` sees the close.
        PeerCall::Recv(_) if unix_stream(handle) => {
            wait(POLLRDNORM)?;
        }
        PeerCall::Recv(_) | PeerCall::Send(_) | PeerCall::Accept => {}
    }
    loop {
        let (done, events) = match call {
            PeerCall::Recv(buf) => {
                let len = i32::try_from(buf.len).unwrap_or(i32::MAX);
                // SAFETY: the caller keeps `len` writable bytes at `ptr`.
                let got = unsafe { recv(socket, buf.ptr.as_ptr(), len, 0) };
                (u32::try_from(got).ok(), POLLRDNORM)
            }
            PeerCall::Send(buf) => {
                let len = i32::try_from(buf.len).unwrap_or(i32::MAX);
                // SAFETY: the caller keeps `len` readable bytes at `ptr`.
                let sent = unsafe { send(socket, buf.ptr.as_ptr(), len, 0) };
                (u32::try_from(sent).ok(), POLLWRNORM)
            }
            PeerCall::Accept => {
                // SAFETY: the handle is live; no address is asked for.
                let accepted = unsafe { accept(socket, ptr::null_mut(), ptr::null_mut()) };
                if accepted != INVALID_SOCKET {
                    // SAFETY: `accept` made the socket, owned by nothing else.
                    let accepted = unsafe {
                        OwnedSocket::from_raw_socket(crate::num::u64_from_usize(accepted))
                    };
                    return release(accepted);
                }
                (None, POLLRDNORM)
            }
            // Both returned above.
            PeerCall::Connect(_) | PeerCall::ConnectUnix(_) => return Ok(0),
        };
        if let Some(done) = done {
            return Ok(done);
        }
        let error = wsa_error();
        if !would_block(&error) {
            return Err(error);
        }
        wait(events)?;
    }
}

/// A datagram message call the blocking pool runs on one of the engine's
/// own workers, behind `Quirks::POOL_MAY_WAIT`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PeerMessage {
    /// `WSASendMsg`.
    Send(super::SendMsg),
    /// `WSARecvMsg`.
    Receive(super::RecvMsg),
}

impl PeerMessage {
    /// Checks the message against `handle`, a UDP socket, before anything
    /// is sent: `None` if it is no IPv4 or IPv6 UDP socket.
    pub(crate) fn check(&self, handle: BorrowedHandle<'_>) -> Option<Result<(), Error>> {
        let domain = message::udp_domain(handle)?;
        Some(self.operation().check(handle, domain))
    }

    const fn operation(&self) -> message::Operation<'_> {
        match self {
            Self::Send(message) => message::Operation::Send(message),
            Self::Receive(message) => message::Operation::Receive(message),
        }
    }
}

/// Runs `call` on `handle`, a registered UDP socket no completion port
/// holds, waiting on the worker's event without bound. Returns the bytes
/// and, for a receive, what came with them.
///
/// # Safety
///
/// The message's buffers stay alive and the engine's alone until this
/// returns.
///
/// # Errors
///
/// Winsock's error; [`ErrorKind::Other`] if the worker has no event.
pub(crate) unsafe fn wait_message(
    handle: BorrowedHandle<'_>,
    call: &PeerMessage,
    local: &Local,
) -> Result<(u32, Option<crate::net::ReceivedMessage>), Error> {
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::Networking::WinSock::{WSAEMSGSIZE, WSAGetOverlappedResult};
    let event = local.event().ok_or(Error::new(ErrorKind::Other))?;
    let mut room = message::Room::default();
    // The low bit keeps a completion port from being sent a packet.
    let mut overlapped = OVERLAPPED {
        hEvent: event.as_raw_handle().map_addr(|address| address | 1),
        ..OVERLAPPED::default()
    };
    // SAFETY: the room, the entry and the caller's buffers outlive the
    // wait below, which returns only once the call has ended.
    unsafe { call.operation().issue(handle, &raw mut room, &raw mut overlapped) }?;
    let (mut bytes, mut flags) = (0_u32, 0_u32);
    // SAFETY: as above; waits for the call to end.
    let ok = unsafe {
        WSAGetOverlappedResult(
            handle.as_raw_handle().addr(),
            &raw const overlapped,
            &raw mut bytes,
            1,
            &raw mut flags,
        )
    };
    // A truncated datagram is `WSAEMSGSIZE` here and `ERROR_MORE_DATA`
    // through the port, which the room's decoding expects.
    let error = (ok == 0).then(|| match wsa_error().os_code() {
        code if code == WSAEMSGSIZE => ERROR_MORE_DATA,
        code => code.cast_unsigned(),
    });
    match call {
        PeerMessage::Send(_) => match error {
            Some(code) => Err(Error::from_win32(code)),
            None => Ok((bytes, None)),
        },
        PeerMessage::Receive(_) => {
            let (bytes, received) = room.received(bytes, error)?;
            Ok((bytes, Some(received)))
        }
    }
}

/// A socket address in Winsock's layout, and its length.
pub(crate) fn sockaddr(address: core::net::SocketAddr) -> (SOCKADDR_INET, i32) {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0,
    };
    let (raw, len) = match address {
        core::net::SocketAddr::V4(v4) => (
            SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: v4.port().to_be(),
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(v4.ip().octets()) },
                    },
                    sin_zero: [0; 8],
                },
            },
            size_of::<SOCKADDR_IN>(),
        ),
        core::net::SocketAddr::V6(v6) => (
            SOCKADDR_INET {
                Ipv6: SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: v6.ip().octets() } },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: v6.scope_id() },
                },
            },
            size_of::<SOCKADDR_IN6>(),
        ),
    };
    // Both lengths are under 32 bytes.
    (raw, i32::try_from(len).unwrap_or(i32::MAX))
}

/// Room for what `AcceptEx` writes, the local and the remote address,
/// each up to `SOCKADDR_UN` plus the 16 bytes it requires; and for the
/// address `ConnectEx` reads.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub(crate) struct AddressRoom([u8; 2 * usize_from(ACCEPT_ADDRESS)]);

/// The room `AcceptEx` takes for each address.
const ACCEPT_ADDRESS: u32 = 110 + 16;

const _: () = assert!(
    size_of::<windows_sys::Win32::Networking::WinSock::SOCKADDR_UN>() + 16
        == usize_from(ACCEPT_ADDRESS)
);

impl Default for AddressRoom {
    fn default() -> Self {
        Self([0; 2 * usize_from(ACCEPT_ADDRESS)])
    }
}

const _: () = assert!(size_of::<SOCKADDR_INET>() <= size_of::<AddressRoom>());
const _: () = assert!(align_of::<SOCKADDR_INET>() <= align_of::<AddressRoom>());

/// A Winsock extension function of `handle`'s provider.
///
/// # Safety
///
/// `F` is the `LPFN_*` type of the function `guid` names.
unsafe fn extension<F: Default>(
    handle: BorrowedHandle<'_>,
    guid: windows_sys::core::GUID,
) -> Result<F, Error> {
    use windows_sys::Win32::Networking::WinSock::{SIO_GET_EXTENSION_FUNCTION_POINTER, WSAIoctl};
    let mut function = F::default();
    let mut returned = 0_u32;
    let len = u32::try_from(size_of::<F>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let guid_len = u32::try_from(size_of::<windows_sys::core::GUID>()).unwrap_or(u32::MAX);
    // SAFETY: the handle is valid for the duration of the borrow; `guid`
    // is readable and `function` writable for their sizes; the call is
    // synchronous (no overlapped structure).
    let result = unsafe {
        WSAIoctl(
            handle.as_raw_handle().addr(),
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            guid_len,
            (&raw mut function).cast(),
            len,
            &raw mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == 0 { Ok(function) } else { Err(wsa_error()) }
}

/// Starts an `AcceptEx` of a connection on `listener` into `accepted`,
/// receiving no data. Success, immediate or pending, posts a packet.
///
/// # Errors
///
/// The extension's lookup error, or the call's when it fails at once:
/// no packet follows.
///
/// # Safety
///
/// `room` and `entry` stay valid, and both sockets open, until the
/// operation's packet is taken.
pub(crate) unsafe fn accept_ex(
    listener: BorrowedHandle<'_>,
    accepted: BorrowedSocket<'_>,
    room: *mut AddressRoom,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{
        LPFN_ACCEPTEX, WSA_IO_PENDING, WSAGetLastError, WSAID_ACCEPTEX,
    };
    // SAFETY: `LPFN_ACCEPTEX` is the type of `WSAID_ACCEPTEX`.
    let function = unsafe { extension::<LPFN_ACCEPTEX>(listener, WSAID_ACCEPTEX) };
    let Some(function) = function? else { return Err(Error::new(ErrorKind::Unsupported)) };
    let mut received = 0_u32;
    // SAFETY: the caller keeps `room` (room for both addresses) and
    // `entry` valid and both sockets open until the packet.
    let ok = unsafe {
        function(
            listener.as_raw_handle().addr(),
            accepted.as_raw_socket().try_into().unwrap_or(usize::MAX),
            room.cast(),
            0,
            ACCEPT_ADDRESS,
            ACCEPT_ADDRESS,
            &raw mut received,
            entry,
        )
    };
    // SAFETY: reads Winsock's thread-local last error.
    if ok != 0 || unsafe { WSAGetLastError() } == WSA_IO_PENDING {
        return Ok(());
    }
    Err(wsa_error())
}

pub(crate) fn has_accept_ex(listener: BorrowedHandle<'_>) -> Result<bool, Error> {
    use windows_sys::Win32::Networking::WinSock::{LPFN_ACCEPTEX, WSAID_ACCEPTEX};
    // SAFETY: `LPFN_ACCEPTEX` is the type of the extension named by this GUID;
    // the lookup is synchronous and changes no socket state.
    unsafe { extension::<LPFN_ACCEPTEX>(listener, WSAID_ACCEPTEX) }
        .map(|function| function.is_some())
}

/// Starts a `ConnectEx` of the bound socket `socket` to `address`, which
/// is copied into `room`, sending no data.
///
/// # Errors
///
/// As for [`accept_ex`].
///
/// # Safety
///
/// As for [`accept_ex`].
pub(crate) unsafe fn connect_ex(
    socket: BorrowedHandle<'_>,
    address: core::net::SocketAddr,
    room: *mut AddressRoom,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{
        LPFN_CONNECTEX, WSA_IO_PENDING, WSAGetLastError, WSAID_CONNECTEX,
    };
    // SAFETY: `LPFN_CONNECTEX` is the type of `WSAID_CONNECTEX`.
    let function = unsafe { extension::<LPFN_CONNECTEX>(socket, WSAID_CONNECTEX) };
    let Some(function) = function? else { return Err(Error::new(ErrorKind::Unsupported)) };
    let (raw, len) = sockaddr(address);
    let name = room.cast::<SOCKADDR_INET>();
    // SAFETY: the room holds a `SOCKADDR_INET`, aligned (asserted above).
    unsafe { name.write(raw) };
    // SAFETY: the caller keeps `room` and `entry` valid and the socket
    // open until the packet; `name` holds `len` bytes of address.
    let ok = unsafe {
        function(
            socket.as_raw_handle().addr(),
            name.cast(),
            len,
            ptr::null(),
            0,
            ptr::null_mut(),
            entry,
        )
    };
    // SAFETY: reads Winsock's thread-local last error.
    if ok != 0 || unsafe { WSAGetLastError() } == WSA_IO_PENDING {
        return Ok(());
    }
    Err(wsa_error())
}

pub(crate) fn has_connect_ex(socket: BorrowedHandle<'_>) -> Result<bool, Error> {
    use windows_sys::Win32::Networking::WinSock::{LPFN_CONNECTEX, WSAID_CONNECTEX};
    // SAFETY: `LPFN_CONNECTEX` is the type of the extension named by this GUID;
    // the lookup is synchronous and changes no socket state.
    unsafe { extension::<LPFN_CONNECTEX>(socket, WSAID_CONNECTEX) }
        .map(|function| function.is_some())
}

/// Starts an overlapped `ConnectEx` to a Bluetooth RFCOMM channel.
///
/// # Errors
///
/// The extension lookup error, or the call's error when it fails at once.
///
/// # Safety
///
/// `room` and `entry` stay valid and the socket stays open until its packet.
pub(crate) unsafe fn connect_ex_bluetooth(
    socket: BorrowedHandle<'_>,
    address: crate::net::BluetoothAddress,
    room: *mut AddressRoom,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    // SAFETY: the caller's contract; `SOCKADDR_BTH` is a whole socket address.
    unsafe { connect_ex_name(socket, bluetooth_sockaddr(address, true)?, room, entry) }
}

/// Starts an overlapped `ConnectEx` to a Hyper-V service.
///
/// # Errors
///
/// As for [`connect_ex_bluetooth`].
///
/// # Safety
///
/// As for [`connect_ex_bluetooth`].
pub(crate) unsafe fn connect_ex_hyperv(
    socket: BorrowedHandle<'_>,
    address: crate::net::HyperVAddress,
    room: *mut AddressRoom,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    // SAFETY: the caller's contract; `SOCKADDR_HV` is a whole socket address.
    unsafe { connect_ex_name(socket, hyperv_sockaddr(address), room, entry) }
}

/// `ConnectEx` to `raw`, copied into `room`.
///
/// # Safety
///
/// `T` is a whole socket address. `room` and `entry` stay valid and the
/// socket stays open until its packet.
unsafe fn connect_ex_name<T: Copy>(
    socket: BorrowedHandle<'_>,
    raw: T,
    room: *mut AddressRoom,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{
        LPFN_CONNECTEX, WSA_IO_PENDING, WSAGetLastError, WSAID_CONNECTEX,
    };
    const {
        assert!(size_of::<T>() <= size_of::<AddressRoom>());
        assert!(align_of::<T>() <= align_of::<AddressRoom>());
    }
    // SAFETY: `LPFN_CONNECTEX` is the type of `WSAID_CONNECTEX`.
    let function = unsafe { extension::<LPFN_CONNECTEX>(socket, WSAID_CONNECTEX) };
    let Some(function) = function? else { return Err(Error::new(ErrorKind::Unsupported)) };
    let name = room.cast::<T>();
    // SAFETY: the room holds an aligned `T` (asserted above), and this slot
    // is reserved and unused until the completion packet.
    unsafe { name.write(raw) };
    // SAFETY: the caller keeps the room and entry valid and the socket open
    // until the completion packet; `name` is a whole `T`.
    let ok = unsafe {
        function(
            socket.as_raw_handle().addr(),
            name.cast(),
            crate::num::size_i32::<T>(),
            ptr::null(),
            0,
            ptr::null_mut(),
            entry,
        )
    };
    // SAFETY: reads Winsock's thread-local error after the call.
    if ok != 0 || unsafe { WSAGetLastError() } == WSA_IO_PENDING {
        Ok(())
    } else {
        Err(wsa_error())
    }
}

/// Gives an accepted or connected socket the state `getpeername`,
/// `shutdown` and the like need (`SO_UPDATE_ACCEPT_CONTEXT` with the
/// listener, `SO_UPDATE_CONNECT_CONTEXT` with nothing).
///
/// # Errors
///
/// `setsockopt`'s error.
pub(crate) fn update_context(
    socket: BorrowedHandle<'_>,
    listener: Option<BorrowedHandle<'_>>,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_UPDATE_ACCEPT_CONTEXT, SO_UPDATE_CONNECT_CONTEXT, SOL_SOCKET, setsockopt,
    };
    let listener = listener.map(|listener| listener.as_raw_handle().addr());
    let (option, value, len) = match &listener {
        Some(listener) => (
            SO_UPDATE_ACCEPT_CONTEXT,
            ptr::from_ref(listener).cast::<u8>(),
            i32::try_from(size_of::<usize>()).unwrap_or(i32::MAX),
        ),
        None => (SO_UPDATE_CONNECT_CONTEXT, ptr::null(), 0),
    };
    // SAFETY: the socket is valid for the duration of the borrow, and
    // `value` holds `len` bytes.
    let result =
        unsafe { setsockopt(socket.as_raw_handle().addr(), SOL_SOCKET, option, value, len) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

/// Whether `handle` has a local address: `getsockname` fails with
/// `WSAEINVAL` on a socket never bound.
pub(crate) fn is_bound(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_STORAGE, getsockname};
    let mut raw = SOCKADDR_STORAGE::default();
    let mut len = crate::num::size_i32::<SOCKADDR_STORAGE>();
    // SAFETY: the handle is valid for the duration of the borrow; `raw`
    // and `len` are writable, and `len` is `raw`'s size.
    let result =
        unsafe { getsockname(handle.as_raw_handle().addr(), (&raw mut raw).cast(), &raw mut len) };
    result == 0
}

/// `bind` to an IP address. Never blocks.
///
/// # Errors
///
/// `bind`'s error; the socket is then left as it was.
pub(crate) fn bind(
    handle: BorrowedHandle<'_>,
    address: core::net::SocketAddr,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::bind;
    let (raw, len) = sockaddr(address);
    // SAFETY: the handle is valid for the duration of the borrow, and
    // `raw` holds `len` initialized bytes of socket address.
    let result = unsafe { bind(handle.as_raw_handle().addr(), (&raw const raw).cast(), len) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

fn bluetooth_sockaddr(
    address: crate::net::BluetoothAddress,
    connecting: bool,
) -> Result<windows_sys::Win32::Devices::Bluetooth::SOCKADDR_BTH, Error> {
    use windows_sys::Win32::Devices::Bluetooth::{AF_BTH, SOCKADDR_BTH};

    let crate::net::BluetoothAddress::Rfcomm { device, channel } = address else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    if connecting && !address.is_connectable() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let mut octets = [0; 8];
    octets[2..].copy_from_slice(&device.octets());
    Ok(SOCKADDR_BTH {
        addressFamily: AF_BTH,
        btAddr: u64::from_be_bytes(octets),
        serviceClassId: windows_sys::core::GUID::default(),
        port: u32::from(channel.map_or(0, core::num::NonZeroU8::get)),
    })
}

/// `bind` to a Bluetooth RFCOMM endpoint.
pub(crate) fn bind_bluetooth(
    handle: BorrowedHandle<'_>,
    address: crate::net::BluetoothAddress,
) -> Result<(), Error> {
    use windows_sys::Win32::Devices::Bluetooth::SOCKADDR_BTH;
    use windows_sys::Win32::Networking::WinSock::bind;
    let raw = bluetooth_sockaddr(address, false)?;
    let len = i32::try_from(size_of::<SOCKADDR_BTH>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: the handle is valid for this call and `raw` is an initialized
    // `SOCKADDR_BTH` of the length passed.
    let result = unsafe { bind(handle.as_raw_handle().addr(), (&raw const raw).cast(), len) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

const fn hyperv_sockaddr(
    address: crate::net::HyperVAddress,
) -> windows_sys::Win32::System::Hypervisor::SOCKADDR_HV {
    use windows_sys::Win32::Networking::WinSock::AF_HYPERV;
    use windows_sys::Win32::System::Hypervisor::SOCKADDR_HV;
    use windows_sys::core::GUID;
    SOCKADDR_HV {
        Family: AF_HYPERV,
        Reserved: 0,
        VmId: GUID::from_u128(address.vm().digits()),
        ServiceId: GUID::from_u128(address.service().digits()),
    }
}

/// `bind` to a Hyper-V service. Never blocks.
pub(crate) fn bind_hyperv(
    handle: BorrowedHandle<'_>,
    address: crate::net::HyperVAddress,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::bind;
    use windows_sys::Win32::System::Hypervisor::SOCKADDR_HV;
    let raw = hyperv_sockaddr(address);
    let len = crate::num::size_i32::<SOCKADDR_HV>();
    // SAFETY: the handle is valid for this call and `raw` is an initialized
    // `SOCKADDR_HV` of the length passed.
    let result = unsafe { bind(handle.as_raw_handle().addr(), (&raw const raw).cast(), len) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

/// Room for any socket address Winsock reports, aligned for the
/// structures read out of it.
#[repr(C, align(8))]
struct NameRoom([u8; size_of::<windows_sys::Win32::Networking::WinSock::SOCKADDR_STORAGE>()]);

/// `getsockname` or `getpeername` on `handle`, decoded as integers
/// (AGENTS §10). Never waits.
///
/// # Errors
///
/// The call's error: `InvalidInput` (`WSAEINVAL`) for the local name of
/// a socket neither bound nor connected, `NotConnected` for an unconnected peer. Also
/// `InvalidInput` for a Unix-domain name too long for `sun_path`, and
/// `Unsupported` for another family or a length that does not fit it.
pub(crate) fn socket_name(
    handle: BorrowedHandle<'_>,
    side: super::NameSide,
) -> Result<crate::net::SocketName, Error> {
    use crate::net::SocketName;
    use windows_sys::Win32::Networking::WinSock::{AF_HYPERV, AF_UNIX, getpeername, getsockname};
    let mut room = NameRoom([0; size_of::<NameRoom>()]);
    let mut len =
        i32::try_from(size_of::<NameRoom>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let socket = handle.as_raw_handle().addr();
    let raw = (&raw mut room).cast();
    let rc = match side {
        // SAFETY: the handle is valid for the borrow; `room` is writable
        // for `len` bytes, which the call does not exceed, and `len` is
        // writable.
        super::NameSide::Local => unsafe { getsockname(socket, raw, &raw mut len) },
        // SAFETY: as for `getsockname`.
        super::NameSide::Peer => unsafe { getpeername(socket, raw, &raw mut len) },
    };
    if rc != 0 {
        return Err(wsa_error());
    }
    let len = usize::try_from(len).unwrap_or(0).min(size_of::<NameRoom>());
    let bytes = room.0.get(..len).unwrap_or_default();
    let unsupported = || Error::new(ErrorKind::Unsupported);
    let family = bytes.get(..2).and_then(|pair| pair.as_array::<2>()).ok_or_else(unsupported)?;
    let family = u16::from_ne_bytes(*family);
    #[cfg(any(windows, test))]
    if family == windows_sys::Win32::Devices::Bluetooth::AF_BTH {
        use windows_sys::Win32::Devices::Bluetooth::BTHPROTO_RFCOMM;
        let protocol = socket_protocol(handle)?;
        if protocol.iAddressFamily != i32::from(family)
            || protocol.iSocketType != windows_sys::Win32::Networking::WinSock::SOCK_STREAM
            || protocol.iProtocol != const { crate::num::const_i32(BTHPROTO_RFCOMM) }
        {
            return Err(unsupported());
        }
        return decode_bth(bytes);
    }
    if family == AF_HYPERV {
        return decode_hyperv(bytes).map(SocketName::HyperV).ok_or_else(unsupported);
    }
    if family == AF_UNIX {
        return SocketName::from_sun_path(bytes.get(2..).unwrap_or_default());
    }
    super::lookup::address(i32::from(family), bytes, None)
        .map(SocketName::Ip)
        .ok_or_else(unsupported)
}

/// Byte arrays mirror the packed `SOCKADDR_BTH` without unaligned fields.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerBth {
    family: [u8; 2],
    device: [u8; 8],
    service: [u8; 16],
    port: [u8; 4],
}

const _: () = {
    use core::mem::offset_of;
    use windows_sys::Win32::Devices::Bluetooth::SOCKADDR_BTH;
    assert!(size_of::<PeerBth>() == size_of::<SOCKADDR_BTH>());
    assert!(offset_of!(PeerBth, device) == offset_of!(SOCKADDR_BTH, btAddr));
    assert!(offset_of!(PeerBth, port) == offset_of!(SOCKADDR_BTH, port));
};

/// Decodes an RFCOMM `SOCKADDR_BTH`; short or out-of-range records are `Unsupported`.
fn decode_bth(bytes: &[u8]) -> Result<crate::net::SocketName, Error> {
    let unsupported = || Error::new(ErrorKind::Unsupported);
    let raw = crate::abi::prefix::<PeerBth>(bytes).ok_or_else(unsupported)?;
    let octets = u64::from_ne_bytes(raw.device).to_be_bytes();
    let device = crate::net::BluetoothDeviceAddress::new(
        octets.get(2..).and_then(|bytes| bytes.try_into().ok()).ok_or_else(unsupported)?,
    );
    let channel = u8::try_from(u32::from_ne_bytes(raw.port)).map_err(|_| unsupported())?;
    crate::net::BluetoothAddress::rfcomm(device, channel)
        .map(crate::net::SocketName::Bluetooth)
        .ok_or_else(unsupported)
}

/// Mirrors a `GUID`, its first three fields in native order.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl PeerGuid {
    fn id(self) -> crate::net::HyperVId {
        crate::net::HyperVId::new(
            (u128::from(self.data1) << 96)
                | (u128::from(self.data2) << 80)
                | (u128::from(self.data3) << 64)
                | u128::from(u64::from_be_bytes(self.data4)),
        )
    }
}

/// Mirrors `SOCKADDR_HV`.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerHyperV {
    family: u16,
    reserved: u16,
    vm: PeerGuid,
    service: PeerGuid,
}

const _: () = {
    use core::mem::offset_of;
    use windows_sys::Win32::System::Hypervisor::SOCKADDR_HV;
    use windows_sys::core::GUID;
    assert!(size_of::<PeerGuid>() == size_of::<GUID>());
    assert!(offset_of!(PeerGuid, data4) == offset_of!(GUID, data4));
    assert!(size_of::<PeerHyperV>() == size_of::<SOCKADDR_HV>());
    assert!(offset_of!(PeerHyperV, vm) == offset_of!(SOCKADDR_HV, VmId));
    assert!(offset_of!(PeerHyperV, service) == offset_of!(SOCKADDR_HV, ServiceId));
    // `ACCEPT_ADDRESS` is sized for `SOCKADDR_UN`.
    assert!(
        size_of::<SOCKADDR_HV>()
            <= size_of::<windows_sys::Win32::Networking::WinSock::SOCKADDR_UN>()
    );
};

/// Decodes a `SOCKADDR_HV`; `None` if the record is short.
fn decode_hyperv(bytes: &[u8]) -> Option<crate::net::HyperVAddress> {
    let raw = crate::abi::prefix::<PeerHyperV>(bytes)?;
    Some(crate::net::HyperVAddress::new(raw.vm.id(), raw.service.id()))
}

/// `bind` to a Unix-domain path, which creates the socket file.
///
/// # Errors
///
/// `bind`'s error.
pub(crate) fn bind_unix(
    handle: BorrowedHandle<'_>,
    address: &crate::net::UnixAddress,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_UN, bind};
    let raw = address.to_windows();
    let len =
        i32::try_from(size_of::<SOCKADDR_UN>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: the handle is valid for the borrow, and `raw` is a whole
    // `SOCKADDR_UN` of `len` bytes.
    let result = unsafe { bind(handle.as_raw_handle().addr(), (&raw const raw).cast(), len) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

/// The domain of an IPv4 or IPv6 UDP socket.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for anything else.
pub(crate) fn udp_domain(handle: BorrowedHandle<'_>) -> Result<crate::op::SocketDomain, Error> {
    message::udp_domain(handle).ok_or(Error::new(ErrorKind::Unsupported))
}

/// A blocking `connect` to a Unix-domain path. `ConnectEx` needs a bound
/// socket (`WSAEINVAL` otherwise), and `AF_UNIX` has no automatic bind:
/// binding a client would create a socket file. On a nonblocking socket,
/// which Winsock cannot report, `connect` returns `WSAEWOULDBLOCK` while
/// the connection completes; this waits with `WSAPoll` and returns its
/// `SO_ERROR`. A full backlog (`WSAENOBUFS`) and a path nobody listens on
/// (`WSAECONNREFUSED`) fail at once, blocking or not.
///
/// # Errors
///
/// `connect`'s error, or the connection's.
pub(crate) fn connect_unix(
    handle: BorrowedHandle<'_>,
    address: &crate::net::UnixAddress,
) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{
        POLLWRNORM, SO_ERROR, SOCKADDR_UN, SOL_SOCKET, WSAEWOULDBLOCK, WSAPOLLFD, WSAPoll, connect,
    };
    let raw = address.to_windows();
    let len =
        i32::try_from(size_of::<SOCKADDR_UN>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let socket = handle.as_raw_handle().addr();
    // SAFETY: the handle is valid for the borrow, and `raw` is a whole
    // `SOCKADDR_UN` of `len` bytes.
    if unsafe { connect(socket, (&raw const raw).cast(), len) } == 0 {
        return Ok(());
    }
    let error = wsa_error();
    if error.os_code() != WSAEWOULDBLOCK {
        return Err(error);
    }
    let mut poll = WSAPOLLFD { fd: socket, events: POLLWRNORM, revents: 0 };
    // SAFETY: `poll` is one writable entry for the call; -1 waits until
    // the connect ends, which Q12 admits.
    if unsafe { WSAPoll(&raw mut poll, 1, -1) } < 0 {
        return Err(wsa_error());
    }
    match socket_option(handle, SOL_SOCKET, SO_ERROR)? {
        0 => Ok(()),
        code => Err(Error::from_win32(code.cast_unsigned())),
    }
}

/// Connects the new `AF_UNIX` stream socket `one` to another, which it
/// returns, by way of the new one `listener`: Windows has no `socketpair`.
/// The listener gets a file with a random name in the temporary directory for
/// that time. The process of both peers is checked, since others can open it.
///
/// # Errors
///
/// The system's, `InvalidInput` for a path that is too long, and
/// `PermissionDenied` if another process has the other end of one.
pub(crate) fn connect_pair(
    listener: BorrowedHandle<'_>,
    one: BorrowedHandle<'_>,
) -> Result<std::os::windows::io::OwnedSocket, Error> {
    use core::fmt::Write as _;
    use std::os::windows::io::{AsSocket as _, FromRawSocket as _, OwnedSocket};
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Networking::WinSock::{INVALID_SOCKET, accept};

    struct Bound(std::path::PathBuf);
    impl Drop for Bound {
        fn drop(&mut self) {
            // Without the listener the file does nothing.
            std::fs::remove_file(&self.0).ok();
        }
    }

    let mut name = heapless::String::<48>::new();
    write!(name, "charon-{}-{:016x}", std::process::id(), crate::num::random())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let path = std::env::temp_dir().join(name.as_str());
    let address = crate::net::UnixAddress::path(&path)?;
    bind_unix(listener, &address)?;
    let _bound = Bound(path);
    listen(listener, 1)?;
    // The backlog takes the connection, so neither call waits.
    connect_unix(one, &address)?;
    // SAFETY: the listener is open for the borrow, and null asks for no address.
    let raw = unsafe { accept(listener.as_raw_handle().addr(), ptr::null_mut(), ptr::null_mut()) };
    if raw == INVALID_SOCKET {
        return Err(wsa_error());
    }
    // SAFETY: `accept` returned a new socket that nothing else owns.
    let other = unsafe { OwnedSocket::from_raw_socket(crate::num::u64_from_usize(raw)) };
    let accepted = socket_as_handle(other.as_socket());
    // SAFETY: the handle is open, and the flags are plain values.
    check(unsafe { SetHandleInformation(accepted.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) })
        .map_err(Error::from_win32)?;
    for end in [one, accepted] {
        if handles::peer_pid(end)? != std::process::id() {
            return Err(Error::new(ErrorKind::PermissionDenied));
        }
    }
    Ok(other)
}

/// `listen`. Never blocks. A backlog past the system's limit is lowered
/// to the limit.
///
/// # Errors
///
/// `listen`'s error: an unbound socket is `InvalidInput` (`WSAEINVAL`).
pub(crate) fn listen(handle: BorrowedHandle<'_>, backlog: u32) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::listen;
    let backlog = i32::try_from(backlog).unwrap_or(i32::MAX);
    // SAFETY: the handle is valid for the duration of the borrow.
    let result = unsafe { listen(handle.as_raw_handle().addr(), backlog) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

/// `shutdown`. Never blocks: a send shutdown queues the FIN behind data
/// already sent.
///
/// # Errors
///
/// `shutdown`'s error: an unconnected socket is `NotConnected`.
pub(crate) fn shutdown(handle: BorrowedHandle<'_>, how: std::net::Shutdown) -> Result<(), Error> {
    use windows_sys::Win32::Networking::WinSock::{SD_BOTH, SD_RECEIVE, SD_SEND, shutdown};
    let how = match how {
        std::net::Shutdown::Read => SD_RECEIVE,
        std::net::Shutdown::Write => SD_SEND,
        std::net::Shutdown::Both => SD_BOTH,
    };
    // SAFETY: the handle is valid for the duration of the borrow.
    let result = unsafe { shutdown(handle.as_raw_handle().addr(), how) };
    if result == 0 { Ok(()) } else { Err(wsa_error()) }
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Read,
    Write,
}

/// Issues one `ReadFile` or `WriteFile`.
///
/// # Safety
///
/// `handle` must be valid, `buf` must be in flight, and `overlapped` must be
/// null or valid until the transfer completes.
unsafe fn issue(
    handle: HANDLE,
    buf: RawBuf,
    direction: Direction,
    transferred: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> BOOL {
    match direction {
        // SAFETY: forwarded from the caller.
        Direction::Read => unsafe {
            ReadFile(handle, buf.ptr.as_ptr(), buf.len, transferred, overlapped)
        },
        // SAFETY: forwarded from the caller.
        Direction::Write => unsafe {
            WriteFile(handle, buf.ptr.as_ptr(), buf.len, transferred, overlapped)
        },
    }
}

fn transfer(
    handle: HANDLE,
    buf: RawBuf,
    offset: Option<u64>,
    direction: Direction,
    local: &Local,
) -> Result<u32, Error> {
    let Some(offset) = offset else {
        return transfer_at_position(handle, buf, direction);
    };
    match local.event() {
        Some(event) => transfer_at(handle, buf, offset, direction, event),
        None => Err(Error::new(ErrorKind::Other)),
    }
}

/// A transfer at the current file position. That position exists only for
/// synchronous handles; the pool refuses `None` for any other
/// (`pool_position_ok`).
fn transfer_at_position(handle: HANDLE, buf: RawBuf, direction: Direction) -> Result<u32, Error> {
    let mut transferred = 0_u32;
    // SAFETY: the handle is valid, the buffer is in flight, and no
    // OVERLAPPED is used.
    let ok = unsafe { issue(handle, buf, direction, &raw mut transferred, ptr::null_mut()) };
    match check(ok) {
        Ok(()) => Ok(transferred),
        Err(code) => eof_as_zero(code),
    }
}

/// A transfer at `offset`, waited for on `event`.
fn transfer_at(
    handle: HANDLE,
    buf: RawBuf,
    offset: u64,
    direction: Direction,
    event: &OwnedHandle,
) -> Result<u32, Error> {
    let mut transferred = 0_u32;
    let mut overlapped = OVERLAPPED::default();
    let (low, high) = split_offset(offset);
    overlapped.Anonymous.Anonymous.Offset = low;
    overlapped.Anonymous.Anonymous.OffsetHigh = high;
    // The low bit keeps the completion off any port the handle is
    // associated with; the object manager ignores it when waiting.
    overlapped.hEvent = event.as_raw_handle().map_addr(|address| address | 1);

    // SAFETY: the handle is valid, the buffer is in flight, and `overlapped`
    // lives until the transfer is complete (below).
    let ok = unsafe { issue(handle, buf, direction, &raw mut transferred, &raw mut overlapped) };
    match check(ok) {
        Ok(()) => return Ok(transferred),
        Err(ERROR_IO_PENDING) => {}
        Err(code) => return eof_as_zero(code),
    }
    // SAFETY: as above; waits until the transfer is complete.
    let ok = unsafe { GetOverlappedResult(handle, &raw const overlapped, &raw mut transferred, 1) };
    match check(ok) {
        Ok(()) => Ok(transferred),
        Err(code) => eof_as_zero(code),
    }
}

pub(crate) use super::MAX_SCATTER_PAGES;

/// Fills `segments` with one [`FILE_SEGMENT_ELEMENT`] per OS memory page across
/// `bufs`, followed by a null entry (`Alignment = 0`). Rejects non-page-aligned
/// addresses, non-page-multiple segment sizes, empty lists, or lists past
/// [`MAX_SCATTER_PAGES`] pages with [`ErrorKind::InvalidInput`]: the rule of
/// [`super::scatter_extend`], which graph fusion keeps too.
pub(crate) fn fill_scatter_segments(
    bufs: &RawBufs,
    segments: &mut [FILE_SEGMENT_ELEMENT; MAX_SCATTER_PAGES + 1],
) -> Result<(), Error> {
    let page = page_size();
    (page != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let mut idx = 0_usize;
    let mut pages = 0_usize;
    for raw in bufs.iter() {
        let len = usize_from(raw.len);
        pages = super::scatter_extend(page, pages, raw.ptr.as_ptr().addr(), len)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut off = 0_usize;
        while off < len {
            let slot = segments
                .get_mut(idx)
                .filter(|_| idx < MAX_SCATTER_PAGES)
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            *slot = FILE_SEGMENT_ELEMENT { Buffer: raw.ptr.as_ptr().wrapping_add(off).cast() };
            idx = idx.saturating_add(1);
            off = off.saturating_add(page);
        }
    }
    (idx != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let term = segments.get_mut(idx).ok_or(Error::new(ErrorKind::InvalidInput))?;
    *term = FILE_SEGMENT_ELEMENT { Alignment: 0 };
    Ok(())
}

/// Issues `ReadFileScatter` or `WriteFileGather` against `handle` using an
/// initialized `segments` list and `overlapped`.
///
/// # Safety
///
/// `handle` must be valid, `segments` must be null-terminated and point at
/// caller-held buffers matching `total_bytes`, and both `segments` and
/// `overlapped` must remain valid until the I/O finishes.
pub(crate) unsafe fn issue_scatter_gather(
    handle: HANDLE,
    segments: *const FILE_SEGMENT_ELEMENT,
    total_bytes: u32,
    direction: super::Direction,
    overlapped: *mut OVERLAPPED,
) -> BOOL {
    match direction {
        // SAFETY: forwarded from caller.
        super::Direction::Read => unsafe {
            ReadFileScatter(handle, segments, total_bytes, ptr::null(), overlapped)
        },
        // SAFETY: forwarded from caller.
        super::Direction::Write => unsafe {
            WriteFileGather(handle, segments, total_bytes, ptr::null(), overlapped)
        },
    }
}

/// The exit code of `child` if it has ended, or once it ends with `block`.
///
/// # Errors
///
/// The system's.
pub(crate) fn reap_child(
    child: &crate::process::ChildHandle,
    block: bool,
) -> Result<Option<crate::process::ExitStatus>, Error> {
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };

    let process = child.as_handle().as_raw_handle();
    // SAFETY: `child` keeps the process handle open.
    match unsafe { WaitForSingleObject(process, if block { INFINITE } else { 0 }) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => return Ok(None),
        _ => return Err(Error::from_win32(last_error())),
    }
    let mut code = 0_u32;
    // SAFETY: as above, and `code` is writable storage.
    check(unsafe { GetExitCodeProcess(process, &raw mut code) }).map_err(Error::from_win32)?;
    Ok(Some(crate::process::ExitStatus::Exited(code.cast_signed())))
}

/// Ends `child` with exit code 1, unless it has ended.
///
/// # Errors
///
/// The system's.
pub(crate) fn terminate_child(child: &crate::process::ChildHandle) -> Result<(), Error> {
    use windows_sys::Win32::System::Threading::TerminateProcess;

    // SAFETY: `child` keeps the process handle open.
    let ended = check(unsafe { TerminateProcess(child.as_handle().as_raw_handle(), 1) });
    ended.or_else(|code| match reap_child(child, false) {
        // Windows refuses to end a process twice.
        Ok(Some(_)) => Ok(()),
        _ => Err(Error::from_win32(code)),
    })
}

/// Creates an anonymous pipe `(read, write)` with explicit inheritance.
pub(crate) fn create_pipe(
    setup: crate::process::PipeSetup,
) -> Result<(crate::op::OwnedDescriptor, crate::op::OwnedDescriptor), Error> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;

    let sa = SECURITY_ATTRIBUTES {
        nLength: crate::num::size_u32::<SECURITY_ATTRIBUTES>(),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: i32::from(setup.inherit),
    };
    let mut read: HANDLE = ptr::null_mut();
    let mut write: HANDLE = ptr::null_mut();
    // SAFETY: `read`, `write`, and `sa` are valid stack locations for the call.
    check(unsafe { CreatePipe(&raw mut read, &raw mut write, &raw const sa, 0) })
        .map_err(Error::from_win32)?;
    // SAFETY: `CreatePipe` succeeded and returned two fresh owned handles.
    let read = unsafe { OwnedHandle::from_raw_handle(read) };
    // SAFETY: as above.
    let write = unsafe { OwnedHandle::from_raw_handle(write) };
    Ok((crate::op::OwnedDescriptor::from(read), crate::op::OwnedDescriptor::from(write)))
}

/// The room that `std` gives its pipes, too.
const PIPE_ROOM: u32 = 64 * 1024;

/// Creates a pipe `(read, write)` whose ends are both overlapped and not
/// inherited. Anonymous pipes cannot be, so this one has a name, which
/// `std` does for the pipes of a child as well. The system refuses the name if
/// it is taken, other computers, and a second writer.
///
/// # Errors
///
/// The system's.
pub(crate) fn create_overlapped_pipe()
-> Result<(crate::op::OwnedDescriptor, crate::op::OwnedDescriptor), Error> {
    use core::fmt::Write as _;
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_INBOUND, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS};

    let mut name = heapless::String::<64>::new();
    let number = crate::num::random();
    write!(name, r"\\.\pipe\charon-{}-{number:016x}", std::process::id())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // The name is ASCII. The rest stays zero and ends it.
    let mut wide = [0_u16; 65];
    for (unit, byte) in wide.iter_mut().zip(name.bytes()) {
        *unit = byte.into();
    }
    // SAFETY: `wide` ends in a NUL, as it is longer than `name` can be, and
    // outlives the call. Null security attributes give the default ones,
    // without inheritance.
    let read = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_ROOM,
            PIPE_ROOM,
            0,
            ptr::null(),
        )
    };
    if read == INVALID_HANDLE_VALUE {
        return Err(Error::from_win32(last_error()));
    }
    // SAFETY: the call returned a new handle that nothing else owns.
    let read = unsafe { OwnedHandle::from_raw_handle(read) };
    // SAFETY: as for the first call; there is no template file.
    let write = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    if write == INVALID_HANDLE_VALUE {
        return Err(Error::from_win32(last_error()));
    }
    // SAFETY: as above.
    let write = unsafe { OwnedHandle::from_raw_handle(write) };
    Ok((read.into(), write.into()))
}

fn transferv_buffered(
    handle: HANDLE,
    bufs: &RawBufs,
    offset: Option<u64>,
    direction: Direction,
    local: &Local,
) -> Result<u32, Error> {
    let mut total = 0_u32;
    for &buf in bufs.iter() {
        if buf.len == 0 {
            continue;
        }
        let next_offset = match offset {
            Some(base) => Some(
                base.checked_add(u64::from(total))
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?,
            ),
            None => None,
        };
        match transfer(handle, buf, next_offset, direction, local) {
            Ok(n) => {
                total = total.checked_add(n).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
                if n < buf.len {
                    break;
                }
            }
            Err(_) if total > 0 => return Ok(total),
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn transferv(
    handle: HANDLE,
    bufs: &RawBufs,
    offset: u64,
    direction: super::Direction,
    local: &Local,
) -> Result<u32, Error> {
    let Some(event) = local.event() else {
        return Err(Error::new(ErrorKind::Other));
    };
    let mut segments = [FILE_SEGMENT_ELEMENT { Alignment: 0 }; MAX_SCATTER_PAGES + 1];
    fill_scatter_segments(bufs, &mut segments)?;
    let mut overlapped = OVERLAPPED::default();
    let (low, high) = split_offset(offset);
    overlapped.Anonymous.Anonymous.Offset = low;
    overlapped.Anonymous.Anonymous.OffsetHigh = high;
    overlapped.hEvent = event.as_raw_handle().map_addr(|address| address | 1);
    // SAFETY: `segments`, `bufs`, and `overlapped` outlive the blocking wait.
    let ok = unsafe {
        issue_scatter_gather(
            handle,
            segments.as_ptr(),
            bufs.total_bytes(),
            direction,
            &raw mut overlapped,
        )
    };
    let mut transferred = 0_u32;
    match check(ok) {
        Ok(()) => {}
        Err(ERROR_IO_PENDING) => {
            // SAFETY: waits synchronously before `segments` and `overlapped` drop.
            let done = unsafe {
                GetOverlappedResult(handle, &raw const overlapped, &raw mut transferred, 1)
            };
            if let Err(code) = check(done) {
                return eof_as_zero(code);
            }
            return Ok(transferred);
        }
        Err(code) => return eof_as_zero(code),
    }
    // SAFETY: completed synchronously; retrieve byte count from `overlapped`.
    let done =
        unsafe { GetOverlappedResult(handle, &raw const overlapped, &raw mut transferred, 0) };
    match check(done) {
        Ok(()) => Ok(transferred),
        Err(code) => eof_as_zero(code),
    }
}

/// The `(offset, length)` a lock range covers on Windows: the whole file is
/// bytes `0..u64::MAX`, which `LockFileEx` and `UnlockFileEx` accept.
pub(crate) const fn lock_span(range: crate::op::LockRange) -> (u64, u64) {
    match range {
        crate::op::LockRange::WholeFile => (0, u64::MAX),
        crate::op::LockRange::Bytes { offset, len } => (offset, len.get()),
    }
}

/// Whether [`lock_file_now`] or [`serial::serial_control`] may run on
/// `handle` during `submit`: an overlapped handle, since the kernel queues
/// calls on a synchronous one, to a file on a local disk or a character
/// device. A failed probe proves nothing, so it says no.
pub(crate) fn calls_inline(handle: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Storage::FileSystem::FILE_TYPE_CHAR;
    // SAFETY: the handle is open for the call.
    let kind = unsafe { GetFileType(handle.as_raw_handle()) };
    matches!(kind, FILE_TYPE_DISK | FILE_TYPE_CHAR)
        && is_synchronous(handle.as_raw_handle()) == Some(false)
        && (kind == FILE_TYPE_CHAR || require_local_volume(handle).is_ok())
}

/// `LockFileEx` on `range`, failing with `ERROR_LOCK_VIOLATION` when another
/// handle conflicts. `LOCKFILE_FAIL_IMMEDIATELY` keeps the lock manager from
/// waiting, and queues no packet on the handle's port. Should a filter or an
/// oplock break hold the request up all the same, it is cancelled, and
/// reported as a conflict unless it took the lock first.
pub(crate) fn lock_file_now(
    handle: BorrowedHandle<'_>,
    mode: crate::op::LockMode,
    range: crate::op::LockRange,
    local: &Local,
) -> Result<u32, Error> {
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_OPERATION_ABORTED};
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    let raw = handle.as_raw_handle();
    let event = local.event().ok_or(Error::new(ErrorKind::Other))?;
    let exclusive = match mode {
        crate::op::LockMode::Exclusive => LOCKFILE_EXCLUSIVE_LOCK,
        crate::op::LockMode::Shared => 0,
    };
    let (offset, len) = lock_span(range);
    let (low, high) = split_offset(offset);
    let (len_low, len_high) = split_offset(len);
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = low;
    overlapped.Anonymous.Anonymous.OffsetHigh = high;
    // The low bit keeps the completion off the handle's port.
    overlapped.hEvent = event.as_raw_handle().map_addr(|address| address | 1);
    // SAFETY: the handle is open for the call, and `overlapped` lives until
    // the request is complete (below).
    let ok = unsafe {
        LockFileEx(
            raw,
            exclusive | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            len_low,
            len_high,
            &raw mut overlapped,
        )
    };
    match check(ok) {
        Ok(()) => return Ok(0),
        Err(ERROR_IO_PENDING) => {}
        Err(code) => return Err(Error::from_win32(code)),
    }
    // SAFETY: names only the request just made. Failure means it completed.
    unsafe { CancelIoEx(raw, &raw const overlapped) };
    let mut transferred = 0_u32;
    // SAFETY: waits until the request is complete, before `overlapped` drops.
    let ok = unsafe { GetOverlappedResult(raw, &raw const overlapped, &raw mut transferred, 1) };
    check(ok).map(|()| 0).map_err(|code| {
        Error::from_win32(if code == ERROR_OPERATION_ABORTED { ERROR_LOCK_VIOLATION } else { code })
    })
}

/// `UnlockFileEx` on `range`. `NtUnlockFile` takes no event or completion
/// context, so the call returns synchronously and queues no completion
/// packet, even on a handle associated with a port.
pub(crate) fn unlock_file(
    handle: BorrowedHandle<'_>,
    range: crate::op::LockRange,
) -> Result<u32, Error> {
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    let (offset, len) = lock_span(range);
    let (low, high) = split_offset(offset);
    let (len_low, len_high) = split_offset(len);
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = low;
    overlapped.Anonymous.Anonymous.OffsetHigh = high;
    // SAFETY: the handle is open for the call; `overlapped` lives on this
    // stack frame through a call that only reads its offset.
    let ok =
        unsafe { UnlockFileEx(handle.as_raw_handle(), 0, len_low, len_high, &raw mut overlapped) };
    check(ok).map(|()| 0).map_err(Error::from_win32)
}

/// `DisconnectNamedPipe`: synchronous, it discards unread data and ends the
/// client's connection without waiting for it.
pub(crate) fn disconnect_pipe(handle: BorrowedHandle<'_>) -> Result<u32, Error> {
    use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
    // SAFETY: the handle is open for the call.
    let ok = unsafe { DisconnectNamedPipe(handle.as_raw_handle()) };
    check(ok).map(|()| 0).map_err(Error::from_win32)
}

#[cfg(test)]
#[path = "../../tests/unit/windows/sys/windows_name.rs"]
mod name_tests;
