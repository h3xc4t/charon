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

use super::{RawBuf, RawBufs, RawRange, Request};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::resource::ResourceKind;
#[cfg(feature = "quic")]
pub(crate) mod cng;
pub(crate) mod handles;
pub(crate) mod message;
use crate::slab::PageSize;

/// Commits `len` zeroed, readable and writable bytes for a slab.
pub(crate) fn map_anonymous(len: usize, pages: PageSize) -> Result<NonNull<u8>, Error> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    match pages {
        PageSize::Base => {}
        // Large pages need `SeLockMemoryPrivilege`; not requested yet.
        PageSize::Huge => return Err(Error::new(ErrorKind::Unsupported)),
    }
    // SAFETY: a new allocation at an address the system chooses replaces
    // nothing that exists.
    let address =
        unsafe { VirtualAlloc(ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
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

/// Reserves `len` bytes of address space with no access, for a
/// [`Reservation`](crate::vm::Reservation).
pub(crate) fn reserve(len: usize) -> Result<NonNull<u8>, Error> {
    use windows_sys::Win32::System::Memory::{MEM_RESERVE, PAGE_NOACCESS, VirtualAlloc};
    // SAFETY: a new reservation at an address the system chooses replaces
    // nothing that exists.
    let address = unsafe { VirtualAlloc(ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) };
    NonNull::new(address.cast()).ok_or_else(|| Error::from_win32(last_error()))
}

/// Commits `range` of a reservation, readable and writable
/// (`MEM_COMMIT`): the system charges the memory now, so a shortage fails
/// here. Either kind of commit does the same.
///
/// # Errors
///
/// The system's error.
///
/// # Safety
///
/// `range` lies inside one reservation, whose granules in it are changing
/// (no reference into them exists, and nothing else changes them).
pub(crate) unsafe fn commit(
    range: RawRange,
    _commit: crate::vm::Commit,
) -> Result<u32, (Error, super::Moved)> {
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE, VirtualAlloc};
    // SAFETY: the caller's contract: the range is the reservation's own.
    let address =
        unsafe { VirtualAlloc(range.ptr.as_ptr().cast(), range.len, MEM_COMMIT, PAGE_READWRITE) };
    if address.is_null() {
        // Whether a failed commit committed part is not documented.
        return Err((Error::from_win32(last_error()), super::Moved::Unknown));
    }
    Ok(0)
}

/// Decommits `range` of a reservation (`MEM_DECOMMIT`): its pages are
/// freed, and it reads as zero when committed again.
///
/// # Errors
///
/// The system's error.
///
/// # Safety
///
/// As for [`commit`].
pub(crate) unsafe fn decommit(range: RawRange) -> Result<u32, (Error, super::Moved)> {
    use windows_sys::Win32::System::Memory::{MEM_DECOMMIT, VirtualFree};
    // SAFETY: the caller's contract.
    check(unsafe { VirtualFree(range.ptr.as_ptr().cast(), range.len, MEM_DECOMMIT) })
        .map_err(|code| (Error::from_win32(code), super::Moved::Unknown))?;
    Ok(0)
}

/// Releases what [`map_anonymous`] committed or [`reserve`] reserved.
///
/// # Safety
///
/// `address` came from one `map_anonymous` or `reserve` call, is not
/// released yet, and nothing (no reference, no in-flight operation) uses
/// any of it any more: the whole allocation is released, whatever `len`
/// says.
pub(crate) unsafe fn unmap(address: NonNull<u8>, _len: usize) -> Result<(), Error> {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    // SAFETY: the caller's contract; `MEM_RELEASE` takes size zero.
    check(unsafe { VirtualFree(address.as_ptr().cast(), 0, MEM_RELEASE) })
        .map_err(Error::from_win32)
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

/// Classifies a pipe, IP UDP socket, IP stream or connected `AF_UNIX`
/// stream. Only IP streams can be registered as listeners.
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
    if !ip_stream(handle) {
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

/// Nothing is mapped on Windows (planned), so no file reaches a view.
pub(crate) const fn reaches(_handle: BorrowedHandle<'_>, _end: u64) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// Nothing is mapped on Windows (planned), so no view is sealed.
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

/// Win32 `CreateFileW` flags and attributes corresponding to [`OpenSetup`].
#[expect(dead_code, reason = "Windows OpenAt is planned; encodes FILE_FLAG_NO_BUFFERING")]
pub(crate) const fn open_flags(setup: crate::options::OpenSetup) -> u32 {
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED};
    match setup.cache {
        crate::options::CacheMode::Cached => FILE_FLAG_OVERLAPPED,
        crate::options::CacheMode::Direct => FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING,
    }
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

/// Whether an immediate success still posts a completion packet.
#[cfg(charon_hazmat)]
pub(super) fn posts_control_completion(handle: HANDLE) -> bool {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileIoCompletionNotificationInformation, NtQueryInformationFile,
    };
    use windows_sys::Wdk::System::SystemServices::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;

    let mut status = IO_STATUS_BLOCK::default();
    let mut info = FILE_IO_COMPLETION_NOTIFICATION_INFORMATION::default();
    let len = u32::try_from(size_of::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>()).unwrap_or(0);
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
    result == 0 && info.Flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS == 0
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

/// What carries `handle`'s bytes: [`Other`](super::Medium::Other) for
/// everything: nothing splices on Windows, and a socket reads and writes
/// as the file handle it is.
#[expect(clippy::unnecessary_wraps, reason = "same signature as Unix's")]
pub(crate) const fn medium(_handle: BorrowedHandle<'_>) -> Result<super::Medium, Error> {
    Ok(super::Medium::Other)
}

/// Whether `handle` is a device whose transfers finish at once. None is
/// proven on Windows yet (`NUL` would need its device object checked, not
/// its name), so nothing runs inline here.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version")]
pub(crate) const fn is_inline_device(_handle: BorrowedHandle<'_>) -> Result<bool, Error> {
    Ok(false)
}

/// Performs `request` on `handle`, blocking until it is done. Used by pool
/// workers, which only receive disk handles.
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
        Request::ReadvDirect { ref bufs, offset, .. } => {
            transferv(raw, bufs, offset, super::Direction::Read, local)
        }
        Request::WritevDirect { ref bufs, offset, .. } => {
            transferv(raw, bufs, offset, super::Direction::Write, local)
        }
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => Err(Error::new(ErrorKind::InvalidInput)),
        Request::FsSync { .. } => {
            // SAFETY: the handle is valid for the duration of the borrow.
            check(unsafe { FlushFileBuffers(raw) }).map_err(Error::from_win32)?;
            Ok(0)
        }
        #[cfg(all(windows, charon_hazmat))]
        Request::DeviceIoControl { .. } => Err(Error::new(ErrorKind::Unsupported)),
        // No `fcntl(2)` on Windows: refused at submit (the table is empty).
        Request::RawFcntl { .. } | Request::RawIoctl { .. } | Request::RawUringCmd { .. } => {
            Err(Error::new(ErrorKind::Unsupported))
        }
        // The pool takes no sockets, paths, pipes or allocations here, and
        // timeouts never reach it.
        Request::Timeout { .. }
        | Request::Readv { .. }
        | Request::Writev { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::ResolveDns { .. }
        | Request::WatchVnode { .. }
        | Request::Fallocate { .. }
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
        | Request::Connect { .. }
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::Shutdown { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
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

/// No backend fills a metadata buffer on Windows yet.
///
/// # Safety
///
/// None needed; `unsafe` only to match Linux.
pub(crate) const unsafe fn decode_metadata(
    _buf: &crate::path::MetadataBuf,
) -> Option<crate::op::Metadata> {
    None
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
/// reported as its result ([`release`]). Only sockets are created on
/// Windows: `OpenAt` has no route here.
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

/// Creates an overlapped, non-inheritable IPv4 or IPv6 TCP socket, or
/// `None` for any other domain and type, which no Windows backend
/// creates. Never blocks. Winsock must have started.
///
/// # Errors
///
/// `WSASocketW`'s error.
pub(crate) fn new_socket(
    domain: crate::op::SocketDomain,
    kind: crate::op::SocketType,
) -> Option<Result<std::os::windows::io::OwnedSocket, Error>> {
    use crate::op::{SocketDomain, SocketType};
    use std::os::windows::io::{FromRawSocket as _, OwnedSocket};
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, INVALID_SOCKET, IPPROTO_TCP, SOCK_STREAM, WSA_FLAG_NO_HANDLE_INHERIT,
        WSA_FLAG_OVERLAPPED, WSASocketW,
    };
    let family = match (domain, kind) {
        (SocketDomain::Ipv4, SocketType::Stream) => AF_INET,
        (SocketDomain::Ipv6, SocketType::Stream) => AF_INET6,
        (_, SocketType::Datagram) => return None,
    };
    // SAFETY: no protocol info is passed; the arguments are plain values.
    let raw = unsafe {
        WSASocketW(
            family.into(),
            SOCK_STREAM,
            IPPROTO_TCP,
            ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Some(Err(wsa_error()));
    }
    // SAFETY: `WSASocketW` returned a new socket that nothing else owns.
    Some(Ok(unsafe { OwnedSocket::from_raw_socket(crate::num::u64_from_usize(raw)) }))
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

/// A socket address in Winsock's layout, and its length.
fn sockaddr(address: core::net::SocketAddr) -> (SOCKADDR_INET, i32) {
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
/// each `SOCKADDR_IN6` plus the 16 bytes it requires; and for the address
/// `ConnectEx` reads.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub(crate) struct AddressRoom([u8; 2 * usize_from(ACCEPT_ADDRESS)]);

/// The room `AcceptEx` takes for each address.
const ACCEPT_ADDRESS: u32 = 28 + 16;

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
    use windows_sys::Win32::Networking::WinSock::getsockname;
    let mut raw = SOCKADDR_INET::default();
    let mut len = i32::try_from(size_of::<SOCKADDR_INET>()).unwrap_or(0);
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
