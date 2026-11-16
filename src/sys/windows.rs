//! Operations performed directly with Win32 calls by blocking-pool workers.
//!
//! Type-checked for Windows; not executed by the test suite, which runs on
//! Linux.

use core::ptr;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, GetLastError, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_TYPE_DISK, FlushFileBuffers, GetFileType, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;

use super::{RawBuf, Request};
use crate::error::{Error, ErrorKind};

/// Whether `handle` refers to storage, where an operation ends in bounded
/// time. Pipes, sockets and consoles can block indefinitely.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the Unix version"
)]
pub(crate) fn is_disk(handle: BorrowedHandle<'_>) -> Result<bool, Error> {
    // SAFETY: the handle is valid for the duration of the borrow.
    Ok(unsafe { GetFileType(handle.as_raw_handle()) } == FILE_TYPE_DISK)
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

thread_local! {
    /// A manual-reset event per worker, for positioned transfers.
    static EVENT: Option<OwnedHandle> = {
        // SAFETY: no security attributes, no name.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        // SAFETY: a non-null result is a new handle owned by nobody else.
        (!event.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(event) })
    };
}

/// Performs `request` on `handle`, blocking until it is done. Used by pool
/// workers, which only receive disk handles.
pub(crate) fn perform_blocking(
    request: &Request<'_>,
    handle: BorrowedHandle<'_>,
) -> Result<u32, Error> {
    let raw = handle.as_raw_handle();
    match *request {
        Request::Read { buf, offset, .. } => transfer(raw, buf, offset, Direction::Read),
        Request::Write { buf, offset, .. } => transfer(raw, buf, offset, Direction::Write),
        Request::FsSync { .. } => {
            // SAFETY: the handle is valid for the duration of the borrow.
            if unsafe { FlushFileBuffers(raw) } == 0 {
                Err(Error::last_win32())
            } else {
                Ok(0)
            }
        }
        Request::Timeout { .. } => Err(Error::new(ErrorKind::InvalidInput)),
    }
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
/// `handle` must be valid, `buf` must be in flight (see
/// [`RawBuf::as_mut_slice`]), and `overlapped` must be null or valid until
/// the transfer completes.
unsafe fn issue(
    handle: HANDLE,
    buf: RawBuf,
    direction: Direction,
    transferred: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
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
) -> Result<u32, Error> {
    let mut transferred = 0_u32;
    let Some(offset) = offset else {
        // The current file position exists only for synchronous handles;
        // the pool refuses `None` for any other (`pool_position_ok`).
        // SAFETY: the handle is valid, the buffer is in flight, and no
        // OVERLAPPED is used.
        let ok = unsafe {
            issue(
                handle,
                buf,
                direction,
                &raw mut transferred,
                ptr::null_mut(),
            )
        };
        return if ok == 0 {
            // SAFETY: reads thread-local state only.
            eof_as_zero(unsafe { GetLastError() })
        } else {
            Ok(transferred)
        };
    };

    EVENT.with(|event| {
        let Some(event) = event else {
            return Err(Error::new(ErrorKind::Other));
        };
        let mut overlapped = OVERLAPPED::default();
        // Splitting the offset into its two halves.
        overlapped.Anonymous.Anonymous.Offset = (offset & 0xFFFF_FFFF) as u32;
        overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        // The low bit keeps the completion off any port the handle is
        // associated with; the object manager ignores it when waiting.
        overlapped.hEvent = event.as_raw_handle().map_addr(|address| address | 1);

        // SAFETY: the handle is valid, the buffer is in flight, and
        // `overlapped` lives until the transfer is complete (below).
        let ok = unsafe {
            issue(
                handle,
                buf,
                direction,
                &raw mut transferred,
                &raw mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(transferred);
        }
        // SAFETY: reads thread-local state only.
        let code = unsafe { GetLastError() };
        if code != ERROR_IO_PENDING {
            return eof_as_zero(code);
        }
        // SAFETY: as above; waits until the transfer is complete.
        if unsafe { GetOverlappedResult(handle, &raw const overlapped, &raw mut transferred, 1) }
            == 0
        {
            // SAFETY: reads thread-local state only.
            eof_as_zero(unsafe { GetLastError() })
        } else {
            Ok(transferred)
        }
    })
}
