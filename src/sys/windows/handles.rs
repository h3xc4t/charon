//! Windows handle-message peer admission and bounded wire records.

use core::ptr;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, SIO_AF_UNIX_GETPEERPID, SOCK_STREAM, WSAGetLastError, WSAIoctl,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessId};

use crate::error::{Error, ErrorKind};
use crate::net::HandleReceipt;
use crate::op::{HandleList, MAX_HANDLES, OwnedDescriptor};
use crate::sys::Moved;

use super::{check, last_error, socket_protocol};

use crate::sys::handle_wire::{HANDLE_BYTES, HEADER, values};
pub(crate) use crate::sys::handle_wire::{WIRE_BYTES, Wire};

/// Verifies the connected `AF_UNIX` stream and reads its peer PID.
pub(crate) fn peer_pid(transport: BorrowedHandle<'_>) -> Result<u32, Error> {
    let info = socket_protocol(transport)?;
    if info.iAddressFamily != i32::from(AF_UNIX) || info.iSocketType != SOCK_STREAM {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let mut pid = 0_u32;
    let mut returned = 0;
    // SAFETY: the socket stays open and the initialized outputs are writable
    // for this synchronous query. Some Windows builds report zero bytes
    // returned even when they wrote the PID.
    let result = unsafe {
        WSAIoctl(
            transport.as_raw_handle().addr(),
            SIO_AF_UNIX_GETPEERPID,
            ptr::null_mut(),
            0,
            (&raw mut pid).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(u32::MAX),
            &raw mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result != 0 {
        // SAFETY: reads Winsock's thread-local last error.
        return Err(Error::from_win32(unsafe { WSAGetLastError() }.cast_unsigned()));
    }
    if pid == 0 {
        return Err(Error::new(ErrorKind::NotConnected));
    }
    Ok(pid)
}

/// Validates the peer before duplicating any handles into its process.
pub(crate) fn check_peer(
    transport: BorrowedHandle<'_>,
    process: BorrowedHandle<'_>,
) -> Result<(), Error> {
    let peer = peer_pid(transport)?;
    // SAFETY: the supplied process handle is borrowed for the call.
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 {
        return Err(Error::from_win32(last_error()));
    }
    if peer != pid {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// Descriptor sources retained by the operation until the driver starts.
#[derive(Debug, Copy, Clone)]
pub(crate) struct SendInput<'a> {
    process: BorrowedHandle<'a>,
    marker: u8,
    count: u8,
    sources: [usize; MAX_HANDLES],
}

impl<'a> SendInput<'a> {
    pub(crate) fn new(
        process: BorrowedHandle<'a>,
        marker: u8,
        handles: &HandleList,
    ) -> Result<Self, Error> {
        let invalid = Error::new(ErrorKind::InvalidInput);
        let count = u8::try_from(handles.len()).map_err(|_| invalid)?;
        if count == 0 {
            return Err(invalid);
        }
        let mut sources = [0; MAX_HANDLES];
        for (slot, handle) in sources.iter_mut().zip(handles) {
            let OwnedDescriptor::Handle(handle) = handle else {
                return Err(Error::new(ErrorKind::Unsupported));
            };
            *slot = handle.as_raw_handle().addr();
        }
        Ok(Self { process, marker, count, sources })
    }

    pub(crate) fn check_peer(&self, transport: BorrowedHandle<'_>) -> Result<(), Error> {
        check_peer(transport, self.process)
    }

    /// Prepares a frame after the driver reserves the operation slot.
    ///
    /// # Safety
    ///
    /// The operation keeps the source handles open.
    pub(crate) unsafe fn stage(self) -> Result<(OwnedHandle, Wire), (Error, Moved)> {
        let process = self.process.try_clone_to_owned().map_err(|e| (e.into(), Moved::Nothing))?;
        let mut wire = [0; WIRE_BYTES];
        wire[0] = self.marker;
        for (slot, source) in wire[HEADER..]
            .as_chunks_mut::<HANDLE_BYTES>()
            .0
            .iter_mut()
            .zip(self.sources)
            .take(usize::from(self.count))
        {
            // SAFETY: the held source list keeps this handle open.
            let target = unsafe { duplicate(ptr::without_provenance_mut(source), self.process) };
            match target {
                Ok(value) => {
                    *slot = u64::try_from(value.addr()).unwrap_or(u64::MAX).to_le_bytes();
                }
                Err(error) => {
                    // SAFETY: all copies so far are private to this operation.
                    let moved = unsafe { rollback(self.process, &wire) };
                    return Err((error, moved));
                }
            }
        }
        wire[1] = self.count;
        Ok((process, wire))
    }
}

/// Copies a live ordinary handle into the peer as non-inheritable.
unsafe fn duplicate(source: HANDLE, process: BorrowedHandle<'_>) -> Result<HANDLE, Error> {
    // SAFETY: returns the calling process's pseudo handle.
    let current = unsafe { GetCurrentProcess() };
    let mut destination = ptr::null_mut();
    // SAFETY: both process handles and the source are live; the output is
    // writable. The resulting value belongs to the peer.
    check(unsafe {
        DuplicateHandle(
            current,
            source,
            process.as_raw_handle(),
            &raw mut destination,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    })
    .map_err(Error::from_win32)?;
    Ok(destination)
}

/// Closes the duplicates after a send that moved no frame bytes.
///
/// # Safety
///
/// Each nonzero wire value must still denote the duplicate created for
/// this operation. Neither the receiver nor the transport has seen it.
pub(crate) unsafe fn rollback(process: BorrowedHandle<'_>, wire: &Wire) -> Moved {
    let mut moved = Moved::Nothing;
    for bytes in wire[HEADER..].as_chunks::<HANDLE_BYTES>().0 {
        let Ok(value) = usize::try_from(u64::from_le_bytes(*bytes)) else {
            moved = Moved::Unknown;
            continue;
        };
        if value == 0 {
            break;
        }
        // SAFETY: these are the undisclosed copies in the retained peer.
        let closed = unsafe {
            DuplicateHandle(
                process.as_raw_handle(),
                ptr::without_provenance_mut(value),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if check(closed).is_err() {
            moved = Moved::Unknown;
        }
    }
    moved
}

/// Parses and checks an entire handle record before adopting any of it.
///
/// # Safety
///
/// Every value in a well-formed record must name a fresh ordinary handle
/// that the peer transferred to the receiver exclusively. This includes
/// the obligation to send on an exclusively framed transport.
pub(crate) unsafe fn adopt(wire: &Wire) -> Result<HandleReceipt, Error> {
    let (marker, values) = values(wire).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let handles = values
        .into_iter()
        .map(|value| {
            // SAFETY: the caller vouches for a fresh, ordinary owned handle.
            OwnedDescriptor::Handle(unsafe {
                OwnedHandle::from_raw_handle(ptr::without_provenance_mut(value))
            })
        })
        .collect();
    Ok(HandleReceipt::Message { marker, handles })
}
