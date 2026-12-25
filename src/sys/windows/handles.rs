//! Windows handle-message peer admission and bounded wire records.

use core::ptr;
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, AsSocket as _, BorrowedHandle, FromRawHandle, FromRawSocket,
    OwnedHandle, OwnedSocket,
};

use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT,
    SetHandleInformation,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, FROM_PROTOCOL_INFO, INVALID_SOCKET, SIO_AF_UNIX_GETPEERPID, SOCK_STREAM,
    WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADuplicateSocketW, WSAGetLastError,
    WSAIoctl, WSAPROTOCOL_INFOW, WSASocketW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessId};

use crate::error::{Error, ErrorKind};
use crate::net::HandleReceipt;
use crate::op::{HandleList, MAX_HANDLES, OwnedDescriptor};
use crate::sys::Moved;
use crate::sys::handle_wire::{HANDLE_BYTES, SOCKET_BYTES, values};
pub(crate) use crate::sys::handle_wire::{Shape, WIRE_BYTES, Wire};

use super::{check, last_error, socket_as_handle, socket_protocol};

pub(crate) const HEADER: usize = crate::sys::handle_wire::HEADER;
const _: () = assert!(SOCKET_BYTES == size_of::<WSAPROTOCOL_INFOW>());
const _: () = assert!(align_of::<WSAPROTOCOL_INFOW>() == 4);

fn winsock_error() -> Error {
    // SAFETY: reads Winsock's thread-local last error.
    Error::from_win32(unsafe { WSAGetLastError() }.cast_unsigned())
}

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
        return Err(winsock_error());
    }
    if pid == 0 {
        return Err(Error::new(ErrorKind::NotConnected));
    }
    Ok(pid)
}

/// The process at the other end; Windows does not tell the user.
pub(crate) fn peer_identity(
    transport: BorrowedHandle<'_>,
) -> Result<crate::net::PeerIdentity, Error> {
    let process = core::num::NonZeroU32::new(peer_pid(transport)?);
    Ok(crate::net::PeerIdentity { process, user: None, group: None })
}

/// Descriptor sources retained by the operation until the driver starts.
#[derive(Debug, Copy, Clone)]
pub(crate) struct SendInput<'a> {
    process: BorrowedHandle<'a>,
    shape: Shape,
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
        let mut sources = [0; MAX_HANDLES];
        let mut sockets = 0_u16;
        for (index, (slot, handle)) in sources.iter_mut().zip(handles).enumerate() {
            *slot = match handle {
                OwnedDescriptor::Handle(handle) => handle.as_raw_handle().addr(),
                OwnedDescriptor::Socket(socket) => {
                    let index = u32::try_from(index).map_err(|_| invalid)?;
                    sockets |= 1_u16.checked_shl(index).ok_or(invalid)?;
                    usize::try_from(socket.as_raw_socket()).map_err(|_| invalid)?
                }
            };
        }
        let shape = Shape::new(marker, count, sockets).ok_or(invalid)?;
        Ok(Self { process, shape, sources })
    }

    pub(crate) const fn shape(self) -> Shape {
        self.shape
    }

    pub(crate) fn check_peer(&self, transport: BorrowedHandle<'_>) -> Result<u32, Error> {
        let peer = peer_pid(transport)?;
        // SAFETY: the supplied process handle is borrowed for the call.
        let pid = unsafe { GetProcessId(self.process.as_raw_handle()) };
        if pid == 0 {
            return Err(Error::from_win32(last_error()));
        }
        if peer != pid {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(pid)
    }

    /// Prepares the complete frame after the driver reserves its slot.
    ///
    /// # Safety
    ///
    /// The operation keeps the source handles open, `pid` is the matched
    /// peer, and `wire` is four-byte aligned.
    pub(crate) unsafe fn stage(
        self,
        pid: u32,
        wire: &mut Wire,
    ) -> Result<OwnedHandle, (Error, Moved)> {
        let process =
            self.process.try_clone_to_owned().map_err(|error| (error.into(), Moved::Nothing))?;
        // SAFETY: as for this function.
        unsafe { stage_into(self.process, self.shape, &self.sources, pid, wire) }?;
        Ok(process)
    }

    /// Checks the peer on `transport` and keeps what a pool worker needs
    /// to stage and send the frame later, owning the process handle.
    pub(crate) fn hold(self, transport: BorrowedHandle<'_>) -> Result<HeldSend, Error> {
        let pid = self.check_peer(transport)?;
        let process = self.process.try_clone_to_owned()?;
        Ok(HeldSend { process, pid, shape: self.shape, sources: self.sources })
    }
}

/// A handle send held for a pool worker ([`SendInput::hold`]).
#[derive(Debug)]
pub(crate) struct HeldSend {
    process: OwnedHandle,
    pid: u32,
    shape: Shape,
    sources: [usize; MAX_HANDLES],
}

/// Writes the header and one duplicate per source into `wire`, closing
/// the prepared copies again if one fails.
///
/// # Safety
///
/// As for [`SendInput::stage`].
unsafe fn stage_into(
    process: BorrowedHandle<'_>,
    shape: Shape,
    sources: &[usize; MAX_HANDLES],
    pid: u32,
    wire: &mut Wire,
) -> Result<(), (Error, Moved)> {
    let invalid = (Error::new(ErrorKind::InvalidInput), Moved::Nothing);
    let (header, mut body) =
        wire.as_mut_slice().split_first_chunk_mut::<HEADER>().ok_or(invalid)?;
    *header = shape.header();
    for (prepared, (width, &source)) in shape.widths().zip(sources).enumerate() {
        let Some((record, rest)) = body.split_at_mut_checked(width) else {
            return Err((invalid.0, Moved::Unknown));
        };
        // SAFETY: this source stays live. Its selected record is complete
        // and aligned, and the peer PID was checked before staging.
        let duplicated = unsafe { encode_copy(record, source, process, pid) };
        if let Err(error) = duplicated {
            // SAFETY: none of the prepared copies reached the transport.
            let moved = unsafe { rollback(process, shape, wire, prepared) };
            return Err((error, moved));
        }
        body = rest;
    }
    Ok(())
}

/// A handle frame a pool worker sends or receives on a registered
/// `AF_UNIX` stream no completion port holds, behind `Quirks::POOL_MAY_WAIT`.
#[derive(Debug)]
pub(crate) enum PeerHandles {
    /// A held send.
    Send(HeldSend),
    /// A receive into the engine's output; `true` admits sockets.
    Receive(crate::net::RawHandleBuf, bool),
}

/// The frame room: the records inside are four-byte aligned.
#[repr(C, align(4))]
struct Room(Wire);

/// Sends or receives one handle frame on `transport`, waiting for the
/// peer without bound. A send closes its copies again if no byte left;
/// a receive at end of stream before any byte reports no marker.
///
/// # Safety
///
/// The operation keeps the send's sources open, and the receive's output
/// alive and the engine's alone, until this returns. A receive carries
/// the caller's vouch for this transport (`WinHandleReceive`).
///
/// # Errors
///
/// Winsock's error, [`ErrorKind::BrokenPipe`] for a frame the peer cut
/// short, [`ErrorKind::InvalidInput`] for a malformed one and
/// [`ErrorKind::Unsupported`] for sockets not admitted; with what moved.
pub(crate) unsafe fn wait_handles(
    transport: BorrowedHandle<'_>,
    call: &PeerHandles,
) -> Result<u32, (Error, Moved)> {
    let mut room = Room([0; WIRE_BYTES]);
    match call {
        PeerHandles::Send(send) => {
            let process = std::os::windows::io::AsHandle::as_handle(&send.process);
            // SAFETY: the operation keeps the sources open; the peer was
            // checked when the send was held.
            unsafe { stage_into(process, send.shape, &send.sources, send.pid, &mut room.0) }?;
            // SAFETY: the room outlives the call, which reads only it.
            match unsafe { frame(transport, &mut room.0, send.shape.len(), false) } {
                Ok(()) => Ok(1),
                Err((error, 0)) => {
                    let count = usize::from(send.shape.count());
                    // SAFETY: no byte of the frame reached the peer.
                    Err((error, unsafe { rollback(process, send.shape, &room.0, count) }))
                }
                Err((error, _)) => Err((error, Moved::Unknown)),
            }
        }
        PeerHandles::Receive(buf, accept_sockets) => {
            let partial = |error| (error, Moved::Unknown);
            // SAFETY: the room outlives the call, which writes only it.
            match unsafe { frame(transport, &mut room.0, HEADER, true) } {
                Ok(()) => {}
                Err((error, 0)) if error.kind() == ErrorKind::BrokenPipe => {
                    // SAFETY: the engine holds the output until this returns.
                    unsafe { buf.publish(HandleReceipt::NoMarker) };
                    return Ok(0);
                }
                Err((error, 0)) => return Err((error, Moved::Nothing)),
                Err((error, _)) => return Err(partial(error)),
            }
            let shape =
                Shape::parse(&room.0).ok_or(partial(Error::new(ErrorKind::InvalidInput)))?;
            if shape.contains_sockets() && !accept_sockets {
                return Err(partial(Error::new(ErrorKind::Unsupported)));
            }
            let rest = room.0.get_mut(HEADER..).ok_or(partial(Error::new(ErrorKind::Other)))?;
            // SAFETY: as above.
            unsafe { frame(transport, rest, shape.len().saturating_sub(HEADER), true) }
                .map_err(|(error, _)| partial(error))?;
            // SAFETY: the frame is complete and the operation carries the
            // vouch for this transport.
            let receipt = unsafe { adopt(shape, &room.0) }.map_err(partial)?;
            // SAFETY: the engine holds the output until this returns.
            unsafe { buf.publish(receipt) };
            Ok(1)
        }
    }
}

/// Moves `len` bytes of `bytes` over `transport`, returning on failure
/// the error and how many bytes had moved; end of stream is
/// [`ErrorKind::BrokenPipe`].
///
/// # Safety
///
/// `transport` is a live socket.
unsafe fn frame(
    transport: BorrowedHandle<'_>,
    bytes: &mut [u8],
    len: usize,
    receive: bool,
) -> Result<(), (Error, usize)> {
    let mut done = 0;
    while done < len {
        let rest = bytes.get_mut(done..len).ok_or((Error::new(ErrorKind::Other), done))?;
        let raw = crate::sys::RawBuf::new(ptr::NonNull::from(&mut *rest).cast(), rest.len());
        let call = if receive { super::PeerCall::Recv(raw) } else { super::PeerCall::Send(raw) };
        // SAFETY: `rest` is live and borrowed for the call.
        match unsafe { super::wait_peer(transport, call) } {
            Ok(0) => return Err((Error::new(ErrorKind::BrokenPipe), done)),
            Ok(moved) => done = done.saturating_add(crate::num::usize_from(moved)),
            Err(error) => return Err((error, done)),
        }
    }
    Ok(())
}

/// Encodes one copy from a live source into its complete, aligned record.
unsafe fn encode_copy(
    record: &mut [u8],
    source: usize,
    process: BorrowedHandle<'_>,
    pid: u32,
) -> Result<(), Error> {
    if record.len() == SOCKET_BYTES {
        record.fill(0);
        // SAFETY: the source socket is live and the aligned provider
        // buffer is writable for the call.
        let result = unsafe { WSADuplicateSocketW(source, pid, record.as_mut_ptr().cast()) };
        return if result == 0 { Ok(()) } else { Err(winsock_error()) };
    }
    // SAFETY: the held source list keeps this ordinary handle open.
    let handle = unsafe { duplicate(ptr::without_provenance_mut(source), process) }?;
    record.copy_from_slice(&u64::try_from(handle.addr()).unwrap_or(u64::MAX).to_le_bytes());
    Ok(())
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

/// Closes the undisclosed ordinary copies. Winsock supplies no provider
/// operation to revoke a copy without receiving its provider record.
///
/// # Safety
///
/// Every prepared ordinary value must still denote the duplicate created
/// for this operation. Neither the peer nor the transport has seen it.
pub(crate) unsafe fn rollback(
    process: BorrowedHandle<'_>,
    shape: Shape,
    wire: &Wire,
    prepared: usize,
) -> Moved {
    let Some(mut body) = wire.get(HEADER..) else { return Moved::Unknown };
    let mut moved = Moved::Nothing;
    for width in shape.widths().take(prepared) {
        let Some((record, rest)) = body.split_at_checked(width) else { return Moved::Unknown };
        body = rest;
        if width == SOCKET_BYTES {
            moved = Moved::Unknown;
            continue;
        }
        let Ok(bytes) = <[u8; HANDLE_BYTES]>::try_from(record) else { return Moved::Unknown };
        let Ok(value) = usize::try_from(u64::from_le_bytes(bytes)) else { return Moved::Unknown };
        // SAFETY: this ordinary handle is an undisclosed copy in the retained peer.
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
/// Every value in a well-formed record must name a fresh handle or socket
/// that the peer transferred to the receiver exclusively. Provider records
/// must be the intended peer's Winsock output. The wire is four-byte aligned.
pub(crate) unsafe fn adopt(shape: Shape, wire: &Wire) -> Result<HandleReceipt, Error> {
    let invalid = Error::new(ErrorKind::InvalidInput);
    let mut body = wire.get(HEADER..shape.len()).ok_or(invalid)?;
    let mut ordinary = values(shape, body).ok_or(invalid)?.into_iter();
    let mut handles = HandleList::new();
    let mut error = None;
    for width in shape.widths() {
        let (record, rest) = body.split_at_checked(width).ok_or(invalid)?;
        body = rest;
        let adopted = if width == SOCKET_BYTES {
            // SAFETY: the vouch covers this exact provider record.
            unsafe { adopt_socket(record) }.map(OwnedDescriptor::Socket)
        } else {
            ordinary.next().map_or(Err(invalid), |raw| {
                // SAFETY: the vouch covers this fresh ordinary owned handle.
                Ok(OwnedDescriptor::Handle(unsafe {
                    OwnedHandle::from_raw_handle(ptr::without_provenance_mut(raw))
                }))
            })
        };
        match adopted {
            Ok(handle) => {
                handles.push(handle).ok();
            }
            Err(problem) => {
                error.get_or_insert(problem);
            }
        }
    }
    if let Some(error) = error {
        return Err(error);
    }
    Ok(HandleReceipt::Message { marker: shape.marker, handles })
}

/// Adopts one aligned provider record the peer transferred exclusively.
unsafe fn adopt_socket(record: &[u8]) -> Result<OwnedSocket, Error> {
    // SAFETY: the caller vouches for the aligned, complete provider record.
    let raw = unsafe {
        WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            record.as_ptr().cast(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(winsock_error());
    }
    // SAFETY: the vouch and Winsock returned exclusive ownership.
    let socket = unsafe { OwnedSocket::from_raw_socket(u64::try_from(raw).unwrap_or(u64::MAX)) };
    // SAFETY: the socket stays open while clearing inheritance.
    let changed = unsafe {
        SetHandleInformation(
            socket_as_handle(socket.as_socket()).as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            0,
        )
    };
    check(changed).map_err(Error::from_win32)?;
    Ok(socket)
}
