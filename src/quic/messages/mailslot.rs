//! Paired Windows mailslots.
#![allow(unsafe_code, reason = "mailslot calls")]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_SEM_TIMEOUT, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Mailslots::{CreateMailslotW, GetMailslotInfo};

use super::{NAME_LIMIT, check_name, check_packet, invalid};
use crate::error::{Error, ErrorKind};
use crate::quic::PACKET_LIMIT;

/// Packets [`Mailslots::send`] lets wait in the peer's slot. Windows sets no
/// limit of its own.
const DEPTH: u32 = 16;
const MESSAGE_SIZE: u32 = 1200;
const _: () = assert!(PACKET_LIMIT == 1200, "MESSAGE_SIZE is the packet limit");

/// The namespace of this computer. Another prefix would reach other computers
/// or a whole domain, where messages of more than 424 bytes fail.
const PREFIX: &[u8] = br"\\.\mailslot\";

/// `PREFIX`, the name and NUL, in UTF-16.
type Path = [u16; PREFIX.len() + NAME_LIMIT + 1];

/// A pair of mailslots between two processes of one computer. Use with
/// [`crate::quic::LocalMode::Record`].
///
/// Each end creates the slot it reads and writes to the peer's. Only the owner can
/// read a slot, but any process that its default access list lets write can add
/// packets, and nothing tells them apart but TLS. Dropping an end removes its slot
/// with the packets in it. Mailslots have no readiness: poll them on a timer.
/// Message-mode named pipes have one and need no pair.
#[derive(Debug)]
pub struct Mailslots {
    receiver: OwnedHandle,
    peer: Path,
    /// Opened by the first send that finds the peer's slot.
    sender: Option<OwnedHandle>,
    gone: bool,
}

impl Mailslots {
    /// Create the slot `local` and send to the slot `peer`, which need not exist
    /// yet. Each name is 1 to 64 letters, digits, `-` or `_`, in either case.
    ///
    /// # Errors
    /// Creates nothing. `InvalidInput` for other or equal names.
    /// `AlreadyExists` if a process has the slot `local`. Otherwise the OS error.
    pub fn open(local: &str, peer: &str) -> Result<Self, Error> {
        if local.eq_ignore_ascii_case(peer) {
            return Err(invalid());
        }
        let peer = path(peer)?;
        let local = path(local)?;
        // SAFETY: `local` is NUL-terminated and a null descriptor is allowed.
        let raw = unsafe { CreateMailslotW(local.as_ptr(), MESSAGE_SIZE, 0, core::ptr::null()) };
        Ok(Self { receiver: own(raw)?, peer, sender: None, gone: false })
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Sends nothing. `NotFound` if the peer has not opened its slot yet: retry
    /// on a timer. `ConnectionReset` if the slot is gone and `NotConnected`
    /// ever after, even if the name is in use again: drop the path once
    /// [`Self::recv`] has read what the peer sent. `WouldBlock` means 16 packets
    /// wait in the slot: retry on a timer. `InvalidInput` for a packet that is
    /// empty or above the carrier limit. Otherwise the OS error.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        check_packet(packet)?;
        if self.gone {
            return Err(Error::new(ErrorKind::NotConnected));
        }
        let sender = match &mut self.sender {
            Some(sender) => sender,
            none @ None => none.insert(writer(&self.peer)?),
        };
        write(sender, packet)
            .inspect_err(|error| self.gone = error.kind() == ErrorKind::ConnectionReset)
    }

    /// Read one packet without waiting. Retain the returned bytes if the
    /// carrier is busy. Works after a refused [`Self::send`].
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or an empty message,
    /// which is gone: read on. `WouldBlock` if there is no message. Otherwise
    /// the OS error.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT).ok_or_else(invalid)?;
        let mut len = 0;
        // SAFETY: the handle is open, `buffer` has `MESSAGE_SIZE` bytes and the
        // slot's zero timeout completes the read before the call returns.
        let read = unsafe {
            ReadFile(
                self.receiver.as_raw_handle(),
                buffer.as_mut_ptr(),
                MESSAGE_SIZE,
                &raw mut len,
                core::ptr::null_mut(),
            )
        };
        if read == 0 {
            let error = last();
            // The slot's timeout, which is zero.
            return Err(if error.os_code() == ERROR_SEM_TIMEOUT.cast_signed() {
                Error::with_os_code(ErrorKind::WouldBlock, error.os_code())
            } else {
                error
            });
        }
        let len = usize::try_from(len).map_err(|_| invalid())?;
        let packet = buffer.get(..len).ok_or_else(invalid)?;
        check_packet(packet)?;
        Ok(packet)
    }
}

/// Open the peer's slot. Mailslots require `FILE_SHARE_READ` and enforce no
/// share mode.
fn writer(path: &Path) -> Result<OwnedHandle, Error> {
    // SAFETY: `path` is NUL-terminated. The other pointers may be null.
    own(unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    })
}

fn write(sender: &OwnedHandle, packet: &[u8]) -> Result<(), Error> {
    let null = core::ptr::null_mut();
    let mut waiting = 0;
    // SAFETY: the handle is open, the kernel writes one count and the other
    // pointers may be null.
    let known =
        unsafe { GetMailslotInfo(sender.as_raw_handle(), null, null, &raw mut waiting, null) };
    if known == 0 {
        return Err(lost());
    }
    // Another writer may add packets before the write, but this end stops at the
    // limit whoever filled the slot.
    if waiting >= DEPTH {
        return Err(Error::new(ErrorKind::WouldBlock));
    }
    let len = u32::try_from(packet.len()).map_err(|_| invalid())?;
    let mut written = 0;
    // SAFETY: the handle is open and synchronous, and the kernel reads `len`
    // bytes of `packet`.
    let sent = unsafe {
        WriteFile(
            sender.as_raw_handle(),
            packet.as_ptr(),
            len,
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    // A slot takes a message whole.
    if sent == 0 { Err(lost()) } else { Ok(()) }
}

/// The last error of a call on the peer's slot. `ERROR_HANDLE_EOF` means that
/// it was closed.
fn lost() -> Error {
    let error = last();
    if error.os_code() == ERROR_HANDLE_EOF.cast_signed() {
        Error::with_os_code(ErrorKind::ConnectionReset, error.os_code())
    } else {
        error
    }
}

fn last() -> Error {
    // SAFETY: reads this thread's last error.
    Error::from_win32(unsafe { GetLastError() })
}

/// Own the handle a create call returned.
fn own(raw: windows_sys::Win32::Foundation::HANDLE) -> Result<OwnedHandle, Error> {
    if raw == INVALID_HANDLE_VALUE {
        return Err(last());
    }
    // SAFETY: the call returned an open handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn path(name: &str) -> Result<Path, Error> {
    let mut path = [0; PREFIX.len() + NAME_LIMIT + 1];
    let bytes = PREFIX.iter().chain(check_name(name)?);
    path.iter_mut().zip(bytes).for_each(|(to, from)| *to = u16::from(*from));
    Ok(path)
}
