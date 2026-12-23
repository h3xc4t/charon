//! Paired Mach ports on macOS.
#![allow(unsafe_code, reason = "Mach port and message calls")]

use core::ffi::c_void;

use super::{check_packet, invalid};
use crate::buf::MachSendRight;
use crate::buf::apple::{check_mach, task};
use crate::error::{Error, ErrorKind};
use crate::quic::PACKET_LIMIT;

// mach/port.h, mach/message.h.
const RIGHT_RECEIVE: u32 = 1;
const TYPE_COPY_SEND: u32 = 19;
const TYPE_MAKE_SEND: u32 = 20;
const BITS_COMPLEX: u32 = 1 << 31;
const SEND: i32 = 0x1 | 0x10;
const RECEIVE: i32 = 0x2 | 0x100;
const SEND_INVALID_DEST: i32 = 0x1000_0003;
const SEND_TIMED_OUT: i32 = 0x1000_0004;
const RECEIVE_TIMED_OUT: i32 = 0x1000_4003;
const RECEIVE_TOO_LARGE: i32 = 0x1000_4004;

/// Upper half of every message ID: the magic and format version. The lower
/// half is the packet's length, because Mach sizes are multiples of four.
const KIND: u32 = 0x4301 << 16;
const HEADER_LEN: usize = 24;
/// `MAX_TRAILER_SIZE`. The kernel appends a trailer to what it delivers.
const TRAILER_LIMIT: usize = 68;

/// `mach_msg_header_t` and the bytes after it.
#[repr(C)]
struct Message {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: u32,
    body: [u8; PACKET_LIMIT + TRAILER_LIMIT],
}
const _: () = assert!(size_of::<Message>() == HEADER_LEN + PACKET_LIMIT + TRAILER_LIMIT);
const _: () = assert!(PACKET_LIMIT.is_multiple_of(4));

impl Message {
    const EMPTY: Self = Self {
        bits: 0,
        size: 0,
        remote: 0,
        local: 0,
        voucher: 0,
        id: 0,
        body: [0; PACKET_LIMIT + TRAILER_LIMIT],
    };

    /// Send or receive without waiting. Returns the `mach_msg` code.
    fn transfer(&mut self, option: i32, receive_limit: u32, receive_name: u32) -> i32 {
        let size = self.size;
        let message = (&raw mut *self).cast();
        // SAFETY: the kernel reads `size` bytes, which `send` keeps inside the
        // message, and writes at most `receive_limit` bytes, which is zero or
        // the message's size.
        unsafe { mach_msg(message, option, size, receive_limit, receive_name, 0, 0) }
    }

    /// Release every right and all memory the kernel put in this message.
    fn destroy(&mut self) {
        // SAFETY: the kernel wrote this message, and nothing has taken its
        // rights or memory.
        unsafe { mach_msg_destroy((&raw mut *self).cast()) };
    }
}

unsafe extern "C" {
    fn mach_port_allocate(task: u32, right: u32, name: *mut u32) -> i32;
    fn mach_port_insert_right(task: u32, name: u32, right: u32, disposition: u32) -> i32;
    fn mach_port_mod_refs(task: u32, name: u32, right: u32, delta: i32) -> i32;
    fn mach_msg(
        message: *mut c_void,
        option: i32,
        send_size: u32,
        receive_limit: u32,
        receive_name: u32,
        timeout: u32,
        notify: u32,
    ) -> i32;
    fn mach_msg_destroy(message: *mut c_void);
}

/// The receive end of a [`MachPorts`] channel, before it knows its peer.
/// Dropping it destroys the port.
#[derive(Debug)]
pub struct MachInbox(u32);

impl MachInbox {
    /// Create a port that queues up to 5 messages.
    ///
    /// # Errors
    /// `OutOfMemory` if the task has no room for another port.
    pub fn new() -> Result<Self, Error> {
        let mut name = 0;
        // SAFETY: the kernel writes one port name.
        check_mach(unsafe { mach_port_allocate(task(), RIGHT_RECEIVE, &raw mut name) })?;
        Ok(Self(name))
    }

    /// A right to send to this inbox. Give it to the one peer, for example
    /// through a launchd service or in a Mach message of your own.
    ///
    /// # Errors
    /// The kernel's error if the task holds too many rights to the port.
    pub fn send_right(&self) -> Result<MachSendRight, Error> {
        // SAFETY: this value owns the receive right, from which the call makes
        // a send right with the same name.
        check_mach(unsafe { mach_port_insert_right(task(), self.0, self.0, TYPE_MAKE_SEND) })?;
        // SAFETY: the call above made this reference.
        unsafe { MachSendRight::from_raw(self.0) }
    }

    /// Complete the channel with the right the peer's
    /// [`Self::send_right`] returned.
    #[must_use]
    pub const fn connect(self, peer: MachSendRight) -> MachPorts {
        MachPorts { inbox: self, peer, gone: false }
    }
}

impl Drop for MachInbox {
    fn drop(&mut self) {
        // SAFETY: this value owns the receive right.
        unsafe { mach_port_mod_refs(task(), self.0, RIGHT_RECEIVE, -1) };
    }
}

/// A pair of Mach ports between two tasks. Use with
/// [`crate::quic::LocalMode::Record`].
///
/// Each end owns the port it reads and holds a send right to the peer's. Only
/// holders of a send right can add packets, and no one else can take them.
/// Dropping an end destroys its port with the packets in it.
#[derive(Debug)]
pub struct MachPorts {
    inbox: MachInbox,
    peer: MachSendRight,
    gone: bool,
}

impl MachPorts {
    /// The name of the port this end reads, for `EVFILT_MACHPORT` on a kqueue
    /// of your own. Use only for readiness. There is none for sends.
    #[must_use]
    pub const fn receiver(&self) -> u32 {
        self.inbox.0
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Sends nothing. `ConnectionReset` if the peer's port is gone and
    /// `NotConnected` ever after: drop the path once [`Self::recv`] has read
    /// what the peer sent. `WouldBlock` means the peer's port is full:
    /// retry on a timer. `InvalidInput` for a packet that is empty or above
    /// the carrier limit. Otherwise the `mach_msg` code.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        check_packet(packet)?;
        if self.gone {
            return Err(Error::new(ErrorKind::NotConnected));
        }
        let mut message = Message::EMPTY;
        let (id, size) = encode(packet.len()).ok_or_else(invalid)?;
        message.bits = TYPE_COPY_SEND;
        message.remote = self.peer.as_raw_name();
        message.id = id;
        message.size = size;
        message.body.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
        match message.transfer(SEND, 0, 0) {
            0 => Ok(()),
            code @ SEND_TIMED_OUT => {
                // The kernel hands the message back with a reference to the
                // port that the copy made.
                message.destroy();
                Err(Error::with_os_code(ErrorKind::WouldBlock, code))
            }
            code @ SEND_INVALID_DEST => {
                self.gone = true;
                Err(Error::with_os_code(ErrorKind::ConnectionReset, code))
            }
            code => Err(Error::with_os_code(ErrorKind::Other, code)),
        }
    }

    /// Read one packet without waiting. Retain the returned bytes if the
    /// carrier is busy. Works after a refused [`Self::send`].
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or a message of
    /// another form. A refused message is gone with every right and all memory
    /// it carried: read on. `WouldBlock` if there is no message. Otherwise
    /// the `mach_msg` code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT).ok_or_else(invalid)?;
        let mut message = Message::EMPTY;
        let limit = u32::try_from(size_of::<Message>()).map_err(|_| invalid())?;
        match message.transfer(RECEIVE, limit, self.inbox.0) {
            0 => {}
            code @ RECEIVE_TIMED_OUT => {
                return Err(Error::with_os_code(ErrorKind::WouldBlock, code));
            }
            // The kernel has destroyed it.
            code @ RECEIVE_TOO_LARGE => {
                return Err(Error::with_os_code(ErrorKind::InvalidInput, code));
            }
            code => return Err(Error::with_os_code(ErrorKind::Other, code)),
        }
        // A reply port arrives as `remote`, other rights and memory only in a
        // complex message.
        let plain = message.bits & BITS_COMPLEX == 0 && message.remote == 0 && message.voucher == 0;
        let len = decode(message.id, message.size).filter(|_| plain);
        let packet = len.and_then(|len| message.body.get(..len));
        let Some((packet, buffer)) = packet.zip(len.and_then(|len| buffer.get_mut(..len))) else {
            message.destroy();
            return Err(invalid());
        };
        buffer.copy_from_slice(packet);
        Ok(buffer)
    }
}

/// The ID and size of the message for a packet of `len` bytes.
fn encode(len: usize) -> Option<(u32, u32)> {
    let size = u32::try_from(len.checked_next_multiple_of(4)?.checked_add(HEADER_LEN)?).ok()?;
    Some((KIND | u32::from(u16::try_from(len).ok()?), size))
}

/// The packet's length, if [`encode`] makes this ID and size for one.
fn decode(id: u32, size: u32) -> Option<usize> {
    let len = usize::from(u16::try_from(id ^ KIND).ok()?);
    let valid = (1..=PACKET_LIMIT).contains(&len) && encode(len) == Some((id, size));
    valid.then_some(len)
}

#[cfg(test)]
#[path = "../../../tests/unit/macos/quic/mach_ports.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../../tests/kani/macos/quic/mach_ports.rs"]
mod proofs;
