//! RDMA datagrams as a carrier's device.

use std::os::fd::{AsFd, BorrowedFd};

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};
use crate::net::{RdmaDatagramAddress, RdmaDatagramSocket, RdmaPeer};
use crate::num::usize_from;

/// QUIC packets to one peer over an [`RdmaDatagramSocket`]. Use with
/// [`super::LocalMode::Record`].
///
/// Each packet is one datagram without a header of its own. Datagrams can get lost, come
/// twice or in another order, which QUIC repairs.
#[derive(Debug)]
pub struct RdmaDatagramLink {
    socket: RdmaDatagramSocket,
    peer: RdmaPeer,
    address: RdmaDatagramAddress,
}

/// Use only for readiness, after [`RdmaDatagramLink::arm`].
impl AsFd for RdmaDatagramLink {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// Whether a datagram from `sender` comes from `peer`. On InfiniBand a sender can leave out
/// its global identifier. Then its local one counts.
fn is_from(sender: RdmaDatagramAddress, peer: RdmaDatagramAddress) -> bool {
    let same_port =
        if sender.gid == [0; 16] { sender.lid == peer.lid } else { sender.gid == peer.gid };
    same_port && sender.queue == peer.queue
}

impl RdmaDatagramLink {
    /// Use a socket for the peer at `address` alone. Looking up its hardware address can
    /// take seconds, as in [`RdmaDatagramSocket::add_peer`].
    ///
    /// # Errors
    /// Returns the socket with `InvalidInput` if its [`RdmaDatagramSocket::limit`] is below
    /// [`PACKET_LIMIT`], or with the error of [`RdmaDatagramSocket::add_peer`].
    #[expect(clippy::result_large_err, reason = "a refusal returns the socket intact")]
    pub fn new(
        mut socket: RdmaDatagramSocket,
        address: RdmaDatagramAddress,
    ) -> Result<Self, (Error, RdmaDatagramSocket)> {
        if usize_from(socket.limit()) < PACKET_LIMIT {
            return Err((invalid(), socket));
        }
        match socket.add_peer(address) {
            Ok(peer) => Ok(Self { socket, peer, address }),
            Err(error) => Err((error, socket)),
        }
    }

    /// Have the descriptor become readable when the next datagram arrives. Then call
    /// [`Self::recv`] until it returns `WouldBlock` before waiting.
    ///
    /// # Errors
    /// The socket's first error, or the OS error: drop the path.
    pub fn arm(&mut self) -> Result<(), Error> {
        self.socket.arm()
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// `InvalidInput` for a packet that is empty or over [`PACKET_LIMIT`]. `WouldBlock`
    /// means that the device has every message: retry on a timer. Other errors end the
    /// socket: drop the path. A lost packet is no error.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        if packet.is_empty() || packet.len() > PACKET_LIMIT {
            return Err(invalid());
        }
        let peer = self.peer;
        let mut message = self.socket.next_message()?.ok_or(Error::new(ErrorKind::WouldBlock))?;
        let room = message.bytes_mut()?.get_mut(..packet.len()).ok_or_else(invalid)?;
        room.copy_from_slice(packet);
        message.send(peer, packet.len())
    }

    /// Read one packet from the peer without waiting. Retain the returned bytes if the
    /// carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or a datagram that is empty, over
    /// that limit or from another sender. A refused datagram is gone: read on. `WouldBlock`
    /// means no datagram waits. Other errors end the socket: drop the path.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT).ok_or_else(invalid)?;
        let datagram = self.socket.next_received()?.ok_or(Error::new(ErrorKind::WouldBlock))?;
        let bytes = datagram.bytes();
        if bytes.is_empty() || !datagram.sender().is_some_and(|from| is_from(from, self.address)) {
            return Err(invalid());
        }
        let packet = buffer.get_mut(..bytes.len()).ok_or_else(invalid)?;
        packet.copy_from_slice(bytes);
        Ok(packet)
    }
}
