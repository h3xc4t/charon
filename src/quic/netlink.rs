//! Netlink carrier: one packet per message between two user sockets.

use core::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{self, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};
use crate::net::{NetlinkAddress, NetlinkFlags, NetlinkHeader, NetlinkProtocol, NetlinkRecords};

/// Message type: the magic and format version of Charon's carrier segments.
/// The kernel reserves types below 16 for control messages.
const KIND: u16 = 0x4301;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// A `NETLINK_USERSOCK` channel between two ports of one network namespace.
/// Use with [`super::LocalMode::Record`].
///
/// Each message is one `nlmsghdr` and one packet, padded with zeros to four
/// bytes. Its sequence number names the sender's socket, so a new socket on
/// the peer's port does not pass for the old one.
#[derive(Debug)]
pub struct Netlink {
    socket: OwnedFd,
    local: NonZeroU32,
    peer: NonZeroU32,
    /// The sequence number of every message sent.
    token: u32,
    /// That of the first message received.
    peer_token: Option<u32>,
    /// The peer's socket is gone, whoever has its port now.
    gone: bool,
}

/// Use only for readiness.
impl AsFd for Netlink {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Netlink {
    /// Largest message, and the smallest buffer [`Self::recv`] takes.
    pub const MESSAGE_LIMIT: usize = NetlinkHeader::HEADER_LEN + PACKET_LIMIT;

    /// Open a nonblocking socket on port `local` that takes unicast messages
    /// only from port `peer`. Reserve both ports for this pair. Needs no
    /// privilege.
    ///
    /// # Errors
    /// Rejects equal ports. Otherwise the OS error: `EADDRINUSE` if another
    /// socket has the local port.
    pub fn open(local: NonZeroU32, peer: NonZeroU32) -> Result<Self, Error> {
        if local == peer {
            return Err(invalid());
        }
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        let family = net::AddressFamily::NETLINK;
        let protocol = net::Protocol::from_raw(
            NonZeroU32::new(NetlinkProtocol::Usersock.as_raw()).ok_or_else(invalid)?,
        );
        let socket = net::socket_with(family, SocketType::DGRAM, flags, Some(protocol))?;
        // The kernel never gives two sockets the same cookie. Its low half
        // repeats only after 2^32 sockets.
        let [a, b, c, d, ..] = net::sockopt::socket_cookie(&socket)?.to_le_bytes();
        net::bind(&socket, &NetlinkAddress::new(local.get(), 0))?;
        // Until connected it takes messages from any port. `recv` refuses them.
        net::connect(&socket, &NetlinkAddress::new(peer.get(), 0))?;
        let token = u32::from_le_bytes([a, b, c, d]);
        Ok(Self { socket, local, peer, token, peer_token: None, gone: false })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn peer(&self) -> NetlinkAddress {
        NetlinkAddress::new(self.peer.get(), 0)
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// `ConnectionRefused` if no socket has the peer's port, because it is
    /// gone or not open yet, and `NotConnected` ever after: drop the path and
    /// open a new channel. Other errors send nothing
    /// and keep it. `WouldBlock` means the peer's receive queue is full. The
    /// socket stays writable then, so retry on a timer, not on readiness.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let (message, len) = encode(packet, self.local, self.token)?;
        if self.gone {
            return Err(Error::new(ErrorKind::NotConnected));
        }
        let bytes = message.get(..len).ok_or_else(invalid)?;
        let sent = net::send(&self.socket, bytes, SendFlags::DONTWAIT)
            .inspect_err(|error| self.gone |= *error == Errno::CONNREFUSED)?;
        // Netlink queues a message whole.
        if sent == len { Ok(()) } else { Err(invalid()) }
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy. Works after a refused [`Self::send`], to
    /// read what the peer sent before it closed.
    ///
    /// # Errors
    /// `ConnectionReset` for a message from a new socket on the peer's port:
    /// drop the path. `InvalidInput` for a buffer below
    /// [`Self::MESSAGE_LIMIT`], a multicast message, another source or
    /// anything but one whole message of this format. A refused message is
    /// gone: read on. Other errors, including `WouldBlock`, preserve the OS
    /// code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..Self::MESSAGE_LIMIT).ok_or_else(invalid)?;
        let flags = RecvFlags::DONTWAIT | RecvFlags::TRUNC;
        let (_, len, source) = net::recvfrom(&self.socket, &mut *buffer, flags)?;
        let source = source.and_then(|source| SocketAddrNetlink::try_from(source).ok());
        if source != Some(SocketAddrNetlink::new(self.peer.get(), 0)) {
            return Err(invalid());
        }
        // A truncated message is longer than the buffer.
        let (token, packet) = decode(buffer.get(..len).ok_or_else(invalid)?, self.peer)?;
        if *self.peer_token.get_or_insert(token) != token {
            self.gone = true;
            return Err(Error::new(ErrorKind::ConnectionReset));
        }
        Ok(packet)
    }
}

/// A message and its padded length.
fn encode(
    packet: &[u8],
    from: NonZeroU32,
    token: u32,
) -> Result<([u8; Netlink::MESSAGE_LIMIT], usize), Error> {
    if !(1..=PACKET_LIMIT).contains(&packet.len()) {
        return Err(invalid());
    }
    let end = NetlinkHeader::HEADER_LEN.strict_add(packet.len());
    let len = u32::try_from(end).map_err(|_| invalid())?;
    let mut message = [0; Netlink::MESSAGE_LIMIT];
    let (header, body) = message.split_at_mut(NetlinkHeader::HEADER_LEN);
    header.copy_from_slice(
        &NetlinkHeader::new(len, KIND, NetlinkFlags::empty(), token, from.get()).encode(),
    );
    body.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
    Ok((message, NetlinkHeader::align_len(end).ok_or_else(invalid)?))
}

/// The token and packet of a datagram that is one canonical message.
fn decode(message: &[u8], from: NonZeroU32) -> Result<(u32, &[u8]), Error> {
    let record = NetlinkRecords::new(message).next().ok_or_else(invalid)??;
    let header = record.header;
    let end = NetlinkHeader::HEADER_LEN.strict_add(record.payload.len());
    if header.kind != KIND
        || !header.flags.is_empty()
        || header.port_id != from.get()
        || !(1..=PACKET_LIMIT).contains(&record.payload.len())
        || NetlinkHeader::align_len(end) != Some(message.len())
        || message.get(end..).is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
    {
        return Err(invalid());
    }
    Ok((header.seq, record.payload))
}

#[cfg(test)]
#[path = "../../tests/unit/linux/quic/netlink.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/linux/quic/netlink.rs"]
mod proofs;
