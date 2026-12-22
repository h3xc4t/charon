//! IEEE 802.15.4 carrier: segmented packets in the data frames of one PAN.

use core::time::Duration;
use std::os::fd::{BorrowedFd, OwnedFd};

use super::records::Framing;
use super::{Carrier, Records, SEGMENT_HEADER_LEN};
use crate::error::{Error, ErrorKind};
use crate::net::{RadioNode, SystemAddress};

/// Largest IEEE 802.15.4 frame (`IEEE802154_MTU`).
const FRAME: usize = 127;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// A link between two IEEE 802.15.4 nodes: the carrier key for
/// [`Records::radio`].
///
/// Names both ends by PAN and short or extended address. The peer uses the
/// same two addresses swapped, each in the same form. Any node in range can
/// send with either address, so only TLS tells who the peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadioLink {
    local: SystemAddress,
    peer: SystemAddress,
    payload: usize,
}

impl RadioLink {
    /// Link two addresses from [`SystemAddress::radio_short`] or
    /// [`SystemAddress::radio_extended`].
    ///
    /// # Errors
    /// Rejects other kinds of address, equal ones, the broadcast PAN and
    /// addresses that do not name one node: short `0xffff` and `0xfffe`,
    /// extended zero and group addresses.
    pub fn new(local: SystemAddress, peer: SystemAddress) -> Result<Self, Error> {
        let (Some((from, source)), Some((to, target))) = (local.as_radio(), peer.as_radio()) else {
            return Err(invalid());
        };
        if local == peer || [from, to].contains(&0xffff) || !unicast(source) || !unicast(target) {
            return Err(invalid());
        }
        // Frame control, sequence number, target PAN and checksum. The source
        // PAN is left out when it is the target's.
        let header = if from == to { 7 } else { 9_usize };
        let header = header.strict_add(width(source)).strict_add(width(target));
        Ok(Self { local, peer, payload: FRAME.strict_sub(header) })
    }

    /// Open a nonblocking datagram socket bound and connected for this link.
    ///
    /// Configure the interface first: channel, PAN and address. The kernel
    /// checks the PAN of a short local address, but not that of an extended
    /// one, and reports no channel. A wrong one looks like a silent peer.
    ///
    /// # Errors
    /// The OS error: `ENODEV` if no interface has the local address,
    /// `EAFNOSUPPORT` without the `ieee802154_socket` module.
    pub fn open(&self) -> Result<OwnedFd, Error> {
        use rustix::net::{self, AddressFamily, SocketFlags, SocketType};

        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        let socket = net::socket_with(AddressFamily::IEEE802154, SocketType::DGRAM, flags, None)?;
        net::bind(&socket, &self.local)?;
        net::connect(&socket, &self.peer)?;
        Ok(socket)
    }

    /// Read one frame from the peer without waiting and return its length.
    /// Use a socket from [`Self::open`] and at least 116 bytes.
    ///
    /// Connecting does not filter what the socket receives, so this checks
    /// each frame's source. A plain read cannot tell the peer's frames from
    /// another node's.
    ///
    /// # Errors
    /// `InvalidInput` for a frame from another address or longer than
    /// `buffer`. That frame is gone: read on. Other errors, including
    /// `WouldBlock` when nothing is queued, preserve the OS code.
    pub fn recv(&self, socket: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<usize, Error> {
        use rustix::net::{RecvFlags, recvfrom};

        let room = buffer.len();
        let (_, len, source) = recvfrom(socket, buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)?;
        let source = source.as_ref().and_then(SystemAddress::from_radio_source);
        if source != Some(self.peer) || len > room {
            return Err(invalid());
        }
        Ok(len)
    }
}

/// Whether `node` names one node.
const fn unicast(node: RadioNode) -> bool {
    match node {
        RadioNode::Short(address) => address < 0xfffe,
        RadioNode::Extended(address) => address[0] & 1 == 0 && u64::from_ne_bytes(address) != 0,
    }
}

/// Bytes an address takes in a frame header.
const fn width(node: RadioNode) -> usize {
    match node {
        RadioNode::Short(_) => 2,
        RadioNode::Extended(_) => 8,
    }
}

impl Records<RadioLink> {
    /// Carry packets in IEEE 802.15.4 data frames as versioned segments.
    ///
    /// Send each segment from [`Self::poll`] in one write to a socket from
    /// [`RadioLink::open`], and pass what [`RadioLink::recv`] returns to
    /// [`Self::receive`]. Segments fill a frame without link-layer security.
    /// Where the interface adds security, frames hold less and writes fail
    /// with `EMSGSIZE`: use [`Records::new`] with a smaller frame. It counts
    /// whole record IDs, so use it only if that security authenticates
    /// frames. Otherwise one forged record can end the path.
    ///
    /// `ttl` bounds an incomplete record as in [`Records::new`]. A full
    /// packet takes 12 to 14 frames, over 50 ms at 250 kbit/s: allow several
    /// times that. The kernel does not report a lost interface to a waiting
    /// read, so keep an idle timeout.
    ///
    /// # Errors
    /// Returns the intact carrier for a zero `ttl`.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn radio(carrier: Carrier<RadioLink>, ttl: Duration) -> Result<Self, Carrier<RadioLink>> {
        let budget = carrier.peer().payload.saturating_sub(SEGMENT_HEADER_LEN);
        Self::framed(carrier, Framing::OpenSegments, budget, ttl)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/linux/quic/radio.rs"]
mod tests;
