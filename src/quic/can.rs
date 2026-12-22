//! CAN carriers: raw frames in a compact fragment format, and ISO-TP and
//! J1939 sockets, which reassemble in the kernel.

use core::time::Duration;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use zerocopy::byteorder::network_endian::U32;

use super::records::{DecodedSegment, Framing};
use super::{Carrier, Local, LocalMode, PACKET_LIMIT, Records};
use crate::error::{Error, ErrorKind};
use crate::net::{
    CanAddress, CanFdFlags, CanFrame, CanFrameKind, CanId, CanProtocol, CanXlFlags, CanXlFrame,
    InterfaceIndex, SocketName,
};
use crate::sys::NameSide;
use crate::sys::unix::{
    CanRawOption, can_isotp_flags, can_j1939_promiscuous, interface_mtu, set_can_raw_option,
    socket_name,
};

/// Fragment header bytes at the start of a classical or FD payload.
const HEADER_LEN: usize = 4;
const CLASSIC_PAYLOAD: usize = 8 - HEADER_LEN;
const FD_PAYLOAD: usize = 64 - HEADER_LEN;

// The header is one network-order word: two version bits, the low ten bits
// of the record ID, the record length less one in eleven bits and the
// fragment index in nine.
const VERSION: u32 = 1;
const VERSION_SHIFT: u32 = 30;
const ID_SHIFT: u32 = 20;
const TOTAL_SHIFT: u32 = 9;
const TOTAL_MASK: u32 = 0x7ff;
const INDEX_MASK: u32 = 0x1ff;
/// The record ID bits a fragment carries.
pub(super) const ID_MASK: u32 = 0x3ff;

const _: () = assert!(PACKET_LIMIT.div_ceil(CLASSIC_PAYLOAD) <= 1 << TOTAL_SHIFT);
const _: () = assert!(PACKET_LIMIT <= 1 << (ID_SHIFT - TOTAL_SHIFT));

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// An option the kernel does not know means a frame format it lacks.
const fn missing_option(error: Error) -> Error {
    if error.os_code() == libc::ENOPROTOOPT { Error::new(ErrorKind::Unsupported) } else { error }
}

/// A two-node link over raw CAN frames: the carrier key for [`Records::can`].
///
/// Names the interface, the identifier each end sends with and the frame
/// format. The peer uses the same values with the two identifiers swapped.
/// Reserve both identifiers for this link: any node on the bus can send
/// with them, so only TLS tells who the peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanLink {
    interface: InterfaceIndex,
    tx: CanId,
    rx: CanId,
    format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Classic,
    Fd(CanFdFlags),
    Xl { tx: u16, rx: u16, sdt: u8, acceptance: u32 },
}

/// What one accepted frame holds.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Received<'a> {
    /// Part of a packet. `id` holds only the bits under [`ID_MASK`].
    Fragment(DecodedSegment<'a>),
    /// A whole packet.
    Packet(&'a [u8]),
}

impl CanLink {
    /// Link over classical frames, four packet bytes in each.
    ///
    /// # Errors
    /// Rejects equal identifiers, which cannot tell a peer from an echo.
    pub fn classic(interface: InterfaceIndex, tx: CanId, rx: CanId) -> Result<Self, Error> {
        Self::new(interface, tx, rx, Format::Classic)
    }

    /// Link over CAN FD frames, up to 60 packet bytes in each. `flags` go
    /// with every frame sent, such as [`CanFdFlags::BRS`].
    ///
    /// # Errors
    /// Rejects equal identifiers, which cannot tell a peer from an echo.
    pub fn fd(
        interface: InterfaceIndex,
        tx: CanId,
        rx: CanId,
        flags: CanFdFlags,
    ) -> Result<Self, Error> {
        Self::new(interface, tx, rx, Format::Fd(flags))
    }

    /// Link over CAN XL frames, one whole packet in each. The identifiers
    /// are the arbitration priorities. Both ends agree on a service data
    /// unit type and an acceptance field reserved for this link.
    ///
    /// # Errors
    /// Rejects extended identifiers, which XL frames lack, and equal ones.
    pub fn xl(
        interface: InterfaceIndex,
        tx: CanId,
        rx: CanId,
        sdt: u8,
        acceptance: u32,
    ) -> Result<Self, Error> {
        let (Some(send), Some(receive)) = (tx.as_standard(), rx.as_standard()) else {
            return Err(invalid());
        };
        Self::new(interface, tx, rx, Format::Xl { tx: send, rx: receive, sdt, acceptance })
    }

    fn new(interface: InterfaceIndex, tx: CanId, rx: CanId, format: Format) -> Result<Self, Error> {
        if tx == rx {
            return Err(invalid());
        }
        Ok(Self { interface, tx, rx, format })
    }

    /// Open a nonblocking `CAN_RAW` socket for this link.
    ///
    /// The socket is bound to the interface, receives only the peer's
    /// identifier and gets neither error frames nor its own frames. It
    /// carries whole native frames: write each one from [`Records::poll`] in
    /// one call and read into at least 2061 bytes.
    ///
    /// # Errors
    /// `Unsupported` if the kernel lacks this frame format or the
    /// interface's MTU is too small for it. Otherwise the OS error, such as
    /// that of a missing interface. A socket for an interface that is down
    /// opens, and its first operation fails with `ENETDOWN`.
    pub fn open(&self) -> Result<OwnedFd, Error> {
        use rustix::net::{self, Protocol, SocketFlags, SocketType};

        let protocol =
            core::num::NonZeroU32::new(CanProtocol::Raw.as_raw()).map(Protocol::from_raw);
        let socket = net::socket_with(
            crate::num::can_address_family(),
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            protocol,
        )?;
        let (option, frame) = match self.format {
            Format::Classic => (None, 16),
            Format::Fd(_) => (Some(CanRawOption::FdFrames), 72),
            Format::Xl { .. } => {
                (Some(CanRawOption::XlFrames), CanXlFrame::HEADER_LEN + PACKET_LIMIT)
            }
        };
        if let Some(option) = option {
            set_can_raw_option(socket.as_fd(), option).map_err(missing_option)?;
        }
        if interface_mtu(socket.as_fd(), self.interface)? < frame {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        // Match every identifier bit and the extended and remote flags, so
        // no remote frame or identifier of the other width gets through.
        let filter = CanRawOption::Filter { id: self.rx.as_raw(), mask: 0xdfff_ffff };
        set_can_raw_option(socket.as_fd(), filter)?;
        // The usual default holds 222 frames and a packet can take 300. The
        // kernel lowers a larger request to its own limit.
        net::sockopt::set_socket_recv_buffer_size(&socket, 1 << 20)?;
        net::bind(&socket, &CanAddress::raw(Some(self.interface)))?;
        Ok(socket)
    }

    /// Packet bytes in one frame.
    const fn payload(&self) -> usize {
        match self.format {
            Format::Classic => CLASSIC_PAYLOAD,
            Format::Fd(_) => FD_PAYLOAD,
            Format::Xl { .. } => PACKET_LIMIT,
        }
    }

    /// Write one native frame and return its length.
    pub(super) fn encode(
        &self,
        fragment: &DecodedSegment<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if let Format::Xl { tx, sdt, acceptance, .. } = self.format {
            let frame = CanXlFrame::new(tx, sdt, acceptance, fragment.payload)?;
            return Ok(frame.encode_into(out)?.len());
        }
        let mut data = [0; 64];
        let (header, body) = data.split_first_chunk_mut::<HEADER_LEN>().ok_or_else(invalid)?;
        *header = zerocopy::transmute!(U32::new(self.header(fragment)?));
        body.get_mut(..fragment.payload.len())
            .ok_or_else(invalid)?
            .copy_from_slice(fragment.payload);
        let used = padded(HEADER_LEN.saturating_add(fragment.payload.len()));
        let data = data.get(..used).ok_or_else(invalid)?;
        let frame = match self.format {
            Format::Fd(flags) => CanFrame::fd(self.tx, flags, data)?,
            Format::Classic | Format::Xl { .. } => CanFrame::classic(self.tx, data)?,
        };
        let frame = frame.encode();
        let frame = frame.as_bytes();
        out.get_mut(..frame.len()).ok_or_else(invalid)?.copy_from_slice(frame);
        Ok(frame.len())
    }

    /// The header word of a fragment this link's payload size aligns.
    fn header(&self, fragment: &DecodedSegment<'_>) -> Result<u32, Error> {
        let offset = usize::from(fragment.offset);
        let index = offset.checked_div(self.payload()).ok_or_else(invalid)?;
        if !offset.is_multiple_of(self.payload())
            || fragment.payload.len() != self.expected(index, fragment.total)?
        {
            return Err(invalid());
        }
        let index = u32::try_from(index).map_err(|_| invalid())?;
        let last = u32::from(fragment.total).checked_sub(1).ok_or_else(invalid)?;
        Ok((VERSION << VERSION_SHIFT)
            | ((fragment.id & ID_MASK) << ID_SHIFT)
            | (last << TOTAL_SHIFT)
            | index)
    }

    /// Packet bytes in fragment `index` of a `total` byte record.
    fn expected(&self, index: usize, total: u16) -> Result<usize, Error> {
        let total = usize::from(total);
        let start = index.checked_mul(self.payload()).ok_or_else(invalid)?;
        match total.checked_sub(start) {
            Some(rest) if rest > 0 && total <= PACKET_LIMIT => Ok(rest.min(self.payload())),
            _ => Err(invalid()),
        }
    }

    /// Check one complete native frame against this link.
    pub(super) fn decode<'a>(&self, frame: &'a [u8]) -> Result<Received<'a>, Error> {
        let kind = match self.format {
            Format::Classic => CanFrameKind::Classic,
            Format::Fd(_) => CanFrameKind::Fd,
            Format::Xl { rx, sdt, acceptance, .. } => {
                let frame = CanXlFrame::decode(frame)?;
                if frame.priority() != rx
                    || frame.sdt != sdt
                    || frame.acceptance != acceptance
                    || frame.flags != CanXlFlags::default()
                    || frame.data().len() > PACKET_LIMIT
                {
                    return Err(invalid());
                }
                return Ok(Received::Packet(frame.data()));
            }
        };
        let frame = CanFrame::decode(frame)?;
        if frame.kind() != kind || frame.id() != self.rx {
            return Err(invalid());
        }
        self.fragment(frame.data()).map(Received::Fragment)
    }

    /// Decode a classical or FD payload.
    fn fragment<'a>(&self, data: &'a [u8]) -> Result<DecodedSegment<'a>, Error> {
        let (header, body) = data.split_first_chunk::<HEADER_LEN>().ok_or_else(invalid)?;
        let word = u32::from_be_bytes(*header);
        if word >> VERSION_SHIFT != VERSION {
            return Err(invalid());
        }
        let total = u16::try_from(((word >> TOTAL_SHIFT) & TOTAL_MASK).saturating_add(1))
            .map_err(|_| invalid())?;
        let index = usize::try_from(word & INDEX_MASK).map_err(|_| invalid())?;
        let used = self.expected(index, total)?;
        let (payload, padding) = body.split_at_checked(used).ok_or_else(invalid)?;
        if data.len() != padded(HEADER_LEN.saturating_add(used))
            || padding.iter().any(|&byte| byte != 0)
        {
            return Err(invalid());
        }
        let offset = u16::try_from(index.saturating_mul(self.payload())).map_err(|_| invalid())?;
        Ok(DecodedSegment { id: (word >> ID_SHIFT) & ID_MASK, offset, total, payload })
    }
}

/// The smallest CAN payload length that holds `used` bytes. Controllers
/// round other lengths up and pad them.
const fn padded(used: usize) -> usize {
    match used {
        0..=8 => used,
        9..=24 => used.next_multiple_of(4),
        25..=32 => 32,
        33..=48 => 48,
        _ => 64,
    }
}

impl Records<CanLink> {
    /// Carry packets in raw CAN frames of the format the key names.
    ///
    /// [`Self::poll`] returns complete native frames for a socket from
    /// [`CanLink::open`], and [`Self::receive`] takes them. Frames of another
    /// format, identifier, service data unit type or acceptance field are
    /// refused, and so are remote and error frames.
    ///
    /// `ttl` bounds an incomplete record as in [`Records::new`]. A full packet
    /// takes 300 classical frames, about 75 ms at 500 kbit/s: allow several
    /// times that. Drop this path when the interface goes down.
    ///
    /// # Errors
    /// Returns the intact carrier for a zero `ttl`.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn can(carrier: Carrier<CanLink>, ttl: Duration) -> Result<Self, Carrier<CanLink>> {
        let link = *carrier.peer();
        Self::framed(carrier, Framing::Can(link), link.payload(), ttl)
    }
}

/// The CAN name of `socket`, if it is a CAN socket.
fn can_name(socket: BorrowedFd<'_>, side: NameSide) -> Option<CanAddress> {
    match socket_name(socket, side) {
        Ok(SocketName::Can(name)) => Some(name),
        _ => None,
    }
}

impl Local<CanAddress> {
    /// Pin a bound ISO-TP socket to its interface and identifier pair. The
    /// kernel segments and reassembles each packet. Key the carrier by the
    /// socket's own [`CanAddress::iso_tp`] name: ISO-TP has no other name for
    /// a peer.
    ///
    /// Submit one write per packet. `ENETDOWN`, `ENODEV` and `ESHUTDOWN` end
    /// this path. Other errors, even on a read, report one lost packet: go
    /// on, and leave the loss to QUIC.
    ///
    /// # Errors
    /// Returns the intact carrier for another protocol, interface or pair,
    /// equal identifiers, an unbound socket and one in listen-only or
    /// broadcast mode. Leaves the socket and its blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn iso_tp(
        carrier: Carrier<CanAddress>,
        socket: BorrowedFd<'_>,
    ) -> Result<Self, Carrier<CanAddress>> {
        // CAN_ISOTP_LISTEN_MODE, CAN_ISOTP_SF_BROADCAST, CAN_ISOTP_CF_BROADCAST
        const ONE_WAY: u32 = 0x0001 | 0x0800 | 0x1000;
        let key = *carrier.peer();
        let valid = matches!(key, CanAddress::IsoTp { interface: Some(_), rx_id, tx_id }
            if rx_id != tx_id)
            && can_name(socket, NameSide::Local) == Some(key)
            && can_isotp_flags(socket).is_ok_and(|flags| flags & ONE_WAY == 0);
        if !valid {
            return Err(carrier);
        }
        Self::new(carrier, LocalMode::Record)
    }

    /// Pin a connected J1939 socket to its peer. The kernel segments and
    /// reassembles each packet. Key the carrier by the peer's
    /// [`CanAddress::j1939`] name as passed to connect.
    ///
    /// Submit one write per packet and treat errors as for [`Self::iso_tp`].
    ///
    /// Bind the socket with the same parameter group, so that it receives no
    /// other. The kernel does not report that filter, so this cannot check it.
    ///
    /// # Errors
    /// Returns the intact carrier for another protocol, interface or peer, a
    /// parameter group that is not free for peer-to-peer use, a missing or
    /// broadcast address on either end, equal ends, an unconnected socket and
    /// one that takes broadcasts or messages for others. Leaves the socket
    /// and its blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn j1939(
        carrier: Carrier<CanAddress>,
        socket: BorrowedFd<'_>,
    ) -> Result<Self, Carrier<CanAddress>> {
        let key = *carrier.peer();
        let valid = can_name(socket, NameSide::Peer) == Some(key)
            && can_name(socket, NameSide::Local).is_some_and(|local| j1939_pair(local, key))
            && matches!(can_j1939_promiscuous(socket), Ok(false))
            && matches!(rustix::net::sockopt::socket_broadcast(socket), Ok(false));
        if !valid {
            return Err(carrier);
        }
        Self::new(carrier, LocalMode::Record)
    }
}

/// Whether two J1939 names are distinct nodes on one interface that a
/// peer-to-peer parameter group can connect.
fn j1939_pair(local: CanAddress, peer: CanAddress) -> bool {
    let (
        CanAddress::J1939 { interface, name, address, .. },
        CanAddress::J1939 { interface: Some(wire), name: peer_name, pgn, address: peer_address },
    ) = (local, peer)
    else {
        return false;
    };
    // 0xfe and 0xff mean no address and broadcast. A NAME stands in for them.
    let unicast = |name: u64, address: u8| name != 0 || address <= 0xfd;
    interface == Some(wire)
        && unicast(name, address)
        && unicast(peer_name, peer_address)
        && (name, address) != (peer_name, peer_address)
        && j1939_peer_group(pgn.as_raw())
}

/// Whether a parameter group goes to one address and is not taken by J1939's
/// own transport, network management, acknowledgements or requests.
const fn j1939_peer_group(pgn: u32) -> bool {
    let format = (pgn >> 8) & 0xff;
    pgn <= 0x3ff00
        && pgn.trailing_zeros() >= 8
        && format < 0xf0
        && !matches!(format, 0xc7 | 0xc8 | 0xe8 | 0xea | 0xeb | 0xec | 0xee)
}

#[cfg(test)]
#[path = "../../tests/unit/linux/quic/can.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/linux/quic/can.rs"]
mod proofs;
