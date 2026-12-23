//! Ethernet framing for one fixed peer: one QUIC packet per frame. Packet
//! devices share it, so any two of them can form a path.

use core::num::NonZeroU16;

use zerocopy::byteorder::network_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};

/// Frame type of a frame with an IEEE 802.1Q tag.
const TAGGED: u16 = 0x8100;
/// Magic and format version of Charon's carrier headers.
const MAGIC: u16 = 0x4301;
/// Shortest frame without its checksum. Shorter ones get zeros.
const MIN_FRAME: usize = 60;
/// Longest frame that padding can explain: the shortest one, tagged.
const MAX_PADDED: usize = MIN_FRAME + size_of::<Tag>();

pub(super) const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// The addresses that start a frame.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Addresses {
    target: [u8; 6],
    source: [u8; 6],
}

/// An IEEE 802.1Q tag.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Tag {
    kind: U16,
    control: U16,
}

/// What follows the addresses and the tag.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Head {
    ether_type: U16,
    magic: U16,
    len: U16,
}

const _: () = assert!(size_of::<Addresses>() == 12 && size_of::<Tag>() == 4);
const _: () = assert!(size_of::<Head>() == 6);

/// A link between two Ethernet stations: the carrier key for a packet device.
///
/// Names both ends by hardware address, and the VLAN they share. The peer uses
/// the same two addresses swapped. Any station on the link can send with
/// either address, so only TLS tells who the peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetLink {
    local: [u8; 6],
    peer: [u8; 6],
    vlan: Option<NonZeroU16>,
}

/// One encoded frame, without the checksum that the interface adds.
#[derive(Debug, Clone)]
pub struct EthernetFrame {
    bytes: [u8; EthernetLink::FRAME_LIMIT],
    len: usize,
}

impl EthernetFrame {
    /// The complete frame.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }
}

impl EthernetLink {
    /// Frame type of every frame: IEEE 802 Local Experimental Ethertype 1.
    pub const ETHER_TYPE: u16 = 0x88b5;
    /// Largest frame, and the smallest buffer a device's `recv` takes.
    pub const FRAME_LIMIT: usize =
        size_of::<Addresses>() + size_of::<Tag>() + size_of::<Head>() + PACKET_LIMIT;

    /// Link two stations. `vlan` is the ID in the tag that the frames carry on
    /// the interface: `None` for a VLAN interface, which adds the tag itself.
    ///
    /// # Errors
    /// Rejects equal, zero and group addresses, and VLAN 4095.
    pub fn new(local: [u8; 6], peer: [u8; 6], vlan: Option<NonZeroU16>) -> Result<Self, Error> {
        let station = |address: [u8; 6]| address != [0; 6] && address[0] & 1 == 0;
        if local == peer
            || !station(local)
            || !station(peer)
            || vlan.is_some_and(|id| id.get() > 4094)
        {
            return Err(invalid());
        }
        Ok(Self { local, peer, vlan })
    }

    /// The VLAN whose tag the frames carry.
    #[must_use]
    pub const fn vlan(&self) -> Option<NonZeroU16> {
        self.vlan
    }

    /// Put one packet in a frame to the peer.
    ///
    /// # Errors
    /// Rejects empty packets and packets above [`PACKET_LIMIT`].
    pub fn encode(&self, packet: &[u8]) -> Result<EthernetFrame, Error> {
        if !(1..=PACKET_LIMIT).contains(&packet.len()) {
            return Err(invalid());
        }
        let len = U16::new(u16::try_from(packet.len()).map_err(|_| invalid())?);
        let addresses = Addresses { target: self.peer, source: self.local };
        let tag = self.vlan.map(|id| Tag { kind: U16::new(TAGGED), control: U16::new(id.get()) });
        let head = Head { ether_type: U16::new(Self::ETHER_TYPE), magic: U16::new(MAGIC), len };
        let mut bytes = [0; Self::FRAME_LIMIT];
        let mut end = 0_usize;
        for part in
            [addresses.as_bytes(), tag.as_ref().map_or(&[], Tag::as_bytes), head.as_bytes(), packet]
        {
            let start = end;
            end = start.strict_add(part.len());
            bytes.get_mut(start..end).ok_or_else(invalid)?.copy_from_slice(part);
        }
        Ok(EthernetFrame { bytes, len: end.max(MIN_FRAME) })
    }

    /// Check a complete frame from the peer and return its packet.
    ///
    /// The bytes that pad a short frame are ignored. A tag for VLAN 0 only sets
    /// a priority, so it counts as none.
    ///
    /// # Errors
    /// Rejects other stations, VLANs and protocols, this end's own frames,
    /// lengths outside the frame and bytes that padding does not explain.
    pub fn decode<'a>(&self, frame: &'a [u8]) -> Result<&'a [u8], Error> {
        self.decode_with(None, frame)
    }

    /// [`Self::decode`] for a device that takes the outer tag off the frame and
    /// reports its control field.
    pub(super) fn decode_with<'a>(
        &self,
        control: Option<u16>,
        frame: &'a [u8],
    ) -> Result<&'a [u8], Error> {
        let (addresses, rest) = Addresses::ref_from_prefix(frame).map_err(|_| invalid())?;
        let (control, rest) = match Tag::ref_from_prefix(rest) {
            Ok((tag, inner)) if control.is_none() && tag.kind.get() == TAGGED => {
                (Some(tag.control.get()), inner)
            }
            _ => (control, rest),
        };
        let (head, rest) = Head::ref_from_prefix(rest).map_err(|_| invalid())?;
        let (packet, padding) =
            rest.split_at_checked(usize::from(head.len.get())).ok_or_else(invalid)?;
        if addresses.target != self.local
            || addresses.source != self.peer
            || control.and_then(|control| NonZeroU16::new(control & 0xfff)) != self.vlan
            || head.ether_type.get() != Self::ETHER_TYPE
            || head.magic.get() != MAGIC
            || !(1..=PACKET_LIMIT).contains(&packet.len())
            || (!padding.is_empty() && frame.len() > MAX_PADDED)
        {
            return Err(invalid());
        }
        Ok(packet)
    }
}

/// Classic BPF program that keeps the peer's frames of this protocol. It drops
/// this end's own, which a packet device can also report. The VLAN is left to
/// [`EthernetLink::decode`]: some kernels take the tag off before the filter.
#[cfg(any(test, all(unix, not(target_os = "redox"))))]
pub(super) mod filter {
    use super::{EthernetLink, TAGGED, U16};

    /// `struct sock_filter` and `struct bpf_insn`.
    #[derive(Debug, Clone, Copy)]
    #[repr(C)]
    pub(in crate::quic) struct Instruction {
        pub code: u16,
        /// Instructions to skip if a comparison holds, and if not.
        pub yes: u8,
        pub no: u8,
        pub value: u32,
    }

    const _: () = assert!(size_of::<Instruction>() == 8);

    pub(in crate::quic) const LEN: usize = 15;

    impl EthernetLink {
        pub(in crate::quic) fn filter(&self) -> [Instruction; LEN] {
            const fn word(at: u32) -> Instruction {
                Instruction { code: 0x20, yes: 0, no: 0, value: at }
            }
            const fn half(at: u32) -> Instruction {
                Instruction { code: 0x28, yes: 0, no: 0, value: at }
            }
            const fn equal(value: u32, yes: u8, no: u8) -> Instruction {
                Instruction { code: 0x15, yes, no, value }
            }
            const fn keep(bytes: u32) -> Instruction {
                Instruction { code: 0x06, yes: 0, no: 0, value: bytes }
            }
            let halves = |address: [u8; 6]| {
                let halves: [U16; 3] = zerocopy::transmute!(address);
                let [first, second, last] = halves.map(|half| u32::from(half.get()));
                [(first << 16) | second, last]
            };
            let ([target, target_end], [source, source_end]) =
                (halves(self.local), halves(self.peer));
            let (ours, tagged) = (u32::from(Self::ETHER_TYPE), u32::from(TAGGED));
            [
                word(0),
                equal(target, 0, 12),
                half(4),
                equal(target_end, 0, 10),
                word(6),
                equal(source, 0, 8),
                half(10),
                equal(source_end, 0, 6),
                half(12),
                equal(ours, 3, 0),
                equal(tagged, 0, 3),
                half(16),
                equal(ours, 0, 1),
                keep(u32::MAX),
                keep(0),
            ]
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/quic/ethernet.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/quic/ethernet.rs"]
mod proofs;
