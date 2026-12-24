//! Linux packet rings as a carrier's device.

use core::num::NonZeroU32;
use core::time::Duration;
use std::os::fd::{AsFd, BorrowedFd};

use super::EthernetLink;
use super::ethernet::invalid;
use super::packet::{attach, check_ethernet};
use crate::error::{Error, ErrorKind};
use crate::net::packet_ring::PausedBlock;
use crate::net::{
    PacketProtocol, PacketReceiveConfig, PacketReceiveRing, PacketTransmitRing, RingPacket,
};

/// Linux packet rings (`PACKET_MMAP`) for one [`EthernetLink`]. Use with
/// [`super::LocalMode::Record`].
///
/// They exchange the frames of a [`super::PacketSocket`]. Reading takes no system
/// call per packet: the kernel fills a block of memory with frames and hands it over
/// when it is full or a millisecond old. That delay adds to the round trip.
#[derive(Debug)]
pub struct PacketRings {
    receive: PacketReceiveRing,
    /// The block that [`Self::recv`] is in.
    paused: Option<PausedBlock>,
    transmit: PacketTransmitRing,
    link: EthernetLink,
}

/// Use only for readable readiness. Writable readiness says nothing about the
/// transmit ring.
impl AsFd for PacketRings {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.receive.as_fd()
    }
}

impl PacketRings {
    const CONFIG: PacketReceiveConfig = PacketReceiveConfig {
        block_size: NonZeroU32::MIN.saturating_add(65535),
        blocks: NonZeroU32::MIN.saturating_add(15),
        retire: Duration::from_millis(1),
    };
    const TRANSMIT_FRAMES: NonZeroU32 = NonZeroU32::MIN.saturating_add(255);

    /// Open both rings on the named interface. Needs `CAP_NET_RAW`.
    ///
    /// The interface must accept frames for the link's local address: its own,
    /// or any if it is promiscuous. This changes nothing about the interface.
    ///
    /// # Errors
    /// `Unsupported` if the interface does not carry Ethernet frames, such as
    /// loopback and monitor interfaces. Otherwise the OS error: `ENODEV` for
    /// an unknown name, `EPERM` without the privilege, `ENOMEM` without memory
    /// for the rings.
    pub fn open(interface: &str, link: EthernetLink) -> Result<Self, Error> {
        let capacity = u32::try_from(EthernetLink::FRAME_LIMIT).map_err(|_| invalid())?;
        let capacity = NonZeroU32::new(capacity).ok_or_else(invalid)?;
        // All protocols: a socket for one would not see which VLAN a frame came from.
        let receive =
            PacketReceiveRing::open_with(interface, PacketProtocol::All, Self::CONFIG, |socket| {
                attach(socket, link)
            })?;
        check_ethernet(receive.as_fd())?;
        let transmit = PacketTransmitRing::open(interface, Self::TRANSMIT_FRAMES, capacity)?;
        Ok(Self { receive, paused: None, transmit, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Nothing was sent. `WouldBlock` and `ENOBUFS` mean that the ring or the
    /// interface's queue is full: retry on a timer. `EMSGSIZE` means the frame is
    /// above the interface's limit. `ENETDOWN` lasts while the interface is down.
    /// `ENXIO` means it is gone: drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.transmit.send_one(self.link.encode(packet)?.as_bytes())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. `WouldBlock` means no block is ready. Other errors preserve the
    /// OS code. `ENETDOWN` is reported once when the interface goes down.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let (control, len) = loop {
            let mut block = self
                .receive
                .resume(self.paused.take())?
                .ok_or(Error::new(ErrorKind::WouldBlock))?;
            let taken =
                block.next_packet().map(|packet| packet.map(|packet| copy(&packet, buffer)));
            self.paused = block.pause();
            // A block can be empty.
            if let Some(taken) = taken? {
                break taken?;
            }
        };
        self.link.decode_with(control, buffer.get(..len).ok_or_else(invalid)?)
    }
}

/// Copy a whole frame. Returns the control field of the tag the kernel took off, and
/// the frame's length.
fn copy(packet: &RingPacket<'_>, buffer: &mut [u8]) -> Result<(Option<u16>, usize), Error> {
    let len = packet.bytes.len();
    let whole = u32::try_from(len) == Ok(packet.wire_len);
    let control = match packet.vlan {
        None => None,
        Some((kind, control)) if i32::from(kind) == libc::ETH_P_8021Q => Some(control),
        Some(_) => return Err(invalid()),
    };
    let room = buffer.get_mut(..len).filter(|_| whole).ok_or_else(invalid)?;
    room.copy_from_slice(packet.bytes);
    Ok((control, len))
}
