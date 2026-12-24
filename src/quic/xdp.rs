//! Linux `AF_XDP` sockets as a carrier's device.

use core::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};

use super::ethernet::invalid;
use super::{EthernetLink, PacketSocket};
use crate::error::{Error, ErrorKind};
use crate::net::{XdpConfig, XdpMode, XdpParts, XdpSocket};

/// A Linux `AF_XDP` socket for one [`EthernetLink`]. Use with
/// [`super::LocalMode::Record`].
///
/// It exchanges the frames of a [`PacketSocket`]. It takes one queue of the
/// interface for itself: until it is dropped, no frame that arrives there reaches
/// the host. Frames of the peer that arrive on another queue do not come here.
#[derive(Debug)]
pub struct Xdp {
    socket: XdpSocket,
    /// Whether the ring holds a frame that the kernel has not taken.
    waiting: bool,
    link: EthernetLink,
}

/// Use only for readable readiness. Writable readiness says nothing about free
/// frames.
impl AsFd for Xdp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// Whether `error` means that a queue is full.
fn is_full(error: Error) -> bool {
    error.kind() == ErrorKind::WouldBlock || matches!(error.os_code(), libc::EBUSY | libc::ENOBUFS)
}

impl Xdp {
    const FRAMES: NonZeroU32 = NonZeroU32::MIN.saturating_add(255);

    /// Take over a queue of the named interface. Needs `CAP_NET_RAW`,
    /// `CAP_NET_ADMIN` and `CAP_BPF`.
    ///
    /// The interface must accept frames for the link's local address and deliver
    /// them to `queue`. Its MTU must fit [`XdpSocket::FRAME_LIMIT`].
    ///
    /// # Errors
    /// `Unsupported` if the interface does not carry Ethernet frames. Otherwise as
    /// [`XdpSocket::open`].
    pub fn open(
        interface: &str,
        queue: u32,
        mode: XdpMode,
        link: EthernetLink,
    ) -> Result<Self, Error> {
        // It checks the interface, which an `AF_XDP` socket cannot.
        drop(PacketSocket::open(interface, link)?);
        let config = XdpConfig { queue, frames: Self::FRAMES, mode, parts: XdpParts::One };
        Ok(Self { socket: XdpSocket::open(interface, config)?, waiting: false, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// A packet that finds the interface's queue full goes out with the next call.
    ///
    /// # Errors
    /// `WouldBlock`, `EBUSY` and `ENOBUFS` mean that a queue is full: retry on a
    /// timer. `ENETDOWN` lasts while the interface is down. `ENXIO` means it is
    /// gone: drop the path. After an error the packet can still go out later.
    /// Sending it again is safe, because QUIC drops the second copy.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        let bytes = frame.as_bytes();
        if self.waiting {
            // Fail before another frame joins the one that waits.
            self.socket.send()?;
            self.waiting = false;
        }
        let mut free = self.socket.next_frame().ok_or(Error::new(ErrorKind::WouldBlock))?;
        free.bytes_mut()?.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
        free.commit(bytes.len())?;
        let sent = self.socket.send();
        self.waiting = sent.is_err();
        sent.or_else(|error| if is_full(error) { Ok(()) } else { Err(error) })
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// The queue has no filter, so frames of other stations and protocols take up
    /// ring space and are refused here.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. `WouldBlock` means no frame waits. Other errors preserve the OS
    /// code: drop the path.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let len = {
            let Some(frame) = self.socket.next_received()? else {
                // A lost interface makes the socket ready and leaves no frame.
                rustix::net::sockopt::socket_error(&self.socket)??;
                return Err(Error::new(ErrorKind::WouldBlock));
            };
            let bytes = frame.bytes();
            buffer.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
            bytes.len()
        };
        self.link.decode(buffer.get(..len).ok_or_else(invalid)?)
    }
}
