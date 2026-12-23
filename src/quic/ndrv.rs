//! macOS NDRV sockets.

use core::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{self, RecvFlags, SendFlags};

use super::EthernetLink;
use super::ethernet::invalid;
use crate::error::Error;
use crate::net::SystemAddress;
use crate::net::system::open_ndrv;

/// Protocol family the socket registers on its interface: `CHRN`, which no
/// system header defines.
const FAMILY: NonZeroU32 = NonZeroU32::new(u32::from_be_bytes(*b"CHRN")).expect("nonzero");

/// A macOS `AF_NDRV` socket for one [`EthernetLink`]. Use with
/// [`super::LocalMode::Record`].
///
/// It takes the frame type for itself, so an interface has room for one such
/// socket. Use [`super::Bpf`] for a second link on it.
#[derive(Debug)]
pub struct Ndrv {
    socket: OwnedFd,
    interface: SystemAddress,
    link: EthernetLink,
}

/// Use only for readiness.
impl AsFd for Ndrv {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Ndrv {
    /// Open a socket on the named interface. Needs root.
    ///
    /// The interface must accept frames for the link's local address: its own,
    /// or any if it is promiscuous. This changes nothing about the interface.
    ///
    /// # Errors
    /// `InvalidInput` for a link with a VLAN, which this socket cannot tell:
    /// use the VLAN's own interface or [`super::Bpf`]. Otherwise as
    /// [`open_ndrv`].
    pub fn open(interface: &str, link: EthernetLink) -> Result<Self, Error> {
        if link.vlan().is_some() {
            return Err(invalid());
        }
        let name = interface.as_bytes();
        let address = SystemAddress::ndrv(name)?;
        let socket = open_ndrv(name, FAMILY, EthernetLink::ETHER_TYPE)?;
        Ok(Self { socket, interface: address, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Nothing was sent. `ENOBUFS` means the interface's queue is full: retry
    /// on a timer. Other errors preserve the OS code.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        // The socket queues a frame whole.
        net::sendto(&self.socket, frame.as_bytes(), SendFlags::DONTWAIT, &self.interface)?;
        Ok(())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. Other errors, including `WouldBlock`, preserve the OS code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        // Four bytes more than the largest frame without a tag, so one that is
        // cut short has bytes behind its packet and is refused.
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let (len, _) = net::recv(&self.socket, &mut *buffer, RecvFlags::DONTWAIT)?;
        self.link.decode(buffer.get(..len).ok_or_else(invalid)?)
    }
}
