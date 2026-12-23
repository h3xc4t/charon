//! FreeBSD netmap ports.

use alloc::vec::Vec;
use core::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd};

use super::EthernetLink;
use super::ethernet::invalid;
use crate::buf::netmap::{Port, Ring};
use crate::error::{Error, ErrorKind};

/// A FreeBSD netmap port for one [`EthernetLink`]. Use with
/// [`super::LocalMode::Record`].
///
/// It has the port to itself: on a network interface it takes all traffic
/// away from the host until it is dropped. A VALE switch port has no such
/// effect.
#[derive(Debug)]
pub struct Netmap {
    transmit: Ring,
    receive: Vec<Ring>,
    port: Port,
    link: EthernetLink,
}

/// Use only for readiness.
impl AsFd for Netmap {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.port.as_fd()
    }
}

impl Netmap {
    /// Register the named port, such as `ix0` or `vale0:1`, for exclusive use.
    /// Needs read and write access to `/dev/netmap`.
    ///
    /// # Errors
    /// `InvalidInput` for a name that is empty or over 63 bytes and for a port
    /// whose buffers cannot hold a frame. Otherwise the OS error: `EBUSY` if
    /// the port is in use.
    pub fn open(port: &CStr, link: EthernetLink) -> Result<Self, Error> {
        if port.is_empty() {
            return Err(invalid());
        }
        let port = Port::register(port, 0)?;
        let (transmit, receive) = port.rings()?;
        let transmit = transmit.into_iter().next().ok_or_else(invalid)?;
        let fits = |ring: &Ring| ring.buffer_size() >= EthernetLink::FRAME_LIMIT;
        if receive.is_empty() || !fits(&transmit) || !receive.iter().all(fits) {
            return Err(invalid());
        }
        Ok(Self { transmit, receive, port, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// `WouldBlock` means the transmit ring is full: wait for writable
    /// readiness. Other errors preserve the OS code: drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        if self.transmit.is_empty(&self.port)? {
            // Take back the slots of frames that are out.
            self.port.sync_transmit()?;
        }
        if !self.transmit.put(&self.port, frame.as_bytes())? {
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        self.port.sync_transmit()
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// The port has no filter, so frames of other stations and protocols take
    /// up ring space and are refused here.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. `WouldBlock` means every receive ring is empty. Other errors
    /// preserve the OS code: drop the path.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let len = match self.take(buffer) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                self.port.sync_receive()?;
                self.take(buffer)?
            }
            taken => taken?,
        };
        self.link.decode(buffer.get(..len).ok_or_else(invalid)?)
    }

    /// The next frame of any receive ring. See [`Ring::take`].
    fn take(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        for ring in &mut self.receive {
            match ring.take(&self.port, buffer) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                taken => return taken,
            }
        }
        Err(Error::new(ErrorKind::WouldBlock))
    }
}
