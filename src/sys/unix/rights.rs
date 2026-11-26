//! Unix descriptor messages on readiness backends.

use std::os::fd::{AsRawFd, RawFd};

use crate::error::{Error, ErrorKind};
use crate::op::{HandleList, MAX_HANDLES};

/// Descriptor numbers whose owners are retained in the engine slot.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal)),
    expect(dead_code, reason = "this target has no rights send route")
)]
pub(crate) struct Send {
    marker: u8,
    handles: [RawFd; MAX_HANDLES],
    count: usize,
}

impl Send {
    pub(crate) fn new(marker: u8, handles: &HandleList) -> Result<Self, Error> {
        if handles.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let mut raw = [-1; MAX_HANDLES];
        for (number, handle) in raw.iter_mut().zip(handles) {
            *number = handle.as_raw_fd();
        }
        Ok(Self { marker, handles: raw, count: handles.len() })
    }

    /// # Safety
    ///
    /// The engine holds every descriptor from `new` until this call returns.
    #[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
    pub(super) unsafe fn send(
        &self,
        socket: std::os::fd::BorrowedFd<'_>,
    ) -> Result<u32, rustix::io::Errno> {
        use core::mem::MaybeUninit;
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
        use std::io::IoSlice;
        use std::os::fd::BorrowedFd;

        let handles: heapless::Vec<_, MAX_HANDLES> = self
            .handles
            .iter()
            .take(self.count)
            .map(|&number| {
                // SAFETY: each used number comes from a descriptor still held by the engine.
                unsafe { BorrowedFd::borrow_raw(number) }
            })
            .collect();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        ancillary
            .push(SendAncillaryMessage::ScmRights(&handles))
            .ok_or(rustix::io::Errno::INVAL)?;
        let marker = [self.marker];
        let flags =
            SendFlags::DONTWAIT | SendFlags::from_bits_retain(libc::MSG_NOSIGNAL.cast_unsigned());
        let sent = rustix::net::sendmsg(socket, &[IoSlice::new(&marker)], &mut ancillary, flags)?;
        u32::try_from(sent).map_err(|_| rustix::io::Errno::IO)
    }
}

/// Check transport before waiting for readiness or sending.
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
pub(super) fn check(socket: std::os::fd::BorrowedFd<'_>) -> Result<(), Error> {
    use rustix::net::{AddressFamily, SocketType};

    let local = rustix::net::getsockname(socket)?;
    let kind = rustix::net::sockopt::socket_type(socket)?;
    if local.address_family() != AddressFamily::UNIX
        || !matches!(kind, SocketType::STREAM | SocketType::DGRAM)
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    // Darwin may succeed with no address for an unnamed Unix peer.
    rustix::net::getpeername(socket).map(|_| ()).map_err(Error::from)
}
