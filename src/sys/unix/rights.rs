//! Unix descriptor messages on readiness backends.

use std::os::fd::{AsRawFd, RawFd};

use crate::error::{Error, ErrorKind};
use crate::op::{HandleList, MAX_HANDLES};

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(any(target_os = "linux", kani))]
mod records;

/// Descriptor numbers whose owners are retained in the engine slot.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(
        target_os = "linux",
        all(kqueue, not(target_vendor = "apple")),
        darwin_msg_nosignal,
        event_ports
    )),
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
    #[cfg(any(
        target_os = "linux",
        all(kqueue, not(target_vendor = "apple")),
        darwin_msg_nosignal,
        event_ports
    ))]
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
#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
pub(crate) fn check(socket: std::os::fd::BorrowedFd<'_>) -> Result<(), Error> {
    kind(socket)?;
    // Darwin may succeed with no address for an unnamed Unix peer.
    rustix::net::getpeername(socket).map(|_| ()).map_err(Error::from)
}

/// [`check`] for a receive. A stream may still hold messages of a peer that has closed. Linux
/// goes on naming that peer, but the BSDs answer `ENOTCONN`, as for a socket that never had one,
/// and Darwin and illumos `EINVAL`. A look at the next byte tells whether there was a peer.
#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
pub(crate) fn check_receive(socket: std::os::fd::BorrowedFd<'_>) -> Result<(), Error> {
    use rustix::io::Errno;
    use rustix::net::{RecvFlags, SocketType};

    if cfg!(target_os = "linux") || kind(socket)? != SocketType::STREAM {
        return check(socket);
    }
    match rustix::net::getpeername(socket) {
        Ok(_) => return Ok(()),
        Err(Errno::INVAL) if cfg!(target_vendor = "apple") => return Ok(()),
        Err(_) => {}
    }
    match rustix::net::recv(socket, &mut [0_u8; 1], RecvFlags::PEEK | RecvFlags::DONTWAIT) {
        Ok(_) | Err(Errno::AGAIN | Errno::INTR) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// The type of a Unix-domain stream or datagram socket. Others are refused.
#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
fn kind(socket: std::os::fd::BorrowedFd<'_>) -> Result<rustix::net::SocketType, Error> {
    use rustix::net::{AddressFamily, SocketType};

    let local = rustix::net::getsockname(socket)?;
    let kind = rustix::net::sockopt::socket_type(socket)?;
    if local.address_family() != AddressFamily::UNIX
        || !matches!(kind, SocketType::STREAM | SocketType::DGRAM)
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(kind)
}

/// Receive one marker and any descriptors transferred with it.
///
/// # Safety
///
/// The engine owns the output buffer until the terminal event.
#[cfg(target_os = "linux")]
pub(super) unsafe fn receive(
    socket: std::os::fd::BorrowedFd<'_>,
    out: crate::net::RawHandleBuf,
) -> Result<u32, rustix::io::Errno> {
    // SAFETY: the caller keeps the output live and exclusive.
    unsafe { linux::receive_nowait(socket, out) }
}

/// # Safety
///
/// The engine owns the output buffer until the terminal event.
#[cfg(any(all(kqueue, not(target_vendor = "apple")), darwin_msg_nosignal, event_ports))]
pub(super) unsafe fn receive(
    socket: std::os::fd::BorrowedFd<'_>,
    out: crate::net::RawHandleBuf,
) -> Result<u32, rustix::io::Errno> {
    use core::mem::MaybeUninit;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags};
    use std::io::IoSliceMut;

    let mut marker = [0_u8; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let result = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut marker)],
        &mut ancillary,
        // Without an atomic close-on-exec, Q13 marks each descriptor below.
        core::cfg_select! {
            any(target_vendor = "apple", target_os = "solaris") => RecvFlags::DONTWAIT,
            _ => RecvFlags::DONTWAIT | RecvFlags::from_bits_retain(libc::MSG_CMSG_CLOEXEC.cast_unsigned()),
        },
    )?;
    let mut truncated = result.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut handles = HandleList::new();
    // Drain every delivered descriptor, including after a capacity failure.
    for message in ancillary.drain() {
        let RecvAncillaryMessage::ScmRights(rights) = message else { continue };
        for handle in rights {
            if handles.push(handle).is_err() {
                truncated = true;
            }
        }
    }
    // A descriptor left inheritable would break the receipt's promise.
    if cfg!(any(target_vendor = "apple", event_ports))
        && !handles
            .iter()
            .all(|handle| rustix::io::fcntl_setfd(handle, rustix::io::FdFlags::CLOEXEC).is_ok())
    {
        truncated = true;
    }
    let marker = (result.bytes != 0).then_some(marker[0]);
    // SAFETY: the caller guarantees exclusive access to this live output.
    unsafe { out.publish(receipt(marker, truncated, handles)) };
    Ok(u32::from(marker.is_some()))
}

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
fn receipt(marker: Option<u8>, truncated: bool, handles: HandleList) -> crate::net::HandleReceipt {
    use crate::net::HandleReceipt;

    match (truncated, marker) {
        (true, marker) => HandleReceipt::Truncated { marker },
        (false, Some(marker)) => HandleReceipt::Message { marker, handles },
        (false, None) => HandleReceipt::NoMarker,
    }
}

/// Whether descriptors arrive close-on-exec. An illumos kernel from before
/// `MSG_CMSG_CLOEXEC` ignores the flag, so this sends one descriptor to itself
/// and looks. A probe that fails says no.
#[cfg(target_os = "illumos")]
pub(crate) fn arrive_closed_on_exec() -> bool {
    use rustix::io::FdFlags;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    use std::io::IoSliceMut;
    use std::os::fd::AsFd as _;

    fn probe() -> Option<bool> {
        let (tx, rx) = std::os::unix::net::UnixStream::pair().ok()?;
        let own = tx.try_clone().ok()?;
        let handles = core::iter::once(std::os::fd::OwnedFd::from(own)).collect();
        let message = Send::new(0, &handles).ok()?;
        // SAFETY: `handles` holds the descriptor past the call.
        unsafe { message.send(tx.as_fd()) }.ok()?;
        let mut space = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let flags = RecvFlags::DONTWAIT
            | RecvFlags::from_bits_retain(libc::MSG_CMSG_CLOEXEC.cast_unsigned());
        let mut marker = [0_u8];
        rustix::net::recvmsg(&rx, &mut [IoSliceMut::new(&mut marker)], &mut control, flags).ok()?;
        let Some(RecvAncillaryMessage::ScmRights(mut rights)) = control.drain().next() else {
            return None;
        };
        let flags = rustix::io::fcntl_getfd(rights.next()?).ok()?;
        Some(flags.contains(FdFlags::CLOEXEC))
    }

    probe() == Some(true)
}
