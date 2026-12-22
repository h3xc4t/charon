//! Linux one-to-one SCTP. rustix lacks `SCTP_STATUS`, `SCTP_EVENTS` and `SCTP_SNDRCV`.
#![allow(unsafe_code, reason = "Linux SCTP socket options and ancillary ABI")]

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};
use core::num::NonZeroI32;
use rustix::net::{SocketType, ipproto, sockopt};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

// include/uapi/linux/sctp.h. A one-to-one socket selects its only association.
const SCTP_EVENTS: i32 = 11;
const SCTP_STATUS: i32 = 14;
const SCTP_SNDRCV: i32 = 1;
const SCTP_ESTABLISHED: i32 = 4;
const MSG_NOTIFICATION: i32 = 0x8000;

#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct Status {
    association: i32,
    state: i32,
    window: u32,
    unacked: u16,
    pending: u16,
    inbound: u16,
    outbound: u16,
    fragment: u32,
    primary: [u8; 152],
}

#[repr(C)]
#[derive(Clone, Copy, Default, bytemuck::Pod, bytemuck::Zeroable)]
struct Info {
    stream: u16,
    sequence: u16,
    flags: u16,
    pad: u16,
    ppid: u32,
    context: u32,
    ttl: u32,
    tsn: u32,
    cumulative: u32,
    association: i32,
}

#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    info: Info,
}

const CONTROL_LEN: u16 = if size_of::<usize>() == 8 { 48 } else { 44 };
const _: () = {
    assert!(size_of::<Control>() == crate::num::usize_from_u16(CONTROL_LEN));
    assert!(size_of::<Status>() == 176);
    assert!(core::mem::offset_of!(Status, inbound) == 16);
    assert!(size_of::<Info>() == 32);
    assert!(core::mem::offset_of!(Info, association) == 28);
    assert!(core::mem::offset_of!(Control, info) == size_of::<libc::cmsghdr>());
    assert!(size_of::<Control>() == size_of::<libc::cmsghdr>().strict_add(size_of::<Info>()));
};

/// Local SCTP association identifier and bidirectional stream number.
/// IDs are socket-local. Start a fresh carrier when replacing the socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SctpPeer {
    /// Kernel-assigned ID on this host.
    pub association: NonZeroI32,
    /// Negotiated stream in both directions.
    pub stream: u16,
}

/// Exclusive, connected Linux SCTP record channel. Use with [`super::LocalMode::Record`].
#[derive(Debug)]
pub struct Sctp {
    socket: OwnedFd,
    peer: SctpPeer,
    failed: bool,
}

impl AsFd for Sctp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

fn configure(socket: &OwnedFd, stream: u16) -> Result<SctpPeer, Error> {
    use bytemuck::Zeroable as _;
    if sockopt::socket_type(socket)? != SocketType::STREAM
        || sockopt::socket_protocol(socket)? != Some(ipproto::SCTP)
    {
        return Err(invalid());
    }
    let mut status = Status::zeroed();
    let mut len = libc::socklen_t::try_from(size_of::<Status>()).map_err(|_| invalid())?;
    // SAFETY: status is initialized for the input ID and writable for len bytes.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_SCTP,
            SCTP_STATUS,
            (&raw mut status).cast(),
            &raw mut len,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    if usize::try_from(len).ok() != Some(size_of::<Status>())
        || status.state != SCTP_ESTABLISHED
        || stream >= status.inbound.min(status.outbound)
        || status.association <= 0
    {
        return Err(invalid());
    }
    let association = NonZeroI32::new(status.association).ok_or_else(invalid)?;
    // sctp_event_subscribe prefix: data metadata, association, shutdown and partial delivery.
    let events = [1_u8, 1, 0, 0, 0, 1, 1];
    let len = libc::socklen_t::try_from(events.len()).map_err(|_| invalid())?;
    // SAFETY: the kernel reads exactly the supplied subscription prefix synchronously.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_SCTP,
            SCTP_EVENTS,
            events.as_ptr().cast(),
            len,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(SctpPeer { association, stream })
}

impl Sctp {
    /// Probe a freshly connected one-to-one socket and subscribe to record metadata.
    /// Use a dedicated socket without aliases, other ancillary options or prior reads.
    /// Use [`AsFd`] only for readiness. Dropping the channel releases its descriptor.
    ///
    /// # Errors
    /// Returns ownership on probe, stream or subscription failure.
    pub fn new(socket: OwnedFd, stream: u16) -> Result<Self, (Error, OwnedFd)> {
        match configure(&socket, stream) {
            Ok(peer) => Ok(Self { socket, peer, failed: false }),
            Err(error) => Err((error, socket)),
        }
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn peer(&self) -> SctpPeer {
        self.peer
    }

    /// Attempt one nonblocking ordered send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Invalid packet lengths leave the path intact. Retry only `WouldBlock` or
    /// Interrupted. Other I/O errors or short writes retire this path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        if !(1..=PACKET_LIMIT).contains(&packet.len()) {
            return Err(invalid());
        }
        let mut iov =
            libc::iovec { iov_base: packet.as_ptr().cast_mut().cast(), iov_len: packet.len() };
        let mut control = Control::new(self.peer);
        let msg = message(&mut iov, &mut control);
        // SAFETY: sendmsg only reads the live packet, iovec and initialized control record.
        let result = unsafe {
            libc::sendmsg(self.fd()?, &raw const msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
        };
        if self.progress(result)? != packet.len() {
            return self.fail(invalid());
        }
        Ok(())
    }

    /// Read one complete ordered packet without blocking. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// # Errors
    /// Retry `WouldBlock` or Interrupted. EOF, notifications (including restart
    /// and shutdown), missing or mismatched metadata, incomplete records and
    /// other errors retire the path. A partial record's tail is never delivered.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if buffer.len() < PACKET_LIMIT {
            return Err(invalid());
        }
        let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: PACKET_LIMIT };
        let mut control = Control::default();
        let mut msg = message(&mut iov, &mut control);
        // SAFETY: iov spans a writable prefix. Control holds only integers, valid for any bytes.
        let result = unsafe { libc::recvmsg(self.fd()?, &raw mut msg, libc::MSG_DONTWAIT) };
        let count = self.progress(result)?;
        if count == 0 || msg.msg_flags & MSG_NOTIFICATION != 0 {
            return self.fail(Error::new(ErrorKind::ConnectionReset));
        }
        if msg.msg_flags & (libc::MSG_EOR | libc::MSG_TRUNC | libc::MSG_CTRUNC) != libc::MSG_EOR
            || msg.msg_controllen != CONTROL_LEN.into()
            || !control.matches(self.peer)
        {
            return self.fail(invalid());
        }
        buffer.get(..count).ok_or_else(invalid)
    }

    fn fd(&self) -> Result<i32, Error> {
        if self.failed {
            return Err(Error::new(ErrorKind::NotConnected));
        }
        Ok(self.socket.as_raw_fd())
    }

    fn progress(&mut self, result: isize) -> Result<usize, Error> {
        if let Ok(count) = usize::try_from(result) {
            return Ok(count);
        }
        let error = Error::from(std::io::Error::last_os_error());
        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
            return Err(error);
        }
        self.fail(error)
    }

    const fn fail<T>(&mut self, error: Error) -> Result<T, Error> {
        self.failed = true;
        Err(error)
    }
}

impl Default for Control {
    fn default() -> Self {
        // SAFETY: cmsghdr and Info contain only integers. Zero cannot match SCTP_SNDRCV.
        unsafe { core::mem::zeroed() }
    }
}

impl Control {
    fn new(peer: SctpPeer) -> Self {
        let mut c = Self::default();
        c.header.cmsg_level = libc::IPPROTO_SCTP;
        c.header.cmsg_type = SCTP_SNDRCV;
        c.header.cmsg_len = CONTROL_LEN.into();
        c.info.association = peer.association.get();
        c.info.stream = peer.stream;
        c
    }

    fn matches(&self, peer: SctpPeer) -> bool {
        self.header.cmsg_level == libc::IPPROTO_SCTP
            && self.header.cmsg_type == SCTP_SNDRCV
            && self.header.cmsg_len == CONTROL_LEN.into()
            && self.info.association == peer.association.get()
            && self.info.stream == peer.stream
            && self.info.flags & 1 == 0
            && self.info.ppid == 0
    }
}

fn message(iov: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    // SAFETY: zero represents null pointers and zero lengths for the unused fields.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = iov;
    msg.msg_iovlen = 1;
    msg.msg_control = core::ptr::from_mut(control).cast();
    msg.msg_controllen = CONTROL_LEN.into();
    msg
}
