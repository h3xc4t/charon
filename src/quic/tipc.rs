//! TIPC carriers: one resolved peer socket, whole records or framed bytes.
#![allow(unsafe_code, reason = "TIPC socket options and ancillary data, which rustix lacks")]

use core::time::Duration;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};

use rustix::io::{Errno, retry_on_intr};
use rustix::net::{self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};

use super::{Carrier, Local, LocalMode};
use crate::error::{Error, ErrorKind};
use crate::net::{SocketName, SystemAddress};
use crate::sys::{NameSide, unix::socket_name};

// include/uapi/linux/tipc.h.
const SOL_TIPC: i32 = 271;
const TIPC_DEST_DROPPABLE: i32 = 129;
const TIPC_ERRINFO: i32 = 1;
const TIPC_ERR_OVERLOAD: u32 = 4;
const TIPC_SUB_PORTS: u32 = 1;
const TIPC_PUBLISHED: u32 = 1;
const TIPC_SUBSCR_TIMEOUT: u32 = 3;
const TIPC_WAIT_FOREVER: u32 = u32::MAX;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// What [`recv_tipc`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipcRead {
    /// A packet of this many bytes.
    Packet(usize),
    /// The peer's receive queue was full and one packet came back. QUIC
    /// sends its contents again.
    Lost,
    /// The peer's socket or node no longer exists. Drop the path.
    Gone,
}

impl Local<SystemAddress> {
    /// Bind a carrier to one TIPC peer, keyed by its
    /// [`SystemAddress::tipc_socket`]. The socket type selects the mode:
    ///
    /// - `STREAM` is framed bytes and `SEQPACKET` one packet per record. The
    ///   socket must be connected to the peer.
    /// - `DGRAM` and `RDM` are one packet per record. Read them with
    ///   [`recv_tipc`]. This connects the socket, so that it sends to the
    ///   peer, and asks the kernel to return packets it cannot deliver
    ///   (`TIPC_DEST_DROPPABLE` off).
    ///
    /// A service name is not a peer: the kernel may send each message to
    /// another of its sockets. Find one with [`resolve_tipc`] or read its
    /// address from the first packet. Set the node's identity before opening
    /// sockets, because it changes the address of each one.
    ///
    /// # Errors
    /// Returns the intact carrier for a key that names no single socket or
    /// this one, another family or peer, or a refused option.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn tipc(
        carrier: Carrier<SystemAddress>,
        socket: BorrowedFd<'_>,
    ) -> Result<Self, Carrier<SystemAddress>> {
        let key = *carrier.peer();
        let named = |side| match socket_name(socket, side) {
            Ok(SocketName::Tipc(name)) => Some(name),
            _ => None,
        };
        if !key.is_tipc_socket() || named(NameSide::Local).is_none_or(|local| local == key) {
            return Err(carrier);
        }
        let mode = match sockopt::socket_type(socket) {
            Ok(SocketType::STREAM) if named(NameSide::Peer) == Some(key) => LocalMode::Exclusive,
            Ok(SocketType::SEQPACKET) if named(NameSide::Peer) == Some(key) => LocalMode::Record,
            Ok(SocketType::DGRAM | SocketType::RDM) if aim(socket, &key).is_ok() => {
                LocalMode::Record
            }
            _ => return Err(carrier),
        };
        Self::new(carrier, mode)
    }
}

/// Send to `peer` alone, and have packets that reach no socket come back
/// instead of vanishing.
fn aim(socket: BorrowedFd<'_>, peer: &SystemAddress) -> Result<(), Error> {
    let droppable = 0_u32;
    let len = libc::socklen_t::try_from(size_of_val(&droppable)).map_err(|_| invalid())?;
    // SAFETY: the kernel reads `len` bytes of the live integer during the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            SOL_TIPC,
            TIPC_DEST_DROPPABLE,
            (&raw const droppable).cast(),
            len,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // This sets the destination and waits for nothing.
    net::connect(socket, peer)?;
    Ok(())
}

/// Connect and wait. An interrupted call leaves the socket connecting, and the
/// next one waits on or finds it connected.
fn connect(socket: BorrowedFd<'_>, peer: &SystemAddress) -> Result<(), Error> {
    match net::connect(socket, peer) {
        Err(Errno::INTR) => {}
        result => return result.map_err(Error::from),
    }
    match retry_on_intr(|| net::connect(socket, peer)) {
        Err(Errno::ISCONN) => Ok(()),
        result => result.map_err(Error::from),
    }
}

/// Room for one `TIPC_ERRINFO` record, which the kernel writes first.
#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    code: u32,
    returned: u32,
}

const CONTROL_LEN: u16 = if size_of::<usize>() == 8 { 24 } else { 20 };
const _: () = {
    assert!(size_of::<Control>() == crate::num::usize_from_u16(CONTROL_LEN));
    assert!(core::mem::offset_of!(Control, code) == size_of::<libc::cmsghdr>());
};

impl Control {
    fn error(&self) -> Option<u32> {
        let header = &self.header;
        (header.cmsg_level == SOL_TIPC
            && header.cmsg_type == TIPC_ERRINFO
            && header.cmsg_len == CONTROL_LEN.into())
        .then_some(self.code)
    }
}

/// Read one record from a TIPC `DGRAM`, `RDM` or `SEQPACKET` socket without
/// waiting, and who sent it. Use a buffer of at least 1200 bytes.
///
/// Connecting a `DGRAM` or `RDM` socket does not filter what it receives.
/// Pass the source to [`Local::receive_from`], which refuses another peer's.
/// For a packet that came back, the source is the peer it was for.
///
/// # Errors
/// `InvalidInput` for a truncated record and for messages and events of a
/// communication group. That record is gone: read on. Other errors,
/// including `WouldBlock`, preserve the OS code.
pub fn recv_tipc(
    socket: BorrowedFd<'_>,
    buffer: &mut [u8],
) -> Result<(TipcRead, SystemAddress), Error> {
    // A group member's message carries a second address.
    let mut name = [0_u8; 32];
    let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    // SAFETY: the record holds only integers.
    let mut control: Control = unsafe { core::mem::zeroed() };
    // SAFETY: zero represents null pointers and zero lengths.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_name = name.as_mut_ptr().cast();
    msg.msg_namelen = libc::socklen_t::try_from(name.len()).map_err(|_| invalid())?;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&raw mut control).cast();
    msg.msg_controllen = CONTROL_LEN.into();
    // SAFETY: every pointer spans live writable storage of the given length.
    // `Control` holds only integers, valid for any bytes.
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut msg, libc::MSG_DONTWAIT) };
    let Ok(count) = usize::try_from(count) else {
        return Err(std::io::Error::last_os_error().into());
    };
    // Control data is cut by design: only the error record has room.
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_OOB) != 0 || msg.msg_namelen != 16 {
        return Err(invalid());
    }
    let source = SystemAddress::from_tipc_name(&name).ok_or_else(invalid)?;
    let read = match control.error() {
        Some(TIPC_ERR_OVERLOAD) => TipcRead::Lost,
        Some(_) => TipcRead::Gone,
        None if count == 0 => return Err(invalid()),
        None => TipcRead::Packet(count),
    };
    Ok((read, source))
}

/// `struct tipc_subscr`, in the byte order of this machine.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct Subscription {
    service: u32,
    lower: u32,
    upper: u32,
    timeout: u32,
    filter: u32,
    handle: [u8; 8],
}

/// `struct tipc_event`.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct TopologyEvent {
    event: u32,
    lower: u32,
    upper: u32,
    port: u32,
    node: u32,
    subscription: Subscription,
}

const _: () = assert!(size_of::<Subscription>() == 28 && size_of::<TopologyEvent>() == 48);

/// Find one socket that serves `instance` of a TIPC service, waiting up to
/// `timeout` for it to appear. Zero asks only for what is published now.
///
/// Topology events stay on a socket of this call's own, so they never mix
/// with packets. With several servers the kernel's first answer wins. When
/// that server is gone, resolve again and start a new carrier: a QUIC
/// connection does not move to another server.
///
/// # Errors
/// `NotFound` if no socket serves the instance in time. `InvalidInput` for a
/// service type below 64 and a timeout of `u32::MAX` milliseconds or more.
/// Otherwise the OS error: `EAFNOSUPPORT` without the `tipc` module.
pub fn resolve_tipc(
    service: u32,
    instance: u32,
    timeout: Duration,
) -> Result<SystemAddress, Error> {
    let timeout = u32::try_from(timeout.as_millis()).map_err(|_| invalid())?;
    if service < 64 || timeout == TIPC_WAIT_FOREVER {
        return Err(invalid());
    }
    let kind = SocketType::SEQPACKET;
    let socket = net::socket_with(AddressFamily::TIPC, kind, SocketFlags::CLOEXEC, None)?;
    connect(socket.as_fd(), &SystemAddress::TIPC_TOPOLOGY)?;
    let request = Subscription {
        service,
        lower: instance,
        upper: instance,
        timeout,
        filter: TIPC_SUB_PORTS,
        handle: [0; 8],
    };
    retry_on_intr(|| net::send(&socket, bytemuck::bytes_of(&request), SendFlags::NOSIGNAL))?;
    // The kernel drops an event it has no memory for: do not wait for it forever.
    let limit = Duration::from_millis(timeout.into()).saturating_add(Duration::from_secs(1));
    sockopt::set_socket_timeout(&socket, sockopt::Timeout::Recv, Some(limit))?;
    let mut event: TopologyEvent = bytemuck::Zeroable::zeroed();
    let bytes = bytemuck::bytes_of_mut(&mut event);
    let (_, len) = retry_on_intr(|| net::recv(&socket, &mut *bytes, RecvFlags::empty()))?;
    if len != size_of::<TopologyEvent>() {
        return Err(invalid());
    }
    published(&event)
}

/// The publisher an event names.
fn published(event: &TopologyEvent) -> Result<SystemAddress, Error> {
    match event.event {
        TIPC_PUBLISHED => core::num::NonZeroU32::new(event.port)
            .map(|port| SystemAddress::tipc_socket(port, event.node))
            .ok_or_else(invalid),
        TIPC_SUBSCR_TIMEOUT => Err(Error::new(ErrorKind::NotFound)),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/linux/quic/tipc.rs"]
mod tests;
