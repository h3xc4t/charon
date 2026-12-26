//! Nonblocking UDP messages. Each syscall borrows its metadata for one call.

use core::net::{IpAddr, SocketAddr};
use core::num::NonZeroU32;
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
use core::ptr::null_mut;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrAny};

use crate::buf::{Heap, IoBuf};
use crate::error::{Error, ErrorKind};
use crate::net::{
    ReceiveControl, ReceivedControl, ReceivedMessage, ReceivedPacketInfo, ReceivedSegments,
};
use crate::net::{SocketName, UnixAddress};
use crate::op::SocketDomain;
use crate::state::Unsubmitted;
use crate::sys::control::{Header, Record, Values};
use crate::sys::{Ready, RecvMsg};
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
use crate::{
    net::{SendPacketInfo, SendSegmentation},
    sys::SendMsg,
};

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
pub(crate) fn check(
    fd: BorrowedFd<'_>,
    domain: SocketDomain,
    message: &SendMsg,
) -> Result<(), Error> {
    if let Some(address) = message.destination {
        (domain == domain_of(address.ip())).ok_or(Error::new(ErrorKind::InvalidInput))?;
    }
    if let SendSegmentation::Offload(_) = message.segmentation {
        offload_available(fd)?;
    }
    if let Some(time) = message.transmit_time {
        // Only Linux has a per-send transmit time (`SCM_TXTIME`).
        if !cfg!(target_os = "linux") {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        u64::try_from(time.as_nanos()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    }
    if let Some(info) = message.packet_info {
        (domain == domain_of(info.source)).ok_or(Error::new(ErrorKind::InvalidInput))?;
        #[cfg(bsd_dstaddr)]
        if info.source.is_ipv4() && info.interface.is_some() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        #[cfg(target_os = "linux")]
        if info.source.is_ipv4()
            && let Some(index) = info.interface
        {
            i32::try_from(index.get()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
const fn domain_of(ip: IpAddr) -> SocketDomain {
    match ip {
        IpAddr::V4(_) => SocketDomain::Ipv4,
        IpAddr::V6(_) => SocketDomain::Ipv6,
    }
}

/// The domain of an IPv4 or IPv6 UDP socket.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for another socket, or the system's error.
pub(crate) fn udp_domain(fd: BorrowedFd<'_>) -> Result<SocketDomain, Error> {
    Ok(if udp_family(fd)? == AddressFamily::INET { SocketDomain::Ipv4 } else { SocketDomain::Ipv6 })
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
    use rustix::net::{SocketType, ipproto, sockopt};

    let family = sockopt::socket_domain(fd)?;
    (matches!(family, AddressFamily::INET | AddressFamily::INET6)
        && sockopt::socket_type(fd)? == SocketType::DGRAM
        && sockopt::socket_protocol(fd)? == Some(ipproto::UDP))
    .ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(family)
}

/// Linux before 4.18 skips `SOL_UDP` send records and would send one large
/// datagram, so probe by attempt: only a kernel with `UDP_SEGMENT` knows
/// the option.
#[cfg(target_os = "linux")]
fn offload_available(fd: BorrowedFd<'_>) -> Result<(), Error> {
    let mut size: libc::c_int = 0;
    let mut len = u32::try_from(size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: `fd` is open for the borrow; `size` is a writable `c_int` and
    // `len` holds its size.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw mut size).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or_default();
    Err(Error::with_os_code(ErrorKind::Unsupported, code))
}

/// Only Linux has a per-send segment size (`UDP_SEGMENT`).
#[cfg(any(bsd_dstaddr, darwin_msg_nosignal, event_ports))]
const fn offload_available(_: BorrowedFd<'_>) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// NetBSD has no `SO_DOMAIN` or `SO_PROTOCOL`, and rustix reads neither
/// on OpenBSD, illumos or Solaris. None of these kernels has another
/// datagram protocol in the internet families, so a datagram socket there
/// is UDP.
#[cfg(any(target_os = "netbsd", target_os = "openbsd", event_ports))]
fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
    use rustix::net::{SocketType, sockopt};

    let family = rustix::net::getsockname(fd)?.address_family();
    (matches!(family, AddressFamily::INET | AddressFamily::INET6)
        && sockopt::socket_type(fd)? == SocketType::DGRAM)
        .ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(family)
}

#[cfg(target_os = "macos")]
fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
    use rustix::net::{SocketType, ipproto};

    let [kind, protocol, family] = super::socket_info(fd)?.kind_protocol_family;
    let inet = u32::from(AddressFamily::INET.as_raw());
    let inet6 = u32::from(AddressFamily::INET6.as_raw());
    (kind == SocketType::DGRAM.as_raw() && protocol == u32::from(ipproto::UDP.as_raw()))
        .ok_or(Error::new(ErrorKind::Unsupported))?;
    if family == inet {
        Ok(AddressFamily::INET)
    } else if family == inet6 {
        Ok(AddressFamily::INET6)
    } else {
        Err(Error::new(ErrorKind::Unsupported))
    }
}

const IPV4_LEN: u32 = if cfg!(bsd_dstaddr) { 4 } else { 12 };
const IPV4_RECV_KIND: libc::c_int = core::cfg_select! {
    bsd_dstaddr => libc::IP_RECVDSTADDR,
    _ => libc::IP_PKTINFO,
};
const IPV6_LEN: u32 = 20;

// SAFETY: these libc macros operate on small integer constants only.
const HEADER_LEN: u32 = unsafe { libc::CMSG_LEN(0) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV4_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV4_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV6_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV6_LEN) };
const PACKET_INFO_SEND_SPACE: u32 = if IPV6_SPACE > IPV4_SPACE { IPV6_SPACE } else { IPV4_SPACE };

/// The `UDP_SEGMENT` record carries a `u16`.
#[cfg(target_os = "linux")]
const SEND_SEGMENT_LEN: u32 = 2;
/// The `SCM_TXTIME` record carries a `u64` of nanoseconds.
#[cfg(target_os = "linux")]
const TXTIME_LEN: u32 = 8;
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(target_os = "linux")]
const SEND_SEGMENT_SPACE: u32 = unsafe { libc::CMSG_SPACE(SEND_SEGMENT_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(target_os = "linux")]
const TXTIME_SPACE: u32 = unsafe { libc::CMSG_SPACE(TXTIME_LEN) };
/// Linux sends may add a segment size and a transmit time.
const SEND_EXTRA_SPACE: u32 = core::cfg_select! {
    target_os = "linux" => SEND_SEGMENT_SPACE + TXTIME_SPACE,
    _ => 0,
};
const SEND_CONTROL_BYTES: usize = crate::num::usize_from(PACKET_INFO_SEND_SPACE + SEND_EXTRA_SPACE);

/// A send's control records, packed in order at their aligned spaces.
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
#[repr(C)]
struct SendControl {
    alignment: [usize; 0],
    bytes: [u8; SEND_CONTROL_BYTES],
}

const _: () = {
    assert!(SEND_CONTROL_BYTES < 256 && SEND_CONTROL_BYTES <= CONTROL_BYTES);
    #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
    assert!(align_of::<SendControl>() >= CONTROL_ALIGN);
};

/// Copies `data` into `bytes` at `offset`.
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
fn put(bytes: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::INVAL)?;
    bytes.get_mut(offset..end).ok_or(Errno::INVAL)?.copy_from_slice(data);
    Ok(())
}

/// `in_pktinfo` (`netinet/in.h`): the interface, the local address a send
/// uses and the destination of a received header.
#[cfg(not(bsd_dstaddr))]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PacketInfoV4 {
    index: u32,
    local: [u8; 4],
    destination: [u8; 4],
}

/// `in6_pktinfo` (`netinet6/in6.h`): the address and the interface.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PacketInfoV6 {
    address: [u8; 16],
    index: u32,
}

const _: () = {
    use core::mem::offset_of;
    #[cfg(not(bsd_dstaddr))]
    {
        assert!(size_of::<PacketInfoV4>() == size_of::<libc::in_pktinfo>());
        assert!(offset_of!(PacketInfoV4, index) == offset_of!(libc::in_pktinfo, ipi_ifindex));
        assert!(offset_of!(PacketInfoV4, local) == offset_of!(libc::in_pktinfo, ipi_spec_dst));
        assert!(offset_of!(PacketInfoV4, destination) == offset_of!(libc::in_pktinfo, ipi_addr));
    }
    assert!(size_of::<PacketInfoV6>() == size_of::<libc::in6_pktinfo>());
    assert!(offset_of!(PacketInfoV6, address) == offset_of!(libc::in6_pktinfo, ipi6_addr));
    assert!(offset_of!(PacketInfoV6, index) == offset_of!(libc::in6_pktinfo, ipi6_ifindex));
};

/// Pushes the packet-info record for `info` at `start` and returns the
/// aligned offset after it.
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
fn push_packet_info(
    control: &mut SendControl,
    start: usize,
    info: SendPacketInfo,
) -> Result<usize, Errno> {
    let index = info.interface.map_or(0, NonZeroU32::get);
    match info.source {
        IpAddr::V4(source) => core::cfg_select! {
            bsd_dstaddr => {
                control.push(start, libc::IPPROTO_IP, libc::IP_SENDSRCADDR, &source.octets())
            }
            _ => {{
                let record = PacketInfoV4 { index, local: source.octets(), destination: [0; 4] };
                control.push(start, libc::IPPROTO_IP, libc::IP_PKTINFO, bytemuck::bytes_of(&record))
            }}
        },
        IpAddr::V6(source) => {
            let record = PacketInfoV6 { address: source.octets(), index };
            control.push(start, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, bytemuck::bytes_of(&record))
        }
    }
}

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
impl SendControl {
    /// The records `message` needs and the length the kernel reads, or
    /// `None` when it needs none. Admission has validated each field.
    fn new(message: &SendMsg) -> Result<Option<(Self, u32)>, Errno> {
        let mut control = Self { alignment: [], bytes: [0; SEND_CONTROL_BYTES] };
        let mut len = 0;
        #[cfg(target_os = "linux")]
        {
            if let SendSegmentation::Offload(size) = message.segmentation {
                len = control.push(
                    len,
                    libc::SOL_UDP,
                    libc::UDP_SEGMENT,
                    &size.get().to_ne_bytes(),
                )?;
            }
            if let Some(time) = message.transmit_time {
                let nanos = u64::try_from(time.as_nanos()).map_err(|_| Errno::INVAL)?;
                len =
                    control.push(len, libc::SOL_SOCKET, libc::SCM_TXTIME, &nanos.to_ne_bytes())?;
            }
        }
        // An unspecified source requests the socket's ordinary selection.
        let info = message.packet_info.filter(|info| {
            !cfg!(bsd_dstaddr) || !info.source.is_ipv4() || !info.source.is_unspecified()
        });
        if let Some(info) = info {
            len = push_packet_info(&mut control, len, info)?;
        }
        if len == 0 {
            return Ok(None);
        }
        Ok(Some((control, u32::try_from(len).map_err(|_| Errno::INVAL)?)))
    }

    /// Writes one record at the aligned offset `start` and returns the
    /// aligned offset after it.
    fn push(
        &mut self,
        start: usize,
        level: libc::c_int,
        kind: libc::c_int,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let cmsg_len = HEADER.checked_add(data.len()).ok_or(Errno::INVAL)?;
        let end = start
            .checked_add(cmsg_len)
            .and_then(|end| end.checked_next_multiple_of(CONTROL_ALIGN))
            .ok_or(Errno::INVAL)?;
        let record = self.bytes.get_mut(start..end).ok_or(Errno::INVAL)?;
        Header::new(cmsg_len, level, kind)
            .and_then(|header| header.write(record))
            .ok_or(Errno::INVAL)?;
        put(record, HEADER, data)?;
        Ok(end)
    }
}

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
fn send_vectors(message: &SendMsg) -> ([libc::iovec; crate::op::MAX_IOV], usize) {
    // Darwin rejects a datagram with no iovecs. One zero-length iovec
    // sends an empty datagram on all supported kernels.
    let empty =
        libc::iovec { iov_base: core::ptr::NonNull::<u8>::dangling().as_ptr().cast(), iov_len: 0 };
    message.bufs.as_ref().map_or(([empty; crate::op::MAX_IOV], 1), |bufs| {
        super::build_iovecs(bufs, None, crate::op::MAX_IOV)
    })
}

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
pub(super) fn send(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<u32, Errno> {
    let (mut vectors, count) = send_vectors(message);
    let address = message.destination.map(SocketAddrAny::from);
    let mut control = SendControl::new(message)?;
    let (name, name_len) = address.as_ref().map_or((null_mut(), 0), |address| {
        (address.as_ptr().cast_mut().cast(), address.addr_len())
    });
    let (control_ptr, control_len) = control
        .as_mut()
        .map_or((null_mut(), 0), |(control, len)| (control.bytes.as_mut_ptr().cast(), *len));
    // SAFETY: msghdr has only integer and raw pointer fields. All-zero
    // initialization includes the private padding on musl.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_name = name;
    header.msg_namelen = name_len;
    header.msg_iov = vectors.as_mut_ptr();
    header.msg_iovlen = u16::try_from(count).map_err(|_| Errno::INVAL)?.into();
    header.msg_control = control_ptr;
    header.msg_controllen = u16::try_from(control_len).map_err(|_| Errno::INVAL)?.into();
    super::retry(|| {
        // SAFETY: The slot owns the initialized source segments through the call.
        // The other pointers refer to the bounded stack data declared above.
        // sendmsg does not retain any of the pointers after returning.
        super::counted(unsafe {
            libc::sendmsg(
                fd.as_raw_fd(),
                &raw const header,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        })
    })
    .and_then(|len| u32::try_from(len).map_err(|_| Errno::OVERFLOW))
}

// SAFETY: the CMSG macros below accept small integer constants.
const CONTROL_ALIGN: usize = crate::num::usize_from(unsafe { libc::CMSG_SPACE(1) } - HEADER_LEN);
/// Linux coalesces received datagrams (`UDP_GRO`); the other systems do not.
const COALESCES: bool = cfg!(target_os = "linux");
/// The `UDP_GRO` record carries an `int`.
const SEGMENT_LEN: u32 = if COALESCES { 4 } else { 0 };
// SAFETY: the ABI's space for one IPv6 packet-info record.
const PACKET_INFO_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV6_LEN) };
// SAFETY: the ABI's space for one segment-size record, on Linux only.
const SEGMENT_SPACE: u32 = if COALESCES { unsafe { libc::CMSG_SPACE(SEGMENT_LEN) } } else { 0 };
/// The software receive timestamp record carries a `timespec` on Linux and
/// a `timeval` elsewhere: 16 bytes, or 8 or 12 with a 32-bit `time_t`.
const TIMESTAMP_LEN: u32 = 16;
// SAFETY: the ABI's space for one timestamp record.
const TIMESTAMP_SPACE: u32 = unsafe { libc::CMSG_SPACE(TIMESTAMP_LEN) };
/// Hop limit and traffic class records carry an `int` or one byte.
// SAFETY: the ABI's space for one 32-bit record.
const VALUE_SPACE: u32 = unsafe { libc::CMSG_SPACE(4) };
const RECEIVE_BYTES: usize =
    crate::num::usize_from(PACKET_INFO_SPACE + SEGMENT_SPACE + TIMESTAMP_SPACE + 2 * VALUE_SPACE);
/// An error-queue timestamp report: `SCM_TIMESTAMPING` with three
/// `timespec`s, a receive timestamp when the socket also enabled one, and
/// a `sock_extended_err` followed by an IPv6 offender address.
const ERROR_QUEUE_BYTES: usize = core::cfg_select! {
    target_os = "linux" => crate::num::usize_from(TIMESTAMPING_SPACE + TIMESTAMP_SPACE + EXTENDED_ERROR_SPACE),
    _ => 0,
};
// SAFETY: the ABI's space for one `SCM_TIMESTAMPING` record.
#[cfg(target_os = "linux")]
const TIMESTAMPING_SPACE: u32 = unsafe { libc::CMSG_SPACE(3 * TIMESTAMP_LEN) };
// SAFETY: the ABI's space for one extended error with an IPv6 offender.
#[cfg(target_os = "linux")]
const EXTENDED_ERROR_SPACE: u32 =
    unsafe { libc::CMSG_SPACE(EXTENDED_ERROR_LEN + IPV6_ADDRESS_LEN) };
#[cfg(target_os = "linux")]
const EXTENDED_ERROR_LEN: u32 = 16;
#[cfg(target_os = "linux")]
const IPV6_ADDRESS_LEN: u32 = 28;
const fn larger(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}
/// One buffer serves every direction in a ring slot.
const CONTROL_BYTES: usize = larger(larger(RECEIVE_BYTES, SEND_CONTROL_BYTES), ERROR_QUEUE_BYTES);
const HEADER: usize = crate::num::usize_from(HEADER_LEN);
const _: () = assert!(CONTROL_ALIGN.is_power_of_two());

const _: () = {
    assert!(HEADER >= size_of::<Header>());
    #[cfg(not(bsd_dstaddr))]
    assert!(size_of::<libc::in_pktinfo>() == crate::num::usize_from(IPV4_LEN));
    #[cfg(bsd_dstaddr)]
    assert!(size_of::<libc::in_addr>() == crate::num::usize_from(IPV4_LEN));
    assert!(size_of::<libc::in6_pktinfo>() == crate::num::usize_from(IPV6_LEN));
    assert!(!COALESCES || size_of::<libc::c_int>() == crate::num::usize_from(SEGMENT_LEN));
    assert!(size_of::<Stamp>() <= crate::num::usize_from(TIMESTAMP_LEN));
    #[cfg(target_os = "linux")]
    assert!(size_of::<libc::sock_extended_err>() == crate::num::usize_from(EXTENDED_ERROR_LEN));
    #[cfg(target_os = "linux")]
    assert!(size_of::<libc::sockaddr_in6>() == crate::num::usize_from(IPV6_ADDRESS_LEN));
};

#[repr(C)]
struct ControlBuffer {
    alignment: [usize; 0],
    bytes: [u8; CONTROL_BYTES],
}

pub(super) fn receive(fd: BorrowedFd<'_>, message: &RecvMsg) -> Result<Ready, Errno> {
    let (mut vectors, count) = super::build_iovecs(&message.bufs, None, crate::op::MAX_IOV);
    // SAFETY: sockaddr_storage has only integer fields and padding.
    let mut name: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    let mut control = ControlBuffer { alignment: [], bytes: [0; CONTROL_BYTES] };
    // SAFETY: msghdr has only integer and raw pointer fields.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_name = (&raw mut name).cast();
    let name_len = u32::try_from(size_of::<libc::sockaddr_storage>()).map_err(|_| Errno::INVAL)?;
    header.msg_iov = vectors.as_mut_ptr();
    header.msg_iovlen = u16::try_from(count).map_err(|_| Errno::INVAL)?.into();
    // Every receive supplies the control buffer, so the segment size and
    // per-datagram values are decoded whatever `ReceiveControl` says.
    header.msg_control = control.bytes.as_mut_ptr().cast();
    let control_len = u16::try_from(CONTROL_BYTES).map_err(|_| Errno::INVAL)?;
    let queue = core::cfg_select! {
        target_os = "linux" => {
            if message.control == ReceiveControl::TransmitTimestamps { libc::MSG_ERRQUEUE } else { 0 }
        }
        _ => 0,
    };
    let len = super::retry(|| {
        header.msg_namelen = name_len;
        header.msg_controllen = control_len.into();
        header.msg_flags = 0;
        // SAFETY: The engine owns the writable, disjoint vectors through
        // this call. Name and control point to bounded, aligned stack
        // storage. Admission restricts this call to IP UDP sockets.
        super::counted(unsafe {
            libc::recvmsg(fd.as_raw_fd(), &raw mut header, libc::MSG_DONTWAIT | queue)
        })
    })?;
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    Ok(received(&header, &name, &control, message.control, message.bufs.total_bytes(), len))
}

/// Receives one datagram of a Unix-domain socket into `buf` from its start,
/// without waiting: its sender, if that has a name, and whether the datagram
/// was longer than `buf`. Without room for control data the system discards
/// descriptors that were sent along, as for a plain `recv`.
///
/// # Errors
///
/// The call's, such as [`Errno::AGAIN`] if no datagram has arrived.
pub(crate) fn receive_unix(
    fd: BorrowedFd<'_>,
    buf: &mut IoBuf<Heap, Unsubmitted>,
) -> Result<(Option<UnixAddress>, bool), Errno> {
    buf.clear();
    let room = buf.capacity_mut();
    let mut vector = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
    let mut name = super::NameRoom([0; size_of::<libc::sockaddr_storage>()]);
    // SAFETY: msghdr has only integer and raw pointer fields.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_name = (&raw mut name).cast();
    let name_len = u32::try_from(size_of::<super::NameRoom>()).map_err(|_| Errno::INVAL)?;
    header.msg_iov = &raw mut vector;
    header.msg_iovlen = 1;
    let len = super::retry(|| {
        header.msg_namelen = name_len;
        header.msg_flags = 0;
        // SAFETY: `fd` is open for the borrow. The vector covers the buffer,
        // which is borrowed mutably, and the name points to aligned storage
        // of `name_len` bytes. The call does not wait.
        super::counted(unsafe {
            libc::recvmsg(fd.as_raw_fd(), &raw mut header, libc::MSG_DONTWAIT)
        })
    })?;
    // SAFETY: the system wrote the first `len` bytes of the buffer.
    unsafe { buf.advance_mut(len) };
    let name = name.0.get(..crate::num::usize_from(header.msg_namelen)).unwrap_or_default();
    let sender = match super::decode_name(name) {
        Ok(SocketName::Unix(address)) => Some(address),
        _ => None,
    };
    Ok((sender, header.msg_flags & libc::MSG_TRUNC != 0))
}

fn received(
    header: &libc::msghdr,
    name: &libc::sockaddr_storage,
    control: &ControlBuffer,
    mode: ReceiveControl,
    limit: u32,
    len: u32,
) -> Ready {
    let bytes = len.min(limit);
    let reported = u16::try_from(header.msg_controllen).ok().map(usize::from);
    let truncated = header.msg_flags & libc::MSG_CTRUNC != 0;
    let (decoded, segments, values) = reported
        .and_then(|n| control.bytes.get(..n))
        .map_or((ReceivedControl::Malformed, lost_segments(), Values::default()), |data| {
            decode_control(data, truncated)
        });
    let control = match mode {
        ReceiveControl::Ignore => ReceivedControl::NotRequested,
        ReceiveControl::PacketInfo | ReceiveControl::TransmitTimestamps => decoded,
    };
    Ready {
        bytes,
        message: Some(ReceivedMessage {
            source: source(name, header.msg_namelen),
            payload_truncated: header.msg_flags & libc::MSG_TRUNC != 0,
            control,
            segments,
            timestamp: values.timestamp,
            hop_limit: values.hop_limit,
            traffic_class: values.traffic_class,
            transmit: values.transmit,
        }),
        tls_record_type: None,
    }
}

fn source(storage: &libc::sockaddr_storage, len: u32) -> Option<SocketAddr> {
    let family = libc::c_int::from(storage.ss_family);
    let expected = match family {
        libc::AF_INET => size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
        _ => return None,
    };
    (crate::num::usize_from(len) == expected).then_some(())?;
    // SAFETY: recvmsg initialized the returned IPv4 or IPv6 sockaddr
    // with the exact named ABI size, inside the supplied storage.
    let address = unsafe { SocketAddrAny::read(core::ptr::from_ref(storage).cast(), len) };
    SocketAddr::try_from(address).ok()
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..)?.first_chunk().copied()
}

/// The declared length of the record at the start of `bytes`.
#[cfg(any(kani, all(test, target_os = "linux")))]
fn record_size(bytes: &[u8]) -> Option<usize> {
    Header::read(bytes).map(|header| header.len())
}

fn packet_info(level: i32, kind: i32, bytes: &[u8]) -> Result<Option<ReceivedPacketInfo>, ()> {
    let (destination, index) = match (level, kind) {
        (libc::IPPROTO_IP, IPV4_RECV_KIND) => core::cfg_select! {
            bsd_dstaddr => {{
                let record: [u8; 4] = bytes.try_into().map_err(|_| ())?;
                (IpAddr::from(record), 0)
            }}
            _ => {{
                let record: PacketInfoV4 = bytemuck::must_cast(<[u8; 12]>::try_from(bytes).map_err(|_| ())?);
                #[cfg(target_os = "linux")]
                i32::try_from(record.index).map_err(|_| ())?;
                (IpAddr::from(record.destination), record.index)
            }}
        },
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
            let record: PacketInfoV6 =
                bytemuck::must_cast(<[u8; 20]>::try_from(bytes).map_err(|_| ())?);
            (IpAddr::from(record.address), record.index)
        }
        _ => return Ok(None),
    };
    Ok(Some(ReceivedPacketInfo { destination, interface: NonZeroU32::new(index) }))
}

fn record(bytes: &[u8]) -> Option<(usize, Record)> {
    let header = Header::read(bytes)?;
    let (level, kind) = (header.level, header.kind);
    let (data, next) = crate::sys::control::extent(bytes, HEADER, header.len(), CONTROL_ALIGN)?;
    #[cfg(target_os = "linux")]
    if (level, kind) == (libc::SOL_UDP, libc::UDP_GRO) {
        return Some((next, crate::sys::control::segment(data)?));
    }
    #[cfg(target_os = "linux")]
    match (level, kind) {
        (libc::SOL_SOCKET, libc::SCM_TIMESTAMPING) => return Some((next, software_time(data)?)),
        (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR) => {
            return Some((next, extended_error(data)?));
        }
        _ => {}
    }
    let found = match (level, kind) {
        (libc::SOL_SOCKET, TIMESTAMP_KIND) => timestamp(data)?,
        (libc::IPPROTO_IP, TTL_KIND) | (libc::IPPROTO_IPV6, HOP_LIMIT_KIND) => {
            Record::HopLimit(crate::sys::control::byte_value(data)?)
        }
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
            Record::TrafficClass(crate::sys::control::byte_value(data)?)
        }
        (libc::IPPROTO_IP, kind) if Some(kind) == TOS_KIND => {
            Record::TrafficClass(crate::sys::control::byte_value(data)?)
        }
        _ => packet_info(level, kind, data).ok()?.map_or(Record::Other, Record::PacketInfo),
    };
    Some((next, found))
}

/// The IPv4 TTL record: Linux reports `IP_TTL`; the other systems reuse
/// the option name. libc lacks `IP_RECVTTL` for NetBSD (23), OpenBSD
/// (31) and illumos (11), all from `netinet/in.h`.
const TTL_KIND: libc::c_int = core::cfg_select! {
    target_os = "linux" => libc::IP_TTL,
    target_os = "netbsd" => 23,
    target_os = "openbsd" => 31,
    event_ports => 0xb,
    _ => libc::IP_RECVTTL,
};
/// The IPv4 TOS record, where the system reports one: Linux `IP_TOS`,
/// FreeBSD, macOS and illumos `IP_RECVTOS` (12 there, not in libc). NetBSD
/// and OpenBSD have none.
const TOS_KIND: Option<libc::c_int> = core::cfg_select! {
    target_os = "linux" => Some(libc::IP_TOS),
    any(target_os = "freebsd", target_os = "macos") => Some(libc::IP_RECVTOS),
    event_ports => Some(0xc),
    _ => None,
};
/// RFC 3542's `IPV6_HOPLIMIT` record; libc lacks it for NetBSD and
/// OpenBSD (47, `netinet6/in6.h`).
const HOP_LIMIT_KIND: libc::c_int = core::cfg_select! {
    any(target_os = "netbsd", target_os = "openbsd") => 47,
    _ => libc::IPV6_HOPLIMIT,
};
/// The software receive timestamp record and its layout: a `timespec`
/// (`SCM_TIMESTAMPNS`) on Linux, a `timeval` (`SCM_TIMESTAMP`) elsewhere.
const TIMESTAMP_KIND: libc::c_int = core::cfg_select! {
    target_os = "linux" => libc::SCM_TIMESTAMPNS,
    _ => libc::SCM_TIMESTAMP,
};
core::cfg_select! {
    target_os = "linux" => {
        type Stamp = libc::timespec;
        const FRACTION_OFFSET: usize = core::mem::offset_of!(libc::timespec, tv_nsec);
        const FRACTION_BYTES: usize = size_of_val(&EMPTY_STAMP.tv_nsec);
        /// Nanoseconds per unit of the fraction field.
        const FRACTION_NANOS: u32 = 1;
    }
    _ => {
        type Stamp = libc::timeval;
        const FRACTION_OFFSET: usize = core::mem::offset_of!(libc::timeval, tv_usec);
        const FRACTION_BYTES: usize = size_of_val(&EMPTY_STAMP.tv_usec);
        /// Nanoseconds per unit of the fraction field.
        const FRACTION_NANOS: u32 = 1_000;
    }
}
// SAFETY: timespec and timeval contain only integer fields.
const EMPTY_STAMP: Stamp = unsafe { core::mem::zeroed() };

/// Reads a native-endian signed integer of `width` bytes at `offset`.
fn signed(bytes: &[u8], offset: usize, width: usize) -> Option<i64> {
    match width {
        4 => Some(i64::from(i32::from_ne_bytes(field(bytes, offset)?))),
        8 => Some(i64::from_ne_bytes(field(bytes, offset)?)),
        _ => None,
    }
}

/// Decodes a software receive timestamp with the C library's layout, which
/// selects the matching kernel record. A time before the epoch or a
/// fraction of a second or more is malformed.
fn timestamp(data: &[u8]) -> Option<Record> {
    (data.len() == size_of::<Stamp>()).then_some(())?;
    let seconds =
        signed(data, core::mem::offset_of!(Stamp, tv_sec), size_of_val(&EMPTY_STAMP.tv_sec))?;
    let fraction = signed(data, FRACTION_OFFSET, FRACTION_BYTES)?;
    let nanos = u32::try_from(fraction).ok()?.checked_mul(FRACTION_NANOS)?;
    (nanos < 1_000_000_000).then_some(())?;
    Some(Record::Timestamp(core::time::Duration::new(u64::try_from(seconds).ok()?, nanos)))
}

/// Decodes an `SCM_TIMESTAMPING` record: the software, a deprecated and
/// the raw hardware `timespec`. Only the software time is reported; a zero
/// software time means the report carries none.
#[cfg(target_os = "linux")]
fn software_time(data: &[u8]) -> Option<Record> {
    (data.len() == size_of::<[Stamp; 3]>()).then_some(())?;
    let found = timestamp(data.get(..size_of::<Stamp>())?)?;
    Some(if matches!(found, Record::Timestamp(time) if time.is_zero()) {
        Record::Other
    } else {
        found
    })
}

/// `SCM_TSTAMP_SND`, `SCM_TSTAMP_SCHED` and `SCM_TSTAMP_ACK`
/// (`linux/net_tstamp.h`), which the libc crate lacks.
#[cfg(target_os = "linux")]
const TSTAMP_STAGES: [(u32, crate::net::TransmitStage); 3] = [
    (0, crate::net::TransmitStage::Sent),
    (1, crate::net::TransmitStage::Scheduled),
    (2, crate::net::TransmitStage::Acknowledged),
];

/// Decodes a `sock_extended_err` record. A timestamp report (`ENOMSG`
/// from `SO_EE_ORIGIN_TIMESTAMPING`) names its send counter and stage;
/// an unknown stage is malformed. Any other error is skipped.
#[cfg(target_os = "linux")]
fn extended_error(data: &[u8]) -> Option<Record> {
    let error = crate::abi::prefix::<ExtendedError>(data)?;
    if error.origin != libc::SO_EE_ORIGIN_TIMESTAMPING
        || error.errno != libc::ENOMSG.cast_unsigned()
    {
        return Some(Record::Other);
    }
    let stage = TSTAMP_STAGES.iter().find(|(raw, _)| *raw == error.info)?.1;
    Some(Record::Transmit(crate::net::TransmitReport { id: error.data, stage }))
}

/// `sock_extended_err` (`linux/errqueue.h`); an offender address may follow.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct ExtendedError {
    errno: u32,
    origin: u8,
    kind: u8,
    code: u8,
    pad: u8,
    info: u32,
    data: u32,
}

#[cfg(target_os = "linux")]
const _: () = {
    use core::mem::offset_of;
    use libc::sock_extended_err as Native;
    assert!(size_of::<ExtendedError>() == size_of::<Native>());
    assert!(offset_of!(ExtendedError, errno) == offset_of!(Native, ee_errno));
    assert!(offset_of!(ExtendedError, origin) == offset_of!(Native, ee_origin));
    assert!(offset_of!(ExtendedError, info) == offset_of!(Native, ee_info));
    assert!(offset_of!(ExtendedError, data) == offset_of!(Native, ee_data));
};

const fn lost_segments() -> ReceivedSegments {
    if COALESCES { ReceivedSegments::Unknown } else { ReceivedSegments::Single }
}

fn decode_control(bytes: &[u8], truncated: bool) -> crate::sys::control::Decoded {
    crate::sys::control::decode(bytes, truncated, COALESCES, record)
}

#[cfg(kani)]
#[path = "../../../tests/kani/unix/sys/unix/message.rs"]
mod proofs;

#[cfg(test)]
#[path = "../../../tests/unit/unix/sys/unix/message.rs"]
mod tests;

/// Native message records that the ring owns until it observes the CQE.
#[cfg(target_os = "linux")]
pub(crate) mod ring {
    use core::cell::{Cell, UnsafeCell};
    use core::fmt;
    use core::ptr::NonNull;

    use super::{
        CONTROL_BYTES, ControlBuffer, Errno, IPV4_SPACE, Ready, ReceiveControl, RecvMsg,
        SendControl, SendMsg, SocketAddrAny, received,
    };

    /// A request whose metadata must outlive SQ staging and execution.
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Message<'a> {
        Send(&'a SendMsg),
        SendZeroCopy(&'a SendMsg),
        Receive(&'a RecvMsg),
    }

    pub(crate) struct Slot {
        // The kernel borrows these fields independently of Rust references.
        header: UnsafeCell<libc::msghdr>,
        control: UnsafeCell<ControlBuffer>,
        receive: Cell<(ReceiveControl, u32)>,
    }

    impl fmt::Debug for Slot {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MessageSlot").finish_non_exhaustive()
        }
    }

    impl Slot {
        pub(crate) const fn new() -> Self {
            Self {
                // SAFETY: only raw pointers and integer fields.
                header: UnsafeCell::new(unsafe { core::mem::zeroed() }),
                control: UnsafeCell::new(ControlBuffer {
                    alignment: [],
                    bytes: [0; CONTROL_BYTES],
                }),
                receive: Cell::new((ReceiveControl::Ignore, 0)),
            }
        }

        /// Stages the message header in the driver slot.
        ///
        /// # Safety
        /// The slot must be reserved for this request, with no live kernel
        /// access. The aligned name storage and vector table belong to
        /// that slot and, with the segments, outlive the terminal CQE.
        pub(crate) unsafe fn stage(
            &self,
            message: Message<'_>,
            name: *mut libc::sockaddr_storage,
            vectors: *mut libc::iovec,
            count: u32,
        ) -> Result<NonNull<u8>, Errno> {
            // SAFETY: only raw pointers and integer fields.
            let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
            match message {
                // SAFETY: the caller reserves this slot.
                Message::Send(send) | Message::SendZeroCopy(send) => unsafe {
                    self.stage_send(send, name, &mut header)?;
                },
                // SAFETY: the caller reserves this slot.
                Message::Receive(recv) => unsafe { self.stage_receive(recv, name, &mut header)? },
            }
            header.msg_iov = vectors;
            header.msg_iovlen = u16::try_from(count).map_err(|_| Errno::INVAL)?.into();
            // SAFETY: every pointer targets the reserved slot or its operation buffers.
            unsafe { self.header.get().write(header) };
            NonNull::new(self.header.get().cast()).ok_or(Errno::INVAL)
        }

        /// Writes send metadata into a slot with no live kernel access.
        unsafe fn stage_send(
            &self,
            send: &SendMsg,
            name: *mut libc::sockaddr_storage,
            header: &mut libc::msghdr,
        ) -> Result<(), Errno> {
            if let Some(destination) = send.destination.map(SocketAddrAny::from) {
                let len = destination.addr_len();
                // SAFETY: destination contains len initialized IPv4 or IPv6 sockaddr
                // bytes. The reserved name field has space for either address.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        destination.as_ptr().cast::<u8>(),
                        name.cast(),
                        crate::num::usize_from(len),
                    );
                }
                header.msg_name = name.cast();
                header.msg_namelen = len;
            }
            if let Some((control, len)) = SendControl::new(send)? {
                // SAFETY: The records and padding are initialized for len
                // bytes, which fit the aligned slot buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        control.bytes.as_ptr(),
                        self.control.get().cast(),
                        crate::num::usize_from(len),
                    );
                }
                header.msg_control = self.control.get().cast();
                header.msg_controllen = u16::try_from(len).map_err(|_| Errno::INVAL)?.into();
            }
            Ok(())
        }

        /// Writes receive metadata into a slot with no live kernel access.
        unsafe fn stage_receive(
            &self,
            recv: &RecvMsg,
            name: *mut libc::sockaddr_storage,
            header: &mut libc::msghdr,
        ) -> Result<(), Errno> {
            header.msg_name = name.cast();
            header.msg_namelen =
                u32::try_from(size_of::<libc::sockaddr_storage>()).map_err(|_| Errno::INVAL)?;
            // SAFETY: the full structure is valid when zeroed.
            let empty = unsafe { core::mem::zeroed() };
            // SAFETY: this slot is reserved and the kernel cannot reach it yet.
            unsafe { name.write(empty) };
            // SAFETY: the reserved slot's buffer is unreachable to the kernel.
            unsafe {
                self.control
                    .get()
                    .write(ControlBuffer { alignment: [], bytes: [0; CONTROL_BYTES] });
            }
            header.msg_control = self.control.get().cast();
            header.msg_controllen = u16::try_from(CONTROL_BYTES).map_err(|_| Errno::INVAL)?.into();
            self.receive.set((recv.control, recv.bufs.total_bytes()));
            Ok(())
        }

        /// Returns the message after a successful receive CQE.
        ///
        /// # Safety
        /// The matching receive CQE has been observed. No kernel access
        /// remains, and `name` is the storage supplied to that receive.
        pub(crate) unsafe fn receive_result(
            &self,
            name: *const libc::sockaddr_storage,
            len: u32,
        ) -> Ready {
            // SAFETY: the matching CQE publishes the complete header.
            let header = unsafe { &*self.header.get() };
            // SAFETY: the same CQE publishes the peer address.
            let name = unsafe { &*name };
            // SAFETY: the same CQE publishes any control data.
            let control = unsafe { &*self.control.get() };
            let (mode, limit) = self.receive.get();
            received(header, name, control, mode, limit, len)
        }
    }

    const _: () = {
        assert!(core::mem::offset_of!(ControlBuffer, bytes) == 0);
        assert!(CONTROL_BYTES >= crate::num::usize_from(IPV4_SPACE));
        assert!(size_of::<libc::sockaddr_storage>() >= size_of::<libc::sockaddr_in>());
        assert!(size_of::<libc::sockaddr_storage>() >= size_of::<libc::sockaddr_in6>());
    };
}
