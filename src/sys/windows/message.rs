//! Winsock datagrams submitted through an I/O completion port.

use core::mem::{align_of, offset_of, size_of};
use core::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, CMSGHDR, IN_PKTINFO, IN6_PKTINFO, IP_PKTINFO, IP_TOS, IP_TTL, IPPROTO_IP,
    IPPROTO_IPV6, IPPROTO_UDP, IPV6_HOPLIMIT, IPV6_PKTINFO, IPV6_TCLASS, LPFN_WSARECVMSG,
    LPFN_WSASENDMSG, MSG_CTRUNC, MSG_TRUNC, SOCK_DGRAM, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    UDP_COALESCED_INFO, UDP_SEND_MSG_SIZE, WSA_IO_PENDING, WSABUF, WSAGetLastError,
    WSAID_WSARECVMSG, WSAID_WSASENDMSG, WSAMSG,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::error::{Error, ErrorKind};
use crate::net::{
    ReceiveControl, ReceivedControl, ReceivedMessage, ReceivedPacketInfo, ReceivedSegments,
    SendPacketInfo, SendSegmentation,
};
use crate::op::{MAX_IOV, SocketDomain};
use crate::sys::control::{Header, Record, Values};
use crate::sys::{RawBufs, RecvMsg, SendMsg};

const HEADER: usize = size_of::<CMSGHDR>();
const ALIGN: usize = align_of::<usize>();
const V4_LEN: usize = HEADER + size_of::<IN_PKTINFO>();
const V6_LEN: usize = HEADER + size_of::<IN6_PKTINFO>();
const V4_SPACE: usize = V4_LEN.next_multiple_of(ALIGN);
const V6_SPACE: usize = V6_LEN.next_multiple_of(ALIGN);
/// `UDP_COALESCED_INFO` and `UDP_SEND_MSG_SIZE` records carry a `DWORD`
/// segment size.
const SEGMENT_LEN: usize = HEADER + size_of::<u32>();
const SEGMENT_SPACE: usize = SEGMENT_LEN.next_multiple_of(ALIGN);
/// Hop limit and traffic class records carry an `INT`.
const VALUE_SPACE: usize = (HEADER + size_of::<i32>()).next_multiple_of(ALIGN);
/// Packet info, the segment size, the hop limit and the traffic class:
/// every receive supplies it, so the segment size of a coalesced receive
/// is never lost. A send writes the first two records.
const CONTROL_SPACE: usize = V6_SPACE + SEGMENT_SPACE + 2 * VALUE_SPACE;
/// RIO `pControlContext` prefixes the `CMSGHDR` records with a `usize` total
/// byte length (including the prefix itself).
pub(crate) const RIO_CONTROL_SPACE: usize = size_of::<usize>() + CONTROL_SPACE;

/// `IN_PKTINFO` (`ws2ipdef.h`): the address and the interface.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PacketInfoV4 {
    address: [u8; 4],
    index: u32,
}

/// `IN6_PKTINFO` (`ws2ipdef.h`): the address and the interface.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PacketInfoV6 {
    address: [u8; 16],
    index: u32,
}

const _: () = {
    assert!(size_of::<PacketInfoV4>() == size_of::<IN_PKTINFO>());
    assert!(offset_of!(PacketInfoV4, address) == offset_of!(IN_PKTINFO, ipi_addr));
    assert!(offset_of!(PacketInfoV4, index) == offset_of!(IN_PKTINFO, ipi_ifindex));
    assert!(size_of::<PacketInfoV6>() == size_of::<IN6_PKTINFO>());
    assert!(offset_of!(PacketInfoV6, address) == offset_of!(IN6_PKTINFO, ipi6_addr));
    assert!(offset_of!(PacketInfoV6, index) == offset_of!(IN6_PKTINFO, ipi6_ifindex));
};

#[repr(C)]
struct Control {
    alignment: [usize; 0],
    bytes: [u8; CONTROL_SPACE],
}

impl Default for Control {
    fn default() -> Self {
        Self { alignment: [], bytes: [0; CONTROL_SPACE] }
    }
}

const _: () = {
    assert!(offset_of!(Control, bytes) == 0);
    assert!(align_of::<Control>() >= align_of::<CMSGHDR>());
    assert!(offset_of!(CMSGHDR, cmsg_len) == 0);
    assert!(HEADER.is_multiple_of(ALIGN));
    assert!(size_of::<IN_PKTINFO>() == 8 && size_of::<IN6_PKTINFO>() == 20);
};

/// `usize`-aligned buffer for RIO `pControlContext` (`[total_len: usize, cmsg...]`).
#[repr(C)]
pub(crate) struct RioControl {
    alignment: [usize; 0],
    bytes: [u8; RIO_CONTROL_SPACE],
}

impl Default for RioControl {
    fn default() -> Self {
        Self { alignment: [], bytes: [0; RIO_CONTROL_SPACE] }
    }
}

const _: () = {
    assert!(offset_of!(RioControl, bytes) == 0);
    assert!(align_of::<RioControl>() >= align_of::<CMSGHDR>());
};

impl RioControl {
    /// Encodes `message`'s control records with the RIO length prefix,
    /// returning the total byte length (`0` when no records are needed).
    pub(crate) fn encode_send(&mut self, message: &SendMsg) -> Option<usize> {
        let mut control = Control::default();
        let used = control.send(message)?;
        if used == 0 {
            return Some(0);
        }
        let prefix = size_of::<usize>();
        let total = prefix.checked_add(used)?;
        self.bytes.get_mut(..prefix)?.copy_from_slice(&total.to_ne_bytes());
        self.bytes.get_mut(prefix..total)?.copy_from_slice(control.bytes.get(..used)?);
        Some(total)
    }

    /// Decodes a `RIOReceiveEx` control buffer written into `self`.
    pub(in crate::sys) fn decode_received(&self, truncated: bool) -> crate::sys::control::Decoded {
        let prefix = size_of::<usize>();
        let Some(head) = self.bytes.first_chunk::<{ size_of::<usize>() }>() else {
            return (ReceivedControl::Malformed, ReceivedSegments::Unknown, Values::default());
        };
        let total = usize::from_ne_bytes(*head);
        if total == 0 {
            return crate::sys::control::decode(&[], truncated, true, record);
        }
        if total < prefix || (total > RIO_CONTROL_SPACE && !truncated) {
            return (ReceivedControl::Malformed, ReceivedSegments::Unknown, Values::default());
        }
        let end = total.min(RIO_CONTROL_SPACE);
        let payload = self.bytes.get(prefix..end).unwrap_or(&[]);
        crate::sys::control::decode(payload, truncated, true, record)
    }
}

impl Control {
    /// Writes a send's records and returns the bytes they occupy.
    /// `CONTROL_SPACE` holds both records, so `None` is unreachable.
    fn send(&mut self, message: &SendMsg) -> Option<usize> {
        let used = message.packet_info.map_or(Some(0), |info| self.packet_info(info))?;
        let SendSegmentation::Offload(size) = message.segmentation else {
            return Some(used);
        };
        let (head, data) = self.bytes.get_mut(used..)?.split_first_chunk_mut::<HEADER>()?;
        data.first_chunk_mut::<4>()?.copy_from_slice(&u32::from(size.get()).to_ne_bytes());
        Header::new(SEGMENT_LEN, IPPROTO_UDP, UDP_SEND_MSG_SIZE)?.write(head)?;
        used.checked_add(SEGMENT_SPACE)
    }

    fn packet_info(&mut self, info: SendPacketInfo) -> Option<usize> {
        let index = info.interface.map_or(0, NonZeroU32::get);
        let (level, kind, len, space) = match info.source {
            IpAddr::V4(source) => {
                let record = PacketInfoV4 { address: source.octets(), index };
                self.bytes.get_mut(HEADER..V4_LEN)?.copy_from_slice(bytemuck::bytes_of(&record));
                (IPPROTO_IP, IP_PKTINFO, V4_LEN, V4_SPACE)
            }
            IpAddr::V6(source) => {
                let record = PacketInfoV6 { address: source.octets(), index };
                self.bytes.get_mut(HEADER..V6_LEN)?.copy_from_slice(bytemuck::bytes_of(&record));
                (IPPROTO_IPV6, IPV6_PKTINFO, V6_LEN, V6_SPACE)
            }
        };
        Header::new(len, level, kind)?.write(&mut self.bytes)?;
        Some(space)
    }

    fn received(&self, reported: u32, truncated: bool) -> crate::sys::control::Decoded {
        let reported = crate::num::usize_from(reported);
        if reported > CONTROL_SPACE && !truncated {
            return (ReceivedControl::Malformed, ReceivedSegments::Unknown, Values::default());
        }
        crate::sys::control::decode(
            self.bytes.get(..reported).unwrap_or(&self.bytes),
            truncated,
            true,
            record,
        )
    }
}

fn record(bytes: &[u8]) -> Option<(usize, Record)> {
    let header = Header::read(bytes)?;
    let (data, next) = crate::sys::control::extent(bytes, HEADER, header.len(), ALIGN)?;
    let (level, kind) = (header.level, header.kind);
    let found = match (level, kind) {
        (IPPROTO_IP, IP_PKTINFO) => {
            let record: PacketInfoV4 = bytemuck::must_cast(<[u8; 8]>::try_from(data).ok()?);
            Record::PacketInfo(packet_info(record.address, record.index))
        }
        (IPPROTO_IPV6, IPV6_PKTINFO) => {
            let record: PacketInfoV6 = bytemuck::must_cast(<[u8; 20]>::try_from(data).ok()?);
            Record::PacketInfo(packet_info(record.address, record.index))
        }
        (IPPROTO_UDP, kind) if kind.cast_unsigned() == UDP_COALESCED_INFO => {
            crate::sys::control::segment(data)?
        }
        (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_HOPLIMIT) => {
            Record::HopLimit(crate::sys::control::byte_value(data)?)
        }
        (IPPROTO_IP, IP_TOS) | (IPPROTO_IPV6, IPV6_TCLASS) => {
            Record::TrafficClass(crate::sys::control::byte_value(data)?)
        }
        _ => Record::Other,
    };
    Some((next, found))
}

fn packet_info(address: impl Into<IpAddr>, index: u32) -> ReceivedPacketInfo {
    ReceivedPacketInfo { destination: address.into(), interface: NonZeroU32::new(index) }
}

/// Native header, address, vectors and control storage for one slot.
#[derive(Default)]
pub(crate) struct Room {
    header: WSAMSG,
    address: SOCKADDR_INET,
    vectors: [WSABUF; MAX_IOV],
    control: Control,
    receive_capacity: u32,
    wants_control: bool,
}

impl Room {
    fn vectors(&mut self, bufs: Option<&RawBufs>) {
        self.vectors[0] = WSABUF { len: 0, buf: NonNull::<u8>::dangling().as_ptr() };
        let count = bufs.map_or(1, |bufs| {
            for (vector, buf) in self.vectors.iter_mut().zip(bufs.iter()) {
                *vector = WSABUF { len: buf.len, buf: buf.ptr.as_ptr() };
            }
            bufs.count()
        });
        self.header.lpBuffers = self.vectors.as_mut_ptr();
        self.header.dwBufferCount = u32::try_from(count).unwrap_or(u32::MAX);
    }
}

pub(crate) enum Operation<'a> {
    Send(&'a SendMsg),
    Receive(&'a RecvMsg),
}

impl Operation<'_> {
    /// Check family agreement before Winsock can modify the socket.
    pub(crate) fn check(
        &self,
        socket: BorrowedHandle<'_>,
        domain: SocketDomain,
    ) -> Result<(), Error> {
        let Self::Send(message) = self else { return Ok(()) };
        // Winsock has no per-send transmit time.
        if message.transmit_time.is_some() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let v4 = domain == SocketDomain::Ipv4;
        if message.destination.is_some_and(|address| address.is_ipv4() != v4)
            || message.packet_info.is_some_and(|info| info.source.is_ipv4() != v4)
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        // Probe by attempt: a Winsock without send offload has no such option.
        if let SendSegmentation::Offload(_) = message.segmentation {
            super::socket_option(socket, IPPROTO_UDP, UDP_SEND_MSG_SIZE)
                .map_err(|error| Error::with_os_code(ErrorKind::Unsupported, error.os_code()))?;
        }
        Ok(())
    }

    /// Issue one overlapped message. Immediate success still posts a packet.
    ///
    /// # Safety
    ///
    /// Both slot pointers are idle and valid for writes. The room, entry,
    /// socket and payload are retained through a terminal packet or immediate
    /// failure.
    pub(crate) unsafe fn issue(
        self,
        socket: BorrowedHandle<'_>,
        room: *mut Room,
        entry: *mut OVERLAPPED,
    ) -> Result<(), Error> {
        match self {
            // SAFETY: the caller guarantees that all memory stays live.
            Self::Send(message) => unsafe { send(socket, message, room, entry) },
            // SAFETY: the caller guarantees that all memory stays live.
            Self::Receive(message) => unsafe { receive(socket, message, room, entry) },
        }
    }
}

/// Return the domain of a verified IPv4 or IPv6 UDP socket.
pub(crate) fn udp_domain(socket: BorrowedHandle<'_>) -> Option<SocketDomain> {
    super::ip_socket_domain(socket, SOCK_DGRAM, Some(IPPROTO_UDP))
}

/// Issue one overlapped datagram. An immediate success still posts a packet.
///
/// # Safety
///
/// The slot is idle and valid for writes. Its room, entry, the socket and
/// all payload bytes must live until the packet or an immediate failure.
unsafe fn send(
    socket: BorrowedHandle<'_>,
    message: &SendMsg,
    room: *mut Room,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    // SAFETY: this is the function type for the named provider GUID.
    let extension = unsafe { super::extension::<LPFN_WSASENDMSG>(socket, WSAID_WSASENDMSG) };
    let Some(send) = extension? else { return Err(Error::new(ErrorKind::Unsupported)) };
    // SAFETY: the idle slot is uniquely accessible until the native call.
    let room = unsafe { &mut *room };
    *room = Room::default();
    room.vectors(message.bufs.as_ref());
    let (name, namelen) =
        message.destination.map_or((ptr::null_mut(), 0), |address: SocketAddr| {
            let (raw, len) = super::sockaddr(address);
            room.address = raw;
            ((&raw mut room.address).cast(), len)
        });
    let control = match room.control.send(message).ok_or(Error::new(ErrorKind::Other))? {
        0 => WSABUF::default(),
        len => WSABUF {
            len: u32::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            buf: (&raw mut room.control).cast(),
        },
    };
    room.header.name = name;
    room.header.namelen = namelen;
    room.header.Control = control;
    // SAFETY: the driver retains all pointers and the associated socket
    // until the kernel posts the terminal completion.
    let result = unsafe {
        send(socket.as_raw_handle().addr(), &raw const room.header, 0, ptr::null_mut(), entry, None)
    };
    submitted(result)
}

/// # Safety
///
/// As for [`send`], with the payload writable through the terminal packet.
unsafe fn receive(
    socket: BorrowedHandle<'_>,
    message: &RecvMsg,
    room: *mut Room,
    entry: *mut OVERLAPPED,
) -> Result<(), Error> {
    // SAFETY: this is the function type for the named provider GUID.
    let extension = unsafe { super::extension::<LPFN_WSARECVMSG>(socket, WSAID_WSARECVMSG) };
    let Some(receive) = extension? else { return Err(Error::new(ErrorKind::Unsupported)) };
    // SAFETY: the idle slot is uniquely accessible until the native call.
    let room = unsafe { &mut *room };
    *room = Room::default();
    room.vectors(Some(&message.bufs));
    room.receive_capacity = message.bufs.total_bytes();
    room.wants_control = message.control == ReceiveControl::PacketInfo;
    room.header.name = (&raw mut room.address).cast();
    room.header.namelen = i32::try_from(size_of::<SOCKADDR_INET>()).unwrap_or(i32::MAX);
    room.header.Control = WSABUF {
        len: u32::try_from(CONTROL_SPACE).unwrap_or(u32::MAX),
        buf: room.control.bytes.as_mut_ptr(),
    };
    // SAFETY: the driver retains the receive buffers and associated socket
    // until this entry's terminal completion packet.
    let result = unsafe {
        receive(socket.as_raw_handle().addr(), &raw mut room.header, ptr::null_mut(), entry, None)
    };
    submitted(result)
}

fn submitted(result: i32) -> Result<(), Error> {
    if result == 0 {
        return Ok(());
    }
    // SAFETY: reads Winsock's thread-local error from the preceding call.
    let error = unsafe { WSAGetLastError() };
    if error == WSA_IO_PENDING { Ok(()) } else { Err(Error::from_win32(error.cast_unsigned())) }
}

impl Room {
    /// Decode only memory owned by the slot after the provider has released it.
    pub(crate) fn received(
        &self,
        bytes: u32,
        error: Option<u32>,
    ) -> Result<(u32, ReceivedMessage), Error> {
        let payload_truncated = self.header.dwFlags & MSG_TRUNC != 0;
        let control_truncated = self.header.dwFlags & MSG_CTRUNC != 0;
        if let Some(error) = error
            && !(error == ERROR_MORE_DATA && (payload_truncated || control_truncated))
        {
            return Err(Error::from_win32(error));
        }
        let (decoded, segments, values) =
            self.control.received(self.header.Control.len, control_truncated);
        let control = if self.wants_control { decoded } else { ReceivedControl::NotRequested };
        Ok((
            bytes.min(self.receive_capacity),
            ReceivedMessage {
                source: source(self.address, self.header.namelen),
                payload_truncated,
                control,
                segments,
                timestamp: values.timestamp,
                hop_limit: values.hop_limit,
                traffic_class: values.traffic_class,
                transmit: values.transmit,
            },
        ))
    }
}

/// Decodes a `SOCKADDR_INET` written by `RIOReceiveEx`, where the address
/// family selects the active union member.
pub(crate) fn source_inet(address: SOCKADDR_INET) -> Option<SocketAddr> {
    // SAFETY: the whole room was initialized. The first integer is common
    // to both sockaddr variants.
    let family = unsafe { address.si_family };
    let len = match family {
        AF_INET => i32::try_from(size_of::<SOCKADDR_IN>()).ok()?,
        AF_INET6 => i32::try_from(size_of::<SOCKADDR_IN6>()).ok()?,
        _ => return None,
    };
    source(address, len)
}

fn source(address: SOCKADDR_INET, len: i32) -> Option<SocketAddr> {
    let len = usize::try_from(len).ok()?;
    // SAFETY: the whole room was initialized. The first integer is common
    // to both sockaddr variants.
    let family = unsafe { address.si_family };
    match family {
        AF_INET if len == size_of::<SOCKADDR_IN>() => {
            // SAFETY: family and reported size select the IPv4 member.
            let socket = unsafe { address.Ipv4 };
            // SAFETY: the address union's integer spans all four address bytes.
            let ip = unsafe { socket.sin_addr.S_un.S_addr }.to_ne_bytes();
            Some(SocketAddrV4::new(ip.into(), u16::from_be(socket.sin_port)).into())
        }
        AF_INET6 if len == size_of::<SOCKADDR_IN6>() => {
            // SAFETY: family and reported size select the IPv6 member.
            let socket = unsafe { address.Ipv6 };
            // SAFETY: the address union's byte field spans all 16 address bytes.
            let ip = unsafe { socket.sin6_addr.u.Byte };
            // SAFETY: sin6_scope_id is the integer representation of the scope union.
            let scope = unsafe { socket.Anonymous.sin6_scope_id };
            Some(
                SocketAddrV6::new(
                    ip.into(),
                    u16::from_be(socket.sin6_port),
                    socket.sin6_flowinfo,
                    scope,
                )
                .into(),
            )
        }
        _ => None,
    }
}
