//! Winsock datagrams submitted through an I/O completion port.

use core::mem::{align_of, offset_of, size_of};
use core::net::{IpAddr, SocketAddr};
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Win32::Networking::WinSock::{
    CMSGHDR, IN_PKTINFO, IN6_PKTINFO, IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP,
    IPV6_PKTINFO, LPFN_WSASENDMSG, SOCK_DGRAM, SOCKADDR_INET, WSA_IO_PENDING, WSABUF,
    WSAGetLastError, WSAID_WSASENDMSG, WSAMSG,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::error::{Error, ErrorKind};
use crate::net::SendPacketInfo;
use crate::op::{MAX_IOV, SocketDomain};
use crate::sys::SendMsg;

const HEADER: usize = size_of::<CMSGHDR>();
const ALIGN: usize = align_of::<usize>();
const V4_LEN: usize = HEADER + size_of::<IN_PKTINFO>();
const V6_LEN: usize = HEADER + size_of::<IN6_PKTINFO>();
const V4_SPACE: usize = V4_LEN.next_multiple_of(ALIGN);
const V6_SPACE: usize = V6_LEN.next_multiple_of(ALIGN);
const CONTROL_BYTES: usize = V6_SPACE - HEADER;

#[repr(C)]
#[derive(Default)]
struct Control {
    header: CMSGHDR,
    data: [u8; CONTROL_BYTES],
}

const _: () = {
    assert!(offset_of!(Control, data) == HEADER);
    assert!(HEADER.is_multiple_of(ALIGN));
    assert!(size_of::<IN_PKTINFO>() == 8 && size_of::<IN6_PKTINFO>() == 20);
};

impl Control {
    fn packet_info(&mut self, info: SendPacketInfo) -> u32 {
        let index = info.interface.map_or(0, NonZeroU32::get).to_ne_bytes();
        let (level, kind, len, space) = match info.source {
            IpAddr::V4(source) => {
                self.data[..4].copy_from_slice(&source.octets());
                self.data[4..8].copy_from_slice(&index);
                (IPPROTO_IP, IP_PKTINFO, V4_LEN, V4_SPACE)
            }
            IpAddr::V6(source) => {
                self.data[..16].copy_from_slice(&source.octets());
                self.data[16..20].copy_from_slice(&index);
                (IPPROTO_IPV6, IPV6_PKTINFO, V6_LEN, V6_SPACE)
            }
        };
        self.header = CMSGHDR { cmsg_len: len, cmsg_level: level, cmsg_type: kind };
        u32::try_from(space).unwrap_or(u32::MAX)
    }
}

/// Native header, address, vectors and control storage for one slot.
#[derive(Default)]
pub(crate) struct Room {
    header: WSAMSG,
    address: SOCKADDR_INET,
    vectors: [WSABUF; MAX_IOV],
    control: Control,
}

/// Return the domain of a verified IPv4 or IPv6 UDP socket.
pub(crate) fn udp_domain(socket: BorrowedHandle<'_>) -> Option<SocketDomain> {
    super::ip_socket_domain(socket, SOCK_DGRAM, Some(IPPROTO_UDP))
}

/// Refuse a different address family before handing the socket to Winsock.
pub(crate) fn check_send(domain: SocketDomain, message: &SendMsg) -> Result<(), Error> {
    let v4 = domain == SocketDomain::Ipv4;
    if message.destination.is_some_and(|address| address.is_ipv4() != v4)
        || message.packet_info.is_some_and(|info| info.source.is_ipv4() != v4)
    {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// Issue one overlapped datagram. An immediate success still posts a packet.
///
/// # Safety
///
/// The slot is idle and valid for writes. Its room, entry, the socket and
/// all payload bytes must live until the packet or an immediate failure.
pub(crate) unsafe fn send(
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
    let empty = WSABUF { len: 0, buf: NonNull::<u8>::dangling().as_ptr() };
    room.vectors[0] = empty;
    let count = message.bufs.map_or(1, |bufs| {
        for (vector, buf) in room.vectors.iter_mut().zip(bufs.iter()) {
            *vector = WSABUF { len: buf.len, buf: buf.ptr.as_ptr() };
        }
        bufs.count()
    });
    let (name, namelen) =
        message.destination.map_or((ptr::null_mut(), 0), |address: SocketAddr| {
            let (raw, len) = super::sockaddr(address);
            room.address = raw;
            ((&raw mut room.address).cast(), len)
        });
    let control = message.packet_info.map_or_else(WSABUF::default, |info| WSABUF {
        len: room.control.packet_info(info),
        buf: (&raw mut room.control).cast(),
    });
    room.header = WSAMSG {
        name,
        namelen,
        lpBuffers: room.vectors.as_mut_ptr(),
        dwBufferCount: u32::try_from(count).unwrap_or(u32::MAX),
        Control: control,
        dwFlags: 0,
    };
    // SAFETY: the driver retains all pointers and the associated socket
    // until the kernel posts the terminal completion.
    let result = unsafe {
        send(socket.as_raw_handle().addr(), &raw const room.header, 0, ptr::null_mut(), entry, None)
    };
    if result == 0 {
        return Ok(());
    }
    // SAFETY: reads Winsock's thread-local error from the preceding call.
    let error = unsafe { WSAGetLastError() };
    if error == WSA_IO_PENDING { Ok(()) } else { Err(Error::from_win32(error.cast_unsigned())) }
}
