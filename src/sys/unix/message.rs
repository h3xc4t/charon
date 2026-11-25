//! Nonblocking UDP sendmsg. The syscall borrows its metadata for one call.

use core::net::IpAddr;
use core::ptr::null_mut;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrAny};

use crate::error::{Error, ErrorKind};
use crate::net::SendPacketInfo;
use crate::sys::SendMsg;

pub(super) fn check(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<(), Error> {
    let family = udp_family(fd)?;
    if let Some(address) = message.destination {
        (family == family_of(address.ip())).ok_or(Error::new(ErrorKind::InvalidInput))?;
    }
    if let Some(info) = message.packet_info {
        (family == family_of(info.source)).ok_or(Error::new(ErrorKind::InvalidInput))?;
        #[cfg(target_os = "linux")]
        if info.source.is_ipv4()
            && let Some(index) = info.interface
        {
            i32::try_from(index.get()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        }
    }
    Ok(())
}

const fn family_of(ip: IpAddr) -> AddressFamily {
    match ip {
        IpAddr::V4(_) => AddressFamily::INET,
        IpAddr::V6(_) => AddressFamily::INET6,
    }
}

#[cfg(target_os = "linux")]
fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
    use rustix::net::{SocketType, ipproto, sockopt};

    let family = sockopt::socket_domain(fd)?;
    (matches!(family, AddressFamily::INET | AddressFamily::INET6)
        && sockopt::socket_type(fd)? == SocketType::DGRAM
        && sockopt::socket_protocol(fd)? == Some(ipproto::UDP))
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

/// The largest packet-info record is 20 bytes. Reserve four more so that
/// the space the kernel can read, including ABI padding, is initialized.
#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    data: [u8; 24],
}

const IPV4_LEN: u32 = 12;
const IPV6_LEN: u32 = 20;

// SAFETY: these libc macros operate on small integer constants only.
const HEADER_LEN: u32 = unsafe { libc::CMSG_LEN(0) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV4_CMSG_LEN: u32 = unsafe { libc::CMSG_LEN(IPV4_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV6_CMSG_LEN: u32 = unsafe { libc::CMSG_LEN(IPV6_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV4_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV4_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
const IPV6_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV6_LEN) };

const _: () = {
    assert!(IPV4_CMSG_LEN < 256 && IPV6_CMSG_LEN < 256);
    assert!(IPV4_SPACE < 256 && IPV6_SPACE < 256);
    assert!(core::mem::offset_of!(Control, data) == crate::num::usize_from(HEADER_LEN));
    assert!(size_of::<Control>() >= crate::num::usize_from(IPV6_SPACE));
    assert!(size_of::<libc::in_pktinfo>() == crate::num::usize_from(IPV4_LEN));
    assert!(size_of::<libc::in6_pktinfo>() == crate::num::usize_from(IPV6_LEN));
};

impl Control {
    fn new(info: SendPacketInfo) -> (Self, u32) {
        let mut data = [0; 24];
        let index = info.interface.map_or(0, core::num::NonZeroU32::get).to_ne_bytes();
        let (level, kind, len, space) = match info.source {
            IpAddr::V4(source) => {
                // in_pktinfo: ipi_ifindex, then ipi_spec_dst, then ipi_addr.
                data[..4].copy_from_slice(&index);
                data[4..8].copy_from_slice(&source.octets());
                (libc::IPPROTO_IP, libc::IP_PKTINFO, IPV4_CMSG_LEN, IPV4_SPACE)
            }
            IpAddr::V6(source) => {
                data[..16].copy_from_slice(&source.octets());
                data[16..20].copy_from_slice(&index);
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, IPV6_CMSG_LEN, IPV6_SPACE)
            }
        };
        // SAFETY: cmsghdr contains only integer fields, including ABI padding.
        let mut header: libc::cmsghdr = unsafe { core::mem::zeroed() };
        header.cmsg_len = u16::try_from(len).unwrap_or_default().into();
        header.cmsg_level = level;
        header.cmsg_type = kind;
        (Self { header, data }, space)
    }
}

pub(super) fn send(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<u32, Errno> {
    // Darwin rejects a datagram with no iovecs. One zero-length iovec
    // sends an empty datagram on both kernels.
    let empty =
        libc::iovec { iov_base: core::ptr::NonNull::<u8>::dangling().as_ptr().cast(), iov_len: 0 };
    let (mut vectors, count) =
        message.bufs.as_ref().map_or(([empty; crate::op::MAX_IOV], 1), |bufs| {
            super::build_iovecs(bufs, None, crate::op::MAX_IOV)
        });
    let address = message.destination.map(SocketAddrAny::from);
    let mut control = message.packet_info.map(Control::new);
    let (name, name_len) = address.as_ref().map_or((null_mut(), 0), |address| {
        (address.as_ptr().cast_mut().cast(), address.addr_len())
    });
    let (control_ptr, control_len) = control
        .as_mut()
        .map_or((null_mut(), 0), |(control, space)| (core::ptr::from_mut(control).cast(), *space));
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
