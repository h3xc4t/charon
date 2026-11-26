//! Nonblocking UDP messages. Each syscall borrows its metadata for one call.

use core::net::{IpAddr, SocketAddr};
use core::num::NonZeroU32;
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
use core::ptr::null_mut;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrAny};

use crate::error::{Error, ErrorKind};
use crate::net::{ReceiveControl, ReceivedControl, ReceivedMessage, ReceivedPacketInfo};
use crate::sys::{Ready, RecvMsg};
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
use crate::{net::SendPacketInfo, sys::SendMsg};

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
pub(crate) fn check(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<(), Error> {
    let family = udp_family(fd)?;
    if let Some(address) = message.destination {
        (family == family_of(address.ip())).ok_or(Error::new(ErrorKind::InvalidInput))?;
    }
    if let Some(info) = message.packet_info {
        (family == family_of(info.source)).ok_or(Error::new(ErrorKind::InvalidInput))?;
        #[cfg(target_os = "freebsd")]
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const fn family_of(ip: IpAddr) -> AddressFamily {
    match ip {
        IpAddr::V4(_) => AddressFamily::INET,
        IpAddr::V6(_) => AddressFamily::INET6,
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
    use rustix::net::{SocketType, ipproto, sockopt};

    let family = sockopt::socket_domain(fd)?;
    (matches!(family, AddressFamily::INET | AddressFamily::INET6)
        && sockopt::socket_type(fd)? == SocketType::DGRAM
        && sockopt::socket_protocol(fd)? == Some(ipproto::UDP))
    .ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(family)
}

#[cfg(target_os = "macos")]
pub(crate) fn udp_family(fd: BorrowedFd<'_>) -> Result<AddressFamily, Error> {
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
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[repr(C)]
struct Control {
    alignment: [usize; 0],
    header: libc::cmsghdr,
    padding: [u8; HEADER.saturating_sub(size_of::<libc::cmsghdr>())],
    data: [u8; 24],
}

const IPV4_LEN: u32 = if cfg!(target_os = "freebsd") { 4 } else { 12 };
const IPV4_RECV_KIND: libc::c_int = core::cfg_select! {
    target_os = "freebsd" => libc::IP_RECVDSTADDR,
    _ => libc::IP_PKTINFO,
};
const IPV6_LEN: u32 = 20;

// SAFETY: these libc macros operate on small integer constants only.
const HEADER_LEN: u32 = unsafe { libc::CMSG_LEN(0) };
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const IPV4_CMSG_LEN: u32 = unsafe { libc::CMSG_LEN(IPV4_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const IPV6_CMSG_LEN: u32 = unsafe { libc::CMSG_LEN(IPV6_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const IPV4_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV4_LEN) };
// SAFETY: these libc macros operate on small integer constants only.
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const IPV6_SPACE: u32 = unsafe { libc::CMSG_SPACE(IPV6_LEN) };

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
const _: () = {
    assert!(IPV4_CMSG_LEN < 256 && IPV6_CMSG_LEN < 256);
    assert!(IPV4_SPACE < 256 && IPV6_SPACE < 256);
    assert!(core::mem::offset_of!(Control, header) == 0);
    assert!(core::mem::offset_of!(Control, data) == HEADER);
    assert!(align_of::<Control>() >= CONTROL_ALIGN);
    assert!(size_of::<Control>() >= crate::num::usize_from(IPV6_SPACE));
};

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
impl Control {
    fn new(info: SendPacketInfo) -> (Self, u32) {
        let mut data = [0; 24];
        let index = info.interface.map_or(0, NonZeroU32::get).to_ne_bytes();
        let (level, kind, len, space) = match info.source {
            IpAddr::V4(source) => {
                let kind = core::cfg_select! {
                    target_os = "freebsd" => {{
                        data[..4].copy_from_slice(&source.octets());
                        libc::IP_SENDSRCADDR
                    }}
                    _ => {{
                        // in_pktinfo: ipi_ifindex, ipi_spec_dst, ipi_addr.
                        data[..4].copy_from_slice(&index);
                        data[4..8].copy_from_slice(&source.octets());
                        libc::IP_PKTINFO
                    }}
                };
                (libc::IPPROTO_IP, kind, IPV4_CMSG_LEN, IPV4_SPACE)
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
        (
            Self {
                alignment: [],
                header,
                padding: [0; HEADER.saturating_sub(size_of::<libc::cmsghdr>())],
                data,
            },
            space,
        )
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
fn send_vectors(message: &SendMsg) -> ([libc::iovec; crate::op::MAX_IOV], usize) {
    // Darwin rejects a datagram with no iovecs. One zero-length iovec
    // sends an empty datagram on all supported kernels.
    let empty =
        libc::iovec { iov_base: core::ptr::NonNull::<u8>::dangling().as_ptr().cast(), iov_len: 0 };
    message.bufs.as_ref().map_or(([empty; crate::op::MAX_IOV], 1), |bufs| {
        super::build_iovecs(bufs, None, crate::op::MAX_IOV)
    })
}

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
pub(super) fn send(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<u32, Errno> {
    let (mut vectors, count) = send_vectors(message);
    let address = message.destination.map(SocketAddrAny::from);
    let mut control = message
        .packet_info
        .filter(|info| {
            // An unspecified source requests the socket's ordinary selection.
            !cfg!(target_os = "freebsd") || !info.source.is_ipv4() || !info.source.is_unspecified()
        })
        .map(Control::new);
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

// SAFETY: the CMSG macros below accept small integer constants.
const CONTROL_ALIGN: usize = crate::num::usize_from(unsafe { libc::CMSG_SPACE(1) } - HEADER_LEN);
// SAFETY: the size is the ABI's space for one IPv6 packet-info record.
const CONTROL_BYTES: usize = crate::num::usize_from(unsafe { libc::CMSG_SPACE(IPV6_LEN) });
const HEADER: usize = crate::num::usize_from(HEADER_LEN);
const LENGTH_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_len);
const LEVEL_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_level);
const KIND_OFFSET: usize = core::mem::offset_of!(libc::cmsghdr, cmsg_type);
// SAFETY: cmsghdr contains only integer fields.
const EMPTY_CMSG: libc::cmsghdr = unsafe { core::mem::zeroed() };
const LENGTH_BYTES: usize = size_of_val(&EMPTY_CMSG.cmsg_len);
const _: () = assert!(matches!(LENGTH_BYTES, 4 | 8) && CONTROL_ALIGN.is_power_of_two());

const _: () = {
    assert!(LENGTH_OFFSET + LENGTH_BYTES <= HEADER);
    assert!(LEVEL_OFFSET + size_of::<libc::c_int>() <= HEADER);
    assert!(KIND_OFFSET + size_of::<libc::c_int>() <= HEADER);
    assert!(HEADER >= size_of::<libc::cmsghdr>());
    #[cfg(not(target_os = "freebsd"))]
    assert!(size_of::<libc::in_pktinfo>() == crate::num::usize_from(IPV4_LEN));
    #[cfg(target_os = "freebsd")]
    assert!(size_of::<libc::in_addr>() == crate::num::usize_from(IPV4_LEN));
    assert!(size_of::<libc::in6_pktinfo>() == crate::num::usize_from(IPV6_LEN));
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
    let control_len = if message.control == ReceiveControl::PacketInfo {
        header.msg_control = control.bytes.as_mut_ptr().cast();
        u16::try_from(CONTROL_BYTES).map_err(|_| Errno::INVAL)?
    } else {
        0
    };
    let len = super::retry(|| {
        header.msg_namelen = name_len;
        header.msg_controllen = control_len.into();
        header.msg_flags = 0;
        // SAFETY: The engine owns the writable, disjoint vectors through
        // this call. Name and control point to bounded, aligned stack
        // storage. Admission restricts this call to IP UDP sockets.
        super::counted(unsafe {
            libc::recvmsg(fd.as_raw_fd(), &raw mut header, libc::MSG_DONTWAIT)
        })
    })?;
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    Ok(received(&header, &name, &control, message.control, message.bufs.total_bytes(), len))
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
    let control = match mode {
        ReceiveControl::Ignore => ReceivedControl::NotRequested,
        ReceiveControl::PacketInfo => {
            let reported = u16::try_from(header.msg_controllen).ok().map(usize::from);
            let truncated = header.msg_flags & libc::MSG_CTRUNC != 0;
            reported
                .and_then(|n| control.bytes.get(..n))
                .map_or(ReceivedControl::Malformed, |data| decode_control(data, truncated))
        }
    };
    Ready {
        bytes,
        message: Some(ReceivedMessage {
            source: source(name, header.msg_namelen),
            payload_truncated: header.msg_flags & libc::MSG_TRUNC != 0,
            control,
        }),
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

fn record_size(bytes: &[u8]) -> Option<usize> {
    if LENGTH_BYTES == 4 {
        Some(crate::num::usize_from(u32::from_ne_bytes(field(bytes, LENGTH_OFFSET)?)))
    } else {
        usize::try_from(u64::from_ne_bytes(field(bytes, LENGTH_OFFSET)?)).ok()
    }
}

fn packet_info(level: i32, kind: i32, bytes: &[u8]) -> Result<Option<ReceivedPacketInfo>, ()> {
    let (destination, index) = match (level, kind) {
        (libc::IPPROTO_IP, IPV4_RECV_KIND) => core::cfg_select! {
            target_os = "freebsd" => {{
                let record: [u8; 4] = bytes.try_into().map_err(|_| ())?;
                (IpAddr::from(record), 0)
            }}
            _ => {{
                let record: [u8; 12] = bytes.try_into().map_err(|_| ())?;
                let index = u32::from_ne_bytes(field(&record, 0).ok_or(())?);
                #[cfg(target_os = "linux")]
                i32::try_from(index).map_err(|_| ())?;
                (IpAddr::from(field::<4>(&record, 8).ok_or(())?), index)
            }}
        },
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
            let record: [u8; 20] = bytes.try_into().map_err(|_| ())?;
            let index = u32::from_ne_bytes(field(&record, 16).ok_or(())?);
            (IpAddr::from(field::<16>(&record, 0).ok_or(())?), index)
        }
        _ => return Ok(None),
    };
    Ok(Some(ReceivedPacketInfo { destination, interface: NonZeroU32::new(index) }))
}

fn record(bytes: &[u8]) -> Option<(usize, Option<ReceivedPacketInfo>)> {
    let len = record_size(bytes)?;
    let data = bytes.get(HEADER..len)?;
    let level = i32::from_ne_bytes(field(bytes, LEVEL_OFFSET)?);
    let kind = i32::from_ne_bytes(field(bytes, KIND_OFFSET)?);
    let next = len.checked_next_multiple_of(CONTROL_ALIGN)?;
    Some((next, packet_info(level, kind, data).ok()?))
}

fn decode_control(mut bytes: &[u8], truncated: bool) -> ReceivedControl {
    let mut packet = None;
    while !bytes.is_empty() {
        let Some((next, info)) = record(bytes) else {
            return if truncated {
                ReceivedControl::Truncated(packet)
            } else {
                ReceivedControl::Malformed
            };
        };
        if packet.is_none() {
            packet = info;
        }
        // The kernel may omit padding on the final complete record.
        bytes = bytes.get(next..).unwrap_or_default();
    }
    if truncated { ReceivedControl::Truncated(packet) } else { ReceivedControl::Complete(packet) }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any accepted control record stays within the reported bytes and
    /// advances the cursor, including when the last padding is omitted.
    #[kani::proof]
    fn control_record_progress_and_bounds() {
        let bytes: [u8; CONTROL_BYTES] = kani::any();
        let used: usize = kani::any();
        kani::assume(used <= CONTROL_BYTES);
        let input = &bytes[..used];
        if let Some((next, _)) = record(input) {
            let declared = record_size(input).expect("accepted record has a length");
            assert!((HEADER..=used).contains(&declared));
            assert!(next >= declared);
            assert!(next.is_multiple_of(CONTROL_ALIGN));
            assert!(next.saturating_sub(declared) < CONTROL_ALIGN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_header(bytes: &mut [u8], len: u32, level: i32, kind: i32) {
        let field = &mut bytes[LENGTH_OFFSET..LENGTH_OFFSET + LENGTH_BYTES];
        if LENGTH_BYTES == 4 {
            field.copy_from_slice(&len.to_ne_bytes());
        } else {
            field.copy_from_slice(&u64::from(len).to_ne_bytes());
        }
        bytes[LEVEL_OFFSET..LEVEL_OFFSET + 4].copy_from_slice(&level.to_ne_bytes());
        bytes[KIND_OFFSET..KIND_OFFSET + 4].copy_from_slice(&kind.to_ne_bytes());
    }

    #[test]
    fn only_complete_packet_info_is_published() {
        let mut storage = [0_u8; CONTROL_BYTES];
        let full_len = HEADER + crate::num::usize_from(IPV4_LEN);
        let full_len_u32 = u32::try_from(full_len).expect("record length");
        set_header(&mut storage, full_len_u32, libc::IPPROTO_IP, IPV4_RECV_KIND);
        if !cfg!(target_os = "freebsd") {
            storage[HEADER..HEADER + 4].copy_from_slice(&1_u32.to_ne_bytes());
        }
        storage[full_len - 4..full_len].copy_from_slice(&[127, 0, 0, 1]);
        let info = ReceivedPacketInfo {
            destination: IpAddr::from([127, 0, 0, 1]),
            interface: if cfg!(target_os = "freebsd") { None } else { NonZeroU32::new(1) },
        };
        assert_eq!(
            decode_control(&storage[..full_len], false),
            ReceivedControl::Complete(Some(info))
        );
        assert_eq!(
            decode_control(&storage[..full_len], true),
            ReceivedControl::Truncated(Some(info))
        );

        let short_len = HEADER + 1;
        // Darwin can retain the original length even with a short record.
        assert_eq!(decode_control(&storage[..short_len], true), ReceivedControl::Truncated(None));
        assert_eq!(decode_control(&storage[..short_len], false), ReceivedControl::Malformed);
        // Linux can shorten cmsg_len to fit the supplied storage.
        set_header(
            &mut storage,
            u32::try_from(short_len).expect("short length"),
            libc::IPPROTO_IP,
            IPV4_RECV_KIND,
        );
        assert_eq!(decode_control(&storage[..short_len], true), ReceivedControl::Truncated(None));
        assert_eq!(decode_control(&storage[..short_len], false), ReceivedControl::Malformed);
        // An unknown, well-formed record is skipped.
        set_header(&mut storage, full_len_u32, i32::MAX, i32::MAX);
        assert_eq!(decode_control(&storage[..full_len], false), ReceivedControl::Complete(None));
    }
}

/// Native message records that the ring owns until it observes the CQE.
#[cfg(target_os = "linux")]
pub(crate) mod ring {
    use core::cell::{Cell, UnsafeCell};
    use core::fmt;
    use core::ptr::NonNull;

    use super::{
        CONTROL_BYTES, Control, ControlBuffer, Errno, IPV4_SPACE, Ready, ReceiveControl, RecvMsg,
        SendMsg, SocketAddrAny, received,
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
            if let Some((control, space)) = send.packet_info.map(Control::new) {
                // SAFETY: The control record and padding are initialized
                // for space bytes, which fit the aligned slot buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (&raw const control).cast::<u8>(),
                        self.control.get().cast(),
                        crate::num::usize_from(space),
                    );
                }
                header.msg_control = self.control.get().cast();
                header.msg_controllen = u16::try_from(space).map_err(|_| Errno::INVAL)?.into();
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
            if recv.control == ReceiveControl::PacketInfo {
                // SAFETY: the reserved slot's buffer is unreachable to the kernel.
                unsafe {
                    self.control
                        .get()
                        .write(ControlBuffer { alignment: [], bytes: [0; CONTROL_BYTES] });
                }
                header.msg_control = self.control.get().cast();
                header.msg_controllen =
                    u16::try_from(CONTROL_BYTES).map_err(|_| Errno::INVAL)?.into();
            }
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
