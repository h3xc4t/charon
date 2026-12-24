//! Linux packet sockets. rustix lacks `PACKET_AUXDATA` and socket filters.
#![allow(unsafe_code, reason = "Linux packet socket options and ancillary ABI")]

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::net::{self, AddressFamily, SendFlags, SocketFlags, SocketType};

use super::EthernetLink;
use super::ethernet::invalid;
use crate::error::{Error, ErrorKind};
use crate::net::{InterfaceIndex, PacketAddress, PacketProtocol};

#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    info: libc::tpacket_auxdata,
}

/// `CMSG_LEN` of the record, without the padding after it.
const RECORD: u16 = if size_of::<usize>() == 8 { 36 } else { 32 };
/// `CMSG_SPACE` of the record.
const SPACE: u16 = if size_of::<usize>() == 8 { 40 } else { 32 };
const _: () = {
    let record = size_of::<libc::cmsghdr>().strict_add(size_of::<libc::tpacket_auxdata>());
    assert!(record == crate::num::usize_from_u16(RECORD));
    assert!(size_of::<Control>() == crate::num::usize_from_u16(SPACE));
    assert!(size_of::<libc::tpacket_auxdata>() == 20);
    assert!(core::mem::offset_of!(Control, info) == size_of::<libc::cmsghdr>());
};

/// A Linux `AF_PACKET` socket for one [`EthernetLink`]. Use with
/// [`super::LocalMode::Record`].
///
/// The kernel drops frames of other stations and protocols before they take up
/// queue space.
#[derive(Debug)]
pub struct PacketSocket {
    socket: OwnedFd,
    link: EthernetLink,
}

/// Use only for readiness.
impl AsFd for PacketSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl PacketSocket {
    /// Open a nonblocking socket on the named interface. Needs `CAP_NET_RAW`.
    ///
    /// The interface must accept frames for the link's local address: its own,
    /// or any if it is promiscuous. This changes nothing about the interface.
    ///
    /// # Errors
    /// `Unsupported` if the interface does not carry Ethernet frames, such as
    /// loopback and monitor interfaces. Otherwise the OS error: `ENODEV` for
    /// an unknown name, `EPERM` without the privilege.
    pub fn open(interface: &str, link: EthernetLink) -> Result<Self, Error> {
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        // Without a protocol, nothing is queued before the filter is in place.
        let socket = net::socket_with(AddressFamily::PACKET, SocketType::RAW, flags, None)?;
        let index = net::netdevice::name_to_index(&socket, interface)?;
        let index = InterfaceIndex::new(index.cast_signed()).ok_or_else(invalid)?;
        set(&socket, libc::SOL_PACKET, libc::PACKET_AUXDATA, &1_i32)?;
        attach(&socket, link)?;
        // A socket for the one protocol would not see which VLAN a frame came
        // from: the kernel clears the tag first.
        net::bind(&socket, &PacketAddress::new(Some(index), PacketProtocol::All))?;
        check_ethernet(socket.as_fd())?;
        Ok(Self { socket, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Nothing was sent. `WouldBlock` means the socket's send buffer is full:
    /// wait for writable readiness. `ENOBUFS` means the interface's queue is
    /// full: retry on a timer. `ENETDOWN` lasts while the interface is down.
    /// `ENXIO` means it is gone: drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        // Packet sockets queue a frame whole.
        net::send(&self.socket, frame.as_bytes(), SendFlags::DONTWAIT)?;
        Ok(())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. Other errors, including `WouldBlock`, preserve the OS code.
    /// `ENETDOWN` is reported once when the interface goes down.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        // SAFETY: both hold only integers. A zero header matches no record.
        let mut control: Control = unsafe { core::mem::zeroed() };
        // SAFETY: zero represents null pointers and zero lengths for the unused fields.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = (&raw mut control).cast();
        msg.msg_controllen = SPACE.into();
        // SAFETY: iov spans the writable buffer and control its own record, whose
        // integers are valid for any bytes. Both outlive the call.
        let len =
            unsafe { libc::recvmsg(self.socket.as_raw_fd(), &raw mut msg, libc::MSG_DONTWAIT) };
        let Ok(len) = usize::try_from(len) else {
            return Err(std::io::Error::last_os_error().into());
        };
        let info = control.info;
        let tagged = info.tp_status & libc::TP_STATUS_VLAN_VALID != 0;
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || control.header.cmsg_level != libc::SOL_PACKET
            || control.header.cmsg_type != libc::PACKET_AUXDATA
            || control.header.cmsg_len != RECORD.into()
            || (tagged && i32::from(info.tp_vlan_tpid) != libc::ETH_P_8021Q)
        {
            return Err(invalid());
        }
        let frame = buffer.get(..len).ok_or_else(invalid)?;
        self.link.decode_with(tagged.then_some(info.tp_vlan_tci), frame)
    }
}

/// Drop frames of other stations and protocols before they are queued.
pub(super) fn attach(socket: &OwnedFd, link: EthernetLink) -> Result<(), Error> {
    let mut filter = link.filter();
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(|_| invalid())?,
        filter: filter.as_mut_ptr().cast(),
    };
    set(socket, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program)
}

/// Refuse an interface without Ethernet frames.
pub(super) fn check_ethernet(socket: BorrowedFd<'_>) -> Result<(), Error> {
    if hardware(socket)? == libc::ARPHRD_ETHER {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::Unsupported))
    }
}

/// Set an option whose value has the layout that `level` and `name` require.
fn set<T>(socket: &OwnedFd, level: i32, name: i32, value: &T) -> Result<(), Error> {
    let len = libc::socklen_t::try_from(size_of::<T>()).map_err(|_| invalid())?;
    // SAFETY: the kernel reads `len` bytes of the live value, and the live
    // filter it points to, before it returns.
    let result = unsafe {
        libc::setsockopt(socket.as_raw_fd(), level, name, core::ptr::from_ref(value).cast(), len)
    };
    if result < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

/// The hardware type (`ARPHRD_*`) of the interface a socket is bound to.
fn hardware(socket: BorrowedFd<'_>) -> Result<u16, Error> {
    // SAFETY: sockaddr_ll holds only integers.
    let mut name: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::sockaddr_ll>()).map_err(|_| invalid())?;
    // SAFETY: the kernel writes at most `len` bytes to the live address.
    let result =
        unsafe { libc::getsockname(socket.as_raw_fd(), (&raw mut name).cast(), &raw mut len) };
    if result < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(name.sll_hatype) }
}
