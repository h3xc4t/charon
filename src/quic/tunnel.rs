//! TUN and TAP devices: the userspace end of a virtual interface.
#![allow(unsafe_code, reason = "tunnel device control requests")]

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::{read, write};

#[cfg(not(target_os = "macos"))]
use super::EthernetLink;
use super::RawIp;
use super::ethernet::invalid;
use super::inet::IpPacket;
use crate::error::Error;

/// Bytes before each IP packet: its address family, except on Linux.
const HEAD: usize = if cfg!(target_os = "linux") { 0 } else { 4 };

/// The userspace end of a virtual IP interface (TUN), for one [`RawIp`]
/// route. Use with [`super::LocalMode::Record`].
///
/// What this end sends arrives at the host as if from the network behind the
/// interface. The host routes the peer's packets to it. This end's address
/// belongs to that network, not to the interface.
#[derive(Debug)]
pub struct Tunnel {
    device: OwnedFd,
    route: RawIp,
}

/// Use only for readiness.
impl AsFd for Tunnel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

impl Tunnel {
    /// Smallest buffer [`Self::recv`] takes.
    pub const BUFFER_LEN: usize = 4 + IpPacket::LIMIT;

    /// Attach to the named interface, such as `tun0`, or `utun7` on macOS.
    ///
    /// Linux and macOS create a missing one, which ends with this value. The
    /// interface needs an MTU of [`IpPacket::LIMIT`], an address and routes. Set
    /// them after this, because FreeBSD removes the addresses when a device closes.
    /// Linux can lose the first packets after this.
    ///
    /// # Errors
    /// `InvalidInput` for a name of another form. Otherwise the OS error: `EBUSY`
    /// if the interface has a user, `EPERM` or `EACCES` without the privilege.
    pub fn open(interface: &str, route: RawIp) -> Result<Self, Error> {
        Ok(Self { device: attach(interface, Layer::Ip)?, route })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn route(&self) -> RawIp {
        self.route
    }

    /// Hand one packet to the host without waiting. Advance the carrier only on
    /// success.
    ///
    /// # Errors
    /// Nothing was sent. `EIO` on Linux and `EHOSTDOWN` on the BSDs last while the
    /// interface is down. `EBADFD` on Linux means it is gone: drop the path. Retry
    /// `WouldBlock` and `ENOBUFS` on a timer.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let packet = self.route.encode(packet)?;
        let mut bytes = [0; Self::BUFFER_LEN];
        let (head, body) = bytes.split_at_mut(HEAD);
        if let Some(head) = head.first_chunk_mut() {
            let family = if packet.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
            *head = family.to_be_bytes();
        }
        let packet = packet.as_bytes();
        body.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
        let bytes = bytes.get(..HEAD.strict_add(packet.len())).ok_or_else(invalid)?;
        // The device takes a packet whole.
        write(&self.device, bytes)?;
        Ok(())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// The host also sends its own traffic for the interface, such as router
    /// solicitations.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`Self::BUFFER_LEN`], or an IP packet
    /// that [`RawIp::decode`] refuses. A refused packet is gone: read on. Other
    /// errors, including `WouldBlock`, preserve the OS code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        // A longer packet is cut short. Its header then names more than there is.
        let buffer = buffer.get_mut(..Self::BUFFER_LEN).ok_or_else(invalid)?;
        let len = read(&self.device, &mut *buffer)?;
        self.route.decode(buffer.get(HEAD..len).ok_or_else(invalid)?)
    }
}

/// The userspace end of a virtual Ethernet interface (TAP), for one
/// [`EthernetLink`]. Use with [`super::LocalMode::Record`].
///
/// This end is a station on a cable to the interface. It has its own hardware
/// address, which the caller picks. The peer is the interface itself or a
/// station behind a bridge.
#[cfg(not(target_os = "macos"))]
#[derive(Debug)]
pub struct Tap {
    device: OwnedFd,
    link: EthernetLink,
}

/// Use only for readiness.
#[cfg(not(target_os = "macos"))]
impl AsFd for Tap {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

#[cfg(not(target_os = "macos"))]
impl Tap {
    /// Attach to the named interface, such as `tap0`.
    ///
    /// Linux creates a missing one, which ends with this value. Bring the interface
    /// up after this, because FreeBSD takes it down when a device closes.
    ///
    /// # Errors
    /// As [`Tunnel::open`].
    pub fn open(interface: &str, link: EthernetLink) -> Result<Self, Error> {
        Ok(Self { device: attach(interface, Layer::Ethernet)?, link })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Hand one frame to the interface without waiting. Advance the carrier only
    /// on success.
    ///
    /// # Errors
    /// As [`Tunnel::send`].
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        // The device takes a frame whole.
        write(&self.device, frame.as_bytes())?;
        Ok(())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer of [`EthernetLink::FRAME_LIMIT`] bytes or fewer,
    /// or a frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. Other errors, including `WouldBlock`, preserve the OS code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        // One byte more than the largest frame shows that one was cut short.
        let buffer = buffer.get_mut(..=EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        let len = read(&self.device, &mut *buffer)?;
        self.link.decode(buffer.get(..len).ok_or_else(invalid)?)
    }
}

/// What a virtual interface carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layer {
    Ip,
    #[cfg(not(target_os = "macos"))]
    Ethernet,
}

/// Attach without packet information headers.
#[cfg(target_os = "linux")]
fn attach(interface: &str, layer: Layer) -> Result<OwnedFd, Error> {
    use rustix::fs::{Mode, OFlags};
    use rustix::ioctl::{Setter, ioctl, opcode};

    /// `struct ifreq` with the name and flags set.
    #[repr(C)]
    struct Request {
        name: [u8; libc::IFNAMSIZ],
        flags: i16,
        rest: [u8; size_of::<libc::ifreq>() - libc::IFNAMSIZ - 2],
    }
    const _: () = assert!(size_of::<Request>() == size_of::<libc::ifreq>());
    /// `TUNSETIFF`, whose number names an `int`.
    const ATTACH: rustix::ioctl::Opcode = opcode::write::<i32>(b'T', 202);

    let mut name = [0; libc::IFNAMSIZ];
    let bytes = interface.as_bytes();
    // `%d` would let the kernel pick another name.
    if bytes.is_empty() || bytes.len() >= name.len() || bytes.iter().any(|b| b"\0%".contains(b)) {
        return Err(invalid());
    }
    name.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
    let mode = if layer == Layer::Ip { libc::IFF_TUN } else { libc::IFF_TAP };
    let flags = i16::try_from(mode | libc::IFF_NO_PI).map_err(|_| invalid())?;
    let device = rustix::fs::open(
        "/dev/net/tun",
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let request = Request { name, flags, rest: [0; _] };
    // SAFETY: TUNSETIFF takes a `struct ifreq`, although its number says `int`.
    let request = unsafe { Setter::<ATTACH, Request>::new(request) };
    // SAFETY: the kernel reads and writes one live `struct ifreq`.
    unsafe { ioctl(&device, request) }?;
    Ok(device)
}

/// Open the interface's device, with address families before IP packets.
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
fn attach(interface: &str, layer: Layer) -> Result<OwnedFd, Error> {
    use rustix::fs::{Mode, OFlags};

    let kind = if layer == Layer::Ip { "tun" } else { "tap" };
    let unit = interface.strip_prefix(kind).ok_or_else(invalid)?;
    if unit.is_empty() || unit.len() > 5 || !unit.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err(invalid());
    }
    let mut path = [0; 16];
    let (directory, name) = path.split_at_mut(5);
    directory.copy_from_slice(b"/dev/");
    name.get_mut(..interface.len()).ok_or_else(invalid)?.copy_from_slice(interface.as_bytes());
    let path = core::ffi::CStr::from_bytes_until_nul(&path).map_err(|_| invalid())?;
    let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let device = rustix::fs::open(path, flags, Mode::empty())?;
    // NetBSD ignores the open flag.
    #[cfg(target_os = "netbsd")]
    rustix::io::ioctl_fionbio(&device, true)?;
    // OpenBSD always has them.
    #[cfg(not(target_os = "openbsd"))]
    if layer == Layer::Ip {
        use rustix::ioctl::{Setter, ioctl, opcode};

        /// `TUNSIFHEAD`.
        const FAMILIES: rustix::ioctl::Opcode =
            opcode::write::<i32>(b't', if cfg!(target_os = "netbsd") { 66 } else { 96 });
        // SAFETY: TUNSIFHEAD takes an `int`.
        let request = unsafe { Setter::<FAMILIES, i32>::new(1) };
        // SAFETY: the kernel copies the argument before it returns.
        unsafe { ioctl(&device, request) }?;
    }
    Ok(device)
}

/// Create the interface through its kernel control.
#[cfg(target_os = "macos")]
fn attach(interface: &str, _: Layer) -> Result<OwnedFd, Error> {
    use crate::net::{SystemAddress, system::control_id};
    use rustix::net::{self, AddressFamily, SocketType};

    // `SYSPROTO_CONTROL`.
    const CONTROL: Option<net::Protocol> = match core::num::NonZeroU32::new(2) {
        Some(protocol) => Some(net::Protocol::from_raw(protocol)),
        None => None,
    };
    let unit = interface.strip_prefix("utun").filter(|unit| !unit.starts_with('+'));
    let unit: u32 = unit.and_then(|unit| unit.parse().ok()).ok_or_else(invalid)?;
    let socket = net::socket(AddressFamily::SYSTEM, SocketType::DGRAM, CONTROL)?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    rustix::io::ioctl_fionbio(&socket, true)?;
    let id = control_id(socket.as_fd(), b"com.apple.net.utun_control")?;
    // Unit 0 would let the kernel pick a name.
    let unit = unit.checked_add(1).ok_or_else(invalid)?;
    net::connect(&socket, &SystemAddress::control(id, unit)?)?;
    Ok(socket)
}
