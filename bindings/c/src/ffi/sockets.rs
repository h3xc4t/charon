//! The functions for sockets.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::net::Shutdown;
use std::path::Path;

use charon::error::ErrorKind;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use charon::net::VsockAddress;
use charon::net::{SocketName, UnixAddress};
use charon::op::{PollInterest, SocketDomain, SocketType};
use charon::options::{ReuseMode, SocketFlags, SocketSetup};

use super::{bytes, charon_engine, charon_error, copy, guarded, host, invalid, submit};
use crate::fallible;
use crate::host::{FileId, HostError, Operation, SocketOperation};

/// A Unix-domain socket without a name.
pub const CHARON_ADDRESS_UNNAMED: u32 = 0;
/// An IPv4 address and port.
pub const CHARON_ADDRESS_IPV4: u32 = 1;
/// An IPv6 address and port.
pub const CHARON_ADDRESS_IPV6: u32 = 2;
/// The path of a Unix-domain socket.
pub const CHARON_ADDRESS_UNIX: u32 = 3;
/// An abstract name of a Unix-domain socket, on Linux.
pub const CHARON_ADDRESS_UNIX_ABSTRACT: u32 = 4;
/// A VM socket, on Linux and macOS.
pub const CHARON_ADDRESS_VSOCK: u32 = 5;

/// A byte stream: TCP for IP addresses.
pub const CHARON_SOCKET_STREAM: u32 = 1;
/// Datagrams: UDP for IP addresses.
pub const CHARON_SOCKET_DATAGRAM: u32 = 2;
/// Packets in sequence.
pub const CHARON_SOCKET_SEQUENCED: u32 = 3;

/// Send small amounts at once (TCP_NODELAY).
pub const CHARON_SOCKET_NO_DELAY: u32 = 1;
/// Probe idle connections.
pub const CHARON_SOCKET_KEEP_ALIVE: u32 = 2;
/// Allow broadcasts.
pub const CHARON_SOCKET_BROADCAST: u32 = 4;
/// Allow binding to an address that old connections still use.
pub const CHARON_SOCKET_REUSE_ADDRESS: u32 = 8;
/// Let several sockets listen on one port. Not with CHARON_SOCKET_REUSE_ADDRESS.
pub const CHARON_SOCKET_SHARE_PORT: u32 = 16;
/// Take IPv6 only.
pub const CHARON_SOCKET_IPV6_ONLY: u32 = 32;
/// Take IPv4 on an IPv6 socket too. Not with CHARON_SOCKET_IPV6_ONLY.
pub const CHARON_SOCKET_DUAL_STACK: u32 = 64;

/// End receiving.
pub const CHARON_SHUTDOWN_RECEIVE: u32 = 1;
/// End sending.
pub const CHARON_SHUTDOWN_SEND: u32 = 2;
/// End both.
pub const CHARON_SHUTDOWN_BOTH: u32 = 3;

/// Reading would not wait.
pub const CHARON_READY_READ: u32 = 1;
/// There is priority data.
pub const CHARON_READY_PRIORITY: u32 = 2;
/// Writing would not wait.
pub const CHARON_READY_WRITE: u32 = 4;
/// There is an error. Only in results.
pub const CHARON_READY_ERROR: u32 = 8;
/// The other end hung up. Only in results.
pub const CHARON_READY_HANG_UP: u32 = 16;

/// The address of a socket. Set what the family does not use to 0.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct charon_address {
    /// One of CHARON_ADDRESS_*.
    pub family: u32,
    /// The port, in the byte order of the machine.
    pub port: u32,
    /// The scope of an IPv6 address, or the context identifier (CID) of a VM socket.
    pub number: u32,
    /// The flow information of an IPv6 address.
    pub flow: u32,
    /// Number of bytes of a path or a name.
    pub len: u32,
    /// 4 bytes of IPv4 or 16 of IPv6 as they are on the network, or a path or a name.
    pub bytes: [u8; 108],
}

const EMPTY: charon_address =
    charon_address { family: 0, port: 0, number: 0, flow: 0, len: 0, bytes: [0; 108] };

impl TryFrom<&charon_address> for SocketName {
    type Error = HostError;

    fn try_from(address: &charon_address) -> Result<Self, HostError> {
        let port = || u16::try_from(address.port).map_err(|_| invalid());
        let name = || {
            let len = usize::try_from(address.len).ok();
            len.and_then(|len| address.bytes.get(..len)).ok_or_else(invalid)
        };
        Ok(match address.family {
            CHARON_ADDRESS_IPV4 => {
                let [a, b, c, d, ..] = address.bytes;
                Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port()?))
            }
            CHARON_ADDRESS_IPV6 => {
                let (ip, _) = address.bytes.split_first_chunk::<16>().ok_or_else(invalid)?;
                let ip = Ipv6Addr::from(*ip);
                Self::Ip(SocketAddrV6::new(ip, port()?, address.flow, address.number).into())
            }
            CHARON_ADDRESS_UNIX => {
                #[cfg(unix)]
                let path = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name()?);
                #[cfg(not(unix))]
                let path = core::str::from_utf8(name()?).map_err(|_| invalid())?;
                Self::Unix(UnixAddress::path(Path::new(path))?)
            }
            #[cfg(target_os = "linux")]
            CHARON_ADDRESS_UNIX_ABSTRACT => Self::Unix(UnixAddress::abstract_name(name()?)?),
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            CHARON_ADDRESS_VSOCK => Self::Vsock(VsockAddress::new(address.number, address.port)),
            #[cfg(not(target_os = "linux"))]
            CHARON_ADDRESS_UNIX_ABSTRACT => return Err(ErrorKind::Unsupported.into()),
            #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
            CHARON_ADDRESS_VSOCK => return Err(ErrorKind::Unsupported.into()),
            _ => return Err(invalid()),
        })
    }
}

impl TryFrom<&SocketName> for charon_address {
    type Error = HostError;

    fn try_from(name: &SocketName) -> Result<Self, HostError> {
        let mut address = EMPTY;
        let bytes = &mut address.bytes;
        match name {
            SocketName::Unnamed => {}
            SocketName::Ip(ip) => {
                address.port = ip.port().into();
                match ip {
                    SocketAddr::V4(ip) => {
                        address.family = CHARON_ADDRESS_IPV4;
                        fill(bytes, &ip.ip().octets())?;
                    }
                    SocketAddr::V6(ip) => {
                        address.family = CHARON_ADDRESS_IPV6;
                        address.number = ip.scope_id();
                        address.flow = ip.flowinfo();
                        fill(bytes, &ip.ip().octets())?;
                    }
                }
            }
            SocketName::Unix(unix) => {
                let is_abstract = unix.is_abstract();
                address.family =
                    if is_abstract { CHARON_ADDRESS_UNIX_ABSTRACT } else { CHARON_ADDRESS_UNIX };
                address.len = u32::try_from(unix.name().len()).map_err(|_| invalid())?;
                fill(bytes, unix.name())?;
            }
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            SocketName::Vsock(vm) => {
                address.family = CHARON_ADDRESS_VSOCK;
                address.number = vm.cid();
                address.port = vm.port();
            }
            _ => return Err(ErrorKind::Unsupported.into()),
        }
        Ok(address)
    }
}

fn fill(room: &mut [u8], bytes: &[u8]) -> Result<(), HostError> {
    room.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
    Ok(())
}

fn domain(family: u32) -> Result<SocketDomain, HostError> {
    match family {
        CHARON_ADDRESS_IPV4 => Ok(SocketDomain::Ipv4),
        CHARON_ADDRESS_IPV6 => Ok(SocketDomain::Ipv6),
        CHARON_ADDRESS_UNIX | CHARON_ADDRESS_UNIX_ABSTRACT => Ok(SocketDomain::Unix),
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        CHARON_ADDRESS_VSOCK => Ok(SocketDomain::Vsock),
        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
        CHARON_ADDRESS_VSOCK => Err(ErrorKind::Unsupported.into()),
        _ => Err(invalid()),
    }
}

fn kind(kind: u32) -> Result<SocketType, HostError> {
    match kind {
        CHARON_SOCKET_STREAM => Ok(SocketType::Stream),
        CHARON_SOCKET_DATAGRAM => Ok(SocketType::Datagram),
        CHARON_SOCKET_SEQUENCED => Ok(SocketType::SeqPacket),
        _ => Err(invalid()),
    }
}

fn setup(flags: u32) -> Result<SocketSetup<'static>, HostError> {
    let has = |flag| flags & flag != 0;
    if flags >= CHARON_SOCKET_DUAL_STACK << 1 {
        return Err(invalid());
    }
    let mut setup = SocketSetup::default();
    setup.common.flags.set(SocketFlags::NODELAY, has(CHARON_SOCKET_NO_DELAY));
    setup.common.flags.set(SocketFlags::KEEPALIVE, has(CHARON_SOCKET_KEEP_ALIVE));
    setup.common.flags.set(SocketFlags::BROADCAST, has(CHARON_SOCKET_BROADCAST));
    setup.common.reuse = match (has(CHARON_SOCKET_REUSE_ADDRESS), has(CHARON_SOCKET_SHARE_PORT)) {
        (false, false) => None,
        (true, false) => Some(ReuseMode::RestartSafe),
        (false, true) => Some(ReuseMode::SharedPort),
        (true, true) => return Err(invalid()),
    };
    setup.common.ipv6_v6only = match (has(CHARON_SOCKET_IPV6_ONLY), has(CHARON_SOCKET_DUAL_STACK)) {
        (false, false) => None,
        (true, false) => Some(true),
        (false, true) => Some(false),
        (true, true) => return Err(invalid()),
    };
    Ok(setup)
}

/// `CHARON_ADDRESS_*`, `CHARON_SOCKET_*` for the kind, and those for the options.
pub(crate) fn new_socket(family: u32, kind: u32, flags: u32) -> Result<SocketOperation, HostError> {
    let (domain, kind) = (domain(family)?, self::kind(kind)?);
    let setup = Box::write(fallible::room()?, setup(flags)?);
    Ok(SocketOperation::Create { domain, kind, setup })
}

/// `CHARON_SHUTDOWN_*`.
pub(crate) fn direction(how: u32) -> Result<Shutdown, HostError> {
    match how {
        CHARON_SHUTDOWN_RECEIVE => Ok(Shutdown::Read),
        CHARON_SHUTDOWN_SEND => Ok(Shutdown::Write),
        CHARON_SHUTDOWN_BOTH => Ok(Shutdown::Both),
        _ => Err(invalid()),
    }
}

/// `CHARON_READY_*` that can be asked for.
pub(crate) fn interest(flags: u32) -> Result<PollInterest, HostError> {
    let interest = PollInterest::from_bits(flags).filter(|interest| !interest.is_empty());
    interest.ok_or_else(invalid)
}

/// An address in the numbers of [`charon_address`], for bindings that do not have the record.
#[derive(Debug, Clone, Copy)]
pub struct Address<B> {
    /// `CHARON_ADDRESS_*`.
    pub family: u32,
    /// The port.
    pub port: u32,
    /// The scope of an IPv6 address, or the context identifier of a VM socket.
    pub number: u32,
    /// The 4 or 16 bytes of an IP address, a path or a name.
    pub bytes: B,
}

impl Address<&[u8]> {
    pub(crate) fn name(&self) -> Result<SocketName, HostError> {
        let &Self { family, port, number, bytes } = self;
        let size = bytes.len();
        if family == CHARON_ADDRESS_IPV4 && size != 4 || family == CHARON_ADDRESS_IPV6 && size != 16
        {
            return Err(invalid());
        }
        let len = u32::try_from(size).map_err(|_| invalid())?;
        let mut raw = charon_address { family, port, number, len, ..EMPTY };
        fill(&mut raw.bytes, bytes)?;
        SocketName::try_from(&raw)
    }
}

impl TryFrom<&SocketName> for Address<Vec<u8>> {
    type Error = HostError;

    fn try_from(name: &SocketName) -> Result<Self, HostError> {
        let raw = charon_address::try_from(name)?;
        let len = match raw.family {
            CHARON_ADDRESS_IPV4 => 4,
            CHARON_ADDRESS_IPV6 => 16,
            _ => usize::try_from(raw.len).map_err(|_| invalid())?,
        };
        let mut bytes = fallible::list(len)?;
        bytes.extend(raw.bytes.iter().take(len));
        Ok(Self { family: raw.family, port: raw.port, number: raw.number, bytes })
    }
}

/// # Safety
///
/// `address` is null or readable.
unsafe fn name(address: *const charon_address) -> Result<SocketName, HostError> {
    // SAFETY: as the caller promises.
    unsafe { address.as_ref() }.ok_or_else(invalid)?.try_into()
}

/// Start to create a socket for addresses of `family`, one of CHARON_ADDRESS_*. `kind` is one of
/// CHARON_SOCKET_STREAM, CHARON_SOCKET_DATAGRAM and CHARON_SOCKET_SEQUENCED, and `flags` are the
/// constants after them. The completion's `value` is the socket. It has a number like a file, and
/// charon_close() and charon_file_close() close it.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_socket(
    engine: *const charon_engine,
    family: u32,
    kind: u32,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || new_socket(family, kind, flags).map(Operation::Socket);
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to give a socket its own address. Port 0 takes a free one, which charon_socket_address()
/// tells.
///
/// # Safety
///
/// As for charon_read(), and `address` is null or readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_bind(
    engine: *const charon_engine,
    socket: u64,
    address: *const charon_address,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let name = unsafe { name(address) }?;
        Ok(Operation::Socket(SocketOperation::Bind(FileId(socket), name)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to let a socket take connections, of which at most `backlog` wait. The socket must have no
/// other operation, and takes none until this one is complete: CHARON_ERROR_BUSY.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_listen(
    engine: *const charon_engine,
    socket: u64,
    backlog: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::Listen(FileId(socket), backlog)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to take a connection. The completion's `value` is its socket, maybe also if the
/// operation was canceled: close it.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_accept(
    engine: *const charon_engine,
    socket: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::Accept(FileId(socket))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to connect a socket. After a failure or a cancellation, close the socket: its state is
/// unknown. The path of a Unix-domain socket needs CHARON_QUIRK_UNIX_PATH_CONNECT_MAY_BLOCK.
///
/// # Safety
///
/// As for charon_read(), and `address` is null or readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_connect(
    engine: *const charon_engine,
    socket: u64,
    address: *const charon_address,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let name = unsafe { name(address) }?;
        Ok(Operation::Socket(SocketOperation::Connect(FileId(socket), name)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to receive up to `len` bytes. The completion has them. 0 bytes mean that the peer of a
/// stream ended sending.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_receive(
    engine: *const charon_engine,
    socket: u64,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::Receive(FileId(socket), len)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to send `len` bytes. They are copied first. The completion tells how many were sent,
/// which may be fewer. No signal is raised if the peer is gone.
///
/// # Safety
///
/// As for charon_read(), and `data` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send(
    engine: *const charon_engine,
    socket: u64,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let data = copy(unsafe { bytes(data, len) }?)?;
        Ok(Operation::Socket(SocketOperation::Send(FileId(socket), data)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to end one or both directions of a connection. `how` is one of CHARON_SHUTDOWN_*.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_shutdown(
    engine: *const charon_engine,
    socket: u64,
    how: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start =
        || Ok(Operation::Socket(SocketOperation::Shutdown(FileId(socket), direction(how)?)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait until a socket, pipe or device is ready. `interest` has CHARON_READY_READ,
/// CHARON_READY_PRIORITY and CHARON_READY_WRITE. The completion's `value` has the
/// CHARON_READY_* that hold.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_poll(
    engine: *const charon_engine,
    file: u64,
    interest: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start =
        || Ok(Operation::Socket(SocketOperation::Poll(FileId(file), self::interest(interest)?)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write the address of a socket to `*address`, or that of its peer if `peer` is not 0.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `address` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_socket_address(
    engine: *const charon_engine,
    socket: u64,
    peer: u32,
    address: *mut charon_address,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        if address.is_null() {
            return Err(invalid());
        }
        let found = charon_address::try_from(&host.socket_name(FileId(socket), peer != 0)?)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { address.write(found) };
        Ok(())
    })
}
