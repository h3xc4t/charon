//! The functions for sockets.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use core::num::NonZeroU32;
use core::ptr;
use core::time::Duration;
use std::net::Shutdown;
use std::path::Path;

use charon::error::ErrorKind;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use charon::net::VsockAddress;
use charon::net::{SocketName, UnixAddress};
use charon::op::{IpFamily, PollInterest, SocketDomain, SocketType};
#[cfg(target_vendor = "apple")]
use charon::options::apple::{AppleOption, NetworkServiceType};
#[cfg(target_os = "freebsd")]
use charon::options::freebsd::{FreeBsdOption, TcpFunctionBlock};
#[cfg(target_os = "linux")]
use charon::options::linux::{LinuxOption, VsockOption};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use charon::options::unix::CongestionAlgorithm;
#[cfg(unix)]
use charon::options::unix::UnixOption;
#[cfg(windows)]
use charon::options::windows::{KeepAliveVals, WindowsOption};
use charon::options::{Linger, ReuseMode, SocketFlags, SocketOption, SocketSetup};
use charon::stream::StreamKind;

use super::setups::{SetupOption, add_all};
use super::{
    bytes, charon_completion, charon_engine, charon_error, copy, guarded, host, invalid, submit,
};
use crate::fallible;
use crate::host::request::text;
use crate::host::{FileId, HostError, Operation, OperationId, SocketOperation};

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

/// Send small amounts at once: 0 or 1.
pub const CHARON_OPTION_NO_DELAY: u32 = 1;
/// Probe an idle connection: 0 or 1.
pub const CHARON_OPTION_KEEP_ALIVE: u32 = 2;
/// 0 makes closing reset the connection, and CHARON_LINGER_OFF undoes that. A number of seconds is
/// CHARON_ERROR_UNSUPPORTED: closing would wait that long, and the whole engine with it.
pub const CHARON_OPTION_LINGER: u32 = 3;
/// The size of the system's buffer for receiving, which it may change.
pub const CHARON_OPTION_RECEIVE_BUFFER: u32 = 4;
/// The size of the system's buffer for sending, which it may change.
pub const CHARON_OPTION_SEND_BUFFER: u32 = 5;
/// The time to live of IPv4 packets, up to 255.
pub const CHARON_OPTION_TTL: u32 = 6;
/// The hop limit of IPv6 packets, up to 255.
pub const CHARON_OPTION_HOP_LIMIT: u32 = 7;
/// The type of service of IPv4 packets, up to 255.
pub const CHARON_OPTION_TYPE_OF_SERVICE: u32 = 8;
/// The traffic class of IPv6 packets, up to 255.
pub const CHARON_OPTION_TRAFFIC_CLASS: u32 = 9;
/// The unsent bytes below which the socket is ready to write. Linux and Apple systems.
pub const CHARON_OPTION_NOT_SENT_LOW: u32 = 10;
/// The bytes that make the socket ready to read, at least 1. Not on Windows.
pub const CHARON_OPTION_RECEIVE_LOW: u32 = 11;
/// The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected socket.
pub const CHARON_OPTION_MAX_SEGMENT: u32 = 12;
/// The segments received before an acknowledgement. Windows, where version 11 takes only 1.
pub const CHARON_OPTION_ACK_FREQUENCY: u32 = 13;
/// Probe an idle connection, with these times in milliseconds: the time before the first probe,
/// shifted left by 32 bits, plus the time between probes. CHARON_OPTION_KEEP_ALIVE turns it off.
/// Windows.
pub const CHARON_OPTION_KEEP_ALIVE_TIMES: u32 = 14;
/// The nanoseconds for which a receive polls the queue of the device, rounded up to a microsecond.
/// Linux, as are the options up to CHARON_OPTION_CORK.
pub const CHARON_OPTION_BUSY_POLL: u32 = 15;
/// Prefer polling to interrupts: 0 or 1.
pub const CHARON_OPTION_PREFER_BUSY_POLL: u32 = 16;
/// The packets of one poll.
pub const CHARON_OPTION_BUSY_POLL_BUDGET: u32 = 17;
/// The highest rate for sending in bytes per second. UINT32_MAX removes the limit.
pub const CHARON_OPTION_MAX_PACING_RATE: u32 = 18;
/// The mark for routing.
pub const CHARON_OPTION_MARK: u32 = 19;
/// The priority in queues.
pub const CHARON_OPTION_PRIORITY: u32 = 20;
/// Acknowledge at once: 0 or 1. The system may turn it off again.
pub const CHARON_OPTION_QUICK_ACK: u32 = 21;
/// The nanoseconds for which sent data may stay unacknowledged, rounded up to a millisecond. 0
/// restores the default.
pub const CHARON_OPTION_USER_TIMEOUT: u32 = 22;
/// Retransmit thin streams at a constant interval: 0 or 1.
pub const CHARON_OPTION_THIN_LINEAR_TIMEOUTS: u32 = 23;
/// Hold back partial segments: 0 or 1. 0 sends them.
pub const CHARON_OPTION_CORK: u32 = 24;
/// Hold back partial segments: 0 or 1. Apple systems.
pub const CHARON_OPTION_NO_PUSH: u32 = 25;
/// The nanoseconds after which connecting fails, rounded up to a second. 0 restores the default.
/// Set it before connecting. Apple systems.
pub const CHARON_OPTION_CONNECT_TIMEOUT: u32 = 26;
/// What the traffic is for, one of CHARON_SERVICE_*. Apple systems.
pub const CHARON_OPTION_SERVICE_TYPE: u32 = 27;
/// A number that the firewall can match. FreeBSD.
pub const CHARON_OPTION_USER_COOKIE: u32 = 28;
/// The size of the buffer of a VM socket, which the system keeps between the next two. Linux, as
/// are the options up to CHARON_OPTION_VSOCK_CONNECT_TIMEOUT.
pub const CHARON_OPTION_VSOCK_BUFFER: u32 = 29;
/// The smallest buffer of a VM socket.
pub const CHARON_OPTION_VSOCK_BUFFER_MIN: u32 = 30;
/// The largest buffer of a VM socket.
pub const CHARON_OPTION_VSOCK_BUFFER_MAX: u32 = 31;
/// The nanoseconds for which connecting a VM socket waits, rounded up to a microsecond. 0 restores
/// the default.
pub const CHARON_OPTION_VSOCK_CONNECT_TIMEOUT: u32 = 32;
/// The algorithm for congestion control, for charon_set_option_name(). Linux and FreeBSD.
pub const CHARON_NAME_CONGESTION: u32 = 1;
/// The TCP stack, for charon_set_option_name(). FreeBSD.
pub const CHARON_NAME_TCP_STACK: u32 = 2;
/// Ordinary traffic, the default.
pub const CHARON_SERVICE_BEST_EFFORT: u32 = 0;
/// Transfers that nobody waits for.
pub const CHARON_SERVICE_BACKGROUND: u32 = 1;
/// Call signalling.
pub const CHARON_SERVICE_SIGNALING: u32 = 2;
/// Video of a call.
pub const CHARON_SERVICE_INTERACTIVE_VIDEO: u32 = 3;
/// Voice of a call.
pub const CHARON_SERVICE_INTERACTIVE_VOICE: u32 = 4;
/// Audio and video that reacts to the user.
pub const CHARON_SERVICE_RESPONSIVE_MEDIA: u32 = 5;
/// Audio and video that is streamed ahead.
pub const CHARON_SERVICE_STREAMING_MEDIA: u32 = 6;
/// Operation and management of networks.
pub const CHARON_SERVICE_MANAGEMENT: u32 = 7;
/// Data that a user waits for.
pub const CHARON_SERVICE_RESPONSIVE_DATA: u32 = 8;
/// Closing does not wait, and the system sends what is left.
pub const CHARON_LINGER_OFF: u64 = u64::MAX;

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

pub(crate) const EMPTY: charon_address =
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
pub(crate) fn new_socket<'a>(
    family: u32,
    kind: u32,
    flags: u32,
    options: impl Iterator<Item = Result<SetupOption<'a>, HostError>>,
) -> Result<SocketOperation, HostError> {
    let (domain, kind) = (domain(family)?, self::kind(kind)?);
    let mut setup = Box::write(fallible::room()?, setup(flags)?);
    add_all(&mut setup, options)?;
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

/// The address of a datagram, which only IP has.
pub(crate) fn ip(name: &SocketName) -> Result<SocketAddr, HostError> {
    if let SocketName::Ip(address) = name { Ok(*address) } else { Err(invalid()) }
}

/// An option of some systems, whose value is checked on all of them.
macro_rules! only {
    ($system:meta, $value:expr, $build:expr) => {{
        let value = $value;
        #[cfg($system)]
        let built: Result<_, HostError> = {
            let build = $build;
            Ok(build(value))
        };
        #[cfg(not($system))]
        let built = {
            let _: &_ = &value;
            Err(HostError::from(ErrorKind::Unsupported))
        };
        built
    }};
}

/// `CHARON_NAME_*` and its value.
pub(crate) fn name_option(option: u32, name: &[u8]) -> Result<SocketOption, HostError> {
    let name = core::str::from_utf8(name).map_err(|_| invalid())?;
    let most = match option {
        CHARON_NAME_CONGESTION => 15,
        CHARON_NAME_TCP_STACK => 31,
        _ => return Err(invalid()),
    };
    if name.is_empty() || name.len() > most || name.contains('\0') {
        return Err(invalid());
    }
    let built: Result<SocketOption, charon::error::Error> = if option == CHARON_NAME_CONGESTION {
        only!(any(target_os = "linux", target_os = "freebsd"), name, |name: &str| {
            CongestionAlgorithm::new(name)
                .map(|name| SocketOption::Unix(UnixOption::Congestion(name)))
        })?
    } else {
        only!(target_os = "freebsd", name, |name: &str| {
            TcpFunctionBlock::new(name)
                .map(|name| SocketOption::FreeBsd(FreeBsdOption::FunctionBlock(name)))
        })?
    };
    built.map_err(HostError::from)
}

/// `CHARON_SERVICE_*`, which is at most `CHARON_SERVICE_RESPONSIVE_DATA`.
#[cfg(target_vendor = "apple")]
const fn service_type(service: u32) -> NetworkServiceType {
    match service {
        CHARON_SERVICE_BACKGROUND => NetworkServiceType::Background,
        CHARON_SERVICE_SIGNALING => NetworkServiceType::Signaling,
        CHARON_SERVICE_INTERACTIVE_VIDEO => NetworkServiceType::InteractiveVideo,
        CHARON_SERVICE_INTERACTIVE_VOICE => NetworkServiceType::InteractiveVoice,
        CHARON_SERVICE_RESPONSIVE_MEDIA => NetworkServiceType::ResponsiveMedia,
        CHARON_SERVICE_STREAMING_MEDIA => NetworkServiceType::StreamingMedia,
        CHARON_SERVICE_MANAGEMENT => NetworkServiceType::Management,
        CHARON_SERVICE_RESPONSIVE_DATA => NetworkServiceType::ResponsiveData,
        _ => NetworkServiceType::BestEffort,
    }
}

/// `CHARON_OPTION_*` and its value.
pub(crate) fn option(option: u32, value: u64) -> Result<SocketOption, HostError> {
    let on = || switch(value);
    let byte = || u8::try_from(value).map_err(|_| invalid());
    let size = || nonzero(value);
    Ok(match option {
        CHARON_OPTION_NO_DELAY => SocketOption::TcpNoDelay(on()?),
        CHARON_OPTION_KEEP_ALIVE => SocketOption::KeepAlive(on()?),
        CHARON_OPTION_LINGER => SocketOption::Linger(match value {
            CHARON_LINGER_OFF => Linger::Disabled,
            0 => Linger::Timeout(Duration::ZERO),
            // The engine's thread closes sockets.
            _ => return Err(ErrorKind::Unsupported.into()),
        }),
        CHARON_OPTION_RECEIVE_BUFFER => SocketOption::RecvBuffer(size()?),
        CHARON_OPTION_SEND_BUFFER => SocketOption::SendBuffer(size()?),
        CHARON_OPTION_TTL => SocketOption::Ttl(byte()?),
        CHARON_OPTION_HOP_LIMIT => SocketOption::HopLimit(byte()?),
        CHARON_OPTION_TYPE_OF_SERVICE => SocketOption::Tos(byte()?),
        CHARON_OPTION_TRAFFIC_CLASS => SocketOption::TrafficClass(byte()?),
        _ => return system_option(option, value),
    })
}

pub(super) fn switch(value: u64) -> Result<bool, HostError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}

pub(super) fn nonzero(value: u64) -> Result<NonZeroU32, HostError> {
    u32::try_from(value).ok().and_then(NonZeroU32::new).ok_or_else(invalid)
}

/// The options that only some systems have.
fn system_option(option: u32, value: u64) -> Result<SocketOption, HostError> {
    let on = || switch(value);
    let size = || nonzero(value);
    let number = || u32::try_from(value).map_err(|_| invalid());
    let seconds = || u32::try_from(value.div_ceil(1_000_000_000)).map_err(|_| invalid());
    let service = || {
        number().and_then(|it| {
            if it <= CHARON_SERVICE_RESPONSIVE_DATA { Ok(it) } else { Err(invalid()) }
        })
    };
    Ok(match option {
        CHARON_OPTION_NOT_SENT_LOW => {
            only!(any(target_os = "linux", target_vendor = "apple"), number()?, |value| {
                SocketOption::Unix(UnixOption::NotSentLowat(value))
            })?
        }
        CHARON_OPTION_RECEIVE_LOW => {
            only!(unix, size()?, |value| SocketOption::Unix(UnixOption::RecvLowat(value)))?
        }
        CHARON_OPTION_MAX_SEGMENT => {
            only!(unix, size()?, |value| SocketOption::Unix(UnixOption::MaxSegment(value)))?
        }
        CHARON_OPTION_ACK_FREQUENCY => only!(windows, size()?, |value| SocketOption::Windows(
            WindowsOption::AckFrequency(value)
        ))?,
        CHARON_OPTION_KEEP_ALIVE_TIMES => only!(windows, value, |value: u64| {
            let interval = Duration::from_millis(value & u64::from(u32::MAX));
            let time = Duration::from_millis(value >> 32);
            SocketOption::Windows(WindowsOption::KeepAliveVals(KeepAliveVals {
                enabled: true,
                time,
                interval,
            }))
        })?,
        CHARON_OPTION_NO_PUSH => {
            only!(target_vendor = "apple", on()?, |value| SocketOption::Apple(
                AppleOption::NoPush(value)
            ))?
        }
        CHARON_OPTION_CONNECT_TIMEOUT => {
            only!(target_vendor = "apple", seconds()?, |value| SocketOption::Apple(
                AppleOption::ConnectTimeout(value)
            ))?
        }
        CHARON_OPTION_SERVICE_TYPE => {
            only!(target_vendor = "apple", service()?, |value| SocketOption::Apple(
                AppleOption::ServiceType(service_type(value))
            ))?
        }
        CHARON_OPTION_USER_COOKIE => {
            only!(target_os = "freebsd", number()?, |value| SocketOption::FreeBsd(
                FreeBsdOption::UserCookie(value)
            ))?
        }
        _ => return linux_option(option, value),
    })
}

/// The options of Linux.
fn linux_option(option: u32, value: u64) -> Result<SocketOption, HostError> {
    let on = || switch(value);
    let number = || u32::try_from(value).map_err(|_| invalid());
    let time = Duration::from_nanos(value);
    Ok(match option {
        CHARON_OPTION_BUSY_POLL => only!(target_os = "linux", time, |value| SocketOption::Linux(
            LinuxOption::BusyPoll(value)
        ))?,
        CHARON_OPTION_PREFER_BUSY_POLL => {
            only!(target_os = "linux", on()?, |value| SocketOption::Linux(
                LinuxOption::PreferBusyPoll(value)
            ))?
        }
        CHARON_OPTION_BUSY_POLL_BUDGET => {
            only!(target_os = "linux", number()?, |value| SocketOption::Linux(
                LinuxOption::BusyPollBudget(value)
            ))?
        }
        CHARON_OPTION_MAX_PACING_RATE => {
            only!(target_os = "linux", number()?, |value| SocketOption::Linux(
                LinuxOption::MaxPacingRate(value)
            ))?
        }
        CHARON_OPTION_MARK => only!(target_os = "linux", number()?, |value| SocketOption::Linux(
            LinuxOption::Mark(value)
        ))?,
        CHARON_OPTION_PRIORITY => {
            only!(target_os = "linux", number()?, |value| SocketOption::Linux(
                LinuxOption::Priority(value)
            ))?
        }
        CHARON_OPTION_QUICK_ACK => only!(target_os = "linux", on()?, |value| SocketOption::Linux(
            LinuxOption::QuickAck(value)
        ))?,
        CHARON_OPTION_USER_TIMEOUT => {
            only!(target_os = "linux", time, |value| SocketOption::Linux(
                LinuxOption::UserTimeout(value)
            ))?
        }
        CHARON_OPTION_THIN_LINEAR_TIMEOUTS => {
            only!(target_os = "linux", on()?, |value| SocketOption::Linux(
                LinuxOption::ThinLinearTimeouts(value)
            ))?
        }
        CHARON_OPTION_CORK => only!(target_os = "linux", on()?, |value| SocketOption::Linux(
            LinuxOption::Cork(value)
        ))?,
        CHARON_OPTION_VSOCK_BUFFER => {
            only!(target_os = "linux", value, |value| SocketOption::Linux(LinuxOption::Vsock(
                VsockOption::BufferSize(value)
            )))?
        }
        CHARON_OPTION_VSOCK_BUFFER_MIN => {
            only!(target_os = "linux", value, |value| SocketOption::Linux(LinuxOption::Vsock(
                VsockOption::BufferMin(value)
            )))?
        }
        CHARON_OPTION_VSOCK_BUFFER_MAX => {
            only!(target_os = "linux", value, |value| SocketOption::Linux(LinuxOption::Vsock(
                VsockOption::BufferMax(value)
            )))?
        }
        CHARON_OPTION_VSOCK_CONNECT_TIMEOUT => {
            only!(target_os = "linux", time, |value| SocketOption::Linux(LinuxOption::Vsock(
                VsockOption::ConnectTimeout(value)
            )))?
        }
        _ => return Err(invalid()),
    })
}

/// The name of a host, the port, and `CHARON_ADDRESS_IPV4`, `CHARON_ADDRESS_IPV6` or 0 for both.
pub(crate) fn resolve(host: &[u8], port: u32, family: u32) -> Result<SocketOperation, HostError> {
    let family = match family {
        0 => None,
        CHARON_ADDRESS_IPV4 => Some(IpFamily::Ipv4),
        CHARON_ADDRESS_IPV6 => Some(IpFamily::Ipv6),
        _ => return Err(invalid()),
    };
    let port = u16::try_from(port).map_err(|_| invalid())?;
    Ok(SocketOperation::Resolve { host: text(host)?, port, family })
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
pub(super) unsafe fn name(address: *const charon_address) -> Result<SocketName, HostError> {
    // SAFETY: as the caller promises.
    unsafe { address.as_ref() }.ok_or_else(invalid)?.try_into()
}

/// Start to create a socket for addresses of `family`, one of CHARON_ADDRESS_*. `kind` is one of
/// CHARON_SOCKET_STREAM, CHARON_SOCKET_DATAGRAM and CHARON_SOCKET_SEQUENCED, and `flags` are the
/// constants after them. Windows has only streams of IPv4 and IPv6. The completion's `value` is the socket. It has a number like a file, and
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
    let start = || new_socket(family, kind, flags, core::iter::empty()).map(Operation::Socket);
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

/// `credit` as charon_accept_stream() describes it.
///
/// # Safety
///
/// As for charon_read().
unsafe fn stream(
    engine: *const charon_engine,
    kind: StreamKind,
    file: u64,
    credit: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let credit = NonZeroU32::new(credit).ok_or_else(invalid)?;
        Ok(Operation::Socket(SocketOperation::Stream { kind, file: FileId(file), credit }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to take connections until the operation is canceled. Each completion with `more` has a
/// socket, also after a call of charon_cancel(): close it. The last has none. It fails with
/// CHARON_ERROR_BUSY once no further file fits into the engine. If its effect is then
/// CHARON_EFFECT_UNCERTAIN, connections that had arrived were closed.
///
/// The stream waits once it gave `credit` such completions, which is at least 1, until
/// charon_stream_credit() adds to that. What had arrived by then still comes, so there can be a few
/// more of them.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_accept_stream(
    engine: *const charon_engine,
    socket: u64,
    credit: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { stream(engine, StreamKind::Accept, socket, credit, tag, operation) }
}

/// Start to receive until the peer ends or the operation is canceled. It needs `stream_buffers`
/// in charon_config, or gives CHARON_ERROR_INVALID_INPUT. Each completion with `more` has bytes,
/// or one datagram, which may be empty. The last has none, and is CHARON_COMPLETED if the peer
/// ended. `credit` is that of charon_accept_stream(). Data that is not taken stays in the system.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_receive_stream(
    engine: *const charon_engine,
    socket: u64,
    credit: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { stream(engine, StreamKind::Recv, socket, credit, tag, operation) }
}

/// Start to read a pipe or a device until its end or until the operation is canceled, as
/// charon_receive_stream() does for a socket. Windows refuses a pipe of charon_pipe() with
/// CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_read_stream(
    engine: *const charon_engine,
    file: u64,
    credit: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { stream(engine, StreamKind::Read, file, credit, tag, operation) }
}

/// Let a stream give `items` more completions. The error is CHARON_ERROR_NOT_FOUND if it has ended.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_stream_credit(
    engine: *const charon_engine,
    operation: u64,
    items: u32,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        host.credit(OperationId(operation), items)
    })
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

/// As charon_send(), but the kernel reads the library's copy in place. The completion comes once
/// the kernel has let go of it, which a slow peer can delay after the bytes were sent, also after
/// a cancellation or charon_engine_shutdown(). See CHARON_QUIRK_LEAK_UNRELEASED_ZERO_COPY.
///
/// This needs io_uring and an IPv4 or IPv6 socket. Otherwise it is refused, or fails, as
/// unsupported, unless CHARON_QUIRK_COPY_ZERO_COPY_SEND allows an ordinary send. The bytes count
/// towards the limit of locked memory of the process: CHARON_ERROR_LIMIT_REACHED.
///
/// # Safety
///
/// As for charon_send(), and `data` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send_zero_copy(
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
        Ok(Operation::Socket(SocketOperation::SendZeroCopy(FileId(socket), data)))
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

/// Start to send a copy of one datagram on an IPv4 or IPv6 datagram socket, to `address`, or to
/// the peer of a connected socket if that is null.
///
/// # Safety
///
/// As for charon_write(), and `address` is null or readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send_to(
    engine: *const charon_engine,
    socket: u64,
    data: *const u8,
    len: usize,
    address: *const charon_address,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let data = copy(unsafe { bytes(data, len) }?)?;
        // SAFETY: as the caller promises.
        let to = if address.is_null() { None } else { Some(ip(&unsafe { name(address) }?)?) };
        Ok(Operation::Socket(SocketOperation::send_to(socket, data, to, false)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// As charon_send_to(), but the kernel reads the library's copy in place, as for
/// charon_send_zero_copy(). Past the limit of locked memory this may be CHARON_ERROR_OUT_OF_MEMORY.
///
/// # Safety
///
/// As for charon_write(), and `address` is null or readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send_to_zero_copy(
    engine: *const charon_engine,
    socket: u64,
    data: *const u8,
    len: usize,
    address: *const charon_address,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let data = copy(unsafe { bytes(data, len) }?)?;
        // SAFETY: as the caller promises.
        let to = if address.is_null() { None } else { Some(ip(&unsafe { name(address) }?)?) };
        Ok(Operation::Socket(SocketOperation::send_to(socket, data, to, true)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to receive one datagram of up to `len` bytes, which is not 0, on an IPv4 or IPv6
/// datagram socket. charon_completion_address() gives the sender. The completion's `value` is 1 if
/// the datagram was longer: the rest is gone.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_receive_from(
    engine: *const charon_engine,
    socket: u64,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::ReceiveFrom(FileId(socket), len)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Files to send: one to 16, with a marker from 0 to 255.
pub(crate) fn send_files(
    socket: u64,
    marker: u32,
    files: &[u64],
) -> Result<SocketOperation, HostError> {
    let marker = u8::try_from(marker).map_err(|_| invalid())?;
    let mut list = fallible::list(files.len())?;
    list.extend(files.iter().copied().map(FileId));
    Ok(SocketOperation::SendFiles { socket: FileId(socket), marker, files: list })
}

/// Start to send copies of `count` open files, 1 to 16, and the byte `marker` over a connected
/// Unix-domain socket, also to another process. The files stay open here. Both sides then share
/// the position of a file, and whether a socket or pipe waits.
///
/// Windows refuses it: it needs a handle of the peer's process.
///
/// # Safety
///
/// As for charon_read(), and `files` is readable for `count` numbers.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send_files(
    engine: *const charon_engine,
    socket: u64,
    marker: u8,
    files: *const u64,
    count: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let files = unsafe { super::transfer::list(files, count) }?;
        send_files(socket, marker.into(), files).map(Operation::Socket)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to receive one byte and the files that were sent with it, up to `most`, which is 1 to 16.
/// The engine needs room for that many more files. charon_completion_file() gives them.
/// `transferred` is 0 at the end of the connection. If more files come, the operation fails with
/// CHARON_ERROR_LIMIT_REACHED, and all of them are closed.
///
/// macOS and Solaris need CHARON_QUIRK_RECV_HANDLES_LATE_CLOEXEC. Windows refuses it: nobody can
/// vouch for the handles that a peer names.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_receive_files(
    engine: *const charon_engine,
    socket: u64,
    most: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::ReceiveFiles(FileId(socket), most)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write the number of file `index` that charon_receive_files() received to `*file`. Close it. The
/// error is CHARON_ERROR_NOT_FOUND if there is none.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `file` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_file(
    completion: *const charon_completion,
    index: usize,
    file: *mut u64,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let completion = unsafe { completion.as_ref() }.ok_or_else(invalid)?;
        if file.is_null() {
            return Err(invalid());
        }
        // SAFETY: null, or memory that `charon_wait` made and nothing released.
        let buffer = unsafe { completion.buffer.as_ref() };
        let found = buffer.and_then(|buffer| buffer.0.received().get(index));
        let &FileId(found) = found.ok_or(HostError::from(ErrorKind::NotFound))?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { file.write(found) };
        Ok(())
    })
}

/// Start to set `option`, one of CHARON_OPTION_*, of a stream socket to `value`. Those of VM sockets
/// say so, and the others are for IPv4 and IPv6. One that this system does not have is
/// CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_set_option(
    engine: *const charon_engine,
    socket: u64,
    option: u32,
    value: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let option = self::option(option, value)?;
        Ok(Operation::Socket(SocketOperation::SetOption(FileId(socket), option)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to set `option`, one of CHARON_NAME_*, of an IPv4 or IPv6 stream socket to the name of
/// `len` bytes at `name`. An option that this system does not have is CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// As for charon_read(), and `name` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_set_option_name(
    engine: *const charon_engine,
    socket: u64,
    option: u32,
    name: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let option = name_option(option, unsafe { bytes(name, len) }?)?;
        Ok(Operation::Socket(SocketOperation::SetOption(FileId(socket), option)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to find the addresses of a host, whose name is `len` bytes at `host`. `family` is
/// CHARON_ADDRESS_IPV4, CHARON_ADDRESS_IPV6 or 0 for both. The completion's `second` is the number
/// of addresses, up to 16, for charon_completion_address(). Each has the port `port`.
///
/// Except on Windows this needs CHARON_QUIRK_DNS_MAY_BLOCK: a lookup that runs cannot be canceled,
/// and the end of the engine waits for it.
///
/// # Safety
///
/// As for charon_read(), and `host` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_resolve(
    engine: *const charon_engine,
    host: *const u8,
    len: usize,
    port: u32,
    family: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let host = unsafe { bytes(host, len) }?;
        resolve(host, port, family).map(Operation::Socket)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write address `index` of a completion to `*address`: one that charon_resolve() found, or as
/// number 0 the sender of a datagram. The error is CHARON_ERROR_NOT_FOUND if there is none.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `address` is null
/// or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_address(
    completion: *const charon_completion,
    index: usize,
    address: *mut charon_address,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let completion = unsafe { completion.as_ref() }.ok_or_else(invalid)?;
        if address.is_null() {
            return Err(invalid());
        }
        // SAFETY: null, or memory that `charon_wait` made and nothing released.
        let buffer = unsafe { completion.buffer.as_ref() };
        let found = buffer.and_then(|buffer| buffer.0.addresses().get(index));
        let found = found.ok_or(HostError::from(ErrorKind::NotFound))?;
        let raw = charon_address::try_from(&SocketName::Ip(*found))?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { ptr::write(address, raw) };
        Ok(())
    })
}
