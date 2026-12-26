//! Options of a socket from its start, which some of them need.

use core::net::{IpAddr, Ipv4Addr};
use core::num::NonZeroU16;
use core::time::Duration;

use charon::error::ErrorKind;
#[cfg(target_vendor = "apple")]
use charon::options::apple::{AppleFlags, AppleOption};
#[cfg(target_os = "freebsd")]
use charon::options::freebsd::FreeBsdOption;
#[cfg(target_os = "linux")]
use charon::options::linux::{InterfaceName, LinuxFlags, LinuxOption, Steering};
#[cfg(target_os = "linux")]
use charon::options::linux::{TxTime, TxTimeClock, TxTimeFlags};
#[cfg(unix)]
use charon::options::unix::{UnixFlags, UnixOption};
#[cfg(windows)]
use charon::options::windows::{CpuAffinity, WindowsFlags, WindowsOption};
use charon::options::{KeepAlive, MulticastMembership, SocketFlags, SocketOption, SocketSetup};

use super::sockets::{CHARON_NAME_CONGESTION, CHARON_NAME_TCP_STACK};
use super::sockets::{name_option, new_socket, nonzero, option, switch};
use super::{bytes, charon_engine, charon_error, invalid, submit};
use crate::host::{HostError, Operation};

/// The nanoseconds before the first probe of an idle connection, rounded up to a second. It turns
/// probes on, as do the next two.
pub const CHARON_OPTION_KEEP_ALIVE_IDLE: u32 = 33;
/// The nanoseconds between probes, rounded up to a second.
pub const CHARON_OPTION_KEEP_ALIVE_INTERVAL: u32 = 34;
/// The probes without an answer that end a connection, at least 1.
pub const CHARON_OPTION_KEEP_ALIVE_COUNT: u32 = 35;
/// Send data with the first packet of a connection: 0 or 1.
pub const CHARON_OPTION_FAST_OPEN: u32 = 36;
/// The bytes of each datagram that the system cuts a larger send into, from 1 to 65535. Linux.
pub const CHARON_OPTION_SEGMENT_SIZE: u32 = 37;
/// Give this machine its own IPv4 multicast datagrams: 0 or 1.
pub const CHARON_OPTION_MULTICAST_LOOP: u32 = 38;
/// Give this machine its own IPv6 multicast datagrams: 0 or 1.
pub const CHARON_OPTION_MULTICAST_LOOP_IPV6: u32 = 39;
/// The TTL of IPv4 multicast datagrams, up to 255.
pub const CHARON_OPTION_MULTICAST_TTL: u32 = 40;
/// The hop limit of IPv6 multicast datagrams, up to 255.
pub const CHARON_OPTION_MULTICAST_HOPS: u32 = 41;
/// The interface that sends IPv4 multicast datagrams, as one of its addresses: 0x7f000001 is
/// 127.0.0.1.
pub const CHARON_OPTION_MULTICAST_INTERFACE: u32 = 42;
/// The interface that sends IPv6 multicast datagrams, as its index.
pub const CHARON_OPTION_MULTICAST_INTERFACE_IPV6: u32 = 43;
/// The nanoseconds for which a connection waits for data before it is accepted, rounded up to a
/// second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
pub const CHARON_OPTION_DEFER_ACCEPT: u32 = 44;
/// Allow binding to an address that this machine does not have: 0 or 1. Some Unix systems.
pub const CHARON_OPTION_FREE_BIND: u32 = 45;
/// Take connections for addresses of others: 0 or 1. Some Unix systems, with a privilege.
pub const CHARON_OPTION_TRANSPARENT: u32 = 46;
/// Use the timestamps of TCP: 0 or 1. Windows.
pub const CHARON_OPTION_TCP_TIMESTAMPS: u32 = 47;
/// The processor that handles the connection: its number, plus its group shifted left by 32 bits,
/// plus the NUMA node shifted left by 16 bits. Windows.
pub const CHARON_OPTION_PROCESSOR: u32 = 48;
/// End a connection attempt at the first ICMP error: 0 or 1. Windows.
pub const CHARON_OPTION_FAIL_ON_ICMP_ERROR: u32 = 49;
/// Take a random free port: 0 or 1. Windows and Apple systems.
pub const CHARON_OPTION_RANDOM_PORT: u32 = 50;
/// Take the local port as late as possible, so that connections can share it: 0 or 1. Windows.
pub const CHARON_OPTION_REUSE_UNICAST_PORT: u32 = 51;
/// Take free ports for each local address and not for all of them: 0 or 1. Windows.
pub const CHARON_OPTION_PORT_SCALABILITY: u32 = 52;
/// Prefer this socket, among those that share its port, for packets that this processor received.
/// Linux.
pub const CHARON_OPTION_INCOMING_CPU: u32 = 53;
/// The routing table. FreeBSD.
pub const CHARON_OPTION_ROUTING_TABLE: u32 = 54;
/// Use only the interface with this index. Apple systems.
pub const CHARON_OPTION_BOUND_INTERFACE: u32 = 55;
/// Let other processes of the same user share the port: 0 or 1. Apple systems.
pub const CHARON_OPTION_SHARE_WITH_USER: u32 = 56;
/// Give several datagrams of one sender at once: 0 or 1. The `segment_size` of charon_datagram then
/// divides them. Linux.
pub const CHARON_OPTION_COALESCE: u32 = 57;
/// Report the TTL or the hop limit of each datagram: 0 or 1.
pub const CHARON_OPTION_REPORT_HOP_LIMIT: u32 = 58;
/// Report the type of service or the traffic class of each datagram: 0 or 1.
pub const CHARON_OPTION_REPORT_TRAFFIC_CLASS: u32 = 59;
/// Report when the system received each datagram: 0 or 1.
pub const CHARON_OPTION_REPORT_TIMESTAMP: u32 = 60;
/// Report the address and the interface where each datagram arrived: 0 or 1. Unix systems.
pub const CHARON_OPTION_REPORT_DESTINATION: u32 = 61;
/// Report when each datagram was sent, for charon_receive_transmit_report(): 0 or 1. Linux.
pub const CHARON_OPTION_TRANSMIT_REPORTS: u32 = 62;
/// Take a time to send with each datagram: one of CHARON_CLOCK_*, plus CHARON_CLOCK_DEADLINE and
/// CHARON_CLOCK_REPORT_ERRORS. Linux.
pub const CHARON_OPTION_TRANSMIT_CLOCK: u32 = 63;

/// The time of day.
pub const CHARON_CLOCK_REALTIME: u32 = 1;
/// The time since some start, without the time that the machine slept.
pub const CHARON_CLOCK_MONOTONIC: u32 = 2;
/// The time since the start of the machine.
pub const CHARON_CLOCK_BOOTTIME: u32 = 3;
/// International Atomic Time.
pub const CHARON_CLOCK_TAI: u32 = 4;
/// The time is the latest one, and not the earliest.
pub const CHARON_CLOCK_DEADLINE: u32 = 16;
/// Report a datagram that missed its time as an error of the socket.
pub const CHARON_CLOCK_REPORT_ERRORS: u32 = 32;
/// The name of the only network interface to use, up to 15 bytes. Linux.
pub const CHARON_NAME_DEVICE: u32 = 3;
/// A multicast group to join, the 4 or 16 bytes of its address. `value` is the interface: 0 for
/// one that the system takes, else for IPv4 an address of it as CHARON_OPTION_MULTICAST_INTERFACE
/// says, and for IPv6 its index.
pub const CHARON_NAME_MULTICAST_GROUP: u32 = 4;

/// One option of a new socket.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct charon_socket_option {
    /// One of CHARON_NAME_* if `bytes` is not null, else one of CHARON_OPTION_*.
    pub option: u32,
    /// The value. Unused for a name.
    pub value: u64,
    /// The name, or null.
    pub bytes: *const u8,
    /// Number of bytes at `bytes`.
    pub len: usize,
}

/// Put a checked value in its place, on the systems that have it.
macro_rules! put {
    ($system:meta, $value:expr, |$found:ident| $put:expr) => {{
        let $found = $value;
        #[cfg($system)]
        {
            $put;
            Ok(())
        }
        #[cfg(not($system))]
        {
            let _: &_ = &$found;
            Err(HostError::from(ErrorKind::Unsupported))
        }
    }};
}

fn byte(value: u64) -> Result<u8, HostError> {
    u8::try_from(value).map_err(|_| invalid())
}

fn number(value: u64) -> Result<u32, HostError> {
    u32::try_from(value).map_err(|_| invalid())
}

/// `CHARON_OPTION_*` from `CHARON_OPTION_KEEP_ALIVE_IDLE` on, and its value.
fn add_common(setup: &mut SocketSetup<'static>, option: u32, value: u64) -> Result<(), HostError> {
    let common = &mut setup.common;
    let time = Duration::from_nanos(value);
    match option {
        CHARON_OPTION_KEEP_ALIVE_IDLE | CHARON_OPTION_KEEP_ALIVE_INTERVAL if value == 0 => {
            return Err(invalid());
        }
        CHARON_OPTION_KEEP_ALIVE_IDLE => keep_alive(&mut common.keepalive).idle = Some(time),
        CHARON_OPTION_KEEP_ALIVE_INTERVAL => {
            keep_alive(&mut common.keepalive).interval = Some(time);
        }
        CHARON_OPTION_KEEP_ALIVE_COUNT => {
            keep_alive(&mut common.keepalive).count = Some(nonzero(value)?);
        }
        CHARON_OPTION_FAST_OPEN => common.flags.set(SocketFlags::TCP_FASTOPEN, switch(value)?),
        CHARON_OPTION_COALESCE => common.flags.set(SocketFlags::UDP_GRO, switch(value)?),
        CHARON_OPTION_REPORT_HOP_LIMIT => {
            common.flags.set(SocketFlags::RECV_HOP_LIMIT, switch(value)?);
        }
        CHARON_OPTION_REPORT_TRAFFIC_CLASS => {
            common.flags.set(SocketFlags::RECV_TRAFFIC_CLASS, switch(value)?);
        }
        CHARON_OPTION_REPORT_TIMESTAMP => {
            common.flags.set(SocketFlags::RX_TIMESTAMP, switch(value)?);
        }
        CHARON_OPTION_SEGMENT_SIZE => {
            let size = u16::try_from(value).ok().and_then(NonZeroU16::new);
            common.udp_gso_size = Some(size.ok_or_else(invalid)?);
        }
        CHARON_OPTION_MULTICAST_LOOP => common.multicast_loop_v4 = Some(switch(value)?),
        CHARON_OPTION_MULTICAST_LOOP_IPV6 => common.multicast_loop_v6 = Some(switch(value)?),
        CHARON_OPTION_MULTICAST_TTL => common.multicast_ttl_v4 = Some(byte(value)?),
        CHARON_OPTION_MULTICAST_HOPS => common.multicast_hops_v6 = Some(byte(value)?),
        CHARON_OPTION_MULTICAST_INTERFACE => {
            common.multicast_if_v4 = Some(Ipv4Addr::from(number(value)?));
        }
        CHARON_OPTION_MULTICAST_INTERFACE_IPV6 => common.multicast_if_v6 = Some(number(value)?),
        _ => return add_system(setup, option, value),
    }
    Ok(())
}

fn keep_alive(place: &mut Option<KeepAlive>) -> &mut KeepAlive {
    place.get_or_insert_default()
}

/// The options that only some systems have.
fn add_system(setup: &mut SocketSetup<'static>, option: u32, value: u64) -> Result<(), HostError> {
    let _: &_ = &setup;
    match option {
        CHARON_OPTION_DEFER_ACCEPT => put!(unix, Duration::from_nanos(value), |time| {
            setup.unix.defer_accept = Some(time);
        }),
        CHARON_OPTION_FREE_BIND => put!(unix, switch(value)?, |on| {
            setup.unix.flags.set(UnixFlags::FREEBIND, on);
        }),
        CHARON_OPTION_TRANSPARENT => put!(unix, switch(value)?, |on| {
            setup.unix.flags.set(UnixFlags::TRANSPARENT, on);
        }),
        CHARON_OPTION_REPORT_DESTINATION => put!(unix, switch(value)?, |on| {
            setup.unix.flags.set(UnixFlags::PKTINFO, on);
        }),
        CHARON_OPTION_TRANSMIT_REPORTS => put!(target_os = "linux", switch(value)?, |on| {
            setup.linux.flags.set(LinuxFlags::TX_TIMESTAMP, on);
        }),
        CHARON_OPTION_TRANSMIT_CLOCK => put!(target_os = "linux", clock(value)?, |parts| {
            setup.linux.txtime = Some(transmit_clock(parts)?);
        }),
        CHARON_OPTION_TCP_TIMESTAMPS => put!(windows, switch(value)?, |on| {
            setup.windows.tcp_timestamps = Some(on);
        }),
        CHARON_OPTION_PROCESSOR => put!(windows, processor(value)?, |place| {
            let (group, numa_node, processor) = place;
            setup.windows.cpu_affinity = Some(CpuAffinity { group, processor, numa_node });
        }),
        CHARON_OPTION_FAIL_ON_ICMP_ERROR => put!(windows, switch(value)?, |on| {
            setup.windows.flags.set(WindowsFlags::FAIL_CONNECT_ON_ICMP_ERROR, on);
        }),
        CHARON_OPTION_RANDOM_PORT => {
            put!(any(windows, target_vendor = "apple"), switch(value)?, |on| {
                #[cfg(windows)]
                setup.windows.flags.set(WindowsFlags::RANDOMIZE_PORT, on);
                #[cfg(target_vendor = "apple")]
                setup.apple.flags.set(AppleFlags::RANDOMPORT, on);
            })
        }
        CHARON_OPTION_REUSE_UNICAST_PORT => put!(windows, switch(value)?, |on| {
            setup.windows.flags.set(WindowsFlags::REUSE_UNICASTPORT, on);
        }),
        CHARON_OPTION_PORT_SCALABILITY => put!(windows, switch(value)?, |on| {
            setup.windows.flags.set(WindowsFlags::PORT_SCALABILITY, on);
        }),
        CHARON_OPTION_INCOMING_CPU => put!(target_os = "linux", number(value)?, |cpu| {
            setup.linux.steering = Some(Steering::IncomingCpu(cpu));
        }),
        CHARON_OPTION_ROUTING_TABLE => put!(target_os = "freebsd", number(value)?, |table| {
            setup.freebsd.fib = Some(table);
        }),
        CHARON_OPTION_BOUND_INTERFACE => {
            put!(target_vendor = "apple", nonzero(value)?, |index| {
                setup.apple.bound_if = Some(index);
            })
        }
        CHARON_OPTION_SHARE_WITH_USER => put!(target_vendor = "apple", switch(value)?, |on| {
            setup.apple.flags.set(AppleFlags::REUSESHAREUID, on);
        }),
        _ => Err(invalid()),
    }
}

/// The clock, `CHARON_CLOCK_DEADLINE` and `CHARON_CLOCK_REPORT_ERRORS`.
fn clock(value: u64) -> Result<(u32, bool, bool), HostError> {
    let all = number(value)?;
    let clock = all & 15;
    let [deadline, errors] =
        [CHARON_CLOCK_DEADLINE, CHARON_CLOCK_REPORT_ERRORS].map(|flag| all & flag != 0);
    let rest = all & !(15 | CHARON_CLOCK_DEADLINE | CHARON_CLOCK_REPORT_ERRORS);
    let known = (CHARON_CLOCK_REALTIME..=CHARON_CLOCK_TAI).contains(&clock) && rest == 0;
    known.then_some((clock, deadline, errors)).ok_or_else(invalid)
}

#[cfg(target_os = "linux")]
fn transmit_clock((clock, deadline, errors): (u32, bool, bool)) -> Result<TxTime, HostError> {
    let mut flags = TxTimeFlags::empty();
    flags.set(TxTimeFlags::DEADLINE_MODE, deadline);
    flags.set(TxTimeFlags::REPORT_ERRORS, errors);
    let clock = match clock {
        CHARON_CLOCK_REALTIME => TxTimeClock::Realtime,
        CHARON_CLOCK_MONOTONIC => TxTimeClock::Monotonic,
        CHARON_CLOCK_BOOTTIME => TxTimeClock::Boottime,
        CHARON_CLOCK_TAI => TxTimeClock::Tai,
        _ => return Err(invalid()),
    };
    Ok(TxTime { clock, flags })
}

/// The group, NUMA node and number of a processor.
fn processor(value: u64) -> Result<(u16, u16, u8), HostError> {
    let [zero @ .., number] = value.to_be_bytes();
    let [a, b, group @ .., node_high, node_low, empty] = zero;
    if [a, b, empty] == [0; 3] {
        Ok((u16::from_be_bytes(group), u16::from_be_bytes([node_high, node_low]), number))
    } else {
        Err(invalid())
    }
}

/// An option that charon_set_option() or charon_set_option_name() would take too.
fn add_known(setup: &mut SocketSetup<'static>, option: SocketOption) -> Result<(), HostError> {
    let common = &mut setup.common;
    match option {
        SocketOption::TcpNoDelay(on) => common.flags.set(SocketFlags::NODELAY, on),
        SocketOption::KeepAlive(on) => common.flags.set(SocketFlags::KEEPALIVE, on),
        SocketOption::Linger(linger) => common.linger = Some(linger),
        SocketOption::RecvBuffer(size) => common.recv_buffer = Some(size),
        SocketOption::SendBuffer(size) => common.send_buffer = Some(size),
        SocketOption::Ttl(ttl) => common.ttl = Some(ttl),
        SocketOption::HopLimit(hops) => common.hop_limit = Some(hops),
        SocketOption::Tos(tos) => common.tos = Some(tos),
        SocketOption::TrafficClass(class) => common.traffic_class = Some(class),
        #[cfg(unix)]
        SocketOption::Unix(option) => match option {
            UnixOption::Congestion(name) => setup.unix.congestion = Some(name),
            UnixOption::NotSentLowat(bytes) => setup.unix.notsent_lowat = Some(bytes),
            UnixOption::RecvLowat(bytes) => setup.unix.rcvlowat = Some(bytes),
            UnixOption::MaxSegment(bytes) => setup.unix.maxseg = Some(bytes),
            _ => return Err(invalid()),
        },
        #[cfg(windows)]
        SocketOption::Windows(option) => match option {
            WindowsOption::AckFrequency(segments) => setup.windows.ack_frequency = Some(segments),
            WindowsOption::KeepAliveVals(times) => setup.windows.keepalive_vals = Some(times),
            WindowsOption::HyperV(_) | WindowsOption::Bluetooth(_) | _ => return Err(invalid()),
        },
        #[cfg(target_os = "linux")]
        SocketOption::Linux(option) => return add_linux(setup, option),
        #[cfg(target_os = "freebsd")]
        SocketOption::FreeBsd(option) => match option {
            FreeBsdOption::FunctionBlock(name) => setup.freebsd.function_block = Some(name),
            FreeBsdOption::UserCookie(cookie) => setup.freebsd.user_cookie = Some(cookie),
            FreeBsdOption::L2cap(_) | _ => return Err(invalid()),
        },
        #[cfg(target_vendor = "apple")]
        SocketOption::Apple(AppleOption::NoPush(on)) => setup.apple.nopush = Some(on),
        // The engine sets the others only on a socket that exists.
        _ => return Err(invalid()),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn add_linux(setup: &mut SocketSetup<'static>, option: LinuxOption) -> Result<(), HostError> {
    let linux = &mut setup.linux;
    match option {
        LinuxOption::BusyPoll(time) => linux.busy_poll = Some(time),
        LinuxOption::PreferBusyPoll(on) => linux.flags.set(LinuxFlags::PREFER_BUSY_POLL, on),
        LinuxOption::BusyPollBudget(packets) => linux.busy_poll_budget = Some(packets),
        LinuxOption::MaxPacingRate(rate) => linux.max_pacing_rate = Some(rate),
        LinuxOption::Mark(mark) => linux.mark = Some(mark),
        LinuxOption::Priority(priority) => linux.priority = Some(priority),
        LinuxOption::QuickAck(on) => linux.quickack = Some(on),
        LinuxOption::UserTimeout(time) => linux.user_timeout = Some(time),
        LinuxOption::ThinLinearTimeouts(on) => {
            linux.flags.set(LinuxFlags::THIN_LINEAR_TIMEOUTS, on);
        }
        LinuxOption::Cork(on) => linux.cork = Some(on),
        LinuxOption::Vsock(_)
        | LinuxOption::Netlink(_)
        | LinuxOption::Tipc(_)
        | LinuxOption::Packet(_)
        | LinuxOption::CanRaw(_)
        | LinuxOption::IsoTp(_)
        | LinuxOption::J1939(_)
        | LinuxOption::Wpan(_)
        | LinuxOption::Bluetooth(_)
        | _ => return Err(invalid()),
    }
    Ok(())
}

/// `CHARON_NAME_*` with its bytes, and the value that some have.
fn add_name(
    setup: &mut SocketSetup<'static>,
    number: u32,
    name: SetupName<'_>,
    value: u64,
) -> Result<(), HostError> {
    let bytes = match name {
        SetupName::Bytes(bytes) => bytes,
        SetupName::Group(group) => return add_group(setup, group, value),
    };
    match number {
        CHARON_NAME_CONGESTION | CHARON_NAME_TCP_STACK => {
            add_known(setup, name_option(number, bytes)?)
        }
        CHARON_NAME_DEVICE => {
            let valid = (1..=15).contains(&bytes.len()) && !bytes.contains(&0);
            let device = core::str::from_utf8(bytes).ok().filter(|_| valid);
            put!(target_os = "linux", device.ok_or_else(invalid)?, |device| {
                setup.linux.bind_to_device = Some(InterfaceName::new(device)?);
            })
        }
        CHARON_NAME_MULTICAST_GROUP => {
            let four = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
            let sixteen = || <[u8; 16]>::try_from(bytes).map(IpAddr::from);
            add_group(setup, four.or_else(|_| sixteen()).map_err(|_| invalid())?, value)
        }
        _ => Err(invalid()),
    }
}

/// Join a multicast group on an interface, as `CHARON_NAME_MULTICAST_GROUP` says.
fn add_group(
    setup: &mut SocketSetup<'static>,
    group: IpAddr,
    interface: u64,
) -> Result<(), HostError> {
    let interface = number(interface)?;
    if !group.is_multicast() {
        return Err(invalid());
    }
    setup.common.multicast_join = Some(match group {
        IpAddr::V4(group) => MulticastMembership::V4 { group, interface: interface.into() },
        IpAddr::V6(group) => MulticastMembership::V6 { group, interface_index: interface },
    });
    Ok(())
}

/// The bytes of an option that is one of `CHARON_NAME_*`.
#[derive(Debug, Clone, Copy)]
pub enum SetupName<'a> {
    /// As they are.
    Bytes(&'a [u8]),
    /// The address of a multicast group.
    Group(IpAddr),
}

/// An option of a new socket: its number, its value, and its name if it has one.
pub type SetupOption<'a> = (u32, u64, Option<SetupName<'a>>);

/// Add each option, of which none may occur twice.
pub(super) fn add_all<'a>(
    setup: &mut SocketSetup<'static>,
    options: impl Iterator<Item = Result<SetupOption<'a>, HostError>>,
) -> Result<(), HostError> {
    let (mut options_seen, mut names_seen) = (0_u64, 0_u64);
    for entry in options {
        let (number, value, name) = entry?;
        let bit = 1_u64.checked_shl(number).ok_or_else(invalid)?;
        let seen = if name.is_some() { &mut names_seen } else { &mut options_seen };
        if *seen & bit != 0 {
            return Err(invalid());
        }
        *seen |= bit;
        match name {
            Some(name) => add_name(setup, number, name, value)?,
            None if number < CHARON_OPTION_KEEP_ALIVE_IDLE => {
                add_known(setup, option(number, value)?)?;
            }
            None => add_common(setup, number, value)?,
        }
    }
    Ok(())
}

/// Start to create a socket as charon_socket() does, with the `count` options at `options`. They are
/// set before anything else can use the socket, and if one fails there is none. An option that this
/// system does not have is CHARON_ERROR_UNSUPPORTED, from here or in the completion. One that occurs
/// twice or that is only for charon_set_option() is CHARON_ERROR_INVALID_INPUT:
/// CHARON_OPTION_CONNECT_TIMEOUT, CHARON_OPTION_SERVICE_TYPE and those of VM sockets.
///
/// # Safety
///
/// As for charon_read(). `options` is readable for `count` options, and the bytes of each for their
/// length. They are copied.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_socket_with_options(
    engine: *const charon_engine,
    family: u32,
    kind: u32,
    flags: u32,
    options: *const charon_socket_option,
    count: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        if options.is_null() && count != 0 {
            return Err(invalid());
        }
        let options = (0..count).map(|index| {
            // SAFETY: as the caller promises.
            let entry = unsafe { options.wrapping_add(index).read() };
            let name = if entry.bytes.is_null() {
                None
            } else {
                // SAFETY: as the caller promises.
                Some(SetupName::Bytes(unsafe { bytes(entry.bytes, entry.len) }?))
            };
            Ok((entry.option, entry.value, name))
        });
        new_socket(family, kind, flags, options).map(Operation::Socket)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
