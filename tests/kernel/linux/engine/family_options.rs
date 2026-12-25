//! `SetOption` on sockets of other families than IP.

use core::assert_matches;
use core::num::NonZeroU32;
use core::time::Duration;
use std::os::fd::AsRawFd as _;

use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with, sockopt};

use super::*;
use crate::options::SocketOption;
use crate::options::linux::*;

/// A socket, or `None` if this kernel lacks the family.
fn socket(family: AddressFamily, kind: SocketType) -> Option<OwnedFd> {
    socket_of(family, kind, 0)
}

/// As [`socket`], for one protocol of the family; zero for the default.
fn socket_of(family: AddressFamily, kind: SocketType, protocol: u32) -> Option<OwnedFd> {
    let protocol = NonZeroU32::new(protocol).map(rustix::net::Protocol::from_raw);
    let made = socket_with(family, kind, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, protocol);
    if matches!(made, Err(rustix::io::Errno::AFNOSUPPORT | rustix::io::Errno::PROTONOSUPPORT)) {
        None
    } else {
        Some(made.expect("socket"))
    }
}

fn read<const N: usize>(socket: &OwnedFd, level: i32, name: i32) -> [u8; N] {
    let mut bytes = [0; N];
    let mut size = libc::socklen_t::try_from(N).expect("small");
    // SAFETY: the kernel writes at most `size` bytes, which `bytes` holds.
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), level, name, bytes.as_mut_ptr().cast(), &raw mut size)
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    bytes
}

/// Register the socket, set each option and hand back a duplicate to read from.
fn set_all(
    socket: &OwnedFd,
    options: &[LinuxOption],
    check: impl Fn(LinuxOption, TerminalOutcome),
) {
    each(&with_inline(), |engine| {
        let copy = socket.try_clone().expect("duplicate");
        let id = engine.register(adoptable(copy)).expect("register");
        for &option in options {
            let ticket = engine
                .submit(SyscallOp::SetOption {
                    target: id.into(),
                    option: SocketOption::Linux(option),
                })
                .expect("admitted");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            check(option, done.outcome);
        }
    });
}

fn done(option: LinuxOption, outcome: TerminalOutcome) {
    assert_eq!(outcome, TerminalOutcome::Completed(0), "{option:?}");
}

fn refused(option: LinuxOption, outcome: TerminalOutcome) {
    assert_matches!(outcome, TerminalOutcome::Failed { .. }, "{option:?}");
}

#[test]
fn vsock_options_reach_the_kernel() {
    // `include/uapi/linux/vm_sockets.h`.
    const SIZE: i32 = 0;
    const MIN: i32 = 1;
    const MAX: i32 = 2;
    const CONNECT_TIMEOUT: i32 = 6;
    use VsockOption as O;
    let Some(socket) = socket(AddressFamily::VSOCK, SocketType::STREAM) else { return };
    let size = |name| u64::from_ne_bytes(read(&socket, libc::AF_VSOCK, name));
    let time = || {
        let [seconds, micros]: [libc::c_long; 2] =
            bytemuck::cast(read::<{ size_of::<[libc::c_long; 2]>() }>(
                &socket,
                libc::AF_VSOCK,
                CONNECT_TIMEOUT,
            ));
        (seconds, micros)
    };
    let normal = time();
    let timeout = Duration::from_nanos(1_500_000_001);
    set_all(
        &socket,
        &[
            O::BufferMax(1 << 20),
            O::BufferMin(4096),
            O::BufferSize(1 << 19),
            O::ConnectTimeout(timeout),
        ]
        .map(LinuxOption::Vsock),
        done,
    );
    assert_eq!(size(MAX), 1 << 20);
    assert_eq!(size(MIN), 4096);
    assert_eq!(size(SIZE), 1 << 19);
    // The kernel keeps the time in timer ticks and rounds it up.
    let (seconds, micros) = time();
    assert_eq!(seconds, 1);
    assert!((500_000..=520_000).contains(&micros), "{micros}");
    // Above the largest size the kernel takes the largest, without an error.
    set_all(
        &socket,
        &[O::BufferSize(1 << 30), O::ConnectTimeout(Duration::ZERO)].map(LinuxOption::Vsock),
        done,
    );
    assert_eq!(size(SIZE), 1 << 20);
    assert_eq!(time(), normal);
    let endless = LinuxOption::Vsock(O::ConnectTimeout(Duration::MAX));
    set_all(&socket, &[endless], |_, outcome| {
        assert!(matches!(outcome, TerminalOutcome::Failed { .. }), "{outcome:?}");
    });
}

#[test]
fn netlink_options_reach_the_kernel() {
    use NetlinkOption as O;
    // `RTNLGRP_LINK`, which needs no privilege.
    const LINK: NonZeroU32 = NonZeroU32::MIN;
    let socket = socket(AddressFamily::NETLINK, SocketType::RAW).expect("netlink");
    let value = |name| u32::from_ne_bytes(read(&socket, libc::SOL_NETLINK, name));
    let flags = [libc::NETLINK_EXT_ACK, libc::NETLINK_CAP_ACK, libc::NETLINK_GET_STRICT_CHK];
    for on in [true, false] {
        let group = if on { O::Join(LINK) } else { O::Leave(LINK) };
        let options = [group, O::ExtendedAck(on), O::CapAck(on), O::StrictCheck(on)];
        set_all(&socket, &options.map(LinuxOption::Netlink), done);
        assert_eq!(value(libc::NETLINK_LIST_MEMBERSHIPS) & 1, u32::from(on));
        assert_eq!(flags.map(value), [u32::from(on); 3]);
    }
    let unknown = LinuxOption::Netlink(O::Join(NonZeroU32::MAX));
    set_all(&socket, &[unknown], |_, outcome| {
        assert_matches!(outcome, TerminalOutcome::Failed { error, .. } if error.os_code() == libc::EINVAL);
    });
}

#[test]
fn tipc_options_reach_the_kernel() {
    use TipcImportance as I;
    // `include/uapi/linux/tipc.h`.
    const IMPORTANCE: i32 = 127;
    const CONN_TIMEOUT: i32 = 130;
    let Some(socket) = socket(AddressFamily::TIPC, SocketType::SEQPACKET) else { return };
    let value = |name| u32::from_ne_bytes(read(&socket, libc::SOL_TIPC, name));
    for (importance, raw) in [(I::Critical, 3), (I::High, 2), (I::Medium, 1), (I::Low, 0)] {
        set_all(&socket, &[LinuxOption::Tipc(TipcOption::Importance(importance))], done);
        assert_eq!(value(IMPORTANCE), raw);
    }
    let timeout = TipcOption::ConnectTimeout(Duration::from_micros(1_500_001));
    set_all(&socket, &[LinuxOption::Tipc(timeout)], done);
    assert_eq!(value(CONN_TIMEOUT), 1501);
}

#[test]
fn an_option_refuses_a_socket_of_another_family() {
    let strict = SocketOption::Linux(LinuxOption::Netlink(NetlinkOption::StrictCheck(true)));
    let size = SocketOption::Linux(LinuxOption::Vsock(VsockOption::BufferMin(1)));
    let importance = TipcOption::Importance(TipcImportance::High);
    let importance = SocketOption::Linux(LinuxOption::Tipc(importance));
    let bypass = SocketOption::Linux(LinuxOption::Packet(PacketOption::QdiscBypass(true)));
    let loopback = SocketOption::Linux(LinuxOption::CanRaw(CanRawOption::Loopback(false)));
    each(&with_inline(), |engine| {
        let (_listener, address) = listener();
        let tcp = std::net::TcpStream::connect(address).expect("connect");
        let tcp = engine.register(adoptable(tcp)).expect("register TCP");
        let netlink = socket(AddressFamily::NETLINK, SocketType::RAW).expect("netlink");
        let borrowed = netlink.try_clone().expect("duplicate");
        let netlink = engine.register(adoptable(netlink)).expect("register netlink");
        for (target, option) in [
            (tcp.into(), strict),
            (tcp.into(), size),
            (tcp.into(), importance),
            (tcp.into(), bypass),
            (netlink.into(), loopback),
            (netlink.into(), size),
            (netlink.into(), SocketOption::TcpNoDelay(true)),
            (borrowed.as_fd().into(), strict),
        ] {
            let rejected = engine
                .submit(SyscallOp::SetOption { target, option })
                .expect_err("another family or a borrowed socket");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput, "{option:?}");
        }
        assert_eq!(sockopt::socket_type(&borrowed), Ok(SocketType::RAW));
    });
}

/// What `ip` prints about the interface.
fn ip(arguments: &str) -> String {
    let output =
        std::process::Command::new("ip").args(arguments.split(' ')).output().expect("run ip");
    assert!(output.status.success(), "ip {arguments}: {output:?}");
    String::from_utf8(output.stdout).expect("text")
}

#[test]
#[ignore = "requires root in a disposable network namespace"]
fn packet_options_reach_the_kernel() {
    use PacketMembership as M;
    use PacketOption as O;
    const GROUP: [u8; 6] = [0x01, 0x00, 0x5e, 0x12, 0x34, 0x56];
    ip("link add chopt0 type dummy");
    ip("link set chopt0 up");
    let index = ip("-o link show chopt0");
    let index = index.split(':').next().expect("index").parse().expect("number");
    let index = crate::net::InterfaceIndex::new(index).expect("positive");
    let socket = socket(AddressFamily::PACKET, SocketType::RAW).expect("packet socket");
    let set = |option| set_all(&socket, &[LinuxOption::Packet(option)], done);
    for (frames, shown) in [
        (M::Promiscuous, "promiscuity 1"),
        (M::AllMulticast, "allmulti 1"),
        (M::Multicast(GROUP), "01:00:5e:12:34:56"),
    ] {
        let active = || {
            let state = ip("-d link show chopt0") + &ip("maddress show dev chopt0");
            state.contains(shown)
        };
        assert!(!active(), "{frames:?}");
        set(O::Join(index, frames));
        assert!(active(), "{frames:?}");
        set(O::Leave(index, frames));
        assert!(!active(), "{frames:?}");
    }
    for on in [1, 0] {
        for (option, name) in [
            (O::QdiscBypass(on == 1), libc::PACKET_QDISC_BYPASS),
            (O::IgnoreOutgoing(on == 1), libc::PACKET_IGNORE_OUTGOING),
        ] {
            set(option);
            assert_eq!(i32::from_ne_bytes(read(&socket, libc::SOL_PACKET, name)), on);
        }
    }
}

#[test]
fn raw_can_options_reach_the_kernel() {
    use CanRawOption as O;
    const CAN_RAW: u32 = 1;
    const SOL_CAN_RAW: i32 = 101;
    let Some(socket) = socket_of(AddressFamily::CAN, SocketType::RAW, CAN_RAW) else { return };
    let value = |name| u32::from_ne_bytes(read(&socket, SOL_CAN_RAW, name));
    for on in [false, true, false] {
        let options = [O::Loopback(on), O::ReceiveOwn(on), O::FdFrames(on), O::JoinFilters(on)];
        set_all(&socket, &options.map(LinuxOption::CanRaw), done);
        assert_eq!([3, 4, 5, 6].map(value), [u32::from(on); 4]);
    }
    set_all(&socket, &[LinuxOption::CanRaw(O::ErrorFilter(0x1ff))], done);
    assert_eq!(value(2), 0x1ff);
}

#[test]
fn iso_tp_options_reach_the_kernel() {
    use IsoTpOption as O;
    const CAN_ISOTP: u32 = 6;
    const SOL_CAN_ISOTP: i32 = 106;
    let Some(socket) = socket_of(AddressFamily::CAN, SocketType::DGRAM, CAN_ISOTP) else {
        return;
    };
    let flow = O::FlowControl { block_size: 4, separation: 0xf3, max_wait_frames: 2 };
    set_all(&socket, &[LinuxOption::IsoTp(flow)], done);
    assert_eq!(read(&socket, SOL_CAN_ISOTP, 2), [4, 0xf3, 2]);
    let fast = |length| IsoTpFrames::Fd { length, bit_rate_switch: true };
    for (frames, stored) in [(fast(64), [72, 64, 1]), (IsoTpFrames::Classic, [16, 8, 0])] {
        set_all(&socket, &[LinuxOption::IsoTp(O::Frames(frames))], done);
        assert_eq!(read(&socket, SOL_CAN_ISOTP, 5), stored);
    }
    // 63 bytes is no CAN FD length.
    set_all(&socket, &[LinuxOption::IsoTp(O::Frames(fast(63)))], refused);
    assert_eq!(read(&socket, SOL_CAN_ISOTP, 5), [16, 8, 0]);
}

#[test]
fn j1939_options_reach_the_kernel() {
    const CAN_J1939: u32 = 7;
    let Some(socket) = socket_of(AddressFamily::CAN, SocketType::DGRAM, CAN_J1939) else {
        return;
    };
    let priority = |value| LinuxOption::J1939(J1939Option::SendPriority(value));
    for value in [2, 7] {
        set_all(&socket, &[priority(value)], done);
        assert_eq!(i32::from_ne_bytes(read(&socket, 107, 3)), i32::from(value));
    }
    set_all(&socket, &[priority(8)], refused);
    assert_eq!(i32::from_ne_bytes(read(&socket, 107, 3)), 7);
}

#[test]
fn wpan_ack_option_reaches_the_kernel() {
    let Some(socket) = socket(AddressFamily::IEEE802154, SocketType::DGRAM) else { return };
    for on in [false, true] {
        set_all(&socket, &[LinuxOption::Wpan(WpanOption::RequestAck(on))], done);
        assert_eq!(i32::from_ne_bytes(read(&socket, 0, 0)), i32::from(on));
    }
}

#[test]
#[ignore = "requires CAP_NET_RAW in the initial network namespace"]
fn wpan_security_options_reach_the_kernel() {
    use WpanOption as O;
    let socket = socket(AddressFamily::IEEE802154, SocketType::DGRAM).expect("802.15.4 socket");
    for (option, name, stored) in [
        (O::Security(WpanSecurity::On), 1, 1),
        (O::Security(WpanSecurity::Off), 1, 2),
        (O::Security(WpanSecurity::Interface), 1, 0),
        (O::SecurityLevel(Some(5)), 2, 5),
        (O::SecurityLevel(None), 2, -1),
    ] {
        set_all(&socket, &[LinuxOption::Wpan(option)], done);
        assert_eq!(i32::from_ne_bytes(read(&socket, 0, name)), stored, "{option:?}");
    }
    set_all(&socket, &[LinuxOption::Wpan(O::SecurityLevel(Some(8)))], refused);
}

#[test]
fn bluetooth_options_reach_the_kernel() {
    use BluetoothOption as O;
    use BluetoothSecurity as S;
    const SOL_BLUETOOTH: i32 = 274;
    const SOL_L2CAP: i32 = 6;
    const RFCOMM: u32 = 3;
    for (kind, protocol) in [(SocketType::SEQPACKET, 0), (SocketType::STREAM, RFCOMM)] {
        let Some(socket) = socket_of(AddressFamily::BLUETOOTH, kind, protocol) else { continue };
        for (security, level) in [(S::Medium, 2), (S::High, 3), (S::Fips, 4), (S::Low, 1)] {
            // RFCOMM knows no FIPS level.
            let check = if (protocol, level) == (RFCOMM, 4) { refused } else { done };
            set_all(&socket, &[LinuxOption::Bluetooth(O::Security(security))], check);
            if (protocol, level) != (RFCOMM, 4) {
                assert_eq!(read::<2>(&socket, SOL_BLUETOOTH, 4)[0], level);
            }
        }
    }

    let Some(socket) = socket(AddressFamily::BLUETOOTH, SocketType::SEQPACKET) else { return };
    let size = [LinuxOption::Bluetooth(O::ReceiveMtu(700))];
    set_all(&socket, &size, refused);
    // Until it is bound to an LE address, the socket is a classic one.
    let options = || bytemuck::cast::<[u8; 12], [u16; 6]>(read(&socket, SOL_L2CAP, 1));
    let before = options();
    set_all(&socket, &[LinuxOption::Bluetooth(O::ClassicReceiveMtu(900))], done);
    let mut after = before;
    after[1] = 900;
    assert_eq!(options(), after, "nothing else changes");
    set_all(&socket, &[LinuxOption::Bluetooth(O::ClassicReceiveMtu(1))], refused);
    set_all(&socket, &[LinuxOption::Bluetooth(O::DeferSetup(true))], refused);
    // `struct sockaddr_l2` for any LE public address: family, PSM, address, channel, type.
    let mut any = [0_u8; 14];
    any[..2].copy_from_slice(&31_u16.to_ne_bytes());
    any[12] = 1;
    // SAFETY: the kernel reads the 14 bytes that `any` holds.
    let bound = unsafe { libc::bind(socket.as_raw_fd(), any.as_ptr().cast(), 14) };
    assert_eq!(bound, 0, "{}", std::io::Error::last_os_error());
    set_all(&socket, &size, done);
    assert_eq!(u16::from_ne_bytes(read(&socket, SOL_BLUETOOTH, 13)), 700);
    set_all(&socket, &[LinuxOption::Bluetooth(O::ClassicReceiveMtu(900))], refused);
    for defer in [true, false] {
        set_all(&socket, &[LinuxOption::Bluetooth(O::DeferSetup(defer))], done);
        assert_eq!(u32::from_ne_bytes(read(&socket, SOL_BLUETOOTH, 7)), u32::from(defer));
    }
    // Older kernels leave the size to the peer.
    set_all(&socket, &[LinuxOption::Bluetooth(O::SendMtu(600))], |option, outcome| {
        assert_matches!(
            outcome,
            TerminalOutcome::Completed(0) | TerminalOutcome::Failed { .. },
            "{option:?}"
        );
    });
}
