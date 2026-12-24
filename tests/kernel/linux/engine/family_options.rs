//! `SetOption` on sockets of other families than IP.

use core::assert_matches;
use core::num::NonZeroU32;
use core::time::Duration;
use std::os::fd::AsRawFd as _;

use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with, sockopt};

use super::*;
use crate::options::SocketOption;
use crate::options::linux::{LinuxOption, NetlinkOption, TipcImportance, TipcOption, VsockOption};

/// A socket, or `None` if this kernel lacks the family.
fn socket(family: AddressFamily, kind: SocketType) -> Option<OwnedFd> {
    let made = socket_with(family, kind, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, None);
    if matches!(made, Err(rustix::io::Errno::AFNOSUPPORT)) {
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
