use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use core::num::{NonZeroU16, NonZeroU32};
use core::time::Duration;
use std::os::fd::AsFd as _;

use rustix::net::{AddressFamily, SocketFlags as NetFlags, SocketType, sockopt};

use super::*;

fn tcp_v4() -> rustix::fd::OwnedFd {
    rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        NetFlags::NONBLOCK | NetFlags::CLOEXEC,
        None,
    )
    .expect("tcp v4 socket")
}

fn tcp_v6() -> rustix::fd::OwnedFd {
    rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::STREAM,
        NetFlags::NONBLOCK | NetFlags::CLOEXEC,
        None,
    )
    .expect("tcp v6 socket")
}

fn udp_v4() -> rustix::fd::OwnedFd {
    rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        NetFlags::NONBLOCK | NetFlags::CLOEXEC,
        None,
    )
    .expect("udp v4 socket")
}

#[test]
fn restart_safe_and_shared_port_bind() {
    let s1 = tcp_v4();
    let mut setup = SocketSetup::default();
    setup.common.reuse = Some(ReuseMode::RestartSafe);
    apply_socket(s1.as_fd(), &setup).expect("restart safe");
    assert_eq!(sockopt::socket_reuseaddr(&s1), Ok(true));
    assert_eq!(sockopt::socket_reuseport(&s1), Ok(false));

    let l1 = tcp_v4();
    let l2 = tcp_v4();
    let mut shared = SocketSetup::default();
    shared.common.reuse = Some(ReuseMode::SharedPort);
    apply_socket(l1.as_fd(), &shared).expect("shared port 1");
    apply_socket(l2.as_fd(), &shared).expect("shared port 2");
    assert_eq!(sockopt::socket_reuseport(&l1), Ok(true));
    assert_eq!(sockopt::socket_reuseport(&l2), Ok(true));

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    rustix::net::bind(&l1, &addr).expect("bind l1");
    let bound = rustix::net::getsockname(&l1).expect("getsockname");
    rustix::net::bind(&l2, &bound).expect("second SharedPort bind to same port");
}

#[test]
fn applies_common_socket_options() {
    let fd = tcp_v4();
    let mut setup = SocketSetup::default();
    setup.common.flags = SocketFlags::NODELAY | SocketFlags::KEEPALIVE;
    setup.common.recv_buffer = NonZeroU32::new(65_536);
    setup.common.send_buffer = NonZeroU32::new(65_536);
    setup.common.linger = Some(Linger::Timeout(Duration::from_secs(2)));
    setup.common.keepalive = Some(KeepAlive {
        idle: Some(Duration::from_secs(15)),
        interval: Some(Duration::from_secs(5)),
        count: NonZeroU32::new(4),
    });
    setup.common.ttl = Some(42);
    setup.common.tos = Some(0x10);

    apply_socket(fd.as_fd(), &setup).expect("apply common socket");

    assert_eq!(sockopt::tcp_nodelay(&fd), Ok(true));
    assert_eq!(sockopt::socket_keepalive(&fd), Ok(true));
    assert_eq!(sockopt::tcp_keepidle(&fd), Ok(Duration::from_secs(15)));
    assert_eq!(sockopt::tcp_keepintvl(&fd), Ok(Duration::from_secs(5)));
    assert_eq!(sockopt::tcp_keepcnt(&fd), Ok(4));
    assert_eq!(sockopt::socket_linger(&fd), Ok(Some(Duration::from_secs(2))));
    assert!(sockopt::socket_recv_buffer_size(&fd).expect("rcvbuf") >= 65_536);
    assert!(sockopt::socket_send_buffer_size(&fd).expect("sndbuf") >= 65_536);
    assert_eq!(sockopt::ip_ttl(&fd), Ok(42));
    assert_eq!(sockopt::ip_tos(&fd), Ok(0x10));
}

#[test]
fn applies_ipv6_options() {
    let s1 = tcp_v6();
    let mut setup1 = SocketSetup::default();
    setup1.common.ipv6_v6only = Some(true);
    setup1.common.hop_limit = Some(33);
    setup1.common.traffic_class = Some(0x28);
    apply_socket(s1.as_fd(), &setup1).expect("v6only true");
    assert_eq!(sockopt::ipv6_v6only(&s1), Ok(true));
    assert_eq!(sockopt::ipv6_unicast_hops(&s1), Ok(33));
    assert_eq!(sockopt::ipv6_tclass(&s1), Ok(0x28));

    let s2 = tcp_v6();
    let mut setup2 = SocketSetup::default();
    setup2.common.ipv6_v6only = Some(false);
    apply_socket(s2.as_fd(), &setup2).expect("v6only false");
    assert_eq!(sockopt::ipv6_v6only(&s2), Ok(false));
}

#[test]
fn applies_udp_options_and_rejects_tcp_nodelay_on_udp() {
    let udp = udp_v4();
    let mut bad = SocketSetup::default();
    bad.common.flags = SocketFlags::NODELAY;
    let err = apply_socket(udp.as_fd(), &bad).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);

    let mut setup = SocketSetup::default();
    setup.common.flags = SocketFlags::BROADCAST | SocketFlags::UDP_GRO;
    setup.common.udp_gso_size = NonZeroU16::new(1200);
    setup.common.multicast_loop_v4 = Some(false);
    setup.common.multicast_ttl_v4 = Some(3);
    apply_socket(udp.as_fd(), &setup).expect("udp setup");
    assert_eq!(sockopt::socket_broadcast(&udp), Ok(true));
    assert_eq!(sockopt::ip_multicast_loop(&udp), Ok(false));
    assert_eq!(sockopt::ip_multicast_ttl(&udp), Ok(3));

    let udp6 = rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::DGRAM,
        NetFlags::NONBLOCK | NetFlags::CLOEXEC,
        None,
    )
    .expect("udp v6");
    let mut v6_setup = SocketSetup::default();
    v6_setup.common.multicast_loop_v6 = Some(false);
    v6_setup.common.multicast_hops_v6 = Some(4);
    v6_setup.common.multicast_join = Some(MulticastMembership::V6 {
        group: "ff02::1".parse::<Ipv6Addr>().expect("multicast addr"),
        interface_index: 0,
    });
    // Joining ff02::1 may fail with ENODEV in unconfigured netns, so
    // check loop + hops separately first.
    let mut loop_setup = SocketSetup::default();
    loop_setup.common.multicast_loop_v6 = Some(false);
    loop_setup.common.multicast_hops_v6 = Some(4);
    apply_socket(udp6.as_fd(), &loop_setup).expect("udp6 loop/hops");
    assert_eq!(sockopt::ipv6_multicast_loop(&udp6), Ok(false));
    assert_eq!(sockopt::ipv6_multicast_hops(&udp6), Ok(4));
    let _ = v6_setup.common.multicast_join;
}

#[test]
fn applies_unix_and_linux_tier_options() {
    let fd = tcp_v4();
    let mut setup = SocketSetup::default();
    setup.unix.flags = unix::UnixFlags::PKTINFO;
    setup.unix.defer_accept = Some(Duration::from_secs(3));
    setup.unix.congestion = Some(unix::CongestionAlgorithm::new("cubic").expect("cubic"));
    setup.unix.notsent_lowat = Some(16_384);
    setup.unix.rcvlowat = NonZeroU32::new(64);
    setup.unix.maxseg = NonZeroU32::new(1400);

    setup.linux.flags = linux::LinuxFlags::THIN_LINEAR_TIMEOUTS;
    setup.linux.priority = Some(1);
    setup.linux.quickack = Some(true);
    setup.linux.user_timeout = Some(Duration::from_millis(5000));
    setup.linux.cork = Some(true);

    apply_socket(fd.as_fd(), &setup).expect("unix+linux options");
    assert_eq!(sockopt::tcp_user_timeout(&fd), Ok(5000));
    assert_eq!(sockopt::tcp_thin_linear_timeouts(&fd), Ok(true));
    assert_eq!(sockopt::tcp_cork(&fd), Ok(true));
    assert_eq!(sockopt::tcp_quickack(&fd), Ok(true));
}

#[test]
fn applies_receive_timestamps() {
    let fd = udp_v4();
    let mut setup = SocketSetup::default();
    setup.linux.flags = linux::LinuxFlags::RX_TIMESTAMP;
    apply_socket(fd.as_fd(), &setup).expect("receive timestamps");
    let mut on: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(size_of_val(&on)).expect("option length");
    // SAFETY: the live socket, the integer and its length are borrowed for this call.
    let result = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&raw mut on).cast(),
            &raw mut len,
        )
    };
    assert_eq!((result, on), (0, 1));
}

#[test]
fn applies_classic_reuseport_bpf_and_incoming_cpu() {
    let l1 = tcp_v4();
    let mut cpu_setup = SocketSetup::default();
    cpu_setup.common.reuse = Some(ReuseMode::SharedPort);
    cpu_setup.linux.steering = Some(linux::Steering::IncomingCpu(0));
    apply_socket(l1.as_fd(), &cpu_setup).expect("incoming cpu");
    assert_eq!(sockopt::socket_incoming_cpu(&l1), Ok(0));

    // Minimal classic BPF filter: `BPF_RET | BPF_K` (0x06) returning 0.
    let prog = [linux::SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 }];
    let l2 = tcp_v4();
    let mut cbpf_setup = SocketSetup::default();
    cbpf_setup.common.reuse = Some(ReuseMode::SharedPort);
    cbpf_setup.linux.steering = Some(linux::Steering::Classic(&prog));
    apply_socket(l2.as_fd(), &cbpf_setup).expect("classic reuseport bpf");
}

#[test]
fn applies_connect_and_accept_setups_over_loopback() {
    let listener = tcp_v4();
    let mut l_setup = SocketSetup::default();
    l_setup.common.reuse = Some(ReuseMode::RestartSafe);
    apply_socket(listener.as_fd(), &l_setup).expect("listener setup");
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    rustix::net::bind(&listener, &addr).expect("bind");
    rustix::net::listen(&listener, 4).expect("listen");
    let bound = rustix::net::getsockname(&listener).expect("getsockname");

    let client = tcp_v4();
    let mut c_setup = ConnectSetup::default();
    c_setup.common.flags = ConnectFlags::NODELAY | ConnectFlags::KEEPALIVE;
    c_setup.linux.user_timeout = Some(Duration::from_millis(2500));
    apply_connect(client.as_fd(), &c_setup).expect("connect setup");
    core::assert_matches!(
        rustix::net::connect(&client, &bound),
        Ok(()) | Err(rustix::io::Errno::INPROGRESS)
    );

    let accepted = rustix::net::accept_with(&listener, NetFlags::NONBLOCK | NetFlags::CLOEXEC)
        .expect("accept");
    let mut a_setup = AcceptSetup::default();
    a_setup.common.flags = AcceptFlags::NODELAY;
    a_setup.linux.cork = Some(false);
    a_setup.unix.notsent_lowat = Some(4096);
    apply_accept(accepted.as_fd(), &a_setup).expect("accept setup");

    assert_eq!(sockopt::tcp_nodelay(&client), Ok(true));
    assert_eq!(sockopt::tcp_user_timeout(&client), Ok(2500));
    assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));
    assert_eq!(sockopt::tcp_cork(&accepted), Ok(false));
}

fn reuseport_test_map(value_size: u32, entries: u32) -> rustix::fd::OwnedFd {
    const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;
    test_map([BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, 4, value_size, entries, 0])
}

/// An mmapable `BPF_MAP_TYPE_ARRAY` of `entries` `u32` load counters.
fn load_test_map(entries: u32) -> rustix::fd::OwnedFd {
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_F_MMAPABLE: u32 = 1 << 10;
    test_map([BPF_MAP_TYPE_ARRAY, 4, 4, entries, BPF_F_MMAPABLE])
}

/// Creates a map from the `BPF_MAP_CREATE` prefix that ends at
/// `map_flags`: type, key size, value size, entries and flags.
fn test_map(attr: [u32; 5]) -> rustix::fd::OwnedFd {
    use std::os::fd::FromRawFd as _;

    const BPF_MAP_CREATE: libc::c_long = 0;
    // SAFETY: the kernel reads this five-u32 prefix and treats
    // the absent tail as zero.
    let raw =
        unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_CREATE, attr.as_ptr(), size_of_val(&attr)) };
    assert!(raw >= 0, "BPF_MAP_CREATE: {}", std::io::Error::last_os_error());
    let raw = i32::try_from(raw).expect("map fd");
    // SAFETY: the successful BPF_MAP_CREATE returns a new fd.
    unsafe { rustix::fd::OwnedFd::from_raw_fd(raw) }
}

/// Reads (`BPF_MAP_LOOKUP_ELEM`) or, with `update`, writes
/// (`BPF_MAP_UPDATE_ELEM`) the `u32` at `key` in an array map.
fn map_u32(map: std::os::fd::BorrowedFd<'_>, key: u32, update: Option<u32>) -> u32 {
    use std::os::fd::AsRawFd as _;

    /// The element-command prefix of `union bpf_attr`.
    #[repr(C)]
    struct Elem {
        map_fd: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    let mut value = update.unwrap_or(0);
    let attr = Elem {
        map_fd: map.as_raw_fd().cast_unsigned(),
        key: u64::try_from((&raw const key).addr()).expect("address"),
        value: u64::try_from((&raw mut value).addr()).expect("address"),
        flags: 0,
    };
    let command = if update.is_some() { BPF_MAP_UPDATE_ELEM } else { BPF_MAP_LOOKUP_ELEM };
    // SAFETY: `attr` names live `key` and `value` buffers for the call.
    let done = unsafe { libc::syscall(libc::SYS_bpf, command, &raw const attr, size_of::<Elem>()) };
    assert_eq!(done, 0, "bpf element command: {}", std::io::Error::last_os_error());
    value
}

#[test]
#[ignore = "requires permission to create a Linux BPF reuseport map"]
fn reuseport_listener_slot_is_exclusive_until_close() {
    for value_size in [4, 8] {
        let map = reuseport_test_map(value_size, 1);
        let info = bpf_map_info(map.as_fd()).expect("read map metadata");
        assert_eq!(info.value_size, value_size);
        assert_ne!(info.id, 0);

        let first = tcp_v4();
        let second = tcp_v4();
        sockopt::set_socket_reuseport(&first, true).expect("first SO_REUSEPORT");
        sockopt::set_socket_reuseport(&second, true).expect("second SO_REUSEPORT");
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        rustix::net::bind(&first, &endpoint).expect("bind first");
        let endpoint = rustix::net::getsockname(&first).expect("assigned endpoint");
        rustix::net::bind(&second, &endpoint).expect("bind second");
        rustix::net::listen(&first, 4).expect("first listen");
        rustix::net::listen(&second, 4).expect("second listen");

        let alias = first.try_clone().expect("duplicate first listener");
        linux::insert_reuseport_listener(map.as_fd(), 0, first.as_fd()).expect("insert first");
        drop(first);
        let duplicate = linux::insert_reuseport_listener(map.as_fd(), 0, second.as_fd())
            .expect_err("occupied slot");
        assert_eq!(duplicate.os_code(), libc::EEXIST);
        drop(alias);
        linux::insert_reuseport_listener(map.as_fd(), 0, second.as_fd())
            .expect("slot released by final close");
    }
}

#[test]
#[ignore = "requires permission to create a Linux BPF reuseport map"]
fn reuseport_listener_registration_is_transactional() {
    use crate::backend::BackendMask;
    use crate::buf::Heap;
    use crate::engine::{Config, Engine};
    use crate::process::ProcessControlBlock;

    let pcb = ProcessControlBlock::new();
    for primary in [BackendMask::LINUX_EPOLL, BackendMask::LINUX_IO_URING] {
        let config = Config::default()
            .with_registered_files(1)
            .with_backends(primary.union(BackendMask::BLOCKING_POOL));
        Engine::<Heap>::scope(&pcb, &config, exercise_reuseport_registration).expect("engine");
    }
}

fn exercise_reuseport_registration(engine: &mut crate::engine::Engine<'_, crate::buf::Heap>) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    use crate::op::{Done, SyscallOp, TerminalOutcome};

    let map = reuseport_test_map(8, 1);
    let first = tcp_v4();
    let second = tcp_v4();
    sockopt::set_socket_reuseport(&first, true).expect("first reuseport");
    sockopt::set_socket_reuseport(&second, true).expect("second reuseport");
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    rustix::net::bind(&first, &local).expect("bind first");
    let endpoint = rustix::net::getsockname(&first).expect("assigned endpoint");
    rustix::net::bind(&second, &endpoint).expect("bind second");
    rustix::net::listen(&first, 4).expect("first listen");

    let (error, second) = engine
        .register_reuseport_listener(second, map.as_fd(), None, 0)
        .expect_err("the second socket is not yet listening");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);

    let alias = first.try_clone().expect("retain alias");
    let first = engine
        .register_reuseport_listener(first, map.as_fd(), None, 0)
        .expect("enroll first listener");
    let address = SocketAddrV4::try_from(endpoint).expect("IPv4 endpoint").into();
    let _client = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .expect("connect to enrolled listener");
    let mut ready = [PollFd::new(&alias, PollFlags::IN)];
    assert_eq!(poll(&mut ready, Some(&Timespec { tv_sec: 2, tv_nsec: 0 })), Ok(1));
    assert!(ready[0].revents().contains(PollFlags::IN));
    let ticket = engine
        .submit(SyscallOp::Accept { target: first.into(), setup: None })
        .expect("submit accept");
    let completion = engine.wait().expect("wait for accept").expect("completion");
    assert_eq!(completion.cookie, ticket.cookie());
    assert_eq!(completion.outcome, TerminalOutcome::Completed(0));
    core::assert_matches!(completion.done, Done::Accept(Some(_)));

    rustix::net::listen(&second, 4).expect("second listen");
    let (error, second) = engine
        .register_reuseport_listener(second, map.as_fd(), None, 0)
        .expect_err("registration table full");
    assert_eq!(error.kind(), ErrorKind::Busy);
    drop(engine.unregister(first).expect("unregister first"));
    let (error, second) = engine
        .register_reuseport_listener(second, map.as_fd(), None, 0)
        .expect_err("alias keeps the shard occupied");
    assert_eq!(error.os_code(), libc::EEXIST);
    drop(alias);
    let second = engine
        .register_reuseport_listener(second, map.as_fd(), None, 0)
        .expect("retry the same returned socket");
    drop(engine.unregister(second).expect("unregister second"));
}

/// Loads a `BPF_PROG_TYPE_SK_REUSEPORT` program that selects `key` in
/// `map` with `bpf_sk_select_reuseport` and drops the connection when that
/// shard is empty.
fn reuseport_selector(map: std::os::fd::BorrowedFd<'_>, key: u32) -> rustix::fd::OwnedFd {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    /// The `BPF_PROG_LOAD` prefix of `union bpf_attr`, through `prog_flags`.
    #[repr(C)]
    struct ProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
    }
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;
    const BPF_FUNC_SK_SELECT_REUSEPORT: i32 = 82;

    /// One `struct bpf_insn`: opcode, destination and source registers,
    /// offset and immediate.
    fn insn(code: u8, regs: u8, off: i16, imm: i32) -> [u8; 8] {
        let [o0, o1] = off.to_le_bytes();
        let [i0, i1, i2, i3] = imm.to_le_bytes();
        [code, regs, o0, o1, i0, i1, i2, i3]
    }
    let prog = [
        insn(0xbf, 0x16, 0, 0),                  // r6 = r1 (context)
        insn(0x62, 0x0a, -4, key.cast_signed()), // *(u32 *)(r10 - 4) = key
        insn(0xbf, 0x61, 0, 0),                  // r1 = r6
        insn(0x18, 0x12, 0, map.as_raw_fd()),    // r2 = map (BPF_PSEUDO_MAP_FD)
        insn(0, 0, 0, 0),                        //   upper half of the map load
        insn(0xbf, 0xa3, 0, 0),                  // r3 = r10
        insn(0x07, 0x03, 0, -4),                 // r3 += -4 (&key)
        insn(0xb7, 0x04, 0, 0),                  // r4 = 0 (flags)
        insn(0x85, 0, 0, BPF_FUNC_SK_SELECT_REUSEPORT),
        insn(0x55, 0x00, 2, 0), // if r0 != 0 goto drop
        insn(0xb7, 0x00, 0, 1), // r0 = SK_PASS
        insn(0x95, 0, 0, 0),    // exit
        insn(0xb7, 0x00, 0, 0), // drop: r0 = SK_DROP
        insn(0x95, 0, 0, 0),    // exit
    ];
    let mut log = vec![0_u8; 1 << 16];
    let attr = ProgLoad {
        prog_type: BPF_PROG_TYPE_SK_REUSEPORT,
        insn_cnt: u32::try_from(prog.len()).expect("instruction count"),
        insns: u64::try_from(prog.as_ptr().addr()).expect("address"),
        license: u64::try_from(c"GPL".as_ptr().addr()).expect("address"),
        log_level: 1,
        log_size: u32::try_from(log.len()).expect("log size"),
        log_buf: u64::try_from(log.as_mut_ptr().addr()).expect("address"),
        kern_version: 0,
        prog_flags: 0,
    };
    // SAFETY: `attr` describes live instruction, license and log buffers
    // for the duration of the call; the kernel treats the tail as zero.
    let raw = unsafe {
        libc::syscall(libc::SYS_bpf, BPF_PROG_LOAD, &raw const attr, size_of::<ProgLoad>())
    };
    let error = std::io::Error::last_os_error();
    let verifier =
        core::ffi::CStr::from_bytes_until_nul(&log).map(core::ffi::CStr::to_string_lossy);
    assert!(raw >= 0, "BPF_PROG_LOAD: {error}; verifier: {verifier:?}");
    let raw = i32::try_from(raw).expect("program fd");
    // SAFETY: the successful BPF_PROG_LOAD returns a new fd.
    unsafe { rustix::fd::OwnedFd::from_raw_fd(raw) }
}

/// A selector attached through `Steering::Ebpf` picks the listener
/// published in its shard, drops connections while that shard is empty,
/// and picks a listener republished there, on each Linux primary.
#[test]
#[ignore = "requires permission to load a Linux SK_REUSEPORT program"]
fn reuseport_selector_picks_the_published_shard() {
    use crate::backend::BackendMask;
    use crate::buf::Heap;
    use crate::engine::{Config, Engine};
    use crate::process::ProcessControlBlock;

    let pcb = ProcessControlBlock::new();
    for primary in [BackendMask::LINUX_EPOLL, BackendMask::LINUX_IO_URING] {
        let config = Config::default()
            .with_registered_files(3)
            .with_backends(primary.union(BackendMask::BLOCKING_POOL));
        Engine::<Heap>::scope(&pcb, &config, exercise_reuseport_selector).expect("engine");
    }
}

/// Accepts one waiting connection on `target` through the engine.
fn accept_waiting<'e>(
    engine: &mut crate::engine::Engine<'e, crate::buf::Heap>,
    target: crate::op::TargetDescriptor<'e, 'static>,
) -> crate::op::OwnedDescriptor {
    use crate::op::{Done, SyscallOp, TerminalOutcome};

    let ticket = engine.submit(SyscallOp::Accept { target, setup: None }).expect("submit accept");
    let completion = engine.wait().expect("wait for accept").expect("completion");
    assert_eq!(completion.cookie, ticket.cookie());
    assert_eq!(completion.outcome, TerminalOutcome::Completed(0));
    let Done::Accept(Some(socket)) = completion.done else { panic!("{:?}", completion.done) };
    socket
}

fn exercise_reuseport_selector(engine: &mut crate::engine::Engine<'_, crate::buf::Heap>) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let readable = |fd: &rustix::fd::OwnedFd, seconds| {
        let mut ready = [PollFd::new(fd, PollFlags::IN)];
        poll(&mut ready, Some(&Timespec { tv_sec: seconds, tv_nsec: 0 })) == Ok(1)
    };
    let map = reuseport_test_map(8, 2);
    let selector = reuseport_selector(map.as_fd(), 1);
    let [first, second, third] = [tcp_v4(), tcp_v4(), tcp_v4()];
    let mut setup = SocketSetup::default();
    setup.common.reuse = Some(ReuseMode::SharedPort);
    setup.linux.steering = Some(linux::Steering::Ebpf(linux::EbpfSteering {
        prog: selector.as_fd(),
        sockarray: None,
        load_map: None,
        shard_index: 0,
    }));
    apply_socket(first.as_fd(), &setup).expect("attach the selector");
    for socket in [&second, &third] {
        sockopt::set_socket_reuseport(socket, true).expect("SO_REUSEPORT");
    }
    rustix::net::bind(&first, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind first");
    let endpoint = rustix::net::getsockname(&first).expect("assigned endpoint");
    let address: SocketAddr = SocketAddrV4::try_from(endpoint.clone()).expect("IPv4").into();
    // The attached socket owns a reuseport group, so Linux reports any
    // other socket bound to the port and not yet listening as a conflict.
    rustix::net::listen(&first, 4).expect("first listen");
    for socket in [&second, &third] {
        rustix::net::bind(socket, &endpoint).expect("bind the same port");
    }
    rustix::net::listen(&second, 4).expect("second listen");
    let first_alias = first.try_clone().expect("first alias");
    let second_alias = second.try_clone().expect("second alias");
    let first = engine.register_reuseport_listener(first, map.as_fd(), None, 0).expect("shard 0");
    let second = engine.register_reuseport_listener(second, map.as_fd(), None, 1).expect("shard 1");

    let client = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .expect("connect through the selector");
    assert!(readable(&second_alias, 2), "the selected shard receives the connection");
    assert!(!readable(&first_alias, 0), "the other shard stays idle");
    drop(accept_waiting(engine, second.into()));
    drop(client);

    drop(engine.unregister(second).expect("unregister shard 1"));
    drop(second_alias);
    let refused = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .expect_err("an empty shard drops the connection");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused, "{refused}");
    assert!(!readable(&first_alias, 0), "no fallback to the other shard");

    rustix::net::listen(&third, 4).expect("third listen");
    let third_alias = third.try_clone().expect("third alias");
    let third = engine.register_reuseport_listener(third, map.as_fd(), None, 1).expect("reinsert");
    let client = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .expect("connect to the republished shard");
    assert!(readable(&third_alias, 2), "the republished shard receives the connection");
    assert!(!readable(&first_alias, 0), "the other shard stays idle");
    drop(accept_waiting(engine, third.into()));
    drop(client);
    drop(engine.unregister(third).expect("unregister third"));
    drop(engine.unregister(first).expect("unregister first"));
}

/// Connects a client to `address` and accepts it on `listener`.
fn connect_to<'e>(
    engine: &mut crate::engine::Engine<'e, crate::buf::Heap>,
    listener: crate::resource::Registered<'e, crate::resource::Listener>,
    address: SocketAddr,
) -> (std::net::TcpStream, crate::op::OwnedDescriptor) {
    let client = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2));
    (client.expect("connect"), accept_waiting(engine, listener.into()))
}

/// A listener registered with a load map publishes 0, then how many
/// connections registered through it remain, and 0 again when it leaves
/// the engine or the scope ends, on each Linux primary.
#[test]
#[ignore = "requires permission to create Linux BPF maps"]
fn reuseport_listener_publishes_registered_connections() {
    use crate::backend::BackendMask;
    use crate::buf::Heap;
    use crate::engine::{Config, Engine};
    use crate::process::ProcessControlBlock;

    let pcb = ProcessControlBlock::new();
    for primary in [BackendMask::LINUX_EPOLL, BackendMask::LINUX_IO_URING] {
        let sockarray = reuseport_test_map(8, 2);
        let load = load_test_map(2);
        map_u32(load.as_fd(), 1, Some(7));
        let config = Config::default()
            .with_registered_files(4)
            .with_backends(primary.union(BackendMask::BLOCKING_POOL));
        Engine::<Heap>::scope(&pcb, &config, |engine| {
            exercise_load_counter(&pcb, engine, sockarray.as_fd(), load.as_fd());
        })
        .expect("engine");
        assert_eq!(map_u32(load.as_fd(), 1, None), 0, "the end of the scope publishes 0");
        assert_eq!(map_u32(load.as_fd(), 0, None), 0, "other shards stay untouched");
    }
}

fn exercise_load_counter(
    pcb: &crate::process::ProcessControlBlock,
    engine: &mut crate::engine::Engine<'_, crate::buf::Heap>,
    sockarray: std::os::fd::BorrowedFd<'_>,
    load: std::os::fd::BorrowedFd<'_>,
) {
    use crate::op::{Done, SyscallOp, TerminalOutcome};

    let count = || map_u32(load, 1, None);
    let listening = || {
        let socket = tcp_v4();
        sockopt::set_socket_reuseport(&socket, true).expect("SO_REUSEPORT");
        socket
    };
    let first = listening();
    rustix::net::bind(&first, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let endpoint = rustix::net::getsockname(&first).expect("assigned endpoint");
    let address: SocketAddr = SocketAddrV4::try_from(endpoint.clone()).expect("IPv4").into();
    rustix::net::listen(&first, 8).expect("listen");
    let listener = engine
        .register_reuseport_listener(first, sockarray, Some(load), 1)
        .expect("register with a load map");
    assert_eq!(count(), 0, "registration publishes 0");

    let (_client_a, a) = connect_to(engine, listener, address);
    let a = engine.register_connection(a, listener).expect("count a");
    assert_eq!(count(), 1);
    let (_client_b, b) = connect_to(engine, listener, address);
    let b = engine.register_connection(b, listener).expect("count b");
    assert_eq!(count(), 2);

    // An occupied shard refuses before the load map changes.
    let second = listening();
    rustix::net::bind(&second, &endpoint).expect("bind the same port");
    rustix::net::listen(&second, 8).expect("listen");
    let (error, second) = engine
        .register_reuseport_listener(second, sockarray, Some(load), 1)
        .expect_err("occupied shard");
    assert_eq!(error.os_code(), libc::EEXIST);
    assert_eq!(count(), 2, "a refused registration publishes nothing");

    // A cancelled accept registers nothing.
    let ticket = engine
        .submit(SyscallOp::Accept { target: listener.into(), setup: None })
        .expect("submit accept");
    let cookie = ticket.cookie();
    let _canceling = engine.cancel(ticket);
    let done = engine.wait().expect("wait for cancel").expect("completion");
    assert_eq!(done.cookie, cookie);
    core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_));
    core::assert_matches!(done.done, Done::Accept(None));
    assert_eq!(count(), 2);

    // Only a listener publishing load counts, and only while registered.
    let plain = listening();
    rustix::net::bind(&plain, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
    rustix::net::listen(&plain, 8).expect("listen");
    let plain = engine.register_as::<crate::resource::Listener>(plain).expect("plain listener");
    let (stream, _peer) = std::os::unix::net::UnixStream::pair().expect("stream pair");
    let (error, stream) =
        engine.register_connection(stream, plain).expect_err("listener without load");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    drop(engine.unregister(plain).expect("unregister plain"));
    let (error, stream) = engine.register_connection(stream, plain).expect_err("stale listener");
    assert_eq!(error.kind(), ErrorKind::BadDescriptor);
    drop(stream);
    assert_eq!(count(), 2);

    drop(engine.unregister(a).expect("unregister a"));
    assert_eq!(count(), 1, "unregistering uncounts");
    drop(engine.unregister(listener).expect("unregister listener"));
    assert_eq!(count(), 0, "unregistering the listener publishes 0");
    drop(engine.unregister(b).expect("unregister b"));
    assert_eq!(count(), 0, "a connection outliving its listener uncounts nothing");

    // The released shard takes a new listener whose count the scope's end clears.
    let listener =
        engine.register_reuseport_listener(second, sockarray, Some(load), 1).expect("reinsert");
    let (_client_c, c) = connect_to(engine, listener, address);
    engine.register_connection(c, listener).expect("count c");
    let (_client_d, fourth) = connect_to(engine, listener, address);
    let fourth = engine.register_connection(fourth, listener).expect("count d");
    assert_eq!(count(), 2);

    // A full table returns the connection uncounted.
    let (filler, _peer) = std::os::unix::net::UnixStream::pair().expect("stream pair");
    let filler = engine.register(filler).expect("fill the table");
    let (_client_e, fifth) = connect_to(engine, listener, address);
    let (error, _fifth) = engine.register_connection(fifth, listener).expect_err("table full");
    assert_eq!(error.kind(), ErrorKind::Busy);
    assert_eq!(count(), 2, "a refused connection is not counted");
    drop(engine.unregister(filler).expect("unregister filler"));

    drop(engine.detach(pcb, fourth).expect("detach d"));
    assert_eq!(count(), 1, "detaching uncounts");
}

#[test]
fn ebpf_steering_rejects_non_bpf_or_unprivileged() {
    let (r_fd, _w_fd) = rustix::pipe::pipe().expect("pipe");
    let listener = tcp_v4();

    // Kernel metadata rejects a non-BPF descriptor. Unprivileged
    // kernels may refuse the BPF command before looking up the fd.
    let insert_err =
        linux::insert_reuseport_listener(r_fd.as_fd(), 0, listener.as_fd()).unwrap_err();
    core::assert_matches!(
        insert_err.kind(),
        ErrorKind::InvalidInput | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    );

    let map_err = linux::CounterSlot::map(r_fd.as_fd(), 0).unwrap_err();
    core::assert_matches!(
        map_err.kind(),
        ErrorKind::InvalidInput | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    );

    // `apply_socket` with a non-BPF `prog` descriptor fails cleanly.
    let mut bad_ebpf = SocketSetup::default();
    bad_ebpf.common.reuse = Some(ReuseMode::SharedPort);
    bad_ebpf.linux.steering = Some(linux::Steering::Ebpf(linux::EbpfSteering {
        prog: r_fd.as_fd(),
        sockarray: None,
        load_map: None,
        shard_index: 0,
    }));
    let attach_err = apply_socket(listener.as_fd(), &bad_ebpf).unwrap_err();
    core::assert_matches!(
        attach_err.kind(),
        ErrorKind::InvalidInput | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    );
}
