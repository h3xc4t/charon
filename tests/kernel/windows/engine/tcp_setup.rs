//! Typed TCP setup on registered Windows sockets: `ConnectWithSetup` on
//! the completion port and `SetOption` on `Inline`.
#![expect(clippy::result_large_err, reason = "graph builders propagate rejected operations intact")]

use super::*;
use crate::options::windows::{KeepAliveVals, WindowsOption};
use crate::options::{
    CommonConnectSetup, ConnectFlags, ConnectSetup, KeepAlive, Linger, SocketOption,
};
use windows_sys::Win32::Networking::WinSock;

/// The TCP stream a socket descriptor holds.
#[expect(clippy::panic, reason = "test helper: another descriptor fails the test")]
fn stream(socket: OwnedDescriptor) -> std::net::TcpStream {
    let OwnedDescriptor::Socket(raw) = socket else { panic!("a socket") };
    std::net::TcpStream::from(raw)
}

/// A socket option as the socket reports it.
fn option_at<T: Default>(socket: &std::net::TcpStream, level: i32, name: i32) -> T {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{SOCKET, getsockopt};
    let mut value = T::default();
    let mut len = i32::try_from(size_of::<T>()).expect("option size");
    let socket = SOCKET::try_from(socket.as_raw_socket()).expect("SOCKET");
    // SAFETY: the socket is open and `value` is writable for `len` bytes.
    let result = unsafe { getsockopt(socket, level, name, (&raw mut value).cast(), &raw mut len) };
    assert_eq!(result, 0, "getsockopt");
    value
}

/// A `SOL_SOCKET` option as the socket reports it.
fn socket_option<T: Default>(socket: &std::net::TcpStream, name: i32) -> T {
    option_at(socket, WinSock::SOL_SOCKET, name)
}

/// `TCP_NODELAY` as a socket reports it.
fn nodelay(socket: OwnedDescriptor) -> bool {
    stream(socket).nodelay().expect("nodelay")
}

/// Setup Windows refuses at `setsockopt` after admission passed.
const REJECTED: ConnectSetup = ConnectSetup {
    common: CommonConnectSetup {
        keepalive: Some(KeepAlive {
            idle: None,
            interval: None,
            count: core::num::NonZeroU32::new(256),
        }),
        ..CommonConnectSetup::new()
    },
    ..ConnectSetup::new()
};

/// Connects over IPv4 and IPv6 and applies `TCP_NODELAY`, `SO_KEEPALIVE`
/// and keepalive parameters before reporting success.
#[test]
fn connect_setup_applies_before_completion() {
    static SETUP: ConnectSetup = ConnectSetup {
        common: CommonConnectSetup {
            flags: ConnectFlags::NODELAY.union(ConnectFlags::KEEPALIVE),
            keepalive: Some(KeepAlive {
                idle: Some(Duration::from_secs(60)),
                interval: Some(Duration::from_secs(5)),
                count: core::num::NonZeroU32::new(3),
            }),
            ..CommonConnectSetup::new()
        },
        ..ConnectSetup::new()
    };
    for ip in LOOPBACKS {
        each(&IOCP_INLINE, |engine| {
            let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let client = unbound(engine, ip);
            let _ticket = engine
                .submit(SyscallOp::ConnectWithSetup {
                    target: client.into(),
                    address: address.into(),
                    setup: &SETUP,
                })
                .expect("connect");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{done:?}");
            core::assert_matches!(done.done, Done::Connect);
            let socket = engine.unregister(client).expect("release connection");
            assert!(nodelay(socket));
        });
    }
}

/// Unsupported fields, datagram sockets, borrowed sockets and stale
/// registrations are refused before connecting.
#[test]
fn connect_setup_refuses_before_connect() {
    static NODELAY: ConnectSetup = {
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        setup
    };
    static TTL: ConnectSetup = {
        let mut setup = ConnectSetup::new();
        setup.common.ttl = Some(64);
        setup
    };
    each(&IOCP_INLINE, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let client = unbound(engine, LOOPBACKS[0]);
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: client.into(),
                address: address.into(),
                setup: &TTL,
            })
            .expect_err("unsupported field");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::ConnectWithSetup { .. });

        let udp = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("bind UDP");
        let udp = engine.register(udp).expect("register UDP").id();
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: udp.into(),
                address: address.into(),
                setup: &NODELAY,
            })
            .expect_err("datagram socket");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        let socket = engine.unregister(client).expect("unregister");
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: socket.as_handle().into(),
                address: address.into(),
                setup: &NODELAY,
            })
            .expect_err("borrowed socket");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: client.into(),
                address: address.into(),
                setup: &NODELAY,
            })
            .expect_err("stale registration");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        assert!(!nodelay(socket));
        drop(listener);
    });
}

/// A setup failure after connecting keeps the connection and reports an
/// uncertain effect once.
#[test]
fn connect_setup_failure_reports_the_live_connection() {
    each(&IOCP_INLINE, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let client = unbound(engine, LOOPBACKS[0]);
        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: client.into(),
                address: address.into(),
                setup: &REJECTED,
            })
            .expect("connect");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
        let (_server, _) = listener.accept().expect("the connection is live");
        let stream = stream(engine.unregister(client).expect("release"));
        assert_eq!(stream.peer_addr().expect("connected"), address);
    });
}

/// Canceling a connect with setup leaves the option unchanged unless the
/// connect completed.
#[test]
fn canceled_connect_setup_only_applies_on_success() {
    static NODELAY: ConnectSetup = {
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        setup
    };
    each(&IOCP_INLINE, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let client = unbound(engine, LOOPBACKS[0]);
        let ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: client.into(),
                address: address.into(),
                setup: &NODELAY,
            })
            .expect("connect");
        let cookie = ticket.cookie();
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, cookie);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Completed(0)
                | TerminalOutcome::Canceled(CancelEffect::Uncertain | CancelEffect::NoEffect)
        );
        let socket = engine.unregister(client).expect("release");
        assert_eq!(nodelay(socket), done.outcome == TerminalOutcome::Completed(0));
    });
}

/// A graph starts nothing that depends on a connect whose setup failed.
#[test]
fn graph_waits_for_connect_setup_before_starting_dependents() {
    each(&IOCP_INLINE, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let client = unbound(engine, LOOPBACKS[0]);
        let graph = OpGraph::build(|graph| {
            let connect = graph.add(
                SyscallOp::ConnectWithSetup {
                    target: client.into(),
                    address: address.into(),
                    setup: &REJECTED,
                },
                &[],
            )?;
            graph.add(
                SyscallOp::Shutdown { target: client.into(), how: std::net::Shutdown::Both },
                &[connect],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        let first = only(engine);
        let second = only(engine);
        assert_eq!(first.cookie, tickets[0].cookie());
        core::assert_matches!(
            first.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
        assert_eq!((second.cookie, second.outcome), (tickets[1].cookie(), SKIPPED));
        drop(listener);
    });
}

/// `SetOption` changes `TCP_NODELAY` on a registered stream both ways and
/// refuses borrowed, datagram and stale targets without changing them.
#[test]
fn set_option_changes_registered_tcp_and_refuses_other_targets() {
    each(&IOCP_INLINE, |engine| {
        let (tcp, _peer) = tcp_pair(LOOPBACKS[1]);
        let retained = tcp.try_clone().expect("retain readback");
        let option = SocketOption::TcpNoDelay(true);
        let borrowed = OwnedDescriptor::from(tcp.try_clone().expect("clone"));
        let rejected = engine
            .submit(SyscallOp::SetOption { target: borrowed.as_handle().into(), option })
            .expect_err("borrowed socket");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert!(!retained.nodelay().expect("nodelay"));

        let udp = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("bind UDP");
        let udp = engine.register(udp).expect("register UDP").id();
        let rejected = engine
            .submit(SyscallOp::SetOption { target: udp.into(), option })
            .expect_err("datagram socket");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        let id = engine.register(tcp).expect("register TCP").id();
        for enabled in [true, false] {
            let ticket = engine
                .submit(SyscallOp::SetOption {
                    target: id.into(),
                    option: SocketOption::TcpNoDelay(enabled),
                })
                .expect("set TCP_NODELAY");
            let cookie = ticket.cookie();
            let _canceled = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!((done.cookie, done.outcome), (cookie, TerminalOutcome::Completed(0)));
            core::assert_matches!(done.done, Done::SetOption);
            assert_eq!(retained.nodelay().expect("nodelay"), enabled);
        }
        for enabled in [true, false] {
            let timing = KeepAliveVals {
                enabled,
                time: Duration::from_secs(60),
                interval: Duration::from_secs(5),
            };
            let option = SocketOption::Windows(WindowsOption::KeepAliveVals(timing));
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(socket_option::<i32>(&retained, WinSock::SO_KEEPALIVE) != 0, enabled);
        }
        for enabled in [true, false] {
            let option = SocketOption::KeepAlive(enabled);
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let keepalive: i32 = socket_option(&retained, WinSock::SO_KEEPALIVE);
            assert_eq!(keepalive != 0, enabled);
        }
        let mut set = |option| {
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            only(engine).outcome
        };
        // The duplicate reads `SO_LINGER` back as `(0, 0)` after the
        // registered socket set it, so only completion is checked.
        let linger = Linger::Timeout(Duration::from_secs(3));
        assert_eq!(set(SocketOption::Linger(linger)), TerminalOutcome::Completed(0));
        assert_eq!(set(SocketOption::Linger(Linger::Disabled)), TerminalOutcome::Completed(0));
        let size = core::num::NonZeroU32::new(65_536).expect("nonzero");
        assert_eq!(set(SocketOption::RecvBuffer(size)), TerminalOutcome::Completed(0));
        assert_eq!(set(SocketOption::SendBuffer(size)), TerminalOutcome::Completed(0));
        // The stream is IPv6: the hop limit applies and the IPv4 TTL fails.
        assert_eq!(set(SocketOption::HopLimit(17)), TerminalOutcome::Completed(0));
        let hops: i32 = option_at(&retained, WinSock::IPPROTO_IPV6, WinSock::IPV6_UNICAST_HOPS);
        assert_eq!(hops, 17);
        core::assert_matches!(set(SocketOption::Ttl(17)), TerminalOutcome::Failed { .. });
        let once = core::num::NonZeroU32::MIN;
        assert_eq!(
            set(SocketOption::Windows(WindowsOption::AckFrequency(once))),
            TerminalOutcome::Completed(0)
        );
        // Windows Server can retain the old buffer sizes on a duplicate.
        let original = stream(engine.unregister(id).expect("unregister"));
        assert_eq!(socket_option::<i32>(&original, WinSock::SO_RCVBUF), 65_536);
        assert_eq!(socket_option::<i32>(&original, WinSock::SO_SNDBUF), 65_536);
        let rejected = engine
            .submit(SyscallOp::SetOption { target: id.into(), option })
            .expect_err("stale registration");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// Graph dependencies order option changes on one socket.
#[test]
fn set_option_graph_orders_option_changes() {
    each(&IOCP_INLINE, |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let retained = stream.try_clone().expect("retain readback");
        let id = engine.register(stream).expect("register TCP").id();
        let graph = OpGraph::build(|graph| {
            let on = graph.add(
                SyscallOp::SetOption { target: id.into(), option: SocketOption::TcpNoDelay(true) },
                &[],
            )?;
            graph.add(
                SyscallOp::SetOption { target: id.into(), option: SocketOption::TcpNoDelay(false) },
                &[on],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        for ticket in &tickets {
            let done = only(engine);
            assert_eq!(
                (done.cookie, done.outcome),
                (ticket.cookie(), TerminalOutcome::Completed(0))
            );
        }
        assert!(!retained.nodelay().expect("nodelay"));
    });
}
