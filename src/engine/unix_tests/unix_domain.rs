//! Unix-domain sockets: creation, bind to a path (pool) or an abstract
//! name (Inline), listen, connect and accept, on each primary. A connect
//! to a path needs Q12; one to an abstract name does not.

use super::*;
use crate::net::UnixAddress;

fn unix_socket(engine: &mut Engine<'_, Heap>, kind: SocketType) -> OwnedFd {
    let _ticket = engine
        .submit(SyscallOp::Socket { domain: SocketDomain::Unix, kind, setup: None })
        .expect("submit");
    created(only(engine))
}

fn bind_unix(
    engine: &mut Engine<'_, Heap>,
    fd: &OwnedFd,
    address: &UnixAddress,
) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Bind { target: fd.as_fd().into(), address: address.into() })
        .expect("bind");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Bind);
    done.outcome
}

fn connect_unix(
    engine: &mut Engine<'_, Heap>,
    fd: &OwnedFd,
    address: &UnixAddress,
) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Connect { target: fd.as_fd().into(), address: address.into() })
        .expect("connect");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Connect);
    done.outcome
}

/// As [`each`], with Q12: the primary connects to paths.
fn each_q12(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    for &backends in backends {
        let config = config(backends).with_quirks(Quirks::UNIX_PATH_CONNECT_MAY_BLOCK);
        Engine::scope(&PCB, &config, |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

/// The primaries that connect, each with `Inline` to bind and listen.
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
fn pollers() -> [BackendMask; POLLERS.len()] {
    POLLERS.map(|primary| primary | BackendMask::INLINE)
}

fn local_path(fd: &OwnedFd) -> Option<Vec<u8>> {
    let address = rustix::net::getsockname(fd).expect("getsockname");
    let unix = rustix::net::SocketAddrUnix::try_from(address).expect("a Unix address");
    unix.path_bytes().map(<[u8]>::to_vec)
}

/// The pool binds a path, creating the socket file; `Inline` listens;
/// the primary connects and accepts, and bytes cross the connection.
#[test]
fn a_unix_stream_binds_a_path_and_connects() {
    each_q12(&with_inline(), |engine| {
        let scratch = Scratch::new("unix-stream");
        let path = scratch.path.join("listener.sock");
        let address = UnixAddress::path(&path).expect("address");
        let listener = unix_socket(engine, SocketType::Stream);
        assert_eq!(bind_unix(engine, &listener, &address), TerminalOutcome::Completed(0));
        assert!(scratch.has("listener.sock"), "the bind created the socket file");
        assert_eq!(local_path(&listener).as_deref(), Some(path.as_os_str().as_encoded_bytes()));
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));

        if engine.active_backends() == POOL | BackendMask::INLINE {
            // No poller: nothing connects or accepts.
            let client = unix_socket(engine, SocketType::Stream);
            let rejected = engine
                .submit(SyscallOp::Connect {
                    target: client.as_fd().into(),
                    address: (&address).into(),
                })
                .expect_err("no route");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            return;
        }
        let client = unix_socket(engine, SocketType::Stream);
        assert_eq!(connect_unix(engine, &client, &address), TerminalOutcome::Completed(0));
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let accepted = created(only(engine));
        assert_eq!(rustix::io::write(&client, b"styx"), Ok(4));
        let mut got = [0; 8];
        assert_eq!(rustix::io::read(&accepted, &mut got), Ok(4));
        assert_eq!(&got[..4], b"styx");
    });
}

/// A second bind to a path in use fails with nothing changed: the socket
/// stays unbound and binds elsewhere.
#[test]
fn a_path_in_use_refuses_the_bind() {
    each(&with_inline(), |engine| {
        let scratch = Scratch::new("unix-in-use");
        let taken = UnixAddress::path(&scratch.path.join("taken.sock")).expect("address");
        let first = unix_socket(engine, SocketType::Datagram);
        assert_eq!(bind_unix(engine, &first, &taken), TerminalOutcome::Completed(0));
        let second = unix_socket(engine, SocketType::Datagram);
        let unbound = rustix::net::getsockname(&second).expect("unbound address");
        core::assert_matches!(
            bind_unix(engine, &second, &taken),
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::AddressInUse
        );
        // Darwin can return a padded empty path that rustix's decoder rejects.
        assert_eq!(rustix::net::getsockname(&second).expect("getsockname"), unbound);
        let free = UnixAddress::path(&scratch.path.join("free.sock")).expect("address");
        assert_eq!(bind_unix(engine, &second, &free), TerminalOutcome::Completed(0));
    });
}

/// Without Q12 no backend connects to a path: the operation comes back
/// intact and the socket unconnected, and the same socket then connects
/// on an engine with Q12.
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
#[test]
fn a_path_connect_needs_q12() {
    let scratch = Scratch::new("unix-q12");
    let path = scratch.path.join("q12.sock");
    let address = UnixAddress::path(&path).expect("address");
    let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    for backends in pollers() {
        let client = rustix::net::socket(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("socket");
        rustix::io::ioctl_fionbio(&client, true).expect("non-blocking");
        each(&[backends], |engine| {
            let rejected = engine
                .submit(SyscallOp::Connect {
                    target: client.as_fd().into(),
                    address: (&address).into(),
                })
                .expect_err("Q12 not set");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(
                rejected.op,
                SyscallOp::Connect { address: a, .. } if a == (&address).into()
            );
            assert_eq!(rustix::net::getpeername(&client).err(), Some(rustix::io::Errno::NOTCONN));
        });
        each_q12(&[backends], |engine| {
            assert_eq!(connect_unix(engine, &client, &address), TerminalOutcome::Completed(0));
        });
    }
}

/// An abstract name has no path to look up, so it connects without Q12.
#[cfg(target_os = "linux")]
#[test]
fn an_abstract_name_connects_without_q12() {
    let name = format!("charon-connect-{}", std::process::id());
    let address = UnixAddress::abstract_name(name.as_bytes()).expect("name");
    each(&pollers(), |engine| {
        let listener = unix_socket(engine, SocketType::Stream);
        assert_eq!(bind_unix(engine, &listener, &address), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));
        let client = unix_socket(engine, SocketType::Stream);
        assert_eq!(connect_unix(engine, &client, &address), TerminalOutcome::Completed(0));
    });
}

/// A connected Unix datagram socket sends through the primary.
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
#[test]
fn a_unix_datagram_connects_and_sends() {
    each_q12(&pollers(), |engine| {
        let scratch = Scratch::new("unix-dgram");
        let address = UnixAddress::path(&scratch.path.join("rx.sock")).expect("address");
        let rx = unix_socket(engine, SocketType::Datagram);
        assert_eq!(bind_unix(engine, &rx, &address), TerminalOutcome::Completed(0));
        let tx = unix_socket(engine, SocketType::Datagram);
        assert_eq!(connect_unix(engine, &tx, &address), TerminalOutcome::Completed(0));
        let _ticket = engine
            .submit(SyscallOp::Send { target: tx.as_fd().into(), buf: filled(b"obol") })
            .expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let mut got = [0; 8];
        assert_eq!(rustix::io::read(&rx, &mut got), Ok(4));
        assert_eq!(&got[..4], b"obol");
    });
}

/// An abstract name has no file, so `Inline` binds it during `submit`;
/// without `Inline` nothing does, and the operation comes back intact.
#[cfg(target_os = "linux")]
#[test]
fn an_abstract_name_binds_inline() {
    // A name per engine: the kernel may release the last one's socket
    // after `close` returns (a deferred `fput`), so it can still be bound.
    let round = core::cell::Cell::new(0_u32);
    each(&with_inline(), |engine| {
        round.set(round.get().wrapping_add(1));
        let name = format!("charon-abstract-{}-{}", std::process::id(), round.get());
        let address = UnixAddress::abstract_name(name.as_bytes()).expect("name");
        let fd = unix_socket(engine, SocketType::Stream);
        assert_eq!(bind_unix(engine, &fd, &address), TerminalOutcome::Completed(0));
        let bound = rustix::net::getsockname(&fd).expect("getsockname");
        let bound = rustix::net::SocketAddrUnix::try_from(bound).expect("a Unix address");
        assert_eq!(bound.abstract_name(), Some(name.as_bytes()));
    });
    let name = format!("charon-abstract-{}", std::process::id());
    let address = UnixAddress::abstract_name(name.as_bytes()).expect("name");
    each(&ALL, |engine| {
        let fd = unix_socket(engine, SocketType::Stream);
        let rejected = engine
            .submit(SyscallOp::Bind { target: fd.as_fd().into(), address: (&address).into() })
            .expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Bind { address: a, .. } if a == (&address).into());
    });
}

/// A listener whose backlog is full fails a non-blocking connect at once
/// rather than leaving it in progress: Linux with `EAGAIN`, after which
/// the same socket connects once a slot frees up, macOS and FreeBSD with
/// `ECONNREFUSED`. Like any failed connect its effect is `Uncertain`.
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    all(target_os = "macos", darwin_msg_nosignal)
))]
#[test]
fn a_full_backlog_fails_the_connect_at_once() {
    each_q12(&pollers(), |engine| {
        let scratch = Scratch::new("unix-backlog");
        let path = scratch.path.join("full.sock");
        let address = UnixAddress::path(&path).expect("address");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        // Darwin permits further connects with a zero backlog.
        let backlog = if cfg!(target_os = "macos") { 1 } else { 0 };
        rustix::net::listen(&listener, backlog).expect("listen");
        let mut queued = Vec::new();
        loop {
            let client = unix_socket(engine, SocketType::Stream);
            let outcome = connect_unix(engine, &client, &address);
            if outcome == TerminalOutcome::Completed(0) {
                queued.push(client);
            } else {
                let full = if cfg!(target_os = "linux") {
                    ErrorKind::WouldBlock
                } else {
                    ErrorKind::ConnectionRefused
                };
                core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                        if error.kind() == full
                );
                if cfg!(target_os = "linux") {
                    let (_accepted, _) = listener.accept().expect("accept");
                    let retried = connect_unix(engine, &client, &address);
                    assert_eq!(retried, TerminalOutcome::Completed(0));
                }
                break;
            }
            assert!(queued.len() < 4, "the backlog never filled");
        }
    });
}

/// A TCP option on a Unix-domain socket fails its setup: the socket is
/// closed and the operation comes back intact.
#[test]
fn a_tcp_setup_refuses_a_unix_socket() {
    each(&with_inline(), |engine| {
        let mut setup = SocketSetup::new();
        setup.common.flags = crate::options::SocketFlags::NODELAY;
        let rejected = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Unix,
                kind: SocketType::Stream,
                setup: Some(&setup),
            })
            .expect_err("no TCP_NODELAY on AF_UNIX");
        core::assert_matches!(
            rejected.op,
            SyscallOp::Socket { domain: SocketDomain::Unix, setup: Some(s), .. }
                if core::ptr::eq(s, &raw const setup)
        );
        drop(unix_socket(engine, SocketType::Stream));
    });
}

/// An address of the other family fails in the kernel: an IP address
/// bound (`Inline`) on a Unix-domain socket, or a path bound (the pool) on
/// an IP socket, with no effect; an IP address connected (the primary) on
/// a Unix-domain socket `Uncertain`, like any failed connect.
#[test]
fn an_address_of_the_other_family_fails() {
    each(&with_inline(), |engine| {
        let ip = core::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let unix = unix_socket(engine, SocketType::Stream);
        let _ticket = engine
            .submit(SyscallOp::Bind { target: unix.as_fd().into(), address: ip.into() })
            .expect("bind");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        let scratch = Scratch::new("unix-mismatch");
        let path = UnixAddress::path(&scratch.path.join("ip.sock")).expect("address");
        let _ticket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Ipv4,
                kind: SocketType::Stream,
                setup: None,
            })
            .expect("socket");
        let tcp = created(only(engine));
        core::assert_matches!(
            bind_unix(engine, &tcp, &path),
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        assert!(!scratch.has("ip.sock"));
        if engine.active_backends() != POOL | BackendMask::INLINE {
            let client = unix_socket(engine, SocketType::Stream);
            let _ticket = engine
                .submit(SyscallOp::Connect { target: client.as_fd().into(), address: ip.into() })
                .expect("connect");
            core::assert_matches!(
                only(engine).outcome,
                TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
            );
        }
    });
}

/// The Q12 gate covers linked submissions: without the flag a chain
/// holding a path connect comes back whole; with it, the chain runs.
#[cfg(target_os = "linux")]
#[test]
fn a_linked_path_connect_needs_q12() {
    // A chain borrows for `'static`.
    static ADDRESS: std::sync::OnceLock<UnixAddress> = std::sync::OnceLock::new();
    let scratch = Scratch::new("unix-q12-chain");
    let path = scratch.path.join("chain.sock");
    let address = ADDRESS.get_or_init(|| UnixAddress::path(&path).expect("address"));
    let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    each(&[URING | BackendMask::INLINE], |engine| {
        let socket = unix_socket(engine, SocketType::Stream);
        let client = engine.register(socket).expect("register");
        let op = SyscallOp::Connect { target: client.into(), address: address.into() };
        let rejected = engine.submit_chain([op]).expect_err("Q12 not set");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.ops,
            [SyscallOp::Connect { address: a, .. }] if a == address.into()
        );
        assert_eq!(engine.in_flight(), 0);
    });
    each_q12(&[URING | BackendMask::INLINE], |engine| {
        let socket = unix_socket(engine, SocketType::Stream);
        let client = engine.register(socket).expect("register");
        let op = SyscallOp::Connect { target: client.into(), address: address.into() };
        let _tickets = engine.submit_chain([op]).expect("linked");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Connect);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    });
}
