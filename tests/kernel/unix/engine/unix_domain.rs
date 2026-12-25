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

/// The bound path, read up to its NUL: OpenBSD reports the whole
/// `sockaddr_un` length, which rustix's decoder rejects in debug builds.
fn local_path(fd: &OwnedFd) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd as _;
    let mut raw = core::mem::MaybeUninit::<libc::sockaddr_un>::zeroed();
    let mut len = libc::socklen_t::try_from(size_of::<libc::sockaddr_un>()).expect("fits");
    // SAFETY: `raw` is writable storage of `len` bytes for one address.
    let rc = unsafe { libc::getsockname(fd.as_raw_fd(), raw.as_mut_ptr().cast(), &raw mut len) };
    assert_eq!(rc, 0, "getsockname");
    // SAFETY: zeroed storage is a valid `sockaddr_un`; the call filled some.
    let raw = unsafe { raw.assume_init() };
    assert_eq!(libc::c_int::from(raw.sun_family), libc::AF_UNIX, "a Unix address");
    let path: Vec<u8> =
        raw.sun_path.iter().map(|&c| c.to_ne_bytes()[0]).take_while(|&b| b != 0).collect();
    (!path.is_empty()).then_some(path)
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

/// Registering blocking Unix-domain sockets sets the non-blocking mode a
/// readiness primary needs for `Accept` and `Connect`, and unregistering
/// puts the mode back: duplicates the caller kept are blocking again.
/// io_uring changes no mode.
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
#[test]
fn unix_registrations_restore_the_mode_of_a_duplicate() {
    use rustix::net::{AddressFamily, SocketType as RawType};

    each_q12(&pollers(), |engine| {
        let readiness = engine.active_backends().intersects(BackendMask::ALL_READINESS);
        let scratch = Scratch::new("unix-mode");
        let path = scratch.path.join("listener.sock");
        let listener = OwnedFd::from(
            std::os::unix::net::UnixListener::bind(&path).expect("blocking listener"),
        );
        let kept_listener = listener.try_clone().expect("dup");
        let client =
            rustix::net::socket(AddressFamily::UNIX, RawType::STREAM, None).expect("socket");
        let kept_client = client.try_clone().expect("dup");
        assert!(!nonblocking(&kept_listener) && !nonblocking(&kept_client));
        let listener = engine.register(listener).expect("register the listener");
        let client = engine.register(client).expect("register the client");
        assert_eq!(nonblocking(&kept_listener), readiness);
        assert_eq!(nonblocking(&kept_client), readiness);

        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.id().into(), setup: None })
            .expect("accept");
        let address = UnixAddress::path(&path).expect("address");
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.id().into(), address: (&address).into() })
            .expect("connect");
        let mut accepted = None;
        for _ in 0..2 {
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            if matches!(done.done, Done::Accept(_)) {
                accepted = Some(created(done));
            }
        }
        let accepted = accepted.expect("an accepted socket");
        drop(engine.unregister(listener).expect("unregister the listener"));
        drop(engine.unregister(client).expect("unregister the client"));
        assert!(!nonblocking(&kept_listener), "unregister restores the listener");
        assert!(!nonblocking(&kept_client), "unregister restores the client");
        assert_eq!(rustix::io::write(&kept_client, b"obol"), Ok(4));
        let mut got = [0; 4];
        assert_eq!(rustix::io::read(&accepted, &mut got), Ok(4));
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
        let backlog = i32::from(cfg!(target_os = "macos"));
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

#[cfg(target_os = "linux")]
#[path = "../../linux/engine/unix_domain.rs"]
mod linux;

/// The local and peer queries name a bound path, an unnamed client and
/// the unnamed client an accepted socket faces, on borrowed and
/// registered descriptors; a listener has no peer, and a stale id is
/// refused.
#[test]
fn local_and_peer_addresses_name_each_end() {
    use crate::net::SocketName;
    use std::os::unix::net::{UnixListener, UnixStream};
    each(&with_inline(), |engine| {
        let scratch = Scratch::new("unix-names");
        let path = scratch.path.join("names.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let client = UnixStream::connect(&path).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let named = SocketName::Unix(UnixAddress::path(&path).expect("address"));
        assert_eq!(engine.local_address(listener.as_fd()).expect("listener"), named);
        assert_eq!(engine.peer_address(client.as_fd()).expect("client's peer"), named);
        assert_eq!(engine.local_address(client.as_fd()).expect("client"), SocketName::Unnamed);
        assert_eq!(
            engine.peer_address(server.as_fd()).expect("server's peer"),
            SocketName::Unnamed
        );
        let error = engine.peer_address(listener.as_fd()).expect_err("no peer");
        assert_eq!(error.kind(), ErrorKind::NotConnected);
        for end in [client.as_fd(), server.as_fd()] {
            let peer = engine.peer_identity(end);
            if !cfg!(any(target_os = "linux", kqueue)) {
                assert_eq!(peer.expect_err("no query").kind(), ErrorKind::Unsupported);
                continue;
            }
            let peer = peer.expect("peer");
            let process = core::num::NonZeroU32::new(std::process::id())
                .filter(|_| cfg!(any(target_os = "linux", target_vendor = "apple")));
            assert_eq!(peer.process, process);
            // SAFETY: takes no arguments and cannot fail.
            assert_eq!(peer.user, Some(unsafe { libc::geteuid() }));
            // SAFETY: as above.
            assert_eq!(peer.group, Some(unsafe { libc::getegid() }));
        }
        let fresh = unix_socket(engine, SocketType::Stream);
        assert!(engine.peer_identity(fresh.as_fd()).is_err());
        #[cfg(target_os = "linux")]
        assert_eq!(
            engine.peer_identity(fresh.as_fd()).expect_err("no peer").kind(),
            ErrorKind::NotConnected
        );
        let id = engine.register(OwnedFd::from(server)).expect("register").id();
        assert_eq!(engine.local_address(id).expect("registered"), named);
        drop(engine.unregister(id).expect("unregister"));
        let error = engine.local_address(id).expect_err("stale");
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        let error = engine.peer_identity(id).expect_err("stale");
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
    });
}

/// IPv4 and IPv6 names come back with their ports; a descriptor that is
/// not a socket is the system's error.
#[test]
fn ip_addresses_name_each_end() {
    use crate::net::SocketName;
    each(&with_inline(), |engine| {
        for ip in [core::net::IpAddr::from([127, 0, 0, 1]), core::net::Ipv6Addr::LOCALHOST.into()] {
            let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let local = client.local_addr().expect("client address");
            assert_eq!(
                engine.local_address(listener.as_fd()).expect("listener"),
                SocketName::Ip(address)
            );
            assert_eq!(engine.peer_address(client.as_fd()).expect("peer"), SocketName::Ip(address));
            assert_eq!(
                engine.local_address(client.as_fd()).expect("client"),
                SocketName::Ip(local)
            );
        }
        let (read, _write) = rustix::pipe::pipe().expect("pipe");
        engine.local_address(read.as_fd()).expect_err("not a socket");
    });
}
