//! Windows `AF_UNIX` streams: the pool binds a path, `Inline` listens,
//! the completion port connects under Q12 and accepts with `AcceptEx`.

use super::*;
use crate::net::{SocketName, UnixAddress};
use crate::quirks::Quirks;
use crate::resource::ResourceId;

/// A scratch path for a socket file, absent until a bind creates it.
fn socket_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = ntfs().join(format!("charon-{name}-{}-{unique}.sock", std::process::id()));
    std::fs::remove_file(&path).ok();
    path
}

/// A new registered `AF_UNIX` stream socket.
fn unix_socket<'e>(engine: &mut Engine<'e, Heap>) -> ResourceId<'e> {
    let _ticket = engine.submit(socket_op(crate::op::SocketDomain::Unix, None)).expect("socket");
    let socket = created(only(engine));
    engine.register(socket).expect("register").id()
}

/// Puts `socket` in nonblocking mode with `FIONBIO`.
#[expect(clippy::panic, reason = "test helper: another descriptor fails the test")]
fn set_nonblocking(socket: &OwnedDescriptor) {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{FIONBIO, SOCKET, ioctlsocket};
    let OwnedDescriptor::Socket(raw) = socket else { panic!("a socket") };
    let raw = SOCKET::try_from(raw.as_raw_socket()).expect("SOCKET");
    let mut on = 1_u32;
    // SAFETY: the socket is open and `on` is writable for the call.
    assert_eq!(unsafe { ioctlsocket(raw, FIONBIO, &raw mut on) }, 0, "FIONBIO");
}

fn run<'e>(engine: &mut Engine<'e, Heap>, op: SyscallOp<'e, '_, Heap>) -> TerminalOutcome {
    let _ticket = engine.submit(op).expect("submit");
    only(engine).outcome
}

/// With Q12 the completion port connects to a path during `submit`; the
/// listener accepts, and bytes and a shutdown cross the connection.
#[test]
fn a_unix_stream_binds_a_path_and_connects() {
    let backends = IOCP_INLINE[0] | BackendMask::BLOCKING_POOL;
    let config = config(backends).with_quirks(Quirks::UNIX_PATH_CONNECT_MAY_BLOCK);
    Engine::scope(&PCB, &config, |engine| {
        assert_eq!(engine.active_backends(), backends);
        let path = socket_path("unix-stream");
        let address = UnixAddress::path(&path).expect("address");
        // The pool binds only a registered socket, and `Inline` listens
        // only on an unregistered one: a registered socket keeps its kind.
        let listener = unix_socket(engine);
        let bind = SyscallOp::Bind { target: listener.into(), address: (&address).into() };
        assert_eq!(run(engine, bind), TerminalOutcome::Completed(0));
        assert!(path.exists(), "the bind created the socket file");
        let listener = engine.unregister(listener).expect("unregister");
        let listen = SyscallOp::Listen { target: listener.as_handle().into(), backlog: 4 };
        assert_eq!(run(engine, listen), TerminalOutcome::Completed(0));
        let listener = engine.register_as::<crate::resource::Listener>(listener).expect("listener");

        let client = unix_socket(engine);
        let connect = SyscallOp::Connect { target: client.into(), address: (&address).into() };
        assert_eq!(run(engine, connect), TerminalOutcome::Completed(0));
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        let accepted = only(engine);
        assert_eq!(accepted.outcome, TerminalOutcome::Completed(0), "{accepted:?}");
        let Done::Accept(Some(server)) = accepted.done else { panic!("no socket") };
        let server = engine.register(server).expect("register accepted").id();
        let named = SocketName::Unix(address);
        assert_eq!(engine.local_address(listener).expect("listener"), named);
        assert_eq!(engine.peer_address(client).expect("client's peer"), named);
        assert_eq!(engine.local_address(server).expect("server"), named);
        assert_eq!(engine.peer_address(server).expect("server's peer"), SocketName::Unnamed);
        assert_eq!(engine.local_address(client).expect("client"), SocketName::Unnamed);
        for end in [client, server] {
            let peer = engine.peer_identity(end).expect("peer");
            assert_eq!(peer.process.map(core::num::NonZeroU32::get), Some(std::process::id()));
            assert_eq!((peer.user, peer.group), (None, None));
        }
        // A Unix-domain socket neither bound nor connected has no name.
        let fresh = unix_socket(engine);
        let error = engine.local_address(fresh).expect_err("never bound");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let error = engine.peer_address(listener).expect_err("no peer");
        assert_eq!(error.kind(), ErrorKind::NotConnected);
        let send = SyscallOp::Send { target: client.into(), buf: filled(b"styx") };
        assert_eq!(run(engine, send), TerminalOutcome::Completed(4));
        let _ticket = engine
            .submit(SyscallOp::Recv {
                target: server.into(),
                buf: IoBuf::try_heap(8).expect("heap"),
            })
            .expect("recv");
        core::assert_matches!(only(engine).done, Done::Recv(ref buf) if buf.as_slice() == b"styx");
        let shutdown =
            SyscallOp::Shutdown { target: client.into(), how: std::net::Shutdown::Write };
        assert_eq!(run(engine, shutdown), TerminalOutcome::Completed(0));

        // A nonblocking client still completes its connect.
        let _ticket =
            engine.submit(socket_op(crate::op::SocketDomain::Unix, None)).expect("socket");
        let socket = created(only(engine));
        set_nonblocking(&socket);
        let client = engine.register(socket).expect("register").id();
        let connect = SyscallOp::Connect { target: client.into(), address: (&address).into() };
        assert_eq!(run(engine, connect), TerminalOutcome::Completed(0));

        // A path nobody listens on refuses the connect at once.
        let missing = UnixAddress::path(&socket_path("unix-missing")).expect("address");
        let client = unix_socket(engine);
        let connect = SyscallOp::Connect { target: client.into(), address: (&missing).into() };
        let TerminalOutcome::Failed { error, .. } = run(engine, connect) else {
            panic!("a connect to no listener succeeded")
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
        std::fs::remove_file(&path).ok();
    })
    .expect("engine");
}

/// Without Q12 a path connect is refused before any side effect, and an
/// IP address cannot name a Unix-domain peer.
#[test]
fn a_path_connect_needs_q12() {
    each(&IOCP_INLINE, |engine| {
        let path = socket_path("unix-refused");
        let address = UnixAddress::path(&path).expect("address");
        let client = unix_socket(engine);
        let rejected = engine
            .submit(SyscallOp::Connect { target: client.into(), address: (&address).into() })
            .expect_err("Q12 off");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let ip = SocketAddr::from(([127, 0, 0, 1], 9));
        let rejected = engine
            .submit(SyscallOp::Connect { target: client.into(), address: ip.into() })
            .expect_err("an IP peer");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
    });
}

/// A datagram socket in the Unix domain does not exist on Windows.
#[test]
fn a_unix_datagram_socket_is_refused() {
    each(&IOCP_INLINE, |engine| {
        let rejected = engine
            .submit(SyscallOp::Socket {
                domain: crate::op::SocketDomain::Unix,
                kind: crate::op::SocketType::Datagram,
                setup: None,
            })
            .expect_err("no AF_UNIX datagrams");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// IPv4 and IPv6 names come back with their ports; a socket never bound has no local name on Windows.
#[test]
fn ip_addresses_name_each_end() {
    each(&IOCP_INLINE, |engine| {
        for ip in LOOPBACKS {
            let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let local = client.local_addr().expect("client address");
            let listener =
                engine.register_as::<crate::resource::Listener>(listener).expect("listener");
            assert_eq!(engine.local_address(listener).expect("listener"), SocketName::Ip(address));
            let client = engine.register(client).expect("register").id();
            assert_eq!(engine.peer_address(client).expect("peer"), SocketName::Ip(address));
            assert_eq!(engine.local_address(client).expect("client"), SocketName::Ip(local));
            let fresh = unbound(engine, ip);
            let error = engine.local_address(fresh).expect_err("never bound");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
        }
    });
}
