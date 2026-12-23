use super::*;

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

/// An abstract name has no file, so `Inline` binds it during `submit`;
/// without `Inline` only io_uring does (`setup_opcodes.rs`), and elsewhere
/// the operation comes back intact.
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
        let named = engine.local_address(fd.as_fd()).expect("local address");
        assert_eq!(named, crate::net::SocketName::Unix(address));
    });
    let name = format!("charon-abstract-{}", std::process::id());
    let address = UnixAddress::abstract_name(name.as_bytes()).expect("name");
    each(&ALL, |engine| {
        engine.decline_on_uring(SyscallOpKind::Bind);
        let fd = unix_socket(engine, SocketType::Stream);
        let rejected = engine
            .submit(SyscallOp::Bind { target: fd.as_fd().into(), address: (&address).into() })
            .expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Bind { address: a, .. } if a == (&address).into());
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
