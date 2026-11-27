use super::*;

#[cfg(target_os = "linux")]
#[test]
fn registered_connect_applies_setup_before_completion() {
    use crate::options::ConnectFlags;
    use rustix::net::sockopt;

    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let socket = new_socket(engine);
        let retained = socket.try_clone().expect("inspect socket");
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY | ConnectFlags::KEEPALIVE;

        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("connect");
        assert_eq!(engine.unregister(id).expect_err("setup still pending").kind(), ErrorKind::Busy);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(true));
        assert_eq!(sockopt::socket_keepalive(&retained), Ok(true));
        drop(listener.accept().expect("peer connected"));
        drop(engine.unregister(id).expect("setup released registration"));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn connect_setup_refuses_unsupported_options_before_connect() {
    use crate::options::ConnectFlags;

    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::TCP_FASTOPEN;

        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("preflight");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert_eq!(
            listener.accept().expect_err("no connection").kind(),
            std::io::ErrorKind::WouldBlock
        );

        let setup = ConnectSetup::new();
        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("empty setup");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(listener.accept().expect("peer connected"));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn connect_setup_refuses_raw_tcp_before_connect() {
    use crate::options::ConnectFlags;
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, getpeername, ipproto, socket_with};

    let raw_socket = || {
        socket_with(AddressFamily::INET, SocketType::RAW, SocketFlags::CLOEXEC, Some(ipproto::TCP))
    };
    // Raw sockets require CAP_NET_RAW.

    each(&POLLERS, |engine| {
        let socket = match raw_socket() {
            Ok(socket) => socket,
            Err(Errno::PERM | Errno::ACCESS) => return,
            other => other.expect("raw TCP socket"),
        };
        let retained = socket.try_clone().expect("inspect socket");
        let id = engine.register(socket).expect("register");
        let (_listener, address) = listener();
        let before = getpeername(&retained);
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;

        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("raw TCP socket must be rejected before connect");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(getpeername(&retained), before);
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn connect_setup_failure_reports_the_live_connection() {
    use crate::options::KeepAlive;

    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        // Linux rejects more than 127 keepalive probes after enabling keepalive.
        setup.common.keepalive =
            Some(KeepAlive { count: core::num::NonZeroU32::new(128), ..KeepAlive::default() });
        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("submit");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
        drop(listener.accept().expect("peer connected"));
        let socket = engine.unregister(id).expect("release connection");
        assert_eq!(rustix::net::sockopt::socket_keepalive(socket), Ok(true));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn canceled_connect_setup_only_applies_on_success() {
    use crate::options::ConnectFlags;
    use rustix::net::sockopt;

    each(&POLLERS, |engine| {
        let (_listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        let ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("connect");
        let cookie = ticket.cookie();
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, cookie);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Completed(0) | TerminalOutcome::Canceled(CancelEffect::Uncertain)
        );
        let socket = engine.unregister(id).expect("release connection");
        assert_eq!(
            sockopt::tcp_nodelay(&socket),
            Ok(done.outcome == TerminalOutcome::Completed(0))
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn graph_waits_for_connect_setup_before_starting_dependents() {
    use crate::options::{CommonConnectSetup, KeepAlive};

    const SETUP: ConnectSetup = ConnectSetup {
        common: CommonConnectSetup {
            keepalive: Some(KeepAlive {
                idle: None,
                interval: None,
                count: core::num::NonZeroU32::new(128),
            }),
            ..CommonConnectSetup::new()
        },
        ..ConnectSetup::new()
    };
    each(&POLLERS, |engine| {
        let (_listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let graph = OpGraph::build(|graph| {
            let connect = graph.add(
                SyscallOp::ConnectWithSetup {
                    target: id.into(),
                    address: address.into(),
                    setup: &SETUP,
                },
                &[],
            )?;
            graph.add(
                SyscallOp::Shutdown { target: id.into(), how: std::net::Shutdown::Both },
                &[connect],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        let done = graph_done(engine, &tickets);
        core::assert_matches!(
            done.as_slice(),
            [
                Completion {
                    outcome: TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. },
                    ..
                },
                Completion { outcome: SKIPPED, .. }
            ]
        );
    });
}

/// Fixed-table entries are removed only after both registrations are
/// known to be idle. The pair can then run on the destination.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_detaches_two_io_uring_fixed_files() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let from = scratch_file();
        assert_eq!(rustix::io::pwrite(&from, b"x", 0).expect("seed source"), 1);
        let from = engine.register_as::<Seekable>(from).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return None;
        }
        assert!(matches!(engine.attachment_of(to), Some(Attachment::Fixed(_))));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let pair = engine.detach_pair(&PCB, from, to, op).expect("detach both");
        assert_eq!(engine.attachment_of(from), None);
        assert_eq!(engine.attachment_of(to), None);
        Some(pair)
    })
    .expect("io_uring engine");
    let Some(pair) = pair else { return };
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        let adopted = engine.adopt_pair(pair).expect("adopt both");
        let _ticket = engine.submit(adopted.op).expect("transfer");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read target");
        core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == b"x");
    })
    .expect("destination engine");
}

/// A real kernel error removing the second fixed slot leaves both
/// original registrations usable and allows the caller to retry.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_keeps_both_ids_after_second_fixed_file_update_fails() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let seed = |byte| {
            let file = scratch_file();
            assert_eq!(rustix::io::pwrite(&file, &[byte], 0).expect("seed file"), 1);
            file
        };
        let from = engine.register_as::<Seekable>(seed(b'a')).expect("source");
        let to = engine.register_as::<Seekable>(seed(b'b')).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return;
        }
        let id = to.id();
        let file = engine.files.get_mut(id.index, id.generation).expect("live target");
        let actual = core::mem::replace(&mut file.attachment, Attachment::Fixed(i32::MAX));
        assert!(matches!(actual, Attachment::Fixed(_)));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let rejected = engine.detach_pair(&PCB, from, to, op).expect_err("second update refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.attachment_of(from), Some(Attachment::Plain));
        // The rejected native update left the real fixed entry untouched.
        engine.files.get_mut(id.index, id.generation).expect("live target").attachment = actual;
        for (id, expected) in [(from, b'a'), (to, b'b')] {
            let ticket = engine.submit(read_op(id.into(), 1)).expect("read original ID");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
            core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == [expected]);
        }
        drop(engine.detach_pair(&PCB, from, to, rejected.op).expect("retry with original operands"));
    })
    .expect("io_uring engine");
}

/// Pair adoption uses ordinary descriptors even when io_uring has a fixed
/// table. Both registrations remain usable through a round trip.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_adopts_into_io_uring_as_ordinary_descriptors() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Seekable>(scratch_file()).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let adopted = engine.adopt_pair(pair).expect("adopt pair");
        assert_eq!(engine.attachment_of(adopted.first), Some(Attachment::Plain));
        assert_eq!(engine.attachment_of(adopted.second), Some(Attachment::Plain));
        let _ticket = engine.submit(read_op(adopted.first.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(adopted.second).expect("free second slot"));
        let replacement =
            engine.register_as::<Seekable>(scratch_file()).expect("fresh registration");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: adopted.first, offset: 0 },
            to: Endpoint::Seekable { file: replacement, offset: 0 },
            len: 1,
        };
        drop(
            engine
                .detach_pair(&PCB, adopted.first, replacement, op)
                .expect("detach with at most one fixed file"),
        );
    })
    .expect("io_uring engine");
}

/// Linux has no vnode watch yet: every primary refuses it intact.
#[cfg(target_os = "linux")]
#[test]
fn linux_refuses_a_vnode_watch_intact() {
    use crate::op::VnodeEvents;
    each(&ALL, |engine| {
        let file = scratch_file();
        let op = SyscallOp::WatchVnode { target: file.as_fd().into(), events: VnodeEvents::all() };
        let rejected = engine.submit(op).expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { events, .. } if events.is_all());
    });
}

/// A portable chain still uses the native route for a link deadline.
#[cfg(target_os = "linux")]
#[test]
fn portable_chain_uses_native_deadline_on_io_uring() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let reader = engine.register(reader).expect("register pipe");
        let tickets = engine
            .submit_portable_chain([
                read_op(reader.into(), 1),
                SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
            ])
            .expect("native deadline");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [SKIPPED, TerminalOutcome::Completed(0)]);
    });
}
