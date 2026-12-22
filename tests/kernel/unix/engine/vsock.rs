//! VM sockets (`AF_VSOCK`): creation or host absence refusal on Linux and
//! Apple, and Linux `vsock_loopback` bind, listen, connect, accept,
//! local/peer naming, refusals and duplicate mode restoration.

use super::*;
#[cfg(target_os = "linux")]
use crate::net::{SocketName, VsockAddress};

fn vsock_socket(engine: &mut Engine<'_, Heap>, kind: SocketType) -> Completion<Heap> {
    let _ticket = engine
        .submit(SyscallOp::Socket { domain: SocketDomain::Vsock, kind, setup: None })
        .expect("submit");
    only(engine)
}

#[cfg(target_os = "linux")]
fn bind_vsock(
    engine: &mut Engine<'_, Heap>,
    fd: &OwnedFd,
    address: VsockAddress,
) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Bind { target: fd.as_fd().into(), address: address.into() })
        .expect("bind");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Bind);
    done.outcome
}

#[cfg(target_os = "linux")]
fn connect_vsock(
    engine: &mut Engine<'_, Heap>,
    fd: &OwnedFd,
    address: VsockAddress,
) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Connect { target: fd.as_fd().into(), address: address.into() })
        .expect("connect");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Connect);
    done.outcome
}

/// Every backend set either creates a non-blocking, close-on-exec VM stream
/// socket or fails with no effect (`ENODEV` or `EAFNOSUPPORT`). On macOS
/// outside a Virtualization.framework guest, socket creation fails with `ENODEV`.
#[test]
fn a_vsock_socket_is_created_or_refused_by_its_transport() {
    each(&with_inline(), |engine| {
        let done = vsock_socket(engine, SocketType::Stream);
        match done.outcome {
            TerminalOutcome::Completed(0) => {
                let fd = created(done);
                assert_socket_flags(&fd);
            }
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } => {
                if cfg!(target_vendor = "apple") {
                    assert_eq!(error.os_code(), libc::ENODEV);
                } else {
                    assert!(
                        error.os_code() == libc::ENODEV || error.os_code() == libc::EAFNOSUPPORT,
                        "unexpected os_code: {error:?}"
                    );
                }
            }
            other @ (TerminalOutcome::Completed(_)
            | TerminalOutcome::Canceled(_)
            | TerminalOutcome::Failed { .. }) => panic!("unexpected outcome: {other:?}"),
        }
    });
}

/// `Inline` binds and listens on `(CID_LOCAL, PORT_ANY)`; the primary
/// connects and accepts, `local_address`/`peer_address` report each end's
/// VSOCK identity, and bytes cross the connection.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the Linux vsock_loopback transport"]
fn a_vsock_stream_binds_connects_and_names_each_end() {
    each(&with_inline(), |engine| {
        let listener = created(vsock_socket(engine, SocketType::Stream));
        let any_port = VsockAddress::new(VsockAddress::CID_LOCAL, VsockAddress::PORT_ANY);
        assert_eq!(bind_vsock(engine, &listener, any_port), TerminalOutcome::Completed(0));

        let SocketName::Vsock(bound) = engine.local_address(listener.as_fd()).expect("local")
        else {
            panic!("expected Vsock local address");
        };
        assert_eq!(bound.cid(), VsockAddress::CID_LOCAL);
        assert_ne!(bound.port(), VsockAddress::PORT_ANY);
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));

        if engine.active_backends() == POOL | BackendMask::INLINE {
            let client = created(vsock_socket(engine, SocketType::Stream));
            let rejected = engine
                .submit(SyscallOp::Connect { target: client.as_fd().into(), address: bound.into() })
                .expect_err("no route");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            return;
        }

        let client = created(vsock_socket(engine, SocketType::Stream));
        assert_eq!(connect_vsock(engine, &client, bound), TerminalOutcome::Completed(0));
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let accepted = created(only(engine));

        assert_eq!(
            engine.local_address(listener.as_fd()).expect("listener"),
            SocketName::Vsock(bound)
        );
        assert_eq!(
            engine.peer_address(client.as_fd()).expect("client peer"),
            SocketName::Vsock(bound)
        );
        // Connected Linux clients report `CID_ANY` for their local CID.
        let SocketName::Vsock(client_local) = engine.local_address(client.as_fd()).expect("client")
        else {
            panic!("expected Vsock client local address");
        };
        let SocketName::Vsock(accepted_peer) =
            engine.peer_address(accepted.as_fd()).expect("accepted peer")
        else {
            panic!("expected Vsock accepted peer address");
        };
        assert_eq!(client_local.port(), accepted_peer.port());

        // `vsock_loopback` queues packets onto a kernel workqueue, so an
        // immediate non-blocking read can hit `EAGAIN` before delivery.
        rustix::io::ioctl_fionbio(&accepted, false).expect("blocking accepted");
        assert_eq!(rustix::io::write(&client, b"styx"), Ok(4));
        let mut got = [0; 8];
        assert_eq!(rustix::io::read(&accepted, &mut got), Ok(4));
        assert_eq!(&got[..4], b"styx");
    });
}

/// Datagram VSOCK sockets need a provider that has them (VMCI, not virtio
/// or loopback) and are otherwise refused without effect (`ENODEV`), connecting
/// to an unbound port fails `Uncertain`, and mismatched IP/VSOCK bind
/// addresses fail without effect.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the Linux vsock_loopback transport"]
fn vsock_refusals() {
    each(&with_inline(), |engine| {
        let dgram = vsock_socket(engine, SocketType::Datagram);
        if let TerminalOutcome::Failed { error, effect } = dgram.outcome {
            assert_eq!((error.os_code(), effect), (libc::ENODEV, FailureEffect::NoEffect));
        } else {
            let dgram = created(dgram);
            assert_eq!(
                rustix::net::sockopt::socket_type(&dgram),
                Ok(rustix::net::SocketType::DGRAM)
            );
            #[cfg(feature = "quic")]
            carrier::refuses(&dgram);
        }

        let ip = core::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let vsock = created(vsock_socket(engine, SocketType::Stream));
        let _ticket = engine
            .submit(SyscallOp::Bind { target: vsock.as_fd().into(), address: ip.into() })
            .expect("bind");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );

        let _ticket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Ipv4,
                kind: SocketType::Stream,
                setup: None,
            })
            .expect("socket");
        let tcp = created(only(engine));
        let vaddr = VsockAddress::new(VsockAddress::CID_LOCAL, 54_321);
        core::assert_matches!(
            bind_vsock(engine, &tcp, vaddr),
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );

        if engine.active_backends() != POOL | BackendMask::INLINE {
            let client = created(vsock_socket(engine, SocketType::Stream));
            core::assert_matches!(
                connect_vsock(engine, &client, vaddr),
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::ConnectionReset
                        || error.kind() == ErrorKind::ConnectionRefused
            );
        }
    });
}

/// Registering blocking VSOCK sockets sets non-blocking mode for readiness
/// primaries and restores blocking mode on unregister, leaving duplicates
/// blocking again; io_uring leaves blocking mode untouched.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the Linux vsock_loopback transport"]
fn vsock_registrations_restore_the_mode_of_a_duplicate() {
    use rustix::net::{AddressFamily, SocketType as RawType};

    let pollers = POLLERS.map(|primary| primary | BackendMask::INLINE);
    each(&pollers, |engine| {
        let readiness = engine.active_backends().intersects(BackendMask::ALL_READINESS);
        let listener =
            rustix::net::socket(AddressFamily::VSOCK, RawType::STREAM, None).expect("listener");
        let kept_listener = listener.try_clone().expect("dup");
        let client =
            rustix::net::socket(AddressFamily::VSOCK, RawType::STREAM, None).expect("client");
        let kept_client = client.try_clone().expect("dup");
        assert!(!nonblocking(&kept_listener) && !nonblocking(&kept_client));

        let any_port = VsockAddress::new(VsockAddress::CID_LOCAL, VsockAddress::PORT_ANY);
        rustix::net::bind(&listener, &any_port).expect("bind");
        let SocketName::Vsock(bound) = engine.local_address(listener.as_fd()).expect("local")
        else {
            panic!("expected Vsock local address");
        };
        rustix::net::listen(&listener, 4).expect("listen");

        let listener = engine.register(listener).expect("register the listener");
        let client = engine.register(client).expect("register the client");
        assert_eq!(nonblocking(&kept_listener), readiness);
        assert_eq!(nonblocking(&kept_client), readiness);

        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.id().into(), setup: None })
            .expect("accept");
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.id().into(), address: bound.into() })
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
        rustix::io::ioctl_fionbio(&accepted, false).expect("blocking accepted");
        assert_eq!(rustix::io::write(&kept_client, b"obol"), Ok(4));
        let mut got = [0; 4];
        assert_eq!(rustix::io::read(&accepted, &mut got), Ok(4));
        assert_eq!(&got, b"obol");
    });
}

/// A kernel link cannot wait for the poll that may follow a VM-socket
/// connect: a chain or link timeout with one comes back intact. The
/// portable chain starts the send once the connect is complete.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the Linux vsock_loopback transport"]
fn a_vsock_connect_is_ordered_but_not_linked() {
    let pollers = POLLERS.map(|primary| primary | BackendMask::INLINE);
    each(&pollers, |engine| {
        let listener = created(vsock_socket(engine, SocketType::Stream));
        let any = VsockAddress::new(VsockAddress::CID_LOCAL, VsockAddress::PORT_ANY);
        assert_eq!(bind_vsock(engine, &listener, any), TerminalOutcome::Completed(0));
        let SocketName::Vsock(address) = engine.local_address(listener.as_fd()).expect("local")
        else {
            panic!("expected a VM address");
        };
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));
        let client = created(vsock_socket(engine, SocketType::Stream));
        let client = engine.register(client).expect("register");
        let target = client.id();
        let connect = || SyscallOp::Connect { target: target.into(), address: address.into() };
        let send = || SyscallOp::Send { target: target.into(), buf: filled(b"obol") };

        let bounded = [connect(), SyscallOp::LinkTimeout { duration: Duration::from_secs(5) }];
        let rejected = engine.submit_chain(bounded).expect_err("no link timeout");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.ops,
            [SyscallOp::Connect { .. }, SyscallOp::LinkTimeout { .. }],
            "intact"
        );
        let rejected = engine.submit_chain([connect(), send()]).expect_err("not linked");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.ops,
            [SyscallOp::Connect { .. }, SyscallOp::Send { ref buf, .. }] if buf.as_slice() == b"obol",
            "intact"
        );
        assert!(engine.reap().is_none(), "nothing in flight");

        let _tickets = engine.submit_portable_chain([connect(), send()]).expect("in steps");
        let mut done = [None, None];
        while done.iter().any(Option::is_none) {
            let next = engine.wait().expect("wait").expect("in flight");
            let slot = usize::from(matches!(next.done, Done::Send(_)));
            assert!(done[slot].replace(next.outcome).is_none(), "one completion each");
        }
        assert_eq!(
            done,
            [Some(TerminalOutcome::Completed(0)), Some(TerminalOutcome::Completed(4))]
        );
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let server = created(only(engine));
        let mut got = [0; 4];
        assert_eq!(rustix::io::read(&server, &mut got), Ok(4));
        assert_eq!(&got, b"obol");
        drop(engine.unregister(client).expect("unregister"));
    });
}

#[cfg(all(target_os = "linux", feature = "quic"))]
mod carrier {
    use super::super::shared_tests::quic::{engine_transfer, exchange_between};
    use super::*;
    use crate::quic::{AddressValidation, Carrier, Local, LocalMode, LocalRead};
    use core::num::NonZeroUsize;

    fn carrier(peer: VsockAddress) -> Carrier<VsockAddress> {
        Carrier::new(peer, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("carrier")
    }

    /// A socket no carrier can use returns the carrier intact.
    pub(super) fn refuses(socket: &OwnedFd) {
        let peer = VsockAddress::new(VsockAddress::CID_HOST, 443);
        let back = Local::vsock(carrier(peer), socket.as_fd()).expect_err("not a carrier");
        assert_eq!(back.peer(), &peer);
    }

    /// Binds a new socket to `port`. A port just closed stays taken until
    /// the transport has seen both ends go.
    #[expect(clippy::panic, reason = "test helper: a port never released fails the test")]
    fn bound(engine: &mut Engine<'_, Heap>, kind: SocketType, port: u32) -> OwnedFd {
        let socket = created(vsock_socket(engine, kind));
        let address = VsockAddress::new(VsockAddress::CID_LOCAL, port);
        for _ in 0..1000 {
            match rustix::net::bind(&socket, &address) {
                Err(rustix::io::Errno::ADDRINUSE) => {
                    thread::sleep(Duration::from_millis(10));
                }
                done => {
                    done.expect("bind");
                    return socket;
                }
            }
        }
        panic!("port {port} was never released");
    }

    /// A connected client and server on the given ports, and the address
    /// each reports for its peer.
    #[expect(clippy::panic, reason = "test helper: another address family fails the test")]
    fn pair(
        engine: &mut Engine<'_, Heap>,
        kind: SocketType,
        ports: (u32, u32),
    ) -> ([OwnedFd; 2], (VsockAddress, VsockAddress)) {
        let listener = bound(engine, kind, ports.0);
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));
        let SocketName::Vsock(address) = engine.local_address(listener.as_fd()).expect("listener")
        else {
            panic!("expected a VM address")
        };
        let client = bound(engine, kind, ports.1);
        assert_eq!(connect_vsock(engine, &client, address), TerminalOutcome::Completed(0));
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let server = created(only(engine));
        let SocketName::Vsock(peer) = engine.peer_address(server.as_fd()).expect("peer") else {
            panic!("expected a VM address")
        };
        ([client, server], (address, peer))
    }

    fn round(
        engine: &mut Engine<'_, Heap>,
        mode: LocalMode,
        [client, server]: &[OwnedFd; 2],
        keys: (VsockAddress, VsockAddress),
    ) {
        exchange_between(
            keys,
            mode,
            |carrier| Local::vsock(carrier, client.as_fd()).expect("client's peer"),
            |carrier| Local::vsock(carrier, server.as_fd()).expect("server's peer"),
            |forward, packet, buffer| {
                let (tx, rx) = if forward { (client, server) } else { (server, client) };
                engine_transfer(engine, (tx.as_fd(), rx.as_fd()), mode, packet, buffer)
            },
        );
    }

    /// QUIC runs both ways through the engine, framed on a stream and one
    /// packet per record on a sequenced-packet socket. A wrong CID or port
    /// returns the carrier intact and leaves the socket's blocking mode. A
    /// connection that recycles both ports reports the retired peer's
    /// address; its fresh carrier sees none of the abandoned bytes.
    #[test]
    #[ignore = "requires the Linux vsock_loopback transport"]
    fn quic_crosses_vsock_and_recycled_ports() {
        let pollers = POLLERS.map(|primary| primary | BackendMask::INLINE);
        for (kind, mode) in
            [(SocketType::Stream, LocalMode::Exclusive), (SocketType::SeqPacket, LocalMode::Record)]
        {
            each(&pollers, |engine| {
                let any = VsockAddress::PORT_ANY;
                let (sockets, keys) = pair(engine, kind, (any, any));
                let (address, peer) = keys;
                let [client, server] = &sockets;
                for blocking in [true, false] {
                    rustix::io::ioctl_fionbio(client, !blocking).expect("mode");
                    for wrong in [
                        VsockAddress::new(VsockAddress::CID_HOST, address.port()),
                        VsockAddress::new(address.cid(), address.port() ^ 1),
                    ] {
                        let back = Local::vsock(carrier(wrong), client.as_fd());
                        assert_eq!(back.expect_err("wrong peer").peer(), &wrong);
                    }
                    assert_eq!(nonblocking(client), !blocking);
                }
                round(engine, mode, &sockets, keys);

                // The client leaves inside a frame, with more bytes unread.
                let part = [4, 0, 7];
                if mode == LocalMode::Exclusive {
                    let mut retired = Local::vsock(carrier(peer), server.as_fd()).expect("server");
                    let mut read = [0; 3];
                    let route = (client.as_fd(), server.as_fd());
                    assert_eq!(engine_transfer(engine, route, mode, &part, &mut read), 3);
                    let now = Instant::now();
                    let taken = retired.receive_from(now, &peer, &read, LocalRead::Bytes);
                    assert_eq!(taken.expect("a partial frame"), 3);
                    assert_eq!(retired.eof().map_err(|e| e.kind()), Err(ErrorKind::BrokenPipe));
                }
                assert_eq!(rustix::io::write(client, &part), Ok(3));
                drop(sockets);

                let (sockets, recycled) = pair(engine, kind, (address.port(), peer.port()));
                assert_eq!(recycled, keys, "the addresses do not tell the connections apart");
                round(engine, mode, &sockets, keys);
            });
        }
    }
}
