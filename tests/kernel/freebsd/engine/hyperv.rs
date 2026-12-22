//! Hyper-V sockets in a FreeBSD guest: refusal without `hv_sock` or its
//! hypervisor, and bind, listen and naming with it.

use super::*;
use crate::net::{HyperVAddress, SocketName};

fn hyperv_socket(engine: &mut Engine<'_, Heap>, kind: SocketType) -> Completion<Heap> {
    let _ticket = engine
        .submit(SyscallOp::Socket { domain: SocketDomain::HyperV, kind, setup: None })
        .expect("submit");
    only(engine)
}

fn bind(engine: &mut Engine<'_, Heap>, fd: &OwnedFd, address: HyperVAddress) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Bind { target: fd.as_fd().into(), address: address.into() })
        .expect("bind");
    only(engine).outcome
}

/// A bound socket names its port and refuses a second bind and a connect,
/// either of which would corrupt the kernel's list of bound sockets.
#[test]
fn a_hyperv_socket_is_refused_or_binds_once() {
    each(&with_inline(), |engine| {
        let rejected = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::HyperV,
                kind: SocketType::Datagram,
                setup: None,
            })
            .map(|_| ())
            .map_err(|rejected| rejected.error.kind());
        if rejected.is_ok() {
            core::assert_matches!(
                only(engine).outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::Unsupported
            );
        } else {
            assert_eq!(rejected, Err(ErrorKind::Unsupported));
        }
        let done = hyperv_socket(engine, SocketType::Stream);
        if let TerminalOutcome::Failed { error, effect } = done.outcome {
            assert_eq!((error.os_code(), effect), (libc::EAFNOSUPPORT, FailureEffect::NoEffect));
            return;
        }
        let listener = created(done);
        assert_socket_flags(&listener);
        let address = HyperVAddress::new(0x0c4a_0001);
        assert_eq!(bind(engine, &listener, address), TerminalOutcome::Completed(0));
        assert_eq!(
            engine.local_address(listener.as_fd()).expect("listener"),
            SocketName::HyperV(address)
        );
        core::assert_matches!(
            bind(engine, &listener, HyperVAddress::new(0x0c4a_0002)),
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidInput
        );
        if engine.active_backends().intersects(BackendMask::ALL_READINESS) {
            let _ticket = engine
                .submit(SyscallOp::Connect {
                    target: listener.as_fd().into(),
                    address: HyperVAddress::new(1).into(),
                })
                .expect("connect");
            core::assert_matches!(
                only(engine).outcome,
                TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::InvalidInput
            );
        }
        let error = engine.peer_address(listener.as_fd()).expect_err("no peer");
        assert_eq!(error.kind(), ErrorKind::NotConnected);
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));

        let second = created(hyperv_socket(engine, SocketType::Stream));
        core::assert_matches!(
            bind(engine, &second, address),
            TerminalOutcome::Failed { error, .. } if error.os_code() == libc::EADDRINUSE
        );
    });
}

/// The guest's half of the Windows test `a_host_and_its_guest_connect_both_ways`,
/// which must be running on the host. A connected socket names the host's
/// port; an accepted one cannot. A carrier accepts each name and no other.
#[test]
#[ignore = "requires a Hyper-V host running its half"]
fn a_guest_and_its_host_connect_both_ways() {
    each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
        let listener = created(hyperv_socket(engine, SocketType::Stream));
        let own = HyperVAddress::new(0x0c4a_0004);
        assert_eq!(bind(engine, &listener, own), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));

        let client = created(hyperv_socket(engine, SocketType::Stream));
        let host = HyperVAddress::new(0x0c4a_0003);
        let _ticket = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address: host.into() })
            .expect("connect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_eq!(engine.peer_address(client.as_fd()).expect("peer"), SocketName::HyperV(host));
        #[cfg(feature = "quic")]
        check_carrier(&client, host);
        exchange(engine, &client, b"styx", true);

        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let server = created(only(engine));
        let unknown = HyperVAddress::new(HyperVAddress::PORT_UNKNOWN);
        assert_eq!(engine.peer_address(server.as_fd()).expect("peer"), SocketName::HyperV(unknown));
        assert_eq!(engine.local_address(server.as_fd()).expect("local"), SocketName::HyperV(own));
        #[cfg(feature = "quic")]
        check_carrier(&server, unknown);
        exchange(engine, &server, b"obol", false);
    });
}

#[cfg(feature = "quic")]
fn check_carrier(socket: &OwnedFd, peer: HyperVAddress) {
    use crate::quic::{AddressValidation, Carrier, Local};
    let carrier = |peer| {
        Carrier::new(peer, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("carrier")
    };
    assert!(Local::hyperv(carrier(peer), socket.as_fd()).is_ok());
    let wrong = HyperVAddress::new(peer.port() ^ 1);
    let back = Local::hyperv(carrier(wrong), socket.as_fd()).expect_err("wrong peer");
    assert_eq!(back.peer(), &wrong);
}

/// Sends `bytes` and reads them back, or the other way around.
fn exchange(engine: &mut Engine<'_, Heap>, socket: &OwnedFd, bytes: &[u8], first: bool) {
    for sending in [first, !first] {
        if sending {
            let send = SyscallOp::Send { target: socket.as_fd().into(), buf: filled(bytes) };
            let _ticket = engine.submit(send).expect("send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        } else {
            let buf = IoBuf::try_heap(8).expect("heap");
            let _ticket = engine
                .submit(SyscallOp::Recv { target: socket.as_fd().into(), buf })
                .expect("recv");
            core::assert_matches!(only(engine).done, Done::Recv(ref buf) if buf.as_slice() == bytes);
        }
    }
}
