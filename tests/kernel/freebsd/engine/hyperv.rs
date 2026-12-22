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
