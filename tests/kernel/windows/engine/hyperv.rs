//! Hyper-V sockets (`AF_HYPERV`): creation or refusal without a Hyper-V
//! host, and bind, listen, connect, accept, naming and QUIC over loopback.

use super::*;
use crate::net::{HyperVAddress, HyperVId, SocketName};
use crate::op::SocketDomain;
use crate::resource::{Listener, ResourceId};

fn run<'e>(engine: &mut Engine<'e, Heap>, op: SyscallOp<'e, '_, Heap>) -> TerminalOutcome {
    let _ticket = engine.submit(op).expect("submit");
    only(engine).outcome
}

/// Without the Hyper-V socket driver Winsock lists the provider but creates
/// no socket (`WSAENETDOWN`). No provider has datagrams.
#[test]
fn a_hyperv_socket_is_created_or_refused_by_its_provider() {
    each(&IOCP_INLINE, |engine| {
        let _ticket = engine.submit(socket_op(SocketDomain::HyperV, None)).expect("submit");
        let done = only(engine);
        if let TerminalOutcome::Failed { error, effect } = done.outcome {
            assert_eq!(error.os_code(), windows_sys::Win32::Networking::WinSock::WSAENETDOWN);
            assert_eq!(effect, FailureEffect::NoEffect);
        } else {
            drop(created(done));
        }
        let rejected = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::HyperV,
                kind: crate::op::SocketType::Datagram,
                setup: None,
            })
            .expect_err("no Hyper-V datagrams");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

fn hyperv_socket(engine: &mut Engine<'_, Heap>) -> OwnedDescriptor {
    let _ticket = engine.submit(socket_op(SocketDomain::HyperV, None)).expect("socket");
    created(only(engine))
}

#[expect(clippy::panic, reason = "test helper: another name fails the test")]
fn hyperv_name(name: Result<SocketName, Error>) -> HyperVAddress {
    let Ok(SocketName::HyperV(address)) = name else { panic!("no Hyper-V name: {name:?}") };
    address
}

/// A registered client and server connected through `address`.
fn pair<'e>(engine: &mut Engine<'e, Heap>, address: HyperVAddress) -> [ResourceId<'e>; 2] {
    let listener = hyperv_socket(engine);
    let bind = SyscallOp::Bind { target: listener.as_handle().into(), address: address.into() };
    assert_eq!(run(engine, bind), TerminalOutcome::Completed(0));
    let name = hyperv_name(engine.local_address(listener.as_handle()));
    assert_eq!(name.service(), address.service());
    let listen = SyscallOp::Listen { target: listener.as_handle().into(), backlog: 4 };
    assert_eq!(run(engine, listen), TerminalOutcome::Completed(0));
    let listener = engine.register_as::<Listener>(listener).expect("register the listener");
    let client = hyperv_socket(engine);
    let client = engine.register(client).expect("register the client").id();
    let _accept =
        engine.submit(SyscallOp::Accept { target: listener.into(), setup: None }).expect("accept");
    let _connect = engine
        .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
        .expect("connect");
    let mut server = None;
    for _ in 0..2 {
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{done:?}");
        if let Done::Accept(socket) = done.done {
            server = socket;
        }
    }
    let server = engine.register(server.expect("accepted")).expect("register accepted").id();
    drop(engine.unregister(listener).expect("unregister the listener"));
    [client, server]
}

/// The completion port connects and accepts over the loopback partition.
/// The client's peer is the service it connected to. The server's peer is a
/// service the provider made up for this connection. An address of another
/// family is refused, and a service nobody serves fails the connect.
#[test]
#[ignore = "requires an active Hyper-V host"]
fn a_hyperv_stream_connects_and_names_each_end() {
    each(&IOCP_INLINE, |engine| {
        let address = HyperVAddress::new(HyperVId::LOOPBACK, HyperVId::from_port(0x0c4a_0001));
        let mut seen = None;
        for _ in 0..2 {
            let [client, server] = pair(engine, address);
            assert_eq!(hyperv_name(engine.peer_address(client)), address);
            let local = hyperv_name(engine.local_address(client));
            let peer = hyperv_name(engine.peer_address(server));
            assert_eq!(peer, HyperVAddress::new(HyperVId::LOOPBACK, local.service()));
            assert_ne!(seen.replace(peer), Some(peer), "each connection has its own");
        }

        let fresh = hyperv_socket(engine);
        let error = engine.local_address(fresh.as_handle()).expect_err("never bound");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let fresh = engine.register(fresh).expect("register").id();
        let ip = SocketAddr::from(([127, 0, 0, 1], 9));
        let rejected = engine
            .submit(SyscallOp::Connect { target: fresh.into(), address: ip.into() })
            .expect_err("an IP peer");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let unserved = HyperVAddress::new(HyperVId::LOOPBACK, HyperVId::from_port(0x0c4a_00ff));
        let connect = SyscallOp::Connect { target: fresh.into(), address: unserved.into() };
        core::assert_matches!(
            run(engine, connect),
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::ConnectionRefused
        );
    });
}

/// Hyper-V options need a Hyper-V socket, and the time has a limit.
#[test]
fn hyperv_options_reach_the_provider() {
    use crate::options::SocketOption;
    use crate::options::windows::{HyperVOption as O, WindowsOption};

    fn set(id: ResourceId<'_>, option: O) -> SyscallOp<'_, '_, Heap> {
        let option = SocketOption::Windows(WindowsOption::HyperV(option));
        SyscallOp::SetOption { target: id.into(), option }
    }
    let time = |seconds| O::ConnectTimeout(Duration::from_secs(seconds));
    each(&IOCP_INLINE, |engine| {
        let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let tcp = engine.register(tcp).expect("register").id();
        let rejected = engine.submit(set(tcp, time(5))).expect_err("TCP");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        let _ticket = engine.submit(socket_op(SocketDomain::HyperV, None)).expect("submit");
        let done = only(engine);
        if matches!(done.outcome, TerminalOutcome::Failed { .. }) {
            return;
        }
        let socket = engine.register(created(done)).expect("register").id();
        for option in [time(5), time(300), O::ConnectedSuspend(true), O::ConnectedSuspend(false)] {
            let _ticket = engine.submit(set(socket, option)).expect("admitted");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0), "{option:?}");
        }
        let _ticket = engine.submit(set(socket, time(301))).expect("admitted");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::InvalidInput
        );
    });
}

/// QUIC runs both ways over a framed stream, on two connections to one
/// service. The client must be registered to connect, so its carrier is
/// bound between registrations. A wrong partition or service returns the
/// carrier intact.
#[cfg(feature = "quic")]
#[test]
#[ignore = "requires an active Hyper-V host"]
fn quic_crosses_hyperv_streams() {
    each(&IOCP_INLINE, |engine| {
        let address = HyperVAddress::new(HyperVId::LOOPBACK, HyperVId::from_port(0x0c4a_0002));
        quic_crosses_a_connection(engine, address);
        quic_crosses_a_connection(engine, address);
    });
}

#[cfg(feature = "quic")]
#[expect(clippy::panic, reason = "test helper: another descriptor fails the test")]
fn quic_crosses_a_connection(engine: &mut Engine<'_, Heap>, address: HyperVAddress) {
    use super::super::shared_tests::quic::{engine_transfer, exchange_between};
    use crate::quic::{AddressValidation, Carrier, Local, LocalMode};
    use core::num::NonZeroUsize;

    let [client_socket, server_socket] =
        pair(engine, address).map(|id| engine.unregister(id).expect("unregister"));
    let peer = hyperv_name(engine.peer_address(server_socket.as_handle()));
    for wrong in [
        HyperVAddress::new(HyperVId::PARENT, address.service()),
        HyperVAddress::new(address.vm(), HyperVId::from_port(1)),
    ] {
        let carrier = Carrier::new(wrong, None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("carrier");
        let back = Local::hyperv(carrier, client_socket.as_handle());
        assert_eq!(back.expect_err("wrong peer").peer(), &wrong);
    }
    let [client, server] = [&client_socket, &server_socket].map(|socket| {
        let OwnedDescriptor::Socket(socket) = socket else { panic!("not a socket") };
        let socket = OwnedDescriptor::Socket(socket.try_clone().expect("duplicate"));
        engine.register(socket).expect("register again").id()
    });
    exchange_between(
        (address, peer),
        LocalMode::Exclusive,
        |carrier| Local::hyperv(carrier, client_socket.as_handle()).expect("client's peer"),
        |carrier| Local::hyperv(carrier, server_socket.as_handle()).expect("server's peer"),
        |forward, packet, buffer| {
            let route = if forward { (client, server) } else { (server, client) };
            engine_transfer(engine, route, LocalMode::Exclusive, packet, buffer)
        },
    );
}

fn send<'e>(engine: &mut Engine<'e, Heap>, id: ResourceId<'e>, bytes: &[u8]) {
    let _ticket =
        engine.submit(SyscallOp::Send { target: id.into(), buf: filled(bytes) }).expect("send");
    assert_eq!(
        only(engine).outcome,
        TerminalOutcome::Completed(u32::try_from(bytes.len()).expect("length"))
    );
}

fn recv<'e>(engine: &mut Engine<'e, Heap>, id: ResourceId<'e>) -> Vec<u8> {
    let buf = IoBuf::try_heap(8).expect("heap");
    let _ticket = engine.submit(SyscallOp::Recv { target: id.into(), buf }).expect("recv");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Recv(_));
    if let Done::Recv(buf) = done.done { buf.as_slice().to_vec() } else { Vec::new() }
}

/// The host's half of the FreeBSD test `a_guest_and_its_host_connect_both_ways`.
/// Start it first. It serves one guest, whose VM GUID the accepted socket
/// names, then connects to that guest's own service.
#[test]
#[ignore = "requires a FreeBSD guest running its half"]
fn a_host_and_its_guest_connect_both_ways() {
    each(&IOCP_INLINE, |engine| {
        let listener = hyperv_socket(engine);
        let address = HyperVAddress::new(HyperVId::CHILDREN, HyperVId::from_port(0x0c4a_0003));
        let bind = SyscallOp::Bind { target: listener.as_handle().into(), address: address.into() };
        assert_eq!(run(engine, bind), TerminalOutcome::Completed(0));
        let listen = SyscallOp::Listen { target: listener.as_handle().into(), backlog: 4 };
        assert_eq!(run(engine, listen), TerminalOutcome::Completed(0));
        let listener = engine.register_as::<Listener>(listener).expect("register the listener");
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{done:?}");
        let Done::Accept(Some(server)) = done.done else { panic!("no socket") };
        let guest = hyperv_name(engine.peer_address(server.as_handle()));
        assert_ne!(guest.vm(), HyperVId::LOOPBACK);
        assert!(guest.service().port().is_some(), "FreeBSD connects from a template port");
        let server = engine.register(server).expect("register").id();
        assert_eq!(recv(engine, server), b"styx");
        send(engine, server, b"styx");

        let client = hyperv_socket(engine);
        let client = engine.register(client).expect("register").id();
        let service = HyperVAddress::new(guest.vm(), HyperVId::from_port(0x0c4a_0004));
        let connect = SyscallOp::Connect { target: client.into(), address: service.into() };
        assert_eq!(run(engine, connect), TerminalOutcome::Completed(0));
        assert_eq!(hyperv_name(engine.peer_address(client)), service);
        send(engine, client, b"obol");
        assert_eq!(recv(engine, client), b"obol");
    });
}
