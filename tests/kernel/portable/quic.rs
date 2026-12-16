//! Exercise the QUIC adapter's engine I/O on each datagram-capable primary.

use core::num::NonZeroUsize;
use std::net::UdpSocket;
use std::time::Instant;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use super::{Engine, Heap, POLLERS, SyscallOp, each, only};
use crate::quic::{
    AddressValidation, ConnectionId, Endpoint, Event, SendMode, TransportConfig,
    client_config_with_roots, server_config,
};
use crate::resource::Datagram;

const CA: &[u8] = include_bytes!("../../unit/portable/quic/fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../../unit/portable/quic/fixtures/leaf.der");
const KEY: &[u8] = include_bytes!("../../unit/portable/quic/fixtures/leaf.key.der");

#[test]
fn quic_loopback_through_the_engine() {
    each(&POLLERS, |engine| {
        let local = ("127.0.0.1", 0);
        let client_socket = UdpSocket::bind(local).expect("client UDP");
        let server_socket = UdpSocket::bind(local).expect("server UDP");
        let peer = server_socket.local_addr().expect("server address");
        let client_socket = engine.register_as::<Datagram>(client_socket).expect("client socket");
        let server_socket = engine.register_as::<Datagram>(server_socket).expect("server socket");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(CA)).expect("fixture CA");
        let alpn = || vec![b"charon-loopback".to_vec()];
        let mut client_cfg = client_config_with_roots(alpn(), roots).expect("client TLS");
        let idle = core::time::Duration::from_millis(500).try_into().expect("idle timeout");
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(idle));
        client_cfg.transport_config(alloc::sync::Arc::new(transport));
        let server_cfg = server_config(
            alpn(),
            vec![CertificateDer::from(LEAF)],
            PrivatePkcs8KeyDer::from(KEY).into(),
        )
        .expect("server TLS");
        let limit = NonZeroUsize::MIN;
        let mut client = Endpoint::new(
            client_socket,
            None,
            limit,
            AddressValidation::Handshake,
            SendMode::Single,
        )
        .expect("client endpoint");
        let mut server = Endpoint::new(
            server_socket,
            Some(server_cfg),
            limit,
            AddressValidation::Retry,
            SendMode::PreferOffload,
        )
        .expect("server endpoint");
        let client_id =
            client.connect(Instant::now(), client_cfg.clone(), peer, "localhost").expect("connect");
        assert!(client.connect(Instant::now(), client_cfg, peer, "localhost").is_err());
        exchange(engine, &mut client, client_id, &mut server);
    });
}

fn exchange<'e>(
    engine: &mut Engine<'e, Heap>,
    client: &mut Endpoint<'e>,
    authorized: ConnectionId<'e>,
    server: &mut Endpoint<'e>,
) {
    let watchdog = engine
        .submit(SyscallOp::Timeout { duration: core::time::Duration::from_secs(10) })
        .expect("watchdog");
    let mut sent = false;
    loop {
        let now = Instant::now();
        if !sent
            && let Some(connection) = client.connection(authorized)
            && !connection.is_handshaking()
        {
            connection
                .datagrams()
                .send(bytes::Bytes::from_static(b"across the engine"), false)
                .expect("queue datagram");
            sent = true;
        }
        let server_id = server.connections().next();
        let data = server_id
            .and_then(|id| server.connection(id))
            .and_then(|connection| connection.datagrams().recv());
        if let Some(data) = data {
            assert_eq!(data.as_ref(), b"across the engine");
            break;
        }
        let more = client.drive(engine, now).expect("drive client")
            | server.drive(engine, now).expect("drive server");
        if !more {
            forward(client, server, only(engine)).expect("before watchdog");
        }
    }

    wait_for_idle(engine, client, authorized, server);
    client.cancel_io(engine);
    server.cancel_io(engine);
    let cancel = engine.cancel(watchdog);
    let mut watchdog_returned = false;
    while !client.is_quiescent() || !server.is_quiescent() || !watchdog_returned {
        let completion = only(engine);
        if completion.cookie == cancel.cookie() {
            watchdog_returned = true;
        } else {
            forward(client, server, completion).expect("endpoint completion");
        }
    }
}

fn wait_for_idle<'e>(
    engine: &mut Engine<'e, Heap>,
    client: &mut Endpoint<'e>,
    id: ConnectionId<'e>,
    server: &mut Endpoint<'e>,
) {
    loop {
        let connection = client.connection(id).expect("terminal events remain available");
        let timed_out = core::iter::from_fn(|| connection.poll()).any(|event| {
            matches!(
                event,
                Event::ConnectionLost { reason: quinn_proto::ConnectionError::TimedOut }
            )
        });
        if timed_out {
            let _retired = client.take_drained(id).expect("idle connection drained");
            assert!(client.connection(id).is_none());
            return;
        }
        let now = Instant::now();
        let more = client.drive(engine, now).expect("drive client")
            | server.drive(engine, now).expect("drive server");
        if !more {
            forward(client, server, only(engine)).expect("idle timeout before watchdog");
        }
    }
}

fn forward(
    client: &mut Endpoint<'_>,
    server: &mut Endpoint<'_>,
    completion: crate::op::Completion<Heap>,
) -> Option<()> {
    if let Some(completion) = client.complete(completion).expect("client completion") {
        server.complete(completion).expect("server completion").is_none().then_some(())
    } else {
        Some(())
    }
}
