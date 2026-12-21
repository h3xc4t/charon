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

use crate::quic::{Carrier, Frame, PACKET_LIMIT};

#[test]
fn carrier_over_pipes() {
    use std::io::{Read, Write};
    let (mut reader, mut writer) = std::io::pipe().expect("pipe");
    carrier_exchange(|_, packet, buffer| {
        let frame = Frame::new(packet).expect("frame");
        writer.write_all(frame.as_bytes()).expect("pipe write");
        let mut wire = [0; PACKET_LIMIT + 2];
        let wire = wire.get_mut(..frame.as_bytes().len()).expect("size");
        reader.read_exact(wire).expect("pipe read");
        let (payload, rest) = Frame::decode(wire).expect("valid").expect("complete");
        assert_eq!(rest, &[]);
        buffer.get_mut(..payload.len()).expect("space").copy_from_slice(payload);
        payload.len()
    });
}

#[cfg(unix)]
#[test]
fn carrier_over_unix_datagrams() {
    let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("pair");
    carrier_exchange(|forward, packet, buffer| {
        let (tx, rx) = if forward { (&a, &b) } else { (&b, &a) };
        assert_eq!(tx.send(packet).expect("send"), packet.len());
        rx.recv(buffer).expect("receive")
    });
}

#[test]
fn carrier_frame_boundaries() {
    assert!(Frame::new(&[]).is_err());
    assert!(Frame::new(&[0; PACKET_LIMIT + 1]).is_err());
    assert!(Frame::decode(&[0, 0]).is_err());
    assert!(Frame::decode(&[255, 255]).is_err());
    for bytes in [&[][..], &[0], &[0, 2, 1]] {
        assert!(Frame::decode(bytes).expect("partial").is_none());
    }
    assert_eq!(Frame::decode(&[0, 1, 7, 0, 1, 8]).expect("two"), Some((&[7][..], &[0, 1, 8][..])));
}

fn carrier_configs() -> (crate::quic::ClientConfig, crate::quic::ServerConfig) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).expect("fixture CA");
    let alpn = || vec![b"charon-carrier".to_vec()];
    let client_cfg = client_config_with_roots(alpn(), roots).expect("client TLS");
    let server_cfg = server_config(
        alpn(),
        vec![CertificateDer::from(LEAF)],
        PrivatePkcs8KeyDer::from(KEY).into(),
    )
    .expect("server TLS");
    (client_cfg, server_cfg)
}

fn carrier_exchange(mut send: impl FnMut(bool, &[u8], &mut [u8]) -> usize) {
    let (client_cfg, server_cfg) = carrier_configs();
    let mut client = Carrier::new("server", None, NonZeroUsize::MIN, AddressValidation::Handshake)
        .expect("client");
    let mut server =
        Carrier::new("client", Some(server_cfg), NonZeroUsize::MIN, AddressValidation::Retry)
            .expect("server");
    let mut now = Instant::now();
    let id =
        client.connect(now, client_cfg, TransportConfig::default(), "localhost").expect("connect");
    assert!(server.receive(now, &[0; PACKET_LIMIT + 1]).is_err());
    assert!(client.poll(now).expect("initial").is_some());
    client.advance(); // Lose the first Initial and force retransmission.
    now = client.deadline().expect("PTO");
    assert!(server.receive_from(now, &"stranger", &[1]).is_err());
    let mut stream_received = false;
    let mut datagram_received = false;
    let mut queued = false;
    for step in 0..500 {
        assert!(step < 499, "carrier exchange timed out");
        if !queued
            && let Some(conn) = client.connection(id)
            && !conn.is_handshaking()
        {
            conn.datagrams().send(bytes::Bytes::from_static(b"carrier"), false).expect("send");
            let stream = conn.streams().open(quinn_proto::Dir::Uni).expect("open");
            let mut writer = conn.send_stream(stream);
            assert_eq!(writer.write(b"stream").expect("write"), 6);
            writer.finish().expect("finish");
            queued = true;
        }
        let server_id = server.connections().next();
        if let Some(conn) = server_id.and_then(|key| server.connection(key)) {
            if let Some(data) = conn.datagrams().recv() {
                assert_eq!(data.as_ref(), b"carrier");
                datagram_received = true;
            }
            if let Some(stream) = conn.streams().accept(quinn_proto::Dir::Uni) {
                let mut reader = conn.recv_stream(stream);
                let mut chunks = reader.read(true).expect("read");
                let chunk = chunks.next(64).expect("data").expect("chunk");
                assert_eq!(chunk.bytes.as_ref(), b"stream");
                let _finished = chunks.finalize();
                stream_received = true;
            }
        }
        if stream_received && datagram_received {
            assert!(server.connection(id).is_none());
            return;
        }
        relay(now, &mut client, &mut server, true, &mut send);
        relay(now, &mut server, &mut client, false, &mut send);
        now = now.checked_add(core::time::Duration::from_millis(1)).expect("clock");
    }
}

fn relay(
    now: Instant,
    src: &mut Carrier<&str>,
    dst: &mut Carrier<&str>,
    forward: bool,
    send: &mut impl FnMut(bool, &[u8], &mut [u8]) -> usize,
) {
    let Some(packet) = src.poll(now).expect("poll") else { return };
    let mut buffer = [0; PACKET_LIMIT + 1];
    let size = send(forward, packet, &mut buffer);
    let received = buffer.get(..size).expect("size");
    assert_eq!(src.poll(now).expect("pending"), Some(received));
    let source = if forward { "client" } else { "server" };
    dst.receive_from(now, &source, received).expect("deliver");
    src.advance();
}

/// Segmented records over 64-byte Unix datagrams: every QUIC packet
/// crosses the socket as up to 25 versioned segments.
#[cfg(unix)]
#[test]
fn records_over_small_unix_datagrams() {
    use core::num::NonZeroU16;
    use core::time::Duration;

    use crate::quic::Records;

    let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("pair");
    let (client_cfg, server_cfg) = carrier_configs();
    let frame = NonZeroU16::new(64).expect("frame");
    let ttl = Duration::from_millis(100);
    let client = Carrier::new("server", None, NonZeroUsize::MIN, AddressValidation::Handshake)
        .expect("client");
    let server =
        Carrier::new("client", Some(server_cfg), NonZeroUsize::MIN, AddressValidation::Retry)
            .expect("server");
    let mut client = Records::new(client, frame, ttl).expect("client records");
    let mut server = Records::new(server, frame, ttl).expect("server records");
    let mut now = Instant::now();
    let id =
        client.connect(now, client_cfg, TransportConfig::default(), "localhost").expect("connect");
    let mut sent = [false; 2];
    let mut got = [false; 2];
    let mut pending = [None, None];
    for step in 0..2_000 {
        assert!(step < 1_999, "segmented exchange timed out: {got:?}");
        let server_id = server.connections().next();
        let server_conn = server_id.and_then(|key| server.connection(key));
        got[0] |= stream_turn(server_conn, &mut sent[0], b"from server", b"from client");
        got[1] |= stream_turn(client.connection(id), &mut sent[1], b"from client", b"from server");
        if got == [true; 2] {
            return;
        }
        relay_records(now, &mut client, &mut server, (&a, &b), "client", &mut pending[0]);
        relay_records(now, &mut server, &mut client, (&b, &a), "server", &mut pending[1]);
        now = now.checked_add(Duration::from_millis(1)).expect("clock");
    }
}

#[cfg(unix)]
fn relay_records(
    now: Instant,
    src: &mut crate::quic::Records<&'static str>,
    dst: &mut crate::quic::Records<&'static str>,
    (tx, rx): (&std::os::unix::net::UnixDatagram, &std::os::unix::net::UnixDatagram),
    source: &'static str,
    pending: &mut Option<Vec<u8>>,
) {
    if let Some(segment) = pending.take() {
        deliver_or_keep(now, dst, &segment, source, pending);
    }
    while pending.is_none()
        && let Some(segment) = src.poll(now).expect("poll")
    {
        assert!(segment.len() <= 64);
        assert_eq!(tx.send(segment).expect("send"), segment.len());
        src.advance().expect("advance");
        let mut buffer = [0; 65];
        let len = rx.recv(&mut buffer).expect("receive");
        deliver_or_keep(now, dst, buffer.get(..len).expect("size"), source, pending);
    }
}

/// On Busy keep the segment until the receiver has drained its output.
#[cfg(unix)]
fn deliver_or_keep(
    now: Instant,
    dst: &mut crate::quic::Records<&'static str>,
    segment: &[u8],
    source: &'static str,
    pending: &mut Option<Vec<u8>>,
) {
    if let Err(error) = dst.receive_from(now, &source, segment) {
        assert_eq!(error.kind(), crate::error::ErrorKind::Busy, "segment refused");
        *pending = Some(segment.to_vec());
    }
}

/// Open the outgoing stream once allowed, then report the incoming one.
#[cfg(unix)]
fn stream_turn(
    conn: Option<&mut crate::quic::Connection>,
    sent: &mut bool,
    outgoing: &[u8],
    incoming: &[u8],
) -> bool {
    let Some(conn) = conn else { return false };
    if !*sent
        && !conn.is_handshaking()
        && let Some(stream) = conn.streams().open(quinn_proto::Dir::Uni)
    {
        let mut writer = conn.send_stream(stream);
        assert_eq!(writer.write(outgoing).expect("write"), outgoing.len());
        writer.finish().expect("finish");
        *sent = true;
    }
    let Some(stream) = conn.streams().accept(quinn_proto::Dir::Uni) else { return false };
    let mut reader = conn.recv_stream(stream);
    let mut chunks = reader.read(true).expect("read");
    let chunk = chunks.next(64).expect("data").expect("chunk");
    assert_eq!(chunk.bytes.as_ref(), incoming);
    let _finished = chunks.finalize();
    true
}

#[cfg(unix)]
#[test]
fn carrier_over_named_unix_datagrams() {
    use std::os::unix::net::SocketAddr;
    let scratch = crate::engine::unix_tests::Scratch::new("quic");
    let addr = |name| SocketAddr::from_pathname(scratch.path.join(name)).expect("path");
    named_exchange(&addr("a"), &addr("b"));
}

#[cfg(target_os = "linux")]
#[test]
fn carrier_over_abstract_unix_datagrams() {
    use std::os::{linux::net::SocketAddrExt as _, unix::net::SocketAddr};
    let addr = |suffix| {
        SocketAddr::from_abstract_name(format!("charon-{}\0{suffix}", std::process::id()))
            .expect("abstract")
    };
    named_exchange(&addr("a"), &addr("b"));
}

#[cfg(unix)]
fn named_exchange(a: &std::os::unix::net::SocketAddr, b: &std::os::unix::net::SocketAddr) {
    use crate::net::UnixAddress;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    fn key(source: &SocketAddr) -> UnixAddress {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt as _;
            if let Some(bytes) = source.as_abstract_name() {
                return UnixAddress::abstract_name(bytes).expect("abstract peer");
            }
        }
        UnixAddress::path(source.as_pathname().expect("named peer")).expect("path peer")
    }
    let left = UnixDatagram::bind_addr(a).expect("bind client");
    let right = UnixDatagram::bind_addr(b).expect("bind server");
    carrier_exchange(|forward, packet, buffer| {
        let (tx, rx, src, dst) =
            if forward { (&left, &right, a, b) } else { (&right, &left, b, a) };
        assert_eq!(tx.send_to_addr(packet, dst).expect("send"), packet.len());
        let (len, source) = rx.recv_from(buffer).expect("receive");
        assert_eq!(key(&source), key(src));
        len
    });
}
