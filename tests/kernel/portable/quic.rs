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
    udp_exchange("127.0.0.1");
}

#[cfg_attr(target_os = "redox", ignore = "Redox has no IPv6")]
#[test]
fn quic_ipv6_loopback_through_the_engine() {
    udp_exchange("::1");
}

fn udp_exchange(address: &str) {
    each(&POLLERS, |engine| {
        let local = (address, 0);
        let client_socket = UdpSocket::bind(local).expect("client UDP");
        let server_socket = UdpSocket::bind(local).expect("server UDP");
        let peer = server_socket.local_addr().expect("server address");
        // NetBSD and OpenBSD give an internet socket no identity, so the engine takes only
        // one that needs no mode change (Q8).
        for socket in [&client_socket, &server_socket] {
            socket.set_nonblocking(true).expect("nonblocking");
        }
        let client_socket = engine.register_as::<Datagram>(client_socket).expect("client socket");
        let server_socket = engine.register_as::<Datagram>(server_socket).expect("server socket");

        let (client_cfg, server_cfg) = configurations();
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

/// TLS with the fixture certificates, and a client that gives up after half a second.
fn configurations() -> (quinn_proto::ClientConfig, quinn_proto::ServerConfig) {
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
    (client_cfg, server_cfg)
}

/// Two clients use one server at once, and it refuses a third while they do.
#[test]
fn quic_serves_simultaneous_peers_up_to_its_limit() {
    for &backends in &POLLERS {
        // Four endpoints with a receive and a send each, and the watchdog.
        let config = super::config(backends).with_capacity(16);
        Engine::scope(&super::PCB, &config, serve_two_of_three).expect("engine");
    }
}

fn serve_two_of_three(engine: &mut Engine<'_, Heap>) {
    let mut open = |config: Option<quinn_proto::ServerConfig>, limit| {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP");
        socket.set_nonblocking(true).expect("nonblocking");
        let address = socket.local_addr().expect("address");
        let socket = engine.register_as::<Datagram>(socket).expect("register");
        let validation = AddressValidation::Retry;
        let endpoint = Endpoint::new(socket, config, limit, validation, SendMode::Single);
        (endpoint.expect("endpoint"), address)
    };
    let two = NonZeroUsize::new(2).expect("nonzero");
    let (client_cfg, server_cfg) = configurations();
    let (mut server, peer) = open(Some(server_cfg), two);
    let mut clients: Vec<_> = (0..3_u8)
        .map(|tag| {
            let (mut endpoint, _) = open(None, NonZeroUsize::MIN);
            let id = endpoint
                .connect(Instant::now(), client_cfg.clone(), peer, "localhost")
                .expect("connect");
            Client { endpoint, id, tag: bytes::Bytes::from(vec![tag; 64]), end: None }
        })
        .collect();
    let watchdog = engine
        .submit(SyscallOp::Timeout { duration: core::time::Duration::from_secs(10) })
        .expect("watchdog")
        .cookie();
    while clients.iter().any(|client| client.end.is_none()) {
        let now = Instant::now();
        clients.iter_mut().for_each(Client::step);
        let ids: Vec<_> = server.connections().collect();
        assert!(ids.len() <= two.get());
        for id in ids {
            let mut datagrams = server.connection(id).expect("listed").datagrams();
            while let Some(datagram) = datagrams.recv() {
                datagrams.send(datagram, false).expect("return");
            }
        }
        let mut more = server.drive(engine, now).expect("drive server");
        for client in &mut clients {
            more |= client.endpoint.drive(engine, now).expect("drive client");
        }
        if !more {
            let completion = only(engine);
            assert_ne!(completion.cookie, watchdog, "timed out");
            route(&mut server, &mut clients, completion);
        }
    }
    let finished = clients.iter().filter(|client| client.end == Some(End::Served)).count();
    assert_eq!(finished, two.get());

    server.cancel_io(engine);
    for client in &mut clients {
        client.endpoint.cancel_io(engine);
    }
    while !server.is_quiescent() || clients.iter().any(|client| !client.endpoint.is_quiescent()) {
        let completion = only(engine);
        if completion.cookie != watchdog {
            route(&mut server, &mut clients, completion);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Its datagram came back.
    Served,
    Refused,
}

struct Client<'e> {
    endpoint: Endpoint<'e>,
    id: ConnectionId<'e>,
    tag: bytes::Bytes,
    end: Option<End>,
}

impl Client<'_> {
    fn step(&mut self) {
        let Some(connection) = self.endpoint.connection(self.id) else { return };
        while let Some(event) = connection.poll() {
            if let Event::Connected = event {
                connection.datagrams().send(self.tag.clone(), false).expect("send");
            } else if let Event::ConnectionLost { reason } = event {
                assert_eq!(self.end, None, "an admitted client was dropped: {reason}");
                let refused = quinn_proto::TransportErrorCode::CONNECTION_REFUSED;
                core::assert_matches!(
                    reason,
                    quinn_proto::ConnectionError::ConnectionClosed(close)
                        if close.error_code == refused
                );
                self.end = Some(End::Refused);
            }
        }
        if let Some(back) = connection.datagrams().recv() {
            assert_eq!(back, self.tag, "another client's datagram");
            self.end = Some(End::Served);
        }
    }
}

/// Give a completion to the endpoint that waits for it.
fn route<'e>(
    server: &mut Endpoint<'e>,
    clients: &mut [Client<'e>],
    completion: crate::engine::Completion<Heap>,
) {
    let mut left = server.complete(completion).expect("server completion");
    for client in clients {
        let Some(completion) = left.take() else { return };
        left = client.endpoint.complete(completion).expect("client completion");
    }
    assert!(left.is_none(), "a completion of no endpoint");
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

#[path = "quic/hosts.rs"]
mod hosts;

use crate::quic::{Carrier, Frame, Local, LocalMode, LocalRead, PACKET_LIMIT};
#[cfg(any(target_os = "linux", windows))]
use crate::{
    buf::IoBuf,
    op::{Done, TargetDescriptor, TerminalOutcome},
};
#[cfg(all(unix, not(target_os = "redox")))]
use crate::{quic::recv_unix, quirks::Quirks};
#[cfg(unix)]
use std::os::fd::AsFd as _;

#[test]
fn carrier_over_pipes() {
    let (a, b) = std::io::pipe().expect("first pipe");
    let (c, d) = std::io::pipe().expect("return pipe");
    byte_exchange(b, a, d, c);
}

pub(crate) fn byte_exchange(
    mut send: impl std::io::Write,
    mut receive: impl std::io::Read,
    mut reply: impl std::io::Write,
    mut read_reply: impl std::io::Read,
) {
    carrier_exchange(LocalMode::Exclusive, |forward, packet, buffer| {
        let n = packet.len().min(173);
        let wire = packet.split_at(n).0;
        let output = buffer.split_at_mut(n).0;
        if forward {
            send.write_all(wire).expect("write");
            receive.read_exact(output).expect("read");
        } else {
            reply.write_all(wire).expect("reply");
            read_reply.read_exact(output).expect("read reply");
        }
        n
    });
}

#[cfg(all(unix, not(target_os = "redox")))]
#[test]
fn carrier_over_unix_datagrams() {
    let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("pair");
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (tx, rx) = if forward { (&a, &b) } else { (&b, &a) };
        assert_eq!(tx.send(packet).expect("send"), packet.len());
        recv_unix(rx.as_fd(), buffer, Quirks::RECV_HANDLES_LATE_CLOEXEC).expect("receive").0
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

pub(crate) fn carrier_configs() -> (crate::quic::ClientConfig, crate::quic::ServerConfig) {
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

pub(crate) fn carrier_exchange(mode: LocalMode, send: impl FnMut(bool, &[u8], &mut [u8]) -> usize) {
    let server = |mut server: Carrier<&'static str>| {
        assert!(server.receive_from(Instant::now(), &"stranger", &[1]).is_err());
        Local::new(server, mode).expect("server mode")
    };
    let client = |client| Local::new(client, mode).expect("client mode");
    exchange_between(("server", "client"), mode, client, server, send);
}

/// Two-way QUIC over carriers keyed by each end's peer. `client` and
/// `server` bind them to their channel, the client's with an Initial pending.
pub(crate) fn exchange_between<P: Clone + Eq>(
    (server_key, client_key): (P, P),
    mode: LocalMode,
    client_local: impl FnOnce(Carrier<P>) -> Local<P>,
    server_local: impl FnOnce(Carrier<P>) -> Local<P>,
    mut send: impl FnMut(bool, &[u8], &mut [u8]) -> usize,
) {
    let (client_cfg, server_cfg) = carrier_configs();
    let mut client =
        Carrier::new(server_key, None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("client");
    let mut server =
        Carrier::new(client_key, Some(server_cfg), NonZeroUsize::MIN, AddressValidation::Retry)
            .expect("server");
    let mut now = Instant::now();
    let id =
        client.connect(now, client_cfg, TransportConfig::default(), "localhost").expect("connect");
    assert!(server.receive(now, &[0; PACKET_LIMIT + 1]).is_err());
    assert!(client.poll(now).expect("initial").is_some());
    client.advance(); // Lose the first Initial and force retransmission.
    now = client.deadline().expect("PTO");
    let mut client = client_local(client);
    let mut server = server_local(server);
    let boundary = if mode == LocalMode::Record { LocalRead::End } else { LocalRead::Bytes };
    let mut stream_received = false;
    let mut datagram_received = false;
    let mut queued = false;
    let mut replied = false;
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
                conn.datagrams().send(bytes::Bytes::from_static(b"reply"), false).expect("reply");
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
        if let Some(data) = client.connection(id).and_then(|conn| conn.datagrams().recv()) {
            assert_eq!(data.as_ref(), b"reply");
            replied = true;
        }
        if stream_received && datagram_received && replied {
            assert!(server.connection(id).is_none());
            return;
        }
        relay(now, &mut client, &mut server, true, boundary, &mut send);
        relay(now, &mut server, &mut client, false, boundary, &mut send);
        now = now.checked_add(core::time::Duration::from_millis(1)).expect("clock");
    }
}

/// Moves the start of `packet` with one engine `Send` and as many `Recv`s
/// as it takes, whole for a record, and returns its length.
#[cfg(any(target_os = "linux", windows))]
#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
pub(crate) fn engine_transfer<'e, 'fd>(
    engine: &mut Engine<'e, Heap>,
    (tx, rx): (impl Into<TargetDescriptor<'e, 'fd>>, impl Into<TargetDescriptor<'e, 'fd>> + Copy),
    mode: LocalMode,
    packet: &[u8],
    buffer: &mut [u8],
) -> usize {
    let len = if mode == LocalMode::Record { packet.len() } else { packet.len().min(173) };
    let buf = super::filled(packet.split_at(len).0);
    let _ticket = engine.submit(SyscallOp::Send { target: tx.into(), buf }).expect("send");
    let sent = u32::try_from(len).expect("packet length");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(sent));
    let mut used = 0;
    while used < len {
        let buf = IoBuf::try_heap(PACKET_LIMIT + 1).expect("heap");
        let _ticket = engine.submit(SyscallOp::Recv { target: rx.into(), buf }).expect("recv");
        let Done::Recv(buf) = only(engine).done else { panic!("another completion") };
        let bytes = buf.as_slice();
        assert!(!bytes.is_empty(), "peer closed");
        let end = used.checked_add(bytes.len()).expect("length");
        buffer.get_mut(used..end).expect("room for the packet").copy_from_slice(bytes);
        used = end;
        assert!(mode != LocalMode::Record || used == len, "a record arrives whole");
    }
    len
}

fn relay<P: Clone + Eq>(
    now: Instant,
    src: &mut Local<P>,
    dst: &mut Local<P>,
    forward: bool,
    boundary: LocalRead,
    send: &mut impl FnMut(bool, &[u8], &mut [u8]) -> usize,
) {
    let source = dst.peer().clone();
    let Some(packet) = src.poll(now).expect("poll") else { return };
    let mut remaining = packet.len();
    let mut buffer = [0; PACKET_LIMIT + 2];
    while remaining != 0 {
        let packet = src.poll(now).expect("pending").expect("retained");
        let size = send(forward, packet, &mut buffer);
        assert!(size > 0);
        let received = buffer.get(..size).expect("size");
        assert_eq!(packet.get(..size), Some(received));
        src.written(size).expect("write progress");
        assert_eq!(dst.receive_from(now, &source, received, boundary).expect("deliver"), size);
        remaining = remaining.checked_sub(size).expect("progress");
    }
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

#[cfg(all(unix, not(target_os = "redox")))]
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

#[cfg(all(unix, not(target_os = "redox")))]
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
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (tx, rx, src, dst) =
            if forward { (&left, &right, a, b) } else { (&right, &left, b, a) };
        assert_eq!(tx.send_to_addr(packet, dst).expect("send"), packet.len());
        let (len, source) =
            recv_unix(rx.as_fd(), buffer, Quirks::RECV_HANDLES_LATE_CLOEXEC).expect("receive");
        assert_eq!(source, Some(key(src)));
        len
    });
}

#[cfg(unix)]
#[test]
fn carrier_over_unix_streams() {
    use std::os::unix::net::{UnixListener, UnixStream};
    let exchange = |(a, b): (UnixStream, UnixStream)| byte_exchange(&a, &b, &b, &a);
    exchange(UnixStream::pair().expect("socket pair"));
    let path = std::env::temp_dir().join(format!("charon-quic-stream-{}", std::process::id()));
    let listener = UnixListener::bind(&path).expect("listen");
    // On Redox a connection waits for the listener to accept it.
    let ends = std::thread::scope(|scope| {
        let connect = std::thread::Builder::new()
            .spawn_scoped(scope, || UnixStream::connect(&path).expect("connect"))
            .expect("thread");
        let server = listener.accept().expect("accept").0;
        (connect.join().expect("connection"), server)
    });
    std::fs::remove_file(&path).expect("remove");
    exchange(ends);
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn carrier_over_unix_seqpacket() {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (a, b) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)
        .expect("sequenced pair");
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (tx, rx) = if forward { (&a, &b) } else { (&b, &a) };
        assert_eq!(rustix::io::write(tx, packet).expect("send"), packet.len());
        recv_unix(rx.as_fd(), buffer, Quirks::empty()).expect("receive").0
    });
}

#[cfg(all(unix, not(target_os = "redox")))]
#[test]
fn carrier_over_fifos() {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt as _;
    let scratch = crate::engine::unix_tests::Scratch::new("quic-fifos");
    let pair = |name| {
        let path = scratch.path.join(name);
        assert!(
            std::process::Command::new("mkfifo").arg(&path).status().expect("mkfifo").success()
        );
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .expect("reader");
        let writer = File::options().write(true).open(&path).expect("writer");
        (writer, reader)
    };
    let (a, b) = pair("forward");
    let (c, d) = pair("reverse");
    byte_exchange(a, b, c, d);
}

fn local_peer(mode: LocalMode) -> Local<u32> {
    let peer =
        Carrier::new(1, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("peer");
    Local::new(peer, mode).expect("mode")
}

#[test]
fn local_boundaries_and_replacement() {
    use crate::error::ErrorKind;
    let now = Instant::now();
    let mut stream = local_peer(LocalMode::Exclusive);
    assert_eq!(stream.receive_from(now, &1, &[0], LocalRead::Bytes), Ok(1));
    assert_eq!(stream.eof().expect_err("mid-header").kind(), ErrorKind::BrokenPipe);
    assert!(stream.receive_from(now, &2, &[1, 3], LocalRead::Bytes).is_err());
    assert_eq!(stream.receive_from(now, &1, &[2, 3], LocalRead::Bytes), Ok(2));
    assert!(stream.eof().is_err());
    let tail = [4, 0, 1, 5];
    assert_eq!(stream.receive_from(now, &1, &tail, LocalRead::Bytes), Ok(1));
    assert_eq!(stream.receive_from(now, &1, &tail[1..], LocalRead::Bytes), Ok(3));
    assert_eq!(stream.eof(), Ok(()));
    assert!(stream.receive_from(now, &1, &[0, 0], LocalRead::Bytes).is_err());

    let mut records = local_peer(LocalMode::Record);
    assert_eq!(records.receive_from(now, &1, &[1], LocalRead::More), Ok(1));
    assert!(records.receive_from(now, &2, &[2], LocalRead::End).is_err());
    assert!(records.eof().is_err());
    assert!(records.receive_from(now, &1, &[], LocalRead::Truncated).is_err());
    assert_eq!(records.eof(), Ok(()));
    assert!(records.receive_from(now, &1, &[0; PACKET_LIMIT + 1], LocalRead::End).is_err());
    assert!(records.receive_from(now, &1, &[0; PACKET_LIMIT], LocalRead::More).is_err());
    assert_eq!(records.receive_from(now, &1, &[1], LocalRead::More), Ok(1));
    assert_eq!(records.receive_from(now, &1, &[2], LocalRead::End), Ok(1));
    assert_eq!(records.eof(), Ok(()));
}

#[test]
fn local_atomic_admission_and_concurrent_cancellation() {
    use crate::error::ErrorKind;
    let now = Instant::now();
    let peer =
        Carrier::new(1, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("peer");
    let peer = Local::new(peer, LocalMode::Atomic(PACKET_LIMIT + 1)).expect_err("too small");
    let mut link = Local::new(peer, LocalMode::Atomic(PACKET_LIMIT + 2)).expect("retry");
    let (config, _) = carrier_configs();
    let _id = link.connect(now, config, TransportConfig::default(), "localhost").expect("client");
    let wire = link.poll(now).expect("poll").expect("initial").to_vec();
    assert_eq!(wire.len(), PACKET_LIMIT + 2);
    assert!(link.written(usize::MAX).is_err());
    assert_eq!(link.receive_from(now, &1, &[0, 1, 1], LocalRead::Bytes), Ok(3));
    assert_eq!(
        link.receive_from(now, &1, &[0, 1, 2], LocalRead::Bytes).expect_err("held").kind(),
        ErrorKind::Busy
    );
    link.written(0).expect("canceled without effect");
    assert_eq!(link.poll(now).expect("retry"), Some(wire.as_slice()));
    assert_eq!(link.eof().expect_err("held").kind(), ErrorKind::Busy);
    link.written(wire.len()).expect("complete");
    let _next = link.poll(now).expect("drain");
    assert_eq!(link.eof(), Ok(()));
    for mode in [LocalMode::Record, LocalMode::Atomic(PACKET_LIMIT + 2)] {
        let mut link = local_peer(mode);
        let (config, _) = carrier_configs();
        let _id =
            link.connect(now, config, TransportConfig::default(), "localhost").expect("client");
        assert!(link.poll(now).expect("poll").is_some());
        assert_eq!(link.written(1).expect_err("short").kind(), ErrorKind::BrokenPipe);
    }
}

#[cfg(all(unix, not(target_os = "redox")))]
#[test]
fn local_receive_discards_unwanted_rights() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::io::{IoSlice, Write as _};
    // Isolate descriptor counts and prevent concurrent fixture processes
    // from inheriting the temporarily open read end on macOS (Q13).
    const CHILD: &str = "CHARON_QUIC_RIGHTS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "engine::shared_tests::quic::local_receive_discards_unwanted_rights"])
            .env(CHILD, "1")
            .status()
            .expect("isolated receiver");
        assert!(status.success());
        return;
    }
    let count = || {
        let path = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
        std::fs::read_dir(path).expect("list descriptors").count()
    };
    let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("pair");
    let (read, mut write) = std::io::pipe().expect("sent pipe");
    {
        let rights = [read.as_fd()];
        let mut storage = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut storage);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        assert_eq!(sendmsg(&a, &[IoSlice::new(b"x")], &mut control, SendFlags::empty()), Ok(1));
    }
    drop(read);
    let before = count();
    let mut buffer = [0; PACKET_LIMIT + 1];
    #[cfg(target_os = "macos")]
    assert_eq!(
        recv_unix(b.as_fd(), &mut buffer, Quirks::empty()).expect_err("Q13").kind(),
        crate::error::ErrorKind::Unsupported
    );
    let error =
        recv_unix(b.as_fd(), &mut buffer, Quirks::RECV_HANDLES_LATE_CLOEXEC).expect_err("rights");
    assert_eq!(error.kind(), crate::error::ErrorKind::InvalidInput);
    assert_eq!(count(), before);
    // No copy of the read end may survive delivery.
    assert_eq!(write.write(b"x").expect_err("no reader").kind(), std::io::ErrorKind::BrokenPipe);
}

#[cfg(unix)]
#[test]
fn local_cancel_read_while_writing_preserves_frame() {
    use std::io::{Read as _, Write as _};
    each(&POLLERS, |engine| {
        let (reader, _writer) = std::io::pipe().expect("inbound");
        // `poll(2)`, `/dev/poll`, event ports and Redox read only a
        // nonblocking pipe.
        rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK).expect("nonblocking");
        let (mut peer, mut tx) = std::io::pipe().expect("outbound");
        let mut link = local_peer(LocalMode::Exclusive);
        let now = Instant::now();
        let (config, _) = carrier_configs();
        let _id =
            link.connect(now, config, TransportConfig::default(), "localhost").expect("client");
        let wire = link.poll(now).expect("poll").expect("initial").to_vec();
        let ticket = engine.submit(super::read_op(reader.as_fd().into(), 64)).expect("read");
        assert!(engine.reap().is_none());
        let (prefix, rest) = wire.split_at(1);
        tx.write_all(prefix).expect("partial write");
        link.written(prefix.len()).expect("progress");
        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, super::SKIPPED);
        assert_eq!(link.poll(now).expect("suffix"), Some(rest));
        tx.write_all(rest).expect("finish");
        link.written(rest.len()).expect("complete");
        drop(tx);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).expect("EOF");
        assert_eq!(received, wire);
        assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
    });
}

#[cfg(all(unix, not(target_os = "redox")))]
#[test]
fn local_truncated_record_does_not_consume_its_successor() {
    let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("pair");
    let mut buffer = [0; PACKET_LIMIT];
    let flags = Quirks::RECV_HANDLES_LATE_CLOEXEC;
    a.send(&[0; PACKET_LIMIT + 1]).expect("oversized");
    a.send(b"next").expect("successor");
    assert_eq!(
        recv_unix(b.as_fd(), &mut buffer, flags).expect_err("truncation").kind(),
        crate::error::ErrorKind::InvalidInput
    );
    let (size, _) = recv_unix(b.as_fd(), &mut buffer, flags).expect("receive");
    assert_eq!(buffer.get(..size), Some(b"next".as_slice()));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn vsock_refuses_other_families_and_datagrams_intact() {
    use crate::net::VsockAddress;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    let peer = VsockAddress::new(VsockAddress::CID_HOST, 443);
    let carrier =
        Carrier::new(peer, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("route");
    let (stream, _other) = UnixStream::pair().expect("stream");
    let carrier = Local::vsock(carrier, stream.as_fd()).expect_err("wrong family");
    let (socket, _other) = UnixDatagram::pair().expect("datagram");
    let carrier = Local::vsock(carrier, socket.as_fd()).expect_err("datagram");
    assert_eq!(carrier.peer(), &peer);
}

#[test]
fn carrier_over_tcp() {
    use std::net::{TcpListener, TcpStream};
    // Redox has no IPv6.
    let addresses =
        if cfg!(target_os = "redox") { &["127.0.0.1"][..] } else { &["127.0.0.1", "::1"] };
    for &address in addresses {
        let listener = TcpListener::bind((address, 0)).expect("bind TCP");
        let peer = listener.local_addr().expect("address");
        let client = TcpStream::connect(peer).expect("connect TCP");
        let (server, _) = listener.accept().expect("accept TCP");
        let carrier = Carrier::new(peer, None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("route");
        let carrier = Local::tcp(carrier, &server).expect_err("wrong endpoint");
        let tunnel = Local::tcp(carrier, &client).expect("pinned");
        assert_eq!(tunnel.peer(), &peer);
        byte_exchange(&client, &server, &server, &client);
    }
}

#[test]
fn ipv6_scope_is_part_of_the_carrier_route() {
    use core::net::{SocketAddr, SocketAddrV6};
    let mut peer = SocketAddrV6::new("fe80::1".parse().expect("v6"), 443, 0, 7);
    let mut carrier =
        Carrier::new(SocketAddr::V6(peer), None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("route");
    peer.set_scope_id(8);
    assert!(carrier.receive_from(Instant::now(), &SocketAddr::V6(peer), &[1]).is_err());
    peer.set_scope_id(7);
    assert!(carrier.receive_from(Instant::now(), &SocketAddr::V6(peer), &[1]).is_ok());
}

#[cfg(target_os = "linux")]
#[path = "../linux/quic/can.rs"]
mod can;
#[cfg(all(unix, not(target_os = "redox")))]
#[path = "../unix/quic/ethernet.rs"]
mod ethernet;
#[cfg(target_os = "linux")]
#[path = "../linux/quic/inet.rs"]
mod inet;
#[cfg(all(unix, not(target_os = "redox")))]
#[path = "../unix/quic/line.rs"]
mod line;
#[path = "quic/messages.rs"]
mod messages;
#[cfg(target_os = "linux")]
#[path = "../linux/quic/netlink.rs"]
mod netlink;
#[cfg(target_os = "linux")]
#[path = "../linux/quic/radio.rs"]
mod radio;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
#[path = "../linux/quic/rdma.rs"]
mod rdma;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
#[path = "../linux/quic/rdma_datagram.rs"]
mod rdma_datagram;
#[cfg(target_os = "linux")]
#[path = "../linux/quic/tipc.rs"]
mod tipc;
#[cfg(all(unix, not(target_os = "redox")))]
#[path = "../unix/quic/tunnel.rs"]
mod tunnel;
#[cfg(target_os = "linux")]
#[path = "../linux/quic/usb.rs"]
mod usb;
