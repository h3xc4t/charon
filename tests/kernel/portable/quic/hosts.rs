//! QUIC over UDP between two machines, once for each primary.
//!
//! Start the server first, then the client on another machine. Both run the same
//! number of rounds if both systems have as many primaries. A server left over waits
//! until it is stopped.
//!
//! ```sh
//! CHARON_QUIC_LISTEN=0.0.0.0:4433 TESTS --ignored --nocapture quic_between_hosts
//! CHARON_QUIC_CONNECT=192.0.2.1:4433 TESTS --ignored --nocapture quic_between_hosts
//! ```
//!
//! `tests/interop/quic-go` can take either end, which shows that Charon works with a QUIC
//! implementation that shares no code with it.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::print_stdout,
    reason = "a test helper that reports its measurements; its counts stay below 4 MiB"
)]

use core::net::SocketAddr;
use std::net::UdpSocket;
use std::time::Instant;

use quinn_proto::{Dir, StreamId, WriteError};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use super::{CA, KEY, LEAF};
use crate::backend::BackendMask;
use crate::engine::Engine;
use crate::op::SyscallOp;
use crate::quic::{
    AddressValidation, Connection, ConnectionId, Endpoint, Event, SendMode,
    client_config_with_roots, server_config,
};
use crate::resource::Datagram;

const TOTAL: usize = 4 << 20;
const DATAGRAMS: usize = 20;
/// Bytes a server holds before it stops reading.
const WINDOW: usize = 256 << 10;

fn address(name: &str) -> Option<SocketAddr> {
    std::env::var(name).ok().map(|value| value.parse().expect("an address and a port"))
}

fn alpn() -> Vec<Vec<u8>> {
    vec![b"charon-hosts".to_vec()]
}

fn pattern(at: usize) -> u8 {
    u8::try_from(at % 251).expect("below 251")
}

#[test]
#[ignore = "requires CHARON_QUIC_LISTEN here and CHARON_QUIC_CONNECT on another machine"]
fn quic_between_hosts() {
    let listen = address("CHARON_QUIC_LISTEN");
    let connect = address("CHARON_QUIC_CONNECT");
    super::each(&super::POLLERS, |engine| match (listen, connect) {
        (Some(local), None) => serve(engine, local),
        (None, Some(peer)) => request(engine, peer),
        _ => panic!("set one of CHARON_QUIC_LISTEN and CHARON_QUIC_CONNECT"),
    });
}

fn endpoint<'e>(
    engine: &mut Engine<'e, super::Heap>,
    local: SocketAddr,
    server: Option<quinn_proto::ServerConfig>,
) -> Endpoint<'e> {
    // io_uring lets go of the last round's socket after its ring has closed.
    let deadline = Instant::now() + core::time::Duration::from_secs(5);
    let socket = loop {
        match UdpSocket::bind(local) {
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < deadline =>
            {
                std::thread::sleep(core::time::Duration::from_millis(5));
            }
            socket => break socket.expect("bind"),
        }
    };
    socket.set_nonblocking(true).expect("nonblocking");
    let socket = engine.register_as::<Datagram>(socket).expect("register");
    let limit = core::num::NonZeroUsize::MIN;
    Endpoint::new(socket, server, limit, AddressValidation::Retry, SendMode::PreferOffload)
        .expect("endpoint")
}

/// Move packets until `step` is done with the connection, then stop the I/O.
fn run<'e>(
    engine: &mut Engine<'e, super::Heap>,
    endpoint: &mut Endpoint<'e>,
    limit: Option<core::time::Duration>,
    mut step: impl FnMut(&mut Endpoint<'e>) -> bool,
) {
    let watchdog = limit
        .map(|duration| engine.submit(SyscallOp::Timeout { duration }).expect("watchdog").cookie());
    while !step(endpoint) {
        if !endpoint.drive(engine, Instant::now()).expect("drive") {
            let completion = super::only(engine);
            assert_ne!(Some(completion.cookie), watchdog, "timed out");
            endpoint.complete(completion).expect("completion");
        }
    }
    endpoint.cancel_io(engine);
    while !endpoint.is_quiescent() {
        endpoint.complete(super::only(engine)).expect("completion");
    }
}

/// What arrived on the stream, and whether that was all.
fn read(connection: &mut Connection, stream: StreamId, limit: usize) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new();
    let mut receive = connection.recv_stream(stream);
    let Ok(mut chunks) = receive.read(true) else { return (bytes, true) };
    let ended = loop {
        if bytes.len() >= limit {
            break false;
        }
        match chunks.next(limit - bytes.len()) {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk.bytes),
            Ok(None) => break true,
            Err(quinn_proto::ReadError::Blocked) => break false,
            Err(error) => panic!("read: {error}"),
        }
    };
    let _transmit = chunks.finalize();
    (bytes, ended)
}

fn write(connection: &mut Connection, stream: StreamId, bytes: &[u8]) -> usize {
    match connection.send_stream(stream).write(bytes) {
        Ok(count) => count,
        Err(WriteError::Blocked) => 0,
        Err(error) => panic!("write: {error}"),
    }
}

/// Return one client's stream and datagrams to it until it closes.
fn serve(engine: &mut Engine<'_, super::Heap>, local: SocketAddr) {
    let key = PrivatePkcs8KeyDer::from(KEY).into();
    let config = server_config(alpn(), vec![CertificateDer::from(LEAF)], key).expect("server TLS");
    let mut server = endpoint(engine, local, Some(config));
    let backends = engine.active_backends();
    println!("{backends:?}: listening on {local}");
    let mut echo = Vec::new();
    let (mut stream, mut ended, mut finished) = (None, false, false);
    run(engine, &mut server, None, |server| {
        let Some(id) = server.connections().next() else { return false };
        let Some(connection) = server.connection(id) else { return false };
        while let Some(event) = connection.poll() {
            if let Event::ConnectionLost { reason } = event {
                println!("{backends:?}: {reason}, {}", summary(connection));
                return true;
            }
        }
        while let Some(datagram) = connection.datagrams().recv() {
            // A full queue drops it, as the network may.
            connection.datagrams().send(datagram, true).ok();
        }
        stream = stream.or_else(|| connection.streams().accept(Dir::Bi));
        let Some(stream) = stream else { return false };
        if finished {
            return false;
        }
        if !ended && echo.len() < WINDOW {
            let (bytes, all) = read(connection, stream, WINDOW);
            echo.extend(bytes);
            ended = all;
        }
        // An empty write would still send an empty frame.
        if !echo.is_empty() {
            let sent = write(connection, stream, &echo);
            echo.drain(..sent);
        }
        if ended && echo.is_empty() {
            connection.send_stream(stream).finish().expect("finish");
            finished = true;
        }
        false
    });
}

fn request(engine: &mut Engine<'_, super::Heap>, peer: SocketAddr) {
    let local = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let mut client = endpoint(engine, local.parse().expect("address"), None);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).expect("fixture CA");
    let config = client_config_with_roots(alpn(), roots).expect("client TLS");
    let started = Instant::now();
    let id = client.connect(started, config, peer, "localhost").expect("connect");
    let mut round = Round::new(engine.active_backends(), id, started);
    let limit = core::time::Duration::from_secs(60);
    run(engine, &mut client, Some(limit), |client| round.step(client));
    assert_ne!(round.datagrams, 0, "no datagram came back");
}

struct Round<'e> {
    backends: BackendMask,
    id: ConnectionId<'e>,
    started: Instant,
    ready: Option<(Instant, StreamId)>,
    sent: usize,
    finished: bool,
    received: usize,
    datagrams: usize,
    closed: bool,
}

impl<'e> Round<'e> {
    const fn new(backends: BackendMask, id: ConnectionId<'e>, started: Instant) -> Self {
        Self {
            backends,
            id,
            started,
            ready: None,
            sent: 0,
            finished: false,
            received: 0,
            datagrams: 0,
            closed: false,
        }
    }

    /// Whether the connection is closed and drained.
    fn step(&mut self, client: &mut Endpoint<'e>) -> bool {
        if self.closed {
            return client.take_drained(self.id).is_some();
        }
        let connection = client.connection(self.id).expect("connection");
        while let Some(event) = connection.poll() {
            if let Event::ConnectionLost { reason } = event {
                panic!("{:?}: lost: {reason}", self.backends);
            }
        }
        if connection.is_handshaking() {
            return false;
        }
        let (ready, stream) = *self.ready.get_or_insert_with(|| {
            for _ in 0..DATAGRAMS {
                let datagram = bytes::Bytes::from_static(&[7; 1000]);
                connection.datagrams().send(datagram, false).expect("datagram");
            }
            (Instant::now(), connection.streams().open(Dir::Bi).expect("stream"))
        });
        while let Some(datagram) = connection.datagrams().recv() {
            assert_eq!(datagram.as_ref(), [7; 1000]);
            self.datagrams += 1;
        }
        while self.sent < TOTAL {
            let block: Vec<_> =
                (self.sent..TOTAL.min(self.sent + (16 << 10))).map(pattern).collect();
            let count = write(connection, stream, &block);
            self.sent += count;
            if count < block.len() {
                break;
            }
        }
        if self.sent == TOTAL && !self.finished {
            connection.send_stream(stream).finish().expect("finish");
            self.finished = true;
        }
        let (bytes, ended) = read(connection, stream, TOTAL);
        for byte in &bytes {
            assert_eq!(*byte, pattern(self.received), "at {}", self.received);
            self.received += 1;
        }
        if ended {
            assert_eq!(self.received, TOTAL);
            let now = Instant::now();
            println!(
                "{:?}: handshake {:?}, {} MiB there and back in {:?}, {} of {DATAGRAMS} datagrams, {}",
                self.backends,
                ready - self.started,
                TOTAL >> 20,
                now - ready,
                self.datagrams,
                summary(connection),
            );
            connection.close(now, 0_u32.into(), bytes::Bytes::from_static(b"done"));
            self.closed = true;
        }
        false
    }
}

fn summary(connection: &Connection) -> String {
    let quinn_proto::ConnectionStats { path, udp_tx, .. } = connection.stats();
    format!(
        "RTT {:?}, {} of {} packets lost, {} datagrams with {} bytes sent in {} calls",
        path.rtt, path.lost_packets, path.sent_packets, udp_tx.datagrams, udp_tx.bytes, udp_tx.ios
    )
}
