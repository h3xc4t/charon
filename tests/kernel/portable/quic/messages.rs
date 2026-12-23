//! QUIC over message queues between two real processes, and what each kind
//! does when it is full, misused or left alone.
#![cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd", target_os = "redox"),
    expect(dead_code, unused_macros, reason = "shared memory needs only some of the helpers")
)]

use core::num::NonZeroUsize;
use core::time::Duration;
use std::process::{Child, Command};
use std::time::Instant;

use super::{LocalMode, LocalRead, PACKET_LIMIT, carrier_configs, exchange_between};
use crate::error::{Error, ErrorKind};
use crate::quic::{AddressValidation, Carrier, Connection, Local, TransportConfig, VarInt};

#[cfg(target_os = "macos")]
#[path = "../../macos/quic/mach_ports.rs"]
mod mach_ports;
#[cfg(windows)]
#[path = "../../windows/quic/mailslots.rs"]
mod mailslots;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[path = "../../unix/quic/posix_queues.rs"]
mod posix_queues;
#[path = "shared_queues.rs"]
mod shared_queues;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
#[path = "../../unix/quic/system_v_queues.rs"]
mod system_v_queues;

/// What the peer process is to open. Set only in that process.
const PEER: &str = "CHARON_MESSAGE_PEER";
const PATIENCE: Duration = Duration::from_secs(20);

/// The calls every message carrier has.
trait Channel {
    fn send(&mut self, packet: &[u8]) -> Result<(), Error>;
    fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error>;
}

macro_rules! channel {
    ($($kind:ty),+) => {$(
        impl Channel for $kind {
            fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
                Self::send(self, packet)
            }
            fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
                Self::recv(self, buffer)
            }
        }
    )+};
}
#[cfg(target_os = "macos")]
channel!(crate::quic::MachPorts);
#[cfg(windows)]
channel!(crate::quic::Mailslots);
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
channel!(crate::quic::PosixQueues);
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
channel!(crate::quic::SystemVQueues);

/// A name no other test has.
#[cfg(not(target_os = "macos"))]
fn unique() -> String {
    use portable_atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Relaxed: only uniqueness matters.
    format!("charon-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

fn read(channel: &mut impl Channel) -> Result<Vec<u8>, Error> {
    channel.recv(&mut [0; PACKET_LIMIT]).map(<[u8]>::to_vec)
}

fn kind<T: core::fmt::Debug>(result: Result<T, Error>) -> ErrorKind {
    result.expect_err("refusal").kind()
}

/// Repeat `attempt` until it gives a value.
fn wait_for<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "{what} timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// QUIC both ways, then sizes, refusals and a full queue in each direction.
/// Returns how many of the largest packets a queue took.
fn exercise(a: &mut impl Channel, b: &mut impl Channel) -> u32 {
    let pin = |carrier| Local::new(carrier, LocalMode::Record).expect("record");
    exchange_between(((), ()), LocalMode::Record, pin, pin, |forward, packet, out| {
        let got = if forward {
            a.send(packet).expect("send");
            read(b)
        } else {
            b.send(packet).expect("send");
            read(a)
        }
        .expect("receive");
        out.get_mut(..got.len()).expect("room").copy_from_slice(&got);
        got.len()
    });
    fill(a, b);
    fill(b, a)
}

fn fill(tx: &mut impl Channel, rx: &mut impl Channel) -> u32 {
    assert_eq!(kind(tx.send(&[])), ErrorKind::InvalidInput);
    assert_eq!(kind(tx.send(&[0; PACKET_LIMIT + 1])), ErrorKind::InvalidInput);
    assert_eq!(kind(read(rx)), ErrorKind::WouldBlock);
    for len in [1, 2, 3, PACKET_LIMIT] {
        tx.send(&vec![9; len]).expect("send");
        assert_eq!(kind(rx.recv(&mut [0; PACKET_LIMIT - 1])), ErrorKind::InvalidInput);
        assert_eq!(read(rx), Ok(vec![9; len]));
    }
    let packet = |at: u32| [at.to_ne_bytes().as_slice(), &[7; PACKET_LIMIT - 4]].concat();
    let mut sent = 0_u32;
    let error = loop {
        match tx.send(&packet(sent)) {
            Ok(()) => sent = sent.checked_add(1).expect("a bounded queue"),
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert!(sent > 0);
    for at in 0..sent {
        assert_eq!(read(rx), Ok(packet(at)), "in order, nothing lost");
    }
    assert_eq!(kind(read(rx)), ErrorKind::WouldBlock);
    tx.send(b"again").expect("room");
    assert_eq!(read(rx), Ok(b"again".to_vec()));
    sent
}

/// What this process is to open if a test started it as its peer.
fn peer_argument() -> Option<String> {
    std::env::var(PEER).ok()
}

/// Kills a peer that a failed test leaves behind.
struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        // Both fail if it has ended.
        let _ended = self.0.kill();
        let _reaped = self.0.wait();
    }
}

/// Run `test` of this binary in a process of its own as the peer.
fn spawn_peer(test: &str, argument: &str) -> Peer {
    Peer(peer_command(test, argument).spawn().expect("start the peer"))
}

fn peer_command(test: &str, argument: &str) -> Command {
    let (_, module) = module_path!().split_once("::").expect("a crate path");
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command.args(["--exact", &format!("{module}::{test}"), "--nocapture"]).env(PEER, argument);
    command
}

/// Finish an exchange with a peer that runs [`serve`].
fn request(channel: &mut impl Channel, mut peer: Peer) {
    converse(channel, true);
    let status = wait_for("the peer's end", || peer.0.try_wait().expect("status"));
    assert!(status.success(), "the peer failed");
}

fn serve(channel: &mut impl Channel) {
    converse(channel, false);
}

/// One end of a QUIC connection with a process of its own. The client sends a
/// datagram, takes the answer and closes.
fn converse(channel: &mut impl Channel, client: bool) {
    let (client_cfg, server_cfg) = carrier_configs();
    let validation = if client { AddressValidation::Handshake } else { AddressValidation::Retry };
    let config = (!client).then_some(server_cfg);
    let carrier = Carrier::new((), config, NonZeroUsize::MIN, validation).expect("carrier");
    let mut local = Local::new(carrier, LocalMode::Record).expect("record");
    if client {
        local
            .connect(Instant::now(), client_cfg, TransportConfig::default(), "localhost")
            .expect("connect");
    }
    let mut asked = false;
    wait_for("the exchange", || {
        let now = Instant::now();
        let id = local.connections().next();
        let done = id
            .and_then(|id| local.connection(id))
            .is_some_and(|conn| if client { ask(conn, &mut asked) } else { answer(conn) });
        if client && done {
            local.close_all(now, VarInt::from_u32(0), &bytes::Bytes::new());
        }
        if flush(&mut local, channel, now) && done {
            return Some(());
        }
        match read(channel) {
            Ok(packet) => {
                let len = local.receive_from(now, &(), &packet, LocalRead::End).expect("deliver");
                assert_eq!(len, packet.len());
            }
            Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
        }
        None
    });
}

/// The client's part. True once it may close or has closed.
fn ask(conn: &mut Connection, asked: &mut bool) -> bool {
    if !*asked && !conn.is_handshaking() {
        *asked = true;
        conn.datagrams().send(bytes::Bytes::from_static(b"ask"), false).expect("ask");
    }
    let Some(data) = conn.datagrams().recv() else { return conn.is_closed() };
    assert_eq!(data.as_ref(), b"yes");
    true
}

/// The server's part. True once the client has closed.
fn answer(conn: &mut Connection) -> bool {
    if let Some(data) = conn.datagrams().recv() {
        assert_eq!(data.as_ref(), b"ask");
        conn.datagrams().send(bytes::Bytes::from_static(b"yes"), false).expect("yes");
    }
    conn.is_closed()
}

/// Send all there is. False if the peer has no room or no mailslot yet.
fn flush(local: &mut Local<()>, channel: &mut impl Channel, now: Instant) -> bool {
    while let Some(packet) = local.poll(now).expect("poll") {
        match channel.send(packet).map_err(|error| error.kind()) {
            Err(ErrorKind::WouldBlock | ErrorKind::NotFound) => return false,
            sent => sent.expect("send"),
        }
        let len = packet.len();
        local.written(len).expect("written");
    }
    true
}

/// Report readiness, then wait to be killed.
fn hang(channel: &mut impl Channel) {
    wait_for("the parent", || channel.send(b"ready").ok());
    std::thread::sleep(PATIENCE);
}

/// Kill a peer that runs [`hang`].
fn kill(channel: &mut impl Channel, peer: Peer) {
    assert_eq!(wait_for("the peer", || read(channel).ok()), b"ready");
    drop(peer);
}
