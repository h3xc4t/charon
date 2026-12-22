//! QUIC over real IEEE 802.15.4 sockets. `CHARON_RADIO` names the interfaces
//! of the two ends, `wpan0,wpan1`, in range of each other on one channel and
//! PAN 0x4321, with the short addresses 0x100 and 0x101. Two
//! `mac802154_hwsim` radios will do. The strangers need `CAP_NET_RAW`.

use core::time::Duration;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Instant;

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SendFlags, SocketFlags, SocketType};

use super::super::{POLLERS, each, filled, only};
use super::{carrier_configs, stream_turn};
use crate::backend::BackendMask;
use crate::error::{Error, ErrorKind};
use crate::net::SystemAddress;
use crate::quic::{AddressValidation, Carrier, RadioLink, Records, Segment, TransportConfig};

const NODES: &str = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321";
const PAN: u16 = 0x4321;
const TTL: Duration = Duration::from_millis(200);

fn names() -> [String; 2] {
    let names = std::env::var("CHARON_RADIO").expect(NODES);
    let (a, b) = names.split_once(',').expect(NODES);
    [a.to_owned(), b.to_owned()]
}

fn short() -> [SystemAddress; 2] {
    [SystemAddress::radio_short(PAN, 0x100), SystemAddress::radio_short(PAN, 0x101)]
}

fn extended() -> [SystemAddress; 2] {
    extended_in(PAN)
}

fn extended_in(pan: u16) -> [SystemAddress; 2] {
    names().map(|name| {
        let text = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).expect(NODES);
        let mut bytes = [0; 8];
        for (out, byte) in bytes.iter_mut().zip(text.trim().split(':')) {
            *out = u8::from_str_radix(byte, 16).expect("hexadecimal");
        }
        SystemAddress::radio_extended(pan, bytes)
    })
}

fn link(local: SystemAddress, peer: SystemAddress) -> RadioLink {
    RadioLink::new(local, peer).expect("link")
}

/// Both ends of a link between short, extended and mixed addresses.
fn links() -> [[RadioLink; 2]; 3] {
    let ([a, b], [far_a, far_b]) = (short(), extended());
    [(a, b), (far_a, far_b), (a, far_b)].map(|(a, b)| [link(a, b), link(b, a)])
}

fn carrier(link: RadioLink) -> Carrier<RadioLink> {
    Carrier::new(link, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
        .expect("carrier")
}

/// Wait up to a second for one result other than `WouldBlock`.
fn wait(link: &RadioLink, socket: &OwnedFd, buffer: &mut [u8]) -> Result<usize, Error> {
    let start = Instant::now();
    loop {
        match link.recv(socket.as_fd(), buffer) {
            Err(error) if empty(error) && start.elapsed().as_secs() < 1 => {
                std::thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

const fn empty(error: Error) -> bool {
    error.os_code() == Errno::AGAIN.raw_os_error()
}

const fn refused() -> Result<usize, ErrorKind> {
    Err(ErrorKind::InvalidInput)
}

/// Send, waiting while the socket's send buffer is full.
fn send(socket: &OwnedFd, frame: &[u8]) -> Result<usize, Errno> {
    loop {
        match net::send(socket, frame, SendFlags::DONTWAIT) {
            Err(Errno::AGAIN) => std::thread::sleep(Duration::from_millis(1)),
            result => return result,
        }
    }
}

/// A raw socket on the first node, which writes whole MAC frames.
fn stranger() -> OwnedFd {
    let family = AddressFamily::IEEE802154;
    let socket =
        net::socket_with(family, SocketType::RAW, SocketFlags::CLOEXEC, None).expect("raw socket");
    net::bind(&socket, &short()[0]).expect("bind");
    socket
}

/// A data frame from short address `from`, with its source PAN if that is
/// not `to`'s. The interface appends the checksum.
fn mac(to: (u16, u16), from: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let control: u16 = if to.0 == from.0 { 0x8841 } else { 0x8801 };
    let mut frame = control.to_le_bytes().to_vec();
    frame.push(9);
    frame.extend(to.0.to_le_bytes());
    frame.extend(to.1.to_le_bytes());
    if to.0 != from.0 {
        frame.extend(from.0.to_le_bytes());
    }
    frame.extend(from.1.to_le_bytes());
    frame.extend(payload);
    frame
}

struct End {
    records: Records<RadioLink>,
    socket: OwnedFd,
    kept: Option<Vec<u8>>,
    refused: usize,
}

impl End {
    fn new(carrier: Carrier<RadioLink>) -> Self {
        let socket = carrier.peer().open().expect("radio socket");
        let records = Records::radio(carrier, TTL).expect("records");
        Self { records, socket, kept: None, refused: 0 }
    }

    fn read(&mut self) -> Option<Vec<u8>> {
        let mut frame = [0; 127];
        loop {
            match self.records.peer().recv(self.socket.as_fd(), &mut frame) {
                Ok(len) => return Some(frame.get(..len).expect("length").to_vec()),
                Err(error) if error.kind() == ErrorKind::InvalidInput => {
                    self.refused = self.refused.saturating_add(1);
                }
                Err(error) => {
                    assert!(empty(error), "{error:?}");
                    return None;
                }
            }
        }
    }

    /// Deliver what has arrived. A frame stays kept while the carrier is busy.
    fn drain(&mut self) {
        while let Some(frame) = self.kept.take().or_else(|| self.read()) {
            match self.records.receive(Instant::now(), &frame) {
                Ok(()) => {}
                Err(error)
                    if error.kind() == ErrorKind::Busy && self.records.pending_records() < 4 =>
                {
                    self.kept = Some(frame);
                    return;
                }
                Err(_) => self.refused = self.refused.saturating_add(1),
            }
        }
    }
}

/// Send everything `src` has. Frame 3 is lost and frame 5 sent twice.
fn pump(src: &mut End, dst: &mut End, count: &mut usize) {
    dst.drain();
    while dst.kept.is_none()
        && let Some(frame) = src.records.poll(Instant::now()).expect("poll")
    {
        *count = count.saturating_add(1);
        let copies = match *count {
            3 => 0,
            5 => 2,
            _ => 1,
        };
        for _ in 0..copies {
            assert_eq!(send(&src.socket, frame), Ok(frame.len()));
        }
        src.records.advance().expect("advance");
        dst.drain();
    }
}

/// Both directions of a stream between each form of address, with a lost and
/// a repeated frame, after another node sent records and fragments as the
/// peer.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321 and CAP_NET_RAW"]
fn quic_over_radio_frames() {
    for (at, [near, far]) in links().into_iter().enumerate() {
        let (client_cfg, server_cfg) = carrier_configs();
        let mut client = End::new(carrier(near));
        let server = Carrier::new(
            far,
            Some(server_cfg),
            core::num::NonZeroUsize::MIN,
            AddressValidation::Retry,
        );
        let mut server = End::new(server.expect("server"));

        // A whole record with the highest ID, then a fragment that claims the
        // peer's first record.
        let whole = Segment::new(u32::MAX, 0, 3, &[9; 3]).expect("segment");
        let part = Segment::new(0, 0, 100, &[9; 4]).expect("segment");
        for forged in [whole, part] {
            let frame = mac((PAN, 0x101), (PAN, 0x100), forged.as_bytes());
            net::send(stranger(), &frame, SendFlags::empty()).expect("forged frame");
        }
        std::thread::sleep(Duration::from_millis(50));
        server.drain();
        // Links with an extended client refuse the forged short source.
        assert_eq!(server.records.pending_records(), usize::from(at != 1));

        let id = client
            .records
            .connect(Instant::now(), client_cfg, TransportConfig::default(), "localhost")
            .expect("connect");
        let (mut sent, mut got) = ([false; 2], [false; 2]);
        let mut count = 0;
        let start = Instant::now();
        while got != [true; 2] {
            assert!(start.elapsed().as_secs() < 20, "exchange timed out: {got:?}");
            pump(&mut client, &mut server, &mut count);
            pump(&mut server, &mut client, &mut count);
            let server_id = server.records.connections().next();
            let conn = server_id.and_then(|id| server.records.connection(id));
            got[0] |= stream_turn(conn, &mut sent[0], b"from server", b"from client");
            let conn = client.records.connection(id);
            got[1] |= stream_turn(conn, &mut sent[1], b"from client", b"from server");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(count > 5, "a frame was lost and one repeated");
        assert_eq!(client.refused, 0);
    }
}

/// The kernel delivers frames from any source to a connected socket, so
/// `recv` refuses each one that is not the peer's.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321 and CAP_NET_RAW"]
fn frames_from_other_nodes_are_refused() {
    let [a, b] = short();
    let far = link(b, a);
    let socket = far.open().expect("socket");
    let stranger = stranger();
    let node = (PAN, 0x101);
    let mut nameless = mac(node, (PAN, 0), b"none");
    // No source: clear the source mode and PAN compression, drop the address.
    nameless.splice(..2, [0x01, 0x08]);
    nameless.drain(7..9);
    let mut buffer = [0; 116];
    for (what, frame) in [
        ("another node", mac(node, (PAN, 0x555), b"node")),
        ("the peer's address in another PAN", mac(node, (0x4322, 0x100), b"pan")),
        ("no source", nameless),
        ("a broadcast", mac((0xffff, 0xffff), (0xffff, 0x100), b"all")),
    ] {
        net::send(&stranger, &frame, SendFlags::empty()).expect("send");
        let got = wait(&far, &socket, &mut buffer).map_err(|error| error.kind());
        assert_eq!(got, refused(), "{what}");
    }
    let peer = mac(node, (PAN, 0x100), b"peer");
    net::send(&stranger, &peer, SendFlags::empty()).expect("send");
    assert_eq!(wait(&far, &socket, &mut buffer[..3]).map_err(|e| e.kind()), refused(), "truncated");
    net::send(&stranger, &peer, SendFlags::empty()).expect("send");
    assert_eq!(wait(&far, &socket, &mut buffer), Ok(4));
    assert_eq!(buffer.get(..4), Some(b"peer".as_slice()));

    // The interface itself drops frames for another PAN.
    let elsewhere = mac((0x4322, 0x101), (0x4322, 0x100), b"gone");
    net::send(&stranger, &elsewhere, SendFlags::empty()).expect("send");
    assert!(wait(&far, &socket, &mut buffer).is_err_and(empty));
}

/// Binding checks the PAN of a short address, but not of an extended one.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321"]
fn only_a_short_address_needs_the_interface_pan() {
    let peer = short()[1];
    let open = |local| link(local, peer).open().map(drop).map_err(|error| error.os_code());
    assert_eq!(open(SystemAddress::radio_short(0x4322, 0x100)), Err(Errno::NODEV.raw_os_error()));
    assert_eq!(open(extended_in(0x4322)[0]), Ok(()));
}

/// A full segment is exactly what one frame holds, for each address form.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321"]
fn full_segments_fill_the_frame() {
    let foreign = link(short()[0], SystemAddress::radio_short(0x4322, 0x101));
    for near in links().map(|[near, _]| near).into_iter().chain([foreign]) {
        let (client_cfg, _) = carrier_configs();
        let mut client = End::new(carrier(near));
        client
            .records
            .connect(Instant::now(), client_cfg, TransportConfig::default(), "localhost")
            .expect("connect");
        let frame = client.records.poll(Instant::now()).expect("poll").expect("Initial");
        assert_eq!(send(&client.socket, frame), Ok(frame.len()));
        let long = [frame, &[0]].concat();
        assert_eq!(send(&client.socket, &long), Err(Errno::MSGSIZE), "{near:?}");
    }
}

/// Segments through the engine's send on every primary.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321"]
fn engine_sends_whole_segments() {
    use crate::op::{SyscallOp, TargetDescriptor, TerminalOutcome};
    each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
        for [near, far] in links() {
            let (client_cfg, _) = carrier_configs();
            let mut client = End::new(carrier(near));
            let server = far.open().expect("server socket");
            client
                .records
                .connect(Instant::now(), client_cfg, TransportConfig::default(), "localhost")
                .expect("connect");
            let frame = client.records.poll(Instant::now()).expect("poll").expect("Initial");
            let target: TargetDescriptor<'_, '_> = client.socket.as_fd().into();
            let _ticket =
                engine.submit(SyscallOp::Send { target, buf: filled(frame) }).expect("send");
            let sent = u32::try_from(frame.len()).expect("length");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(sent));
            let mut buffer = [0; 127];
            assert_eq!(wait(&far, &server, &mut buffer), Ok(frame.len()));
            assert_eq!(buffer.get(..frame.len()), Some(frame));
        }
    });
}

/// An incomplete packet is dropped at its lifetime.
#[test]
#[ignore = "requires CHARON_RADIO=<interface>,<interface> on PAN 0x4321"]
fn a_lost_tail_expires() {
    let [near, far] = links()[0];
    let sender = near.open().expect("socket");
    let mut end = End::new(carrier(far));
    let part = Segment::new(0, 0, 100, &[1; 50]).expect("segment");
    send(&sender, part.as_bytes()).expect("send");
    std::thread::sleep(Duration::from_millis(50));
    end.drain();
    assert_eq!(end.records.pending_records(), 1);
    std::thread::sleep(TTL);
    end.records.poll(Instant::now()).expect("poll");
    assert_eq!(end.records.pending_records(), 0);
}

fn run(program: &str, args: &[&str]) {
    let status = std::process::Command::new(program).args(args).status().expect(program);
    assert!(status.success(), "{program} {args:?}");
}

/// A lost interface is silent to a reader. The same socket works again once
/// it is up, and only a write notices that it is gone.
#[test]
#[ignore = "requires root, iwpan and CHARON_RADIO; removes and restores the first interface"]
#[expect(clippy::print_stdout, reason = "records the kernel's codes")]
fn losing_the_radio_interface_is_silent_to_a_reader() {
    let [name, _] = names();
    let [near, far] = links()[0];
    let (socket, peer) = (near.open().expect("socket"), far.open().expect("peer"));
    let mut buffer = [0; 127];

    run("ip", &["link", "set", &name, "down"]);
    println!("send while down: {:?}", send(&socket, b"lost"));
    assert_eq!(net::sockopt::socket_error(&socket), Ok(Ok(())));
    assert!(near.recv(socket.as_fd(), &mut buffer).is_err_and(empty));
    run("ip", &["link", "set", &name, "up"]);
    assert_eq!(send(&socket, b"back"), Ok(4));
    assert_eq!(wait(&far, &peer, &mut buffer), Ok(4));
    assert_eq!(buffer.get(..4), Some(b"back".as_slice()));

    let device = std::fs::canonicalize(format!("/sys/class/net/{name}/device")).expect(NODES);
    let phy = device.file_name().and_then(|name| name.to_str()).expect("radio").to_owned();
    let address = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).expect(NODES);
    run("iwpan", &["dev", &name, "del"]);
    let sent = send(&socket, b"gone");
    let error = net::sockopt::socket_error(&socket);
    let read = near.recv(socket.as_fd(), &mut buffer);
    let opened = near.open().map(drop);
    run("iwpan", &["phy", &phy, "interface", "add", &name, "type", "node", address.trim()]);
    run("iwpan", &["dev", &name, "set", "pan_id", "0x4321"]);
    run("iwpan", &["dev", &name, "set", "short_addr", "0x100"]);
    run("ip", &["link", "set", &name, "up"]);
    assert_eq!(sent, Err(Errno::NXIO));
    assert_eq!(error, Ok(Ok(())));
    assert!(read.is_err_and(empty));
    assert_eq!(opened.map_err(|error| error.os_code()), Err(Errno::NODEV.raw_os_error()));
}
