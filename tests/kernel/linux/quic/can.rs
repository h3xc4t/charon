//! QUIC over real CAN sockets. `CHARON_CAN` names the interfaces of the two
//! ends, `can0,can1`, joined by one bus; `vxcan` pairs and one `vcan` named
//! twice both work.

use core::time::Duration;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::time::Instant;

use rustix::io::Errno;
use rustix::net::{self, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::super::{POLLERS, each, filled, only};
use super::{carrier_configs, engine_transfer, exchange_between, stream_turn};
use crate::backend::BackendMask;
use crate::error::ErrorKind;
use crate::net::{
    CanAddress, CanFdFlags, CanFrame, CanId, CanProtocol, InterfaceIndex, J1939Pgn, SocketAddress,
};
use crate::quic::{
    AddressValidation, CanLink, Carrier, Local, LocalMode, Records, TransportConfig,
};

const NODES: &str = "requires CHARON_CAN=<interface>,<interface> on one CAN bus";
const PAIR: (u16, u16) = (0x321, 0x123);
const GROUP: u32 = 0xef00;

fn names() -> [String; 2] {
    let names = std::env::var("CHARON_CAN").expect(NODES);
    let (a, b) = names.split_once(',').expect(NODES);
    [a.to_owned(), b.to_owned()]
}

fn interfaces() -> [InterfaceIndex; 2] {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("socket");
    names().map(|name| {
        let index = net::netdevice::name_to_index(&probe, &name).expect("interface");
        InterfaceIndex::new(index.cast_signed()).expect("positive index")
    })
}

const fn id(raw: u16) -> CanId {
    CanId::standard(raw).expect("identifier")
}

fn socket(protocol: CanProtocol) -> OwnedFd {
    let kind = if protocol == CanProtocol::Raw { SocketType::RAW } else { SocketType::DGRAM };
    let raw = core::num::NonZeroU32::new(protocol.as_raw()).map(net::Protocol::from_raw);
    net::socket_with(net::AddressFamily::CAN, kind, SocketFlags::CLOEXEC, raw).expect("CAN socket")
}

/// Classical, FD and XL links, each as the keys of its two ends.
fn links() -> [[CanLink; 2]; 3] {
    let [a, b] = interfaces();
    let (tx, rx) = (id(PAIR.0), id(PAIR.1));
    let brs = CanFdFlags::BRS;
    [
        [CanLink::classic(a, tx, rx), CanLink::classic(b, rx, tx)],
        [CanLink::fd(a, tx, rx, brs), CanLink::fd(b, rx, tx, brs)],
        [CanLink::xl(a, tx, rx, 0xc0, 7), CanLink::xl(b, rx, tx, 0xc0, 7)],
    ]
    .map(|ends| ends.map(|link| link.expect("link")))
}

fn carrier<P>(peer: P) -> Carrier<P> {
    Carrier::new(peer, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
        .expect("carrier")
}

fn read(socket: &OwnedFd) -> Option<Vec<u8>> {
    let mut frame = [0; 2061];
    match net::recv(socket, &mut frame[..], RecvFlags::DONTWAIT) {
        Ok((len, _)) => Some(frame.get(..len).expect("length").to_vec()),
        Err(error) => {
            assert_eq!(error, Errno::AGAIN);
            None
        }
    }
}

struct End {
    records: Records<CanLink>,
    socket: OwnedFd,
    kept: Option<Vec<u8>>,
    refused: usize,
}

impl End {
    fn new(carrier: Carrier<CanLink>) -> Self {
        let socket = carrier.peer().open().expect("raw CAN socket");
        let records = Records::can(carrier, Duration::from_millis(200)).expect("records");
        Self { records, socket, kept: None, refused: 0 }
    }

    /// Deliver what has arrived. A frame stays kept while the carrier is busy.
    fn drain(&mut self) {
        while let Some(frame) = self.kept.take().or_else(|| read(&self.socket)) {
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

/// Send everything `src` has, dropping frame number `lose`.
fn pump(src: &mut End, dst: &mut End, count: &mut usize, lose: usize) {
    dst.drain();
    while dst.kept.is_none()
        && let Some(frame) = src.records.poll(Instant::now()).expect("poll")
    {
        *count = count.saturating_add(1);
        if *count != lose {
            let sent = net::send(&src.socket, frame, SendFlags::DONTWAIT).expect("send");
            assert_eq!(sent, frame.len());
        }
        src.records.advance().expect("advance");
        assert_eq!(read(&src.socket), None, "a socket does not hear itself");
        dst.drain();
    }
}

/// Both directions of a stream over each raw format, with a lost frame and
/// another node on the bus: its frames with foreign identifiers, remote and
/// error flags never reach the socket, and those that reuse the peer's
/// identifier cost time, not integrity.
#[test]
#[ignore = "requires CHARON_CAN=<interface>,<interface> on one CAN bus"]
fn quic_over_raw_can_frames() {
    for [near, far] in links() {
        let (client_cfg, server_cfg) = carrier_configs();
        let mut client = End::new(carrier(near));
        let server = Carrier::new(
            far,
            Some(server_cfg),
            core::num::NonZeroUsize::MIN,
            AddressValidation::Retry,
        );
        let mut server = End::new(server.expect("server"));

        let stranger = socket(CanProtocol::Raw);
        let [interface, _] = interfaces();
        net::bind(&stranger, &CanAddress::raw(Some(interface))).expect("bind");
        let mut frame =
            CanFrame::classic(id(PAIR.0), &[1; 8]).expect("frame").encode().as_bytes().to_vec();
        let plain = u32::from(PAIR.0);
        for raw in [plain + 1, plain | 0x8000_0000, plain | 0x4000_0000, plain | 0x2000_0000] {
            frame.get_mut(..4).expect("identifier").copy_from_slice(&raw.to_ne_bytes());
            assert_eq!(net::send(&stranger, &frame, SendFlags::empty()), Ok(16));
            assert_eq!(read(&server.socket), None, "{raw:#x}");
        }
        // The peer's identifier: a whole record far ahead of the peer's
        // first, then a fragment that claims that first record.
        for header in [(1_u32 << 30) | (600 << 20) | (3 << 9), (1 << 30) | (99 << 9)] {
            let payload = [header.to_be_bytes(), [9; 4]].concat();
            let frame = CanFrame::classic(id(PAIR.0), &payload).expect("frame").encode();
            net::send(&stranger, frame.as_bytes(), SendFlags::empty()).expect("reused identifier");
        }
        server.drain();

        let id = client
            .records
            .connect(Instant::now(), client_cfg, TransportConfig::default(), "localhost")
            .expect("connect");
        let (mut sent, mut got) = ([false; 2], [false; 2]);
        let mut count = 0;
        let start = Instant::now();
        while got != [true; 2] {
            assert!(start.elapsed().as_secs() < 20, "exchange timed out: {got:?}");
            pump(&mut client, &mut server, &mut count, 3);
            pump(&mut server, &mut client, &mut count, 3);
            let server_id = server.records.connections().next();
            let conn = server_id.and_then(|id| server.records.connection(id));
            got[0] |= stream_turn(conn, &mut sent[0], b"from server", b"from client");
            let conn = client.records.connection(id);
            got[1] |= stream_turn(conn, &mut sent[1], b"from client", b"from server");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(count > 3, "a frame was lost");
        assert_eq!(client.refused, 0);
        assert!(server.refused > 0, "frames that reuse the identifier are refused");
    }
}

/// One frame of each format through the engine, on every primary.
#[test]
#[ignore = "requires CHARON_CAN=<interface>,<interface> on one CAN bus"]
fn engine_moves_whole_can_frames() {
    use crate::buf::IoBuf;
    use crate::op::{Done, SyscallOp, TargetDescriptor, TerminalOutcome};
    each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
        for ends in links() {
            let (client_cfg, _) = carrier_configs();
            let mut client = End::new(carrier(ends[0]));
            let server = ends[1].open().expect("server socket");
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
            let buf = IoBuf::try_heap(2061).expect("heap");
            let target = server.as_fd().into();
            let _ticket = engine.submit(SyscallOp::Recv { target, buf }).expect("recv");
            let done = only(engine).done;
            let Done::Recv(buf) = done else { panic!("another completion") };
            // The kernel marks FD frames it delivers.
            let mut expected = frame.to_vec();
            if expected.len() == 72 {
                *expected.get_mut(5).expect("flags") |= CanFdFlags::FDF.bits();
            }
            assert_eq!(buf.as_slice(), expected);
        }
    });
}

fn iso_tp(interface: InterfaceIndex, (tx, rx): (u16, u16)) -> (OwnedFd, CanAddress) {
    let name = CanAddress::iso_tp(Some(interface), id(rx), id(tx));
    let socket = socket(CanProtocol::IsoTp);
    SocketAddress::Can(name).bind(socket.as_fd()).expect("bind ISO-TP");
    (socket, name)
}

const fn node(interface: InterfaceIndex, address: u8) -> CanAddress {
    CanAddress::j1939(Some(interface), 0, J1939Pgn::new(GROUP).expect("PGN"), address)
}

/// A J1939 socket and its peer's name.
fn j1939(interface: InterfaceIndex, (own, peer): (u8, u8)) -> (OwnedFd, CanAddress) {
    let socket = socket(CanProtocol::J1939);
    SocketAddress::Can(node(interface, own)).bind(socket.as_fd()).expect("bind J1939");
    let peer = node(interface, peer);
    SocketAddress::Can(peer).connect(socket.as_fd()).expect("connect J1939");
    (socket, peer)
}

type Pin =
    fn(Carrier<CanAddress>, BorrowedFd<'_>) -> Result<Local<CanAddress>, Carrier<CanAddress>>;

/// The two ends of each transport the kernel reassembles for.
fn transports() -> [(Pin, [(OwnedFd, CanAddress); 2]); 2] {
    let [a, b] = interfaces();
    [
        (Local::iso_tp, [iso_tp(a, PAIR), iso_tp(b, (PAIR.1, PAIR.0))]),
        (Local::j1939, [j1939(a, (0x80, 0x81)), j1939(b, (0x81, 0x80))]),
    ]
}

#[test]
#[ignore = "requires CHARON_CAN=<interface>,<interface> on one CAN bus"]
fn quic_over_iso_tp_and_j1939_through_the_engine() {
    each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
        for (pin, [(a, near), (b, far)]) in transports() {
            let (a, b) = (a.as_fd(), b.as_fd());
            let routes = [(b, a), (a, b)];
            let mut transfer = |forward, packet: &[u8], buffer: &mut [u8]| {
                let route = *routes.get(usize::from(forward)).expect("direction");
                engine_transfer(engine, route, LocalMode::Record, packet, buffer)
            };
            exchange_between(
                (near, far),
                LocalMode::Record,
                |carrier| pin(carrier, a).expect("client pin"),
                |carrier| pin(carrier, b).expect("server pin"),
                &mut transfer,
            );
        }
    });
}

#[test]
#[ignore = "requires CHARON_CAN=<interface>,<interface> on one CAN bus"]
fn wrong_can_pins_return_the_carrier() {
    let refuses = |pin: Pin, key: CanAddress, socket: &OwnedFd| {
        let back = pin(carrier(key), socket.as_fd()).expect_err("refusal");
        assert_eq!(*back.peer(), key);
    };
    let [a, _] = interfaces();
    let [(iso_pin, [(iso, iso_key), _]), (j_pin, [(node_socket, peer), _])] = transports();
    refuses(iso_pin, peer, &node_socket);
    refuses(j_pin, iso_key, &iso);
    refuses(iso_pin, CanAddress::iso_tp(Some(a), id(PAIR.0), id(PAIR.1)), &iso);
    refuses(iso_pin, CanAddress::iso_tp(None, id(PAIR.1), id(PAIR.0)), &iso);
    refuses(iso_pin, iso_key, &socket(CanProtocol::IsoTp));
    refuses(j_pin, node(a, 0x82), &node_socket);
    refuses(j_pin, node(a, 0x80), &node_socket);

    let bound = socket(CanProtocol::J1939);
    SocketAddress::Can(node(a, 0x80)).bind(bound.as_fd()).expect("bind");
    refuses(j_pin, peer, &bound);
    net::sockopt::set_socket_broadcast(&node_socket, true).expect("broadcast");
    refuses(j_pin, peer, &node_socket);
    net::sockopt::set_socket_broadcast(&node_socket, false).expect("unicast");
    assert!(j_pin(carrier(peer), node_socket.as_fd()).is_ok());
}

/// The socket's pending error once there is one.
fn lost(socket: &OwnedFd) -> Errno {
    let start = Instant::now();
    loop {
        match net::sockopt::socket_error(socket).expect("SO_ERROR") {
            Err(error) => return error,
            Ok(()) => assert!(start.elapsed().as_secs() < 10, "no error"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A PDU nobody acknowledges is one lost packet: the same socket works again
/// once the peer is back.
#[test]
#[ignore = "requires CHARON_CAN=<interface>,<interface> on one CAN bus"]
#[expect(clippy::print_stdout, reason = "records the kernel's codes")]
fn an_absent_can_peer_costs_a_packet() {
    let packet = [7; 1200];
    for (at, (_, [(near, _), (far, _)])) in transports().into_iter().enumerate() {
        drop(far);
        assert_eq!(net::send(&near, &packet, SendFlags::empty()), Ok(1200));
        println!("transport {at}: {:?}", lost(&near));
        let [_, b] = interfaces();
        let (far, _) = if at == 0 { iso_tp(b, (PAIR.1, PAIR.0)) } else { j1939(b, (0x81, 0x80)) };
        assert_eq!(net::send(&near, &packet, SendFlags::empty()), Ok(1200));
        let mut buffer = [0; 1201];
        assert_eq!(net::recv(&far, &mut buffer[..], RecvFlags::empty()), Ok((1200, 1200)));
        assert_eq!(buffer.get(..1200), Some(&packet[..]));
    }
}

fn set_link(name: &str, state: &str) {
    let status =
        std::process::Command::new("ip").args(["link", "set", name, state]).status().expect("ip");
    assert!(status.success());
}

/// An interface that goes down ends every path, and none opens over it.
#[test]
#[ignore = "requires root and CHARON_CAN; takes the first interface down"]
fn losing_the_can_interface_ends_the_path() {
    let [name, _] = names();
    let raw = links().map(|[near, _]| near.open().expect("raw socket"));
    let [(_, [(iso, _), _]), (_, [(node_socket, _), _])] = transports();
    set_link(&name, "down");
    let errors: Vec<_> = raw.iter().chain([&iso, &node_socket]).map(lost).collect();
    let refused = links()[0][0].open().map(drop);
    set_link(&name, "up");
    assert_eq!(errors, [Errno::NETDOWN; 5]);
    assert!(refused.is_ok(), "a raw socket binds to an interface that is down");
}

/// A bus too small for a format refuses it before opening.
#[test]
#[ignore = "requires root and CHARON_CAN; changes the first interface's MTU"]
fn formats_need_the_interface_mtu() {
    let [name, _] = names();
    let open = || links().map(|[near, _]| near.open().map(drop).map_err(|error| error.kind()));
    let mtu = |bytes: &str| {
        set_link(&name, "down");
        let status = std::process::Command::new("ip")
            .args(["link", "set", &name, "mtu", bytes])
            .status()
            .expect("ip");
        assert!(status.success());
        set_link(&name, "up");
    };
    mtu("16");
    let classic = open();
    mtu("72");
    let fd = open();
    mtu("2060");
    let no = Err(ErrorKind::Unsupported);
    assert_eq!(classic, [Ok(()), no, no]);
    assert_eq!(fd, [Ok(()), Ok(()), no]);
    assert_eq!(open(), [Ok(()); 3]);
}
