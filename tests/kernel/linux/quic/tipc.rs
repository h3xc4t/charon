//! QUIC over real TIPC sockets. All tests need the `tipc` module. Those that
//! cross nodes also need root and `CHARON_TIPC`, which names two network
//! namespaces and the second one's bearer device: `one,two,veth2`. Give each
//! namespace a TIPC identity and an Ethernet bearer on one link first, and run
//! with `--test-threads=1`: one test takes the link down.

use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::time::Instant;

use portable_atomic::{AtomicBool, AtomicU32, Ordering};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SendFlags, SocketFlags, SocketType};

use super::super::{POLLERS, each, filled, only};
use super::{LocalMode, LocalRead, PACKET_LIMIT, engine_transfer, exchange_between};
use crate::backend::BackendMask;
use crate::buf::Heap;
use crate::engine::Engine;
use crate::error::{Error, ErrorKind};
use crate::net::{SocketAddress, SocketName, SystemAddress, TipcScope};
use crate::op::{SyscallOp, TerminalOutcome};
use crate::quic::{AddressValidation, Carrier, Local, TipcRead, recv_tipc, resolve_tipc};

const NODES: &str = "requires CHARON_TIPC=<namespace>,<namespace>,<device of the second>";
const SERVICE: u32 = 0x4348_4152;
const TYPES: [SocketType; 4] =
    [SocketType::STREAM, SocketType::SEQPACKET, SocketType::DGRAM, SocketType::RDM];

/// The network namespace of each end. `None` is this one.
type Sites = [Option<String>; 2];

const HERE: Sites = [None, None];

fn nodes() -> (Sites, String) {
    let names = std::env::var("CHARON_TIPC").expect(NODES);
    let mut names = names.split(',').map(str::to_owned);
    let mut next = || names.next().expect(NODES);
    ([Some(next()), Some(next())], next())
}

/// Run `action` in a network namespace. Sockets stay in the one they were
/// opened in.
#[expect(unsafe_code, reason = "enters a network namespace")]
fn within<T: Send>(site: Option<&str>, action: impl FnOnce() -> T + Send) -> T {
    let Some(name) = site else { return action() };
    let space = std::fs::File::open(format!("/run/netns/{name}")).expect(NODES);
    std::thread::scope(|scope| {
        let run = || {
            // SAFETY: the descriptor is live, and only this short-lived
            // thread moves.
            assert_eq!(unsafe { libc::setns(space.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            action()
        };
        std::thread::Builder::new().spawn_scoped(scope, run).expect("thread").join().expect("run")
    })
}

fn socket(site: Option<&str>, kind: SocketType) -> OwnedFd {
    let open = || net::socket_with(AddressFamily::TIPC, kind, SocketFlags::CLOEXEC, None);
    within(site, open).expect("TIPC socket")
}

/// An instance of the test service that no other test uses.
fn instance() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Relaxed: only uniqueness matters.
    (std::process::id() << 8) | NEXT.fetch_add(1, Ordering::Relaxed)
}

fn serve(socket: &OwnedFd, instance: u32) {
    let service = SystemAddress::service_range(TipcScope::Cluster, SERVICE, instance, instance);
    SocketAddress::from(service.expect("service")).bind(socket.as_fd()).expect("publish");
}

fn resolve(site: Option<&str>, instance: u32) -> Result<SystemAddress, Error> {
    within(site, || resolve_tipc(SERVICE, instance, Duration::from_secs(5)))
}

/// Connect as a caller does. The wait can be interrupted just after this thread
/// dropped an `io_uring` engine, and connecting again continues it.
fn connect(socket: &OwnedFd, peer: SystemAddress) {
    let mut interrupted = false;
    loop {
        match net::connect(socket, &peer) {
            Err(Errno::INTR) => interrupted = true,
            Err(Errno::ISCONN) if interrupted => return,
            result => return result.expect("connect"),
        }
    }
}

fn name(socket: &OwnedFd) -> SystemAddress {
    match crate::sys::unix::socket_name(socket.as_fd(), crate::sys::NameSide::Local) {
        Ok(SocketName::Tipc(name)) => Some(name),
        _ => None,
    }
    .expect("a TIPC name")
}

const fn connected(kind: SocketType) -> bool {
    matches!(kind, SocketType::STREAM | SocketType::SEQPACKET)
}

/// A client and a server socket whose service the client resolved. The client
/// is connected to the server, and with a connection the reverse holds too.
fn pair(sites: &Sites, kind: SocketType) -> [OwnedFd; 2] {
    let [near, far] = sites.each_ref().map(Option::as_deref);
    let (client, server) = (socket(near, kind), socket(far, kind));
    let instance = instance();
    serve(&server, instance);
    let peer = resolve(near, instance).expect("resolve");
    assert_eq!(peer, name(&server));
    if !connected(kind) {
        connect(&client, peer);
        return [client, server];
    }
    net::listen(&server, 1).expect("listen");
    // TIPC finishes a connection when the server accepts it.
    let server = std::thread::scope(|scope| {
        let accept = || net::accept_with(&server, SocketFlags::CLOEXEC).expect("accept");
        let accepted = std::thread::Builder::new().spawn_scoped(scope, accept).expect("thread");
        connect(&client, peer);
        accepted.join().expect("accept")
    });
    [client, server]
}

/// The address each end has for the other.
fn peers([client, server]: &[OwnedFd; 2]) -> (SystemAddress, SystemAddress) {
    (name(server), name(client))
}

fn carrier(key: SystemAddress) -> Carrier<SystemAddress> {
    Carrier::new(key, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("carrier")
}

/// Wait up to ten seconds for something to read.
fn read(socket: &OwnedFd, buffer: &mut [u8]) -> Result<(TipcRead, SystemAddress), Error> {
    let start = Instant::now();
    loop {
        match recv_tipc(socket.as_fd(), buffer) {
            Err(error)
                if error.kind() == ErrorKind::WouldBlock && start.elapsed().as_secs() < 10 =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

fn refused(socket: &OwnedFd, buffer: &mut [u8]) -> ErrorKind {
    read(socket, buffer).expect_err("refusal").kind()
}

fn send(socket: &OwnedFd, bytes: &[u8]) -> Result<usize, Errno> {
    net::send(socket, bytes, SendFlags::NOSIGNAL)
}

fn exchange(sites: &Sites) {
    each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
        for kind in TYPES {
            exchange_on(engine, kind, &pair(sites, kind));
        }
    });
}

fn exchange_on(engine: &mut Engine<'_, Heap>, kind: SocketType, pair: &[OwnedFd; 2]) {
    let [a, b] = pair;
    let keys = peers(pair);
    assert_eq!(engine.local_address(a.as_fd()), Ok(SocketName::Tipc(keys.1)));
    if connected(kind) {
        assert_eq!(engine.peer_address(a.as_fd()), Ok(SocketName::Tipc(keys.0)));
    }
    let mode = if kind == SocketType::STREAM { LocalMode::Exclusive } else { LocalMode::Record };
    let transfer = |forward, packet: &[u8], buffer: &mut [u8]| {
        let (tx, rx, from) = if forward { (a, b, keys.1) } else { (b, a, keys.0) };
        if connected(kind) {
            return engine_transfer(engine, (tx.as_fd(), rx.as_fd()), mode, packet, buffer);
        }
        let (target, buf) = (tx.as_fd().into(), filled(packet));
        let _ticket = engine.submit(SyscallOp::Send { target, buf }).expect("send");
        let sent = u32::try_from(packet.len()).expect("length");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(sent));
        assert_eq!(read(rx, buffer), Ok((TipcRead::Packet(packet.len()), from)));
        packet.len()
    };
    let pin = |socket: &OwnedFd, carrier| Local::tipc(carrier, socket.as_fd()).expect("pin");
    exchange_between(keys, mode, |carrier| pin(a, carrier), |carrier| pin(b, carrier), transfer);
}

#[test]
#[ignore = "requires the tipc module"]
fn quic_over_tipc_in_each_socket_type() {
    exchange(&HERE);
}

#[test]
#[ignore = "requires root and CHARON_TIPC=<namespace>,<namespace>,<device of the second>"]
fn quic_between_tipc_nodes() {
    exchange(&nodes().0);
}

#[test]
#[ignore = "requires the tipc module"]
fn wrong_tipc_pins_return_the_carrier() {
    let refuses = |key: SystemAddress, socket: &OwnedFd| {
        let back = Local::tipc(carrier(key), socket.as_fd()).expect_err("refusal");
        assert_eq!(*back.peer(), key);
    };
    let service = SystemAddress::service(TipcScope::Cluster, SERVICE, 1).expect("service");
    for kind in TYPES {
        let pair = pair(&HERE, kind);
        let (server, client) = peers(&pair);
        let [a, _] = &pair;
        refuses(service, a);
        refuses(client, a);
        assert!(Local::tipc(carrier(server), a.as_fd()).is_ok());
        if connected(kind) {
            let other = SystemAddress::tipc_socket(NonZeroU32::MIN, 0);
            refuses(other, a);
            refuses(server, &socket(None, kind));
        }
    }
}

/// A service with two servers resolves to one. The other cannot join the
/// path. When the first is gone, resolving again finds the second.
#[test]
#[ignore = "requires the tipc module"]
fn a_service_is_pinned_to_one_server_until_it_is_gone() {
    let instance = instance();
    let absent = resolve_tipc(SERVICE, instance, Duration::ZERO).expect_err("no server");
    assert_eq!(absent.kind(), ErrorKind::NotFound);

    let servers = [(); 2].map(|()| {
        let server = socket(None, SocketType::RDM);
        serve(&server, instance);
        server
    });
    let peer = resolve(None, instance).expect("resolve");
    let [first, second] = servers;
    let (chosen, other) = if name(&first) == peer { (first, second) } else { (second, first) };
    assert_eq!(name(&chosen), peer);

    let client = socket(None, SocketType::RDM);
    let service = SystemAddress::service(TipcScope::Cluster, SERVICE, instance).expect("service");
    connect(&client, service);
    let mut buffer = [0; PACKET_LIMIT];
    for _ in 0..2 {
        assert_eq!(send(&client, b"to any"), Ok(6));
    }
    for server in [&chosen, &other] {
        let got = read(server, &mut buffer).expect("the service takes turns");
        assert_eq!(got.0, TipcRead::Packet(6));
    }
    // The path moves the socket's destination from the service to the peer.
    let mut path = Local::tipc(carrier(peer), client.as_fd()).expect("path");
    for _ in 0..4 {
        assert_eq!(send(&client, b"to one"), Ok(6));
        assert_eq!(read(&chosen, &mut buffer), Ok((TipcRead::Packet(6), name(&client))));
    }
    connect(&other, name(&client));
    assert_eq!(send(&other, b"stranger"), Ok(8));
    let (got, source) = read(&client, &mut buffer).expect("the kernel does not filter");
    assert_eq!((got, source), (TipcRead::Packet(8), name(&other)));
    let taken = path.receive_from(Instant::now(), &source, b"stranger", LocalRead::End);
    assert_eq!(taken.expect_err("another server").kind(), ErrorKind::InvalidInput);

    drop(chosen);
    assert_eq!(send(&client, b"gone"), Ok(4));
    assert_eq!(read(&client, &mut buffer), Ok((TipcRead::Gone, peer)));
    assert_eq!(resolve(None, instance), Ok(name(&other)));
}

/// A server that starts later is found within the timeout.
#[test]
#[ignore = "requires the tipc module"]
fn resolving_waits_for_a_server() {
    let instance = instance();
    let server = socket(None, SocketType::RDM);
    std::thread::scope(|scope| {
        let found = || resolve(None, instance);
        let found = std::thread::Builder::new().spawn_scoped(scope, found).expect("thread");
        std::thread::sleep(Duration::from_millis(100));
        serve(&server, instance);
        assert_eq!(found.join().expect("resolve"), Ok(name(&server)));
    });
}

#[test]
#[ignore = "requires the tipc module"]
#[expect(
    unsafe_code,
    clippy::as_conversions,
    reason = "interrupts this thread with a signal, whose handler C takes as an integer"
)]
fn interrupted_waits_continue() {
    extern "C" fn ignore(_: libc::c_int) {}
    let handler: extern "C" fn(libc::c_int) = ignore;
    // SAFETY: zero is a valid `sigaction`: no flags, so calls do not restart.
    let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
    action.sa_sigaction = handler as libc::sighandler_t;
    // SAFETY: the handler does nothing. SIGURG is otherwise ignored, and only
    // this thread is sent one.
    let set = unsafe { libc::sigaction(libc::SIGURG, &raw const action, core::ptr::null_mut()) };
    assert_eq!(set, 0);
    // SAFETY: names the calling thread, which outlives the scope below.
    let target = unsafe { libc::pthread_self() };
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let interrupt = || {
            // Relaxed: the flag publishes nothing.
            while !done.load(Ordering::Relaxed) {
                // SAFETY: the target thread is live until this one is joined.
                assert_eq!(unsafe { libc::pthread_kill(target, libc::SIGURG) }, 0);
                std::thread::sleep(Duration::from_micros(20));
            }
        };
        std::thread::Builder::new().spawn_scoped(scope, interrupt).expect("thread");
        let results: Vec<_> = (0..500)
            .map(|_| {
                resolve_tipc(SERVICE, instance(), Duration::from_millis(1)).map_err(|e| e.kind())
            })
            .collect();
        done.store(true, Ordering::Relaxed);
        assert_eq!(results, vec![Err(ErrorKind::NotFound); 500]);
    });
}

#[test]
#[ignore = "requires the tipc module"]
fn packets_come_back_from_a_full_peer() {
    for kind in [SocketType::DGRAM, SocketType::RDM] {
        let pair = pair(&HERE, kind);
        let (server, _) = peers(&pair);
        let [a, b] = &pair;
        let _path = Local::tipc(carrier(server), a.as_fd()).expect("path");
        let mut buffer = [0; PACKET_LIMIT];
        let mut sent = 0;
        let lost = loop {
            assert_eq!(send(a, &[7; PACKET_LIMIT]), Ok(PACKET_LIMIT));
            sent += 1;
            assert!(sent < 1_000_000, "the peer's queue has a limit");
            match recv_tipc(a.as_fd(), &mut buffer) {
                Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
                Ok(lost) => break lost,
            }
        };
        assert_eq!(lost, (TipcRead::Lost, server));
        // The path still works once the peer reads.
        while recv_tipc(b.as_fd(), &mut buffer).is_ok() {}
        assert_eq!(send(a, b"again"), Ok(5));
        assert_eq!(read(b, &mut buffer).expect("receive").0, TipcRead::Packet(5));
    }
}

#[test]
#[ignore = "requires the tipc module"]
fn truncated_records_are_refused_whole() {
    for kind in [SocketType::SEQPACKET, SocketType::DGRAM, SocketType::RDM] {
        let [a, b] = pair(&HERE, kind);
        assert_eq!(send(&a, &[1; PACKET_LIMIT + 1]), Ok(PACKET_LIMIT + 1));
        assert_eq!(send(&a, b"next"), Ok(4));
        let mut buffer = [0; PACKET_LIMIT];
        assert_eq!(refused(&b, &mut buffer), ErrorKind::InvalidInput);
        assert_eq!(read(&b, &mut buffer).expect("receive").0, TipcRead::Packet(4));
        assert_eq!(buffer.get(..4), Some(b"next".as_slice()));
    }
}

/// A connected peer's end is reported once.
#[test]
#[ignore = "requires the tipc module"]
fn a_closed_connection_is_reported_once() {
    let [a, b] = pair(&HERE, SocketType::SEQPACKET);
    let peer = name(&b);
    drop(b);
    let mut buffer = [0; PACKET_LIMIT];
    assert_eq!(read(&a, &mut buffer), Ok((TipcRead::Gone, peer)));
    let next = recv_tipc(a.as_fd(), &mut buffer).expect_err("nothing more");
    assert_eq!(next.kind(), ErrorKind::WouldBlock);
    assert_eq!(send(&a, b"x"), Err(Errno::PIPE));
}

/// Join a communication group and ask for its membership events.
#[expect(unsafe_code, reason = "rustix lacks TIPC socket options")]
fn join(socket: &OwnedFd, group: u32, member: u32) {
    // struct tipc_group_req: type, instance, node scope, member events.
    let request = [group, member, 3, 2];
    // SAFETY: the kernel reads sixteen bytes of the live array.
    let result =
        unsafe { libc::setsockopt(socket.as_raw_fd(), 271, 135, request.as_ptr().cast(), 16) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

#[test]
#[ignore = "requires the tipc module"]
fn group_events_and_messages_are_not_packets() {
    let group = 0x4000_0000 | instance();
    let (a, b) = (socket(None, SocketType::RDM), socket(None, SocketType::RDM));
    join(&a, group, 1);
    join(&b, group, 2);
    let mut buffer = [0; PACKET_LIMIT];
    assert_eq!(refused(&a, &mut buffer), ErrorKind::InvalidInput, "b joined");
    assert_eq!(send(&b, b"to all"), Ok(6));
    assert_eq!(refused(&a, &mut buffer), ErrorKind::InvalidInput, "b's message");
}

fn set_link(site: &str, device: &str, state: &str) {
    let status = std::process::Command::new("ip")
        .args(["-n", site, "link", "set", device, state])
        .status()
        .expect("ip");
    assert!(status.success());
}

/// A lost link ends connections at once. A connectionless send reports it,
/// and works again when the link is back.
#[test]
#[ignore = "requires root and CHARON_TIPC; takes the second node's device down"]
fn losing_a_tipc_node_ends_the_path() {
    let (sites, device) = nodes();
    let far = sites[1].as_deref().expect(NODES);
    let pairs =
        [SocketType::SEQPACKET, SocketType::DGRAM, SocketType::RDM].map(|kind| pair(&sites, kind));
    let mut buffer = [0; PACKET_LIMIT];
    set_link(far, &device, "down");
    let [(ended, over), datagram, reliable] = pairs.each_ref().map(|pair| {
        let start = Instant::now();
        let mut sent = send(&pair[0], b"x");
        while sent.is_ok() && start.elapsed().as_secs() < 10 {
            std::thread::sleep(Duration::from_millis(10));
            sent = send(&pair[0], b"x");
        }
        (recv_tipc(pair[0].as_fd(), &mut buffer), sent)
    });
    set_link(far, &device, "up");
    assert_eq!(ended, Ok((TipcRead::Gone, name(&pairs[0][1]))));
    assert_eq!(over, Err(Errno::PIPE));
    for (read, sent) in [datagram, reliable] {
        assert_eq!(read.expect_err("silence").kind(), ErrorKind::WouldBlock);
        assert_eq!(sent, Err(Errno::HOSTUNREACH));
    }
    let [_, _, [a, b]] = &pairs;
    let start = Instant::now();
    while send(a, b"back") != Ok(4) {
        assert!(start.elapsed().as_secs() < 20, "the link did not return");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(read(b, &mut buffer), Ok((TipcRead::Packet(4), name(a))));
}
