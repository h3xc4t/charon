//! QUIC over real Netlink user sockets.

use core::num::NonZeroU32;
use std::os::fd::OwnedFd;

use portable_atomic::{AtomicU32, Ordering};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SendFlags, SocketFlags, SocketType};

use super::{LocalMode, PACKET_LIMIT, exchange_between};
use crate::error::{Error, ErrorKind};
use crate::net::{NetlinkAddress, NetlinkFlags, NetlinkHeader};
use crate::quic::{Local, Netlink};

/// Two ports no other test has. The kernel chooses process IDs or numbers with
/// the top bit set.
fn ports() -> [NonZeroU32; 2] {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = 0x4000_0000 | (std::process::id() << 8);
    [0, 1].map(|_| {
        // Relaxed: only uniqueness matters.
        let at = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(at < 256, "ports of one process");
        NonZeroU32::new(base | at).expect("port")
    })
}

fn pair() -> [Netlink; 2] {
    let [a, b] = ports();
    [Netlink::open(a, b).expect("a"), Netlink::open(b, a).expect("b")]
}

/// A plain user socket on `local`, connected to `peer`.
fn plain(local: NonZeroU32, peer: Option<NonZeroU32>) -> OwnedFd {
    let protocol = NonZeroU32::new(2).map(net::Protocol::from_raw);
    let family = AddressFamily::NETLINK;
    let socket = net::socket_with(family, SocketType::DGRAM, SocketFlags::CLOEXEC, protocol)
        .expect("socket");
    net::bind(&socket, &NetlinkAddress::new(local.get(), 0)).expect("bind");
    if let Some(peer) = peer {
        net::connect(&socket, &NetlinkAddress::new(peer.get(), 0)).expect("connect");
    }
    socket
}

/// Closes `channel` and waits until `port` is free: a child that another test
/// forks holds a copy of the socket until it calls `exec`.
fn close(channel: Netlink, port: NonZeroU32) {
    drop(channel);
    let port = port.to_string();
    let closed = std::time::Instant::now();
    loop {
        let sockets = std::fs::read_to_string("/proc/net/netlink").expect("socket table");
        // The third column is the port.
        if !sockets.lines().any(|line| line.split_whitespace().nth(2) == Some(port.as_str())) {
            return;
        }
        assert!(closed.elapsed().as_secs() < 10, "port {port} is still open");
        std::thread::yield_now();
    }
}

fn read(channel: &mut Netlink) -> Result<Vec<u8>, Error> {
    channel.recv(&mut [0; Netlink::MESSAGE_LIMIT]).map(<[u8]>::to_vec)
}

fn kind<T: core::fmt::Debug>(result: Result<T, Error>) -> ErrorKind {
    result.expect_err("refusal").kind()
}

#[test]
fn quic_over_netlink() {
    let [mut a, mut b] = pair();
    let pin = |carrier| Local::new(carrier, LocalMode::Record).expect("record");
    exchange_between((a.peer(), b.peer()), LocalMode::Record, pin, pin, |forward, packet, out| {
        let (tx, rx) = if forward { (&mut a, &mut b) } else { (&mut b, &mut a) };
        tx.send(packet).expect("send");
        let got = read(rx).expect("receive");
        out.get_mut(..got.len()).expect("room").copy_from_slice(&got);
        got.len()
    });
}

#[test]
fn bad_arguments_change_nothing() {
    let [a, b] = ports();
    assert_eq!(kind(Netlink::open(a, a)), ErrorKind::InvalidInput);
    let mut near = Netlink::open(a, b).expect("open");
    let taken = Netlink::open(a, b).expect_err("one socket per port");
    assert_eq!(taken.os_code(), Errno::ADDRINUSE.raw_os_error());
    let mut far = Netlink::open(b, a).expect("open");
    assert_eq!(kind(near.send(&[])), ErrorKind::InvalidInput);
    assert_eq!(kind(near.send(&[0; PACKET_LIMIT + 1])), ErrorKind::InvalidInput);
    near.send(&[5; PACKET_LIMIT]).expect("the largest packet");
    let mut small = [0; Netlink::MESSAGE_LIMIT - 1];
    assert_eq!(kind(far.recv(&mut small)), ErrorKind::InvalidInput);
    assert_eq!(read(&mut far), Ok(vec![5; PACKET_LIMIT]));
    assert_eq!(kind(read(&mut far)), ErrorKind::WouldBlock);
}

/// What the peer sent before it closed is still read. The port's next owner
/// never gets the path's packets.
#[test]
fn a_closed_peer_ends_the_path() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    let mut far = Netlink::open(b, a).expect("far");
    far.send(b"last words").expect("send");
    close(far, b);
    assert_eq!(kind(near.send(b"x")), ErrorKind::ConnectionRefused);
    let mut next = Netlink::open(b, a).expect("the port is free");
    assert_eq!(kind(near.send(b"x")), ErrorKind::NotConnected);
    assert_eq!(kind(read(&mut next)), ErrorKind::WouldBlock);
    assert_eq!(read(&mut near), Ok(b"last words".to_vec()));
}

/// A socket that takes over the port before anything was refused shows
/// itself with its first message.
#[test]
fn a_new_socket_on_the_peers_port_is_not_the_peer() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    let mut far = Netlink::open(b, a).expect("far");
    far.send(b"one").expect("send");
    assert_eq!(read(&mut near), Ok(b"one".to_vec()));
    close(far, b);
    let mut next = Netlink::open(b, a).expect("next");
    near.send(b"stray").expect("the kernel sees only the port");
    assert_eq!(read(&mut next), Ok(b"stray".to_vec()));
    next.send(b"two").expect("send");
    assert_eq!(kind(read(&mut near)), ErrorKind::ConnectionReset);
    assert_eq!(kind(near.send(b"x")), ErrorKind::NotConnected);
}

#[test]
fn malformed_messages_and_batches_are_refused_one_by_one() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    let peer = plain(b, Some(a));
    let message = |kind: u16, from: NonZeroU32| {
        let header = NetlinkHeader::new(20, kind, NetlinkFlags::empty(), 1, from.get());
        [header.encode().as_slice(), b"ping"].concat()
    };
    let good = message(0x4301, b);
    for (what, bytes) in [
        ("no header", b"odd".to_vec()),
        ("two messages", [good.clone(), good.clone()].concat()),
        ("half a second message", [good.as_slice(), &[0; 8]].concat()),
        ("a cut message", good.get(..16).expect("header").to_vec()),
        ("a control message", message(3, b)),
        ("another port", message(0x4301, a)),
        ("a long message", vec![0; Netlink::MESSAGE_LIMIT + 4]),
    ] {
        assert_eq!(net::send(&peer, &bytes, SendFlags::empty()), Ok(bytes.len()));
        net::send(&peer, &good, SendFlags::empty()).expect("send");
        assert_eq!(kind(read(&mut near)), ErrorKind::InvalidInput, "{what}");
        assert_eq!(read(&mut near), Ok(b"ping".to_vec()), "after {what}");
    }
}

/// The kernel refuses other ports once the socket is connected.
#[test]
fn a_third_port_cannot_reach_the_channel() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    let [c, _] = ports();
    let to = NetlinkAddress::new(a.get(), 0);
    let sent = net::sendto(plain(c, None), b"stranger", SendFlags::empty(), &to);
    assert_eq!(sent, Err(Errno::CONNREFUSED));
    assert_eq!(kind(read(&mut near)), ErrorKind::WouldBlock);
}

/// A full peer refuses without loss, though the socket stays writable.
#[test]
fn a_full_peer_refuses_and_recovers() {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let [mut near, mut far] = pair();
    let mut sent = 0_u32;
    let error = loop {
        match near.send(&sent.to_ne_bytes()) {
            Ok(()) => sent = sent.checked_add(1).expect("a bounded queue"),
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    let mut ready = [PollFd::new(&near, PollFlags::OUT)];
    assert_eq!(poll(&mut ready, Some(&Timespec { tv_sec: 0, tv_nsec: 0 })), Ok(1));
    for at in 0..sent {
        assert_eq!(read(&mut far), Ok(at.to_ne_bytes().to_vec()));
    }
    assert_eq!(kind(read(&mut far)), ErrorKind::WouldBlock);
    near.send(b"again").expect("room");
    assert_eq!(read(&mut far), Ok(b"again".to_vec()));
}

/// Join multicast group 1 (`NETLINK_ADD_MEMBERSHIP`).
#[expect(unsafe_code, reason = "rustix lacks Netlink socket options")]
fn join(channel: &Netlink) {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let group = 1_u32;
    let fd = channel.as_fd().as_raw_fd();
    // SAFETY: the kernel reads four bytes of the live integer.
    let result = unsafe { libc::setsockopt(fd, 270, 1, (&raw const group).cast(), 4) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

/// Multicast passes the kernel's check for connected sockets, whoever sends.
#[test]
#[ignore = "requires root"]
fn multicast_is_refused() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    join(&near);
    let [c, _] = ports();
    let header = NetlinkHeader::new(20, 0x4301, NetlinkFlags::empty(), 1, b.get());
    let good = [header.encode().as_slice(), b"ping"].concat();
    let group = NetlinkAddress::new(0, 1);
    for from in [b, c] {
        let sent = net::sendto(plain(from, None), &good, SendFlags::empty(), &group);
        // The kernel then also looks for its own socket and finds none.
        assert_eq!(sent, Err(Errno::CONNREFUSED));
        assert_eq!(kind(read(&mut near)), ErrorKind::InvalidInput);
        assert_eq!(kind(read(&mut near)), ErrorKind::WouldBlock);
    }
}

/// Another network namespace has ports of its own.
#[test]
#[ignore = "requires root"]
#[expect(unsafe_code, reason = "enters a new network namespace")]
fn ports_end_at_the_network_namespace() {
    let [a, b] = ports();
    let mut near = Netlink::open(a, b).expect("near");
    std::thread::scope(|scope| {
        let run = || {
            // SAFETY: the call takes no pointers and moves only this
            // short-lived thread.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let _same_port = Netlink::open(a, b).expect("a free port here");
            let mut far = Netlink::open(b, a).expect("far");
            far.send(b"inside").expect("send");
            assert_eq!(kind(near.send(b"x")), ErrorKind::ConnectionRefused);
        };
        std::thread::Builder::new().spawn_scoped(scope, run).expect("thread");
    });
    assert_eq!(kind(read(&mut near)), ErrorKind::WouldBlock);
}
