//! QUIC over `AF_XDP` queues.

use core::num::NonZeroU16;

use super::packet::{A, B, code, ip};
use super::{Bpf, ErrorKind, EthernetLink, PACKET_LIMIT, TAG, cross, kind, next};
use crate::net::XdpMode;
use crate::quic::Xdp;

fn link(local: [u8; 6], peer: [u8; 6], vlan: Option<NonZeroU16>) -> EthernetLink {
    EthernetLink::new(local, peer, vlan).expect("link")
}

fn open(name: &str, link: EthernetLink) -> Xdp {
    Xdp::open(name, 0, XdpMode::Copy, link).expect("queue")
}

/// Make a pair on which the kernel sends nothing of its own. A queue has no filter, so
/// IPv6 neighbour discovery would come between the test's frames.
fn pair(a: &str, b: &str) {
    std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").expect("no IPv6");
    super::packet::pair(a, b);
}

/// Queues carry QUIC to each other and to a plain socket, with a tag and without.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn quic_over_xdp_queues() {
    pair("chxdpq0", "chxdpq1");
    for vlan in [None, Some(TAG)] {
        let mut a = open("chxdpq0", link(A, B, vlan));
        cross(&mut a, &mut open("chxdpq1", link(B, A, vlan)));
        cross(&mut a, &mut Bpf::open("chxdpq1", link(B, A, vlan)).expect("socket"));
    }
    ip("link del chxdpq0");
}

/// Frames keep their order while the rings wrap, and a reader that falls behind loses
/// frames, not the path.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn xdp_queues_wrap_and_overflow() {
    pair("chxdpw0", "chxdpw1");
    let mut a = open("chxdpw0", link(A, B, None));
    let mut b = open("chxdpw1", link(B, A, None));
    let packet = |at: u32| {
        let mut packet = vec![0; PACKET_LIMIT];
        packet[..4].copy_from_slice(&at.to_be_bytes());
        packet
    };
    for round in 0..200 {
        for at in 0..32 {
            a.send(&packet(round * 32 + at)).expect("send");
        }
        for at in 0..32 {
            assert_eq!(next(&mut b, 5000), Some(Ok(packet(round * 32 + at))));
        }
    }
    let sent = (0..4096).filter(|&at| a.send(&packet(at)).is_ok()).count();
    let (mut got, mut last) = (0, None);
    while let Some(packet) = next(&mut b, 200) {
        let packet = packet.expect("a whole packet");
        let at = packet.first_chunk().copied().map(u32::from_be_bytes);
        assert!(at > last, "in order, once");
        last = at;
        got += 1;
    }
    assert!((1..sent).contains(&got), "{got} of {sent}");
    assert_eq!(next(&mut a, 100), None);
    cross(&mut a, &mut b);
    ip("link del chxdpw0");
}

/// A refused frame takes nothing with it, whether it came from the peer or this end.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn xdp_queues_recover_from_refusals() {
    pair("chxdpr0", "chxdpr1");
    let raw = Bpf::open("chxdpr0", link(A, B, None)).expect("raw");
    let mut b = open("chxdpr1", link(B, A, None));
    let good = link(A, B, None).encode(&[7; 200]).expect("frame").as_bytes().to_vec();
    let mut magic = good.clone();
    magic[14] ^= 1;
    let mut other = good.clone();
    other[5] ^= 1;
    let tagged = link(A, B, Some(TAG)).encode(&[7; 200]).expect("frame");
    let long = [&good[..], &[0; 1290]].concat();
    for frame in [&other[..], &magic, tagged.as_bytes(), &long, &good] {
        assert_eq!(rustix::io::write(&raw, frame).expect("inject"), frame.len());
    }
    // No filter runs before the queue, so the other station's frame comes too.
    for _ in 0..4 {
        assert_eq!(kind(next(&mut b, 5000).expect("a frame in time")), ErrorKind::InvalidInput);
    }
    assert_eq!(next(&mut b, 5000), Some(Ok(vec![7; 200])));
    assert_eq!(kind(b.recv(&mut [0; EthernetLink::FRAME_LIMIT - 1])), ErrorKind::InvalidInput);
    assert_eq!(kind(b.send(&[])), ErrorKind::InvalidInput);
    assert_eq!(kind(b.send(&[0; PACKET_LIMIT + 1])), ErrorKind::InvalidInput);
    let taken = Xdp::open("chxdpr1", 0, XdpMode::Copy, link(B, A, None));
    assert_eq!(code(taken), libc::EBUSY);
    let loopback = Xdp::open("lo", 0, XdpMode::Copy, link(A, B, None));
    assert_eq!(kind(loopback), ErrorKind::Unsupported);
    ip("link del chxdpr0");
}

/// A tag that an interface keeps outside the frame does not reach the queue.
#[test]
#[ignore = "requires root and ethtool in a disposable network namespace"]
fn an_offloaded_tag_is_hidden_from_xdp_queues() {
    pair("chxdpv0", "chxdpv1");
    ip("link add link chxdpv1 name chxdpv1.5 type vlan id 5");
    ip("link set chxdpv1.5 up");
    let mut a = open("chxdpv0", link(A, B, Some(TAG)));
    let mut b = Bpf::open("chxdpv1.5", link(B, A, None)).expect("socket");
    b.send(b"hidden").expect("send");
    assert_eq!(kind(next(&mut a, 5000).expect("a frame in time")), ErrorKind::InvalidInput);
    let status = std::process::Command::new("ethtool")
        .args(["-K", "chxdpv1", "tx-vlan-hw-insert", "off"])
        .status();
    assert!(status.expect("ethtool").success());
    b.send(b"seen").expect("send");
    assert_eq!(next(&mut a, 5000), Some(Ok(b"seen".to_vec())));
    ip("link del chxdpv0");
}

/// Packets refused during an outage leave at most one behind. A lost interface is the
/// end.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn xdp_queues_outlast_an_outage() {
    pair("chxdpd0", "chxdpd1");
    let mut a = open("chxdpd0", link(A, B, None));
    let mut b = Bpf::open("chxdpd1", link(B, A, None)).expect("b");
    a.send(b"one").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"one".to_vec())));
    ip("link set chxdpd0 down");
    // More often than the ring has frames.
    for _ in 0..600 {
        assert_eq!(code(a.send(b"two")), libc::ENETDOWN);
    }
    ip("link set chxdpd0 up");
    a.send(b"three").expect("send");
    let mut seen = Vec::new();
    while seen.last().is_none_or(|last| last != b"three") {
        match next(&mut b, 5000).expect("a packet in time") {
            Ok(packet) => seen.push(packet),
            // The other end of the link reports the outage once.
            Err(error) => assert_eq!(error.os_code(), libc::ENETDOWN),
        }
    }
    assert!(seen.len() <= 2, "{seen:?}");
    ip("link del chxdpd0");
    let end = loop {
        match next(&mut a, 5000).expect("an error in time") {
            Err(error) if error.kind() != ErrorKind::InvalidInput => break error,
            _ => {}
        }
    };
    assert!([libc::ENETDOWN, libc::ENXIO].contains(&end.os_code()), "{end:?}");
    assert_eq!(code(a.send(b"four")), libc::ENXIO);
}
