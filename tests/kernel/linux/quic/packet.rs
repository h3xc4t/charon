//! What happens to a packet socket when its interface does something else.

use std::process::Command;

use super::{Bpf, ErrorKind, EthernetLink, PACKET_LIMIT, TAG, cross, kind, next};
use crate::quic::PacketRings;

pub(super) fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

pub(super) fn code<T: core::fmt::Debug>(result: Result<T, crate::error::Error>) -> i32 {
    result.expect_err("failure").os_code()
}

pub(super) const A: [u8; 6] = [2, 0, 0, 0, 0x13, 0x5a];
pub(super) const B: [u8; 6] = [2, 0, 0, 0, 0x13, 0x5b];

/// A lost carrier is an outage. A lost interface is the end.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn an_interface_goes_down_and_away() {
    ip(
        "link add chdown0 address 02:00:00:00:13:5a type veth peer name chdown1 address 02:00:00:00:13:5b",
    );
    ip("link set chdown0 up");
    ip("link set chdown1 up");
    let link = |local, peer| EthernetLink::new(local, peer, None).expect("link");
    let mut a = Bpf::open("chdown0", link(A, B)).expect("a");
    let mut b = Bpf::open("chdown1", link(B, A)).expect("b");
    a.send(b"one").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"one".to_vec())));
    ip("link set chdown0 down");
    assert_eq!(code(next(&mut a, 5000).expect("an error in time")), libc::ENETDOWN);
    assert_eq!(kind(a.recv(&mut [0; EthernetLink::FRAME_LIMIT])), ErrorKind::WouldBlock);
    assert_eq!(code(a.send(b"two")), libc::ENETDOWN);
    ip("link set chdown0 up");
    a.send(b"three").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"three".to_vec())));
    ip("link del chdown0");
    assert_eq!(code(next(&mut a, 5000).expect("an error in time")), libc::ENETDOWN);
    assert_eq!(code(a.send(b"four")), libc::ENXIO);
}

/// A VLAN interface on the same link takes its frames without the tag.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn a_vlan_interface_meets_a_tagged_link() {
    ip(
        "link add chvlan0 address 02:00:00:00:13:5a type veth peer name chvlan1 address 02:00:00:00:13:5b",
    );
    ip("link add link chvlan1 name chvlan1.5 type vlan id 5");
    for name in ["chvlan0", "chvlan1", "chvlan1.5"] {
        ip(&format!("link set {name} up"));
    }
    let mut a = Bpf::open("chvlan0", EthernetLink::new(A, B, Some(TAG)).expect("link")).expect("a");
    let mut b = Bpf::open("chvlan1.5", EthernetLink::new(B, A, None).expect("link")).expect("b");
    cross(&mut a, &mut b);
    ip("link del chvlan0");
}

/// Make a veth pair whose ends have the addresses [`A`] and [`B`].
pub(super) fn pair(a: &str, b: &str) {
    ip(&format!(
        "link add {a} address 02:00:00:00:13:5a type veth peer name {b} address 02:00:00:00:13:5b"
    ));
    ip(&format!("link set {a} up"));
    ip(&format!("link set {b} up"));
}

/// Rings carry QUIC to each other and to a plain socket, with a tag and without.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn quic_over_packet_rings() {
    pair("chrngq0", "chrngq1");
    for vlan in [None, Some(TAG)] {
        let link = |local, peer| EthernetLink::new(local, peer, vlan).expect("link");
        let mut a = PacketRings::open("chrngq0", link(A, B)).expect("a");
        cross(&mut a, &mut PacketRings::open("chrngq1", link(B, A)).expect("b"));
        cross(&mut a, &mut Bpf::open("chrngq1", link(B, A)).expect("socket"));
    }
    ip("link del chrngq0");
}

/// Frames keep their order while both rings wrap. A reader that falls behind loses
/// frames, not the path. This end's own frames never show up.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn packet_rings_wrap_and_overflow() {
    pair("chrngw0", "chrngw1");
    let link = |local, peer| EthernetLink::new(local, peer, None).expect("link");
    let mut a = PacketRings::open("chrngw0", link(A, B)).expect("a");
    let mut b = PacketRings::open("chrngw1", link(B, A)).expect("b");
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
    ip("link del chrngw0");
}

/// A refused frame takes nothing with it, whether it came from the peer or this end.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn packet_rings_recover_from_refusals() {
    pair("chrngr0", "chrngr1");
    let link = |local, peer| EthernetLink::new(local, peer, None).expect("link");
    let raw = Bpf::open("chrngr0", link(A, B)).expect("raw");
    let mut a = PacketRings::open("chrngr0", link(A, B)).expect("a");
    let mut b = PacketRings::open("chrngr1", link(B, A)).expect("b");
    let good = link(A, B).encode(&[7; 200]).expect("frame").as_bytes().to_vec();
    let mut magic = good.clone();
    magic[14] ^= 1;
    let mut other = good.clone();
    other[5] ^= 1;
    let tagged =
        EthernetLink::new(A, B, Some(TAG)).expect("link").encode(&[7; 200]).expect("frame");
    let long = [&good[..], &[0; 1290]].concat();
    for frame in [&other[..], &magic, tagged.as_bytes(), &long, &good] {
        assert_eq!(rustix::io::write(&raw, frame).expect("inject"), frame.len());
    }
    for _ in 0..3 {
        let refusal = next(&mut b, 5000).expect("a refusal in time");
        assert_eq!(kind(refusal), ErrorKind::InvalidInput);
    }
    assert_eq!(next(&mut b, 5000), Some(Ok(vec![7; 200])));
    assert_eq!(next(&mut b, 100), None);
    assert_eq!(kind(b.recv(&mut [0; EthernetLink::FRAME_LIMIT - 1])), ErrorKind::InvalidInput);
    assert_eq!(kind(a.send(&[])), ErrorKind::InvalidInput);
    assert_eq!(kind(a.send(&[0; PACKET_LIMIT + 1])), ErrorKind::InvalidInput);
    ip("link set chrngr0 mtu 1000");
    // More often than the ring has frames.
    for _ in 0..600 {
        assert_eq!(code(a.send(&[5; PACKET_LIMIT])), libc::EMSGSIZE);
    }
    a.send(b"small").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"small".to_vec())));
    assert_eq!(kind(PacketRings::open("lo", link(A, B))), ErrorKind::Unsupported);
    PacketRings::open("charon-none0", link(A, B)).expect_err("an unknown interface");
    ip("link del chrngr0");
}

/// A frame refused during an outage is not sent after it.
#[test]
#[ignore = "requires root in a disposable network namespace"]
fn packet_rings_outlast_an_outage() {
    pair("chrngd0", "chrngd1");
    let link = |local, peer| EthernetLink::new(local, peer, None).expect("link");
    let mut a = PacketRings::open("chrngd0", link(A, B)).expect("a");
    let mut b = PacketRings::open("chrngd1", link(B, A)).expect("b");
    a.send(b"one").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"one".to_vec())));
    ip("link set chrngd0 down");
    assert_eq!(code(next(&mut a, 5000).expect("an error in time")), libc::ENETDOWN);
    assert_eq!(kind(a.recv(&mut [0; EthernetLink::FRAME_LIMIT])), ErrorKind::WouldBlock);
    assert_eq!(code(a.send(b"two")), libc::ENETDOWN);
    ip("link set chrngd0 up");
    a.send(b"three").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"three".to_vec())));
    ip("link del chrngd0");
    assert_eq!(code(next(&mut a, 5000).expect("an error in time")), libc::ENETDOWN);
    assert_eq!(code(a.send(b"four")), libc::ENXIO);
}
