//! QUIC over the ports of a VALE switch.

use alloc::ffi::CString;

use super::{ErrorKind, EthernetLink, cross, kind, next};
use crate::buf::netmap::Port;
use crate::quic::Netmap;

fn ports(name: &str) -> [CString; 2] {
    ["a", "b"].map(|end| {
        CString::new(format!("vale{name}{}:{end}", std::process::id())).expect("port name")
    })
}

fn links(vlan: Option<core::num::NonZeroU16>) -> [EthernetLink; 2] {
    let (a, b) = ([2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]);
    [(a, b), (b, a)].map(|(from, to)| EthernetLink::new(from, to, vlan).expect("link"))
}

fn pair(name: &str, vlan: Option<core::num::NonZeroU16>) -> [Netmap; 2] {
    let ([a, b], [near, far]) = (ports(name), links(vlan));
    [Netmap::open(&a, near).expect("a"), Netmap::open(&b, far).expect("b")]
}

#[test]
#[ignore = "requires /dev/netmap permission and VALE"]
fn quic_over_netmap() {
    for vlan in [None, Some(super::TAG)] {
        let [mut a, mut b] = pair("q", vlan);
        cross(&mut a, &mut b);
    }
}

/// The switch floods frames to stations it does not know.
#[test]
#[ignore = "requires /dev/netmap permission and VALE"]
fn netmap_refuses_other_frames() {
    let [mut a, mut b] = pair("r", None);
    let [name, _] = ports("r");
    assert!(Netmap::open(&name, links(None)[0]).is_err(), "one user per port");
    let third = CString::new(name.to_str().expect("name").replace(":a", ":c")).expect("name");
    let mut other = Netmap::open(&third, links(Some(super::TAG))[0]).expect("third port");
    other.send(b"tagged").expect("send");
    for end in [&mut a, &mut b] {
        assert_eq!(kind(next(end, 5000).expect("a refusal")), ErrorKind::InvalidInput);
    }
    a.send(b"good").expect("send");
    assert_eq!(next(&mut b, 5000), Some(Ok(b"good".to_vec())));
    assert_eq!(next(&mut a, 100), None);
    assert_eq!(kind(a.send(&[])), ErrorKind::InvalidInput);
    drop(a);
    Netmap::open(&name, links(None)[0]).expect("the port is free");
}

/// A receiver that stops reading costs frames, not the path.
#[test]
#[ignore = "requires /dev/netmap permission and VALE"]
fn a_full_receive_ring_recovers() {
    let [mut a, mut b] = pair("f", None);
    let mut sent = 0;
    for _ in 0..8192 {
        match a.send(&[3; 1200]) {
            Ok(()) => sent += 1,
            Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
        }
    }
    let mut got = 0;
    while let Some(packet) = next(&mut b, 100) {
        assert_eq!(packet, Ok(vec![3; 1200]));
        got += 1;
    }
    assert!((1..sent).contains(&got), "{got} of {sent}");
    cross(&mut a, &mut b);
}

/// A transmit ring takes frames until its slots run out, and more after a sync.
#[test]
#[ignore = "requires /dev/netmap permission and VALE"]
fn a_transmit_ring_wraps() {
    let [name, _] = ports("t");
    let port = Port::register(&name, 0).expect("port");
    let (mut transmit, receive) = port.rings().expect("rings");
    assert!(!receive.is_empty());
    let ring = transmit.first_mut().expect("ring");
    assert!(ring.put(&port, &vec![0; ring.buffer_size() + 1]).is_err());
    let mut fill = || {
        let mut count = 0_u32;
        while ring.put(&port, &[0xff; 60]).expect("put") {
            count = count.strict_add(1);
        }
        count
    };
    let first = fill();
    assert!(first > 1);
    for _ in 0..3 {
        port.sync_transmit().expect("sync");
        assert_eq!(fill(), first);
    }
}
