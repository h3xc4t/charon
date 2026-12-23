//! What happens to a packet socket when its interface does something else.

use std::process::Command;

use super::{Bpf, ErrorKind, EthernetLink, kind, next};

fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

fn code<T: core::fmt::Debug>(result: Result<T, crate::error::Error>) -> i32 {
    result.expect_err("failure").os_code()
}

const A: [u8; 6] = [2, 0, 0, 0, 0x13, 0x5a];
const B: [u8; 6] = [2, 0, 0, 0, 0x13, 0x5b];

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
    let mut a =
        Bpf::open("chvlan0", EthernetLink::new(A, B, Some(super::TAG)).expect("link")).expect("a");
    let mut b = Bpf::open("chvlan1.5", EthernetLink::new(B, A, None).expect("link")).expect("b");
    super::cross(&mut a, &mut b);
    ip("link del chvlan0");
}
