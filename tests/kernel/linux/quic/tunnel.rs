//! What happens to a tunnel when its interface changes.

use std::process::Command;

use super::{Tunnel, names, open, packet, routes};

fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

fn code<T: core::fmt::Debug>(result: Result<T, crate::error::Error>) -> i32 {
    result.expect_err("failure").os_code()
}

/// Packets that no longer fit, a downed interface and lost packets are outages.
/// A deleted interface is the end.
#[test]
#[ignore = "requires root in a disposable network namespace with CHARON_TUNNEL"]
fn a_tunnel_loses_its_mtu_and_its_interface() {
    let names = names();
    let [_, second] = &names;
    let [v4, _] = routes();
    let [mut a, mut b] = open(&names, v4);
    ip(&format!("link set {second} mtu 1000"));
    a.send(&[1; 1200]).expect("send");
    assert_eq!(packet(&mut b, 300), None);
    a.send(b"small").expect("send");
    assert_eq!(packet(&mut b, 5000), Some(b"small".to_vec()));
    ip(&format!("link set {second} mtu 1500"));
    // An MTU below 1280 took the interface's IPv6 addresses.
    ip(&format!("addr add fd00:135:1::1/64 dev {second} nodad"));
    a.send(&[2; 1200]).expect("send");
    assert_eq!(packet(&mut b, 5000), Some(vec![2; 1200]));
    ip("tuntap add mode tun name chgone0");
    let mut gone = Tunnel::open("chgone0", v4[0]).expect("a persistent interface");
    assert_eq!(code(gone.send(b"down")), libc::EIO);
    ip("link set chgone0 up");
    gone.send(b"up").expect("send");
    ip("link del chgone0");
    assert_eq!(code(gone.send(b"gone")), libc::EBADFD);
    assert_eq!(code(gone.recv(&mut [0; Tunnel::BUFFER_LEN])), libc::EBADFD);
}
