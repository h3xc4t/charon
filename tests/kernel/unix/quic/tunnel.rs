//! QUIC over real tunnel devices. `CHARON_TUNNEL` names two IP interfaces and
//! `CHARON_TAP` an Ethernet one with its hardware address, `tap0=02:…:0b`.
//! The host routes between `10.135.0.0/24` and `fd00:135::/64` on the first and
//! `10.135.1.0/24` and `fd00:135:1::/64` on the second.

use core::net::IpAddr;

use super::ethernet::{Device, cross, kind, next};
use crate::error::{Error, ErrorKind};
use crate::quic::{IpPacket, RawIp, Tunnel};

const TUNNELS: &str = "requires CHARON_TUNNEL=<interface>,<interface>";

fn names() -> [String; 2] {
    let names = std::env::var("CHARON_TUNNEL").expect(TUNNELS);
    let (a, b) = names.split_once(',').expect(TUNNELS);
    [a.to_owned(), b.to_owned()]
}

fn routes() -> [[RawIp; 2]; 2] {
    [("10.135.0.2", "10.135.1.2"), ("fd00:135::2", "fd00:135:1::2")].map(|(a, b)| {
        let [a, b]: [IpAddr; 2] = [a, b].map(|address| address.parse().expect("address"));
        [RawIp::new(a, b).expect("route"), RawIp::new(b, a).expect("route")]
    })
}

fn open(names: &[String; 2], routes: [RawIp; 2]) -> [Tunnel; 2] {
    let [a, b] = routes;
    let mut ends = [Tunnel::open(&names[0], a).expect("a"), Tunnel::open(&names[1], b).expect("b")];
    #[cfg(not(target_os = "linux"))]
    for (name, net) in names.iter().zip(["0", "1"]) {
        let v6 = if net == "0" { "fd00:135:" } else { "fd00:135:1:" };
        ifconfig(&format!("{name} inet 10.135.{net}.1 10.135.{net}.2 netmask 255.255.255.255 up"));
        ifconfig(&format!("{name} inet6 {v6}:1 {v6}:2 prefixlen 128 up"));
    }
    let [a, b] = &mut ends;
    settle(a, b);
    settle(b, a);
    ends
}

/// Configure an open interface. FreeBSD forgets it on close, and others refuse
/// to add an address twice, so `settle` judges the result.
#[cfg(not(target_os = "linux"))]
fn ifconfig(arguments: &str) {
    let mut command = std::process::Command::new("/sbin/ifconfig");
    command.args(arguments.split(' ')).status().expect("ifconfig");
}

/// Wait until packets cross. The first ones after an open can be lost.
fn settle(from: &mut impl Device, to: &mut impl Device) {
    let crossed = (0..50).any(|_| {
        // The interface can still be down.
        from.send(b"probe").is_ok() && packet(to, 200).is_some()
    });
    assert!(crossed, "packets cross");
    while packet(to, 200).is_some() {}
}

/// The next packet, past the host's own traffic.
fn packet(tunnel: &mut impl Device, millis: u64) -> Option<Vec<u8>> {
    loop {
        match next(tunnel, millis)? {
            Ok(packet) => return Some(packet),
            Err(error) => assert_eq!(error.kind(), ErrorKind::InvalidInput),
        }
    }
}

/// Skips the host's own traffic and repeats, so that `cross` sees each packet
/// once. NetBSD shows BPF every frame written to a tap twice.
struct Quiet<D>(D, Vec<u8>);

impl<D: Device> std::os::fd::AsFd for Quiet<D> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl<D: Device> Device for Quiet<D> {
    type Route = D::Route;
    fn route(&self) -> D::Route {
        self.0.route()
    }
    fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.0.send(packet)
    }
    fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let mut got = packet(&mut self.0, 0).ok_or(Error::new(ErrorKind::WouldBlock))?;
        while got == self.1 {
            got = packet(&mut self.0, 0).ok_or(Error::new(ErrorKind::WouldBlock))?;
        }
        self.1.clone_from(&got);
        let out = buffer.get_mut(..got.len()).expect("room");
        out.copy_from_slice(&got);
        Ok(out)
    }
}

#[test]
#[ignore = "requires CHARON_TUNNEL, routes and tunnel privileges"]
fn quic_through_two_tunnels() {
    for routes in routes() {
        let [a, b] = open(&names(), routes);
        cross(&mut Quiet(a, vec![]), &mut Quiet(b, vec![]));
    }
}

#[test]
#[ignore = "requires CHARON_TUNNEL, routes and tunnel privileges"]
fn a_tunnel_delivers_only_its_route() {
    let names = names();
    let [v4, v6] = routes();
    let [mut a, mut b] = open(&names, v4);
    let mut bad = vec!["", "../tun0", "a name of sixteen"];
    if !cfg!(target_os = "linux") {
        bad.extend(["tunnel", "tun", "tun-1", "utun", "utun+1"]);
    }
    for bad in bad {
        Tunnel::open(bad, v4[0]).expect_err("a bad name");
    }
    Tunnel::open(&names[0], v4[0]).expect_err("one user per interface");
    assert_eq!(kind(a.send(&[])), ErrorKind::InvalidInput);
    let mut small = [0; Tunnel::BUFFER_LEN - 1];
    assert_eq!(kind(a.recv(&mut small)), ErrorKind::InvalidInput);
    // Another route to the same interface: `b` gets and refuses it.
    let head = [0_u8, 0, 0, libc::AF_INET6.try_into().expect("family")];
    let head = if cfg!(target_os = "linux") { &[][..] } else { &head };
    let other: IpPacket = v6[0].encode(b"other").expect("packet");
    rustix::io::write(&a, &[head, other.as_bytes()].concat()).expect("inject");
    a.send(b"mine").expect("send");
    let mut refused = 0;
    let got = loop {
        match next(&mut b, 5000).expect("a packet in time") {
            Ok(packet) => break packet,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                refused += 1;
            }
        }
    };
    assert_eq!((got, refused > 0), (b"mine".to_vec(), true));
    b.send(&[8; 1200]).expect("send");
    assert_eq!(packet(&mut a, 5000), Some(vec![8; 1200]));
    drop(a);
    drop(Tunnel::open(&names[0], v4[0]).expect("the last close frees the interface"));
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires CHARON_TAP and tunnel privileges"]
fn quic_between_a_tap_and_its_interface() {
    use super::ethernet::{Bpf, TAG};
    use crate::quic::{EthernetLink, Tap};

    const TAP: &str = "requires CHARON_TAP=<interface>=<address>";
    let tap = std::env::var("CHARON_TAP").expect(TAP);
    let (name, address) = tap.split_once('=').expect(TAP);
    let mut bytes = address.split(':').map(|byte| u8::from_str_radix(byte, 16).expect(TAP));
    let interface = core::array::from_fn(|_| bytes.next().expect(TAP));
    let station = [2, 0, 0, 0, 0x13, 0x60];
    for vlan in [None, Some(TAG)] {
        let link = |local, peer| EthernetLink::new(local, peer, vlan).expect("link");
        let mut near = Quiet(Tap::open(name, link(station, interface)).expect("tap"), vec![]);
        let mut far = Quiet(Bpf::open(name, link(interface, station)).expect("interface"), vec![]);
        #[cfg(not(target_os = "linux"))]
        ifconfig(&format!("{name} up"));
        settle(&mut far, &mut near);
        settle(&mut near, &mut far);
        cross(&mut near, &mut far);
        let (Quiet(mut near, _), Quiet(mut far, _)) = (near, far);
        let mut small = [0; EthernetLink::FRAME_LIMIT];
        assert_eq!(kind(near.recv(&mut small)), ErrorKind::InvalidInput);
        // Longer than any packet's frame, and foreign.
        let frame = link(interface, station).encode(&[1; 1200]).expect("frame");
        let long = [frame.as_bytes(), &[0; 100]].concat();
        rustix::io::write(&far, &long).expect("inject");
        assert_eq!(kind(next(&mut near, 5000).expect("a refusal")), ErrorKind::InvalidInput);
        far.send(b"good").expect("send");
        assert_eq!(packet(&mut near, 5000), Some(b"good".to_vec()));
    }
}

/// Without privileges nothing opens.
#[test]
fn an_unprivileged_process_gets_no_tunnel() {
    let name = if cfg!(target_os = "macos") { "utun135" } else { "tun135" };
    let [[route, _], _] = routes();
    if let Err(error) = Tunnel::open(name, route) {
        let missing = error.os_code() == libc::ENOENT || error.os_code() == libc::ENXIO;
        assert!(error.kind() == ErrorKind::PermissionDenied || missing, "{error:?}");
    }
}

#[cfg(target_os = "linux")]
#[path = "../../linux/quic/tunnel.rs"]
mod linux;
