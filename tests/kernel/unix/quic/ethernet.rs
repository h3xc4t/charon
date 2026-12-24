//! QUIC over real packet devices. `CHARON_ETHERNET` names two interfaces on
//! one link and their hardware addresses:
//! `veth0=02:00:00:00:00:0a,veth1=02:00:00:00:00:0b`.

use core::num::NonZeroU16;
use std::os::fd::AsFd;

use rustix::event::{PollFd, PollFlags, poll};

use super::{LocalMode, PACKET_LIMIT, exchange_between};
use crate::error::{Error, ErrorKind};
#[cfg(not(target_os = "linux"))]
pub(super) use crate::quic::Bpf;
#[cfg(target_os = "linux")]
pub(super) use crate::quic::PacketSocket as Bpf;
use crate::quic::{EthernetLink, Local};

const PAIR: &str = "requires CHARON_ETHERNET=<interface>=<address>,<interface>=<address>";
pub(super) const TAG: NonZeroU16 = NonZeroU16::new(5).expect("VLAN");

/// A device for one route.
pub(super) trait Device: AsFd {
    type Route: Clone + Eq + core::fmt::Debug;
    fn route(&self) -> Self::Route;
    fn send(&mut self, packet: &[u8]) -> Result<(), Error>;
    fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error>;
}

macro_rules! device {
    ($name:ty, $route:ty, $get:ident) => {
        impl Device for $name {
            type Route = $route;
            fn route(&self) -> $route {
                self.$get()
            }
            fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
                self.send(packet)
            }
            fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
                self.recv(buffer)
            }
        }
    };
}
device!(Bpf, EthernetLink, link);
#[cfg(target_os = "linux")]
device!(crate::quic::PacketRings, EthernetLink, link);
#[cfg(target_os = "linux")]
device!(crate::quic::Xdp, EthernetLink, link);
#[cfg(target_os = "macos")]
device!(crate::quic::Ndrv, EthernetLink, link);
#[cfg(target_os = "freebsd")]
device!(crate::quic::Netmap, EthernetLink, link);
#[cfg(not(target_os = "macos"))]
device!(crate::quic::Tap, EthernetLink, link);
device!(crate::quic::Tunnel, crate::quic::RawIp, route);

fn stations() -> [(String, [u8; 6]); 2] {
    let pair = std::env::var("CHARON_ETHERNET").expect(PAIR);
    let mut ends = pair.split(',').map(|end| {
        let (name, address) = end.split_once('=').expect(PAIR);
        let mut bytes = address.split(':').map(|byte| u8::from_str_radix(byte, 16).expect(PAIR));
        (name.to_owned(), core::array::from_fn(|_| bytes.next().expect(PAIR)))
    });
    [ends.next().expect(PAIR), ends.next().expect(PAIR)]
}

/// The two ends' interfaces and links.
fn ends(vlan: Option<NonZeroU16>) -> [(String, EthernetLink); 2] {
    let [(a, from), (b, to)] = stations();
    let link = |local, peer| EthernetLink::new(local, peer, vlan).expect("link");
    [(a, link(from, to)), (b, link(to, from))]
}

fn devices(vlan: Option<NonZeroU16>) -> [Bpf; 2] {
    ends(vlan).map(|(name, link)| Bpf::open(&name, link).expect("device"))
}

pub(super) fn kind<T: core::fmt::Debug>(result: Result<T, Error>) -> ErrorKind {
    result.expect_err("refusal").kind()
}

/// Whether `device` can be read within `millis`.
fn readable(device: &impl AsFd, millis: u64) -> bool {
    let wait = core::time::Duration::from_millis(millis).try_into().expect("time");
    poll(&mut [PollFd::new(device, PollFlags::IN)], Some(&wait)).expect("poll") != 0
}

/// The next packet or refusal, or `None` once the device stays quiet.
pub(super) fn next(device: &mut impl Device, millis: u64) -> Option<Result<Vec<u8>, Error>> {
    let mut buffer = [0; 2048];
    loop {
        match device.recv(&mut buffer) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if !readable(device, millis) {
                    return None;
                }
            }
            result => return Some(result.map(<[u8]>::to_vec)),
        }
    }
}

pub(super) fn cross<R: Clone + Eq + core::fmt::Debug>(
    a: &mut impl Device<Route = R>,
    b: &mut impl Device<Route = R>,
) {
    let pin = |carrier| Local::new(carrier, LocalMode::Record).expect("record");
    let links = (a.route(), b.route());
    exchange_between(links, LocalMode::Record, pin, pin, |forward, packet, out| {
        let got = if forward {
            a.send(packet).expect("send");
            next(b, 5000)
        } else {
            b.send(packet).expect("send");
            next(a, 5000)
        };
        let got = got.expect("a packet in time").expect("receive");
        out.get_mut(..got.len()).expect("room").copy_from_slice(&got);
        got.len()
    });
}

#[test]
#[ignore = "requires CHARON_ETHERNET and packet device privileges"]
fn quic_over_a_packet_device() {
    for vlan in [None, Some(TAG)] {
        let [mut a, mut b] = devices(vlan);
        cross(&mut a, &mut b);
    }
}

/// Only whole frames from the peer to this end are delivered, whatever else
/// is on the link.
#[test]
#[ignore = "requires CHARON_ETHERNET and packet device privileges"]
fn other_frames_are_not_packets() {
    let packet = &[7; 200][..];
    for (vlan, other) in [(None, Some(TAG)), (Some(TAG), None), (Some(TAG), NonZeroU16::new(6))] {
        let [mut a, mut b] = devices(vlan);
        let [(_, link), _] = ends(vlan);
        let good = link.encode(packet).expect("frame").as_bytes().to_vec();
        let inject = |frame: &[u8]| {
            assert_eq!(rustix::io::write(a.as_fd(), frame).expect("inject"), frame.len());
        };
        // Not for this end, not from the peer, another protocol.
        for at in [5, 11, good.len() - packet.len() - 5] {
            let mut bad = good.clone();
            *bad.get_mut(at).expect("byte") ^= 1;
            inject(&bad);
        }
        // The filter keeps these, and `recv` refuses them.
        let [(_, wrong), _] = ends(other);
        let length = good.len() - packet.len() - 1;
        let mut longer = good.clone();
        *longer.get_mut(length).expect("length") += 1;
        let mut empty = good.clone();
        *empty.get_mut(length).expect("length") = 0;
        let mut magic = good.clone();
        *magic.get_mut(length - 3).expect("magic") ^= 1;
        let trailing = [&good[..], &[0]].concat();
        let huge = [&good[..], &[0; 1200]].concat();
        let vlan_frame = wrong.encode(packet).expect("frame");
        for bad in [&longer, &empty, &magic, &trailing, &huge, vlan_frame.as_bytes()] {
            inject(bad);
        }
        inject(&good);
        for _ in 0..6 {
            let refusal = next(&mut b, 5000).expect("a refusal in time");
            assert_eq!(kind(refusal), ErrorKind::InvalidInput);
        }
        assert_eq!(next(&mut b, 5000), Some(Ok(packet.to_vec())));
        assert_eq!(next(&mut b, 100), None);
        // Neither end sees what it sent.
        assert_eq!(next(&mut a, 100), None);
        b.send(b"back").expect("send");
        assert_eq!(next(&mut a, 5000), Some(Ok(b"back".to_vec())));
        assert_eq!(next(&mut b, 100), None);
    }
}

#[test]
#[ignore = "requires CHARON_ETHERNET and packet device privileges"]
fn bad_arguments_change_nothing() {
    let [(name, link), _] = ends(None);
    let [mut a, mut b] = devices(None);
    assert_eq!(kind(a.send(&[])), ErrorKind::InvalidInput);
    assert_eq!(kind(a.send(&[0; PACKET_LIMIT + 1])), ErrorKind::InvalidInput);
    a.send(&[5; PACKET_LIMIT]).expect("the largest packet");
    assert!(readable(&b, 5000));
    let mut small = [0; EthernetLink::FRAME_LIMIT - 1];
    assert_eq!(kind(Bpf::recv(&mut b, &mut small)), ErrorKind::InvalidInput);
    assert_eq!(next(&mut b, 0), Some(Ok(vec![5; PACKET_LIMIT])));
    Bpf::open("charon-none0", link).expect_err("an unknown interface");
    for bad in ["", "a name of sixteen", "nul\0"] {
        Bpf::open(bad, link).expect_err("a bad name");
    }
    let loopback = if cfg!(target_os = "linux") { "lo" } else { "lo0" };
    assert_eq!(kind(Bpf::open(loopback, link)), ErrorKind::Unsupported);
    // More devices than macOS has.
    for _ in 0..300 {
        drop(Bpf::open(&name, link).expect("device"));
    }
}

/// A reader that falls behind loses frames, not the path.
#[test]
#[ignore = "requires CHARON_ETHERNET and packet device privileges"]
fn a_full_queue_drops_frames() {
    let [mut a, mut b] = devices(None);
    let mut sent = 0_u32;
    for at in 0..4096_u32 {
        let mut packet = [0; PACKET_LIMIT];
        *packet.first_chunk_mut().expect("number") = at.to_be_bytes();
        // The interface's own queue can fill first.
        sent += u32::from(a.send(&packet).is_ok());
    }
    let mut last = None;
    let mut got = 0;
    while let Some(packet) = next(&mut b, 200) {
        let packet = packet.expect("a whole packet");
        assert_eq!(packet.len(), PACKET_LIMIT);
        let at = packet.first_chunk().copied().map(u32::from_be_bytes);
        assert!(at > last, "in order, once");
        last = at;
        got += 1;
    }
    assert!((1..sent).contains(&got), "{got} of {sent}");
    cross(&mut a, &mut b);
}

/// Without privileges nothing opens. With them, loopback has no Ethernet.
#[test]
fn an_unprivileged_process_gets_no_device() {
    let link = EthernetLink::new([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], None).expect("link");
    let loopback = if cfg!(target_os = "linux") { "lo" } else { "lo0" };
    let refusal = Bpf::open(loopback, link).expect_err("no device");
    if refusal.kind() == ErrorKind::PermissionDenied {
        #[cfg(target_os = "macos")]
        assert_eq!(kind(crate::quic::Ndrv::open("lo0", link)), ErrorKind::PermissionDenied);
        #[cfg(target_os = "freebsd")]
        assert_eq!(kind(crate::quic::Netmap::open(c"vale0:1", link)), ErrorKind::PermissionDenied);
    }
}

#[cfg(target_os = "macos")]
mod ndrv {
    use super::*;
    use crate::quic::Ndrv;

    #[test]
    #[ignore = "requires CHARON_ETHERNET and root"]
    fn quic_over_ndrv() {
        let [(a, near), (b, far)] = ends(None);
        let open = |name: &str, link| Ndrv::open(name, link).expect("socket");
        let [mut a, mut b] = [open(&a, near), open(&b, far)];
        cross(&mut a, &mut b);
        // Both devices speak one format.
        drop(b);
        let [_, (name, far)] = ends(None);
        cross(&mut a, &mut Bpf::open(&name, far).expect("device"));
    }

    #[test]
    #[ignore = "requires CHARON_ETHERNET and root"]
    fn ndrv_refuses_other_frames() {
        let [(a, near), (b, far)] = ends(None);
        let mut socket = Ndrv::open(&b, far).expect("socket");
        Ndrv::open(&b, far).expect_err("one socket per interface");
        let [_, (_, tagged)] = ends(Some(TAG));
        assert_eq!(kind(Ndrv::open(&b, tagged)), ErrorKind::InvalidInput);
        let mut injector = Bpf::open(&a, near).expect("injector");
        let good = near.encode(&[7; 1200]).expect("frame").as_bytes().to_vec();
        let mut magic = good.clone();
        magic[14] ^= 1;
        let long = [&good[..], &[0; 200]].concat();
        for bad in [&magic, &long] {
            rustix::io::write(injector.as_fd(), bad).expect("inject");
            let refusal = next(&mut socket, 5000).expect("a refusal in time");
            assert_eq!(kind(refusal), ErrorKind::InvalidInput);
        }
        injector.send(b"good").expect("send");
        assert_eq!(next(&mut socket, 5000), Some(Ok(b"good".to_vec())));
        drop(socket);
        Ndrv::open(&b, far).expect("the last close frees the interface");
    }
}

#[cfg(target_os = "linux")]
#[path = "../../linux/quic/packet.rs"]
mod packet;
#[cfg(target_os = "linux")]
#[path = "../../linux/quic/xdp.rs"]
mod xdp;

#[cfg(target_os = "freebsd")]
#[path = "../../freebsd/quic/netmap.rs"]
mod netmap;
