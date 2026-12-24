//! QUIC over RDMA datagrams. See `tests/kernel/linux/rdma.rs` for the device that
//! `CHARON_RDMA` names. Its MTU must be 2048 bytes or more.

use alloc::ffi::CString;
use core::num::NonZeroU32;
use std::time::Instant;

use super::{Local, LocalMode, PACKET_LIMIT, exchange_between};
use crate::error::{Error, ErrorKind};
use crate::net::{RdmaDatagramConfig, RdmaDatagramSocket};
use crate::quic::RdmaDatagramLink;

fn socket(messages: u32) -> RdmaDatagramSocket {
    let value = std::env::var("CHARON_RDMA").expect("CHARON_RDMA");
    let (device, index) = value.split_once(',').expect("device,index");
    let config = RdmaDatagramConfig {
        port: 1,
        gid_index: index.parse().expect("index"),
        messages: NonZeroU32::new(messages).expect("nonzero"),
        key: 0x0051_5543,
    };
    RdmaDatagramSocket::open(&CString::new(device).expect("name"), config).expect("socket")
}

fn links(messages: u32) -> [RdmaDatagramLink; 2] {
    let (a, b) = (socket(messages), socket(messages));
    let (to_a, to_b) = (a.address(), b.address());
    [(a, to_b), (b, to_a)].map(|(end, peer)| RdmaDatagramLink::new(end, peer).expect("link"))
}

/// `None` for `WouldBlock`.
fn ready<T>(result: Result<T, Error>) -> Option<Result<T, Error>> {
    result.map_or_else(
        |error| (error.kind() != ErrorKind::WouldBlock).then_some(Err(error)),
        |value| Some(Ok(value)),
    )
}

/// Call `next` until it gives something.
fn wait_for<T>(mut next: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = next() {
            return found;
        }
        assert!(start.elapsed().as_secs() < 10, "stuck");
        std::thread::yield_now();
    }
}

fn read(link: &mut RdmaDatagramLink) -> Result<Vec<u8>, ErrorKind> {
    let mut buffer = [0; PACKET_LIMIT];
    wait_for(|| ready(link.recv(&mut buffer).map(<[u8]>::to_vec))).map_err(|error| error.kind())
}

#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index> with an MTU of 2048 or more"]
fn quic_over_rdma_datagrams() {
    let [mut a, mut b] = links(4);
    let pin = |carrier| Local::new(carrier, LocalMode::Record).expect("record");
    exchange_between(("b", "a"), LocalMode::Record, pin, pin, |forward, packet, out| {
        let (tx, rx) = if forward { (&mut a, &mut b) } else { (&mut b, &mut a) };
        wait_for(|| ready(tx.send(packet))).expect("send");
        let got = read(rx).expect("packet");
        out.get_mut(..got.len()).expect("room").copy_from_slice(&got);
        got.len()
    });
}

/// Datagrams of another socket and of a wrong length are refused, and the next one of the
/// peer still arrives.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index> with an MTU of 2048 or more"]
fn rdma_datagrams_of_others_are_refused() {
    let (mut raw, end) = (socket(4), socket(4));
    let own = end.address();
    let to_end = raw.add_peer(own).expect("peer");
    let mut b = RdmaDatagramLink::new(end, raw.address()).expect("link");
    let mut stranger = RdmaDatagramLink::new(socket(4), own).expect("stranger");
    wait_for(|| ready(stranger.send(b"stranger"))).expect("send");
    assert_eq!(read(&mut b), Err(ErrorKind::InvalidInput));
    for len in [0, PACKET_LIMIT + 1, PACKET_LIMIT] {
        let mut message = raw.next_message().expect("next").expect("free");
        message.bytes_mut().expect("bytes").fill(7);
        message.send(to_end, len).expect("send");
        let want =
            if len == PACKET_LIMIT { Ok(vec![7; len]) } else { Err(ErrorKind::InvalidInput) };
        assert_eq!(read(&mut b), want, "{len}");
    }
    let mut short = [0; PACKET_LIMIT - 1];
    assert_eq!(b.recv(&mut short).expect_err("short").kind(), ErrorKind::InvalidInput);
    for packet in [&[][..], &[0; PACKET_LIMIT + 1]] {
        assert_eq!(b.send(packet).expect_err("length").kind(), ErrorKind::InvalidInput);
    }
}
