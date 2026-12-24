//! QUIC over RDMA. See `tests/kernel/linux/rdma.rs` for the device that `CHARON_RDMA` names.

use alloc::ffi::CString;
use core::num::NonZeroU32;
use std::time::Instant;

use super::{Local, LocalMode, PACKET_LIMIT, exchange_between};
use crate::error::{Error, ErrorKind};
use crate::net::{RdmaConfig, RdmaConnection, RdmaEndpoint};
use crate::quic::RdmaLink;

fn connect(messages: [u32; 2], size: usize) -> [RdmaConnection; 2] {
    let value = std::env::var("CHARON_RDMA").expect("CHARON_RDMA");
    let (device, index) = value.split_once(',').expect("device,index");
    let device = CString::new(device).expect("name");
    let nonzero = |value| NonZeroU32::new(value).expect("nonzero");
    let [a, b] = messages.map(|messages| {
        let config = RdmaConfig {
            port: 1,
            gid_index: index.parse().expect("index"),
            messages: nonzero(messages),
            message_size: nonzero(u32::try_from(size).expect("size")),
        };
        RdmaEndpoint::open(&device, config).expect("endpoint")
    });
    let (to_a, to_b) = (a.address(), b.address());
    [a.connect(to_b).expect("a"), b.connect(to_a).expect("b")]
}

fn links(messages: [u32; 2]) -> [RdmaLink; 2] {
    connect(messages, RdmaLink::MESSAGE_SIZE).map(|end| RdmaLink::new(end).expect("link"))
}

/// `None` for `WouldBlock`.
fn ready<T>(result: Result<T, Error>) -> Option<T> {
    match result {
        Err(error) if error.kind() == ErrorKind::WouldBlock => None,
        result => Some(result.expect("link")),
    }
}

#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn quic_over_rdma() {
    let [mut a, mut b] = links([4, 4]);
    let pin = |carrier| Local::new(carrier, LocalMode::Record).expect("record");
    exchange_between(("b", "a"), LocalMode::Record, pin, pin, |forward, packet, out| {
        let (tx, rx) = if forward { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let start = Instant::now();
        let (mut sent, mut buffer, mut other) = (false, [0; PACKET_LIMIT], [0; PACKET_LIMIT]);
        loop {
            assert!(start.elapsed().as_secs() < 10, "stuck, sent: {sent}");
            sent = sent || ready(tx.send(packet)).is_some();
            // Only reports come back.
            assert!(ready(tx.recv(&mut other)).is_none());
            if let Some(got) = ready(rx.recv(&mut buffer)) {
                out.get_mut(..got.len()).expect("room").copy_from_slice(got);
                return got.len();
            }
        }
    });
}

/// Send packets that tell their number until `count` are out or there is no room.
fn send_until(link: &mut RdmaLink, sent: &mut u32, count: u32) {
    while *sent < count {
        let mut packet = [sent.to_le_bytes()[0]; PACKET_LIMIT];
        packet[..4].copy_from_slice(&sent.to_be_bytes());
        if ready(link.send(&packet)).is_none() {
            return;
        }
        *sent = sent.strict_add(1);
    }
}

/// Read every packet that waits. Each must be the next one, whole.
fn read_all(link: &mut RdmaLink, seen: &mut u32) {
    let mut buffer = [0; PACKET_LIMIT];
    while let Some(got) = ready(link.recv(&mut buffer)) {
        let (head, rest) = got.split_first_chunk::<4>().expect("number");
        assert_eq!((got.len(), u32::from_be_bytes(*head)), (PACKET_LIMIT, *seen));
        assert!(rest.iter().all(|byte| *byte == seen.to_le_bytes()[0]), "torn packet");
        *seen = seen.strict_add(1);
    }
}

/// Ends that send as fast as they can, with unequal room, lose nothing and never end the
/// connection. First only one end sends, so the other can only report.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn floods_stay_within_the_peers_room() {
    for (messages, counts) in [([4, 4], [3000, 0]), ([4, 32], [3000, 3000])] {
        let mut ends = links(messages);
        let (mut sent, mut seen) = ([0_u32; 2], [0_u32; 2]);
        let start = Instant::now();
        while seen != [counts[1], counts[0]] {
            assert!(start.elapsed().as_secs() < 60, "stuck at {sent:?} sent, {seen:?} seen");
            for at in 0..2 {
                let end = ends.get_mut(at).expect("end");
                send_until(end, &mut sent[at], counts[at]);
                read_all(end, &mut seen[at]);
            }
        }
    }
}

/// An end whose peer does not read stops one message short of the peer's room. Both ends
/// full at once go on after they read.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn full_ends_recover() {
    let mut ends = links([4, 4]);
    // By sender, as `sent`: each end reads what the other one sent.
    let mut seen = [0; 2];
    for round in 0..50 {
        // One message can wait for the next before it is reported.
        let least = if round == 0 { 3 } else { 2 };
        let start = Instant::now();
        let mut sent = seen;
        while sent.iter().zip(&seen).any(|(sent, seen)| sent - seen < least) {
            assert!(start.elapsed().as_secs() < 10, "stuck at {sent:?} in round {round}");
            for (end, sent) in ends.iter_mut().zip(&mut sent) {
                send_until(end, sent, u32::MAX);
            }
        }
        assert!(sent.iter().zip(&seen).all(|(sent, seen)| sent - seen <= 3), "over the limit");
        while seen != sent {
            assert!(start.elapsed().as_secs() < 10, "{seen:?} arrived in round {round}");
            for (end, seen) in ends.iter_mut().zip(seen.iter_mut().rev()) {
                read_all(end, seen);
            }
        }
        // Take the reports too.
        while !ends.iter().all(RdmaLink::is_idle) {
            assert!(start.elapsed().as_secs() < 10, "no report in round {round}");
            for (end, seen) in ends.iter_mut().zip(seen.iter_mut().rev()) {
                read_all(end, seen);
            }
        }
    }
}

#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn bad_arguments_and_formats_are_refused() {
    for (messages, size) in [([3, 4], 2000), ([4, 3], 2000), ([4, 4], RdmaLink::MESSAGE_SIZE - 1)] {
        for end in connect(messages, size) {
            assert_eq!(RdmaLink::new(end).expect_err("limits").0.kind(), ErrorKind::InvalidInput);
        }
    }
    let kind = |result: Result<&[u8], Error>| result.expect_err("refused").kind();
    let mut buffer = [0; PACKET_LIMIT];
    let [mut a, _b] = links([4, 4]);
    for packet in [&[][..], &[0; PACKET_LIMIT + 1]] {
        assert_eq!(a.send(packet).expect_err("length").kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(kind(a.recv(&mut buffer[1..])), ErrorKind::InvalidInput);
    // Too short, too long, and a report of a message that was never sent.
    for bytes in [&[0; 3][..], &[0; RdmaLink::MESSAGE_SIZE + 1], &[0, 0, 0, 1, 9]] {
        let [raw, end] = connect([4, 4], 2000);
        let (mut raw, mut link) = (raw, RdmaLink::new(end).expect("link"));
        let mut message = raw.next_message().expect("next").expect("free");
        message.bytes_mut().expect("bytes")[..bytes.len()].copy_from_slice(bytes);
        message.send(bytes.len()).expect("send");
        let start = Instant::now();
        let refused = loop {
            assert!(start.elapsed().as_secs() < 10, "nothing arrived");
            let kind = kind(link.recv(&mut buffer));
            if kind != ErrorKind::WouldBlock {
                break kind;
            }
        };
        assert_eq!(refused, ErrorKind::InvalidData);
    }
}
