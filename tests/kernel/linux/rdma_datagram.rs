//! RDMA datagrams between sockets of one device. See `rdma.rs` for `CHARON_RDMA`.

use alloc::ffi::CString;
use core::time::Duration;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::*;

const KEY: u32 = 0x0123_4567;

fn fixture(messages: u32) -> (CString, RdmaDatagramConfig) {
    let value = std::env::var("CHARON_RDMA").expect("CHARON_RDMA");
    let (device, index) = value.split_once(',').expect("device,index");
    let config = RdmaDatagramConfig {
        port: 1,
        gid_index: index.parse().expect("index"),
        messages: NonZeroU32::new(messages).expect("nonzero"),
        key: KEY,
    };
    (CString::new(device).expect("name"), config)
}

fn socket(messages: u32) -> RdmaDatagramSocket {
    let (device, config) = fixture(messages);
    RdmaDatagramSocket::open(&device, config).expect("socket")
}

fn ready(socket: &RdmaDatagramSocket, seconds: i64) -> bool {
    let timeout = Timespec { tv_sec: seconds, tv_nsec: 0 };
    poll(&mut [PollFd::new(socket, PollFlags::IN)], Some(&timeout)).expect("poll") > 0
}

/// Call `next` until it gives something.
fn wait_for<T>(mut next: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = next() {
            return found;
        }
        assert!(start.elapsed().as_secs() < 10, "stuck");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn send(from: &mut RdmaDatagramSocket, to: RdmaPeer, value: u8, len: usize) {
    wait_for(|| from.next_message().expect("next").map(drop));
    let mut message = from.next_message().expect("next").expect("free");
    message.bytes_mut().expect("bytes").fill(value);
    message.send(to, len).expect("send");
}

type Taken = (Vec<u8>, Option<RdmaDatagramAddress>);

fn take(socket: &mut RdmaDatagramSocket) -> Option<Taken> {
    let datagram = socket.next_received().expect("receive")?;
    Some((datagram.bytes().to_vec(), datagram.sender()))
}

/// Every length arrives whole with its sender, to which the receiver can answer. The queues
/// wrap many times.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn datagrams_name_a_sender_that_can_be_answered() {
    let (mut a, mut b) = (socket(4), socket(4));
    let to_b = a.add_peer(b.address()).expect("peer");
    let limit = usize_from(a.limit());
    let mut to_a = None;
    for (len, value) in [0, 1, 63, 64, limit].into_iter().cycle().zip(0..200) {
        send(&mut a, to_b, value, len);
        let (bytes, sender) = wait_for(|| take(&mut b));
        assert_eq!((bytes, sender), (vec![value; len], Some(a.address())));
        let to_a = *to_a.get_or_insert_with(|| b.add_peer(sender.expect("sender")).expect("peer"));
        send(&mut b, to_a, value, 5);
        assert_eq!(wait_for(|| take(&mut a)), (vec![value; 5], Some(b.address())));
    }
}

/// An armed socket becomes readable once per arming.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn arming_reports_the_next_datagram() {
    let (mut a, mut b) = (socket(4), socket(4));
    let to_b = a.add_peer(b.address()).expect("peer");
    for value in 0..100 {
        b.arm().expect("arm");
        assert_eq!(take(&mut b), None);
        assert!(!ready(&b, 0));
        send(&mut a, to_b, value, 9);
        assert!(ready(&b, 5));
        assert_eq!(take(&mut b).expect("datagram").0, [value; 9]);
    }
}

/// Datagrams with a wrong key, without a free message or to a socket that is gone are lost.
/// Both sockets go on.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn a_lost_datagram_ends_nothing() {
    let (mut a, mut b) = (socket(16), socket(2));
    let gone = a.add_peer(socket(1).address()).expect("peer");
    let wrong = RdmaDatagramAddress { key: KEY ^ 1, ..b.address() };
    let wrong = a.add_peer(wrong).expect("peer");
    let to_b = a.add_peer(b.address()).expect("peer");
    for value in 0..100 {
        send(&mut a, gone, value, 1);
        send(&mut a, wrong, value, 1);
    }
    for value in 0..5 {
        send(&mut a, to_b, value, 1);
    }
    std::thread::sleep(Duration::from_millis(100));
    // `b` had room for two. Those with the wrong key took none of it.
    assert_eq!(take(&mut b).expect("first").0, [0]);
    assert_eq!(take(&mut b).expect("second").0, [1]);
    assert_eq!(take(&mut b), None);
    send(&mut a, to_b, 9, 1);
    assert_eq!(wait_for(|| take(&mut b)).0, [9]);
}

/// A refused message stays free, and a peer works only for its socket and until it is
/// removed.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn bad_sizes_and_peers_are_refused() {
    let (mut a, mut b) = (socket(1), socket(1));
    let refused = |socket: &mut RdmaDatagramSocket, peer, len| {
        wait_for(|| socket.next_message().expect("next").map(drop));
        let message = socket.next_message().expect("next").expect("free");
        message.send(peer, len).expect_err("refused").kind()
    };
    let first = a.add_peer(b.address()).expect("peer");
    let foreign = b.add_peer(a.address()).expect("peer");
    let long = usize_from(a.limit()).strict_add(1);
    assert_eq!(refused(&mut a, first, long), ErrorKind::InvalidInput);
    assert_eq!(refused(&mut a, foreign, 1), ErrorKind::InvalidInput);
    send(&mut a, first, 1, 1);
    let remove = |socket: &mut RdmaDatagramSocket, peer| {
        wait_for(|| match socket.remove_peer(peer) {
            Err(error) if error.kind() == ErrorKind::Busy => None,
            result => Some(result.map_err(|error| error.kind())),
        })
    };
    assert_eq!(remove(&mut a, foreign), Err(ErrorKind::InvalidInput));
    assert_eq!(remove(&mut a, first), Ok(()));
    assert_eq!(remove(&mut a, first), Err(ErrorKind::InvalidInput));
    assert_eq!(refused(&mut a, first, 1), ErrorKind::InvalidInput);
    // The slot is used again, but not for the old peer.
    let second = a.add_peer(b.address()).expect("peer");
    assert_eq!(refused(&mut a, first, 1), ErrorKind::InvalidInput);
    assert_eq!(wait_for(|| take(&mut b)).0, [1]);
    send(&mut a, second, 2, 1);
    assert_eq!(wait_for(|| take(&mut b)).0, [2]);

    let mut bad = |address| a.add_peer(address).expect_err("address").kind();
    let address = b.address();
    let (queue, key) = (1 << 24, 1 << 31);
    assert_eq!(bad(RdmaDatagramAddress { queue, ..address }), ErrorKind::InvalidInput);
    assert_eq!(bad(RdmaDatagramAddress { key, ..address }), ErrorKind::InvalidInput);
    let (device, config) = fixture(1);
    let messages = NonZeroU32::new((1 << 14) + 1).expect("nonzero");
    for config in [RdmaDatagramConfig { key, ..config }, RdmaDatagramConfig { messages, ..config }]
    {
        let error = RdmaDatagramSocket::open(&device, config).map(drop).expect_err("config");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}
