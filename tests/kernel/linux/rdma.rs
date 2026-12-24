//! RDMA messages between two queue pairs of one device. A software device
//! (`rdma_rxe`) will do: `rdma link add chrxe0 type rxe netdev <interface>`.
//! `CHARON_RDMA=chrxe0,1` names the device and the index of one of its addresses.

use alloc::ffi::CString;
use core::time::Duration;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::*;

fn fixture(messages: u32, message_size: u32) -> (CString, RdmaConfig) {
    let value = std::env::var("CHARON_RDMA").expect("CHARON_RDMA");
    let (device, index) = value.split_once(',').expect("device,index");
    let nonzero = |value| NonZeroU32::new(value).expect("nonzero");
    let config = RdmaConfig {
        port: 1,
        gid_index: index.parse().expect("index"),
        messages: nonzero(messages),
        message_size: nonzero(message_size),
    };
    (CString::new(device).expect("name"), config)
}

fn endpoint(messages: u32, message_size: u32) -> RdmaEndpoint {
    let (device, config) = fixture(messages, message_size);
    RdmaEndpoint::open(&device, config).expect("endpoint")
}

fn join(a: RdmaEndpoint, b: RdmaEndpoint) -> (RdmaConnection, RdmaConnection) {
    let (to_a, to_b) = (a.address(), b.address());
    (a.connect(to_b).expect("a"), b.connect(to_a).expect("b"))
}

fn ready(connection: &RdmaConnection, seconds: i64) -> bool {
    let timeout = Timespec { tv_sec: seconds, tv_nsec: 0 };
    poll(&mut [PollFd::new(connection, PollFlags::IN)], Some(&timeout)).expect("poll") > 0
}

fn send(connection: &mut RdmaConnection, tag: u32, len: usize) -> Result<bool, Error> {
    let Some(mut message) = connection.next_message()? else { return Ok(false) };
    let bytes = message.bytes_mut().expect("bytes").get_mut(..len).expect("room");
    bytes.fill(tag.to_le_bytes()[0]);
    bytes.get_mut(..4).expect("tag").copy_from_slice(&tag.to_be_bytes());
    message.send(len).map(|()| true)
}

fn check(message: &RdmaReceived<'_>, tag: u32, len: usize) {
    let (head, rest) = message.bytes().split_first_chunk::<4>().expect("tag");
    assert_eq!((u32::from_be_bytes(*head), message.bytes().len()), (tag, len));
    assert!(rest.iter().all(|byte| *byte == tag.to_le_bytes()[0]), "torn message");
}

/// Wait for the error that ends the connection. It must come again from every call.
fn end(connection: &mut RdmaConnection, tag: u32) -> ErrorKind {
    let start = Instant::now();
    let error = loop {
        assert!(start.elapsed().as_secs() < 30, "no failure");
        if let Err(error) = send(connection, tag, 4) {
            break error;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(connection.next_message().map(drop).expect_err("over").kind(), error.kind());
    assert_eq!(connection.next_received().map(drop).expect_err("over").kind(), error.kind());
    assert_eq!(connection.arm().expect_err("over").kind(), error.kind());
    error.kind()
}

/// Messages cross both ways at once, each once, whole and in order, while the
/// queues wrap many times.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn messages_cross_in_order_both_ways() {
    const COUNT: u32 = 2000;
    const LEN: usize = 5000;
    let (mut a, mut b) = join(endpoint(16, 8192), endpoint(16, 8192));
    let (mut sent, mut seen) = ([0; 2], [0; 2]);
    let start = Instant::now();
    while seen != [COUNT; 2] {
        assert!(start.elapsed().as_secs() < 60, "stuck at {sent:?} sent, {seen:?} seen");
        for (side, end) in [&mut a, &mut b].into_iter().enumerate() {
            let peer = 1 - side;
            // Stay below what the peer offers.
            while sent[side] < COUNT
                && sent[side] - seen[peer] < 8
                && send(end, sent[side], LEN).expect("send")
            {
                sent[side] += 1;
            }
            while let Some(message) = end.next_received().expect("receive") {
                check(&message, seen[side], LEN);
                seen[side] += 1;
            }
        }
    }
}

/// An armed connection becomes readable once per arming.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn arming_reports_the_next_message() {
    let (mut a, mut b) = join(endpoint(4, 64), endpoint(4, 64));
    for tag in 0..100 {
        b.arm().expect("arm");
        assert!(b.next_received().expect("receive").is_none());
        assert!(!ready(&b, 0));
        assert!(send(&mut a, tag, 64).expect("send"));
        assert!(ready(&b, 5));
        check(&b.next_received().expect("receive").expect("message"), tag, 64);
    }
}

/// The shorter limit holds, and a refused message stays free.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn the_shorter_limit_holds() {
    let (mut a, mut b) = join(endpoint(1, 8192), endpoint(1, 100));
    assert_eq!((a.limit(), b.limit()), (100, 100));
    for len in [101, usize::MAX] {
        let error = a.next_message().expect("next").expect("free").send(len).expect_err("length");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    drop(a.next_message().expect("next").expect("free"));
    b.arm().expect("arm");
    assert!(send(&mut a, 3, 100).expect("send"));
    assert!(ready(&b, 5));
    check(&b.next_received().expect("receive").expect("message"), 3, 100);
}

/// A peer that offers no message, and one that is gone, end the connection with
/// different errors.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn a_lost_peer_ends_the_connection() {
    let (mut a, b) = join(endpoint(4, 64), endpoint(1, 64));
    assert_eq!(end(&mut a, 1), ErrorKind::Busy);
    drop(b);
    let (mut a, b) = join(endpoint(4, 64), endpoint(4, 64));
    drop(b);
    assert_eq!(end(&mut a, 1), ErrorKind::TimedOut);
}

#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn bad_configurations_and_addresses_are_refused() {
    let (device, config) = fixture(4, 64);
    let kind = |device, config| RdmaEndpoint::open(device, config).map(drop).map_err(|e| e.kind());
    assert_eq!(kind(c"no such device", config), Err(ErrorKind::NotFound));
    assert!(kind(&device, RdmaConfig { port: 9, ..config }).is_err());
    let messages = NonZeroU32::new((1 << 14) + 1).expect("nonzero");
    let result = kind(&device, RdmaConfig { messages, ..config });
    assert_eq!(result, Err(ErrorKind::InvalidInput));
    let mut a = endpoint(4, 64);
    let good = endpoint(4, 64);
    let peer = good.address();
    for bad in [
        RdmaAddress { queue: 1 << 24, ..peer },
        RdmaAddress { sequence: 1 << 24, ..peer },
        RdmaAddress { mtu: 0, ..peer },
        RdmaAddress { mtu: 6, ..peer },
        RdmaAddress { message_size: 0, ..peer },
        RdmaAddress { messages: 0, ..peer },
    ] {
        let (error, same) = a.connect(bad).expect_err("address");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        a = same;
    }
    a.connect(peer).expect("still usable");
}

/// Call `next` until it gives something.
fn wait_for<T>(mut next: impl FnMut() -> Result<Option<T>, Error>) -> Result<T, Error> {
    let start = Instant::now();
    loop {
        if let Some(found) = next()? {
            return Ok(found);
        }
        assert!(start.elapsed().as_secs() < 30, "stuck");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Two connected ends, the second with a window of 256 bytes.
fn with_window(access: RdmaAccess) -> (RdmaConnection, RdmaConnection, RdmaWindow) {
    let (a, mut b) = (endpoint(4, 64), endpoint(4, 64));
    let len = NonZeroU32::new(256).expect("nonzero");
    let window = b.share(len, access).expect("share");
    assert_eq!(b.share(len, access).expect_err("second window").kind(), ErrorKind::InvalidInput);
    let (a, b) = join(a, b);
    (a, b, window)
}

/// Write `len` bytes of `value` to the peer's memory.
fn put(
    a: &mut RdmaConnection,
    window: &RdmaWindow,
    at: (u32, usize),
    value: u8,
) -> Result<(), Error> {
    wait_for(|| a.next_message().map(|free| free.map(drop)))?;
    let mut message = a.next_message()?.expect("free");
    message.bytes_mut()?.fill(value);
    message.write_remote(window, at.0, at.1)
}

/// The peer sees a write once a message sent after it arrives. A read returns the
/// memory as its owner wrote it, and messages come free again after both.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn a_window_takes_writes_and_gives_reads() {
    let (mut a, mut b, window) = with_window(RdmaAccess::ReadWrite);
    for round in 1..=50 {
        put(&mut a, &window, (100, 64), round).expect("write");
        assert!(send(&mut a, u32::from(round), 4).expect("send"));
        b.arm().expect("arm");
        loop {
            if let Some(message) = b.next_received().expect("receive") {
                check(&message, u32::from(round), 4);
                break;
            }
            assert!(ready(&b, 5));
        }
        let mut seen = [0; 66];
        b.window_read(99, &mut seen).expect("own window");
        assert_eq!((seen[0], seen[65]), (0, 0), "a write outside its range");
        assert_eq!(seen[1..65], [round; 64]);

        b.window_write(0, &[round, 7]).expect("own window");
        for offset in 0..2 {
            wait_for(|| a.next_message().map(|free| free.map(drop))).expect("free");
            let message = a.next_message().expect("next").expect("free");
            message.read_remote(&window, offset, 1).expect("read");
        }
        for expected in [round, 7] {
            let mut byte = None;
            wait_for(|| {
                byte = a.next_read()?.map(|read| read.bytes().to_vec());
                Ok(byte.as_ref().map(|_| ()))
            })
            .expect("read");
            assert_eq!(byte.as_deref(), Some(&[expected][..]));
        }
    }
}

/// Bad ranges and rights are refused here, with the message still free. A peer that lies
/// about its rights is refused by the device, and the memory stays as it was.
#[test]
#[ignore = "requires CHARON_RDMA=<device>,<address index>"]
fn a_window_refuses_what_its_owner_did_not_allow() {
    let (mut a, b, window) = with_window(RdmaAccess::Read);
    let far = RdmaWindow { access: RdmaAccess::Write, ..window };
    for (window, offset, len) in [(&window, 0, 1), (&far, 0, 0), (&far, 256, 1), (&far, 0, 65)] {
        let error = put(&mut a, window, (offset, len), 1).expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    let mut outside = [0; 2];
    assert_eq!(b.window_read(255, &mut outside).expect_err("end").kind(), ErrorKind::InvalidInput);
    assert_eq!(a.window_read(0, &mut outside).expect_err("none").kind(), ErrorKind::InvalidInput);

    put(&mut a, &far, (0, 64), 1).expect("the device has it");
    assert_eq!(end(&mut a, 1), ErrorKind::PermissionDenied);
    let mut seen = [1; 64];
    b.window_read(0, &mut seen).expect("own window");
    assert_eq!(seen, [0; 64]);

    // Another connection's window, a longer one, and none at all.
    let (mut a, _b, own) = with_window(RdmaAccess::ReadWrite);
    let (mut c, _d, other) = with_window(RdmaAccess::ReadWrite);
    put(&mut a, &other, (0, 1), 1).expect("the device has it");
    assert_eq!(end(&mut a, 1), ErrorKind::PermissionDenied);
    put(&mut c, &RdmaWindow { len: 512, ..other }, (250, 64), 1).expect("the device has it");
    assert_eq!(end(&mut c, 1), ErrorKind::PermissionDenied);
    let (mut a, _b) = join(endpoint(4, 64), endpoint(4, 64));
    put(&mut a, &own, (0, 1), 1).expect("the device has it");
    assert_eq!(end(&mut a, 1), ErrorKind::PermissionDenied);
}
