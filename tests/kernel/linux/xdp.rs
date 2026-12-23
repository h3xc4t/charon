//! `AF_XDP` over a veth pair in a namespace of the test's own. Needs root,
//! `unshare`, `ip` and a kernel with BPF.

use std::process::Command;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::*;

fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

/// Run `test` on a new thread in a network namespace with `chxdp0` and `chxdp1`.
fn isolated(test: impl FnOnce() + Send) {
    std::thread::scope(|scope| {
        let run = || {
            // SAFETY: takes no pointers, and changes this new thread only.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare");
            ip("link add chxdp0 type veth peer name chxdp1");
            for name in ["chxdp0", "chxdp1"] {
                // Keeps the kernel's own frames off the link.
                ip(&format!("link set {name} addrgenmode none"));
                ip(&format!("link set {name} up"));
            }
            test();
        };
        std::thread::Builder::new().spawn_scoped(scope, run).expect("thread");
    });
}

const fn config(frames: u32) -> XdpConfig {
    XdpConfig {
        queue: 0,
        frames: NonZeroU32::new(frames).expect("nonzero"),
        mode: XdpMode::Copy,
        parts: XdpParts::One,
    }
}

fn ready(socket: &XdpSocket) -> bool {
    let timeout = Timespec { tv_sec: 5, tv_nsec: 0 };
    poll(&mut [PollFd::new(socket, PollFlags::IN)], Some(&timeout)).expect("poll") > 0
}

/// Queue a broadcast frame that carries `tag`, or report that none is free.
fn queue(socket: &mut XdpSocket, tag: u32, len: usize) -> bool {
    let Some(mut frame) = socket.next_frame() else { return false };
    let bytes = frame.bytes_mut().expect("bytes");
    bytes.get_mut(..12).expect("addresses").fill(0xff);
    bytes.get_mut(12..14).expect("type").copy_from_slice(&[0x88, 0xb5]);
    bytes.get_mut(14..18).expect("tag").copy_from_slice(&tag.to_be_bytes());
    frame.commit(len).expect("commit");
    true
}

fn tag(frame: &XdpReceived<'_>) -> u32 {
    u32::from_be_bytes(frame.bytes().get(14..18).expect("tag").try_into().expect("four"))
}

/// Every frame crosses once and in order while all rings wrap many times.
#[test]
#[ignore = "requires root"]
fn frames_cross_in_order_while_the_rings_wrap() {
    const COUNT: u32 = 20_000;
    isolated(|| {
        let mut a = XdpSocket::open("chxdp0", config(64)).expect("a");
        let mut b = XdpSocket::open("chxdp1", config(64)).expect("b");
        let (mut sent, mut seen) = (0, 0);
        let start = Instant::now();
        while seen < COUNT {
            assert!(start.elapsed().as_secs() < 60, "stuck at {sent} sent, {seen} seen");
            while sent < COUNT && sent - seen < 64 && queue(&mut a, sent, 1514) {
                sent += 1;
            }
            a.send().expect("send");
            assert!(ready(&b));
            while let Some(frame) = b.next_received().expect("receive") {
                assert_eq!((tag(&frame), frame.bytes().len()), (seen, 1514));
                seen += 1;
            }
        }
        let none = XdpStatistics { dropped: 0, ring_full: 0, no_frame: 0 };
        assert_eq!(b.statistics().expect("statistics"), none);
        // And the other way, which shares nothing with the first.
        assert!(queue(&mut b, 7, 60));
        b.send().expect("send");
        assert!(ready(&a));
        assert_eq!(tag(&a.next_received().expect("receive").expect("frame")), 7);
    });
}

/// More frames than the receiver has room for are counted, and it goes on. A frame
/// that is taken but not committed stays free.
#[test]
#[ignore = "requires root"]
fn an_exhausted_receiver_counts_what_it_drops() {
    isolated(|| {
        let mut a = XdpSocket::open("chxdp0", config(64)).expect("a");
        let mut b = XdpSocket::open("chxdp1", config(16)).expect("b");
        for _ in 0..1000 {
            drop(a.next_frame().expect("free"));
        }
        for len in [0, XdpSocket::FRAME_LIMIT + 1, usize::MAX] {
            let error = a.next_frame().expect("free").commit(len).expect_err("length");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
        }
        for sent in 0..64 {
            assert!(queue(&mut a, sent, 60));
        }
        assert!(a.next_frame().is_none(), "every frame is taken");
        a.send().expect("send");
        let start = Instant::now();
        let lost = loop {
            let all = b.statistics().expect("statistics");
            if all.dropped + all.ring_full + all.no_frame >= 48 {
                break all;
            }
            assert!(start.elapsed().as_secs() < 5, "{all:?}");
        };
        let mut seen = 0;
        while let Some(frame) = b.next_received().expect("receive") {
            assert_eq!(tag(&frame), seen);
            seen += 1;
        }
        assert_eq!(seen, 16, "{lost:?}");
        assert!(queue(&mut a, 99, 60), "sent frames come back");
        a.send().expect("send");
        assert!(ready(&b));
        assert_eq!(tag(&b.next_received().expect("receive").expect("frame")), 99);
    });
}

/// Nothing replaces what was asked for, a queue has one owner, and dropping the
/// socket gives the queue back.
#[test]
#[ignore = "requires root"]
fn refusals_and_outages_are_reported() {
    isolated(|| {
        let code =
            |name, config| XdpSocket::open(name, config).map(drop).map_err(|error| error.os_code());
        let zero_copy = XdpConfig { mode: XdpMode::ZeroCopy, ..config(64) };
        assert_eq!(code("chxdp0", zero_copy), Err(libc::EOPNOTSUPP));
        assert_eq!(code("chxdp9", config(64)), Err(libc::ENODEV));
        assert_eq!(code("chxdp0", XdpConfig { queue: 99, ..config(64) }), Err(libc::EINVAL));
        let mut a = XdpSocket::open("chxdp0", config(64)).expect("a");
        assert_eq!(code("chxdp0", config(64)), Err(libc::EBUSY));
        assert!(queue(&mut a, 1, 60));
        ip("link set chxdp0 down");
        assert_eq!(a.send().map_err(|error| error.os_code()), Err(libc::ENETDOWN));
        ip("link set chxdp0 up");
        a.send().expect("the frame is still there");
        drop(a);
        let start = Instant::now();
        while let Err(error) = code("chxdp0", config(64)) {
            assert_eq!(error, libc::EBUSY);
            assert!(start.elapsed().as_secs() < 5);
        }
    });
}

#[test]
fn bad_configurations_are_refused() {
    for frames in [3, 1 << 16] {
        let error = XdpSocket::open("lo", config(frames)).map(drop).expect_err("frames");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}

/// Queue a broadcast frame of `parts` parts of `len` bytes, each filled with its index
/// after the header.
fn queue_parts(socket: &mut XdpSocket, parts: u8, len: usize) {
    for part in 0..parts {
        let mut frame = socket.next_frame().expect("free frame");
        let bytes = frame.bytes_mut().expect("bytes").get_mut(..len).expect("part");
        bytes.fill(part);
        if part == 0 {
            bytes.get_mut(..12).expect("addresses").fill(0xff);
            bytes.get_mut(12..14).expect("type").copy_from_slice(&[0x88, 0xb5]);
        }
        if part.strict_add(1) == parts { frame.commit(len) } else { frame.commit_part(len) }
            .expect("commit");
    }
}

/// Take one whole frame and put its parts together. Also their number.
fn receive_parts(socket: &mut XdpSocket) -> (Vec<u8>, usize) {
    assert!(ready(socket));
    let (mut frame, mut parts) = (Vec::new(), 0_usize);
    loop {
        let part = socket.next_received().expect("receive").expect("the parts arrive at once");
        frame.extend_from_slice(part.bytes());
        parts = parts.strict_add(1);
        if !part.continues() {
            return (frame, parts);
        }
    }
}

/// Frames longer than one part cross whole, up to the limit of parts, and the frame
/// after one starts anew. Needs Linux 6.6.
#[test]
#[ignore = "requires root"]
fn frames_of_several_parts_cross_whole() {
    const LEN: usize = 3800;
    isolated(|| {
        for name in ["chxdp0", "chxdp1"] {
            ip(&format!("link set {name} mtu 65535"));
        }
        let config = XdpConfig { parts: XdpParts::Many, ..config(64) };
        let mut a = XdpSocket::open("chxdp0", config).expect("a");
        let mut b = XdpSocket::open("chxdp1", config).expect("b");
        let most = u8::try_from(XdpSocket::PARTS_LIMIT).expect("few");
        for sent in [3, 1, 2, most, 1] {
            queue_parts(&mut a, sent, LEN);
            a.send().expect("send");
            let (frame, parts) = receive_parts(&mut b);
            assert_eq!(frame.len(), LEN.strict_mul(usize::from(sent)), "{sent} parts");
            assert_eq!(parts > 1, sent > 1, "{sent} parts arrived as {parts}");
            for (index, part) in frame.chunks(LEN).enumerate() {
                let body = part.get(14..).expect("body");
                assert!(body.iter().all(|&byte| usize::from(byte) == index), "part {index}");
            }
            assert!(b.next_received().expect("receive").is_none());
        }

        for _ in 1..most {
            let frame = a.next_frame().expect("free frame");
            frame.commit_part(LEN).expect("part");
        }
        let error = a.next_frame().expect("free").commit_part(LEN).expect_err("one too many");
        assert_eq!(error.kind(), ErrorKind::LimitReached);
        a.next_frame().expect("free").commit(LEN).expect("the last part");
        a.send().expect("send");
        assert_eq!(receive_parts(&mut b).0.len(), LEN.strict_mul(usize::from(most)));
    });
}

/// Without the opt-in no frame has parts, and Linux refuses an interface whose frames
/// may need them.
#[test]
#[ignore = "requires root"]
fn one_part_is_the_limit_by_default() {
    isolated(|| {
        // Linux checks the sender's MTU: the frames that can arrive.
        ip("link set chxdp1 mtu 9000");
        XdpSocket::open("chxdp0", config(64)).expect_err("frames can be longer than a part");
        ip("link set chxdp1 mtu 1500");
        // Linux gives the queue of a closed socket back a little later.
        let start = Instant::now();
        while let Err(error) = XdpSocket::open("chxdp0", config(64)).map(drop) {
            assert_eq!(error.os_code(), libc::EBUSY);
            assert!(start.elapsed().as_secs() < 5);
        }
        let mut a = XdpSocket::open("chxdp1", config(64)).expect("a");
        let error = a.next_frame().expect("free").commit_part(60).expect_err("one part");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert!(queue(&mut a, 0, 60), "the frame stayed free");
    });
}
