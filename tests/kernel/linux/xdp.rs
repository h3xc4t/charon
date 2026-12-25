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
        let budget = |frames| b.set_transmit_budget(NonZeroU32::new(frames).expect("nonzero"));
        // Linux 6.18 has the option, and refuses less than a batch or more than the ring.
        match budget(64).map_err(|error| error.os_code()) {
            Err(code) => assert_eq!(code, libc::ENOPROTOOPT),
            Ok(()) => assert!(budget(1).is_err() && budget(65).is_err()),
        }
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

/// Run `test` between two links: `chxdp0` to `chxdp1` and `chxdp2` to `chxdp3`.
fn two_links(test: impl FnOnce() + Send) {
    isolated(|| {
        ip("link add chxdp2 type veth peer name chxdp3");
        for name in ["chxdp2", "chxdp3"] {
            ip(&format!("link set {name} addrgenmode none"));
            ip(&format!("link set {name} up"));
        }
        test();
    });
}

/// Pass on every frame that waits, with its tag doubled.
fn relay(from: &mut XdpSocket, to: &mut XdpSocket) {
    while let Some(mut frame) = from.next_received().expect("receive") {
        let doubled = tag(&frame).strict_mul(2);
        frame.bytes_mut().get_mut(14..18).expect("tag").copy_from_slice(&doubled.to_be_bytes());
        frame.forward(to).expect("forward");
    }
    to.send().expect("send");
}

/// Frames cross two links through one memory, both ways, while every ring wraps many
/// times: the exchanged chunks come back.
#[test]
#[ignore = "requires root"]
fn forwarded_frames_cross_in_order_both_ways() {
    const COUNT: u32 = 10_000;
    two_links(|| {
        let mut left = XdpSocket::open("chxdp0", config(64)).expect("left");
        let mut right = XdpSocket::open("chxdp3", config(64)).expect("right");
        let [mut a, mut b] =
            XdpSocket::open_shared([("chxdp1", 0), ("chxdp2", 0)], config(64)).expect("relay");
        for round in 0..COUNT {
            assert!(queue(&mut left, round, 1514));
            left.send().expect("send");
            assert!(ready(&a));
            relay(&mut a, &mut b);
            assert!(ready(&right));
            let seen = tag(&right.next_received().expect("receive").expect("frame"));
            assert_eq!(seen, round.strict_mul(2));

            assert!(queue(&mut right, round, 60));
            right.send().expect("send");
            assert!(ready(&b));
            relay(&mut b, &mut a);
            assert!(ready(&left));
            let seen = tag(&left.next_received().expect("receive").expect("frame"));
            assert_eq!(seen, round.strict_mul(2));
        }
        let none = XdpStatistics { dropped: 0, ring_full: 0, no_frame: 0 };
        assert_eq!([&a, &b].map(|socket| socket.statistics().expect("statistics")), [none; 2]);
        // The memory outlives the socket that registered it.
        drop(a);
        assert!(queue(&mut right, 9, 60));
        right.send().expect("send");
        assert!(ready(&b));
        assert_eq!(tag(&b.next_received().expect("receive").expect("frame")), 9);
        assert!(queue(&mut b, 8, 60));
        b.send().expect("send");
        assert!(ready(&right));
        assert_eq!(tag(&right.next_received().expect("receive").expect("frame")), 8);
    });
}

/// A refused frame comes back whole, and both sockets keep their frames.
#[test]
#[ignore = "requires root"]
fn a_refused_forward_returns_the_frame() {
    two_links(|| {
        let mut left = XdpSocket::open("chxdp0", config(8)).expect("left");
        let mut other = XdpSocket::open("chxdp3", config(8)).expect("other memory");
        let [mut a, mut b] =
            XdpSocket::open_shared([("chxdp1", 0), ("chxdp2", 0)], config(2)).expect("relay");
        let mut receive = |a: &mut XdpSocket, tag| {
            assert!(queue(&mut left, tag, 60));
            left.send().expect("send");
            assert!(ready(a));
        };
        receive(&mut a, 1);
        let frame = a.next_received().expect("receive").expect("frame");
        let XdpNotForwarded { error, frame } = frame.forward(&mut other).expect_err("other memory");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!((tag(&frame), frame.bytes().len()), (1, 60));
        frame.forward(&mut b).expect("shared memory");
        receive(&mut a, 2);
        a.next_received().expect("receive").expect("frame").forward(&mut b).expect("forward");
        receive(&mut a, 3);
        let frame = a.next_received().expect("receive").expect("frame");
        let XdpNotForwarded { error, frame } = frame.forward(&mut b).expect_err("nothing sent");
        assert_eq!((error.kind(), tag(&frame)), (ErrorKind::Busy, 3));
        drop(frame);
        b.send().expect("send");
        for expected in [1, 2] {
            assert!(ready(&other));
            assert_eq!(tag(&other.next_received().expect("receive").expect("frame")), expected);
        }
        // Both receive frames of `a` are still there.
        receive(&mut a, 4);
        receive(&mut a, 5);
        for expected in [4, 5] {
            assert_eq!(tag(&a.next_received().expect("receive").expect("frame")), expected);
        }
    });
}

/// The parts of a frame stay together on the way. Needs Linux 6.6.
#[test]
#[ignore = "requires root"]
fn forwarded_parts_stay_one_frame() {
    two_links(|| {
        for name in ["chxdp0", "chxdp1", "chxdp2", "chxdp3"] {
            ip(&format!("link set {name} mtu 65535"));
        }
        let config = XdpConfig { parts: XdpParts::Many, ..config(64) };
        let mut left = XdpSocket::open("chxdp0", config).expect("left");
        let mut right = XdpSocket::open("chxdp3", config).expect("right");
        let [mut a, mut b] =
            XdpSocket::open_shared([("chxdp1", 0), ("chxdp2", 0)], config).expect("relay");
        for sent in [3_u8, 1, 5] {
            queue_parts(&mut left, sent, 3800);
            left.send().expect("send");
            assert!(ready(&a));
            while let Some(part) = a.next_received().expect("receive") {
                part.forward(&mut b).expect("forward");
            }
            b.send().expect("send");
            let (frame, _) = receive_parts(&mut right);
            assert_eq!(frame.len(), 3800_usize.strict_mul(usize::from(sent)), "{sent} parts");
            for (index, part) in frame.chunks(3800).enumerate() {
                let body = part.get(14..).expect("body");
                assert!(body.iter().all(|&byte| usize::from(byte) == index), "part {index}");
            }
        }
    });
}

/// The first error but `EBUSY`: Linux gives the queue of a closed socket back a
/// little later.
fn settled<T>(mut open: impl FnMut() -> Result<T, Error>) -> Result<T, i32> {
    let start = Instant::now();
    loop {
        match open().map_err(|error| error.os_code()) {
            Err(libc::EBUSY) if start.elapsed().as_secs() < 5 => {}
            result => return result,
        }
    }
}

/// If one socket cannot open, none stays. An interface can appear once.
#[test]
#[ignore = "requires root"]
fn a_failed_shared_open_leaves_no_socket() {
    isolated(|| {
        for (second, code) in [("chxdp9", libc::ENODEV), ("chxdp0", libc::EINVAL)] {
            let shared = || XdpSocket::open_shared([("chxdp0", 0), (second, 0)], config(8));
            assert_eq!(settled(shared).map(drop), Err(code), "{second}");
            settled(|| XdpSocket::open("chxdp0", config(8))).expect("the queue is free");
        }
    });
}

/// A program that stamps frames with the host's clock, which needs no licence of the
/// kernel's kind.
fn host_clock() -> Vec<XdpInstruction> {
    let op = XdpInstruction::new;
    let [map, rest] = XdpInstruction::load_map(1);
    vec![
        // r6 = context, r8 = context->rx_queue_index
        op(0xbf, 6, 1, 0, 0),
        op(0x61, 8, 6, 16, 0),
        // if adjust_meta(context, -8) fails, pass the frame on
        op(0xb7, 2, 0, 0, -8),
        op(0x85, 0, 0, 0, 54),
        op(0x55, 0, 0, 14, 0),
        // r7 = ktime_get_ns()
        op(0x85, 0, 0, 0, 5),
        op(0xbf, 7, 0, 0, 0),
        // r1 = context->data_meta, r2 = context->data, with room for 8 bytes between
        op(0x61, 1, 6, 8, 0),
        op(0x61, 2, 6, 0, 0),
        op(0xbf, 3, 1, 0, 0),
        op(0x07, 3, 0, 0, 8),
        op(0x2d, 3, 2, 7, 0),
        op(0x7b, 1, 7, 0, 0),
        // return redirect_map(map, r8, XDP_PASS)
        map,
        rest,
        op(0xbf, 2, 8, 0, 0),
        op(0xb7, 3, 0, 0, 2),
        op(0x85, 0, 0, 0, 51),
        op(0x95, 0, 0, 0, 0),
        op(0xb7, 0, 0, 0, 2),
        op(0x95, 0, 0, 0, 0),
    ]
}

fn monotonic() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let [seconds, nanos] = [now.tv_sec, now.tv_nsec].map(|part| u64::try_from(part).expect("time"));
    seconds.strict_mul(1_000_000_000).strict_add(nanos)
}

/// Every frame comes with the program's own stamp, while the ring wraps and frames of all
/// lengths reuse the memory. Only the first part of a long frame has one.
#[test]
#[ignore = "requires root and creates a network namespace"]
fn frames_bring_the_stamp_of_their_program() {
    isolated(|| {
        for name in ["chxdp0", "chxdp1"] {
            ip(&format!("link set {name} mtu 9000"));
        }
        let config = XdpConfig { parts: XdpParts::Many, ..config(8) };
        let mut from = XdpSocket::open("chxdp0", config).expect("sender");
        let instructions = host_clock();
        let program = XdpProgram { instructions: &instructions, license: c"MIT OR Apache-2.0" };
        let mut to = XdpSocket::open_stamped("chxdp1", config, program).expect("receiver");
        let mut last = monotonic();
        for (number, len) in (0..100).zip([60, 1500, 3000].into_iter().cycle()) {
            assert!(queue(&mut from, number, len));
            from.send().expect("send");
            assert!(ready(&to), "frame {number}");
            let frame = to.next_received().expect("receive").expect("frame");
            assert_eq!((tag(&frame), frame.bytes().len()), (number, len));
            let stamp = frame.timestamp().expect("stamp");
            let now = monotonic();
            assert!((last..=now).contains(&stamp), "{last} {stamp} {now}");
            last = now;
        }
        queue_parts(&mut from, 2, 3000);
        from.send().expect("send");
        assert!(ready(&to));
        let first = to.next_received().expect("receive").expect("first part");
        assert!(first.continues() && first.timestamp().is_some_and(|stamp| stamp >= last));
        drop(first);
        let second = to.next_received().expect("receive").expect("second part");
        assert_eq!((second.continues(), second.timestamp()), (false, None));
        drop(second);
        // The plain program stamps nothing.
        assert!(queue(&mut to, 1, 60));
        to.send().expect("send");
        assert!(ready(&from));
        assert_eq!(from.next_received().expect("receive").expect("frame").timestamp(), None);
    });
}

/// The kernel checks the program and its licence, and the queue stays free after a refusal.
#[test]
#[ignore = "requires root and creates a network namespace"]
fn a_refused_program_leaves_the_queue_free() {
    isolated(|| {
        let open = |instructions: &[XdpInstruction]| {
            let program = XdpProgram { instructions, license: c"MIT OR Apache-2.0" };
            settled(|| XdpSocket::open_stamped("chxdp0", config(8), program)).map(drop)
        };
        // Refused before the kernel sees it.
        assert_eq!(open(&[]), Err(0));
        let mut endless = host_clock();
        endless.pop();
        assert_eq!(open(&endless), Err(libc::EINVAL));
        let mut asks = host_clock();
        *asks.get_mut(5).expect("clock") = XdpInstruction::call_timestamp();
        assert_eq!(open(&asks), Err(libc::EINVAL), "licence");
        assert_eq!(open(&host_clock()), Ok(()));
    });
}
