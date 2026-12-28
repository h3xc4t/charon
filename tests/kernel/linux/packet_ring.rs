//! Packet rings over a veth pair in a namespace of the test's own.
//! Needs root, `unshare` and `ip`.

use std::process::Command;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::*;

const TYPE: u16 = 0x88b5;

fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

/// Run `test` on a new thread in a network namespace with `chring0` and `chring1`.
fn isolated(test: impl FnOnce() + Send) {
    std::thread::scope(|scope| {
        let run = || {
            // SAFETY: takes no pointers, and changes this new thread only.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "unshare");
            ip("link add chring0 type veth peer name chring1");
            ip("link set chring0 up");
            ip("link set chring1 up");
            test();
        };
        std::thread::Builder::new().spawn_scoped(scope, run).expect("thread");
    });
}

const fn nonzero(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).expect("nonzero")
}

fn receiver(interface: &str, blocks: u32, retire: u64) -> PacketReceiveRing {
    let config = PacketReceiveConfig {
        block_size: nonzero(65536),
        blocks: nonzero(blocks),
        retire: Duration::from_millis(retire),
    };
    let protocol = PacketProtocol::EtherType(TYPE.try_into().expect("type"));
    PacketReceiveRing::open(interface, protocol, config).expect("receive ring")
}

fn ready(ring: &PacketReceiveRing) -> bool {
    let timeout = Timespec { tv_sec: 5, tv_nsec: 0 };
    poll(&mut [PollFd::new(ring, PollFlags::IN)], Some(&timeout)).expect("poll") > 0
}

/// Queue a broadcast frame that carries `tag`, or report a full ring.
fn queue(ring: &mut PacketTransmitRing, tag: u32, len: usize) -> bool {
    let Some(mut frame) = ring.next_frame() else { return false };
    let bytes = frame.bytes_mut().get_mut(..len).expect("room");
    bytes.fill(0xff);
    bytes.get_mut(12..14).expect("type").copy_from_slice(&TYPE.to_be_bytes());
    bytes.get_mut(14..18).expect("tag").copy_from_slice(&tag.to_be_bytes());
    frame.commit(len).expect("commit");
    true
}

fn tag(packet: &RingPacket<'_>) -> u32 {
    u32::from_be_bytes(packet.bytes.get(14..18).expect("tag").try_into().expect("four"))
}

/// Check that the block holds the frames from `seen` on, and count them.
fn check(block: &mut PacketBlock<'_>, seen: u32) -> u32 {
    let end = seen.strict_add(block.remaining());
    for seen in seen..end {
        let packet = block.next_packet().expect("packet").expect("one more");
        assert_eq!((tag(&packet), packet.bytes.len()), (seen, 1460));
        assert_eq!((packet.wire_len, packet.vlan, packet.outgoing), (1460, None, false));
        assert!(packet.time > Duration::from_secs(1_600_000_000));
    }
    assert_eq!(block.next_packet().expect("end"), None);
    end
}

/// Every frame crosses once and in order while both rings wrap many times.
#[test]
#[ignore = "requires root"]
fn frames_cross_in_order_while_the_rings_wrap() {
    const COUNT: u32 = 5000;
    isolated(|| {
        let mut transmit =
            PacketTransmitRing::open("chring0", nonzero(1), nonzero(1514)).expect("ring");
        assert_eq!(transmit.frames(), 32);
        let mut receive = receiver("chring1", 4, 10);
        let (mut sent, mut seen) = (0, 0);
        let start = Instant::now();
        while seen < COUNT {
            assert!(start.elapsed().as_secs() < 60, "stuck at {sent} sent, {seen} seen");
            // Stay below what the receive ring holds, so nothing is dropped.
            while sent < COUNT && sent - seen < 64 && queue(&mut transmit, sent, 60 + 7 * 200) {
                sent += 1;
            }
            transmit.send().expect("send");
            assert!(ready(&receive));
            while let Some(mut block) = receive.next_block().expect("block") {
                seen = check(&mut block, seen);
            }
        }
        let expected = PacketRingStatistics { packets: COUNT, dropped: 0, freezes: 0 };
        assert_eq!(receive.statistics().expect("statistics"), expected);
    });
}

/// A full receive ring drops and counts frames, and works again once read. A block
/// that was never read comes again.
#[test]
#[ignore = "requires root"]
fn a_full_receive_ring_counts_what_it_drops() {
    isolated(|| {
        let mut transmit =
            PacketTransmitRing::open("chring0", nonzero(32), nonzero(1514)).expect("ring");
        let mut receive = receiver("chring1", 2, 1);
        let mut sent = 0_u32;
        while sent < 400 {
            if queue(&mut transmit, sent, 1514) {
                sent += 1;
            } else {
                transmit.send().expect("send");
            }
        }
        transmit.send().expect("send");
        assert!(ready(&receive));
        let block = receive.next_block().expect("block").expect("full");
        let _leaked = core::mem::ManuallyDrop::new(block);
        let (mut seen, mut last) = (0, None);
        while let Some(mut block) = receive.next_block().expect("block") {
            while let Some(packet) = block.next_packet().expect("packet") {
                assert!(last.is_none_or(|last| tag(&packet) == last + 1));
                last = Some(tag(&packet));
                seen += 1;
            }
        }
        let statistics = receive.statistics().expect("statistics");
        assert_eq!(statistics.packets, 400);
        assert_eq!(statistics.dropped + seen, 400);
        assert!(statistics.dropped > 0 && statistics.freezes > 0);
        assert!(queue(&mut transmit, 7, 60));
        transmit.send().expect("send");
        assert!(ready(&receive));
        let mut block = receive.next_block().expect("block").expect("ready");
        assert_eq!(tag(&block.next_packet().expect("packet").expect("one")), 7);
    });
}

/// The transmit ring reports a full ring, refuses bad lengths and keeps frames over
/// an outage. Both rings report a lost interface.
#[test]
#[ignore = "requires root"]
fn limits_and_outages_are_reported() {
    isolated(|| {
        let mut transmit =
            PacketTransmitRing::open("chring0", nonzero(32), nonzero(1514)).expect("ring");
        let mut receive = receiver("chring1", 4, 1);
        let room = transmit.next_frame().expect("free").bytes_mut().len();
        assert_eq!(room, 2000);
        for bad in [0, room + 1, usize::MAX] {
            let error = transmit.next_frame().expect("free").commit(bad).expect_err("length");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
        }
        for sent in 0..32 {
            assert!(queue(&mut transmit, sent, 60));
        }
        assert!(transmit.next_frame().is_none(), "full");
        ip("link set chring0 down");
        assert_eq!(transmit.send().expect_err("down").os_code(), libc::ENETDOWN);
        assert!(transmit.next_frame().is_none(), "nothing was lost");
        ip("link set chring0 up");
        let start = Instant::now();
        while let Err(error) = transmit.send() {
            assert_eq!(error.os_code(), libc::ENETDOWN);
            assert!(start.elapsed().as_secs() < 5);
        }
        while transmit.next_frame().is_none() {
            assert!(start.elapsed().as_secs() < 5, "sent frames come back");
        }
        // Frames sent before the peer had its carrier back may be lost; not order.
        ip("link set chring1 down");
        let start = Instant::now();
        let error = loop {
            assert!(start.elapsed().as_secs() < 5);
            match receive.next_block() {
                Ok(block) => drop(block),
                Err(error) => break error,
            }
        };
        assert_eq!(error.os_code(), libc::ENETDOWN);
        assert!(receive.next_block().is_ok(), "reported once");
    });
}

/// The tags in every block that is ready now.
fn drain(ring: &mut PacketReceiveRing) -> Vec<u32> {
    let mut tags = Vec::new();
    while let Some(mut block) = ring.next_block().expect("block") {
        while let Some(packet) = block.next_packet().expect("packet") {
            tags.push(tag(&packet));
        }
    }
    tags
}

/// Every frame reaches one ring of the group, and a ring that leaves takes no more.
#[test]
#[ignore = "requires root"]
fn a_fanout_group_shares_the_frames() {
    const COUNT: u32 = 30;
    isolated(|| {
        let mut transmit =
            PacketTransmitRing::open("chring0", nonzero(1), nonzero(1514)).expect("ring");
        let mut deliver = |rings: &mut [PacketReceiveRing]| {
            for tag in 0..COUNT {
                assert!(queue(&mut transmit, tag, 60));
            }
            transmit.send().expect("send");
            let mut shares = vec![Vec::new(); rings.len()];
            let start = Instant::now();
            while shares.iter().map(Vec::len).sum::<usize>() < usize_from(COUNT) {
                assert!(start.elapsed().as_secs() < 10, "missing frames: {shares:?}");
                let both = shares.iter_mut().zip(&mut *rings);
                both.for_each(|(share, ring)| share.extend(drain(ring)));
            }
            // A second copy would arrive within the retire time.
            std::thread::sleep(Duration::from_millis(50));
            assert!(rings.iter_mut().all(|ring| drain(ring).is_empty()));
            let mut all = shares.concat();
            all.sort_unstable();
            assert!(all.into_iter().eq(0..COUNT));
            shares.iter().map(Vec::len).collect::<Vec<_>>()
        };
        for (group, mode) in (0..).zip([
            PacketFanout::Hash,
            PacketFanout::RoundRobin,
            PacketFanout::Cpu,
            PacketFanout::Rollover,
            PacketFanout::Random,
            PacketFanout::Queue,
        ]) {
            let mut rings: Vec<_> = (0..3).map(|_| receiver("chring1", 4, 10)).collect();
            for ring in &rings {
                ring.join_fanout(group, mode).expect("join");
            }
            let shares = deliver(&mut rings);
            match mode {
                PacketFanout::RoundRobin => assert_eq!(shares, [10, 10, 10]),
                PacketFanout::Hash => assert!(shares.contains(&30), "one flow: {shares:?}"),
                PacketFanout::Cpu
                | PacketFanout::Rollover
                | PacketFanout::Random
                | PacketFanout::Queue => {}
            }
            let again = rings[0].join_fanout(group, mode).expect_err("joined twice");
            assert_eq!(again.os_code(), libc::EALREADY);
            rings.pop();
            assert_eq!(deliver(&mut rings).len(), 2);
        }

        let first = receiver("chring1", 4, 10);
        first.join_fanout(7, PacketFanout::Hash).expect("join");
        let other = receiver("chring1", 4, 10);
        let refused = other.join_fanout(7, PacketFanout::Cpu).expect_err("another mode");
        assert_eq!(refused.os_code(), libc::EINVAL);
        let elsewhere = receiver("chring0", 4, 10);
        let refused = elsewhere.join_fanout(7, PacketFanout::Hash).expect_err("another link");
        assert_eq!(refused.os_code(), libc::EINVAL);
        other.join_fanout(7, PacketFanout::Hash).expect("a refusal changes nothing");
    });
}

/// A frame above the interface's limit blocks the ring with an error.
#[test]
#[ignore = "requires root"]
fn an_overlong_frame_is_an_error() {
    isolated(|| {
        let mut transmit =
            PacketTransmitRing::open("chring0", nonzero(8), nonzero(9000)).expect("ring");
        assert!(queue(&mut transmit, 0, 9000));
        assert_eq!(transmit.send().expect_err("too long").os_code(), libc::EMSGSIZE);
    });
}

/// Such a frame is dropped, and the frames around it arrive.
#[test]
#[ignore = "requires root"]
fn a_skipping_ring_sends_what_follows_an_overlong_frame() {
    isolated(|| {
        let mut receive = receiver("chring1", 4, 10);
        let mut transmit =
            PacketTransmitRing::open_skipping("chring0", nonzero(8), nonzero(9000)).expect("ring");
        for (tag, len) in [(1, 1460), (2, 9000), (3, 1460)] {
            assert!(queue(&mut transmit, tag, len));
        }
        transmit.send().expect("skip the overlong frame");
        let mut tags = Vec::new();
        while tags.len() < 2 {
            assert!(ready(&receive), "a frame is missing");
            tags.extend(drain(&mut receive));
        }
        assert_eq!(tags, [1, 3]);
    });
}

#[test]
fn bad_configurations_are_refused() {
    let open = |block, retire| {
        let config = PacketReceiveConfig { block_size: nonzero(block), blocks: nonzero(1), retire };
        PacketReceiveRing::open("lo", PacketProtocol::All, config).map(drop)
    };
    for retire in [Duration::ZERO, Duration::from_micros(1500), Duration::MAX] {
        assert_eq!(open(65536, retire).expect_err("retire").kind(), ErrorKind::InvalidInput);
    }
    let long = nonzero(16384);
    let error = PacketTransmitRing::open("lo", long, long).map(drop).expect_err("capacity");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    // The kernel's own check, where the test may open the socket at all.
    let error = open(1000, Duration::from_millis(1)).expect_err("block size");
    assert!([libc::EINVAL, libc::EPERM].contains(&error.os_code()));
}

/// Have `interface` stamp every frame it receives, or none.
fn stamp_frames(interface: &str, filter: libc::c_uint) {
    let socket = net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("socket");
    let mut config = libc::hwtstamp_config {
        flags: 0,
        tx_type: 0,
        rx_filter: filter.try_into().expect("filter"),
    };
    // SAFETY: integers and a union of plain data, for which zero is valid.
    let mut request: libc::ifreq = unsafe { core::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(interface.bytes()) {
        *to = libc::c_char::from_ne_bytes([from]);
    }
    request.ifr_ifru.ifru_data = (&raw mut config).cast();
    // `SIOCSHWTSTAMP`, whose type in libc is not that of the argument on musl.
    let code: libc::Ioctl = 0x89b0;
    // SAFETY: the request names a live `hwtstamp_config`, which the kernel reads and writes.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), code, &raw mut request) };
    assert_eq!(result, 0, "{:?}", std::io::Error::last_os_error());
}

/// Read until `count` frames came from the wire: whether the interface stamped each, and when.
fn arrivals(ring: &mut PacketReceiveRing, count: usize) -> Vec<(bool, Duration)> {
    let start = Instant::now();
    let mut found = Vec::new();
    while found.len() < count {
        assert!(start.elapsed().as_secs() < 30, "too quiet: {found:?}");
        ready(ring);
        while let Some(mut block) = ring.next_block().expect("block") {
            while let Some(packet) = block.next_packet().expect("packet") {
                found.extend((!packet.outgoing).then_some((packet.hardware_time, packet.time)));
            }
        }
    }
    found
}

/// A ring uses the interface's clock only when asked, and only for frames that have its
/// stamp. The interface needs traffic. The test stops the stamps of its frames at the end.
#[test]
#[ignore = "requires root and CHARON_HWTSTAMP=<interface with a hardware clock>"]
fn frames_bring_the_time_of_the_interface() {
    let interface = std::env::var("CHARON_HWTSTAMP").expect("CHARON_HWTSTAMP");
    let config = PacketReceiveConfig {
        block_size: nonzero(65536),
        blocks: nonzero(8),
        retire: Duration::from_millis(20),
    };
    let open = || PacketReceiveRing::open(&interface, PacketProtocol::All, config).expect("ring");
    let now = || std::time::SystemTime::UNIX_EPOCH.elapsed().expect("after 1970");
    let near = |time: Duration| now().abs_diff(time) < Duration::from_secs(60);

    let mut asked = open();
    asked.prefer_hardware_time().expect("clock");
    assert!(arrivals(&mut asked, 5).iter().all(|&(hardware, time)| !hardware && near(time)));
    stamp_frames(&interface, libc::HWTSTAMP_FILTER_ALL);
    let (mut asked, mut plain) = (open(), open());
    asked.prefer_hardware_time().expect("clock");
    let stamped = arrivals(&mut asked, 20);
    let unasked = arrivals(&mut plain, 20);
    stamp_frames(&interface, 0);
    // Frames that arrived just before the setting can come first.
    let early = stamped.iter().take_while(|(hardware, _)| !hardware).count();
    let stamped = stamped.get(early..).expect("in range");
    assert!(early <= 5 && stamped.iter().all(|(hardware, _)| *hardware), "{stamped:?}");
    assert!(stamped.is_sorted(), "{stamped:?}");
    let span = stamped.last().expect("last").1.abs_diff(stamped.first().expect("first").1);
    assert!(!span.is_zero() && span < Duration::from_secs(30), "{span:?}");
    assert!(unasked.iter().all(|&(hardware, time)| !hardware && near(time)), "{unasked:?}");
}
