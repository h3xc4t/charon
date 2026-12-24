// SPDX-License-Identifier: GPL-2.0-or-later
//! The kernel accepts the program, and frames come through it. Run as root with
//! `unshare -n`. A veth interface answers the question for a time stamp, but has none.
#![cfg(target_os = "linux")]

use core::num::NonZeroU32;
use std::process::Command;
use std::time::{Duration, Instant};

use charon::net::{XdpConfig, XdpMode, XdpParts, XdpSocket};

/// Take the next frame: its length, last byte and stamp.
fn receive(socket: &mut XdpSocket) -> (usize, u8, Option<u64>) {
    let start = Instant::now();
    loop {
        if let Some(frame) = socket.next_received().expect("receive") {
            return (frame.bytes().len(), frame.bytes()[59], frame.timestamp());
        }
        assert!(start.elapsed() < Duration::from_secs(5), "no frame");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn ip(arguments: &str) {
    let status = Command::new("ip").args(arguments.split(' ')).status().expect("ip");
    assert!(status.success(), "ip {arguments}");
}

#[test]
#[ignore = "requires root in a disposable network namespace"]
fn frames_come_through_the_program() {
    for parts in [XdpParts::One, XdpParts::Many] {
        // Linux frees a queue some time after its socket, so each round has its own link.
        let [a, b] = ["a", "b"].map(|end| format!("chstamp{end}{parts:?}"));
        ip(&format!("link add {a} type veth peer name {b}"));
        for name in [&a, &b] {
            ip(&format!("link set {name} addrgenmode none"));
            ip(&format!("link set {name} up"));
        }
        let frames = NonZeroU32::new(8).expect("nonzero");
        let config = XdpConfig { queue: 0, frames, mode: XdpMode::Copy, parts };
        let mut from = XdpSocket::open(&a, config).expect("sender");
        let program = charon_xdp_timestamps::PROGRAM;
        let mut to = XdpSocket::open_stamped(&b, config, program).expect("receiver");
        for number in 0..100 {
            let mut frame = from.next_frame().expect("free frame");
            let bytes = &mut frame.bytes_mut().expect("bytes")[..60];
            bytes.fill(number);
            bytes[..12].fill(0xff);
            frame.commit(60).expect("commit");
            from.send().expect("send");
            assert_eq!(receive(&mut to), (60, number, None));
        }
        ip(&format!("link del {a}"));
    }
}
