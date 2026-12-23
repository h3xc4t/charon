//! QUIC over a serial line: a pseudoterminal in raw mode, with noise on it.

use rustix::io::{Errno, read, write};
use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};

use super::{LocalMode, exchange_between};
use crate::engine::unix_tests::serial::pty;
use crate::quic::{LineDecoder, LineFrame, Local};

/// Write all of `bytes`, and read them in pieces until `packet` arrives. A frame cut
/// between two runs is a packet too, which QUIC would drop.
fn cross(
    tx: &std::os::fd::OwnedFd,
    rx: &std::os::fd::OwnedFd,
    decoder: &mut LineDecoder,
    mut bytes: &[u8],
    packet: &[u8],
) {
    let start = std::time::Instant::now();
    loop {
        assert!(start.elapsed().as_secs() < 20, "the line is stuck");
        if !bytes.is_empty() {
            match write(tx, bytes) {
                Ok(sent) => bytes = bytes.get(sent..).expect("sent bytes"),
                Err(error) => assert_eq!(error, Errno::AGAIN),
            }
        }
        // Smaller than a frame, so packets arrive in pieces.
        let mut buffer = [0; 100];
        let len = match read(rx, &mut buffer) {
            Ok(len) => len,
            Err(error) => {
                assert_eq!(error, Errno::AGAIN);
                continue;
            }
        };
        let mut input = buffer.get(..len).expect("read bytes");
        while let Some(got) = decoder.next(&mut input) {
            if got == packet {
                assert!(input.is_empty() && bytes.is_empty(), "the frame is the last");
                return;
            }
        }
    }
}

#[test]
fn quic_over_a_noisy_serial_line() {
    let (controller, device, _) = pty();
    let mut settings = tcgetattr(&device).expect("settings");
    settings.make_raw();
    tcsetattr(&device, OptionalActions::Now, &settings).expect("raw mode");
    rustix::io::ioctl_fionbio(&controller, true).expect("nonblocking");
    let mut decoders = [LineDecoder::new(), LineDecoder::new()];
    let mut count = 0_u8;
    exchange_between((1, 2), LocalMode::Record, record, record, |forward, packet, out| {
        let [near, far] = &mut decoders;
        let (tx, rx, decoder) =
            if forward { (&controller, &device, far) } else { (&device, &controller, near) };
        count = count.wrapping_add(1);
        // A byte from nowhere, a run that never ends and a frame given up half way.
        let frame = LineFrame::new(packet).expect("frame");
        let noise = [&[count | 1, 0xff, 3, 17, 19][..], &frame.as_bytes()[..packet.len() / 2]];
        cross(tx, rx, decoder, &[&noise.concat(), frame.as_bytes()].concat(), packet);
        out[..packet.len()].copy_from_slice(packet);
        packet.len()
    });
}

fn record<P: Clone + Eq + core::fmt::Debug>(carrier: crate::quic::Carrier<P>) -> Local<P> {
    Local::new(carrier, LocalMode::Record).expect("record")
}
