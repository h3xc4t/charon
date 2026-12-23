use super::*;

const NONE: [Vec<u8>; 0] = [];

fn decode(decoder: &mut LineDecoder, mut input: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = vec![];
    while let Some(packet) = decoder.next(&mut input) {
        packets.push(packet.to_vec());
    }
    packets
}

/// Packets of each length: no zeros, only zeros, and a zero every 254 and 255 bytes.
fn patterns(len: usize) -> [Vec<u8>; 4] {
    let every =
        |step: usize| (1..=len).map(|at| if at.is_multiple_of(step) { 0 } else { 9 }).collect();
    [vec![0xff; len], vec![0; len], every(254), every(255)]
}

#[test]
fn every_packet_comes_back_however_the_line_splits_it() {
    let step = if cfg!(miri) { 97 } else { 1 };
    let mut decoder = LineDecoder::new();
    for len in (1..=PACKET_LIMIT).step_by(step) {
        for packet in patterns(len) {
            let frame = LineFrame::new(&packet).expect("frame");
            let bytes = frame.as_bytes();
            let (last, rest) = bytes.split_last().expect("bytes");
            assert_eq!((rest[0], *last), (0, 0));
            assert!(!rest[1..].contains(&0), "a zero only ends a frame");
            assert!(bytes.len() <= LineFrame::LIMIT);
            let (head, tail) = bytes.split_at(len / 2);
            assert_eq!(decode(&mut decoder, head), NONE);
            assert_eq!(decode(&mut decoder, tail), [packet]);
        }
    }
    assert!(LineFrame::new(&[]).is_err() && LineFrame::new(&[1; PACKET_LIMIT + 1]).is_err());
}

#[test]
fn known_frames() {
    let vectors: [(&[u8], &[u8]); 4] = [
        (&[0], &[0, 1, 1, 0]),
        (&[1, 2, 0, 3], &[0, 3, 1, 2, 2, 3, 0]),
        (&[0, 0], &[0, 1, 1, 1, 0]),
        (&[5, 0], &[0, 2, 5, 1, 0]),
    ];
    for (packet, frame) in vectors {
        assert_eq!(LineFrame::new(packet).expect("frame").as_bytes(), frame);
    }
}

/// Damage costs the frame it hits and no other one.
#[test]
fn damage_does_not_spread() {
    let packet = [1, 0, 2, 3, 0, 0, 4];
    let frame = LineFrame::new(&packet).expect("frame");
    let good = frame.as_bytes();
    for at in 0..good.len() {
        for change in [0x01, 0x80, 0xff] {
            let mut changed = good.to_vec();
            changed[at] ^= change;
            let mut lost = good.to_vec();
            lost.remove(at);
            for bad in [&changed, &lost, &good[..at].to_vec()] {
                let got = decode(&mut LineDecoder::new(), &[good, bad, good].concat());
                assert_eq!((&got[0][..], &got[got.len() - 1][..]), (&packet[..], &packet[..]));
                assert!(got.len() <= 4);
            }
        }
    }
}

#[test]
fn noise_and_overlong_frames_are_skipped() {
    let mut decoder = LineDecoder::new();
    assert_eq!(decode(&mut decoder, &[3, 1, 2]), NONE, "not from the start");
    let long = [&[0][..], &[0xff; 4000], &[0]].concat();
    assert_eq!(decode(&mut decoder, &long), NONE);
    assert_eq!(decode(&mut decoder, &[0, 0, 0, 5, 1, 0]), NONE, "empty and cut frames");
    let frame = LineFrame::new(b"after").expect("frame");
    assert_eq!(decode(&mut decoder, frame.as_bytes()), [b"after"]);
}
