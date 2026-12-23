use super::filter::Instruction;
use super::*;

const A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

fn pair(vlan: u16) -> [EthernetLink; 2] {
    let vlan = NonZeroU16::new(vlan);
    [EthernetLink::new(A, B, vlan).expect("a"), EthernetLink::new(B, A, vlan).expect("b")]
}

fn refused<T: core::fmt::Debug>(result: Result<T, Error>) -> bool {
    result.expect_err("refusal").kind() == ErrorKind::InvalidInput
}

/// Run a filter over a frame, as the kernel does.
fn keeps(program: &[Instruction], frame: &[u8]) -> bool {
    let mut steps = program.iter();
    let mut value = 0;
    loop {
        let step = steps.next().expect("a verdict");
        let bytes = usize::try_from(step.value).ok().and_then(|at| frame.get(at..));
        match step.code {
            0x20 | 0x28 => {
                let len = if step.code == 0x20 { 4 } else { 2 };
                let Some(bytes) = bytes.and_then(|bytes| bytes.get(..len)) else { return false };
                value = bytes.iter().fold(0, |all, byte| (all << 8) | u32::from(*byte));
            }
            0x15 => {
                for _ in 0..if value == step.value { step.yes } else { step.no } {
                    steps.next().expect("a jump inside the program");
                }
            }
            0x06 => return step.value != 0,
            code => panic!("instruction {code:#x}"),
        }
    }
}

#[test]
fn links_name_two_stations() {
    let new = |local, peer, vlan| EthernetLink::new(local, peer, NonZeroU16::new(vlan));
    assert!(refused(new(A, A, 0)));
    for bad in [[0; 6], [0xff; 6], [1, 0, 0x5e, 0, 0, 1]] {
        assert!(refused(new(A, bad, 0)) && refused(new(bad, A, 0)));
    }
    assert!(refused(new(A, B, 4095)));
    assert_eq!(new(A, B, 4094).expect("link").vlan(), NonZeroU16::new(4094));
}

#[test]
fn the_wire_format() {
    let [a, _] = pair(0);
    let frame = a.encode(b"hi").expect("frame");
    let mut expected = vec![2, 0, 0, 0, 0, 0xb, 2, 0, 0, 0, 0, 0xa];
    expected.extend([0x88, 0xb5, 0x43, 1, 0, 2, b'h', b'i']);
    expected.resize(60, 0);
    assert_eq!(frame.as_bytes(), expected);
    let [a, _] = pair(5);
    let frame = a.encode(&[7; PACKET_LIMIT]).expect("frame");
    assert_eq!(frame.as_bytes().len(), EthernetLink::FRAME_LIMIT);
    assert_eq!(frame.as_bytes()[12..22], [0x81, 0, 0, 5, 0x88, 0xb5, 0x43, 1, 4, 0xb0]);
}

#[test]
fn packets_of_every_length_cross() {
    for vlan in [0, 5] {
        let [a, b] = pair(vlan);
        for len in 1..=PACKET_LIMIT {
            let packet = vec![0xa5; len];
            let frame = a.encode(&packet).expect("frame");
            assert_eq!(b.decode(frame.as_bytes()), Ok(&packet[..]));
            assert!(keeps(&b.filter(), frame.as_bytes()));
        }
        assert!(refused(a.encode(&[])) && refused(a.encode(&[0; PACKET_LIMIT + 1])));
    }
}

#[test]
fn frames_that_do_not_belong_are_refused() {
    for vlan in [0, 5] {
        let [a, b] = pair(vlan);
        let frame = a.encode(&[9; 100]).expect("frame");
        let frame = frame.as_bytes();
        // Its own frame, seen again.
        assert!(refused(a.decode(frame)) && !keeps(&a.filter(), frame));
        for end in 0..frame.len() {
            assert!(refused(b.decode(&frame[..end])), "{end} bytes");
        }
        let packet = frame.len() - 100;
        for at in 0..packet {
            let mut bad = frame.to_vec();
            bad[at] ^= 1;
            // The tag's first four control bits are a priority.
            let priority = vlan != 0 && at == 14;
            bad[at] ^= if priority { 0x20 } else { 0 };
            assert!(refused(b.decode(&bad)), "byte {at}");
        }
        assert!(refused(b.decode(&[frame, &[0]].concat())), "a long frame has no padding");
    }
}

#[test]
fn padding_may_hold_anything() {
    let [a, b] = pair(0);
    let mut frame = a.encode(b"x").expect("frame").as_bytes().to_vec();
    frame[19..].fill(0xee);
    assert_eq!(b.decode(&frame), Ok(&b"x"[..]));
    frame.resize(64, 1);
    assert_eq!(b.decode(&frame), Ok(&b"x"[..]));
    frame.push(1);
    assert!(refused(b.decode(&frame)));
}

#[test]
fn vlans_do_not_mix() {
    let [plain, five, six] = [0, 5, 6].map(pair);
    let packet = &[3; 80][..];
    let untagged = plain[0].encode(packet).expect("frame");
    let tagged = five[0].encode(packet).expect("frame");
    let (untagged, tagged) = (untagged.as_bytes(), tagged.as_bytes());
    assert!(refused(plain[1].decode(tagged)));
    assert!(refused(six[1].decode(tagged)));
    assert!(refused(five[1].decode(untagged)));
    // The device took the tag off.
    assert_eq!(five[1].decode_with(Some(0xe005), untagged), Ok(packet));
    assert!(refused(five[1].decode_with(Some(6), untagged)));
    assert!(refused(plain[1].decode_with(Some(5), untagged)));
    // Two tags.
    assert!(refused(five[1].decode_with(Some(5), tagged)));
    // A priority without a VLAN.
    assert_eq!(plain[1].decode_with(Some(0xe000), untagged), Ok(packet));
    let mut priority = tagged.to_vec();
    priority[14..16].copy_from_slice(&[0xe0, 0]);
    assert_eq!(plain[1].decode(&priority), Ok(packet));
}

#[test]
fn the_filter_drops_other_traffic() {
    let [a, b] = pair(0);
    let frame = a.encode(b"x").expect("frame").as_bytes().to_vec();
    for at in 0..14 {
        let mut other = frame.clone();
        other[at] ^= 1;
        assert!(!keeps(&b.filter(), &other), "byte {at}");
    }
    let mut tagged = pair(5)[0].encode(b"x").expect("frame").as_bytes().to_vec();
    assert!(keeps(&b.filter(), &tagged));
    tagged[17] ^= 1;
    assert!(!keeps(&b.filter(), &tagged), "another protocol behind a tag");
    assert!(!keeps(&b.filter(), &frame[..13]));
}
