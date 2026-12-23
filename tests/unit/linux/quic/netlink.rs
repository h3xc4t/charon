use super::*;

const FROM: NonZeroU32 = NonZeroU32::new(7).unwrap();

fn message(packet: &[u8]) -> Vec<u8> {
    let (message, len) = encode(packet, FROM, 0x0102_0304).expect("encode");
    message.get(..len).expect("length").to_vec()
}

#[test]
fn packets_round_trip_padded_to_four_bytes() {
    for len in [1, 2, 3, 4, 5, 1199, PACKET_LIMIT] {
        let packet = vec![9; len];
        let bytes = message(&packet);
        assert_eq!(bytes.len(), 16 + len.next_multiple_of(4));
        assert_eq!(decode(&bytes, FROM), Ok((0x0102_0304, packet.as_slice())));
    }
    assert!(encode(&[], FROM, 0).is_err());
    assert!(encode(&[0; PACKET_LIMIT + 1], FROM, 0).is_err());
}

#[test]
fn only_one_canonical_message_from_the_peer_is_accepted() {
    let good = message(b"hello");
    assert!(decode(&good, FROM).is_ok());
    assert!(decode(&good, NonZeroU32::MIN).is_err(), "another port");
    for (what, bytes) in [
        ("nothing", vec![]),
        ("a short header", good.get(..15).expect("prefix").to_vec()),
        ("no padding", good.get(..21).expect("prefix").to_vec()),
        ("a cut packet", good.get(..20).expect("prefix").to_vec()),
        ("a second message", [good.clone(), good.clone()].concat()),
        ("a trailing word", [good.clone(), vec![0; 4]].concat()),
        ("no packet", message(&[1]).get(..16).expect("header").to_vec()),
    ] {
        assert!(decode(&bytes, FROM).is_err(), "{what}");
    }
    // Length, type, flags, port and padding. The token is free.
    for at in [0, 1, 4, 5, 6, 7, 12, 15, 21, 23] {
        let mut bytes = good.clone();
        *bytes.get_mut(at).expect("byte") ^= 0x10;
        assert!(decode(&bytes, FROM).is_err(), "byte {at}");
    }
    let mut empty = message(&[1]).get(..16).expect("header").to_vec();
    empty.splice(..4, 16_u32.to_ne_bytes());
    assert!(decode(&empty, FROM).is_err(), "an empty packet");
}
