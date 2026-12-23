use super::*;

#[test]
fn every_length_round_trips() {
    for len in 1..=PACKET_LIMIT {
        let (id, size) = encode(len).expect("length");
        assert_eq!(size, 24 + u32::try_from(len.next_multiple_of(4)).expect("size"));
        assert_eq!(decode(id, size), Some(len));
        assert_eq!(decode(id, size + 4), None);
        assert_eq!(decode(id ^ (1 << 16), size), None);
    }
    assert_eq!(decode(KIND, 24), None);
    let (id, size) = encode(PACKET_LIMIT + 1).expect("length");
    assert_eq!(decode(id, size), None);
}
