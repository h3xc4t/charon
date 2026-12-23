use super::*;

/// One record as the kernel writes it, `kept` bytes of a longer frame.
fn record(frame: &[u8], length: usize) -> Vec<u8> {
    let header = (STAMP + 10).next_multiple_of(ALIGNMENT);
    let word = |value: usize| u32::try_from(value).expect("length").to_ne_bytes();
    let mut bytes = vec![0; STAMP];
    bytes.extend(word(frame.len()));
    bytes.extend(word(length));
    bytes.extend(u16::try_from(header).expect("header").to_ne_bytes());
    bytes.resize(header, 0);
    bytes.extend(frame);
    bytes
}

#[test]
fn requests_match_the_headers() {
    let interface = if cfg!(target_os = "netbsd") { 0x8090_426c } else { 0x8020_426c };
    let expected = [
        (GET_BATCH, 0x4004_4266),
        (SET_BATCH, 0xc004_4266),
        (GET_LINK, 0x4004_426a),
        (SET_INTERFACE, interface),
        (SET_IMMEDIATE, 0x8004_4270),
        (SET_COMPLETE, 0x8004_4275),
    ];
    for (request, value) in expected {
        assert_eq!(request, value);
    }
    if cfg!(target_pointer_width = "64") {
        assert_eq!(SET_FILTER, 0x8010_4267);
    }
}

#[test]
fn a_batch_splits_into_frames() {
    let mut batch = record(b"first", 5);
    batch.resize(batch.len().next_multiple_of(ALIGNMENT), 0xff);
    batch.extend(record(b"cut", 9));
    batch.resize(batch.len().next_multiple_of(ALIGNMENT), 0xff);
    batch.extend(record(b"last one", 8));
    let mut found = Vec::new();
    let mut rest = &batch[..];
    while !rest.is_empty() {
        let (frame, taken) = split(rest);
        assert!(taken > 0);
        found.push(frame);
        rest = rest.get(taken..).unwrap_or(&[]);
    }
    assert_eq!(found, [Some(&b"first"[..]), None, Some(b"last one")]);
}

#[test]
fn a_malformed_record_ends_the_batch() {
    let good = record(b"frame", 5);
    for end in 1..good.len() {
        assert_eq!(split(&good[..end]), (None, end));
    }
    let mut short_header = good.clone();
    short_header[STAMP + 8..STAMP + 10].fill(0);
    assert_eq!(split(&short_header), (None, good.len()));
    let mut huge = good.clone();
    huge[STAMP..STAMP + 4].fill(0xff);
    assert_eq!(split(&huge), (None, good.len()));
}
