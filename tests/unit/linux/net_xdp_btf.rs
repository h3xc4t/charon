use super::*;

/// Type information with one record of each kind, then the function `wanted`.
fn sample() -> Vec<u8> {
    let names = b"\0wanted_not\0wanted\0";
    let mut records = Vec::new();
    let mut record = |name: u32, kind: u32, count: u32, rest: usize| {
        for word in [name, kind << 24 | count, 0] {
            records.extend_from_slice(&word.to_ne_bytes());
        }
        // Bytes that would be a function if a length were wrong.
        records.extend(core::iter::repeat_n(12, rest));
    };
    for (kind, count, rest) in [
        (1, 0, 4),
        (2, 0, 0),
        (3, 0, 12),
        (4, 2, 24),
        (5, 3, 36),
        (6, 2, 16),
        (7, 0, 0),
        (8, 0, 0),
        (9, 0, 0),
        (10, 0, 0),
        (11, 0, 0),
        (13, 3, 24),
        (14, 0, 4),
        (15, 2, 24),
        (16, 0, 0),
        (17, 0, 4),
        (18, 0, 0),
        (19, 2, 24),
    ] {
        // The name is the function's: only its kind tells it apart.
        record(12, kind, count, rest);
    }
    record(1, 12, 0, 0);
    record(12, 12, 0, 0);
    let len = |bytes: &[u8]| u32::try_from(bytes.len()).expect("short");
    let mut types = 0xeb9f_u16.to_ne_bytes().to_vec();
    types.extend([1, 0]);
    for word in [24, 0, len(&records), len(&records), len(names)] {
        types.extend_from_slice(&word.to_ne_bytes());
    }
    types.extend(records);
    types.extend_from_slice(names);
    types
}

#[test]
fn a_function_is_found_behind_every_kind() {
    let types = sample();
    assert_eq!(find(&types, "wanted_not"), Some(19));
    assert_eq!(find(&types, "wanted"), Some(20));
    assert_eq!(find(&types, "want"), None);
    assert_eq!(find(&types, "missing"), None);
}

#[test]
fn cut_or_foreign_bytes_name_no_function() {
    let types = sample();
    for len in 0..types.len() {
        assert_eq!(find(&types[..len], "wanted"), None, "{len}");
    }
    let mut foreign = types;
    foreign[0] ^= 1;
    assert_eq!(find(&foreign, "wanted"), None);
}
