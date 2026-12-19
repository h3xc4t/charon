use super::*;

#[kani::proof]
fn checksum_width_matches_algorithm() {
    let seed: u64 = kani::any();
    let alg = match kani::any::<u8>() {
        0 => ChecksumAlgorithm::Crc32,
        1 => ChecksumAlgorithm::Crc32c,
        2 => ChecksumAlgorithm::Adler32,
        3 => ChecksumAlgorithm::XxHash64 { seed },
        _ => ChecksumAlgorithm::Xxh3_64 { seed },
    };
    let val: u64 = kani::any();
    let bounded = if alg.bit_width() == 32 { val & u64::from(u32::MAX) } else { val };
    let c = Checksum::new(alg, bounded);
    assert_eq!(c.algorithm(), alg);
    assert_eq!(c.as_u64(), bounded);
    if alg.bit_width() == 32 {
        assert_eq!(c.as_u32(), Some(bounded as u32));
    } else {
        assert_eq!(c.as_u32(), None);
    }
}

/// Negative control verifying Kani reports assertion failures.
#[kani::proof]
#[kani::should_panic]
fn checksum_negative_control_panics_on_impossible_width() {
    let w = ChecksumAlgorithm::Crc32.bit_width();
    assert_eq!(w, 64, "intentional negative control");
}
