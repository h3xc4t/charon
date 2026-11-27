use super::*;

/// `from_bits_truncate` masks out every unknown bit and preserves every
/// known flag bit over all `u32` inputs.
#[kani::proof]
fn from_bits_truncate_preserves_known_bits_only() {
    let raw: u32 = kani::any();
    let caps = HardwareCaps::from_bits_truncate(raw);
    assert!(HardwareCaps::all().contains(caps));
    assert_eq!(caps.bits(), raw & HardwareCaps::all().bits());
    assert_eq!(HardwareCaps::from_bits(caps.bits()), Some(caps));
}

/// `prefers_aes_gcm` holds for arbitrary flag sets if and only if both
/// `AES` and `PCLMUL` are set.
#[kani::proof]
fn prefers_aes_gcm_iff_aes_and_pclmul() {
    let raw: u32 = kani::any();
    let caps = HardwareCaps::from_bits_truncate(raw);
    assert_eq!(
        caps.prefers_aes_gcm(),
        caps.contains(HardwareCaps::AES) && caps.contains(HardwareCaps::PCLMUL)
    );
}

/// `has_simd` matches its constituent flags over all `u32` inputs.
#[kani::proof]
fn has_simd_matches_constituent_flags() {
    let raw: u32 = kani::any();
    let caps = HardwareCaps::from_bits_truncate(raw);
    assert_eq!(
        caps.has_simd(),
        caps.contains(HardwareCaps::AVX2)
            || caps.contains(HardwareCaps::AVX512)
            || caps.contains(HardwareCaps::NEON)
    );
}
