use super::*;

#[test]
fn the_probe_is_taken_once_and_kept() {
    let probed = Probed::new();
    let first = probed.get();
    assert_eq!(first, HardwareCaps::probe());
    assert_eq!(probed.0.load(Ordering::Relaxed), first.bits() | Probed::DONE);
    assert_eq!(probed.get(), first, "the kept answer");
    // A kept answer is returned as it is, without probing again.
    let kept = Probed(AtomicU32::new(HardwareCaps::RDMA.bits() | Probed::DONE));
    assert_eq!(kept.get(), HardwareCaps::RDMA);
    // An empty answer is kept too: `DONE` tells it from no probe.
    let none = Probed(AtomicU32::new(Probed::DONE));
    assert_eq!(none.get(), HardwareCaps::empty());
}

#[test]
fn probe_runs_without_error_and_stays_consistent() {
    let caps = HardwareCaps::probe();
    assert!(HardwareCaps::all().contains(caps));
    assert_eq!(caps.prefers_aes_gcm(), caps.contains(HardwareCaps::AES | HardwareCaps::PCLMUL));
    assert_eq!(
        caps.has_simd(),
        caps.intersects(HardwareCaps::AVX2 | HardwareCaps::AVX512 | HardwareCaps::NEON)
    );
}

#[test]
fn prefers_aes_gcm_requires_both_aes_and_pclmul() {
    assert!(!HardwareCaps::empty().prefers_aes_gcm());
    assert!(!HardwareCaps::AES.prefers_aes_gcm());
    assert!(!HardwareCaps::PCLMUL.prefers_aes_gcm());
    assert!(!(HardwareCaps::AES | HardwareCaps::AVX2 | HardwareCaps::SHA2).prefers_aes_gcm());
    assert!((HardwareCaps::AES | HardwareCaps::PCLMUL).prefers_aes_gcm());
    assert!((HardwareCaps::AES | HardwareCaps::PCLMUL | HardwareCaps::AVX512).prefers_aes_gcm());
}

#[test]
fn has_simd_covers_avx2_avx512_and_neon_only() {
    assert!(!HardwareCaps::empty().has_simd());
    assert!(!(HardwareCaps::AES | HardwareCaps::PCLMUL | HardwareCaps::SHA2).has_simd());
    assert!(!(HardwareCaps::KTLS | HardwareCaps::DMA_HEAP | HardwareCaps::RDMA).has_simd());
    assert!(HardwareCaps::AVX2.has_simd());
    assert!(HardwareCaps::AVX512.has_simd());
    assert!(HardwareCaps::NEON.has_simd());
    assert!((HardwareCaps::AVX2 | HardwareCaps::NEON).has_simd());
}

#[test]
fn usable_entry_name_filters_empty_and_dot_entries() {
    assert!(!is_usable_entry_name(b""));
    assert!(!is_usable_entry_name(b"."));
    assert!(!is_usable_entry_name(b".."));
    assert!(is_usable_entry_name(b"mlx5_0"));
    assert!(is_usable_entry_name(b".hidden"));
    assert!([b".".as_slice(), b"irdma0".as_slice()].into_iter().any(is_usable_entry_name));
    assert!(
        ![b"".as_slice(), b".".as_slice(), b"..".as_slice()].into_iter().any(is_usable_entry_name)
    );
}
