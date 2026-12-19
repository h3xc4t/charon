use super::*;

#[cfg(target_arch = "aarch64")]
#[test]
fn apple_silicon_refuses_explicit_superpages() {
    let result = Slab::new(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge);
    assert_eq!(result.expect_err("unsupported on XNU arm64").kind(), ErrorKind::Unsupported);
}

#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "requires Intel macOS with an available superpage"]
fn intel_superpage_slab_is_writable() {
    let slab = Slab::new(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge).expect("superpage");
    let mut buffer = IoBuf::new(slab.take().expect("slice"));
    assert_eq!(buffer.page_size(), PageSize::Huge);
    assert!(buffer.contiguous());
    assert_eq!(buffer.fill_from(b"superpage"), 9);
    assert_eq!(buffer.as_slice(), b"superpage");
}
