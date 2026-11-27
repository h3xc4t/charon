use core::num::NonZeroUsize;

use super::*;

fn align_4k_512() -> DirectAlign {
    DirectAlign::from_usize(4096, 512, 512).expect("valid power-of-two alignments")
}

#[test]
fn rejects_zero_and_non_power_of_two_alignments() {
    assert_eq!(DirectAlign::from_usize(0, 512, 512), Err(ErrorKind::InvalidInput));
    assert_eq!(DirectAlign::from_usize(4096, 0, 512), Err(ErrorKind::InvalidInput));
    assert_eq!(DirectAlign::from_usize(4096, 512, 0), Err(ErrorKind::InvalidInput));

    assert_eq!(DirectAlign::from_usize(3, 512, 512), Err(ErrorKind::InvalidInput));
    assert_eq!(DirectAlign::from_usize(4096, 513, 512), Err(ErrorKind::InvalidInput));
    assert_eq!(DirectAlign::from_usize(4096, 512, 1000), Err(ErrorKind::InvalidInput));

    let three = NonZeroUsize::new(3).expect("non-zero");
    let four_k = NonZeroUsize::new(4096).expect("non-zero");
    assert_eq!(DirectAlign::new(three, four_k, four_k), Err(ErrorKind::InvalidInput));
}

#[test]
fn accepts_exact_and_multiple_alignments() {
    let align = align_4k_512();
    let aligned_ptr = core::ptr::without_provenance::<u8>(8192);
    assert_eq!(align.check_single(aligned_ptr, 1024, 1536), Ok(()));
}

#[test]
fn rejects_unaligned_ptr_offset_and_len() {
    let align = align_4k_512();
    let aligned_ptr = core::ptr::without_provenance::<u8>(4096);
    let unaligned_ptr = core::ptr::without_provenance::<u8>(4096 + 8);

    assert_eq!(align.check_single(unaligned_ptr, 512, 0), Err(ErrorKind::InvalidInput));
    assert_eq!(align.check_single(aligned_ptr, 512, 1), Err(ErrorKind::InvalidInput));
    assert_eq!(align.check_single(aligned_ptr, 511, 0), Err(ErrorKind::InvalidInput));
}

#[test]
fn zero_len_still_enforces_pointer_and_offset_alignment() {
    let align = align_4k_512();
    let aligned_ptr = core::ptr::without_provenance::<u8>(4096);
    let dangling_one = core::ptr::without_provenance::<u8>(1);

    assert_eq!(align.check_single(aligned_ptr, 0, 512), Ok(()));
    assert_eq!(align.check_single(dangling_one, 0, 512), Err(ErrorKind::InvalidInput));
    assert_eq!(align.check_single(aligned_ptr, 0, 511), Err(ErrorKind::InvalidInput));
}

#[test]
fn enforces_optional_max_io_bytes() {
    let max = NonZeroUsize::new(4096).expect("non-zero");
    let align = align_4k_512().with_max_io_bytes(Some(max));
    let aligned_ptr = core::ptr::without_provenance::<u8>(4096);

    assert_eq!(align.max_io_bytes(), Some(max));
    assert_eq!(align.check_single(aligned_ptr, 0, 0), Ok(()));
    assert_eq!(align.check_single(aligned_ptr, 4096, 0), Ok(()));
    assert_eq!(align.check_single(aligned_ptr, 4096 + 512, 0), Err(ErrorKind::InvalidInput));
}
