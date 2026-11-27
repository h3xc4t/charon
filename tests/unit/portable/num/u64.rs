use super::u64_from_usize;

#[test]
fn u64_from_usize_preserves_extremes() {
    assert_eq!(u64_from_usize(0), 0);
    assert_eq!(u64_from_usize(1), 1);
    assert_eq!(u64_from_usize(usize::MAX), usize::MAX.try_into().unwrap_or(u64::MAX));
    // Exact round-trip back to usize.
    assert_eq!(usize::try_from(u64_from_usize(usize::MAX)), Ok(usize::MAX));
}
