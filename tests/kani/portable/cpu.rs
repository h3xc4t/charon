use super::halves;

/// The halves cover the copy exactly, and differ by at most a byte, so
/// splitting ends.
#[kani::proof]
fn halves_cover_exactly() {
    let len: u32 = kani::any();
    let (low, high) = halves(len);
    assert_eq!(u64::from(low) + u64::from(high), u64::from(len));
    assert!(low <= high && high - low <= 1);
}
