use super::u64_from_usize;

#[kani::proof]
fn u64_from_usize_is_lossless() {
    let value: usize = kani::any();
    let widened = u64_from_usize(value);
    assert_eq!(usize::try_from(widened), Ok(value));
}
