use core::time::Duration;

use super::*;

#[kani::proof]
fn usize_from_is_lossless() {
    let value: u32 = kani::any();
    assert_eq!(u32::try_from(usize_from(value)), Ok(value));
}

#[kani::proof]
fn split_u64_recombines() {
    let value: u64 = kani::any();
    let (low, high) = split_u64(value);
    assert_eq!(u64::from(high) << 32 | u64::from(low), value);
}

/// Rounded up, never early, by less than a millisecond, and to a whole
/// millisecond unless that would pass `Duration::MAX`.
#[kani::proof]
fn round_up_to_millis_never_fires_early() {
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let duration = Duration::new(kani::any(), nanos);
    let rounded = round_up_to_millis(duration);
    assert!(rounded >= duration);
    assert!(rounded >= Duration::from_millis(1));
    if duration.checked_add(Duration::from_millis(1)).is_some()
        && duration >= Duration::from_millis(1)
    {
        assert_eq!(rounded.subsec_nanos() % 1_000_000, 0);
        assert!(rounded - duration < Duration::from_millis(1));
    }
}

/// `Some(index)` exactly for the address of element `index`, for one
/// element size. Symbolic 64-bit division is beyond the solver, so the
/// size is a constant per harness: `OVERLAPPED`'s 32 bytes, plus an odd
/// and a page-sized one.
fn element_index_is_exact<const SIZE: usize>() {
    let (base, entry, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
    let at = |index: usize| index.checked_mul(SIZE).and_then(|offset| base.checked_add(offset));
    if let Some(index) = element_index(base, entry, SIZE, len) {
        assert!(index < len);
        assert_eq!(at(index), Some(entry));
    }
    let index: usize = kani::any();
    kani::assume(index < len);
    if let Some(address) = at(index) {
        assert_eq!(element_index(base, address, SIZE, len), Some(index));
    }
}

#[kani::proof]
fn element_index_is_exact_for_overlapped() {
    element_index_is_exact::<32>();
}

#[kani::proof]
fn element_index_is_exact_for_odd_sizes() {
    element_index_is_exact::<3>();
}

#[kani::proof]
fn element_index_is_exact_for_pages() {
    element_index_is_exact::<4096>();
}

#[kani::proof]
fn element_index_rejects_zero_sizes() {
    assert_eq!(element_index(kani::any(), kani::any(), 0, kani::any()), None);
}
