use core::time::Duration;

use super::*;

#[kani::proof]
fn iova_extent_has_whole_pages_and_no_wrapping_end() {
    let (capacity, offset, page): (usize, u64, usize) = (kani::any(), kani::any(), kani::any());
    if let Some(length) = aligned_extent(capacity, offset, page) {
        assert!(capacity != 0 && isize::try_from(capacity).is_ok());
        assert!(page.is_power_of_two());
        assert_eq!(length, u64::try_from(capacity).unwrap());
        assert_eq!(capacity % page, 0);
        assert_eq!(offset % u64::try_from(page).unwrap(), 0);
        assert!(offset.checked_add(length).is_some());
    }
}

#[kani::proof]
fn netmap_buffer_offset_stays_in_the_mapping() {
    let (base, size, index, mapped): (usize, usize, u32, usize) =
        (kani::any(), kani::any(), kani::any(), kani::any());
    if let Some(offset) = netmap_buffer_offset(base, size, index, mapped) {
        assert!(index >= 2);
        assert!(offset >= base);
        assert!(offset.checked_add(size).is_some_and(|end| end <= mapped));
    }
}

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

/// For every address, length and power-of-two page up to 2 MiB: an
/// accepted range starts on a page, spans whole pages, holds the whole
/// buffer, and reaches past it only within the buffer's first and last
/// page, and only when rounding was asked for. Negative control:
/// dropping the `round_out` check lets a buffer that is not whole pages
/// through unrounded, which fails the exactness assertion.
#[kani::proof]
fn page_span_covers_the_buffer_in_whole_pages() {
    let address: usize = kani::any();
    let capacity: usize = kani::any();
    let shift: u32 = kani::any();
    kani::assume(shift <= 21);
    let page = 1_usize << shift;
    let round_out: bool = kani::any();
    let Some((start, len)) = page_span(address, capacity, page, round_out) else {
        return;
    };
    let len = usize_from(len);
    let end = start + len;
    let mask = page - 1;
    assert_eq!(start & mask, 0);
    assert_eq!(len & mask, 0);
    assert!(capacity > 0);
    assert!(start <= address && address + capacity <= end);
    assert!(address - start < page && end - (address + capacity) < page);
    if !round_out {
        assert!(start == address && end == address + capacity);
    }
}
