use super::*;

/// Whatever a descriptor says, its bytes lie inside one receive frame.
#[kani::proof]
fn received_bytes_stay_inside_one_frame() {
    let (address, len) = kani::any();
    let frames = kani::any_where(|frames| *frames <= 1 << 15);
    if let Some(range) = place(address, len, frames) {
        assert_eq!(range.len(), usize_from(len));
        assert!(range.end <= usize_from(frames) * usize_from(CHUNK));
        assert!(range.is_empty() || range.start / 4096 == (range.end - 1) / 4096);
    }
}

/// Negative control: a descriptor inside the receive memory can still span frames.
#[kani::proof]
#[kani::should_panic]
fn a_bound_on_the_memory_is_not_enough() {
    let (address, len): (u64, u32) = kani::any();
    kani::assume(address.checked_add(u64::from(len)).is_some_and(|end| end <= 4 * 4096));
    assert!(place(address, len, 4).is_some());
}
