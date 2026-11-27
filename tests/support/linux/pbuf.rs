use super::*;

/// Exposes `write_buf_entry` and `store_ring_tail` for pure layout tests.
///
/// # Safety
///
/// `ring_base` must point to an aligned, mapped `io_uring_buf_ring`
/// holding more than `slot` entries, exclusively owned by the test.
pub(crate) unsafe fn write_slot_and_tail(
    ring_base: NonNull<u8>,
    slot: u16,
    addr: NonNull<u8>,
    len: u32,
    bid: u16,
    tail: u16,
) {
    // SAFETY: forwarded to caller's test contract.
    unsafe { write_buf_entry(ring_base, slot, addr, len, bid) };
    // SAFETY: forwarded to caller's test contract.
    unsafe { store_ring_tail(ring_base, tail) };
}
