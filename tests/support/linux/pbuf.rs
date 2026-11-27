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

#[cfg(not(miri))]
impl KernelPbufRing {
    /// Marks `buf_id` as acquired without wrapping it in a [`LeasedBuf`].
    pub(crate) fn acquire_raw(&mut self, buf_id: u16) -> Result<(), PbufError> {
        self.book.get_mut().acquire(buf_id)
    }

    /// Pointer to buffer `buf_id` for leak verification tests.
    pub(in crate::sys::pbuf) fn test_buf_ptr(&self, buf_id: u16) -> Option<NonNull<u8>> {
        self.slab.buf_ptr(buf_id)
    }
}
