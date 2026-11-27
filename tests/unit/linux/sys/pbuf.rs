use super::*;

#[cfg(target_os = "linux")]
#[test]
fn cqe_buffer_id_and_ring_slot_layout_preserve_tail_at_slot_zero() {
    use rustix::io_uring::{IORING_CQE_BUFFER_SHIFT, IoringCqeFlags, io_uring_buf};

    assert_eq!(cqe_buffer_id(IoringCqeFlags::empty()), None);
    assert_eq!(cqe_buffer_id(IoringCqeFlags::MORE), None);
    let raw_flags = IoringCqeFlags::BUFFER.bits() | (0x1234_u32 << IORING_CQE_BUFFER_SHIFT);
    assert_eq!(cqe_buffer_id(IoringCqeFlags::from_bits_retain(raw_flags)), Some(0x1234));

    // Verify under Miri that writing slot 0 + tail does not clobber tail and
    // respects strict provenance and alignment.
    let backing = BufferSlab::new(4, size_of::<io_uring_buf>()).expect("ring backing");
    let ring_base = backing.buf_ptr(0).expect("base");
    let target = BufferSlab::new(1, 64).expect("target");
    let buf_ptr = target.buf_ptr(0).expect("buf ptr");

    // SAFETY: `backing` is `4 * 16 = 64` zeroed bytes aligned to 4096 under
    // Miri / base page outside Miri, and owned exclusively here.
    unsafe { linux::test_helpers::write_slot_and_tail(ring_base, 0, buf_ptr, 64, 7, 1) };
    // Then overwrite slot 0 again (as on wraparound) with `tail = 5`.
    // SAFETY: as above.
    unsafe { linux::test_helpers::write_slot_and_tail(ring_base, 0, buf_ptr, 64, 9, 5) };

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "backing is page-aligned (4096) for io_uring_buf (align 8)"
    )]
    // SAFETY: reading fields we just wrote in `backing`.
    let entry0 = unsafe { ring_base.as_ptr().cast::<io_uring_buf>().read() };
    assert_eq!(entry0.addr.ptr, buf_ptr.as_ptr().cast());
    assert_eq!(entry0.len, 64);
    assert_eq!(entry0.bid, 9);
    assert_eq!(entry0.resv, 5, "slot 0 resv holds tail == 5 intact");
}
