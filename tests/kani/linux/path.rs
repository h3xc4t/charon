use super::*;

/// What a worker writes through the raw address is what the engine
/// reads back, and the buffer is freed once.
#[cfg(target_os = "linux")]
#[kani::proof]
fn metadata_buffers_hold_what_was_written() {
    let buf = MetadataBuf::try_new().expect("allocate");
    let raw = buf.raw();
    let moved = buf;
    // SAFETY: every field of `struct statx` is an integer, for which
    // zero is valid.
    let mut value: StatStorage = unsafe { core::mem::zeroed() };
    value.stx_size = kani::any();
    value.stx_mask = kani::any();
    // SAFETY: nothing else accesses the buffer.
    unsafe { raw.write(value) };
    // SAFETY: the buffer was just written in full.
    let read = unsafe { moved.read() };
    assert_eq!(read.stx_size, value.stx_size);
    assert_eq!(read.stx_mask, value.stx_mask);
}
