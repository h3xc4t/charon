use core::num::NonZeroUsize;

use super::*;

#[kani::proof]
fn direct_alignment_enforces_mem_offset_and_len() {
    let mem_shift: u32 = kani::any();
    let offset_shift: u32 = kani::any();
    let len_shift: u32 = kani::any();
    kani::assume(mem_shift <= 16);
    kani::assume(offset_shift <= 16);
    kani::assume(len_shift <= 16);

    let Some(mem_align) = NonZeroUsize::new(1_usize << mem_shift) else {
        unreachable!();
    };
    let Some(offset_align) = NonZeroUsize::new(1_usize << offset_shift) else {
        unreachable!();
    };
    let Some(len_align) = NonZeroUsize::new(1_usize << len_shift) else {
        unreachable!();
    };

    let Ok(mut align) = DirectAlign::new(mem_align, offset_align, len_align) else {
        unreachable!("every 1usize << shift is a power of two");
    };

    let has_max: bool = kani::any();
    let max_raw: usize = kani::any();
    kani::assume(max_raw > 0);
    let max_io = if has_max { NonZeroUsize::new(max_raw) } else { None };
    align = align.with_max_io_bytes(max_io);

    let addr: usize = kani::any();
    let len: usize = kani::any();
    let offset: u64 = kani::any();

    let ptr = core::ptr::without_provenance::<u8>(addr);
    let res = align.check_single(ptr, len, offset);

    let mem_ok = (addr % mem_align.get()) == 0;
    let len_ok = (len % len_align.get()) == 0;
    let max_ok = match max_io {
        Some(max) => len <= max.get(),
        None => true,
    };
    let off_ok = (offset % u64_from_usize(offset_align.get())) == 0;
    let expected_ok = mem_ok && len_ok && max_ok && off_ok;

    assert_eq!(res.is_ok(), expected_ok);
    if let Err(kind) = res {
        assert_eq!(kind, ErrorKind::InvalidInput);
    }

    // Non-power-of-two or zero alignments are rejected by construction.
    let bad: usize = kani::any();
    kani::assume(bad == 0 || !bad.is_power_of_two());
    assert!(DirectAlign::from_usize(bad, offset_align.get(), len_align.get()).is_err());
}
