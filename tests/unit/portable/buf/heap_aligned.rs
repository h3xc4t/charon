use super::*;
use crate::error::ErrorKind;

#[test]
fn aligned_zeroes_memory_and_aligns_pointer() {
    let heap = Heap::aligned(4096, 4096).expect("valid aligned heap");
    let mut buf = IoBuf::new(heap);
    assert_eq!(buf.capacity(), 4096);
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.source.as_ptr().addr().get() & 4095, 0);
    // Zero-initialized memory is readable once filled or sliced.
    assert_eq!(buf.as_mut_slice(), &[]);
    buf.fill_from(&vec![0x5a_u8; 4096]);
    assert_eq!(buf.len(), 4096);
    assert_eq!(buf.as_slice().as_ptr().addr() & 4095, 0);
    assert!(buf.as_slice().iter().all(|&b| b == 0x5a));
}

#[test]
fn aligned_zero_capacity_retains_alignment_without_allocating() {
    let mut buf = IoBuf::new(Heap::aligned(0, 4096).expect("empty aligned heap"));
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.as_slice().as_ptr().addr(), 4096);
    assert_eq!(buf.as_slice(), []);
    assert_eq!(buf.as_mut_slice(), []);
}

#[test]
fn aligned_rejects_invalid_align_or_overflow() {
    assert_eq!(Heap::aligned(4096, 0).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(Heap::aligned(4096, 3).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(
        Heap::aligned(usize::MAX, 4096).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
}
