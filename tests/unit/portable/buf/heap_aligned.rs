use super::*;
use crate::error::ErrorKind;

#[test]
fn aligned_uninit_aligns_pointer_and_tracks_initialization() {
    let heap = Heap::try_aligned(4096, 4096).expect("valid aligned heap");
    assert_eq!(heap.initially_initialized(), 0);
    let mut buf = IoBuf::new(heap);
    assert_eq!((buf.capacity(), buf.len(), buf.initialized()), (4096, 0, 0));
    assert_eq!(buf.source.as_ptr().addr().get() & 4095, 0);
    assert_eq!(buf.as_mut_slice(), &[]);
    buf.fill_from(&vec![0x5a_u8; 4096]);
    assert_eq!((buf.len(), buf.initialized()), (4096, 4096));
    assert_eq!(buf.as_slice().as_ptr().addr() & 4095, 0);
    assert!(buf.as_slice().iter().all(|&b| b == 0x5a));
}

#[test]
fn aligned_zeroed_initializes_memory_and_aligns_pointer() {
    let mut buf = IoBuf::try_heap_aligned_zeroed(4096, 4096).expect("valid zeroed aligned heap");
    assert_eq!((buf.capacity(), buf.len(), buf.initialized()), (4096, 0, 4096));
    assert_eq!(buf.source.as_ptr().addr().get() & 4095, 0);
    assert!(buf.initialized_slice().iter().all(|&b| b == 0));
    buf.set_len(4096);
    assert!(buf.as_slice().iter().all(|&b| b == 0));
}

#[test]
fn aligned_heap_zero_init_marks_full_capacity_initialized() {
    let mut heap = Heap::aligned(512, 512).expect("valid aligned heap");
    assert_eq!(heap.initially_initialized(), 0);
    heap.zero_init();
    assert_eq!(heap.initially_initialized(), 512);
    let buf = IoBuf::new(heap);
    assert_eq!(buf.initialized(), 512);
    assert!(buf.initialized_slice().iter().all(|&b| b == 0));
}

#[test]
fn aligned_zero_capacity_retains_alignment_without_allocating() {
    let mut buf = IoBuf::try_heap_aligned(0, 4096).expect("empty aligned heap");
    assert_eq!((buf.len(), buf.initialized()), (0, 0));
    assert_eq!(buf.as_slice().as_ptr().addr(), 4096);
    assert_eq!(buf.as_slice(), []);
    assert_eq!(buf.as_mut_slice(), []);

    let zeroed = IoBuf::try_heap_aligned_zeroed(0, 4096).expect("empty zeroed aligned heap");
    assert_eq!((zeroed.len(), zeroed.initialized()), (0, 0));
    assert_eq!(zeroed.as_slice().as_ptr().addr(), 4096);
}

#[test]
fn aligned_rejects_invalid_align_or_overflow() {
    assert_eq!(Heap::aligned(4096, 0).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(Heap::aligned(4096, 3).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(
        Heap::aligned(usize::MAX, 4096).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        Heap::try_aligned_zeroed(4096, 0).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        Heap::try_aligned_zeroed(usize::MAX, 4096).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
}
