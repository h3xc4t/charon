use super::*;

#[test]
fn fill_and_read_back() {
    let mut buf = IoBuf::try_heap(8).expect("heap");
    assert!(buf.is_empty());
    assert_eq!(buf.fill_from(b"0123456789"), 8);
    assert_eq!(buf.as_slice(), b"01234567");
    buf.as_mut_slice()[0] = b'x';
    buf.set_len(3);
    assert_eq!(buf.as_slice(), b"x12");
}

#[test]
fn full_lifecycle_keeps_the_same_memory() {
    let mut buf = IoBuf::try_heap(16).expect("heap");
    buf.fill_from(b"charon");
    let address = buf.as_slice().as_ptr();

    let running = buf.submit();
    assert_eq!(running.raw_parts().2, 6);
    let canceling = running.cancel();
    // SAFETY: no kernel is involved in this test.
    let done = unsafe { canceling.complete_with_len(4) };
    assert_eq!(done.as_slice(), b"char");

    let again = done.reset();
    assert_eq!(again.as_slice().as_ptr(), address);
    drop(again.into_source());
}

#[test]
fn zero_capacity() {
    let mut buf = IoBuf::try_heap(0).expect("heap");
    assert_eq!(buf.fill_from(b"abc"), 0);
    assert_eq!(buf.capacity_mut().len(), 0);
}

#[test]
#[should_panic(expected = "exceeds initialized")]
fn set_len_is_bounded_by_initialized_prefix() {
    IoBuf::try_heap(2).expect("heap").set_len(1);
}

#[test]
#[should_panic(expected = "exceeds initialized")]
fn set_len_cannot_exceed_partial_initialized_prefix() {
    let mut buf = IoBuf::try_heap(4).expect("heap");
    buf.fill_from(b"ab");
    buf.set_len(3);
}

#[test]
#[should_panic(expected = "exceeds capacity")]
fn assume_init_to_is_bounded_by_capacity() {
    let mut buf = IoBuf::try_heap(4).expect("heap");
    // SAFETY: deliberately out of bounds to test the panic guard.
    unsafe { buf.assume_init_to(5) };
}

#[test]
#[should_panic(expected = "exceeds remaining capacity")]
fn advance_mut_is_bounded_by_remaining_capacity() {
    let mut buf = IoBuf::try_heap(4).expect("heap");
    buf.fill_from(b"ab");
    // SAFETY: deliberately out of bounds to test the panic guard.
    unsafe { buf.advance_mut(3) };
}

#[test]
#[should_panic(expected = "exceeds remaining capacity")]
fn advance_mut_rejects_overflow() {
    let mut buf = IoBuf::try_heap(4).expect("heap");
    buf.fill_from(b"a");
    // SAFETY: deliberately overflowing to test the panic guard.
    unsafe { buf.advance_mut(usize::MAX) };
}

/// Heap memory that says it is mapped by huge pages, to tell the
/// members of a set apart and see `page_size` forwarded.
#[derive(Debug)]
struct Huge(Heap);

// SAFETY: every answer but `page_size` is the owned `Heap`'s, and
// `page_size` is outside the contract.
unsafe impl KernelSource for Huge {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }

    fn page_size(&self) -> PageSize {
        PageSize::Huge
    }
}

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for Huge {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn initially_initialized(&self) -> usize {
        self.0.initially_initialized()
    }
}

// SAFETY: as above.
unsafe impl MemorySource for Huge {}

// SAFETY: as above.
unsafe impl CpuAccessible for Huge {}

// SAFETY: as above.
unsafe impl CpuWritable for Huge {}

/// A buffer of no bytes, the third member.
#[derive(Debug)]
struct Empty;

type Three = crate::buffer_set![Heap, Huge, Empty];

// SAFETY: a zero-length member never reaches a kernel, and
// `as_ptr` is dangling and aligned, as an empty slice's is.
unsafe impl KernelSource for Empty {
    fn as_ptr(&self) -> NonNull<u8> {
        NonNull::dangling()
    }

    // Nothing fits in zero bytes; outside the contract either way.
    fn protection(&self) -> Protection {
        Protection::ReadOnly
    }
}

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for Empty {
    fn capacity(&self) -> usize {
        0
    }

    fn initially_initialized(&self) -> usize {
        0
    }
}

// SAFETY: zero bytes are trivially mapped, initialised and exclusive.
unsafe impl MemorySource for Empty {}

// SAFETY: as above.
unsafe impl CpuAccessible for Empty {}

// SAFETY: as above.
unsafe impl CpuWritable for Empty {}

#[test]
fn sets_forward_to_their_member() {
    let mut head = IoBuf::try_heap(8).expect("heap");
    head.fill_from(b"head");
    let address = head.as_slice().as_ptr();
    let head = head.widen::<Three, _>();
    assert_eq!((head.len(), head.capacity()), (4, 8));
    assert_eq!(head.as_slice(), b"head");
    assert_eq!(head.as_slice().as_ptr(), address);
    assert_eq!(head.source.page_size(), PageSize::Base);
    assert_eq!(head.protection(), Protection::ReadWrite);

    let mut middle = IoBuf::new(Huge(Heap::try_new(16).expect("heap")));
    middle.fill_from(b"middle");
    let middle = middle.widen::<Three, _>();
    assert_eq!((middle.len(), middle.capacity()), (6, 16));
    assert_eq!(middle.source.page_size(), PageSize::Huge);

    let tail = IoBuf::new(Empty).widen::<Three, _>();
    assert_eq!(tail.capacity(), 0);
    assert_eq!(tail.protection(), Protection::ReadOnly);
    core::assert_matches!(tail.source, Cons::Tail(Cons::Tail(Cons::Head(_))));
}

#[test]
fn narrowing_returns_the_member_or_the_set_unchanged() {
    let mut buf = IoBuf::new(Huge(Heap::try_new(16).expect("heap")));
    buf.fill_from(b"middle");
    let address = buf.as_slice().as_ptr();
    let buf = buf.widen::<Three, _>();

    let Err(buf) = buf.narrow::<Heap, _>() else { panic!("a `Huge` is not a `Heap`") };
    let Err(buf) = buf.narrow::<Empty, _>() else { panic!("nor `Empty`") };
    assert_eq!((buf.len(), buf.capacity()), (6, 16));
    assert_eq!(buf.as_slice().as_ptr(), address);

    let Ok(buf) = buf.narrow::<Huge, _>() else { panic!("a `Huge` is a `Huge`") };
    assert_eq!(buf.as_slice(), b"middle");
    assert_eq!(buf.as_slice().as_ptr(), address);
}

/// Memory with no address, only a size.
#[derive(Debug)]
struct Opaque(usize);

// SAFETY: test-only; the value stands for externally initialised memory it
// holds, and no code reaches it.
unsafe impl OpaqueSource for Opaque {
    fn capacity(&self) -> usize {
        self.0
    }

    fn initially_initialized(&self) -> usize {
        self.0
    }
}

#[test]
fn sets_carry_memory_with_no_address() {
    type Mixed = crate::buffer_set![Heap, Opaque];
    let mut buf = IoBuf::new(Opaque(4096));
    buf.set_len(512);
    let buf = buf.widen::<Mixed, _>();
    assert_eq!((buf.len(), buf.capacity()), (512, 4096));
    let Err(buf) = buf.narrow::<Heap, _>() else { panic!("an `Opaque` is no `Heap`") };
    let Ok(buf) = buf.narrow::<Opaque, _>() else { panic!("an `Opaque` is an `Opaque`") };
    assert_eq!(buf.len(), 512);
    assert_eq!(buf.into_source().0, 4096);

    let mut heap = IoBuf::try_heap(8).expect("heap");
    heap.fill_from(b"obol");
    let Ok(heap) = heap.widen::<Mixed, _>().narrow::<Heap, _>() else {
        panic!("a `Heap` is a `Heap`")
    };
    assert_eq!(heap.as_slice(), b"obol");
}

#[test]
fn sets_keep_len_through_the_lifecycle() {
    let mut buf = IoBuf::try_heap(8).expect("heap").widen::<Three, _>();
    buf.fill_from(b"charon");
    // SAFETY: no kernel is involved in this test.
    let done = unsafe { buf.submit().complete_with_len(4) };
    let Ok(done) = done.narrow::<Heap, _>() else { panic!("a `Heap` is a `Heap`") };
    assert_eq!(done.as_slice(), b"char");
    assert_eq!(done.initialized(), 6);
    assert_eq!(done.initialized_slice(), b"charon");
}

#[test]
fn uninit_heap_tracks_initialized_prefix() {
    let mut buf = IoBuf::try_heap(10).expect("try_heap");
    assert_eq!((buf.len(), buf.initialized(), buf.capacity()), (0, 0, 10));
    assert_eq!(buf.as_slice(), b"");
    assert_eq!(buf.initialized_slice(), b"");
    assert_eq!(buf.spare_capacity_mut().len(), 10);

    assert_eq!(buf.put_slice(b"abc"), 3);
    assert_eq!((buf.len(), buf.initialized()), (3, 3));
    assert_eq!(buf.as_slice(), b"abc");
    assert_eq!(buf.spare_capacity_mut().len(), 7);

    buf.spare_capacity_mut()[..2].write_copy_of_slice(b"de");
    // SAFETY: two bytes were just written to `spare_capacity_mut()[..2]`.
    unsafe { buf.advance_mut(2) };
    assert_eq!((buf.len(), buf.initialized()), (5, 5));
    assert_eq!(buf.as_slice(), b"abcde");

    buf.clear();
    assert_eq!((buf.len(), buf.initialized()), (0, 5));
    assert_eq!(buf.initialized_slice(), b"abcde");
    buf.initialized_mut()[0] = b'A';
    buf.set_len(5);
    assert_eq!(buf.as_slice(), b"Abcde");

    buf.capacity_mut()[5..8].write_copy_of_slice(b"fgh");
    // SAFETY: bytes `0..8` are now initialised.
    unsafe { buf.assume_init_to(8) };
    // Calling with a smaller value never shrinks `initialized`.
    // SAFETY: bytes `0..2` are already initialised.
    unsafe { buf.assume_init_to(2) };
    assert_eq!(buf.initialized(), 8);
    assert_eq!(buf.initialized_slice(), b"Abcdefgh");

    // `put_slice` truncates cleanly at capacity.
    buf.set_len(8);
    assert_eq!(buf.put_slice(b"ijkl"), 2);
    assert_eq!((buf.len(), buf.initialized()), (10, 10));
    assert_eq!(buf.as_slice(), b"Abcdefghij");
}

#[test]
fn zero_init_and_zero_fill_initialize_full_capacity() {
    let mut heap = Heap::try_new(8).expect("uninit heap");
    assert_eq!(heap.initially_initialized(), 0);
    heap.zero_init();
    assert_eq!(heap.initially_initialized(), 8);
    let mut buf = IoBuf::new(heap);
    assert_eq!((buf.len(), buf.initialized()), (0, 8));
    assert_eq!(buf.initialized_slice(), &[0_u8; 8]);
    buf.set_len(8);
    assert_eq!(buf.as_slice(), &[0_u8; 8]);

    let mut buf = IoBuf::try_heap(8).expect("try_heap");
    buf.fill_from(b"hi");
    buf.zero_init();
    assert_eq!((buf.len(), buf.initialized()), (2, 8));
    assert_eq!(buf.as_slice(), &[0, 0]);
    assert_eq!(buf.initialized_slice(), &[0_u8; 8]);

    let mut buf = IoBuf::try_heap(6).expect("try_heap");
    buf.zero_fill();
    assert_eq!((buf.len(), buf.initialized()), (6, 6));
    assert_eq!(buf.as_slice(), &[0_u8; 6]);

    let buf = IoBuf::try_heap_zeroed(4).expect("try_heap_zeroed");
    assert_eq!((buf.len(), buf.initialized(), buf.capacity()), (0, 4, 4));
    assert_eq!(buf.initialized_slice(), &[0_u8; 4]);

    let buf = IoBuf::try_heap_zeroed(4).expect("heap");
    assert_eq!((buf.len(), buf.initialized()), (0, 4));
    assert_eq!(buf.initialized_slice(), &[0_u8; 4]);

    let mut empty = IoBuf::try_heap_zeroed(0).expect("empty zeroed");
    empty.zero_init();
    empty.zero_fill();
    assert_eq!((empty.len(), empty.initialized(), empty.capacity()), (0, 0, 0));
}

#[test]
fn fallible_heap_rejects_overflow_and_invalid_alignment() {
    use crate::error::ErrorKind;

    assert_eq!(Heap::try_new(usize::MAX).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(Heap::try_zeroed(usize::MAX).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(IoBuf::try_heap(usize::MAX).err().map(|e| e.kind()), Some(ErrorKind::InvalidInput));
    assert_eq!(
        IoBuf::try_heap_zeroed(usize::MAX).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        IoBuf::try_heap_aligned(64, 0).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        IoBuf::try_heap_aligned_zeroed(64, 3).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
}

#[test]
fn completion_advances_initialized_and_unread_preserves_it() {
    let mut buf = IoBuf::try_heap(8).expect("try_heap");
    buf.capacity_mut()[..5].write_copy_of_slice(b"hello");
    let running = buf.submit();
    // SAFETY: bytes `0..5` were written above; no kernel is involved.
    let done = unsafe { running.complete_with_len(5) };
    assert_eq!((done.len(), done.initialized()), (5, 5));
    assert_eq!(done.as_slice(), b"hello");

    let mut again = done.reset();
    assert_eq!((again.len(), again.initialized()), (5, 5));
    // A shorter subsequent completion keeps the high-water `initialized`.
    again.capacity_mut()[..2].write_copy_of_slice(b"hi");
    // SAFETY: bytes `0..2` were written above; no kernel is involved.
    let shorter = unsafe { again.submit().complete_with_len(2) };
    assert_eq!((shorter.len(), shorter.initialized()), (2, 5));
    assert_eq!(shorter.as_slice(), b"hi");
    assert_eq!(shorter.initialized_slice(), b"hillo");

    // `unread` clears `len` without advancing `initialized`.
    let fresh = IoBuf::try_heap(8).expect("fresh");
    let unread = fresh.unread();
    assert_eq!((unread.len(), unread.initialized()), (0, 0));

    let prev_init = shorter.reset().unread();
    assert_eq!((prev_init.len(), prev_init.initialized()), (0, 5));
}

#[cfg(unix)]
#[path = "../unix/buf.rs"]
mod unix;
