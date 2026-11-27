use super::*;

#[test]
fn fill_and_read_back() {
    let mut buf = IoBuf::new(Heap::new(8));
    assert!(buf.is_empty());
    assert_eq!(buf.fill_from(b"0123456789"), 8);
    assert_eq!(buf.as_slice(), b"01234567");
    buf.as_mut_slice()[0] = b'x';
    buf.set_len(3);
    assert_eq!(buf.as_slice(), b"x12");
}

#[test]
fn full_lifecycle_keeps_the_same_memory() {
    let mut buf = IoBuf::new(Heap::new(16));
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
    let mut buf = IoBuf::new(Heap::new(0));
    assert_eq!(buf.fill_from(b"abc"), 0);
    assert_eq!(buf.capacity_mut().len(), 0);
}

#[test]
#[should_panic(expected = "exceeds capacity")]
fn set_len_is_bounded() {
    IoBuf::new(Heap::new(2)).set_len(3);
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
}

// SAFETY: zero bytes are trivially mapped, initialised and exclusive.
unsafe impl MemorySource for Empty {}

// SAFETY: as above.
unsafe impl CpuAccessible for Empty {}

// SAFETY: as above.
unsafe impl CpuWritable for Empty {}

#[test]
fn sets_forward_to_their_member() {
    let mut head = IoBuf::new(Heap::new(8));
    head.fill_from(b"head");
    let address = head.as_slice().as_ptr();
    let head = head.widen::<Three, _>();
    assert_eq!((head.len(), head.capacity()), (4, 8));
    assert_eq!(head.as_slice(), b"head");
    assert_eq!(head.as_slice().as_ptr(), address);
    assert_eq!(head.source.page_size(), PageSize::Base);
    assert_eq!(head.protection(), Protection::ReadWrite);

    let mut middle = IoBuf::new(Huge(Heap::new(16)));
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
    let mut buf = IoBuf::new(Huge(Heap::new(16)));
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

// SAFETY: test-only; the value stands for memory it holds, and no
// code reaches it.
unsafe impl OpaqueSource for Opaque {
    fn capacity(&self) -> usize {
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

    let mut heap = IoBuf::new(Heap::new(8));
    heap.fill_from(b"obol");
    let Ok(heap) = heap.widen::<Mixed, _>().narrow::<Heap, _>() else {
        panic!("a `Heap` is a `Heap`")
    };
    assert_eq!(heap.as_slice(), b"obol");
}

#[test]
fn sets_keep_len_through_the_lifecycle() {
    let mut buf = IoBuf::new(Heap::new(8)).widen::<Three, _>();
    buf.fill_from(b"charon");
    // SAFETY: no kernel is involved in this test.
    let done = unsafe { buf.submit().complete_with_len(4) };
    let Ok(done) = done.narrow::<Heap, _>() else { panic!("a `Heap` is a `Heap`") };
    assert_eq!(done.as_slice(), b"char");
}

#[cfg(unix)]
#[path = "../unix/buf.rs"]
mod unix;
