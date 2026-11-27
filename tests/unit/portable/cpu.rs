use super::*;
use crate::buf::Heap;

fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::new(Heap::new(bytes.len()));
    buf.fill_from(bytes);
    buf
}

#[test]
fn copies_exactly_len_and_nothing_past_it() {
    let from = filled(b"styx");
    let to = filled(b"......");
    let copy = MemCopy::new(&from, &to, 3).expect("valid");
    assert_eq!(copy.len(), 3);
    assert_eq!(copy.run(), 3);
    assert_eq!(to.as_slice(), b"sty...");
    assert_eq!(from.as_slice(), b"styx");
}

#[test]
fn an_empty_copy_touches_nothing() {
    let from = filled(b"a");
    let to = filled(b"b");
    assert_eq!(MemCopy::new(&from, &to, 0).expect("valid").run(), 0);
    assert_eq!(to.as_slice(), b"b");
}

/// The source bounds a copy by its `len`, the destination by its
/// capacity.
#[test]
fn a_copy_longer_than_either_buffer_is_refused() {
    let mut from = IoBuf::new(Heap::new(8));
    from.fill_from(b"lethe");
    let to = IoBuf::new(Heap::new(4));
    let too_long = |len| MemCopy::new(&from, &to, len).map(|_| ()).map_err(|e| e.kind());
    assert_eq!(too_long(4), Ok(()));
    assert_eq!(too_long(5), Err(ErrorKind::InvalidInput));
    let to = IoBuf::new(Heap::new(8));
    assert_eq!(
        MemCopy::new(&from, &to, 6).map(|_| ()).map_err(|e| e.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

/// Memory only the kernel reaches, as any source is unless it says
/// otherwise.
struct Opaque(Heap);

// SAFETY: the `Heap`'s, which this value holds.
unsafe impl crate::buf::OpaqueSource for Opaque {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

// SAFETY: the `Heap`'s; `cpu_view` keeps its default, `Kernel`.
unsafe impl KernelSource for Opaque {
    fn as_ptr(&self) -> core::ptr::NonNull<u8> {
        self.0.as_ptr()
    }
}

/// Neither end may be memory the CPU may not reach: the source must
/// allow loads, the destination stores.
#[test]
fn a_copy_the_cpu_may_not_make_is_refused() {
    type Set = crate::buffer_set![Heap, Opaque];
    let heap = || filled(b"acheron").widen::<Set, _>();
    let opaque = || {
        let mut buf = IoBuf::new(Opaque(Heap::new(8)));
        buf.set_len(8);
        buf.widen::<Set, _>()
    };
    let refused = |from: &IoBuf<Set, _>, to: &IoBuf<Set, _>| {
        MemCopy::new(from, to, 4).map(|_| ()).map_err(|e| e.kind())
    };
    assert_eq!(refused(&heap(), &heap()), Ok(()));
    assert_eq!(refused(&opaque(), &heap()), Err(ErrorKind::InvalidInput));
    assert_eq!(refused(&heap(), &opaque()), Err(ErrorKind::InvalidInput));
}
