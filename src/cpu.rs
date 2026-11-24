//! Work the CPU does on memory the engine holds: today, the copy between
//! two buffers that a `Transfer` lowers to ([`MemCopy`]), run `Inline` up
//! to [`INLINE_COPY_MAX`] bytes and on the blocking pool above.
//!
//! The engine passes only raw addresses here, as it does to the kernel: a
//! [`KernelSource`] never becomes a slice (AGENTS §9). What makes the
//! loads and stores sound is checked once, when the copy is described
//! ([`MemCopy::new`]): the source answers [`CpuView::Read`] or better, the
//! destination [`CpuView::ReadWrite`], and both are long enough. The
//! engine then holds both buffers, distinct, until the copy's event is
//! taken, as it does a buffer the kernel reaches.
#![allow(
    unsafe_code,
    reason = "copies between raw addresses of in-flight buffers the engine holds; every block carries a SAFETY comment"
)]

use crate::buf::{CpuView, IoBuf, KernelSource};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::state::Unsubmitted;
use crate::sys::RawBuf;

/// Largest copy run `Inline`, during `submit`; larger ones go to a backend
/// that does not stall the engine's thread. An estimate until measured
/// (AGENTS §15).
pub(crate) const INLINE_COPY_MAX: u32 = 4 * 1024;

/// A copy of `len` bytes from one buffer into another, checked: only
/// [`MemCopy::new`] makes one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemCopy {
    /// `len` bytes the CPU may load.
    from: RawBuf,
    /// `len` bytes the CPU may store to.
    to: RawBuf,
}

impl MemCopy {
    /// The copy of `len` bytes from `from` into `to`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `len` exceeds `from`'s `len` or `to`'s
    /// capacity, or the CPU may not load `from` or store to `to`
    /// ([`KernelSource::cpu_view`]).
    pub(crate) fn new<S: KernelSource>(
        from: &IoBuf<S, Unsubmitted>,
        to: &IoBuf<S, Unsubmitted>,
        len: u32,
    ) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let loads = matches!(from.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        let stores = matches!(to.cpu_view(), CpuView::ReadWrite);
        (loads && stores).ok_or_else(invalid)?;
        let (source, _, filled) = from.raw_parts();
        let (sink, capacity, _) = to.raw_parts();
        let wanted = usize_from(len);
        (wanted <= filled && wanted <= capacity).ok_or_else(invalid)?;
        Ok(Self { from: RawBuf::new(source, wanted), to: RawBuf::new(sink, wanted) })
    }

    /// The bytes it copies.
    pub(crate) const fn len(self) -> u32 {
        self.from.len
    }

    /// Copies the bytes, and returns how many.
    pub(crate) const fn run(self) -> u32 {
        // SAFETY: `new` checked that the CPU may load `len` bytes at
        // `from` and store `len` bytes at `to` (`cpu_view`, both lengths);
        // the two are distinct buffers, and a `KernelSource`'s memory lies
        // in no other allocation, so the ranges are disjoint; the engine
        // holds both, untouched, until this copy's event is taken, which is
        // after this call.
        unsafe { copy(self.from, self.to) }
    }
}

/// Copies `from.len` bytes from `from` into `to`, and returns that count.
///
/// # Safety
///
/// For the whole call: `from.len` bytes at `from.ptr` may be loaded by the
/// CPU and nothing writes them; `from.len` bytes at `to.ptr` may be stored
/// to and nothing else reaches them; the two ranges do not overlap.
const unsafe fn copy(from: RawBuf, to: RawBuf) -> u32 {
    // SAFETY: the caller's contract: `from.len` bytes are loadable at
    // `from`, storable at `to`, and the two ranges are disjoint.
    unsafe {
        core::ptr::copy_nonoverlapping(from.ptr.as_ptr(), to.ptr.as_ptr(), usize_from(from.len));
    }
    from.len
}

#[cfg(test)]
mod tests {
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
}
