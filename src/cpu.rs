//! Work the CPU does on memory the engine holds: today, the copy between
//! two buffers that a `Transfer` lowers to ([`MemCopy`]), run `Inline` up
//! to [`INLINE_COPY_MAX`] bytes and above it on rayon's global pool
//! (`CpuBound`, `rayon` feature), split across its threads, or on the
//! blocking pool without it.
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
/// [`MemCopy::new`] makes one, and `split` divides one into pieces, each a
/// sub-range of both checked ranges, disjoint from the other piece.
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

    /// The first `low` bytes and the rest, as two copies.
    #[cfg(feature = "rayon")]
    fn split(self, low: u32) -> Option<(Self, Self)> {
        let high = self.len().checked_sub(low)?;
        let head = Self { from: self.from.subrange(0, low)?, to: self.to.subrange(0, low)? };
        let tail = Self { from: self.from.subrange(low, high)?, to: self.to.subrange(low, high)? };
        Some((head, tail))
    }

    /// Copies the bytes, and returns how many.
    pub(crate) const fn run(self) -> u32 {
        // SAFETY: `new` checked that the CPU may load `len` bytes at
        // `from` and store `len` bytes at `to` (`cpu_view`, both lengths),
        // and a piece from `split` lies inside those ranges, apart from the
        // other piece, which may run at the same time; the two buffers are
        // distinct, and a `KernelSource`'s memory lies
        // in no other allocation, so the ranges are disjoint; the engine
        // holds both, untouched, until this copy's event is taken, which is
        // after this call.
        unsafe { copy(self.from, self.to) }
    }
}

// SAFETY: a copy names two ranges of buffers the engine holds, untouched,
// until its event is taken (`MemCopy::run`); the `KernelSource` contract
// lets their addresses be used from any thread. The pool's workers and
// rayon's threads run it there.
unsafe impl Send for MemCopy {}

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

/// The two halves a copy of `len` bytes splits into: equal, or the second
/// one byte longer, together exactly `len`.
#[cfg(any(feature = "rayon", kani))]
const fn halves(len: u32) -> (u32, u32) {
    let low = len / 2;
    (low, len.abs_diff(low))
}

#[cfg(feature = "rayon")]
pub(crate) use parallel::{CpuPool, start_pool};

/// Without `rayon` there is no `CpuBound` side: the engine's is always
/// `None`, and its uses compile unchanged.
#[cfg(not(feature = "rayon"))]
#[derive(Debug)]
pub(crate) enum CpuPool {}

#[cfg(not(feature = "rayon"))]
impl CpuPool {
    pub(crate) const fn results(&self) -> &crossbeam_channel::Receiver<crate::sys::Event> {
        match *self {}
    }

    pub(crate) const fn received(
        &mut self,
        _event: crate::sys::Event,
        _out: &mut alloc::collections::VecDeque<crate::sys::Event>,
    ) {
        match *self {}
    }
}

#[cfg(not(feature = "rayon"))]
impl crate::sys::Driver for CpuPool {
    fn backend(&self) -> crate::backend::Backend {
        match *self {}
    }

    fn supports(&self, _kind: crate::op::SyscallOpKind) -> bool {
        match *self {}
    }

    fn start(
        &mut self,
        _cookie: crate::cookie::CompletionCookie,
        _request: &crate::sys::Request<'_>,
    ) -> crate::sys::Start {
        match *self {}
    }

    fn cancel(&mut self, _cookie: crate::cookie::CompletionCookie) {
        match *self {}
    }

    fn poll(
        &mut self,
        _out: &mut alloc::collections::VecDeque<crate::sys::Event>,
        _wait: crate::sys::Wait,
    ) -> Result<(), Error> {
        match *self {}
    }
}

/// `CpuBound`: copies run on rayon's global pool, which every engine of the
/// process shares (journal `COMPLETION-ENGINE:0155`).
#[cfg(feature = "rayon")]
mod parallel {
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use core::panic::AssertUnwindSafe;
    use portable_atomic::{AtomicBool, Ordering};
    use std::panic::catch_unwind;

    use crossbeam_channel::{Receiver, Sender};

    use super::{INLINE_COPY_MAX, MemCopy, halves};
    use crate::backend::Backend;
    use crate::cookie::CompletionCookie;
    use crate::coverage::{self, Os};
    use crate::engine::RemoteShared;
    use crate::error::{Error, ErrorKind};
    use crate::op::SyscallOpKind;
    use crate::sys::{Driver, Event, Moved, Request, Start, Wait};

    /// Largest piece one rayon task copies; larger copies split in halves
    /// until each piece fits. An estimate until measured (AGENTS §15).
    const CHUNK: u32 = 64 * 1024;

    /// Starts rayon's global pool, or adopts the one already running, once
    /// for every engine: `started` is the `ProcessControlBlock`'s.
    ///
    /// `build_global` fails with no `source` when a global pool was
    /// already set up: by the caller, or by another engine at the same
    /// time (rayon's `Once` makes it wait for that one). Its I/O error is
    /// a failure to start threads. A first attempt that failed also
    /// consumes the `Once`, so a later one reports "already initialized"
    /// with no pool behind it; asking the pool its size tells, since
    /// rayon panics there instead of starting one.
    ///
    /// # Errors
    ///
    /// The I/O error that kept rayon's threads from starting, or
    /// [`ErrorKind::Other`] if an earlier attempt left no pool.
    pub(crate) fn start_pool(started: &AtomicBool) -> Result<(), Error> {
        // Acquire pairs with the Release store below.
        if started.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(error) = rayon::ThreadPoolBuilder::new().build_global() {
            let io = core::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<std::io::Error>());
            if let Some(io) = io {
                return Err(Error::from(std::io::Error::new(io.kind(), error.to_string())));
            }
            catch_unwind(rayon::current_num_threads).map_err(|_| Error::new(ErrorKind::Other))?;
        }
        started.store(true, Ordering::Release);
        Ok(())
    }

    /// Copies `copy`, in halves on rayon's threads while it is larger than
    /// [`CHUNK`].
    fn run_parallel(copy: MemCopy) {
        let (low, _) = halves(copy.len());
        match copy.split(low) {
            Some((head, tail)) if copy.len() > CHUNK => {
                rayon::join(move || run_parallel(head), move || run_parallel(tail));
            }
            _ => {
                copy.run();
            }
        }
    }

    /// A rayon task: copies, posts the event, then wakes the engine.
    fn copy_and_post(
        copy: MemCopy,
        cookie: CompletionCookie,
        done: &Sender<Event>,
        remote: &RemoteShared,
    ) {
        let event = match catch_unwind(AssertUnwindSafe(|| run_parallel(copy))) {
            Ok(()) => Event::new(cookie, Ok(copy.len())),
            // A piece panicked: nobody knows what was copied.
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
        // Post, then notify (AGENTS §11): the engine resets its notifier
        // before reading the channel. Disconnected: the engine is gone.
        if done.send(event).is_ok() {
            remote.notify();
        }
    }

    /// The engine's side of `CpuBound`.
    ///
    /// A task is `'static` and nothing joins it, so it owns what it uses
    /// after the copy: a sender for its event and the engine's
    /// [`RemoteShared`], whose notifier duplicate outlives the scope.
    /// What protects the buffers is the barrier in `Drop`.
    #[derive(Debug)]
    pub(crate) struct CpuPool {
        done: Sender<Event>,
        results: Receiver<Event>,
        remote: Arc<RemoteShared>,
        /// Copies started whose event this side has not received.
        outstanding: usize,
    }

    impl CpuPool {
        /// A side for an engine of `capacity` slots: one event each, so
        /// the channel is never full.
        pub(crate) fn new(capacity: usize, remote: Arc<RemoteShared>) -> Self {
            let (done, results) = crossbeam_channel::bounded(capacity);
            Self { done, results, remote, outstanding: 0 }
        }

        /// The channel the copies' events arrive on, for an engine with no
        /// primary to select on.
        pub(crate) const fn results(&self) -> &Receiver<Event> {
            &self.results
        }

        /// Takes `event`, received from [`results`](Self::results).
        pub(crate) fn received(&mut self, event: Event, out: &mut VecDeque<Event>) {
            self.outstanding = self.outstanding.saturating_sub(1);
            out.push_back(event);
        }
    }

    impl Driver for CpuPool {
        fn backend(&self) -> Backend {
            Backend::CpuBound
        }

        fn supports(&self, kind: SyscallOpKind) -> bool {
            coverage::native(Backend::CpuBound, Os::CURRENT).contains(kind)
        }

        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "rayon takes one request kind; every other one is declined, as the pool's name lists them"
        )]
        fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
            let copy = match *request {
                Request::MemCopy { copy } if copy.len() > INLINE_COPY_MAX => copy,
                _ => return Start::Declined,
            };
            let (done, remote) = (self.done.clone(), Arc::clone(&self.remote));
            self.outstanding = self.outstanding.saturating_add(1);
            // One boxed job per copy, rayon's own allocation: a global
            // pool takes `'static` jobs by value, and only copies above
            // `INLINE_COPY_MAX` come here (AGENTS §8).
            rayon::spawn(move || copy_and_post(copy, cookie, &done, &remote));
            Start::Accepted
        }

        /// A copy runs to its end: it is bounded, as `Inline`'s is.
        fn cancel(&mut self, _cookie: CompletionCookie) {}

        fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
            while let Ok(event) = self.results.try_recv() {
                self.received(event, out);
            }
            Ok(())
        }
    }

    impl Drop for CpuPool {
        /// Waits for every copy whose event the engine has not taken: only
        /// when its drain failed and it leaks the buffers, which may be
        /// borrowed from memory the scope frees once it returns. A copy
        /// always ends, and posts even if it panicked, so this ends.
        fn drop(&mut self) {
            while self.outstanding > 0 && self.results.recv().is_ok() {
                self.outstanding = self.outstanding.saturating_sub(1);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::buf::{Heap, IoBuf};

        /// A copy many chunks long, split unevenly, lands byte for byte,
        /// and a split past its length is refused.
        #[test]
        fn a_split_copy_lands_whole() {
            let len = CHUNK * 3 + 7;
            let bytes: Vec<u8> = (0..len).map(|i| (i % 251).to_le_bytes()[0]).collect();
            let mut from = IoBuf::new(Heap::new(bytes.len()));
            from.fill_from(&bytes);
            let to = IoBuf::new(Heap::new(bytes.len()));
            let copy = MemCopy::new(&from, &to, len).expect("valid");
            assert!(copy.split(len + 1).is_none());
            let (head, tail) = copy.split(5).expect("within");
            assert_eq!((head.len(), tail.len()), (5, len - 5));
            run_parallel(copy);
            let mut to = to;
            to.set_len(bytes.len());
            assert_eq!(to.as_slice(), bytes.as_slice());
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::halves;

    /// The halves cover the copy exactly, and differ by at most a byte, so
    /// splitting ends.
    #[kani::proof]
    fn halves_cover_exactly() {
        let len: u32 = kani::any();
        let (low, high) = halves(len);
        assert_eq!(u64::from(low) + u64::from(high), u64::from(len));
        assert!(low <= high && high - low <= 1);
    }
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
