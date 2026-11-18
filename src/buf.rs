//! Typestated I/O buffers.
//!
//! In completion-based I/O the kernel keeps a raw pointer into user memory
//! for as long as an operation is in flight. [`IoBuf`] tracks who owns that
//! memory in its type:
//!
//! ```text
//! Unsubmitted --submit--> InFlight<Running> --cancel--> InFlight<Canceling>
//!      ^                         |                              |
//!      |                         +-------- terminal CQE --------+
//!      |                                        v
//!      +---------------- reset ------------ Completed
//! ```
//!
//! Rust cannot stop a value from being dropped or forgotten, so the in-flight
//! states are never handed to user code: submitting moves the buffer into the
//! engine, and it only comes back out as [`Completed`].
//!
//! Bytes are reachable only in the states the user owns:
//!
//! ```compile_fail,E0599
//! use charon::buf::{Heap, IoBuf};
//! use charon::state::{InFlight, Running};
//!
//! fn peek(buf: &IoBuf<Heap, InFlight<Running>>) -> &[u8] {
//!     buf.as_slice() // no accessor while the kernel owns the memory
//! }
//! ```
//!
//! and only an unsubmitted buffer can be filled:
//!
//! ```compile_fail,E0599
//! use charon::buf::{Heap, IoBuf};
//! use charon::state::Completed;
//!
//! fn refill(buf: &mut IoBuf<Heap, Completed>) {
//!     buf.fill_from(b"again"); // `reset` it first
//! }
//! ```
//!
//! The memory behind a buffer makes one of three promises, each adding
//! to the one before:
//!
//! * [`KernelSource`]: the kernel may transfer through it. The engine
//!   passes only its address to the kernel, so it may be memory that
//!   something outside the engine changes (a shared file mapping) or that
//!   is not backed at all. No accessor in any state:
//!
//! ```compile_fail,E0599
//! use core::ptr::NonNull;
//! use charon::buf::{IoBuf, KernelSource};
//! use charon::state::Completed;
//!
//! struct FileWindow(NonNull<u8>, usize);
//! // SAFETY: (sketch) a shared file mapping this value holds.
//! unsafe impl KernelSource for FileWindow {
//!     fn as_ptr(&self) -> NonNull<u8> { self.0 }
//!     fn capacity(&self) -> usize { self.1 }
//! }
//!
//! fn peek(buf: &IoBuf<FileWindow, Completed>) -> &[u8] {
//!     buf.as_slice() // another process may change these bytes
//! }
//! ```
//!
//! * [`MemorySource`]: the memory is mapped, initialised and changed by
//!   nothing else. Memory where plain loads are slow or have side effects
//!   (write-combined or uncached mappings) stops here, with no accessor:
//!
//! ```compile_fail,E0599
//! use core::ptr::NonNull;
//! use charon::buf::{IoBuf, KernelSource, MemorySource};
//! use charon::state::Completed;
//!
//! struct Device(NonNull<u8>, usize);
//! // SAFETY: (sketch) a mapped, initialised, uncached device window.
//! unsafe impl KernelSource for Device {
//!     fn as_ptr(&self) -> NonNull<u8> { self.0 }
//!     fn capacity(&self) -> usize { self.1 }
//! }
//! // SAFETY: (sketch) as above.
//! unsafe impl MemorySource for Device {}
//!
//! fn peek(buf: &IoBuf<Device, Completed>) -> &[u8] {
//!     buf.as_slice() // `Device` is not `CpuAccessible`
//! }
//! ```
//!
//! * [`CpuAccessible`]: user code may load and store the bytes, through
//!   [`IoBuf::as_slice`] and [`IoBuf::fill_from`].
#![allow(
    unsafe_code,
    reason = "KernelSource, MemorySource and CpuAccessible contracts, and raw access to in-flight memory; every block carries a SAFETY comment"
)]

use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;

use crate::slab::PageSize;
use crate::state::{
    BufState, Canceling, Completed, InFlight, Phase, Running, Unsubmitted, UserOwned,
};

/// Memory the kernel may transfer into or out of: the least an [`IoBuf`]
/// needs.
///
/// The engine never forms a Rust reference to a `KernelSource`: its
/// backends hand the address and length to the kernel (or to a blocking
/// pool worker's system call), which checks each byte it reaches and
/// reports `EFAULT` for one it cannot. So the memory need not be mapped,
/// readable, initialised or unchanging: a shared file mapping that
/// another process writes, or that a truncation leaves partly unbacked,
/// qualifies. Reaching the bytes from Rust needs [`MemorySource`] and
/// [`CpuAccessible`].
///
/// # Safety
///
/// For as long as the value exists, **including across moves of the value**:
///
/// * [`as_ptr`](Self::as_ptr) returns the same address, and the
///   [`capacity`](Self::capacity) bytes there are address space this value
///   holds: no other allocation of this process lies in them, and nothing
///   maps over or unmaps them;
/// * no Rust reference to any of those bytes exists in this process, other
///   than one an [`IoBuf`] accessor forms under [`CpuAccessible`];
/// * the address may be passed to the kernel from any thread, as a
///   blocking-pool worker does.
pub unsafe trait KernelSource {
    /// Start of the memory region.
    fn as_ptr(&self) -> NonNull<u8>;

    /// Size of the memory region in bytes.
    fn capacity(&self) -> usize;

    /// The pages mapping the memory. `madvise` acts on whole pages of
    /// this size, so [`SyscallOp::MemAdvise`](crate::op::SyscallOp::MemAdvise)
    /// requires the buffer to span whole ones. The system's base pages
    /// unless a source says otherwise. Not part of the safety contract: an
    /// answer too small for huge pages lets the kernel advise less than
    /// the buffer (it never reaches past it), one too large refuses advice
    /// that would have been sound.
    fn page_size(&self) -> PageSize {
        PageSize::Base
    }
}

/// Memory that is this value's alone: mapped, initialised, and changed by
/// nothing but its owner and the operations it is submitted to.
///
/// # Safety
///
/// In addition to the [`KernelSource`] contract, for as long as the value
/// exists, including across moves:
///
/// * the [`capacity`](KernelSource::capacity) bytes at
///   [`as_ptr`](KernelSource::as_ptr) are mapped readable and writable in
///   this process, and all of them are initialised;
/// * nothing else reads or writes that memory: no other process, device or
///   mapping of the same pages;
/// * the memory may be read and written from any thread.
///
/// Whether user code may load and store it directly is a further promise,
/// [`CpuAccessible`]; memory where plain loads are slow or have side
/// effects (an uncached device window) stops here.
pub unsafe trait MemorySource: KernelSource {}

/// Backing memory the CPU may read and write directly, which unlocks the
/// byte accessors of [`IoBuf`].
///
/// # Safety
///
/// In addition to the [`MemorySource`] contract, for as long as the value
/// exists: ordinary loads and stores to the
/// [`capacity`](KernelSource::capacity) bytes at
/// [`as_ptr`](KernelSource::as_ptr) have no side effects, so user code may
/// view them as plain slices.
pub unsafe trait CpuAccessible: MemorySource {}

/// Zero-initialised heap memory.
pub struct Heap {
    // A raw pointer rather than a `Box`, because moving a `Box` invalidates
    // pointers derived from it and the kernel holds exactly such a pointer.
    memory: NonNull<[u8]>,
}

impl Heap {
    /// Allocates `capacity` zeroed bytes.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let memory = Box::into_raw(vec![0_u8; capacity].into_boxed_slice());
        // SAFETY: `Box::into_raw` never returns null.
        let memory = unsafe { NonNull::new_unchecked(memory) };
        Self { memory }
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        // SAFETY: `memory` came from `Box::into_raw` and is freed only here.
        drop(unsafe { Box::from_raw(self.memory.as_ptr()) });
    }
}

impl fmt::Debug for Heap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heap").field("capacity", &self.memory.len()).finish()
    }
}

// SAFETY: `Heap` uniquely owns its allocation, like `Box<[u8]>`.
unsafe impl Send for Heap {}
// SAFETY: `&Heap` exposes no way to reach the bytes.
unsafe impl Sync for Heap {}

// SAFETY: the allocation is a zeroed boxed slice that lives, unmoved, until
// `Drop`, and nothing but this value points at it.
unsafe impl KernelSource for Heap {
    fn as_ptr(&self) -> NonNull<u8> {
        self.memory.cast()
    }

    fn capacity(&self) -> usize {
        self.memory.len()
    }
}

// SAFETY: the facts above cover this contract too: the memory is
// mapped, initialised, and reached only through this value.
unsafe impl MemorySource for Heap {}

// SAFETY: ordinary zero-initialised heap memory, mapped for the whole
// life of the value.
unsafe impl CpuAccessible for Heap {}

/// A buffer whose ownership state `St` is tracked at compile time.
///
/// `len` is the number of meaningful bytes: what a write sends, and what a
/// read received.
pub struct IoBuf<S: KernelSource, St: BufState> {
    source: S,
    len: usize,
    state: PhantomData<fn() -> St>,
}

impl<S: KernelSource, St: BufState> IoBuf<S, St> {
    /// Address, capacity and `len`, for describing the buffer to a
    /// backend. Reading them never touches the bytes.
    pub(crate) fn raw_parts(&self) -> (NonNull<u8>, usize, usize) {
        (self.source.as_ptr(), self.source.capacity(), self.len)
    }

    /// The pages mapping the memory ([`KernelSource::page_size`]); only
    /// Linux advises memory.
    #[cfg(target_os = "linux")]
    pub(crate) fn page_size(&self) -> PageSize {
        self.source.page_size()
    }

    fn retag<To: BufState>(self) -> IoBuf<S, To> {
        IoBuf { source: self.source, len: self.len, state: PhantomData }
    }

    /// Total size of the backing memory.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.source.capacity()
    }
}

impl<S: KernelSource, St: BufState> fmt::Debug for IoBuf<S, St> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoBuf")
            .field("state", &core::any::type_name::<St>())
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}

/// Length and ownership, in every state where the user owns the buffer.
impl<S: KernelSource, St: UserOwned> IoBuf<S, St> {
    /// Number of meaningful bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no meaningful bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Gives the backing memory back.
    #[must_use]
    pub fn into_source(self) -> S {
        self.source
    }
}

/// Access to the bytes, in every state where the user owns them, for
/// memory the CPU may touch.
impl<S: CpuAccessible, St: UserOwned> IoBuf<S, St> {
    /// The meaningful bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `MemorySource` guarantees `capacity` mapped, initialised
        // bytes that nothing else touches, `CpuAccessible` that plain loads
        // are fine, `len <= capacity`, and `St: UserOwned` means the kernel
        // holds no pointer into them.
        unsafe { core::slice::from_raw_parts(self.source.as_ptr().as_ptr(), self.len) }
    }

    /// The meaningful bytes, mutably.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`, and `&mut self` makes the borrow unique.
        unsafe { core::slice::from_raw_parts_mut(self.source.as_ptr().as_ptr(), self.len) }
    }
}

impl<S: KernelSource> IoBuf<S, Unsubmitted> {
    /// Wraps `source` as an empty buffer.
    #[must_use]
    pub fn new(source: S) -> Self {
        Self { source, len: 0, state: PhantomData }
    }

    /// Sets the number of meaningful bytes.
    ///
    /// # Panics
    ///
    /// If `len` exceeds the capacity.
    pub fn set_len(&mut self, len: usize) {
        assert!(len <= self.capacity(), "len {len} exceeds capacity {}", self.capacity());
        self.len = len;
    }

    /// Hands the memory to the kernel.
    pub(crate) fn submit(self) -> IoBuf<S, InFlight<Running>> {
        self.retag()
    }
}

/// Filling, for memory the CPU may touch.
impl<S: CpuAccessible> IoBuf<S, Unsubmitted> {
    /// The whole backing memory, regardless of `len`.
    #[must_use]
    pub fn capacity_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_mut_slice`; every byte up to `capacity` is
        // initialised.
        unsafe {
            core::slice::from_raw_parts_mut(self.source.as_ptr().as_ptr(), self.source.capacity())
        }
    }

    /// Copies as much of `bytes` as fits, sets `len` to that amount and
    /// returns it.
    pub fn fill_from(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(self.capacity());
        if let (Some(dst), Some(src)) = (self.capacity_mut().get_mut(..n), bytes.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.len = n;
        n
    }
}

impl<S: KernelSource> IoBuf<S, Completed> {
    /// Makes the buffer submittable again, keeping its contents and `len`.
    #[must_use]
    pub fn reset(self) -> IoBuf<S, Unsubmitted> {
        self.retag()
    }
}

impl<S: KernelSource> IoBuf<S, InFlight<Running>> {
    /// Records that cancellation was requested. The kernel still owns the
    /// memory.
    pub(crate) fn cancel(self) -> IoBuf<S, InFlight<Canceling>> {
        self.retag()
    }
}

impl<S: KernelSource, P: Phase> IoBuf<S, InFlight<P>> {
    /// Takes the memory back from the kernel.
    ///
    /// # Safety
    ///
    /// The kernel must hold no pointer into the buffer any more: either it
    /// reported the operation's terminal result, or it never accepted the
    /// operation.
    pub(crate) unsafe fn complete(self) -> IoBuf<S, Completed> {
        self.retag()
    }

    /// Like [`complete`](Self::complete), additionally recording how many
    /// bytes the kernel wrote.
    ///
    /// # Safety
    ///
    /// As for [`complete`](Self::complete).
    pub(crate) unsafe fn complete_with_len(mut self, len: usize) -> IoBuf<S, Completed> {
        self.len = len.min(self.source.capacity());
        self.retag()
    }
}

#[cfg(test)]
mod tests {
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
}
