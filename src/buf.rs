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
#![doc = include_str!("../tests/doctest/compile-fail/portable/buf/overview.md")]
//!
//! and only an unsubmitted buffer can be filled:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/buf/overview_2.md")]
//!
//! The memory behind a buffer makes one of six promises. All start
//! from the first, then fork: one branch reaches the memory through an
//! address, the other through a descriptor.
//!
//! ```text
//! OpaqueSource --+-- KernelSource -- MemorySource -- CpuAccessible -- CpuWritable
//!                +-- HandleSource
//! ```
//!
//! * [`OpaqueSource`]: the value holds memory of a fixed size, which this
//!   process may have no address for (device memory reached through a
//!   handle). An [`IoBuf`] and a buffer set carry it; no operation takes
//!   it yet.
//! * [`HandleSource`]: the memory is a range of an object an open
//!   descriptor names (a `memfd`, a `dma-buf`, a file), which an
//!   operation can reach through the descriptor. It promises nothing
//!   about an address, so it has no accessor either.
//! * [`KernelSource`]: the kernel may transfer through its address, which
//!   every operation today needs. The engine passes only the address to the
//!   kernel, so it may be memory that something outside the engine
//!   changes (a shared file mapping) or that is not backed at all. No
//!   accessor in any state:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/buf/overview_3.md")]
//!
//! * [`MemorySource`], above [`KernelSource`]: the memory is mapped,
//!   initialised and written by nothing else. Memory where plain loads
//!   are slow or have side effects (write-combined or uncached mappings)
//!   stops here, with no accessor:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/buf/overview_4.md")]
//!
//! * [`CpuAccessible`], above [`MemorySource`]: user code may load the
//!   bytes, through [`IoBuf::as_slice`].
//! * [`CpuWritable`], above [`CpuAccessible`]: user code may also store
//!   them, through [`IoBuf::as_mut_slice`] and [`IoBuf::fill_from`]. A
//!   read-only view (a sealed `memfd`) stops below it.
#![allow(
    unsafe_code,
    reason = "OpaqueSource, KernelSource, HandleSource, MemorySource, CpuAccessible and CpuWritable contracts, and raw access to in-flight memory; every block carries a SAFETY comment"
)]

use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;

use crate::op::BorrowedDescriptor;
use crate::slab::{PageSize, SlabSlice};
use crate::state::{
    BufState, Canceling, Completed, InFlight, Phase, Running, Unsubmitted, UserOwned,
};

/// Memory a value holds, which this process may have no address for: the
/// least an [`IoBuf`] needs.
///
/// Device memory (a `VkDeviceMemory`, a `dma-buf` that is not mapped) or
/// another process's memory is reached through a handle, not an address;
/// its owner is still a buffer that a [buffer set](Cons) can carry and
/// whose length an [`IoBuf`] tracks. Address-based operations require a
/// [`KernelSource`]. Descriptor messages can share a [`HandleSource`]
/// range by descriptor.
///
#[doc = include_str!("../tests/doctest/examples/portable/buf/opaque_source.md")]
///
/// Its bytes have no accessor:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/opaque_source.md")]
///
/// and no engine takes it, alone
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/opaque_source_2.md")]
///
/// or in a set:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/opaque_source_3.md")]
///
/// # Safety
///
/// For as long as the value exists, **including across moves of the
/// value** and on any thread:
///
/// * [`capacity`](Self::capacity) returns the same size;
/// * that many bytes of memory are held by this value: not freed, and not
///   handed to anything else, until it is dropped.
pub unsafe trait OpaqueSource {
    /// Size of the memory region in bytes.
    fn capacity(&self) -> usize;
}

/// Memory the kernel may transfer into or out of through an address: what
/// the engine needs.
///
/// The engine never forms a Rust reference to a `KernelSource`: its
/// backends hand the address and length to the kernel (or to a blocking
/// pool worker's system call), which checks each byte it reaches and
/// reports `EFAULT` for one it cannot. So the memory need not be mapped,
/// readable, initialised or unchanging: a shared file mapping that
/// another process writes, or that a truncation leaves partly unbacked,
/// qualifies. Reaching the bytes from Rust needs [`MemorySource`] and
/// [`CpuAccessible`]. The one exception is a copy between two buffers
/// ([`SyscallOp::Transfer`](crate::op::SyscallOp::Transfer)): the engine
/// loads and stores the bytes itself, only where
/// [`cpu_view`](Self::cpu_view) allows it.
///
/// # Safety
///
/// In addition to the [`OpaqueSource`] contract, for as long as the value
/// exists, **including across moves of the value**:
///
/// * [`as_ptr`](Self::as_ptr) returns the same address, and the
///   [`capacity`](OpaqueSource::capacity) bytes there are address space this value
///   holds: no other allocation of this process lies in them, and nothing
///   maps over or unmaps them;
/// * no Rust reference to any of those bytes exists in this process, other
///   than one an [`IoBuf`] accessor forms under [`CpuAccessible`];
/// * the address may be passed to the kernel from any thread, as a
///   blocking-pool worker does;
/// * [`cpu_view`](Self::cpu_view) gives the same answer, and answers
///   [`CpuView::Read`] only if the [`CpuAccessible`] contract holds for
///   the value, [`CpuView::ReadWrite`] only if the [`CpuWritable`]
///   contract holds too.
pub unsafe trait KernelSource: OpaqueSource {
    /// Start of the memory region.
    fn as_ptr(&self) -> NonNull<u8>;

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

    /// Whether the kernel may write the memory. An operation that would
    /// (a [`Read`](crate::op::SyscallOp::Read) or
    /// [`Recv`](crate::op::SyscallOp::Recv) into it) is rejected with
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// at submit for [`Protection::ReadOnly`], rather than failing with
    /// `EFAULT` once accepted. Read-write unless a source says otherwise.
    /// Not part of the safety contract: the kernel checks each byte it
    /// writes, so an answer too permissive only turns the rejection into
    /// that failure.
    fn protection(&self) -> Protection {
        Protection::ReadWrite
    }

    /// What the CPU may do with the memory: what a copy between two
    /// buffers ([`SyscallOp::Transfer`](crate::op::SyscallOp::Transfer))
    /// checks at submit, since the engine takes every source and cannot ask
    /// for the traits. [`CpuView::Kernel`] unless a source says otherwise,
    /// which refuses such a copy; part of the safety contract.
    fn cpu_view(&self) -> CpuView {
        CpuView::Kernel
    }
}

/// What the CPU may do with a [`KernelSource`]'s memory
/// ([`KernelSource::cpu_view`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CpuView {
    /// Only the kernel reaches it, through its address.
    Kernel,
    /// The CPU may load it: the [`CpuAccessible`] contract holds.
    Read,
    /// The CPU may also store to it: the [`CpuWritable`] contract holds.
    ReadWrite,
}

/// Whether the kernel may write a [`KernelSource`]'s memory
/// ([`KernelSource::protection`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protection {
    /// Mapped readable and writable.
    ReadWrite,
    /// Mapped read-only (a view of a sealed `memfd`): nothing may be
    /// transferred into it.
    ReadOnly,
}

/// Memory that only its owner changes: mapped, initialised, and changed
/// by nothing but its owner and the operations it is submitted to.
///
/// # Safety
///
/// In addition to the [`KernelSource`] contract, for as long as the value
/// exists, including across moves:
///
/// * the [`capacity`](OpaqueSource::capacity) bytes at
///   [`as_ptr`](KernelSource::as_ptr) are mapped readable in this
///   process, and all of them are initialised;
/// * nothing else writes that memory: no other process, device or
///   mapping of the same pages (others may read it, as from a sealed
///   `memfd`);
/// * the memory may be read from any thread.
///
/// Whether user code may load it directly is a further promise,
/// [`CpuAccessible`], and store to it another, [`CpuWritable`]; memory
/// where plain loads are slow or have side effects (an uncached device
/// window) stops here.
pub unsafe trait MemorySource: KernelSource {}

/// Backing memory the CPU may read directly, which unlocks
/// [`IoBuf::as_slice`].
///
/// # Safety
///
/// In addition to the [`MemorySource`] contract, for as long as the value
/// exists: ordinary loads from the [`capacity`](OpaqueSource::capacity)
/// bytes at [`as_ptr`](KernelSource::as_ptr) have no side effects, so user
/// code may view them as a plain slice.
pub unsafe trait CpuAccessible: MemorySource {}

/// Backing memory the CPU may also write directly, which unlocks
/// [`IoBuf::as_mut_slice`], [`IoBuf::capacity_mut`] and
/// [`IoBuf::fill_from`].
///
/// Memory mapped read-only (a view of a `memfd` sealed against writes)
/// is [`CpuAccessible`] without this, so it can be read but not filled:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/cpu_writable.md")]
///
/// and a set with such a member loses the store accessors too:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/cpu_writable_2.md")]
///
/// # Safety
///
/// In addition to the [`CpuAccessible`] contract, for as long as the value
/// exists, including across moves and on any thread:
///
/// * the [`capacity`](OpaqueSource::capacity) bytes at
///   [`as_ptr`](KernelSource::as_ptr) are mapped writable in this process,
///   and ordinary stores to them have no side effects;
/// * nothing else reads that memory either: no other process, device or
///   mapping of the same pages.
pub unsafe trait CpuWritable: CpuAccessible {}

/// Memory that is a range of an object an open descriptor names: a
/// `memfd`, a `dma-buf`, a file. The sibling of [`KernelSource`] on the
/// branch that reaches memory through a descriptor instead of an
/// address.
///
/// The value owns the descriptor and lends access to it. The
/// [`offset`](Self::offset) and [`capacity`](OpaqueSource::capacity)
/// describe the range. Handle-range sends duplicate the descriptor
/// and return the checked extent for caller framing. Another process
/// may still reach the object, for example by mapping the same `memfd`.
/// Code that adds capacity to offset checks the sum.
///
#[doc = include_str!("../tests/doctest/examples/unix/buf/handle_source.md")]
///
/// It has no address, so no accessor:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/handle_source.md")]
///
/// and it cannot serve as the engine's addressable buffer source:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/handle_source_2.md")]
///
/// Memory with an address is not reached through a descriptor:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/handle_source_3.md")]
///
/// # Safety
///
/// In addition to the [`OpaqueSource`] contract, for as long as the value
/// exists, **including across moves of the value** and on any thread:
///
/// * [`descriptor`](Self::descriptor) returns a descriptor that is open
///   and names the same open object (file description, on Windows the
///   same handle's object) every time; the value keeps it open;
/// * [`offset`](Self::offset) returns the same offset, and the
///   [`capacity`](OpaqueSource::capacity) bytes from there in that object
///   are the memory the value holds;
/// * the descriptor may be passed to the kernel from any thread, as a
///   blocking-pool worker does.
pub unsafe trait HandleSource: OpaqueSource {
    /// The descriptor naming the object that holds the memory, borrowed
    /// from the value.
    fn descriptor(&self) -> BorrowedDescriptor<'_>;

    /// Where the memory starts in that object, in bytes.
    fn offset(&self) -> u64;
}

/// How a [`Heap`] buffer was allocated so `Drop` frees it the same way.
#[derive(Clone, Copy)]
enum Backing {
    Boxed,
    Aligned(core::alloc::Layout),
    Empty,
}

/// Zero-initialised heap memory.
pub struct Heap {
    // A raw pointer rather than a `Box`, because moving a `Box` invalidates
    // pointers derived from it and the kernel holds exactly such a pointer.
    memory: NonNull<[u8]>,
    backing: Backing,
}

impl Heap {
    /// Allocates `capacity` zeroed bytes.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let memory = Box::into_non_null(vec![0_u8; capacity].into_boxed_slice());
        Self { memory, backing: Backing::Boxed }
    }

    /// Allocates `capacity` zeroed bytes aligned to at least `align` bytes.
    ///
    /// Intended for direct I/O buffers whose starting address must match a
    /// [`DirectAlign::mem_align`](crate::direct::DirectAlign::mem_align)
    /// power-of-two boundary. When `capacity == 0`, no allocation is made and
    /// the pointer carries the requested power-of-two alignment with no
    /// provenance (`ptr.addr() == align`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// if `align` is zero, not a power of two, or `capacity` rounded up to
    /// `align` overflows `isize::MAX`; returns
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the allocator returns null.
    pub fn aligned(capacity: usize, align: usize) -> Result<Self, crate::error::Error> {
        let Ok(layout) = core::alloc::Layout::from_size_align(capacity, align) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        };
        if capacity == 0 {
            let ptr = layout.dangling_ptr();
            return Ok(Self {
                memory: NonNull::slice_from_raw_parts(ptr, 0),
                backing: Backing::Empty,
            });
        }
        // SAFETY: `layout.size() == capacity > 0` and `layout.align()` is a
        // validated power of two.
        let Some(raw) = NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) }) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::OutOfMemory));
        };
        Ok(Self {
            memory: NonNull::slice_from_raw_parts(raw, capacity),
            backing: Backing::Aligned(layout),
        })
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        match self.backing {
            Backing::Boxed => {
                // SAFETY: `memory` came from `Box::into_non_null` and is freed only here.
                drop(unsafe { Box::from_non_null(self.memory) });
            }
            Backing::Aligned(layout) => {
                // SAFETY: `memory` came from `alloc_zeroed(layout)` with
                // `layout.size() > 0` and is freed only here.
                unsafe { alloc::alloc::dealloc(self.memory.as_ptr().cast(), layout) };
            }
            Backing::Empty => {}
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/buf/heap_aligned.rs"]
mod heap_aligned_tests;

impl fmt::Debug for Heap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heap").field("capacity", &self.memory.len()).finish_non_exhaustive()
    }
}

// SAFETY: `Heap` uniquely owns its allocation, like `Box<[u8]>`.
unsafe impl Send for Heap {}
// SAFETY: `&Heap` exposes no way to reach the bytes.
unsafe impl Sync for Heap {}

// SAFETY: the allocation is a zeroed boxed slice that lives, unmoved, until
// `Drop`, and nothing but this value points at it; it is `CpuWritable`
// (below), so the CPU may read and write it.
unsafe impl KernelSource for Heap {
    fn as_ptr(&self) -> NonNull<u8> {
        self.memory.cast()
    }

    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for Heap {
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

// SAFETY: the heap allocation is writable, plain stores have no side
// effects, and only this value reaches it.
unsafe impl CpuWritable for Heap {}

mod sealed {
    pub trait Sealed {}
}

/// A buffer set: either a buffer of type `H` or one of the set `T`.
///
/// An engine takes one buffer type. A set lets it carry several, still
/// without `dyn` or an allocation: write the set with
/// [`buffer_set!`](crate::buffer_set), which ends the list in [`Nil`].
/// The set keeps each promise all its members keep: it is a
/// [`KernelSource`] when every member is, a [`MemorySource`] or
/// [`CpuAccessible`] when every member is that too. A buffer enters with
/// [`IoBuf::widen`] and leaves with [`IoBuf::narrow`], which gives the
/// member's own type, and with it every accessor that type has, back.
///
#[doc = include_str!("../tests/doctest/examples/portable/buf/cons.md")]
///
/// A set is a list, not a mathematical set: `[A, B]` and `[B, A]` are
/// different types, and a type listed twice cannot be narrowed to, since
/// nothing says which position is meant:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/cons.md")]
///
/// A set is only as capable as its weakest member, so one member that is
/// only a [`KernelSource`] takes the accessors away until the buffer is
/// narrowed:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/cons_2.md")]
///
/// The two branches do not meet: a set of a [`Heap`] and a
/// [`HandleSource`] is neither a [`KernelSource`] nor a [`HandleSource`],
/// since the buffer may be either, and only [`OpaqueSource`] is left:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/cons_3.md")]
#[derive(Debug)]
pub enum Cons<H, T> {
    /// A buffer of the first type.
    Head(H),
    /// A buffer of one of the other types.
    Tail(T),
}

/// The end of a buffer set. Holds no value, so a set never is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Nil {}

/// Position of a member at the head of a set: the index of [`Member`],
/// which the compiler infers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Here {}

/// Position of a member at `I` in the tail of a set: the index of
/// [`Member`], which the compiler infers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct There<I>(PhantomData<fn() -> I>);

/// A set that has `M` as a member, at position `I`.
///
/// `I` is inferred from `M` as long as `M` is listed once, so callers
/// write it as `_`. Sealed: the sets are [`Cons`] lists only.
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/member.md")]
pub trait Member<M, I>: sealed::Sealed + Sized {
    /// Wraps a member as the set.
    fn inject(member: M) -> Self;

    /// The member, if the set holds an `M`, or the set unchanged.
    ///
    /// # Errors
    ///
    /// The set itself when it holds another member.
    fn uninject(self) -> Result<M, Self>;
}

impl<H, T> sealed::Sealed for Cons<H, T> {}

impl<H, T> Member<H, Here> for Cons<H, T> {
    fn inject(member: H) -> Self {
        Self::Head(member)
    }

    fn uninject(self) -> Result<H, Self> {
        match self {
            Self::Head(head) => Ok(head),
            Self::Tail(tail) => Err(Self::Tail(tail)),
        }
    }
}

impl<H, T: Member<M, I>, M, I> Member<M, There<I>> for Cons<H, T> {
    fn inject(member: M) -> Self {
        Self::Tail(T::inject(member))
    }

    fn uninject(self) -> Result<M, Self> {
        match self {
            Self::Head(head) => Err(Self::Head(head)),
            Self::Tail(tail) => tail.uninject().map_err(Self::Tail),
        }
    }
}

/// Index for a standalone type matching itself in [`Includes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SelfOnly {}

/// Index for a member at `I` inside a [`Cons`] buffer set in [`Includes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsIndex<I>(PhantomData<fn() -> I>);

/// A buffer source `Self` that can hold values of `M`, at position `I`.
///
/// Used by [`Engine::register_slab`](crate::engine::Engine::register_slab) so
/// engines over both standalone [`SlabSlice`] buffers and [`Cons`] buffer sets
/// containing [`SlabSlice`] can pin slabs in the kernel, while rejecting
/// incompatible buffer sources at compile time.
///
/// `I` is inferred as `_` when `M` appears once in `Self`. Sealed: only
/// [`SlabSlice`] itself and [`Cons`] lists satisfying [`Member`] implement it.
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/includes.md")]
///
/// Custom types cannot implement `Includes` because it is sealed:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/includes_2.md")]
///
/// [`Engine::register_slab`](crate::engine::Engine::register_slab) also
/// rejects buffer sets that do not contain [`SlabSlice`]:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/buf/includes_3.md")]
pub trait Includes<M, I>: sealed::Sealed {}

impl sealed::Sealed for SlabSlice<'_> {}

impl<'a> Includes<SlabSlice<'a>, SelfOnly> for SlabSlice<'a> {}

impl<H, T, M, I> Includes<M, ConsIndex<I>> for Cons<H, T> where Cons<H, T>: Member<M, I> {}

// SAFETY: a set holds exactly one member for its whole life, and every
// method answers with that member's answer, so the member's contract,
// which holds across moves and threads, is the set's.
unsafe impl<H: KernelSource, T: KernelSource> KernelSource for Cons<H, T> {
    fn as_ptr(&self) -> NonNull<u8> {
        match self {
            Self::Head(head) => head.as_ptr(),
            Self::Tail(tail) => tail.as_ptr(),
        }
    }

    fn page_size(&self) -> PageSize {
        match self {
            Self::Head(head) => head.page_size(),
            Self::Tail(tail) => tail.page_size(),
        }
    }

    fn protection(&self) -> Protection {
        match self {
            Self::Head(head) => head.protection(),
            Self::Tail(tail) => tail.protection(),
        }
    }

    fn cpu_view(&self) -> CpuView {
        match self {
            Self::Head(head) => head.cpu_view(),
            Self::Tail(tail) => tail.cpu_view(),
        }
    }
}

// SAFETY: a set holds exactly one member for its whole life and answers
// with that member's capacity, so the member's contract is the set's.
unsafe impl<H: OpaqueSource, T: OpaqueSource> OpaqueSource for Cons<H, T> {
    fn capacity(&self) -> usize {
        match self {
            Self::Head(head) => head.capacity(),
            Self::Tail(tail) => tail.capacity(),
        }
    }
}

// SAFETY: a set holds exactly one member for its whole life and answers
// with that member's descriptor and offset, so the member's contract,
// which holds across moves and threads, is the set's.
unsafe impl<H: HandleSource, T: HandleSource> HandleSource for Cons<H, T> {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        match self {
            Self::Head(head) => head.descriptor(),
            Self::Tail(tail) => tail.descriptor(),
        }
    }

    fn offset(&self) -> u64 {
        match self {
            Self::Head(head) => head.offset(),
            Self::Tail(tail) => tail.offset(),
        }
    }
}

// SAFETY: the member is a `MemorySource`, whichever it is, and the set
// answers with its address and capacity.
unsafe impl<H: MemorySource, T: MemorySource> MemorySource for Cons<H, T> {}

// SAFETY: the member is `CpuAccessible`, whichever it is, and the set
// answers with its address and capacity.
unsafe impl<H: CpuAccessible, T: CpuAccessible> CpuAccessible for Cons<H, T> {}

// SAFETY: the member is `CpuWritable`, whichever it is, and the set
// answers with its address and capacity.
unsafe impl<H: CpuWritable, T: CpuWritable> CpuWritable for Cons<H, T> {}

// SAFETY: `Nil` has no values, so no method can be called and the
// contract holds vacuously.
unsafe impl KernelSource for Nil {
    fn as_ptr(&self) -> NonNull<u8> {
        match *self {}
    }
}

// SAFETY: as for `KernelSource`: there is no value to break it.
unsafe impl OpaqueSource for Nil {
    fn capacity(&self) -> usize {
        match *self {}
    }
}

// SAFETY: as for `KernelSource`: there is no value to break it.
unsafe impl HandleSource for Nil {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        match *self {}
    }

    fn offset(&self) -> u64 {
        match *self {}
    }
}

// SAFETY: as for `KernelSource`: there is no value to break it.
unsafe impl MemorySource for Nil {}

// SAFETY: as for `KernelSource`: there is no value to break it.
unsafe impl CpuAccessible for Nil {}

// SAFETY: as for `KernelSource`: there is no value to break it.
unsafe impl CpuWritable for Nil {}

/// The [`Cons`] list of a buffer set:
/// `buffer_set![A, B, C]` is `Cons<A, Cons<B, Cons<C, Nil>>>`, and
/// `buffer_set![]` the empty set [`Nil`]. See [`Cons`].
#[macro_export]
macro_rules! buffer_set {
    () => { $crate::buf::Nil };
    ($head:ty $(, $tail:ty)* $(,)?) => {
        $crate::buf::Cons<$head, $crate::buffer_set![$($tail),*]>
    };
}

/// A buffer whose ownership state `St` is tracked at compile time.
///
/// `len` is the number of meaningful bytes: what a write sends, and what a
/// read received.
pub struct IoBuf<S: OpaqueSource, St: BufState> {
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

    /// The pages mapping the memory ([`KernelSource::page_size`]).
    #[cfg(any(target_os = "linux", kqueue, windows))]
    pub(crate) fn page_size(&self) -> PageSize {
        self.source.page_size()
    }

    /// Whether the kernel may write the memory
    /// ([`KernelSource::protection`]).
    pub(crate) fn protection(&self) -> Protection {
        self.source.protection()
    }

    /// What the CPU may do with the memory ([`KernelSource::cpu_view`]).
    pub(crate) fn cpu_view(&self) -> CpuView {
        self.source.cpu_view()
    }
}

impl<S: OpaqueSource, St: BufState> IoBuf<S, St> {
    fn retag<To: BufState>(self) -> IoBuf<S, To> {
        IoBuf { source: self.source, len: self.len, state: PhantomData }
    }

    /// Total size of the backing memory.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.source.capacity()
    }
}

impl<S: OpaqueSource, St: BufState> fmt::Debug for IoBuf<S, St> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoBuf")
            .field("state", &core::any::type_name::<St>())
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}

/// Length and ownership, in every state where the user owns the buffer.
impl<S: OpaqueSource, St: UserOwned> IoBuf<S, St> {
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

    /// The same buffer, as a member of the buffer set `U` ([`Cons`]),
    /// keeping its contents and `len`. Written `widen::<U, _>()`.
    ///
    /// An inherent method rather than `From`: the member's position `I`
    /// would be a parameter no `From` impl could constrain, and the impl
    /// would overlap `core`'s `From<T> for T`.
    #[must_use]
    pub fn widen<U, I>(self) -> IoBuf<U, St>
    where
        U: OpaqueSource + Member<S, I>,
    {
        IoBuf { source: U::inject(self.source), len: self.len, state: PhantomData }
    }

    /// The buffer as its member type `M`, keeping its contents and `len`.
    /// Written `narrow::<M, _>()`.
    ///
    /// Only where the user owns the buffer: an in-flight one stays the
    /// engine's.
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/buf/narrow.md")]
    ///
    /// # Errors
    ///
    /// The buffer itself, unchanged, when it holds another member.
    pub fn narrow<M, I>(self) -> Result<IoBuf<M, St>, Self>
    where
        M: OpaqueSource,
        S: Member<M, I>,
    {
        let Self { source, len, state } = self;
        match source.uninject() {
            Ok(source) => Ok(IoBuf { source, len, state }),
            Err(source) => Err(Self { source, len, state }),
        }
    }
}

/// Access to the bytes, in every state where the user owns them, for
/// memory the CPU may touch.
impl<S: CpuAccessible, St: UserOwned> IoBuf<S, St> {
    /// The meaningful bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `MemorySource` guarantees `capacity` readable, initialised
        // bytes that nothing else writes, `CpuAccessible` that plain loads
        // are fine, `len <= capacity`, and `St: UserOwned` means the kernel
        // holds no pointer into them.
        unsafe { core::slice::from_raw_parts(self.source.as_ptr().as_ptr(), self.len) }
    }
}

/// Changing the bytes, in every state where the user owns them, for
/// memory the CPU may store to.
impl<S: CpuWritable, St: UserOwned> IoBuf<S, St> {
    /// The meaningful bytes, mutably.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`; `CpuWritable` adds that the bytes are
        // writable and nothing else reads them, and `&mut self` makes the
        // borrow unique.
        unsafe { core::slice::from_raw_parts_mut(self.source.as_ptr().as_ptr(), self.len) }
    }
}

impl<S: OpaqueSource> IoBuf<S, Unsubmitted> {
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
}

impl<S: KernelSource> IoBuf<S, Unsubmitted> {
    /// Hands the memory to the kernel.
    pub(crate) fn submit(self) -> IoBuf<S, InFlight<Running>> {
        self.retag()
    }
}

/// Handing back, for buffers no backend was offered.
impl<S: OpaqueSource> IoBuf<S, Unsubmitted> {
    /// Hands back a buffer whose operation never started, as it was
    /// given. Safe: nothing but this value ever pointed into it.
    pub(crate) fn unsent(self) -> IoBuf<S, Completed> {
        self.retag()
    }

    /// Hands back a receiving buffer whose operation never started, with
    /// nothing received (`len` 0), as a failed read leaves one.
    pub(crate) fn unread(mut self) -> IoBuf<S, Completed> {
        self.len = 0;
        self.retag()
    }
}

/// Filling, for memory the CPU may store to.
impl<S: CpuWritable> IoBuf<S, Unsubmitted> {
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

impl<S: OpaqueSource> IoBuf<S, Completed> {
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
#[path = "../tests/unit/portable/buf.rs"]
mod tests;
