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
//! ```compile_fail,E0599
//! use core::ptr::NonNull;
//! use charon::buf::{IoBuf, KernelSource, OpaqueSource};
//! use charon::state::Completed;
//!
//! struct FileWindow(NonNull<u8>, usize);
//! // SAFETY: (sketch) a shared file mapping this value holds.
//! unsafe impl KernelSource for FileWindow {
//!     fn as_ptr(&self) -> NonNull<u8> { self.0 }
//! }
//!
//! // SAFETY: (sketch) as above.
//! unsafe impl OpaqueSource for FileWindow {
//!     fn capacity(&self) -> usize { self.1 }
//! }
//!
//! fn peek(buf: &IoBuf<FileWindow, Completed>) -> &[u8] {
//!     buf.as_slice() // another process may change these bytes
//! }
//! ```
//!
//! * [`MemorySource`], above [`KernelSource`]: the memory is mapped,
//!   initialised and written by nothing else. Memory where plain loads
//!   are slow or have side effects (write-combined or uncached mappings)
//!   stops here, with no accessor:
//!
//! ```compile_fail,E0599
//! use core::ptr::NonNull;
//! use charon::buf::{IoBuf, KernelSource, MemorySource, OpaqueSource};
//! use charon::state::Completed;
//!
//! struct Device(NonNull<u8>, usize);
//! // SAFETY: (sketch) a mapped, initialised, uncached device window.
//! unsafe impl KernelSource for Device {
//!     fn as_ptr(&self) -> NonNull<u8> { self.0 }
//! }
//!
//! // SAFETY: (sketch) as above.
//! unsafe impl OpaqueSource for Device {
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
/// whose length an [`IoBuf`] tracks. Nothing in charon takes such a
/// buffer to the kernel yet: every operation needs a [`KernelSource`],
/// the address.
///
/// ```
/// use charon::buf::{Heap, IoBuf, OpaqueSource};
///
/// /// Device memory with no mapping in this process.
/// struct Vram(usize);
/// // SAFETY: (sketch) the value holds the device allocation.
/// unsafe impl OpaqueSource for Vram {
///     fn capacity(&self) -> usize { self.0 }
/// }
///
/// let mut buf = IoBuf::new(Vram(4096));
/// buf.set_len(512);
/// let buf = buf.widen::<charon::buffer_set![Heap, Vram], _>();
/// let Ok(buf) = buf.narrow::<Vram, _>() else { unreachable!() };
/// assert_eq!((buf.len(), buf.capacity()), (512, 4096));
/// ```
///
/// Its bytes have no accessor:
///
/// ```compile_fail,E0599
/// use charon::buf::{IoBuf, OpaqueSource};
///
/// struct Vram(usize);
/// // SAFETY: (sketch) the value holds the device allocation.
/// unsafe impl OpaqueSource for Vram {
///     fn capacity(&self) -> usize { self.0 }
/// }
///
/// fn peek(buf: &IoBuf<Vram, charon::state::Completed>) -> &[u8] {
///     buf.as_slice() // there is no address to load from
/// }
/// ```
///
/// and no engine takes it, alone
///
/// ```compile_fail,E0277
/// use charon::buf::OpaqueSource;
///
/// struct Vram(usize);
/// // SAFETY: (sketch) the value holds the device allocation.
/// unsafe impl OpaqueSource for Vram {
///     fn capacity(&self) -> usize { self.0 }
/// }
///
/// fn run(engine: &charon::engine::Engine<'_, Vram>) {}
/// ```
///
/// or in a set:
///
/// ```compile_fail,E0277
/// use charon::buf::{Heap, OpaqueSource};
///
/// struct Vram(usize);
/// // SAFETY: (sketch) the value holds the device allocation.
/// unsafe impl OpaqueSource for Vram {
///     fn capacity(&self) -> usize { self.0 }
/// }
///
/// fn run(engine: &charon::engine::Engine<'_, charon::buffer_set![Heap, Vram]>) {}
/// ```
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
/// ```compile_fail,E0599
/// use core::ptr::NonNull;
/// use charon::buf::{CpuAccessible, IoBuf, KernelSource, MemorySource, OpaqueSource};
/// use charon::state::Unsubmitted;
///
/// struct Sealed(NonNull<u8>, usize);
/// // SAFETY: (sketch) a read-only view of a write-sealed memfd.
/// unsafe impl KernelSource for Sealed {
///     fn as_ptr(&self) -> NonNull<u8> { self.0 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for Sealed {
///     fn capacity(&self) -> usize { self.1 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl MemorySource for Sealed {}
/// // SAFETY: (sketch) as above.
/// unsafe impl CpuAccessible for Sealed {}
///
/// fn refill(buf: &mut IoBuf<Sealed, Unsubmitted>) {
///     buf.fill_from(b"no"); // the pages are mapped read-only
/// }
/// ```
///
/// and a set with such a member loses the store accessors too:
///
/// ```compile_fail,E0599
/// use core::ptr::NonNull;
/// use charon::buf::{CpuAccessible, Heap, IoBuf, KernelSource, MemorySource, OpaqueSource};
/// use charon::state::Completed;
///
/// struct Sealed(NonNull<u8>, usize);
/// // SAFETY: (sketch) a read-only view of a write-sealed memfd.
/// unsafe impl KernelSource for Sealed {
///     fn as_ptr(&self) -> NonNull<u8> { self.0 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for Sealed {
///     fn capacity(&self) -> usize { self.1 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl MemorySource for Sealed {}
/// // SAFETY: (sketch) as above.
/// unsafe impl CpuAccessible for Sealed {}
///
/// fn scribble(buf: &mut IoBuf<charon::buffer_set![Heap, Sealed], Completed>) {
///     let _ = buf.as_slice(); // fine: every member may be read
///     buf.as_mut_slice().fill(0); // the buffer may be `Sealed`
/// }
/// ```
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
/// The value lends the descriptor; it keeps it open and owns it. An
/// operation that takes such a buffer (none does yet; mapping it is
/// planned) gives the kernel the descriptor, the
/// [`offset`](Self::offset) and the
/// [`capacity`](OpaqueSource::capacity). Nothing is promised about the
/// object's contents or who else reaches it: another process may map
/// the same `memfd`. Code that adds the capacity to the offset checks
/// the sum (`checked_add`); the contract does not bound it.
///
/// ```
/// # #[cfg(unix)] {
/// use std::fs::File;
/// use std::os::fd::AsFd;
/// use charon::buf::{HandleSource, IoBuf, OpaqueSource};
/// use charon::op::BorrowedDescriptor;
///
/// /// A window of a file this value keeps open.
/// struct FileRange { file: File, offset: u64, len: usize }
/// // SAFETY: (sketch) the value owns the file, so the descriptor stays
/// // open and names the same file; the range never changes.
/// unsafe impl OpaqueSource for FileRange {
///     fn capacity(&self) -> usize { self.len }
/// }
/// // SAFETY: as above.
/// unsafe impl HandleSource for FileRange {
///     fn descriptor(&self) -> BorrowedDescriptor<'_> { self.file.as_fd() }
///     fn offset(&self) -> u64 { self.offset }
/// }
/// # }
/// ```
///
/// It has no address, so no accessor:
///
/// ```compile_fail,E0599
/// # #[cfg(unix)] {
/// use std::fs::File;
/// use std::os::fd::AsFd;
/// use charon::buf::{HandleSource, IoBuf, OpaqueSource};
/// use charon::op::BorrowedDescriptor;
///
/// struct FileRange(File, usize);
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for FileRange {
///     fn capacity(&self) -> usize { self.1 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl HandleSource for FileRange {
///     fn descriptor(&self) -> BorrowedDescriptor<'_> { self.0.as_fd() }
///     fn offset(&self) -> u64 { 0 }
/// }
///
/// fn peek(buf: &IoBuf<FileRange, charon::state::Completed>) -> &[u8] {
///     buf.as_slice() // the bytes are in the file, not at an address
/// }
/// # }
/// ```
///
/// and no engine takes it, since every operation needs an address:
///
/// ```compile_fail,E0277
/// # #[cfg(unix)] {
/// use std::fs::File;
/// use std::os::fd::AsFd;
/// use charon::buf::{HandleSource, OpaqueSource};
/// use charon::op::BorrowedDescriptor;
///
/// struct FileRange(File, usize);
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for FileRange {
///     fn capacity(&self) -> usize { self.1 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl HandleSource for FileRange {
///     fn descriptor(&self) -> BorrowedDescriptor<'_> { self.0.as_fd() }
///     fn offset(&self) -> u64 { 0 }
/// }
///
/// fn run(engine: &charon::engine::Engine<'_, FileRange>) {}
/// # }
/// ```
///
/// Memory with an address is not reached through a descriptor:
///
/// ```compile_fail,E0277
/// use charon::buf::{HandleSource, Heap};
///
/// fn by_descriptor<S: HandleSource>(_: &S) {}
/// by_descriptor(&Heap::new(8));
/// ```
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
        let memory = Box::into_raw(vec![0_u8; capacity].into_boxed_slice());
        // SAFETY: `Box::into_raw` never returns null.
        let memory = unsafe { NonNull::new_unchecked(memory) };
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
        let Some(align_nz) = core::num::NonZeroUsize::new(align) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        };
        let Ok(layout) = core::alloc::Layout::from_size_align(capacity, align) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        };
        if capacity == 0 {
            let ptr = NonNull::without_provenance(align_nz);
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
                // SAFETY: `memory` came from `Box::into_raw` and is freed only here.
                drop(unsafe { Box::from_raw(self.memory.as_ptr()) });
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
mod heap_aligned_tests {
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
        assert_eq!(buf.as_slice().as_ptr().addr() & 4095, 0);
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
}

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
/// ```
/// use core::ptr::NonNull;
/// use charon::buf::{
///     CpuAccessible, CpuWritable, Heap, IoBuf, KernelSource, MemorySource, OpaqueSource,
/// };
///
/// /// Heap memory a pool hands out.
/// struct Pooled(Heap);
/// // SAFETY: every answer is the owned `Heap`'s.
/// unsafe impl KernelSource for Pooled {
///     fn as_ptr(&self) -> NonNull<u8> { self.0.as_ptr() }
/// }
///
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for Pooled {
///     fn capacity(&self) -> usize { self.0.capacity() }
/// }
/// // SAFETY: as above.
/// unsafe impl MemorySource for Pooled {}
/// // SAFETY: as above.
/// unsafe impl CpuAccessible for Pooled {}
/// // SAFETY: as above.
/// unsafe impl CpuWritable for Pooled {}
///
/// type Buffers = charon::buffer_set![Heap, Pooled];
///
/// let mut buf = IoBuf::new(Heap::new(8));
/// buf.fill_from(b"obol");
/// let buf = buf.widen::<Buffers, _>();
/// assert_eq!(buf.as_slice(), b"obol"); // every member is `CpuAccessible`
/// let Err(buf) = buf.narrow::<Pooled, _>() else { unreachable!() };
/// let Ok(buf) = buf.narrow::<Heap, _>() else { unreachable!() };
/// assert_eq!(buf.len(), 4);
/// ```
///
/// A set is a list, not a mathematical set: `[A, B]` and `[B, A]` are
/// different types, and a type listed twice cannot be narrowed to, since
/// nothing says which position is meant:
///
/// ```compile_fail,E0283
/// use charon::buf::{Heap, IoBuf};
///
/// type Twice = charon::buffer_set![Heap, Heap];
///
/// let buf = IoBuf::new(Heap::new(8)).widen::<Twice, _>();
/// ```
///
/// A set is only as capable as its weakest member, so one member that is
/// only a [`KernelSource`] takes the accessors away until the buffer is
/// narrowed:
///
/// ```compile_fail,E0599
/// use core::ptr::NonNull;
/// use charon::buf::{Heap, IoBuf, KernelSource, OpaqueSource};
/// use charon::state::Completed;
///
/// struct FileWindow(NonNull<u8>, usize);
/// // SAFETY: (sketch) a shared file mapping this value holds.
/// unsafe impl KernelSource for FileWindow {
///     fn as_ptr(&self) -> NonNull<u8> { self.0 }
/// }
///
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for FileWindow {
///     fn capacity(&self) -> usize { self.1 }
/// }
///
/// type Buffers = charon::buffer_set![Heap, FileWindow];
///
/// fn peek(buf: &IoBuf<Buffers, Completed>) -> &[u8] {
///     buf.as_slice() // the buffer may be a `FileWindow`
/// }
/// ```
///
/// The two branches do not meet: a set of a [`Heap`] and a
/// [`HandleSource`] is neither a [`KernelSource`] nor a [`HandleSource`],
/// since the buffer may be either, and only [`OpaqueSource`] is left:
///
/// ```compile_fail,E0277
/// # #[cfg(unix)] {
/// use std::fs::File;
/// use std::os::fd::AsFd;
/// use charon::buf::{HandleSource, Heap, OpaqueSource};
/// use charon::op::BorrowedDescriptor;
///
/// struct FileRange(File, usize);
/// // SAFETY: (sketch) the value owns the file; the range never changes.
/// unsafe impl OpaqueSource for FileRange {
///     fn capacity(&self) -> usize { self.1 }
/// }
/// // SAFETY: (sketch) as above.
/// unsafe impl HandleSource for FileRange {
///     fn descriptor(&self) -> BorrowedDescriptor<'_> { self.0.as_fd() }
///     fn offset(&self) -> u64 { 0 }
/// }
///
/// fn by_descriptor<S: HandleSource>() {}
/// by_descriptor::<charon::buffer_set![Heap, FileRange]>(); // may be a `Heap`
/// # }
/// ```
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
/// ```compile_fail,E0277
/// use core::ptr::NonNull;
/// use charon::buf::{
///     CpuAccessible, CpuWritable, Heap, IoBuf, KernelSource, MemorySource, OpaqueSource,
/// };
///
/// /// Heap memory a pool hands out.
/// struct Pooled(Heap);
/// // SAFETY: every answer is the owned `Heap`'s.
/// unsafe impl KernelSource for Pooled {
///     fn as_ptr(&self) -> NonNull<u8> { self.0.as_ptr() }
/// }
///
/// // SAFETY: (sketch) as above.
/// unsafe impl OpaqueSource for Pooled {
///     fn capacity(&self) -> usize { self.0.capacity() }
/// }
/// // SAFETY: as above.
/// unsafe impl MemorySource for Pooled {}
/// // SAFETY: as above.
/// unsafe impl CpuAccessible for Pooled {}
/// // SAFETY: as above.
/// unsafe impl CpuWritable for Pooled {}
///
/// type Buffers = charon::buffer_set![Pooled];
///
/// let buf = IoBuf::new(Heap::new(8)).widen::<Buffers, _>(); // not a member
/// ```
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
/// ```compile_fail,E0277
/// use charon::buf::{Heap, Includes};
/// use charon::slab::SlabSlice;
///
/// fn requires_slab<'a, S: Includes<SlabSlice<'a>, I>, I>() {}
/// requires_slab::<Heap, _>(); // `Heap` does not include `SlabSlice`
/// ```
///
/// Custom types cannot implement `Includes` because it is sealed:
///
/// ```compile_fail,E0277
/// use charon::buf::Includes;
/// use charon::slab::SlabSlice;
///
/// struct Custom;
/// impl<'a> Includes<SlabSlice<'a>, ()> for Custom {}
/// ```
///
/// [`Engine::register_slab`](crate::engine::Engine::register_slab) also
/// rejects buffer sets that do not contain [`SlabSlice`]:
///
/// ```compile_fail,E0277
/// use charon::buf::Heap;
/// use charon::engine::Engine;
/// use charon::slab::Slab;
///
/// fn try_pin(engine: &mut Engine<'_, charon::buffer_set![Heap]>, slab: &Slab) {
///     let _ = engine.register_slab(slab);
/// }
/// ```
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

    /// The pages mapping the memory ([`KernelSource::page_size`]); only
    /// Linux advises memory.
    #[cfg(target_os = "linux")]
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
    /// ```compile_fail,E0599
    /// use charon::buf::{Heap, IoBuf};
    /// use charon::state::{InFlight, Running};
    ///
    /// fn take(buf: IoBuf<charon::buffer_set![Heap], InFlight<Running>>) {
    ///     let _ = buf.narrow::<Heap, _>();
    /// }
    /// ```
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

    /// A range of an object a borrowed descriptor names.
    #[cfg(unix)]
    #[derive(Debug)]
    struct Window<'fd>(BorrowedDescriptor<'fd>, u64, usize);

    // SAFETY: test-only; the borrow keeps the descriptor open for the
    // value's life, and the answers never change.
    #[cfg(unix)]
    unsafe impl OpaqueSource for Window<'_> {
        fn capacity(&self) -> usize {
            self.2
        }
    }

    // SAFETY: as above.
    #[cfg(unix)]
    unsafe impl HandleSource for Window<'_> {
        fn descriptor(&self) -> BorrowedDescriptor<'_> {
            self.0
        }

        fn offset(&self) -> u64 {
            self.1
        }
    }

    /// A second type for the same contract, so a set can hold both.
    #[cfg(unix)]
    #[derive(Debug)]
    struct Other<'fd>(Window<'fd>);

    // SAFETY: every answer is the owned `Window`'s.
    #[cfg(unix)]
    unsafe impl OpaqueSource for Other<'_> {
        fn capacity(&self) -> usize {
            self.0.capacity()
        }
    }

    // SAFETY: as above.
    #[cfg(unix)]
    unsafe impl HandleSource for Other<'_> {
        fn descriptor(&self) -> BorrowedDescriptor<'_> {
            self.0.descriptor()
        }

        fn offset(&self) -> u64 {
            self.0.offset()
        }
    }

    #[cfg(unix)]
    #[test]
    fn sets_forward_descriptor_and_offset() {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        type Windows<'fd> = crate::buffer_set![Window<'fd>, Other<'fd>];
        let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
        let (out, err) = (stdout.as_fd(), stderr.as_fd());
        assert_ne!(out.as_raw_fd(), err.as_raw_fd());

        let head = IoBuf::new(Window(out, 4096, 512)).widen::<Windows<'_>, _>();
        assert_eq!(head.source.descriptor().as_raw_fd(), out.as_raw_fd());
        assert_eq!((head.source.offset(), head.capacity()), (4096, 512));

        let tail = IoBuf::new(Other(Window(err, 8192, 64))).widen::<Windows<'_>, _>();
        assert_eq!(tail.source.descriptor().as_raw_fd(), err.as_raw_fd());
        assert_eq!((tail.source.offset(), tail.capacity()), (8192, 64));

        let Err(tail) = tail.narrow::<Window<'_>, _>() else { panic!("an `Other` is no `Window`") };
        let Ok(tail) = tail.narrow::<Other<'_>, _>() else { panic!("an `Other` is an `Other`") };
        assert_eq!(tail.into_source().offset(), 8192);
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
}
