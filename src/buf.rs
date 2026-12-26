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
//!   written by nothing else, and initialised across its tracked prefix
//!   (`0..IoBuf::initialized()`), while the remaining bytes may be
//!   uninitialised (`MaybeUninit<u8>`). Memory where plain loads are slow or
//!   have side effects (write-combined or uncached mappings) stops here, with
//!   no accessor:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/buf/overview_4.md")]
//!
//! * [`CpuAccessible`], above [`MemorySource`]: user code may load the
//!   initialised bytes, through [`IoBuf::as_slice`] and
//!   [`IoBuf::initialized_slice`].
//! * [`CpuWritable`], above [`CpuAccessible`]: user code may also store
//!   to the buffer, through [`IoBuf::as_mut_slice`],
//!   [`IoBuf::initialized_mut`], [`IoBuf::capacity_mut`],
//!   [`IoBuf::spare_capacity_mut`], [`IoBuf::fill_from`],
//!   [`IoBuf::put_slice`], [`IoBuf::zero_init`] and [`IoBuf::zero_fill`]. A
//!   read-only view (a sealed `memfd`) stops below it.
#![allow(
    unsafe_code,
    reason = "OpaqueSource, KernelSource, HandleSource, MemorySource, CpuAccessible and CpuWritable contracts, and raw access to in-flight memory; every block carries a SAFETY comment"
)]

use arbitrary_int::{u6, u57};
use core::fmt;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use crate::op::BorrowedDescriptor;
use crate::slab::{PageSize, SlabSlice};
use crate::state::{
    BufState, Canceling, Completed, InFlight, Phase, Running, Unsubmitted, UserOwned,
};
use crate::vm::VmSlice;

mod external;
mod list;
pub use external::{DeviceMemory, ExternalHostMemory, ExternalReadMemory, ExternalWriteMemory};
pub use list::{IntoIter, IoBufs};

#[cfg(target_os = "linux")]
mod dma;
#[cfg(target_os = "linux")]
pub use dma::{DmaBuf, DmaCpuMapping, DmaHeap, DmaMapping};
#[cfg(target_os = "linux")]
mod secret;
#[cfg(target_os = "linux")]
pub use secret::SecretMemory;
#[cfg(target_os = "linux")]
mod iommu;
#[cfg(target_os = "linux")]
pub use iommu::{IoAddressSpace, IovaAccess, IovaAddress, IovaCpuMemory, IovaFile, IovaMemory};
#[cfg(target_os = "freebsd")]
pub(crate) mod netmap;
#[cfg(target_os = "freebsd")]
pub use netmap::{NetmapBuffer, NetmapCpuBuffer, NetmapPool};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    AweMapping, AwePages, DeviceMemoryHandle, MemorySection, SectionCpuMapping, SectionMapping,
};
#[cfg(target_os = "macos")]
pub(crate) mod apple;
#[cfg(target_os = "macos")]
pub use apple::{
    AppleCpuMapping, IoSurface, IoSurfaceMapping, MachMemoryEntry, MachMemoryMapping,
    MachSendRight, MetalBuffer, MetalMapping, MetalNoCopy,
};
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "macos",
    target_os = "illumos",
    target_os = "solaris"
))]
mod shared;
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "macos",
    target_os = "illumos",
    target_os = "solaris"
))]
pub use shared::SharedMemory;
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "macos",
    target_os = "illumos",
    target_os = "solaris"
))]
mod sysv;
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "macos",
    target_os = "illumos",
    target_os = "solaris"
))]
pub use sysv::{SystemVCpuMemory, SystemVKind, SystemVMemory};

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
///   handed to anything else, until it is dropped;
/// * [`initially_initialized`](Self::initially_initialized) returns a count at
///   most [`capacity`](Self::capacity) whose leading bytes satisfy any
///   initialization promise required by subtraits such as [`MemorySource`].
pub unsafe trait OpaqueSource {
    /// Size of the memory region in bytes.
    fn capacity(&self) -> usize;

    /// Number of leading bytes guaranteed to be initialized when wrapped in a
    /// fresh [`IoBuf`], which bounds [`IoBuf::set_len`].
    ///
    /// Required, so no implementor exposes uninitialized bytes or loses
    /// `set_len` by default. A [`MemorySource`] returns its initialized
    /// prefix: `0` for fresh allocations, `capacity` for zeroed or
    /// populated memory ([`SlabSlice`], [`VmSlice`],
    /// zeroed [`Heap`]). Memory the CPU never reads through the buffer
    /// (device memory, file ranges, handles) returns
    /// [`capacity`](Self::capacity).
    fn initially_initialized(&self) -> usize;

    /// True if the allocator guarantees physical contiguity of the entire range.
    /// This property is advisory and does not imply a DMA address.
    fn contiguous(&self) -> bool {
        false
    }

    /// The requested NUMA node, if the backing has a placement policy.
    /// Enforcement depends on the allocator and operating system.
    fn numa_node(&self) -> Option<u32> {
        None
    }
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

    /// Whether a route that pins user pages may use this backing.
    fn pin_policy(&self) -> PinPolicy {
        PinPolicy::MayPin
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

/// Admission for routes that pin user memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinPolicy {
    /// The backing permits pinning attempts; the kernel can still refuse.
    MayPin,
    /// Only copying and other non-pinning routes may use the backing.
    NoPin,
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

/// Memory that only its owner changes: mapped, initialised across its
/// tracked prefix, and changed by nothing but its owner and the operations it
/// is submitted to.
///
/// # Safety
///
/// In addition to the [`KernelSource`] contract, for as long as the value
/// exists, including across moves:
///
/// * the [`capacity`](OpaqueSource::capacity) bytes at
///   [`as_ptr`](KernelSource::as_ptr) are mapped readable in this
///   process, and the first
///   [`initially_initialized`](OpaqueSource::initially_initialized) bytes
///   (at most `capacity`) are initialised; the remaining bytes may be
///   uninitialised (`MaybeUninit<u8>`);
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
/// [`IoBuf::as_slice`] and [`IoBuf::initialized_slice`].
///
/// # Safety
///
/// In addition to the [`MemorySource`] contract, for as long as the value
/// exists: ordinary loads from the initialised bytes within the
/// [`capacity`](OpaqueSource::capacity) bytes at
/// [`as_ptr`](KernelSource::as_ptr) have no side effects, so user code may
/// view the initialised prefix as a plain slice.
pub unsafe trait CpuAccessible: MemorySource {}

/// Backing memory the CPU may also write directly, which unlocks
/// [`IoBuf::as_mut_slice`], [`IoBuf::initialized_mut`],
/// [`IoBuf::capacity_mut`], [`IoBuf::spare_capacity_mut`],
/// [`IoBuf::fill_from`], [`IoBuf::put_slice`], [`IoBuf::zero_init`] and
/// [`IoBuf::zero_fill`].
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

/// A descriptor-owned range of a shrink-sealed anonymous memory file.
/// The file can be shared or written through its descriptor; this backing
/// does not promise sole CPU access or provide an address.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[derive(Debug)]
pub struct MemfdRange {
    file: crate::op::OwnedDescriptor,
    offset: u64,
    capacity: usize,
    pages: Option<PageSize>,
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl MemfdRange {
    /// Allocates a zero-filled anonymous file with a close-on-exec descriptor
    /// and a permanent seal against shrinking. Additional seals can be added.
    ///
    /// # Errors
    ///
    /// Returns the system error if creation, sizing or sealing fails.
    pub fn try_new(capacity: usize) -> Result<Self, crate::error::Error> {
        Self::try_with_pages(capacity, PageSize::Base)
    }

    /// Allocates a sealed anonymous file with the exact requested page size.
    /// Explicit large-page extents must be nonempty and page-aligned in length.
    ///
    /// # Errors
    ///
    /// Refuses invalid extents or returns the OS creation, allocation or seal error.
    pub fn try_with_pages(capacity: usize, pages: PageSize) -> Result<Self, crate::error::Error> {
        use crate::error::{Error, ErrorKind};
        use rustix::fs::{MemfdFlags, SealFlags};
        let flags = match pages {
            PageSize::Base => MemfdFlags::empty(),
            PageSize::Huge => MemfdFlags::HUGETLB | MemfdFlags::HUGE_2MB,
            PageSize::Giant => MemfdFlags::HUGETLB | MemfdFlags::HUGE_1GB,
        };
        if pages != PageSize::Base && (capacity == 0 || !capacity.is_multiple_of(pages.bytes())) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let size = u64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let file = rustix::fs::memfd_create(
            "charon-buffer",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING | flags,
        )?;
        rustix::fs::ftruncate(&file, size)?;
        rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK)?;
        Ok(Self { file, offset: 0, capacity, pages: Some(pages) })
    }

    /// Takes ownership of an existing shrink-sealed file and a byte range.
    /// The caller can retain other descriptors or mappings of that file.
    ///
    /// # Errors
    ///
    /// Returns the error and original descriptor if the seal is missing,
    /// the extent overflows or lies outside the file, or the system rejects
    /// a metadata query. Does not change the file or its seals.
    pub fn try_from_descriptor(
        file: crate::op::OwnedDescriptor,
        offset: u64,
        capacity: usize,
    ) -> Result<Self, (crate::error::Error, crate::op::OwnedDescriptor)> {
        use crate::error::{Error, ErrorKind};
        let validate = || -> Result<(), Error> {
            let invalid = || Error::new(ErrorKind::InvalidInput);
            let end = offset
                .checked_add(u64::try_from(capacity).map_err(|_| invalid())?)
                .ok_or_else(invalid)?;
            // Read the permanent seal first, so the subsequent size cannot shrink.
            let seals = rustix::fs::fcntl_get_seals(&file)?;
            if !seals.contains(rustix::fs::SealFlags::SHRINK) {
                return Err(invalid());
            }
            let stat = rustix::fs::fstat(&file)?;
            if u64::try_from(stat.st_size).is_ok_and(|size| end <= size) {
                Ok(())
            } else {
                Err(invalid())
            }
        };
        if let Err(error) = validate() {
            return Err((error, file));
        }
        Ok(Self { file, offset, capacity, pages: None })
    }

    /// Page size selected at creation, or `None` for an adopted descriptor.
    #[must_use]
    pub const fn allocated_page_size(&self) -> Option<PageSize> {
        self.pages
    }
}

// SAFETY: the owned file keeps the object alive; the permanent shrink seal
// keeps its checked extent present, even across moves and other descriptors.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
unsafe impl OpaqueSource for MemfdRange {
    fn capacity(&self) -> usize {
        self.capacity
    }

    fn initially_initialized(&self) -> usize {
        self.capacity
    }

    fn contiguous(&self) -> bool {
        self.pages.is_some_and(|pages| pages != PageSize::Base && self.capacity <= pages.bytes())
    }
}

// SAFETY: the owned descriptor and fixed extent stay valid across moves and
// threads; no address-based promise is made.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
unsafe impl HandleSource for MemfdRange {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        std::os::fd::AsFd::as_fd(&self.file)
    }

    fn offset(&self) -> u64 {
        self.offset
    }
}

#[cfg(all(test, not(miri), any(target_os = "linux", target_os = "freebsd")))]
#[path = "../tests/unit/unix/buf_memfd.rs"]
mod memfd_tests;

/// Heap-allocated memory for I/O buffers.
///
/// By default ([`Heap::try_new`], [`Heap::new`], [`Heap::try_aligned`],
/// [`Heap::aligned`]), bytes start uninitialised (`MaybeUninit<u8>`) and are
/// tracked by [`IoBuf`]'s initialised prefix. Use [`Heap::try_zeroed`],
/// [`Heap::zeroed`], [`Heap::try_aligned_zeroed`], or [`Heap::zero_init`]
/// when eager zero-initialisation is required.
pub struct Heap {
    // Raw pointer rather than `Box`: moving a `Box` invalidates pointers
    // derived from it. A vectored operation carries sixteen buffers, so the
    // rest shares one word.
    ptr: NonNull<MaybeUninit<u8>>,
    extent: Extent,
}

const _: () = assert!(size_of::<Heap>() <= 16);

use extent::Extent;

mod extent {
    #![expect(unreachable_pub, reason = "the macro makes the accessors public")]

    use arbitrary_int::{u6, u57};

    /// What a [`Heap`](super::Heap) knows of its allocation besides the
    /// address.
    #[bitbybit::bitfield(u64, default = 0)]
    pub(super) struct Extent {
        /// The size in bytes. No address space has more than it can hold.
        #[bits(0..=56, rw)]
        len: u57,
        /// The alignment, as a power of two.
        #[bits(57..=62, rw)]
        align_shift: u6,
        /// Whether every byte is initialised.
        #[bit(63, rw)]
        zeroed: bool,
    }
}

impl Heap {
    const fn len(&self) -> usize {
        crate::num::usize_from_u64(self.extent.len().value())
    }

    fn alloc_with(
        capacity: usize,
        align: usize,
        zeroed: bool,
    ) -> Result<Self, crate::error::Error> {
        let Ok(layout) = core::alloc::Layout::from_size_align(capacity, align) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        };
        let align_shift = u8::try_from(layout.align().trailing_zeros());
        let Some(align_shift) = align_shift.ok().and_then(|shift| u6::try_new(shift).ok()) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        };
        let Ok(len) = u57::try_new(crate::num::u64_from_usize(capacity)) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::OutOfMemory));
        };
        let extent = Extent::DEFAULT.with_len(len).with_align_shift(align_shift);
        if capacity == 0 {
            let ptr = layout.dangling_ptr().cast::<MaybeUninit<u8>>();
            return Ok(Self { ptr, extent });
        }
        let raw = if zeroed {
            // SAFETY: `layout.size() == capacity > 0` and `layout.align()` is a
            // validated power of two.
            unsafe { alloc::alloc::alloc_zeroed(layout) }
        } else {
            // SAFETY: `layout.size() == capacity > 0` and `layout.align()` is a
            // validated power of two.
            unsafe { alloc::alloc::alloc(layout) }
        };
        let Some(ptr) = NonNull::new(raw.cast::<MaybeUninit<u8>>()) else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::OutOfMemory));
        };
        Ok(Self { ptr, extent: extent.with_zeroed(zeroed) })
    }

    fn alloc_or_abort(capacity: usize, zeroed: bool) -> Self {
        let layout = core::alloc::Layout::from_size_align(capacity, 1);
        assert!(layout.is_ok(), "capacity {capacity} exceeds allocation limit");
        let Ok(layout) = layout else {
            alloc::alloc::handle_alloc_error(core::alloc::Layout::new::<u8>());
        };
        match Self::alloc_with(capacity, 1, zeroed) {
            Ok(heap) => heap,
            Err(_) => alloc::alloc::handle_alloc_error(layout),
        }
    }

    /// Allocates `capacity` uninitialised bytes, aborting if allocation
    /// fails.
    ///
    /// Prefer [`Heap::try_new`] or [`IoBuf::try_heap`], which return the
    /// failure as an error; this crate's own code and tests use only those.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` exceeds `isize::MAX`; invokes the global allocation
    /// error handler if allocation fails.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::alloc_or_abort(capacity, false)
    }

    /// Allocates `capacity` zero-initialised bytes.
    ///
    /// Prefer [`Heap::try_zeroed`] or [`IoBuf::try_heap_zeroed`], which
    /// return allocation failure as an error; this crate's own code and
    /// tests use only those.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` exceeds `isize::MAX`; invokes the global allocation
    /// error handler if allocation fails.
    #[must_use]
    pub fn zeroed(capacity: usize) -> Self {
        Self::alloc_or_abort(capacity, true)
    }

    /// Fallibly allocates `capacity` uninitialised bytes.
    ///
    /// When `capacity == 0`, no allocation is made.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// if `capacity` exceeds `isize::MAX`, or
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if the
    /// allocator returns null.
    pub fn try_new(capacity: usize) -> Result<Self, crate::error::Error> {
        Self::alloc_with(capacity, 1, false)
    }

    /// Fallibly allocates `capacity` zero-initialised bytes.
    ///
    /// When `capacity == 0`, no allocation is made.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// if `capacity` exceeds `isize::MAX`, or
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if the
    /// allocator returns null.
    pub fn try_zeroed(capacity: usize) -> Result<Self, crate::error::Error> {
        Self::alloc_with(capacity, 1, true)
    }

    /// Fallibly allocates `capacity` uninitialised bytes aligned to at least
    /// `align` bytes.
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
    pub fn try_aligned(capacity: usize, align: usize) -> Result<Self, crate::error::Error> {
        Self::alloc_with(capacity, align, false)
    }

    /// Fallibly allocates `capacity` zero-initialised bytes aligned to at least
    /// `align` bytes.
    ///
    /// Same layout and zero-capacity guarantees as [`Heap::try_aligned`],
    /// starting with all `capacity` bytes initialised to zero.
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_aligned`].
    pub fn try_aligned_zeroed(capacity: usize, align: usize) -> Result<Self, crate::error::Error> {
        Self::alloc_with(capacity, align, true)
    }

    /// Alias for [`Heap::try_aligned`].
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_aligned`].
    pub fn aligned(capacity: usize, align: usize) -> Result<Self, crate::error::Error> {
        Self::try_aligned(capacity, align)
    }

    /// Eagerly zero-initialises every byte of this heap allocation in place.
    ///
    /// After this call, [`OpaqueSource::initially_initialized`] returns
    /// [`OpaqueSource::capacity`].
    pub const fn zero_init(&mut self) {
        if self.len() > 0 {
            // SAFETY: `self.ptr` uniquely owns `self.len()` writable bytes of
            // this allocation; writing zeroes initialises every byte.
            unsafe {
                self.ptr.as_ptr().cast::<u8>().write_bytes(0, self.len());
            }
            self.extent = self.extent.with_zeroed(true);
        }
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        if self.len() == 0 {
            return;
        }
        let Some(align) = 1_usize.checked_shl(u32::from(self.extent.align_shift().value())) else {
            return;
        };
        let Ok(layout) = core::alloc::Layout::from_size_align(self.len(), align) else {
            return;
        };
        // SAFETY: `self.len() > 0` and `self.ptr` came from `alloc(layout)` or
        // `alloc_zeroed(layout)` with this exact `layout` and is freed only here.
        unsafe { alloc::alloc::dealloc(self.ptr.as_ptr().cast(), layout) };
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/buf/heap_aligned.rs"]
mod heap_aligned_tests;

impl fmt::Debug for Heap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heap").field("capacity", &self.len()).finish_non_exhaustive()
    }
}

// SAFETY: `Heap` uniquely owns its allocation, like `Box<[MaybeUninit<u8>]>`.
unsafe impl Send for Heap {}
// SAFETY: `&Heap` exposes no way to reach the bytes.
unsafe impl Sync for Heap {}

// SAFETY: the allocation lives, unmoved, until `Drop`, and nothing but this
// value points at it; it is `CpuWritable` (below), so the CPU may read
// initialised bytes and write anywhere within `capacity`.
unsafe impl KernelSource for Heap {
    fn as_ptr(&self) -> NonNull<u8> {
        self.ptr.cast()
    }

    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}

// SAFETY: as for `KernelSource` above; `initially_initialized` reports
// `capacity` only when allocated via `alloc_zeroed` or zeroed by `zero_init`.
unsafe impl OpaqueSource for Heap {
    fn capacity(&self) -> usize {
        self.len()
    }

    fn initially_initialized(&self) -> usize {
        if self.extent.zeroed() { self.len() } else { 0 }
    }
}

// SAFETY: the memory is mapped, reached only through this value, and
// initialised across `0..initially_initialized()`.
unsafe impl MemorySource for Heap {}

// SAFETY: ordinary heap memory, mapped for the whole life of the value; plain
// loads from initialised bytes have no side effects.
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
/// Used by [`Engine::register_slab`](crate::engine::Engine::register_slab) and
/// [`Engine::register_reservation`](crate::engine::Engine::register_reservation)
/// so engines over both standalone [`SlabSlice`] or [`VmSlice`] buffers and
/// [`Cons`] buffer sets containing them can register their memory, while
/// rejecting incompatible buffer sources at compile time.
///
/// `I` is inferred as `_` when `M` appears once in `Self`. Sealed: only
/// [`SlabSlice`] and [`VmSlice`] themselves and [`Cons`] lists satisfying
/// [`Member`] implement it.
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

impl<A: crate::state::Access> sealed::Sealed for VmSlice<'_, A> {}

impl<A: crate::state::Access> Includes<Self, SelfOnly> for VmSlice<'_, A> {}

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

    fn pin_policy(&self) -> PinPolicy {
        match self {
            Self::Head(head) => head.pin_policy(),
            Self::Tail(tail) => tail.pin_policy(),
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
// with that member's capacity and initial initialisation, so the member's
// contract is the set's.
unsafe impl<H: OpaqueSource, T: OpaqueSource> OpaqueSource for Cons<H, T> {
    fn capacity(&self) -> usize {
        match self {
            Self::Head(head) => head.capacity(),
            Self::Tail(tail) => tail.capacity(),
        }
    }

    fn initially_initialized(&self) -> usize {
        match self {
            Self::Head(head) => head.initially_initialized(),
            Self::Tail(tail) => tail.initially_initialized(),
        }
    }

    fn contiguous(&self) -> bool {
        match self {
            Self::Head(head) => head.contiguous(),
            Self::Tail(tail) => tail.contiguous(),
        }
    }

    fn numa_node(&self) -> Option<u32> {
        match self {
            Self::Head(head) => head.numa_node(),
            Self::Tail(tail) => tail.numa_node(),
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

    fn initially_initialized(&self) -> usize {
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
/// `len` is the number of meaningful bytes: what a write/send reads from the
/// buffer, and what a read/recv wrote into it. `initialized` is the
/// high-water mark of bytes known to be initialised, always preserving the
/// invariant `0 <= len <= initialized <= capacity`.
#[repr(C)]
pub struct IoBuf<S: OpaqueSource, St: BufState> {
    source: S,
    len: usize,
    initialized: usize,
    state: PhantomData<fn() -> St>,
}

impl<S: KernelSource, St: BufState> IoBuf<S, St> {
    /// Address, capacity and `len`, for describing the buffer to a
    /// backend. Reading them never touches the bytes.
    pub(crate) fn raw_parts(&self) -> (NonNull<u8>, usize, usize) {
        (self.source.as_ptr(), self.source.capacity(), self.len)
    }

    /// Number of leading bytes currently tracked as initialised.
    #[cfg(feature = "crypto")]
    pub(crate) const fn initialized_len(&self) -> usize {
        self.initialized
    }

    /// The pages mapping the memory ([`KernelSource::page_size`]).
    #[must_use]
    pub fn page_size(&self) -> PageSize {
        self.source.page_size()
    }

    /// The backing's pinning admission policy.
    #[must_use]
    pub fn pin_policy(&self) -> PinPolicy {
        self.source.pin_policy()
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
    /// Notes `len` bytes written, no more than fit.
    fn record(&mut self, len: usize) {
        self.len = len.min(self.source.capacity());
        self.initialized = self.initialized.max(self.len);
    }

    fn retag<To: BufState>(self) -> IoBuf<S, To> {
        IoBuf {
            source: self.source,
            len: self.len,
            initialized: self.initialized,
            state: PhantomData,
        }
    }

    /// Total size of the backing memory.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.source.capacity()
    }

    /// True when physical contiguity of the whole backing is guaranteed.
    #[must_use]
    pub fn contiguous(&self) -> bool {
        self.source.contiguous()
    }

    /// The backing's requested NUMA node, if any.
    #[must_use]
    pub fn numa_node(&self) -> Option<u32> {
        self.source.numa_node()
    }
}

impl<S: OpaqueSource, St: BufState> fmt::Debug for IoBuf<S, St> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoBuf")
            .field("state", &core::any::type_name::<St>())
            .field("len", &self.len)
            .field("initialized", &self.initialized)
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}

/// Length, initialised prefix and ownership, in every state where the user owns
/// the buffer.
impl<S: OpaqueSource, St: UserOwned> IoBuf<S, St> {
    /// Number of meaningful bytes (`<= self.initialized()`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no meaningful bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of leading bytes guaranteed to be initialised (`<= self.capacity()`).
    #[must_use]
    pub const fn initialized(&self) -> usize {
        self.initialized
    }

    /// Gives the backing memory back.
    #[must_use]
    pub fn into_source(self) -> S {
        self.source
    }

    /// The same buffer, as a member of the buffer set `U` ([`Cons`]),
    /// keeping its contents, `len` and `initialized` prefix. Written
    /// `widen::<U, _>()`.
    ///
    /// An inherent method rather than `From`: the member's position `I`
    /// would be a parameter no `From` impl could constrain, and the impl
    /// would overlap `core`'s `From<T> for T`.
    #[must_use]
    pub fn widen<U, I>(self) -> IoBuf<U, St>
    where
        U: OpaqueSource + Member<S, I>,
    {
        IoBuf {
            source: U::inject(self.source),
            len: self.len,
            initialized: self.initialized,
            state: PhantomData,
        }
    }

    /// The buffer as its member type `M`, keeping its contents, `len` and
    /// `initialized` prefix. Written `narrow::<M, _>()`.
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
        let Self { source, len, initialized, state } = self;
        match source.uninject() {
            Ok(source) => Ok(IoBuf { source, len, initialized, state }),
            Err(source) => Err(Self { source, len, initialized, state }),
        }
    }
}

/// Access to the initialised bytes, in every state where the user owns them,
/// for memory the CPU may touch.
impl<S: CpuAccessible, St: UserOwned> IoBuf<S, St> {
    /// The meaningful bytes (`0..self.len()`).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `MemorySource` guarantees `capacity` readable bytes with
        // `0..initialized` initialised and written by nothing else,
        // `CpuAccessible` guarantees plain loads have no side effects,
        // `len <= initialized <= capacity`, and `St: UserOwned` means the
        // kernel holds no pointer into them.
        unsafe { core::slice::from_raw_parts(self.source.as_ptr().as_ptr(), self.len) }
    }

    /// The initialised prefix (`0..self.initialized()`).
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/buf/initialized_slice_inflight.md")]
    #[must_use]
    pub fn initialized_slice(&self) -> &[u8] {
        // SAFETY: as in `as_slice`, with `initialized <= capacity`.
        unsafe { core::slice::from_raw_parts(self.source.as_ptr().as_ptr(), self.initialized) }
    }
}

/// Changing the initialised bytes, in every state where the user owns them, for
/// memory the CPU may store to.
impl<S: CpuWritable, St: UserOwned> IoBuf<S, St> {
    /// The meaningful bytes (`0..self.len()`), mutably.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`; `CpuWritable` adds that the bytes are
        // writable and nothing else reads them, and `&mut self` makes the
        // borrow unique.
        unsafe { core::slice::from_raw_parts_mut(self.source.as_ptr().as_ptr(), self.len) }
    }

    /// The initialised prefix (`0..self.initialized()`), mutably.
    #[must_use]
    pub fn initialized_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_mut_slice`, with `initialized <= capacity`.
        unsafe { core::slice::from_raw_parts_mut(self.source.as_ptr().as_ptr(), self.initialized) }
    }
}

/// Fallible heap-backed buffer constructors.
impl IoBuf<Heap, Unsubmitted> {
    /// Fallibly allocates an uninitialised heap buffer of `capacity` bytes.
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_new`].
    pub fn try_heap(capacity: usize) -> Result<Self, crate::error::Error> {
        Heap::try_new(capacity).map(Self::new)
    }

    /// Fallibly allocates a zero-initialised heap buffer of `capacity` bytes
    /// (`len == 0`, `initialized == capacity`).
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_zeroed`].
    pub fn try_heap_zeroed(capacity: usize) -> Result<Self, crate::error::Error> {
        Heap::try_zeroed(capacity).map(Self::new)
    }

    /// Fallibly allocates an uninitialised heap buffer of `capacity` bytes
    /// aligned to at least `align` bytes.
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_aligned`].
    pub fn try_heap_aligned(capacity: usize, align: usize) -> Result<Self, crate::error::Error> {
        Heap::try_aligned(capacity, align).map(Self::new)
    }

    /// Fallibly allocates a zero-initialised heap buffer of `capacity` bytes
    /// aligned to at least `align` bytes (`len == 0`, `initialized == capacity`).
    ///
    /// # Errors
    ///
    /// Same as [`Heap::try_aligned_zeroed`].
    pub fn try_heap_aligned_zeroed(
        capacity: usize,
        align: usize,
    ) -> Result<Self, crate::error::Error> {
        Heap::try_aligned_zeroed(capacity, align).map(Self::new)
    }
}

impl<S: OpaqueSource> IoBuf<S, Unsubmitted> {
    /// Wraps `source` as an empty buffer (`len == 0`), starting with
    /// `initialized = source.initially_initialized().min(source.capacity())`.
    #[must_use]
    pub fn new(source: S) -> Self {
        let initialized = source.initially_initialized().min(source.capacity());
        Self { source, len: 0, initialized, state: PhantomData }
    }

    /// Sets the number of meaningful bytes within the initialised prefix.
    ///
    /// # Panics
    ///
    /// If `len` exceeds [`initialized`](Self::initialized).
    pub fn set_len(&mut self, len: usize) {
        assert!(len <= self.initialized, "len {len} exceeds initialized {}", self.initialized);
        self.len = len;
    }

    /// Resets `len` to zero while preserving [`initialized`](Self::initialized).
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Advances [`initialized`](Self::initialized) to at least `initialized`
    /// bytes without shrinking it.
    ///
    /// # Panics
    ///
    /// If `initialized` exceeds [`capacity`](Self::capacity).
    ///
    /// # Safety
    ///
    /// If `S` is a [`MemorySource`], every byte in `0..initialized` must
    /// already be initialised (for example, written through
    /// [`capacity_mut`](Self::capacity_mut) or
    /// [`spare_capacity_mut`](Self::spare_capacity_mut)).
    pub unsafe fn assume_init_to(&mut self, initialized: usize) {
        assert!(
            initialized <= self.capacity(),
            "initialized {initialized} exceeds capacity {}",
            self.capacity()
        );
        if initialized > self.initialized {
            self.initialized = initialized;
        }
    }

    /// Advances [`len`](Self::len) by `cnt` bytes after writing into
    /// [`spare_capacity_mut`](Self::spare_capacity_mut), updating
    /// [`initialized`](Self::initialized) to at least the new length.
    ///
    /// # Panics
    ///
    /// If `self.len() + cnt` overflows or exceeds [`capacity`](Self::capacity).
    ///
    /// # Safety
    ///
    /// If `S` is a [`MemorySource`], the `cnt` bytes starting at `self.len()`
    /// must have been initialised before calling this method.
    pub unsafe fn advance_mut(&mut self, cnt: usize) {
        let remaining = self.capacity().saturating_sub(self.len);
        assert!(cnt <= remaining, "advance {cnt} exceeds remaining capacity {remaining}");
        let new_len = self.len.saturating_add(cnt);
        self.len = new_len;
        if new_len > self.initialized {
            self.initialized = new_len;
        }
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
    /// nothing received (`len` 0) and [`initialized`](Self::initialized)
    /// unchanged, as a failed read leaves one.
    pub(crate) fn unread(mut self) -> IoBuf<S, Completed> {
        self.len = 0;
        self.retag()
    }
}

/// Filling, writing through `MaybeUninit`, and eager zero-initialisation, for
/// memory the CPU may store to.
impl<S: CpuWritable> IoBuf<S, Unsubmitted> {
    /// The whole backing memory (`0..self.capacity()`) as writable
    /// [`MaybeUninit<u8>`] bytes, regardless of `len` or `initialized`.
    ///
    /// Writing through this slice does not update
    /// [`initialized`](Self::initialized); call
    /// [`assume_init_to`](Self::assume_init_to) after initialising bytes
    /// directly.
    #[must_use]
    pub fn capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY: `CpuWritable` guarantees `capacity` exclusively writable
        // bytes at `as_ptr`, `Unsubmitted` means the kernel holds no pointer
        // into them, `&mut self` makes the borrow unique, and `MaybeUninit<u8>`
        // has the same size and alignment as `u8` with no initialisation
        // requirement.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.source.as_ptr().as_ptr().cast::<MaybeUninit<u8>>(),
                self.source.capacity(),
            )
        }
    }

    /// The writable tail beyond [`len`](Self::len) (`self.len()..self.capacity()`)
    /// as [`MaybeUninit<u8>`].
    ///
    /// Writing into this slice does not advance [`len`](Self::len) or
    /// [`initialized`](Self::initialized); call
    /// [`advance_mut`](Self::advance_mut) after initialising bytes directly,
    /// or use [`put_slice`](Self::put_slice) for safe appends.
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/buf/spare_capacity_read_only.md")]
    #[must_use]
    pub fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        let len = self.len;
        self.capacity_mut().get_mut(len..).unwrap_or(&mut [])
    }

    /// Copies as much of `bytes` as fits from offset 0, sets `len` to that
    /// amount, advances [`initialized`](Self::initialized) to at least `len`,
    /// and returns the number of bytes copied.
    pub fn fill_from(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(self.capacity());
        if let (Some(dst), Some(src)) = (self.capacity_mut().get_mut(..n), bytes.get(..n)) {
            dst.write_copy_of_slice(src);
        }
        self.len = n;
        if n > self.initialized {
            self.initialized = n;
        }
        n
    }

    /// Appends as much of `bytes` as fits into
    /// [`spare_capacity_mut`](Self::spare_capacity_mut), advancing
    /// [`len`](Self::len) and [`initialized`](Self::initialized), and returns
    /// the number of bytes appended.
    pub fn put_slice(&mut self, bytes: &[u8]) -> usize {
        let spare = self.spare_capacity_mut();
        let n = bytes.len().min(spare.len());
        if let (Some(dst), Some(src)) = (spare.get_mut(..n), bytes.get(..n)) {
            dst.write_copy_of_slice(src);
        }
        let new_len = self.len.saturating_add(n);
        self.len = new_len;
        if new_len > self.initialized {
            self.initialized = new_len;
        }
        n
    }

    /// Eagerly zero-initialises every byte in `0..self.capacity()` and sets
    /// [`initialized`](Self::initialized) to [`capacity`](Self::capacity),
    /// leaving [`len`](Self::len) unchanged.
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/buf/zero_init_completed.md")]
    pub fn zero_init(&mut self) {
        let cap = self.source.capacity();
        if cap > 0 {
            // SAFETY: `CpuWritable` guarantees `cap` exclusively writable bytes
            // at `as_ptr`, and `Unsubmitted` means the kernel holds no pointer
            // into them; writing zeroes initialises every byte.
            unsafe {
                self.source.as_ptr().as_ptr().write_bytes(0, cap);
            }
        }
        self.initialized = cap;
    }

    /// Eagerly zero-initialises every byte in `0..self.capacity()` and sets
    /// both [`initialized`](Self::initialized) and [`len`](Self::len) to
    /// [`capacity`](Self::capacity).
    pub fn zero_fill(&mut self) {
        self.zero_init();
        self.len = self.initialized;
    }
}

impl<S: OpaqueSource> IoBuf<S, Completed> {
    /// Makes the buffer submittable again, keeping its contents, `len` and
    /// `initialized` prefix.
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
    /// bytes the kernel or engine wrote and advancing
    /// [`initialized`](Self::initialized) to at least that length.
    ///
    /// # Safety
    ///
    /// In addition to [`complete`](Self::complete), if `S` is a
    /// [`MemorySource`], the first `len.min(self.capacity())` bytes must have
    /// been initialised by the completed operation (or already initialised
    /// prior to submission).
    pub(crate) unsafe fn complete_with_len(mut self, len: usize) -> IoBuf<S, Completed> {
        self.record(len);
        self.retag()
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/buf.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/buf.rs"]
mod proofs;

/// Refuses an empty extent or one larger than `isize::MAX`, the range
/// every OS-backed allocation in this module accepts.
#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "illumos",
    target_os = "solaris",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "dragonfly"
))]
fn checked_size(capacity: usize) -> Result<(), crate::error::Error> {
    if capacity == 0 || isize::try_from(capacity).is_err() {
        return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
    }
    Ok(())
}
