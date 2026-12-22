//! Slabs: one anonymous mapping carved into equal granules, for memory the
//! kernel may pin once and reuse for every transfer.
//!
//! A [`Slab`] is created before [`Engine::scope`](crate::engine::Engine::scope)
//! and outlives the engine. [`Slab::take`] hands out a [`SlabSlice`], one
//! granule that borrows the slab and is a [`MemorySource`]; dropping the
//! slice returns the granule. All bookkeeping lives in host memory beside
//! the mapping (a generation-checked free list), never inside it, so a
//! granule's bytes are never touched by the allocator.
//!
//! [`Engine::register_slab`](crate::engine::Engine::register_slab) pins a
//! slab with io_uring (`IORING_REGISTER_BUFFERS_UPDATE`). Reads and writes
//! into a pinned slab's slices then go out as `READ_FIXED`/`WRITE_FIXED`;
//! every other backend uses the same memory with ordinary transfers.
//!
//! The registration borrows the slab for as long as the engine's slices
//! do, so a slab cannot be dropped while it is registered:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/slab/overview.md")]
#![allow(
    unsafe_code,
    reason = "MemorySource for slab slices, and unmapping the slab; every block carries a SAFETY comment"
)]

use core::cell::RefCell;
use core::fmt;
use core::ptr::NonNull;

use crate::buf::{CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource};
use crate::error::{Error, ErrorKind};
use crate::slots::Slots;
use crate::sys;

/// Pages backing a slab's mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PageSize {
    /// The system's base pages.
    Base,
    /// 2 MiB large pages, requested explicitly from the system. Allocation
    /// fails if the platform or its available memory cannot supply them.
    Huge,
    /// 1 GiB huge pages from a reserved pool. Never falls back to smaller pages.
    Giant,
}

impl PageSize {
    /// Bytes in one page. The running kernel picks the base page: one
    /// ARM64 Linux binary meets 4, 16 and 64 KiB pages.
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::Base => sys::os::page_size(),
            Self::Huge => 2 << 20,
            Self::Giant => 1 << 30,
        }
    }
}

/// A granule size, as a power of two: `2^order` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GranuleOrder(u8);

impl GranuleOrder {
    /// Largest order: 1 GiB, also the most io_uring pins as one buffer.
    pub const MAX: u8 = 30;

    /// `2^order`-byte granules, or `None` if `order` exceeds
    /// [`MAX`](Self::MAX).
    #[must_use]
    pub const fn new(order: u8) -> Option<Self> {
        if order <= Self::MAX { Some(Self(order)) } else { None }
    }

    /// Bytes in one granule.
    #[must_use]
    pub fn bytes(self) -> usize {
        // `order <= 30`, so the shift fits every supported `usize`.
        1_usize.checked_shl(u32::from(self.0)).unwrap_or(0)
    }
}

/// Which granule a slice occupies. A stale id (its slice dropped, the
/// granule perhaps handed out again) never matches the new occupant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionId {
    index: u32,
    generation: u16,
}

impl RegionId {
    /// The granule's position in its slab.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }
}

/// Whether [`Engine::register_slab`](crate::engine::Engine::register_slab)
/// pinned a slab in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Pinning {
    /// Pinned: transfers into its slices skip per-operation page pinning.
    Pinned,
    /// Neither the primary nor any secondary keeps registered buffers (not
    /// Linux `io_uring` or Windows `WinIoRing`, or the kernel lacks the
    /// registration opcode or `Config::registered_buffers` is zero). The slab
    /// works as ordinary memory.
    Unpinned,
}

/// One anonymous mapping, carved into equal granules.
///
/// Neither `Send` nor `Sync`: its free list is used by one thread, like
/// the engine it serves.
pub struct Slab {
    base: NonNull<u8>,
    /// Bytes mapped: the granules, rounded up to whole pages.
    mapped: usize,
    granule: GranuleOrder,
    /// Pages mapping it.
    pages: PageSize,
    /// Requested NUMA placement policy, if any.
    node: Option<u32>,
    /// Granules in the slab.
    count: u32,
    /// One entry per granule, occupied while a slice holds it.
    regions: RefCell<Slots<()>>,
}

impl Slab {
    /// Maps `count` granules of `2^order` bytes, zeroed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `count` is zero or the total
    /// overflows; the system's error if it cannot map the memory, including
    /// when [`PageSize::Huge`] pages are not available.
    pub fn new(order: GranuleOrder, count: u32, pages: PageSize) -> Result<Self, Error> {
        Self::allocate(order, count, pages, None, |mapped| sys::os::map_anonymous(mapped, pages))
    }

    /// Maps base pages and requests transparent huge pages on Linux. The
    /// kernel may retain base pages, so the declared page size stays `Base`.
    ///
    /// # Errors
    ///
    /// Returns allocation or advice errors without falling back silently.
    #[cfg(target_os = "linux")]
    pub fn new_transparent_huge(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        let slab = Self::new(order, count, PageSize::Base)?;
        // SAFETY: the freshly allocated mapping has no slices and the kernel
        // rounds the advice to exactly the pages in this mapping.
        unsafe {
            rustix::mm::madvise(
                slab.base.as_ptr().cast(),
                slab.mapped,
                rustix::mm::Advice::LinuxHugepage,
            )
        }?;
        Ok(slab)
    }

    /// Requests NUMA placement at startup. Linux binds to the node; Windows
    /// prefers it and may allocate on other nodes if necessary. On Linux,
    /// [`PageSize::Huge`] and [`PageSize::Giant`] are populated here
    /// (`MADV_POPULATE_WRITE`), because the hugetlb reservation is global
    /// and the node may still lack free pages.
    ///
    /// # Errors
    ///
    /// Refuses invalid nodes and sizes or returns the OS allocation/policy
    /// error. On Linux, [`ErrorKind::OutOfMemory`] (raw `EFAULT`) when the
    /// node has too few free huge pages, and [`ErrorKind::Unsupported`] for
    /// huge or giant pages before Linux 5.14.
    #[cfg(any(target_os = "linux", windows))]
    pub fn new_on_node(
        order: GranuleOrder,
        count: u32,
        pages: PageSize,
        node: u32,
    ) -> Result<Self, Error> {
        Self::allocate(order, count, pages, Some(node), |mapped| {
            sys::os::map_anonymous_on_node(mapped, pages, node)
        })
    }

    /// Commits nonpageable Windows memory through `VirtualAlloc2`, optionally
    /// preferring a NUMA node. Explicit large and giant page requests do not fall back.
    ///
    /// # Errors
    ///
    /// Returns an allocation or unsupported-feature error, including if the
    /// required privilege or requested page size is unavailable.
    #[cfg(windows)]
    pub fn new_nonpaged(
        order: GranuleOrder,
        count: u32,
        pages: PageSize,
        node: Option<u32>,
    ) -> Result<Self, Error> {
        Self::allocate(order, count, pages, node, |mapped| {
            sys::os::vm::map_nonpaged(mapped, pages, node)
        })
    }

    fn allocate(
        order: GranuleOrder,
        count: u32,
        pages: PageSize,
        node: Option<u32>,
        map: impl FnOnce(usize) -> Result<NonNull<u8>, Error>,
    ) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (count != 0).ok_or(invalid())?;
        let mapped = mapped_len(order, count, pages.bytes()).ok_or_else(invalid)?;
        let base = map(mapped)?;
        let regions = match Slots::new(count) {
            Ok(regions) => RefCell::new(regions),
            Err(error) => {
                // SAFETY: this mapping has no slices or other users yet.
                unsafe { sys::os::unmap(base, mapped) }.ok();
                return Err(error);
            }
        };
        Ok(Self { base, mapped, granule: order, pages, node, count, regions })
    }

    /// Takes a free granule, or `None` if every granule is in use.
    #[must_use]
    pub fn take(&self) -> Option<SlabSlice<'_>> {
        let mut regions = self.regions.try_borrow_mut().ok()?;
        let vacant = regions.vacant()?;
        let (index, generation) = vacant.key();
        let offset = granule_offset(self.granule, index)?;
        // In bounds: `index < count`, and `count` granules fit the mapping
        // (`granules_fit_the_mapping`).
        let address = self.base.as_ptr().wrapping_add(offset);
        let address = NonNull::new(address)?;
        vacant.insert(());
        Some(SlabSlice { slab: self, region: RegionId { index, generation }, address })
    }

    /// Whether `region` still names a slice that has not been dropped.
    #[must_use]
    pub fn is_live(&self, region: RegionId) -> bool {
        self.regions
            .try_borrow()
            .is_ok_and(|regions| regions.get(region.index, region.generation).is_some())
    }

    /// Bytes in one granule.
    #[must_use]
    pub fn granule(&self) -> usize {
        self.granule.bytes()
    }

    /// Pages mapping the slab.
    #[must_use]
    pub const fn page_size(&self) -> PageSize {
        self.pages
    }

    /// The requested NUMA placement policy, if any.
    #[must_use]
    pub const fn numa_node(&self) -> Option<u32> {
        self.node
    }

    /// Granules in the slab.
    #[must_use]
    pub const fn granules(&self) -> u32 {
        self.count
    }

    /// Granules not handed out.
    #[must_use]
    pub fn available(&self) -> u32 {
        self.regions.try_borrow().map_or_default(|regions| {
            self.count.saturating_sub(u32::try_from(regions.len()).unwrap_or(u32::MAX))
        })
    }

    /// The whole mapping, for pinning.
    pub(crate) const fn range(&self) -> (NonNull<u8>, usize) {
        (self.base, self.mapped)
    }
}

/// Bytes to map for `count` granules of `order`: the granules, rounded up
/// to whole pages of `page` bytes, or `None` if that overflows.
fn mapped_len(order: GranuleOrder, count: u32, page: usize) -> Option<usize> {
    usize::try_from(count)
        .ok()
        .and_then(|count| order.bytes().checked_mul(count))
        .and_then(|bytes| bytes.checked_next_multiple_of(page))
}

/// Where granule `index` starts, from the slab's base.
fn granule_offset(order: GranuleOrder, index: u32) -> Option<usize> {
    usize::try_from(index).ok()?.checked_mul(order.bytes())
}

impl Drop for Slab {
    fn drop(&mut self) {
        // A slice borrows the slab, so one still counted here was leaked
        // (`mem::forget`, or an engine that could not drain). The kernel
        // may still write into it: keep the mapping.
        if !self.regions.get_mut().is_empty() {
            return;
        }
        // SAFETY: the mapping came from `map_anonymous` with this length,
        // is unmapped only here, and no slice is left to use it.
        // Failure leaves the memory mapped, which is harmless.
        unsafe { sys::os::unmap(self.base, self.mapped) }.ok();
    }
}

impl fmt::Debug for Slab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Slab")
            .field("granule", &self.granule())
            .field("granules", &self.granules())
            .field("available", &self.available())
            .finish_non_exhaustive()
    }
}

/// One granule of a [`Slab`], returned to it on drop.
pub struct SlabSlice<'s> {
    slab: &'s Slab,
    region: RegionId,
    address: NonNull<u8>,
}

impl SlabSlice<'_> {
    /// Which granule this is.
    #[must_use]
    pub const fn region(&self) -> RegionId {
        self.region
    }
}

impl Drop for SlabSlice<'_> {
    fn drop(&mut self) {
        let RegionId { index, generation } = self.region;
        // The slab borrows its free list only inside its own methods, none
        // of which drops a slice; if it were borrowed, the granule would
        // stay taken, which wastes it but is safe.
        if let Ok(mut regions) = self.slab.regions.try_borrow_mut() {
            regions.remove(index, generation);
        }
    }
}

impl fmt::Debug for SlabSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabSlice").field("region", &self.region).finish_non_exhaustive()
    }
}

// SAFETY: the granule lies inside the slab's mapping, which stays mapped
// while any slice borrows the slab (and forever if one is leaked); its
// address is fixed at `take`, so moves do not change it; granules are
// disjoint and each is held by one slice at a time; the mapping is plain,
// zero-filled (so initialised) process memory, usable from any thread; it
// is `CpuWritable` (below), so the CPU may read and write it.
unsafe impl KernelSource for SlabSlice<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }

    fn page_size(&self) -> PageSize {
        self.slab.page_size()
    }

    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}

// SAFETY: as for `KernelSource` above; anonymous mappings start zero-filled.
unsafe impl OpaqueSource for SlabSlice<'_> {
    fn capacity(&self) -> usize {
        self.slab.granule()
    }

    fn initially_initialized(&self) -> usize {
        self.slab.granule()
    }

    fn contiguous(&self) -> bool {
        self.slab.pages != PageSize::Base && self.slab.granule() <= self.slab.pages.bytes()
    }

    fn numa_node(&self) -> Option<u32> {
        self.slab.numa_node()
    }
}

// SAFETY: the facts above cover this contract too: the memory is
// mapped, initialised, and reached only through this value.
unsafe impl MemorySource for SlabSlice<'_> {}

// SAFETY: ordinary loads and stores to an anonymous mapping have no side
// effects.
unsafe impl CpuAccessible for SlabSlice<'_> {}

// SAFETY: an anonymous mapping is mapped writable, ordinary stores to it have no side
// effects, and only this value reaches it.
unsafe impl CpuWritable for SlabSlice<'_> {}

#[cfg(test)]
#[path = "../tests/unit/portable/slab.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/slab.rs"]
mod proofs;
