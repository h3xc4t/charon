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
//! ```compile_fail,E0597
//! use charon::engine::{Config, Engine};
//! use charon::process::ProcessControlBlock;
//! use charon::slab::{GranuleOrder, PageSize, Slab, SlabSlice};
//!
//! let pcb = ProcessControlBlock::new();
//! let order = GranuleOrder::new(12).unwrap();
//! let _ = Engine::<SlabSlice<'_>>::scope(&pcb, &Config::default(), |engine| {
//!     let slab = Slab::new(order, 4, PageSize::Base).unwrap();
//!     let _ = engine.register_slab(&slab);
//! }); // `slab` dropped inside the scope, while the engine may still use it
//! ```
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
    /// 2 MiB huge pages from the kernel's reserved pool (`MAP_HUGETLB` on
    /// Linux). Creating the slab fails if the pool cannot supply them; it
    /// never falls back to base pages.
    Huge,
}

impl PageSize {
    /// Granularity the mapping's length is rounded up to.
    pub(crate) const fn bytes(self) -> usize {
        match self {
            Self::Base => 4096,
            Self::Huge => 2 << 20,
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
    /// The primary keeps no registered buffers (not io_uring, or its kernel
    /// lacks a sparse buffer table or the fixed opcodes). The slab works as
    /// ordinary memory.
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
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (count != 0).ok_or(invalid())?;
        let mapped = mapped_len(order, count, pages).ok_or_else(invalid)?;
        let base = sys::os::map_anonymous(mapped, pages)?;
        Ok(Self {
            base,
            mapped,
            granule: order,
            pages,
            count,
            regions: RefCell::new(Slots::new(count)),
        })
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
/// to whole pages, or `None` if that overflows.
fn mapped_len(order: GranuleOrder, count: u32, pages: PageSize) -> Option<usize> {
    usize::try_from(count)
        .ok()
        .and_then(|count| order.bytes().checked_mul(count))
        .and_then(|bytes| bytes.checked_next_multiple_of(pages.bytes()))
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

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for SlabSlice<'_> {
    fn capacity(&self) -> usize {
        self.slab.granule()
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
mod tests {
    use super::*;
    use crate::buf::IoBuf;

    fn slab(count: u32) -> Slab {
        Slab::new(GranuleOrder::new(12).unwrap(), count, PageSize::Base).unwrap()
    }

    /// The CPU may load and store a slab's slices, so a copy may use one
    /// at either end.
    #[test]
    fn slices_allow_cpu_loads_and_stores() {
        assert_eq!(slab(1).take().unwrap().cpu_view(), CpuView::ReadWrite);
    }

    #[test]
    fn slices_are_disjoint_granules() {
        let slab = slab(3);
        let (a, b, c) = (slab.take().unwrap(), slab.take().unwrap(), slab.take().unwrap());
        assert!(slab.take().is_none(), "all three granules are out");
        let mut addresses = [a.as_ptr(), b.as_ptr(), c.as_ptr()].map(|p| p.as_ptr().addr());
        addresses.sort_unstable();
        assert!(addresses.array_windows().all(|&[low, high]| high - low >= slab.granule()));

        let mut buf = IoBuf::new(a);
        buf.fill_from(&[7; 4096]);
        assert!(IoBuf::new(b).capacity_mut().iter().all(|&byte| byte == 0), "untouched");
        assert_eq!(buf.as_slice(), [7; 4096]);
        assert_eq!(slab.available(), 1, "`b` was dropped with its buffer");
        drop((buf, c));
        assert_eq!(slab.available(), 3);
    }

    #[test]
    fn stale_regions_miss() {
        let slab = slab(1);
        let first = slab.take().unwrap();
        let old = first.region();
        assert!(slab.is_live(old));
        drop(first);
        assert!(!slab.is_live(old));
        let second = slab.take().unwrap();
        assert_eq!(second.region().index(), old.index(), "the granule is reused");
        assert_ne!(second.region(), old);
        assert!(!slab.is_live(old));
    }

    #[test]
    fn invalid_sizes_are_rejected() {
        let order = GranuleOrder::new(12).unwrap();
        assert_eq!(
            Slab::new(order, 0, PageSize::Base).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // 2^62 bytes: fits a 64-bit `usize` (on 32 bits it overflows and is
        // `InvalidInput`), but no system maps it; that is an error, not a
        // panic.
        // (Miri cannot attempt the mapping at all.)
        #[cfg(not(miri))]
        assert!(
            Slab::new(GranuleOrder::new(GranuleOrder::MAX).unwrap(), u32::MAX, PageSize::Base)
                .is_err()
        );
        assert_eq!(GranuleOrder::new(GranuleOrder::MAX + 1), None);
    }

    /// Without reserved huge pages, asking for them fails instead of
    /// quietly mapping base pages.
    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn huge_pages_fail_rather_than_fall_back() {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
        let reserved = meminfo
            .lines()
            .find_map(|line| line.strip_prefix("HugePages_Free:"))
            .and_then(|count| count.trim().parse::<u64>().ok())
            .unwrap();
        let order = GranuleOrder::new(21).unwrap();
        let slab = Slab::new(order, 1, PageSize::Huge);
        if reserved == 0 {
            assert!(slab.is_err(), "no huge page is free");
        } else if let Ok(slab) = slab {
            assert_eq!(slab.range().1 % (2 << 20), 0);
        }
    }

    #[test]
    fn a_leaked_slice_keeps_the_mapping() {
        let slab = slab(1);
        let (base, _) = slab.range();
        let _leaked = core::mem::ManuallyDrop::new(slab.take().unwrap());
        drop(slab);
        // Still mapped: reading it does not fault (Miri checks the access).
        // SAFETY: the mapping was deliberately not unmapped.
        assert_eq!(unsafe { base.as_ptr().read() }, 0);
    }
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_order() -> GranuleOrder {
        let order: u8 = kani::any();
        kani::assume(order <= GranuleOrder::MAX);
        GranuleOrder(order)
    }

    fn any_pages() -> PageSize {
        if kani::any() { PageSize::Base } else { PageSize::Huge }
    }

    /// Granules are whole powers of two, never zero.
    #[kani::proof]
    fn granules_are_powers_of_two() {
        let bytes = any_order().bytes();
        assert!(bytes.is_power_of_two());
    }

    /// Every granule `Slab::take` can hand out lies wholly inside the
    /// mapping `Slab::new` made, and two granules never overlap.
    #[kani::proof]
    fn granules_fit_the_mapping() {
        let (order, count, pages) = (any_order(), kani::any::<u32>(), any_pages());
        let Some(mapped) = mapped_len(order, count, pages) else { return };
        assert_eq!(mapped % pages.bytes(), 0, "the mapping is whole pages");
        let (first, second): (u32, u32) = (kani::any(), kani::any());
        kani::assume(first < second && second < count);
        let start = granule_offset(order, first);
        let next = granule_offset(order, second);
        let (Some(start), Some(next)) = (start, next) else {
            panic!("an in-range granule's offset overflowed");
        };
        let end = next.checked_add(order.bytes());
        assert!(end.is_some_and(|end| end <= mapped), "a granule runs past the mapping");
        assert!(
            start.checked_add(order.bytes()).is_some_and(|end| end <= next),
            "granules overlap"
        );
    }
}
