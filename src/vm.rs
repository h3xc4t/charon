//! Reservations: address space reserved without memory behind it, whose
//! granules [`SyscallOp::VmCommit`](crate::op::SyscallOp::VmCommit) backs
//! with memory and [`SyscallOp::VmDecommit`](crate::op::SyscallOp::VmDecommit)
//! returns.
//!
//! A [`Reservation`] is made before
//! [`Engine::scope`](crate::engine::Engine::scope) and outlives the engine,
//! like a [`Slab`](crate::slab::Slab): reserving is one quick call
//! (`mmap(2)` with no access, `VirtualAlloc` with `MEM_RESERVE`), and
//! releasing is dropping it. An engine borrows it through
//! [`Engine::register_reservation`](crate::engine::Engine::register_reservation)
//! and then commits and decommits its granules as operations, on the
//! blocking pool. [`Reservation::take`] hands out a committed granule as a
//! [`VmSlice`], an engine buffer; a granule cannot be decommitted while a
//! slice holds it.
//!
//! What each granule is (reserved, changing, committed, taken) lives in
//! host memory beside the reservation, never inside it, so no bookkeeping
//! touches memory that may have no pages behind it.
//!
//! The engine borrows the reservation for as long as it lives, so it
//! cannot be dropped while registered:
//!
//! ```compile_fail,E0597
//! use charon::engine::{Config, Engine};
//! use charon::process::ProcessControlBlock;
//! use charon::slab::GranuleOrder;
//! use charon::vm::{Reservation, VmSlice};
//!
//! let pcb = ProcessControlBlock::new();
//! let order = GranuleOrder::new(16).unwrap();
//! let _ = Engine::<VmSlice<'_>>::scope(&pcb, &Config::default(), |engine| {
//!     let reservation = Reservation::new(order, 4).unwrap();
//!     let _ = engine.register_reservation(&reservation);
//! }); // dropped inside the scope, while the engine may still change it
//! ```
#![allow(
    unsafe_code,
    reason = "MemorySource for committed granules, and releasing the reservation; every block carries a SAFETY comment"
)]

use core::cell::RefCell;
use core::fmt;
use core::num::NonZeroU32;
use core::ptr::NonNull;

use crate::buf::{CpuAccessible, CpuWritable, KernelSource, MemorySource, OpaqueSource};
use crate::error::{Error, ErrorKind};
use crate::slab::{GranuleOrder, PageSize};
use crate::sys;

/// A reservation registered with an engine
/// ([`Engine::register_reservation`](crate::engine::Engine::register_reservation)).
/// Only that engine knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmId {
    pub(crate) index: u32,
    pub(crate) generation: u16,
}

/// An engine's borrow of a [`Reservation`], kept in its table of
/// registrations. The engine's buffer type names the reservation's
/// lifetime ([`VmSlice<'r>`]), so the reservation outlives the engine and
/// every registration in it.
#[derive(Debug)]
pub(crate) struct Registration(NonNull<Reservation>);

impl Registration {
    /// # Safety
    ///
    /// `reservation` outlives the registration.
    pub(crate) unsafe fn new(reservation: &Reservation) -> Self {
        Self(NonNull::from(reservation))
    }

    pub(crate) const fn get(&self) -> &Reservation {
        // SAFETY: `new`'s contract: the reservation is still alive, and is
        // only ever borrowed shared.
        unsafe { self.0.as_ref() }
    }
}

/// Granules `first..first + count` of a registered reservation: what a
/// [`SyscallOp::VmCommit`](crate::op::SyscallOp::VmCommit) or
/// [`SyscallOp::VmDecommit`](crate::op::SyscallOp::VmDecommit) changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmRange {
    /// The reservation.
    pub region: VmId,
    /// The first granule.
    pub first: u32,
    /// How many granules.
    pub count: NonZeroU32,
}

/// What one granule of a reservation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Granule {
    /// Address space only; no access.
    Reserved,
    /// A commit or decommit on it is in flight.
    Changing,
    /// Backed by memory, readable and writable, held by no slice.
    Committed,
    /// Committed and held by a [`VmSlice`].
    Taken,
}

/// Which way an operation changes granules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Change {
    /// Reserved to committed.
    Commit,
    /// Committed to reserved.
    Decommit,
}

impl Change {
    /// The state every granule must be in for the change to start.
    const fn from(self) -> Granule {
        match self {
            Self::Commit => Granule::Reserved,
            Self::Decommit => Granule::Committed,
        }
    }
}

/// How a commit backs granules with memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Commit {
    /// Map every page now, so the commit fails if memory is short
    /// (`MADV_POPULATE_WRITE` on Linux; `MEM_COMMIT` charges up front on
    /// Windows).
    Populate,
    /// Only allow access; pages come on first touch, and may not
    /// (`Quirks::LAZY_COMMIT`, Q6).
    Lazy,
}

/// Address space reserved for granules of `2^order` bytes, committed and
/// decommitted by an engine.
///
/// Neither `Send` nor `Sync`: its granule table is used by one thread,
/// like the engine it serves.
pub struct Reservation {
    base: NonNull<u8>,
    /// Bytes reserved: every granule.
    len: usize,
    granule: GranuleOrder,
    count: u32,
    granules: RefCell<Box<[Granule]>>,
}

impl Reservation {
    /// Reserves `count` granules of `2^order` bytes, with no memory behind
    /// them.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `count` is zero, a granule is smaller
    /// than the system's page, or the total overflows; the system's error
    /// if it cannot reserve the address space.
    pub fn new(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        if count == 0 || order.bytes() < sys::os::page_size() {
            return Err(invalid());
        }
        let len = span(order, count, 0, count).ok_or_else(invalid)?.1;
        let slots = usize::try_from(count).map_err(|_| invalid())?;
        let base = sys::os::reserve(len)?;
        Ok(Self {
            base,
            len,
            granule: order,
            count,
            granules: RefCell::new(vec![Granule::Reserved; slots].into_boxed_slice()),
        })
    }

    /// Takes committed granule `index`, or `None` if it is not committed,
    /// is changing or is taken already.
    #[must_use]
    pub fn take(&self, index: u32) -> Option<VmSlice<'_>> {
        let mut granules = self.granules.try_borrow_mut().ok()?;
        let granule = granules.get_mut(usize::try_from(index).ok()?)?;
        if *granule != Granule::Committed {
            return None;
        }
        let (offset, _) = span(self.granule, self.count, index, 1)?;
        // In bounds: `span` keeps the granule inside the reservation.
        let address = NonNull::new(self.base.as_ptr().wrapping_add(offset))?;
        *granule = Granule::Taken;
        Some(VmSlice { reservation: self, index, address })
    }

    /// Whether granule `index` is committed, taken or not.
    #[must_use]
    pub fn is_committed(&self, index: u32) -> bool {
        self.state(index).is_some_and(|g| matches!(g, Granule::Committed | Granule::Taken))
    }

    /// Bytes in one granule.
    #[must_use]
    pub fn granule(&self) -> usize {
        self.granule.bytes()
    }

    /// Granules in the reservation.
    #[must_use]
    pub const fn granules(&self) -> u32 {
        self.count
    }

    fn state(&self, index: u32) -> Option<Granule> {
        let granules = self.granules.try_borrow().ok()?;
        granules.get(usize::try_from(index).ok()?).copied()
    }

    /// Where granules `first..first + count` lie, if `change` can start on
    /// every one of them: the address and the length in bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if the range leaves the reservation or
    /// a granule is in neither the state the change starts from nor in
    /// use; [`ErrorKind::Busy`] if one is changing, or taken by a slice.
    pub(crate) fn check(
        &self,
        first: u32,
        count: NonZeroU32,
        change: Change,
    ) -> Result<(NonNull<u8>, usize), Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (offset, len) =
            span(self.granule, self.count, first, count.get()).ok_or_else(invalid)?;
        let granules = self.granules.try_borrow().map_err(|_| Error::new(ErrorKind::Busy))?;
        let range = granule_range(first, count).ok_or_else(invalid)?;
        let granules = granules.get(range).ok_or_else(invalid)?;
        for &granule in granules {
            match granule {
                state if state == change.from() => {}
                Granule::Changing | Granule::Taken => return Err(Error::new(ErrorKind::Busy)),
                Granule::Reserved | Granule::Committed => return Err(invalid()),
            }
        }
        // In bounds: `span` keeps the range inside the reservation.
        let address = NonNull::new(self.base.as_ptr().wrapping_add(offset)).ok_or_else(invalid)?;
        Ok((address, len))
    }

    /// Marks granules `first..first + count` as changing, once the
    /// operation that [`check`](Self::check)ed them has been accepted.
    pub(crate) fn begin(&self, first: u32, count: NonZeroU32) {
        self.set(first, count, Granule::Changing);
    }

    /// Marks granules `first..first + count` committed or reserved, as the
    /// operation that changed them ended.
    pub(crate) fn end(&self, first: u32, count: NonZeroU32, committed: bool) {
        let state = if committed { Granule::Committed } else { Granule::Reserved };
        self.set(first, count, state);
    }

    fn set(&self, first: u32, count: NonZeroU32, state: Granule) {
        // The table is borrowed only inside this type's methods, none of
        // which calls out while holding it.
        let Ok(mut granules) = self.granules.try_borrow_mut() else {
            debug_assert!(false, "the granule table is borrowed");
            return;
        };
        let Some(range) = granule_range(first, count) else { return };
        if let Some(granules) = granules.get_mut(range) {
            granules.fill(state);
        }
    }
}

/// Where granules `first..first + count` of a reservation of `total`
/// granules of `order` lie: their offset from its base and their length in
/// bytes, or `None` if they leave it or the arithmetic overflows.
fn span(order: GranuleOrder, total: u32, first: u32, count: u32) -> Option<(usize, usize)> {
    let end = first.checked_add(count)?;
    if end > total {
        return None;
    }
    let granule = order.bytes();
    let offset = usize::try_from(first).ok()?.checked_mul(granule)?;
    let len = usize::try_from(count).ok()?.checked_mul(granule)?;
    // The whole reservation's length must fit too, so every range in it
    // does.
    usize::try_from(total).ok()?.checked_mul(granule)?;
    Some((offset, len))
}

/// Granules `first..first + count` as indices into the table.
fn granule_range(first: u32, count: NonZeroU32) -> Option<core::ops::Range<usize>> {
    let start = usize::try_from(first).ok()?;
    Some(start..start.checked_add(usize::try_from(count.get()).ok()?)?)
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // A slice borrows the reservation, so one still counted here was
        // leaked (`mem::forget`, or an engine that could not drain), as is
        // a change still in flight: the memory may still be used. Keep it.
        let busy = self
            .granules
            .get_mut()
            .iter()
            .any(|granule| matches!(granule, Granule::Changing | Granule::Taken));
        if busy {
            return;
        }
        // SAFETY: the address space came from `reserve` with this length,
        // is released only here, and nothing is left to use it. Failure
        // leaves it reserved, which is harmless.
        unsafe { sys::os::unmap(self.base, self.len) }.ok();
    }
}

impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("granule", &self.granule())
            .field("granules", &self.granules())
            .finish_non_exhaustive()
    }
}

/// One committed granule of a [`Reservation`], given back on drop; it
/// stays committed.
pub struct VmSlice<'r> {
    reservation: &'r Reservation,
    index: u32,
    address: NonNull<u8>,
}

impl VmSlice<'_> {
    /// Which granule this is.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }
}

impl Drop for VmSlice<'_> {
    fn drop(&mut self) {
        let Some(count) = NonZeroU32::new(1) else { return };
        self.reservation.end(self.index, count, true);
    }
}

impl fmt::Debug for VmSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmSlice").field("index", &self.index).finish_non_exhaustive()
    }
}

// SAFETY: the granule lies inside the reservation, which stays reserved
// while any slice borrows it (and forever if one is leaked); it is
// committed, readable and writable, and stays so while the slice holds it,
// since a decommit is refused for a taken granule; its address is fixed at
// `take`, so moves do not change it; each granule is held by one slice at a
// time; committed anonymous memory is zero-filled or holds what was
// written to it, so it is initialised, and usable from any thread.
unsafe impl KernelSource for VmSlice<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }

    fn page_size(&self) -> PageSize {
        PageSize::Base
    }
}

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for VmSlice<'_> {
    fn capacity(&self) -> usize {
        self.reservation.granule()
    }
}

// SAFETY: the facts above cover this contract too: the memory is
// mapped, initialised, and reached only through this value.
unsafe impl MemorySource for VmSlice<'_> {}

// SAFETY: ordinary loads and stores to committed anonymous memory have no
// side effects.
unsafe impl CpuAccessible for VmSlice<'_> {}

// SAFETY: committed anonymous memory is mapped writable, ordinary stores to it have no side
// effects, and only this value reaches it.
unsafe impl CpuWritable for VmSlice<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> NonZeroU32 {
        NonZeroU32::MIN
    }

    #[test]
    fn spans_stay_inside_the_reservation() {
        let order = GranuleOrder::new(16).expect("order");
        assert_eq!(span(order, 4, 0, 4), Some((0, 4 << 16)));
        assert_eq!(span(order, 4, 3, 1), Some((3 << 16, 1 << 16)));
        assert_eq!(span(order, 4, 3, 2), None, "past the end");
        assert_eq!(span(order, 4, u32::MAX, 2), None, "overflow");
    }

    // Miri maps only readable and writable memory, not a reservation.
    #[test]
    #[cfg(not(miri))]
    fn granules_move_between_states_only_as_allowed() {
        let reservation =
            Reservation::new(GranuleOrder::new(16).expect("order"), 4).expect("reserve");
        let two = NonZeroU32::new(2).expect("two");
        assert!(reservation.take(0).is_none(), "nothing committed");
        let decommit = reservation.check(0, one(), Change::Decommit).expect_err("reserved");
        assert_eq!(decommit.kind(), ErrorKind::InvalidInput);
        let (_, len) = reservation.check(1, two, Change::Commit).expect("reserved");
        assert_eq!(len, 2 << 16);
        let past = reservation.check(3, two, Change::Commit).expect_err("past the end");
        assert_eq!(past.kind(), ErrorKind::InvalidInput);

        reservation.begin(1, two);
        let busy = reservation.check(0, two, Change::Commit).expect_err("changing");
        assert_eq!(busy.kind(), ErrorKind::Busy);
        assert!(reservation.take(1).is_none(), "changing");
        reservation.end(1, two, false);
        assert!(!reservation.is_committed(1), "a failed commit leaves it reserved");
        reservation.check(1, two, Change::Commit).expect("reserved again");
    }

    #[test]
    fn construction_rejects_empty_and_sub_page_granules() {
        let page = GranuleOrder::new(12).expect("order");
        let small = GranuleOrder::new(4).expect("order");
        let empty = Reservation::new(page, 0).expect_err("no granules");
        assert_eq!(empty.kind(), ErrorKind::InvalidInput);
        let sub = Reservation::new(small, 1).expect_err("below a page");
        assert_eq!(sub.kind(), ErrorKind::InvalidInput);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Every span `span` returns lies inside the reservation, and every
    /// range inside it gets one.
    #[kani::proof]
    fn spans_are_exactly_the_ranges_inside() {
        let order = GranuleOrder::new(kani::any()).unwrap_or(GranuleOrder::new(0).unwrap());
        let (total, first, count): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
        let whole = usize::try_from(total).ok().and_then(|t| t.checked_mul(order.bytes()));
        match span(order, total, first, count) {
            Some((offset, len)) => {
                let end = offset.checked_add(len);
                assert!(end.is_some_and(|end| whole.is_some_and(|whole| end <= whole)));
                assert_eq!(offset, usize::try_from(first).unwrap() * order.bytes());
                assert_eq!(len, usize::try_from(count).unwrap() * order.bytes());
            }
            None => {
                let inside = first.checked_add(count).is_some_and(|end| end <= total);
                assert!(!inside || whole.is_none());
            }
        }
    }
}
