//! Reservations: address space reserved without memory behind it, whose
//! granules [`SyscallOp::VmCommit`](crate::op::SyscallOp::VmCommit) backs
//! with memory and [`SyscallOp::VmDecommit`](crate::op::SyscallOp::VmDecommit)
//! returns, and into which [`SyscallOp::MemMap`](crate::op::SyscallOp::MemMap)
//! maps a file that [`SyscallOp::MemUnmap`](crate::op::SyscallOp::MemUnmap)
//! takes out again: as a kernel buffer into a
//! [`KernelOnly`](crate::state::KernelOnly) reservation, as a read-only
//! view of a sealed `memfd` into a [`ReadOnly`](crate::state::ReadOnly)
//! one, or, on the caller's word ([`Vouch`], an opt-in of tier T2), as a
//! view of any file the CPU loads from (and, in a
//! [`ReadWrite`] reservation, stores to).
//!
//! A [`Reservation`] is made before
//! [`Engine::scope`](crate::engine::Engine::scope) and outlives the engine,
//! like a [`Slab`](crate::slab::Slab): reserving is one quick call
//! (`mmap(2)` with no access, `VirtualAlloc` with `MEM_RESERVE`), and
//! releasing is dropping it. An engine borrows it through
//! [`Engine::register_reservation`](crate::engine::Engine::register_reservation)
//! and then changes its granules as operations, on the blocking pool.
//! [`Reservation::take`] hands out a granule with memory or a file behind
//! it as a [`VmSlice`], an engine buffer; a granule cannot be changed
//! while a slice holds it.
//!
//! What each granule is (reserved, changing, backed by memory or a file,
//! taken, or poisoned by a change that could not put the address space
//! back) lives in host memory beside the reservation, never inside it, so
//! no bookkeeping touches memory that may have no pages behind it.
//!
//! The engine borrows the reservation for as long as it lives, so it
//! cannot be dropped while registered:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/vm/overview.md")]
#![allow(
    unsafe_code,
    reason = "MemorySource for committed granules, and releasing the reservation; every block carries a SAFETY comment"
)]

use core::cell::RefCell;
use core::fmt;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ptr::NonNull;

use crate::buf::{
    CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource, Protection,
};
use crate::error::{Error, ErrorKind};
use crate::op::{CancelEffect, FailureEffect, TerminalOutcome};
use crate::slab::{GranuleOrder, PageSize};
use crate::state::{Access, Backs, ReadWrite, Readable, Writable};
use crate::sys;

/// A reservation registered with the engine of lifetime `'e`
/// ([`Engine::register_reservation`](crate::engine::Engine::register_reservation)).
/// Only that engine knows it.
///
/// Branded with the engine's invariant lifetime, as a registered
/// descriptor's id is ([`crate::resource`]): another engine's
/// reservation of the same index and generation is a different one, so
/// an id from another engine does not compile:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/vm/vm_id.md")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmId<'e> {
    pub(crate) index: u32,
    pub(crate) generation: u16,
    /// Makes `'e` invariant, so no other engine's lifetime may stand in
    /// for it.
    brand: PhantomData<fn(&'e ()) -> &'e ()>,
}

impl VmId<'_> {
    pub(crate) const fn new(index: u32, generation: u16) -> Self {
        Self { index, generation, brand: PhantomData }
    }
}

/// An engine's borrow of a [`Reservation`], kept in its table of
/// registrations. The engine's buffer type names the reservation's
/// lifetime ([`VmSlice<'r>`]), so the reservation outlives the engine and
/// every registration in it.
#[derive(Debug)]
pub(crate) struct Registration(NonNull<Granules>);

impl Registration {
    /// # Safety
    ///
    /// `reservation` outlives the registration.
    pub(crate) unsafe fn new<A: Access>(reservation: &Reservation<A>) -> Self {
        Self(NonNull::from(&reservation.core))
    }

    pub(crate) const fn get(&self) -> &Granules {
        // SAFETY: `new`'s contract: the reservation is still alive, and is
        // only ever borrowed shared.
        unsafe { self.0.as_ref() }
    }
}

/// Granules `first..first + count` of a registered reservation: what a
/// [`SyscallOp::VmCommit`](crate::op::SyscallOp::VmCommit),
/// [`SyscallOp::VmDecommit`](crate::op::SyscallOp::VmDecommit),
/// [`SyscallOp::MemMap`](crate::op::SyscallOp::MemMap) or
/// [`SyscallOp::MemUnmap`](crate::op::SyscallOp::MemUnmap) changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmRange<'e> {
    /// The reservation.
    pub region: VmId<'e>,
    /// The first granule.
    pub first: u32,
    /// How many granules.
    pub count: NonZeroU32,
}

impl VmRange<'_> {
    /// The range without its brand, for the engine's own tables.
    pub(crate) const fn unbranded(self) -> HeldRange {
        HeldRange {
            index: self.region.index,
            generation: self.region.generation,
            first: self.first,
            count: self.count,
        }
    }
}

/// A [`VmRange`] the engine accepted, kept in its slot while the change
/// runs: unbranded, since it never leaves the engine that checked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldRange {
    pub(crate) index: u32,
    pub(crate) generation: u16,
    pub(crate) first: u32,
    pub(crate) count: NonZeroU32,
}

/// The caller's word for one [`SyscallOp::MemMap`](crate::op::SyscallOp::MemMap)
/// that the file it maps stays as the view needs it, for as long as the
/// view lives: an opt-in of tier T2 (`AGENTS.md` §18), which lets a map give user code loads from
/// any regular file, and stores to it, where charon could not check that
/// nothing else changes the pages.
///
/// A [`ReadWrite`] reservation then maps the file readable and writable;
/// a [`ReadOnly`](crate::state::ReadOnly) one maps it read-only without
/// asking that it be a sealed `memfd`; a
/// [`KernelOnly`](crate::state::KernelOnly) one, which never hands the
/// memory to user code, needs no word and ignores it. Either way the file
/// must be a regular file at least as long as the range
/// ([`ErrorKind::InvalidInput`] otherwise; a block device reports no
/// length), and every page is mapped before the granules change
/// (`MADV_POPULATE_READ`), so a hole cannot fail a later load for want
/// of memory. A file whose mapping is device memory (`VM_IO`,
/// `VM_PFNMAP`, as a PCI resource in sysfs) cannot be populated, so the
/// map fails ([`ErrorKind::Unsupported`]) and nothing is loaded from it.
/// Nothing is allocated in the file for its holes: populating for writing
/// would allocate blocks and change the file's modification time, which a
/// failed map could not undo.
///
/// Without a word, a map into a `ReadWrite` reservation is refused with
/// [`ErrorKind::InvalidInput`], as before.
///
/// Not `Clone`: each map takes its own. The word is given only through
/// `unsafe`:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/vm/vouch.md")]
#[derive(Debug)]
#[expect(
    missing_copy_implementations,
    reason = "a word vouches for one map; copying it would vouch for others"
)]
pub struct Vouch(());

impl Vouch {
    /// The word for one map.
    ///
    /// # Safety
    ///
    /// From the moment the map is submitted until the granules stop mapping
    /// the file (a [`MemUnmap`](crate::op::SyscallOp::MemUnmap) of them
    /// that completes, or the reservation's drop; never, if a slice of
    /// one is leaked or the granules are poisoned), for the range of the
    /// file the map covers:
    ///
    /// * nothing shrinks the file below the range (a truncation, or a
    ///   range collapsed out of it): a load or store from a page taken
    ///   away raises `SIGBUS`, and the bytes a slice is reading or
    ///   writing would change under it;
    /// * nothing but the reservation's own slices writes the range: no
    ///   other process, device, `write(2)`, hole punched into it, or
    ///   mapping of those bytes, including another granule of any
    ///   reservation mapping the same bytes under another word;
    /// * if the reservation is [`ReadWrite`], nothing else reads the
    ///   range either, by the same means: user code may hold a mutable
    ///   slice of it.
    ///
    /// A store into a page the file has no block for (a hole, or any
    /// page on a copy-on-write filesystem) may need space; if the
    /// filesystem has none, the store raises `SIGBUS`, which ends the
    /// process. That is not undefined behaviour, and no word prevents it;
    /// keeping the filesystem from filling does.
    #[must_use]
    pub const unsafe fn new() -> Self {
        Self(())
    }
}

/// Whether a change comes with the caller's word ([`Vouch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Assurance {
    /// Only what charon checks itself.
    Checked,
    /// The caller vouched ([`Vouch`] for a file,
    /// [`AdviseVouch`](crate::op::AdviseVouch) for an advice).
    Vouched,
}

impl From<Option<&Vouch>> for Assurance {
    fn from(vouch: Option<&Vouch>) -> Self {
        if vouch.is_some() { Self::Vouched } else { Self::Checked }
    }
}

impl From<Option<&crate::op::AdviseVouch>> for Assurance {
    fn from(vouch: Option<&crate::op::AdviseVouch>) -> Self {
        if vouch.is_some() { Self::Vouched } else { Self::Checked }
    }
}

/// How a file is mapped into granules: what the reservation's access
/// and the caller's word allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum View {
    /// For the kernel and devices only, with this protection: nothing is
    /// populated, since no load from user code can fault.
    Kernel(Protection),
    /// Linux persistent-memory mapping with `MAP_SHARED_VALIDATE | MAP_SYNC`.
    #[cfg(target_os = "linux")]
    Dax,
    /// For user code, with this protection: on Linux every page is
    /// populated before the granules change (`MADV_POPULATE_READ`); on
    /// kqueue systems and illumos every page is wired until unmap
    /// (`mlock(2)`); on Windows pages come from the file on first touch.
    Cpu(Protection),
}

impl View {
    /// The pages' protection.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows)),
        expect(dead_code, reason = "no pool maps files here")
    )]
    pub(crate) const fn protection(self) -> Protection {
        match self {
            #[cfg(target_os = "linux")]
            Self::Dax => Protection::ReadWrite,
            Self::Kernel(protection) | Self::Cpu(protection) => protection,
        }
    }
}

/// What memory lies behind a granule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Backing {
    /// The reservation's own anonymous memory, committed.
    Anonymous,
    /// A shared mapping of a file
    /// ([`SyscallOp::MemMap`](crate::op::SyscallOp::MemMap)).
    File,
}

/// What one granule of a reservation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Granule {
    /// Address space only; no access.
    Reserved,
    /// An operation changing it is in flight.
    Changing,
    /// Memory behind it, held by no slice.
    Backed(Backing),
    /// Memory behind it, held by a [`VmSlice`].
    Taken(Backing),
    /// Something the reservation no longer knows may lie in it: a change
    /// failed and could not put the address space back. Nothing starts on
    /// it again, and dropping the reservation leaves it mapped.
    Poisoned,
}

/// Which way an operation changes granules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Change {
    /// Reserved to committed.
    Commit,
    /// Committed to reserved.
    Decommit,
    /// Reserved to a file's mapping.
    Map,
    /// A file's mapping to reserved.
    Unmap,
}

/// How an operation that changed granules ended, as far as they are
/// concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Ended {
    /// It did what it was asked.
    Done,
    /// It did nothing: the granules are as they were.
    Undone,
    /// Part of it, or something else, may have happened.
    Unknown,
}

impl From<TerminalOutcome> for Ended {
    fn from(outcome: TerminalOutcome) -> Self {
        match outcome {
            TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(CancelEffect::Committed) => {
                Self::Done
            }
            TerminalOutcome::Canceled(CancelEffect::NoEffect)
            | TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. } => Self::Undone,
            TerminalOutcome::Canceled(
                CancelEffect::Partial(_)
                | CancelEffect::PartialLoss { .. }
                | CancelEffect::Uncertain,
            )
            | TerminalOutcome::Failed {
                effect:
                    FailureEffect::Partial(_)
                    | FailureEffect::PartialLoss { .. }
                    | FailureEffect::Uncertain,
                ..
            } => Self::Unknown,
        }
    }
}

/// Whether `change` may start on a granule that is `state`: `None` if it
/// may, otherwise why not.
const fn refusal(change: Change, state: Granule) -> Option<ErrorKind> {
    match (change, state) {
        (Change::Commit | Change::Map, Granule::Reserved)
        | (Change::Decommit, Granule::Backed(Backing::Anonymous))
        | (Change::Unmap, Granule::Backed(Backing::File)) => None,
        // Wait for it, or for the slice to be dropped.
        (_, Granule::Changing | Granule::Taken(_)) => Some(ErrorKind::Busy),
        (Change::Commit | Change::Map, Granule::Backed(_))
        | (Change::Decommit, Granule::Reserved | Granule::Backed(Backing::File))
        | (Change::Unmap, Granule::Reserved | Granule::Backed(Backing::Anonymous))
        | (_, Granule::Poisoned) => Some(ErrorKind::InvalidInput),
    }
}

/// Whether a reservation backed by `backs` admits `change` at all,
/// whatever its granules' states: a file is mapped only where the access
/// allows one, or into anonymous memory's reservation on the caller's
/// word, and anonymous memory committed or decommitted only where the
/// access allows that. An unmap is admitted wherever a file can lie;
/// [`refusal`] turns it away from granules that map none.
const fn admits(backs: Backs, change: Change, assurance: Assurance) -> bool {
    match (backs, change, assurance) {
        (Backs::Anonymous | Backs::AnyFile, Change::Commit | Change::Decommit, _)
        | (Backs::AnyFile | Backs::SealedFile, Change::Map, _)
        | (Backs::Anonymous, Change::Map, Assurance::Vouched)
        | (_, Change::Unmap, _) => true,
        (Backs::Anonymous, Change::Map, Assurance::Checked)
        | (Backs::SealedFile, Change::Commit | Change::Decommit, _) => false,
    }
}

/// What a granule `change` started on becomes when it ends as `ended`. A
/// commit that may have done part of its work leaves the granule
/// reserved: committing again makes it accessible whatever the failure
/// left, and nothing reads it before. An uncertain decommit that keeps
/// the mapping leaves it reserved. An uncertain replacement poisons the
/// granule: what lies there may no longer belong to the reservation.
const fn settle(change: Change, ended: Ended) -> Granule {
    match (change, ended) {
        (Change::Commit, Ended::Done) | (Change::Decommit, Ended::Undone) => {
            Granule::Backed(Backing::Anonymous)
        }
        (Change::Map, Ended::Done) | (Change::Unmap, Ended::Undone) => {
            Granule::Backed(Backing::File)
        }
        (Change::Commit | Change::Map, Ended::Undone)
        | (Change::Unmap | Change::Decommit, Ended::Done)
        | (Change::Commit, Ended::Unknown) => Granule::Reserved,
        (Change::Decommit, Ended::Unknown)
            if !cfg!(any(kqueue, target_os = "redox", event_ports)) =>
        {
            Granule::Reserved
        }
        (Change::Decommit | Change::Map | Change::Unmap, Ended::Unknown) => Granule::Poisoned,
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

/// A reservation's address space and its granule table, whatever its
/// [`Access`]: what an engine's registration points at.
pub(crate) struct Granules {
    /// What may back it (its `Access`'s rule).
    backs: Backs,
    #[cfg(target_os = "linux")]
    dax: bool,
    /// How its granules are mapped, and so what the kernel may do to them.
    protection: Protection,
    base: NonNull<u8>,
    granule: GranuleOrder,
    count: u32,
    table: RefCell<Box<[Granule]>>,
}

/// Address space reserved for granules of `2^order` bytes, committed and
/// decommitted by an engine. `A` says what user code may do with a
/// granule's memory, and so what may back it ([`Access`]).
///
/// Neither `Send` nor `Sync`: its granule table is used by one thread,
/// like the engine it serves.
pub struct Reservation<A: Access = ReadWrite> {
    core: Granules,
    access: PhantomData<fn() -> A>,
}

impl Reservation {
    /// Reserves `count` granules of `2^order` bytes of [`ReadWrite`]
    /// memory, with no memory behind them yet.
    ///
    /// # Errors
    ///
    /// As [`with_access`](Self::with_access).
    pub fn new(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        Self::with_access(order, count)
    }
}

#[cfg(target_os = "linux")]
impl Reservation<crate::state::KernelOnly> {
    /// Reserves kernel-only granules whose file maps require Linux DAX
    /// `MAP_SHARED_VALIDATE | MAP_SYNC`. The kernel must support that mapping
    /// for each file; ordinary shared mappings are refused.
    ///
    /// # Errors
    ///
    /// As [`Self::with_access`]. DAX file support is checked at `MemMap`.
    pub fn with_dax(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        let mut reservation = Self::with_access(order, count)?;
        reservation.core.dax = true;
        Ok(reservation)
    }
}

impl Reservation<crate::state::KernelOnly> {
    /// Reserves kernel-only granules that map files read-only, so a file
    /// opened without write access maps, and neither the kernel nor a device
    /// can change it through them. A read or receive into a granule fails
    /// with [`ErrorKind::InvalidInput`] before anything starts, as does a
    /// [`VmCommit`](crate::op::SyscallOp::VmCommit).
    ///
    /// # Errors
    ///
    /// As [`Self::with_access`].
    pub fn with_read_only_files(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        let mut reservation = Self::with_access(order, count)?;
        reservation.core.protection = Protection::ReadOnly;
        Ok(reservation)
    }

    /// Lends granules `first..first + count` to a device, as one span: a GPU
    /// driver can import it as host memory. Until the [`DeviceLease`] is
    /// dropped the granules cannot be taken or changed
    /// ([`ErrorKind::Busy`]). A leaked lease leaves them mapped for good.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if the range leaves the reservation or a
    /// granule has nothing behind it; [`ErrorKind::Busy`] if one is taken,
    /// lent or changing.
    ///
    /// # Safety
    ///
    /// * Every access by the device has ended before the lease is dropped.
    /// * The device writes nothing if the reservation is
    ///   [read-only](Self::with_read_only_files).
    /// * While the lease lives, nothing shrinks a mapped file below the span,
    ///   and nothing writes the span's bytes, by any path, while the device
    ///   may read them. A page taken away is a fault in the device, whose
    ///   effect is the driver's.
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/vm/lend.md")]
    pub unsafe fn lend(&self, first: u32, count: NonZeroU32) -> Result<DeviceLease<'_>, Error> {
        let (address, len) = self.core.take(first, count)?;
        Ok(DeviceLease { core: &self.core, first, count, address, len })
    }
}

impl<A: Access> Reservation<A> {
    /// Reserves `count` granules of `2^order` bytes, with no memory behind
    /// them.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `count` is zero, a granule is smaller
    /// than the system's page, or the total overflows; the system's error
    /// if it cannot reserve the address space.
    pub fn with_access(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        Self::reserve_with(order, count, sys::os::reserve)
    }

    /// Checks the shape, then reserves its address space with `reserve`.
    fn reserve_with(
        order: GranuleOrder,
        count: u32,
        reserve: impl FnOnce(usize) -> Result<NonNull<u8>, Error>,
    ) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (count != 0 && order.bytes() >= sys::os::page_size()).ok_or(invalid())?;
        let len = span(order, count, 0, count).ok_or_else(invalid)?.1;
        let slots = usize::try_from(count).map_err(|_| invalid())?;
        let table = RefCell::new(crate::fallible::boxed_slice(slots, |_| Granule::Reserved)?);
        let base = reserve(len)?;
        let core = Granules {
            backs: A::BACKS,
            #[cfg(target_os = "linux")]
            dax: false,
            protection: match A::BACKS {
                Backs::SealedFile => Protection::ReadOnly,
                Backs::Anonymous | Backs::AnyFile => Protection::ReadWrite,
            },
            base,
            granule: order,
            count,
            table,
        };
        Ok(Self { core, access: PhantomData })
    }

    /// Takes granule `index`, or `None` if it has no memory behind it, is
    /// changing or is taken already.
    #[must_use]
    pub fn take(&self, index: u32) -> Option<VmSlice<'_, A>> {
        let (address, _) = self.core.take(index, NonZeroU32::MIN).ok()?;
        Some(VmSlice { core: &self.core, index, address, access: PhantomData })
    }

    /// Whether granule `index` has memory behind it, taken or not.
    #[must_use]
    pub fn is_committed(&self, index: u32) -> bool {
        self.core.state(index).is_some_and(|g| matches!(g, Granule::Backed(_) | Granule::Taken(_)))
    }

    /// Bytes in one granule.
    #[must_use]
    pub fn granule(&self) -> usize {
        self.core.granule.bytes()
    }

    /// Granules in the reservation.
    #[must_use]
    pub const fn granules(&self) -> u32 {
        self.core.count
    }
}

impl Granules {
    /// The name of this reservation's mapping.
    pub(crate) fn tag(&self) -> sys::Tag {
        sys::Tag::of(self.base)
    }

    fn state(&self, index: u32) -> Option<Granule> {
        let table = self.table.try_borrow().ok()?;
        table.get(usize::try_from(index).ok()?).copied()
    }

    /// Marks granules `first..first + count` taken and returns their address
    /// and length in bytes, if each has memory behind it and is held by
    /// nothing; otherwise none changes.
    fn take(&self, first: u32, count: NonZeroU32) -> Result<(NonNull<u8>, usize), Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (offset, len) =
            span(self.granule, self.count, first, count.get()).ok_or_else(invalid)?;
        // In bounds: `span` keeps the range inside the reservation.
        let address = NonNull::new(self.base.as_ptr().wrapping_add(offset)).ok_or_else(invalid)?;
        let mut table = self.table.try_borrow_mut().map_err(|_| Error::new(ErrorKind::Busy))?;
        let range = granule_range(first, count).ok_or_else(invalid)?;
        let granules = table.get_mut(range).ok_or_else(invalid)?;
        let refused = granules.iter().find_map(|&granule| match granule {
            Granule::Backed(_) => None,
            Granule::Changing | Granule::Taken(_) => Some(ErrorKind::Busy),
            Granule::Reserved | Granule::Poisoned => Some(ErrorKind::InvalidInput),
        });
        if let Some(kind) = refused {
            return Err(Error::new(kind));
        }
        for granule in granules {
            if let Granule::Backed(backing) = *granule {
                *granule = Granule::Taken(backing);
            }
        }
        Ok((address, len))
    }

    /// Gives back granules `first..first + count`, taken by a slice or lease
    /// being dropped: they keep the memory they had.
    fn give_back(&self, first: u32, count: NonZeroU32) {
        let Ok(mut table) = self.table.try_borrow_mut() else {
            debug_assert!(false, "the granule table is borrowed");
            return;
        };
        let granules = granule_range(first, count).and_then(|range| table.get_mut(range));
        for granule in granules.into_iter().flatten() {
            if let Granule::Taken(backing) = *granule {
                *granule = Granule::Backed(backing);
            }
        }
    }

    /// Bytes in one granule.
    pub(crate) fn granule(&self) -> usize {
        self.granule.bytes()
    }

    /// What may back the reservation.
    pub(crate) const fn backs(&self) -> Backs {
        self.backs
    }

    /// How the reservation's granules are mapped.
    pub(crate) const fn protection(&self) -> Protection {
        self.protection
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn dax(&self) -> bool {
        self.dax
    }

    /// Where granules `first..first + count` lie, if `change` can start on
    /// every one of them: the address and the length in bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if the range leaves the reservation,
    /// a granule is in neither the state the change starts from nor in
    /// use, or the reservation's access does not admit the change
    /// (a file mapped where only anonymous memory may be, without the
    /// caller's word, or anonymous memory committed where only a sealed
    /// file may be); [`ErrorKind::Busy`] if one is changing, or taken by
    /// a slice.
    pub(crate) fn check(
        &self,
        first: u32,
        count: NonZeroU32,
        change: Change,
    ) -> Result<(NonNull<u8>, usize), Error> {
        self.check_with(first, count, change, Assurance::Checked)
    }

    /// As [`check`](Self::check), for a change that may come with the
    /// caller's word ([`Vouch`]).
    ///
    /// # Errors
    ///
    /// As [`check`](Self::check).
    pub(crate) fn check_with(
        &self,
        first: u32,
        count: NonZeroU32,
        change: Change,
        assurance: Assurance,
    ) -> Result<(NonNull<u8>, usize), Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        admits(self.backs, change, assurance).ok_or(invalid())?;
        // A commit makes memory writable, which a read-only one never is.
        let read_only = matches!((change, self.protection), (Change::Commit, Protection::ReadOnly));
        (!read_only).ok_or(invalid())?;
        let (offset, len) =
            span(self.granule, self.count, first, count.get()).ok_or_else(invalid)?;
        let table = self.table.try_borrow().map_err(|_| Error::new(ErrorKind::Busy))?;
        let range = granule_range(first, count).ok_or_else(invalid)?;
        let granules = table.get(range).ok_or_else(invalid)?;
        if let Some(kind) = granules.iter().find_map(|&granule| refusal(change, granule)) {
            return Err(Error::new(kind));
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

    /// Marks granules `first..first + count` as `change`, ended as
    /// `ended`, left them.
    pub(crate) fn end(&self, first: u32, count: NonZeroU32, change: Change, ended: Ended) {
        self.set(first, count, settle(change, ended));
    }

    fn set(&self, first: u32, count: NonZeroU32, state: Granule) {
        // The table is borrowed only inside this type's methods, none of
        // which calls out while holding it.
        let Ok(mut table) = self.table.try_borrow_mut() else {
            debug_assert!(false, "the granule table is borrowed");
            return;
        };
        let Some(range) = granule_range(first, count) else { return };
        if let Some(granules) = table.get_mut(range) {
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

/// The runs of granules a dropped reservation releases, as `(first,
/// count)`: every maximal run that holds no poisoned granule. `None` if
/// a granule is changing or taken: the memory may still be used, so
/// nothing is released.
fn releasable(table: &[Granule]) -> Option<impl Iterator<Item = (usize, usize)> + '_> {
    let busy = table.iter().any(|granule| matches!(granule, Granule::Changing | Granule::Taken(_)));
    if busy {
        return None;
    }
    let poisoned = |granule: &Granule| *granule == Granule::Poisoned;
    let mut first = 0_usize;
    Some(core::iter::from_fn(move || {
        let rest = table.get(first..)?;
        let skip = rest.iter().take_while(|&granule| poisoned(granule)).count();
        let start = first.checked_add(skip)?;
        let run = table.get(start..)?.iter().take_while(|&granule| !poisoned(granule)).count();
        first = start.checked_add(run)?;
        (run > 0).then_some((start, run))
    }))
}

impl Drop for Granules {
    fn drop(&mut self) {
        // A slice borrows the reservation, so one still counted here was
        // leaked (`mem::forget`, or an engine that could not drain), as is
        // a change still in flight: the memory may still be used. Keep it.
        // A poisoned granule may hold a mapping that is not ours; keep it
        // too, and release the rest.
        let granule = self.granule.bytes();
        let Some(runs) = releasable(self.table.get_mut()) else { return };
        for (first, run) in runs {
            // A plain Windows reservation (no placeholders) is one
            // allocation, which `unmap` releases only whole.
            let (Some(offset), Some(len)) = (first.checked_mul(granule), run.checked_mul(granule))
            else {
                return;
            };
            // In bounds: the run lies inside the table, so inside the
            // reservation.
            let Some(address) = NonNull::new(self.base.as_ptr().wrapping_add(offset)) else {
                return;
            };
            // SAFETY: the run is whole granules of the address space
            // `reserve` gave, is released only here, and nothing is left
            // to use it. Failure leaves it reserved, which is harmless.
            unsafe { sys::os::unmap(address, len) }.ok();
        }
    }
}

impl<A: Access> fmt::Debug for Reservation<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("granule", &self.granule())
            .field("granules", &self.granules())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Granules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Granules")
            .field("granule", &self.granule())
            .field("granules", &self.count)
            .finish_non_exhaustive()
    }
}

/// One granule of a [`Reservation`] with memory behind it, given back on
/// drop; it keeps its memory.
pub struct VmSlice<'r, A: Access = ReadWrite> {
    core: &'r Granules,
    index: u32,
    address: NonNull<u8>,
    access: PhantomData<fn() -> A>,
}

impl<A: Access> VmSlice<'_, A> {
    /// Which granule this is.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }
}

impl<A: Access> Drop for VmSlice<'_, A> {
    fn drop(&mut self) {
        self.core.give_back(self.index, NonZeroU32::MIN);
    }
}

impl<A: Access> fmt::Debug for VmSlice<'_, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmSlice").field("index", &self.index).finish_non_exhaustive()
    }
}

/// Contiguous granules of a kernel-only [`Reservation`] lent to a device
/// ([`Reservation::lend`]), given back on drop.
pub struct DeviceLease<'r> {
    core: &'r Granules,
    first: u32,
    count: NonZeroU32,
    address: NonNull<u8>,
    len: usize,
}

impl DeviceLease<'_> {
    /// Where the span starts, for the driver to import. User code may not
    /// load from or store to it.
    #[must_use]
    pub const fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }

    /// The span's length in bytes, never zero.
    #[must_use]
    #[expect(clippy::len_without_is_empty, reason = "a lease holds at least one granule")]
    pub const fn len(&self) -> usize {
        self.len
    }
}

impl Drop for DeviceLease<'_> {
    fn drop(&mut self) {
        self.core.give_back(self.first, self.count);
    }
}

impl fmt::Debug for DeviceLease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceLease")
            .field("first", &self.first)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

// SAFETY: the granule lies inside the reservation, which stays reserved
// while any slice borrows it (and forever if one is leaked); a change on it
// is refused while the slice holds it, so nothing maps over or unmaps it;
// its address is fixed at `take`, so moves do not change it; each granule
// is held by one slice at a time, and the crate forms no reference to it;
// the kernel checks each byte it reaches.
unsafe impl<A: Access> KernelSource for VmSlice<'_, A> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }

    fn page_size(&self) -> PageSize {
        PageSize::Base
    }

    fn protection(&self) -> Protection {
        self.core.protection
    }

    fn cpu_view(&self) -> CpuView {
        cpu_view_of(A::BACKS)
    }
}

/// What the CPU may do with a slice of a reservation backed as `backs`.
/// Each backing is that of exactly one marker (`state.rs`): `ReadWrite`
/// is `CpuWritable`, `ReadOnly` `CpuAccessible` (below), `KernelOnly`
/// neither.
const fn cpu_view_of(backs: Backs) -> CpuView {
    match backs {
        Backs::Anonymous => CpuView::ReadWrite,
        Backs::SealedFile => CpuView::Read,
        Backs::AnyFile => CpuView::Kernel,
    }
}

// SAFETY: as for `KernelSource` above: the granule is the slice's alone and
// committed anonymous or mapped file granules start initialised across their
// full capacity.
unsafe impl<A: Access> OpaqueSource for VmSlice<'_, A> {
    fn capacity(&self) -> usize {
        self.core.granule()
    }

    fn initially_initialized(&self) -> usize {
        self.core.granule()
    }
}

// SAFETY: a slice holds a granule that is backed (`take`), and a
// `Readable` reservation is backed by one of three things (its `BACKS`,
// asserted per marker in `state.rs`, and the caller's word; `admits`
// refuses every other change):
// * `Anonymous`: the reservation's own anonymous memory, committed
//   readable and writable: zero-filled or holding what was written to it,
//   so initialised; private, so nothing else writes it;
// * `SealedFile`: a `memfd` mapped shared and read-only, after the engine
//   checked at submit that it is sealed against writing and shrinking
//   (`F_SEAL_WRITE`, `F_SEAL_SHRINK`; seals are never removed) and long
//   enough to back the whole range: the kernel refuses every write to the
//   file and every writable shared mapping of it, and the pages stay
//   (pinned by `sealed_memfds_refuse_writes_and_shrinking`), so the bytes
//   are initialised file contents nothing writes;
// * a file mapped on the caller's word (`Vouch`, into either access),
//   after the engine checked at submit that it is a regular file long
//   enough to back the whole range: the word keeps the file from
//   shrinking below the range and keeps everything but the reservation's
//   slices from writing it, for as long as the granules map it, which is
//   at least as long as a slice holds one (no change starts on a taken
//   granule). The bytes are initialised file contents.
// A file's mapping is populated when it is made (`MADV_POPULATE_READ`; a
// failure fails the map), so a hole in the file has its page before any
// load, and device memory behind a regular file (`VM_IO`, `VM_PFNMAP`)
// is refused there (`EINVAL`, madvise(2)), so every view is of page
// cache or shared memory, where plain loads have no side effects (holes
// pinned by
// `read_only_views_fill_holes_at_map` and
// `vouched_views_fill_holes_at_map`). Either way, readable from any
// thread.
unsafe impl<A: Readable> MemorySource for VmSlice<'_, A> {}

// SAFETY: ordinary loads from committed anonymous memory or from a mapped
// regular file's pages have no side effects.
unsafe impl<A: Readable> CpuAccessible for VmSlice<'_, A> {}

// SAFETY: a `Writable` reservation commits its anonymous memory writable,
// and maps a file only on the caller's word, readable and writable; the
// word keeps everything but the reservation's slices from reading or
// writing the file's range, and each granule is held by one slice at a
// time, so only this value reaches it. Ordinary stores to either have no
// side effects (a store that finds the filesystem full raises `SIGBUS`,
// which ends the process: no memory is touched).
unsafe impl<A: Writable> CpuWritable for VmSlice<'_, A> {}

#[cfg(target_os = "linux")]
pub mod sparse;
#[cfg(all(not(target_os = "linux"), any(test, kani)))]
mod sparse;

#[cfg(test)]
#[path = "../tests/unit/portable/vm.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/vm.rs"]
mod proofs;

#[cfg(all(test, not(miri)))]
#[path = "../tests/support/portable/vm.rs"]
mod test_support;

#[cfg(all(test, target_os = "linux", not(miri)))]
#[path = "../tests/support/linux/vm.rs"]
mod linux_test_support;
