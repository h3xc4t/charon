//! Slot-indexed storage.
//!
//! [`Slots`] is the engine's table of in-flight operations. A slot's
//! generation is bumped each time it is vacated, so the cookie of a finished
//! operation cannot reach whatever reuses its slot. Generations are 16 bits
//! wide and wrap; a stale cookie could match again only after 65 536 reuses
//! of the same slot.
//!
//! [`BySlot`] is a driver's per-operation state, indexed by the same slot an
//! operation occupies in the engine, so drivers need no hashing and no
//! allocation per operation.
//!
//! Both are allocated once, at full capacity.
//!
//! A [`Slots`] table can also hold vacant slots in reserve
//! ([`Slots::reserve`]) for work admitted now that inserts later (a
//! repeated stream subgraph, `docs/architecture.md` step 6): ordinary
//! inserts leave the reserved slots alone, so the admitted work never
//! finds the table full.

use core::mem::ManuallyDrop;

use crate::cookie::CompletionCookie;
use crate::num::usize_from;

#[derive(Debug)]
struct Entry<T> {
    generation: u16,
    value: Option<T>,
}

/// A fixed-capacity table addressed by index and generation.
#[derive(Debug)]
pub(crate) struct Slots<T> {
    entries: Box<[Entry<T>]>,
    /// Vacant indices; popped from the end.
    free: Vec<u32>,
    /// How many of the vacant slots are held in reserve; at most
    /// `free.len()`.
    reserved: usize,
}

impl<T> Slots<T> {
    /// A table that holds `capacity` values, at least one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the table cannot be allocated.
    pub(crate) fn new(capacity: u32) -> Result<Self, crate::error::Error> {
        let capacity = capacity.max(1);
        let len = usize_from(capacity);
        let mut free = crate::fallible::vec(len)?;
        free.extend((0..capacity).rev());
        Ok(Self {
            entries: crate::fallible::boxed_slice(len, |_| Entry { generation: 0, value: None })?,
            free,
            reserved: 0,
        })
    }

    /// Maximum number of values the table can hold.
    pub(crate) const fn capacity(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len().saturating_sub(self.free.len())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Vacant slots an ordinary insert may take: the vacant ones not held
    /// in reserve.
    pub(crate) const fn available(&self) -> usize {
        self.free.len().saturating_sub(self.reserved)
    }

    /// Vacant slots held in reserve ([`reserve`](Self::reserve)).
    pub(crate) const fn reserved(&self) -> usize {
        self.reserved
    }

    /// Holds `count` vacant slots in reserve, so ordinary inserts leave
    /// them alone. Returns whether that many were [`available`](Self::available);
    /// nothing changes if not.
    pub(crate) const fn reserve(&mut self, count: usize) -> bool {
        if count > self.available() {
            return false;
        }
        // `count <= free.len() - reserved`, so the sum stays within `free.len()`.
        self.reserved = self.reserved.saturating_add(count);
        true
    }

    /// Returns `count` reserved slots to ordinary inserts; at most what
    /// is reserved.
    pub(crate) fn release(&mut self, count: usize) {
        debug_assert!(count <= self.reserved, "released more slots than were reserved");
        self.reserved = self.reserved.saturating_sub(count);
    }

    fn entry(&self, index: u32, generation: u16) -> Option<&Entry<T>> {
        self.entries
            .get(usize_from(index))
            .filter(|entry| entry.generation == generation && entry.value.is_some())
    }

    fn entry_mut(&mut self, index: u32, generation: u16) -> Option<&mut Entry<T>> {
        self.entries
            .get_mut(usize_from(index))
            .filter(|entry| entry.generation == generation && entry.value.is_some())
    }

    pub(crate) fn get(&self, index: u32, generation: u16) -> Option<&T> {
        self.entry(index, generation)?.value.as_ref()
    }

    pub(crate) fn get_mut(&mut self, index: u32, generation: u16) -> Option<&mut T> {
        self.entry_mut(index, generation)?.value.as_mut()
    }

    /// The slot the next value will occupy, or `None` if no slot is
    /// [`available`](Self::available) (the table is full, or every vacant
    /// slot is reserved). Filling it cannot fail, so a value that must not
    /// be dropped (memory a backend has just accepted) is never handed back.
    pub(crate) fn vacant(&mut self) -> Option<Vacant<'_, T>> {
        (self.available() > 0).then_some(())?;
        let Self { entries, free, .. } = self;
        let index = *free.last()?;
        let entry = entries.get_mut(usize_from(index))?;
        Some(Vacant { entry, free, index })
    }

    /// The keys the next `N` values inserted through [`vacant`](Self::vacant)
    /// will get, in insertion order, or `None` if fewer than `N` slots are
    /// [`available`](Self::available). Nothing is reserved: the keys hold as
    /// long as nothing else is inserted or removed first.
    pub(crate) fn next_keys<const N: usize>(&self) -> Option<[(u32, u16); N]> {
        self.available().checked_sub(N)?;
        let first = self.free.len().checked_sub(N)?;
        let mut keys = [(0, 0); N];
        // `free` pops from the end, so insertion order is its reverse.
        for (key, &index) in keys.iter_mut().zip(self.free.get(first..)?.iter().rev()) {
            *key = (index, self.entries.get(usize_from(index))?.generation);
        }
        Some(keys)
    }

    pub(crate) fn remove(&mut self, index: u32, generation: u16) -> Option<T> {
        let entry = self.entry_mut(index, generation)?;
        entry.generation = entry.generation.wrapping_add(1);
        let value = entry.value.take();
        self.free.push(index);
        value
    }

    /// Drops the value in its place, for one that is large to move.
    pub(crate) fn discard(&mut self, index: u32, generation: u16) {
        if let Some(entry) = self.entry_mut(index, generation) {
            entry.generation = entry.generation.wrapping_add(1);
            entry.value = None;
            self.free.push(index);
        }
    }

    /// Replaces the value at `index` with `f(value)`. Returns whether the
    /// slot was live.
    ///
    /// If `f` panics the value is dropped, so `f` must not panic while the
    /// value guards memory the kernel is using.
    pub(crate) fn update(&mut self, index: u32, generation: u16, f: impl FnOnce(T) -> T) -> bool {
        let Some(entry) = self.entry_mut(index, generation) else {
            return false;
        };
        entry.value = entry.value.take().map(f);
        true
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u32, u16, &T)> {
        (0_u32..).zip(&self.entries).filter_map(|(index, entry)| {
            entry.value.as_ref().map(|value| (index, entry.generation, value))
        })
    }

    /// Leaks every stored value without running its destructor.
    pub(crate) fn leak(&mut self) {
        for entry in &mut self.entries {
            // Deliberately never dropped: a backend may still use the
            // memory this value owns.
            let _leaked = ManuallyDrop::new(entry.value.take());
        }
    }
}

/// A reserved slot of a [`Slots`] table; see [`Slots::vacant`].
#[derive(Debug)]
pub(crate) struct Vacant<'a, T> {
    entry: &'a mut Entry<T>,
    free: &'a mut Vec<u32>,
    index: u32,
}

impl<T> Vacant<'_, T> {
    /// The index and generation the value will have.
    pub(crate) const fn key(&self) -> (u32, u16) {
        (self.index, self.entry.generation)
    }

    /// Fills the slot.
    pub(crate) fn insert(self, value: T) -> (u32, u16) {
        self.free.pop();
        self.entry.value = Some(value);
        (self.index, self.entry.generation)
    }
}

/// A driver's per-operation state, indexed by the operation's engine slot
/// and checked against its full cookie.
#[derive(Debug)]
pub(crate) struct BySlot<T> {
    entries: Box<[Option<(CompletionCookie, T)>]>,
    /// How many entries are taken, so that an idle driver costs no scan.
    len: usize,
}

impl<T> BySlot<T> {
    /// Room for `capacity` operations, matching the engine's slot table.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the table cannot be allocated.
    pub(crate) fn new(capacity: usize) -> Result<Self, crate::error::Error> {
        Ok(Self { entries: crate::fallible::boxed_slice(capacity, |_| None)?, len: 0 })
    }

    /// How many slots it has room for.
    pub(crate) const fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// How many slots are taken.
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Whether no slot is taken.
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn slot(cookie: CompletionCookie) -> usize {
        usize_from(cookie.slot().value())
    }

    /// Stores `value` for `cookie`, or gives it back if its slot is out of
    /// range or still taken.
    pub(crate) fn insert(&mut self, cookie: CompletionCookie, value: T) -> Result<(), T> {
        match self.entries.get_mut(Self::slot(cookie)) {
            Some(entry @ None) => {
                *entry = Some((cookie, value));
                self.len = self.len.wrapping_add(1);
                Ok(())
            }
            Some(Some(_)) | None => Err(value),
        }
    }

    /// The state stored for exactly this cookie.
    pub(crate) fn get(&self, cookie: CompletionCookie) -> Option<&T> {
        match self.entries.get(Self::slot(cookie)) {
            Some(Some((stored, value))) if *stored == cookie => Some(value),
            Some(Some(_) | None) | None => None,
        }
    }

    /// The mutable state stored for exactly this cookie.
    pub(crate) fn get_mut(&mut self, cookie: CompletionCookie) -> Option<&mut T> {
        match self.entries.get_mut(Self::slot(cookie)) {
            Some(Some((stored, value))) if *stored == cookie => Some(value),
            Some(Some(_) | None) | None => None,
        }
    }

    /// The operation in this slot, if it is of this generation, and its state.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only io_uring looks an operation up without its kind")
    )]
    pub(crate) fn at(&self, slot: usize, generation: u16) -> Option<(CompletionCookie, &T)> {
        let (cookie, value) = self.entries.get(slot)?.as_ref()?;
        (cookie.generation() == generation).then_some((*cookie, value))
    }

    /// Takes the state stored for exactly this cookie.
    pub(crate) fn remove(&mut self, cookie: CompletionCookie) -> Option<T> {
        let entry = self.entries.get_mut(Self::slot(cookie))?;
        if entry.as_ref().is_some_and(|(stored, _)| *stored == cookie) {
            self.len = self.len.wrapping_sub(1);
            return entry.take().map(|(_, value)| value);
        }
        None
    }

    /// Retains every slot at its current address if the kernel may still
    /// reference one of its values.
    #[cfg_attr(
        not(any(target_os = "linux", posix_aio, windows)),
        expect(
            dead_code,
            reason = "only kernel AIO, IoRing and RIO drivers need to leak active slots"
        )
    )]
    pub(crate) fn leak(&mut self) {
        let entries = core::mem::replace(&mut self.entries, Vec::new().into_boxed_slice());
        let _entries = ManuallyDrop::new(entries);
        self.len = 0;
    }

    /// The state in slot `index`, whatever its cookie. For kernel events
    /// that carry only the slot.
    pub(crate) fn get_slot(&self, index: usize) -> Option<(CompletionCookie, &T)> {
        let (cookie, value) = self.entries.get(index)?.as_ref()?;
        Some((*cookie, value))
    }

    /// Takes the state in slot `index`, whatever its cookie.
    #[cfg_attr(
        not(any(kqueue, windows, target_os = "linux", test)),
        expect(dead_code, reason = "only kqueue, IOCP and Linux inotify index bare slots")
    )]
    pub(crate) fn remove_slot(&mut self, index: usize) -> Option<(CompletionCookie, T)> {
        let taken = self.entries.get_mut(index)?.take()?;
        self.len = self.len.wrapping_sub(1);
        Some(taken)
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/slots.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/slots.rs"]
mod proofs;
