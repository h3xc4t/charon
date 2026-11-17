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
}

impl<T> Slots<T> {
    /// A table that holds `capacity` values, at least one.
    pub(crate) fn new(capacity: u32) -> Self {
        let capacity = capacity.max(1);
        Self {
            entries: (0..capacity).map(|_| Entry { generation: 0, value: None }).collect(),
            free: (0..capacity).rev().collect(),
        }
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

    /// The slot the next value will occupy, or `None` if the table is full.
    /// Filling it cannot fail, so a value that must not be dropped (memory a
    /// backend has just accepted) is never handed back.
    pub(crate) fn vacant(&mut self) -> Option<Vacant<'_, T>> {
        let Self { entries, free } = self;
        let index = *free.last()?;
        let entry = entries.get_mut(usize_from(index))?;
        Some(Vacant { entry, free, index })
    }

    /// The keys the next `N` values inserted through [`vacant`](Self::vacant)
    /// will get, in insertion order, or `None` if fewer than `N` slots are
    /// free. Nothing is reserved: the keys hold as long as nothing else is
    /// inserted or removed first.
    pub(crate) fn next_keys<const N: usize>(&self) -> Option<[(u32, u16); N]> {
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
}

impl<T> BySlot<T> {
    /// Room for `capacity` operations, matching the engine's slot table.
    pub(crate) fn new(capacity: usize) -> Self {
        Self { entries: (0..capacity).map(|_| None).collect() }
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

    /// Takes the state stored for exactly this cookie.
    pub(crate) fn remove(&mut self, cookie: CompletionCookie) -> Option<T> {
        let entry = self.entries.get_mut(Self::slot(cookie))?;
        if entry.as_ref().is_some_and(|(stored, _)| *stored == cookie) {
            return entry.take().map(|(_, value)| value);
        }
        None
    }

    /// The state in slot `index`, whatever its cookie. For kernel events
    /// that carry only the slot.
    #[cfg_attr(
        not(any(kqueue, windows, test)),
        expect(dead_code, reason = "only kqueue and IOCP events carry a bare slot")
    )]
    pub(crate) fn get_slot(&self, index: usize) -> Option<(CompletionCookie, &T)> {
        let (cookie, value) = self.entries.get(index)?.as_ref()?;
        Some((*cookie, value))
    }

    /// Takes the state in slot `index`, whatever its cookie.
    #[cfg_attr(
        not(any(kqueue, windows, test)),
        expect(dead_code, reason = "only kqueue and IOCP events carry a bare slot")
    )]
    pub(crate) fn remove_slot(&mut self, index: usize) -> Option<(CompletionCookie, T)> {
        self.entries.get_mut(index)?.take()
    }
}

#[cfg(test)]
mod tests {
    use arbitrary_int::u24;

    use super::*;

    impl<T> Slots<T> {
        /// Stores `value`, or gives it back if the table is full.
        fn insert(&mut self, value: T) -> Result<(u32, u16), T> {
            match self.vacant() {
                Some(vacant) => Ok(vacant.insert(value)),
                None => Err(value),
            }
        }
    }
    use crate::op::SyscallOpKind;

    #[test]
    fn stale_keys_miss() {
        let mut slots = Slots::new(8);
        let (index, generation) = slots.insert("a").unwrap();
        assert_eq!(slots.remove(index, generation), Some("a"));
        assert_eq!(slots.remove(index, generation), None);

        let (reused, next) = slots.insert("b").unwrap();
        assert_eq!(reused, index);
        assert_ne!(next, generation);
        assert!(!slots.update(index, generation, |v| v));
        assert!(slots.update(reused, next, |_| "c"));
        assert_eq!(slots.iter().collect::<Vec<_>>(), [(reused, next, &"c")]);
        assert_eq!(slots.len(), 1);
    }

    #[test]
    fn next_keys_predict_inserts_after_out_of_order_frees() {
        let mut slots = Slots::new(6);
        let keys: Vec<_> = (0..6).map(|value| slots.insert(value).unwrap()).collect();
        // Free in a permuted order, so the free list is no longer sorted.
        for &at in &[4, 1, 5, 0] {
            let (index, generation) = keys[at];
            slots.remove(index, generation).unwrap();
        }
        assert_eq!(slots.next_keys::<5>(), None, "only four are free");
        let predicted = slots.next_keys::<3>().unwrap();
        let inserted = [10, 11, 12].map(|value| slots.insert(value).unwrap());
        assert_eq!(predicted, inserted);
        assert!(predicted.iter().all(|&(index, generation)| generation == 1 && index != 2));
        assert_eq!(slots.next_keys::<1>(), Some([slots.vacant().unwrap().key()]));
    }

    #[test]
    fn full_table_returns_the_value() {
        let mut slots = Slots::new(1);
        slots.insert(1).unwrap();
        assert_eq!(slots.insert(2), Err(2));
        assert_eq!(slots.capacity(), 1);
    }

    #[test]
    fn zero_capacity_still_holds_one() {
        assert_eq!(Slots::<u8>::new(0).capacity(), 1);
    }

    #[test]
    fn leak_skips_destructors() {
        let marker = alloc::rc::Rc::new(());
        let mut slots = Slots::new(8);
        slots.insert(marker.clone()).unwrap();
        slots.leak();
        assert!(slots.iter().next().is_none());
        drop(slots);
        assert_eq!(alloc::rc::Rc::strong_count(&marker), 2);
        // Balance the deliberate leak so Miri's leak checker stays quiet.
        #[expect(unsafe_code, reason = "test-only: undoes the leak above")]
        // SAFETY: the leaked clone is never used again.
        unsafe {
            alloc::rc::Rc::decrement_strong_count(alloc::rc::Rc::as_ptr(&marker));
        }
    }

    #[test]
    fn by_slot_checks_the_whole_cookie() {
        let first = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(2), 0);
        let reused = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(2), 1);
        let mut state = BySlot::new(4);
        assert_eq!(state.insert(first, 'a'), Ok(()));
        assert_eq!(state.insert(reused, 'b'), Err('b'), "slot still taken");
        assert_eq!(state.get(reused), None);
        assert_eq!(state.remove(reused), None);
        assert_eq!(state.get_slot(2), Some((first, &'a')));
        assert_eq!(state.remove(first), Some('a'));
        assert_eq!(state.remove_slot(2), None);

        let out_of_range = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(4), 0);
        assert_eq!(state.insert(out_of_range, 'c'), Err('c'));
    }
}
