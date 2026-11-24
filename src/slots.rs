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
    pub(crate) fn new(capacity: u32) -> Self {
        let capacity = capacity.max(1);
        Self {
            entries: (0..capacity).map(|_| Entry { generation: 0, value: None }).collect(),
            free: (0..capacity).rev().collect(),
            reserved: 0,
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

    /// How many slots it has room for.
    #[cfg_attr(
        not(any(kqueue, windows)),
        expect(dead_code, reason = "only the kqueue and IOCP drivers visit every slot")
    )]
    pub(crate) const fn capacity(&self) -> usize {
        self.entries.len()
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
    fn reserved_slots_are_left_to_their_holder() {
        let mut slots = Slots::new(4);
        let first = slots.insert('a').unwrap();
        assert!(!slots.reserve(4), "only three are vacant");
        assert_eq!(
            (slots.reserved(), slots.available()),
            (0, 3),
            "a refused reserve changes nothing"
        );
        assert!(slots.reserve(2));
        assert_eq!((slots.reserved(), slots.available()), (2, 1));
        assert!(slots.next_keys::<2>().is_none(), "reserved slots are not announced");
        let predicted = slots.next_keys::<1>().unwrap();
        assert_eq!(slots.insert('b'), Ok(predicted[0]));
        assert_eq!(slots.insert('c'), Err('c'), "the rest is reserved");
        assert_eq!(slots.len(), 2, "a reserve occupies nothing");
        slots.remove(first.0, first.1).unwrap();
        assert_eq!(slots.available(), 1, "a removal frees an ordinary slot");
        slots.release(2);
        assert_eq!((slots.reserved(), slots.available()), (0, 3));
        assert!(slots.insert('d').is_ok());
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

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use arbitrary_int::u24;

    use super::*;
    use crate::op::SyscallOpKind;

    /// Table size the proofs explore. Each proof starts from any valid
    /// table of this size and applies one operation, so together they show
    /// the invariant holds after any number of operations (induction).
    const CAPACITY: usize = 3;

    /// The free list names each vacant slot exactly once and no live one,
    /// and the reserve fits within it.
    fn check_free_list<T>(slots: &Slots<T>) {
        assert!(slots.reserved <= slots.free.len(), "more slots reserved than vacant");
        let mut seen = [false; CAPACITY];
        for &index in &slots.free {
            let index = usize_from(index);
            assert!(index < slots.entries.len());
            assert!(!seen[index], "a slot is on the free list twice");
            seen[index] = true;
            assert!(slots.entries[index].value.is_none(), "a live slot is on the free list");
        }
        for (index, entry) in slots.entries.iter().enumerate() {
            assert!(entry.value.is_some() || seen[index], "a vacant slot is lost");
        }
    }

    /// Any table that satisfies the invariant: any generations, any live
    /// values, and the vacant slots on the free list in any order.
    fn any_valid_table() -> Slots<u8> {
        let entries: Box<[Entry<u8>]> = Box::new(core::array::from_fn::<_, CAPACITY, _>(|_| {
            Entry { generation: kani::any(), value: kani::any() }
        }));
        let mut order: [u32; CAPACITY] = [0, 1, 2];
        // Two arbitrary swaps reach every permutation of three.
        for _ in 0..2 {
            let (a, b): (usize, usize) = (kani::any(), kani::any());
            kani::assume(a < CAPACITY && b < CAPACITY);
            order.swap(a, b);
        }
        let mut free = Vec::with_capacity(CAPACITY);
        for index in order {
            if entries[usize_from(index)].value.is_none() {
                free.push(index);
            }
        }
        let reserved: usize = kani::any();
        kani::assume(reserved <= free.len());
        let slots = Slots { entries, free, reserved };
        check_free_list(&slots);
        slots
    }

    fn any_key() -> (u32, u16) {
        let index: u32 = kani::any();
        // One index past the table, to cover out-of-range keys.
        kani::assume(usize_from(index) <= CAPACITY);
        (index, kani::any())
    }

    /// The live value under exactly this key, as the table's entries say.
    fn live(slots: &Slots<u8>, (index, generation): (u32, u16)) -> Option<u8> {
        slots.entries.get(usize_from(index)).filter(|entry| entry.generation == generation)?.value
    }

    /// A new table is empty and valid; zero capacity still holds one.
    #[kani::proof]
    #[kani::unwind(4)]
    fn new_tables_are_valid() {
        for capacity in [0, 1, 3] {
            let slots = Slots::<u8>::new(capacity);
            check_free_list(&slots);
            assert_eq!(slots.len(), 0);
            assert_eq!(slots.capacity(), usize_from(capacity.max(1)));
            assert!(slots.entries.iter().all(|entry| entry.generation == 0));
        }
    }

    /// An insert takes a vacant slot, under the key it announced, or finds
    /// the table full.
    #[kani::proof]
    #[kani::unwind(4)]
    fn insert_takes_only_vacant_slots() {
        let mut slots = any_valid_table();
        let len = slots.len();
        let reserved = slots.reserved;
        let value: u8 = kani::any();
        let Some(vacant) = slots.vacant() else {
            assert_eq!(len + reserved, CAPACITY, "refused while an unreserved slot was vacant");
            return;
        };
        let announced = vacant.key();
        assert!(vacant.entry.value.is_none(), "an insert would take a live slot");
        let key = vacant.insert(value);
        assert_eq!(key, announced);
        assert_eq!(slots.get(key.0, key.1), Some(&value));
        assert_eq!(slots.len(), len + 1);
        assert_eq!(slots.reserved, reserved, "an insert took a reserved slot");
        check_free_list(&slots);
    }

    /// A reserve holds exactly what was asked if that many were available,
    /// and changes nothing otherwise; a release gives back what it names.
    #[kani::proof]
    #[kani::unwind(4)]
    fn reserves_fit_the_vacant_slots() {
        let mut slots = any_valid_table();
        let (len, reserved, available) = (slots.len(), slots.reserved, slots.available());
        let count: usize = kani::any();
        kani::assume(count <= CAPACITY + 1);
        let held = slots.reserve(count);
        assert_eq!(held, count <= available);
        assert_eq!(slots.reserved, if held { reserved + count } else { reserved });
        assert_eq!(slots.len(), len, "a reserve occupies nothing");
        check_free_list(&slots);
        let back: usize = kani::any();
        kani::assume(back <= slots.reserved);
        let before = slots.reserved;
        slots.release(back);
        assert_eq!(slots.reserved, before - back);
        check_free_list(&slots);
    }

    /// A removal hits exactly the live key, and the key misses afterwards,
    /// also when the generation wraps.
    #[kani::proof]
    #[kani::unwind(4)]
    fn remove_hits_only_the_live_key() {
        let mut slots = any_valid_table();
        let len = slots.len();
        let key = any_key();
        let expected = live(&slots, key);
        assert_eq!(slots.get(key.0, key.1).copied(), expected);
        assert_eq!(slots.remove(key.0, key.1), expected);
        assert_eq!(slots.get(key.0, key.1), None, "a removed key still hits");
        assert_eq!(slots.len(), len - usize::from(expected.is_some()));
        check_free_list(&slots);
    }

    /// After a removal, no insert hands out the removed key again until the
    /// table is full, including when the slot's generation wraps.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_removed_key_never_names_the_next_occupant() {
        let mut slots = any_valid_table();
        let key = any_key();
        kani::assume(slots.remove(key.0, key.1).is_some());
        while let Some(vacant) = slots.vacant() {
            assert_ne!(vacant.insert(0), key, "a stale key names a new occupant");
        }
    }

    /// An update changes only the value under the live key.
    #[kani::proof]
    #[kani::unwind(4)]
    fn update_changes_only_the_live_value() {
        let mut slots = any_valid_table();
        let len = slots.len();
        let key = any_key();
        let expected = live(&slots, key);
        let value: u8 = kani::any();
        assert_eq!(slots.update(key.0, key.1, |_| value), expected.is_some());
        assert_eq!(live(&slots, key), expected.map(|_| value));
        assert_eq!(slots.len(), len);
        check_free_list(&slots);
    }

    /// `next_keys` names the keys the next inserts get, in order.
    #[kani::proof]
    #[kani::unwind(4)]
    fn next_keys_predict_inserts() {
        let mut slots = any_valid_table();
        let Some(predicted) = slots.next_keys::<2>() else {
            assert!(slots.available() < 2);
            return;
        };
        for key in predicted {
            assert_eq!(slots.vacant().map(|vacant| vacant.insert(0)), Some(key));
        }
        check_free_list(&slots);
    }

    /// Per-slot driver state answers only to the exact cookie stored.
    #[kani::proof]
    fn by_slot_answers_only_its_cookie() {
        let cookie = |slot: u32, generation: u16| {
            CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(slot), generation)
        };
        let (stored_slot, other_slot): (u32, u32) = (kani::any(), kani::any());
        kani::assume(stored_slot <= 2 && other_slot <= 2);
        let stored = cookie(stored_slot, kani::any());
        let other = cookie(other_slot, kani::any());
        let mut state = BySlot::new(2);
        let accepted = state.insert(stored, 7_u8).is_ok();
        assert_eq!(accepted, stored_slot < 2, "only in-range slots are accepted");
        let hits = accepted && other == stored;
        assert_eq!(state.get(other).is_some(), hits);
        assert_eq!(state.remove(other).is_some(), hits);
        assert_eq!(state.get(stored).is_some(), accepted && !hits);
    }
}
