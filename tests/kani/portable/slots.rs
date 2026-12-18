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
    let entries: Box<[Entry<u8>]> = Box::new(core::array::from_fn::<_, CAPACITY, _>(|_| Entry {
        generation: kani::any(),
        value: kani::any(),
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
        let slots = Slots::<u8>::new(capacity).expect("allocate");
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
    let mut state = BySlot::new(2).expect("allocate");
    let accepted = state.insert(stored, 7_u8).is_ok();
    assert_eq!(accepted, stored_slot < 2, "only in-range slots are accepted");
    let hits = accepted && other == stored;
    assert_eq!(state.get(other).is_some(), hits);
    assert_eq!(state.remove(other).is_some(), hits);
    assert_eq!(state.get(stored).is_some(), accepted && !hits);
}
