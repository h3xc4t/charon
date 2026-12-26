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
    let mut slots = Slots::new(8).expect("allocate");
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
fn a_discarded_value_is_dropped_and_its_key_goes_stale() {
    let value = alloc::rc::Rc::new(());
    let mut slots = Slots::new(1).expect("allocate");
    let (index, generation) = slots.insert(alloc::rc::Rc::clone(&value)).unwrap();
    slots.discard(index, generation.wrapping_add(1));
    assert_eq!(alloc::rc::Rc::strong_count(&value), 2);
    slots.discard(index, generation);
    slots.discard(index, generation);
    assert_eq!((alloc::rc::Rc::strong_count(&value), slots.available()), (1, 1));
    assert!(slots.get(index, generation).is_none());
}

#[test]
fn next_keys_predict_inserts_after_out_of_order_frees() {
    let mut slots = Slots::new(6).expect("allocate");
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
    let mut slots = Slots::new(4).expect("allocate");
    let first = slots.insert('a').unwrap();
    assert!(!slots.reserve(4), "only three are vacant");
    assert_eq!((slots.reserved(), slots.available()), (0, 3), "a refused reserve changes nothing");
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
    let mut slots = Slots::new(1).expect("allocate");
    slots.insert(1).unwrap();
    assert_eq!(slots.insert(2), Err(2));
    assert_eq!(slots.capacity(), 1);
}

#[test]
fn zero_capacity_still_holds_one() {
    assert_eq!(Slots::<u8>::new(0).expect("allocate").capacity(), 1);
}

#[test]
fn leak_skips_destructors() {
    let marker = alloc::rc::Rc::new(());
    let mut slots = Slots::new(8).expect("allocate");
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
    let mut state = BySlot::new(4).expect("allocate");
    assert_eq!(state.insert(first, 'a'), Ok(()));
    assert_eq!(state.insert(reused, 'b'), Err('b'), "slot still taken");
    assert_eq!(state.get(reused), None);
    assert_eq!(state.get_mut(reused), None);
    assert_eq!(state.remove(reused), None);
    assert_eq!(state.get_slot(2), Some((first, &'a')));
    *state.get_mut(first).expect("current cookie") = 'z';
    assert_eq!(state.remove(first), Some('z'));
    assert_eq!(state.remove_slot(2), None);

    let out_of_range = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(4), 0);
    assert_eq!(state.insert(out_of_range, 'c'), Err('c'));
}
