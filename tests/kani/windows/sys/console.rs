use super::{Events, ending, events_of, required, set_of, take};
use crate::op::{AnySignal, RealtimeSignal, Signal, SignalSet};
use crate::quirks::Quirks;

fn any_standard() -> Signal {
    let index: usize = kani::any();
    kani::assume(index < Signal::COUNT);
    Signal::from_index(index).unwrap_or(Signal::Hangup)
}

/// A set of up to two signals of any kind.
fn any_set() -> SignalSet {
    let mut set = SignalSet::EMPTY;
    for _ in 0..2 {
        if kani::any() {
            set = set.with(any_standard());
        } else if kani::any() {
            let offset: u8 = kani::any();
            kani::assume(offset < RealtimeSignal::LIMIT);
            set = RealtimeSignal::new(offset).map_or(set, |signal| set.with_realtime(signal));
        }
    }
    set
}

fn has(set: SignalSet, signal: Signal) -> bool {
    set.contains(AnySignal::Standard(signal))
}

/// The predicate at submit, against its specification written out per
/// flag: Q3's flag exactly when the set holds `Hangup` or `Terminate`,
/// Q4's exactly when it holds `Interrupt`, and no other flag ever,
/// whatever else the set holds.
#[kani::proof]
fn each_opt_in_is_required_exactly_for_its_signals() {
    let set = any_set();
    let quirks = required(set);
    let end = has(set, Signal::Hangup) || has(set, Signal::Terminate);
    assert_eq!(quirks.contains(Quirks::CONSOLE_END_NOTIFY_ONLY), end);
    assert_eq!(ending(set), end);
    let unseen = has(set, Signal::Interrupt);
    assert_eq!(quirks.contains(Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME), unseen);
    let others = Quirks::CONSOLE_END_NOTIFY_ONLY | Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME;
    assert!(others.contains(quirks));
}

/// The bits of the shared set stand for exactly the console signals:
/// any word of known bits comes back unchanged, and a set keeps
/// exactly its console signals.
#[kani::proof]
fn events_stand_for_exactly_the_console_signals() {
    let events = Events::from_bits_truncate(kani::any());
    assert_eq!(events_of(set_of(events)), events);
    let set = any_set();
    let kept = set_of(events_of(set));
    for signal in [Signal::Interrupt, Signal::Quit, Signal::Hangup, Signal::Terminate] {
        assert_eq!(has(kept, signal), has(set, signal));
    }
    assert!(kept.is_subset(set));
}

/// A take returns a signal of both sets and removes only it; a miss
/// changes nothing.
#[kani::proof]
#[kani::unwind(90)]
fn take_removes_exactly_what_it_returns() {
    let set = any_set();
    let before = any_set();
    let mut pending = before;
    match take(&mut pending, set) {
        Some(signal) => {
            assert!(set.contains(signal) && before.contains(signal));
            assert_eq!(pending, before.difference(SignalSet::EMPTY.with_any(signal)));
        }
        None => {
            assert!(!set.intersects(before));
            assert_eq!(pending, before);
        }
    }
}
