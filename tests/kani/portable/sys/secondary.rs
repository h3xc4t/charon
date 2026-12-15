use arbitrary_int::u24;

use super::*;
use crate::op::SyscallOpKind;

fn any_cookie() -> CompletionCookie {
    let raw_slot: u32 = kani::any();
    kani::assume(raw_slot <= CompletionCookie::MAX_SLOT);
    let slot = u24::try_new(raw_slot).unwrap();
    let generation: u16 = kani::any();
    CompletionCookie::for_slot(SyscallOpKind::ReadDirect, slot, generation)
}

/// For any admitted cookies, `ActiveRegistry` enforces bounded capacity (`Busy`
/// when full with no state mutation), rejects duplicate admissions, accepts
/// each completion at most once, and rejects stale generations after slot reuse.
#[kani::proof]
fn secondary_registry_rejects_duplicates_and_stale_generations() {
    let mut reg = ActiveRegistry::<2>::new();
    let c0 = any_cookie();
    let c1 = any_cookie();
    let c2 = any_cookie();
    kani::assume(c0 != c1 && c0 != c2 && c1 != c2);

    assert!(reg.admit(c0).is_ok());
    assert_eq!(reg.in_flight(), 1);
    assert!(reg.admit(c0).is_err());
    assert_eq!(reg.in_flight(), 1);

    assert!(reg.admit(c1).is_ok());
    assert_eq!(reg.in_flight(), 2);

    // Capacity bound: third admit must fail with Busy without mutating state.
    let err = reg.admit(c2).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Busy);
    assert_eq!(reg.in_flight(), 2);

    // Foreign cookie is never accepted.
    assert!(!reg.complete(c2));
    assert_eq!(reg.in_flight(), 2);

    // Exactly-once completion for c0; duplicate delivery is rejected.
    assert!(reg.complete(c0));
    assert_eq!(reg.in_flight(), 1);
    assert!(!reg.complete(c0));
    assert_eq!(reg.in_flight(), 1);

    // Slot reuse with a bumped generation accepts the new cookie and rejects
    // the stale generation cookie.
    let reused = CompletionCookie::for_slot(
        SyscallOpKind::ReadDirect,
        c0.slot(),
        c0.generation().wrapping_add(1),
    );
    kani::assume(reused != c1);
    assert!(reg.admit(reused).is_ok());
    assert_eq!(reg.in_flight(), 2);
    assert!(!reg.complete(c0));
    assert!(reg.complete(reused));
    assert!(reg.complete(c1));
    assert!(reg.is_empty());
}

/// Every single-thread transition sequence of `DrainGate` obeys the bounded
/// notification invariants: `notify_ready` rings iff transitioning
/// `Armed -> Notified`, a notify in `Idle` changes nothing, `arm` moves only
/// `Idle -> Armed`, and `finish_drain` never enters `Armed`/`Idle` while
/// `DrainingDirty` is set.
#[kani::proof]
#[kani::unwind(6)]
fn drain_gate_transitions_preserve_wakeup_invariant() {
    let gate = DrainGate::new();
    let mut step = 0_u8;
    while step < 4 {
        let prev = gate.state();
        let action: u8 = kani::any();
        kani::assume(action < 5);
        match action {
            0 => {
                let rang = gate.notify_ready();
                assert_eq!(rang, prev == DrainState::Armed);
                match prev {
                    DrainState::Idle => assert_eq!(gate.state(), DrainState::Idle),
                    DrainState::Armed | DrainState::Notified => {
                        assert_eq!(gate.state(), DrainState::Notified);
                    }
                    DrainState::Draining | DrainState::DrainingDirty => {
                        assert_eq!(gate.state(), DrainState::DrainingDirty);
                    }
                }
            }
            1 => {
                gate.begin_drain();
                assert_eq!(gate.state(), DrainState::Draining);
            }
            2 => {
                let redrain = gate.finish_drain(true);
                if matches!(prev, DrainState::DrainingDirty | DrainState::Notified) {
                    assert!(redrain);
                    assert_eq!(gate.state(), DrainState::Draining);
                } else {
                    assert!(!redrain);
                    assert_eq!(gate.state(), DrainState::Armed);
                }
            }
            3 => {
                gate.arm();
                let expected = if prev == DrainState::Idle { DrainState::Armed } else { prev };
                assert_eq!(gate.state(), expected);
            }
            _ => {
                let redrain = gate.finish_drain(false);
                if matches!(prev, DrainState::DrainingDirty | DrainState::Notified) {
                    assert!(redrain);
                    assert_eq!(gate.state(), DrainState::Draining);
                } else {
                    assert!(!redrain);
                    assert_eq!(gate.state(), DrainState::Idle);
                }
            }
        }
        step += 1;
    }
}
