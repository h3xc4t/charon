use arbitrary_int::u24;

use super::*;
use crate::op::SyscallOpKind;

fn cookie(slot: u32, generation: u16) -> CompletionCookie {
    CompletionCookie::for_slot(
        SyscallOpKind::ReadDirect,
        u24::try_new(slot).expect("slot fits u24"),
        generation,
    )
}

#[test]
fn active_registry_enforces_capacity_and_filters_duplicates_and_stale_cookies() {
    let mut reg = ActiveRegistry::<2>::new();
    let c0 = cookie(0, 1);
    let c1 = cookie(1, 1);
    let c2 = cookie(2, 1);

    assert!(reg.is_empty());
    reg.admit(c0).expect("admit c0");
    reg.admit(c1).expect("admit c1");
    assert_eq!(reg.in_flight(), 2);

    // Full registry refuses with Busy without mutating existing entries.
    assert_eq!(reg.admit(c2).expect_err("full").kind(), ErrorKind::Busy);
    assert_eq!(reg.in_flight(), 2);

    // Duplicate admit of active cookie is InvalidInput.
    assert_eq!(reg.admit(c0).expect_err("dup admit").kind(), ErrorKind::InvalidInput);

    // Stale generation and foreign slot are rejected on complete.
    assert!(!reg.complete(cookie(0, 0)));
    assert!(!reg.complete(cookie(0, 2)));
    assert!(!reg.complete(c2));
    assert_eq!(reg.in_flight(), 2);

    // Valid completion succeeds once; duplicate completion is ignored.
    assert!(reg.complete(c0));
    assert!(!reg.complete(c0));
    assert_eq!(reg.in_flight(), 1);

    // Reusing slot 0 with a new generation accepts the new cookie and rejects the old one.
    let c0_next = cookie(0, 2);
    reg.admit(c0_next).expect("reuse slot 0");
    assert!(!reg.complete(c0));
    assert!(reg.mark_canceling(c0_next));
    assert!(reg.is_canceling(c0_next));
    assert!(!reg.mark_canceling(c0));
    assert!(reg.complete(c0_next));
    assert!(reg.complete(c1));
    assert!(reg.is_empty());
}

#[test]
fn drain_gate_coalesces_wakeups_and_catches_dirty_rearm_race() {
    let gate = DrainGate::new();
    assert_eq!(gate.state(), DrainState::Idle);

    // A notify while idle trails an already drained completion: no ring.
    assert!(!gate.notify_ready());
    assert_eq!(gate.state(), DrainState::Idle);

    // Admission arms; arming again changes nothing.
    gate.arm();
    assert_eq!(gate.state(), DrainState::Armed);
    gate.arm();
    assert_eq!(gate.state(), DrainState::Armed);

    // First producer notification rings once; second coalesces.
    assert!(gate.notify_ready());
    assert_eq!(gate.state(), DrainState::Notified);
    assert!(!gate.notify_ready());
    gate.arm();
    assert_eq!(gate.state(), DrainState::Notified, "arm keeps a pending ring");

    // Producer racing during drain marks DrainingDirty -> finish_drain loops.
    gate.begin_drain();
    assert!(!gate.notify_ready());
    assert_eq!(gate.state(), DrainState::DrainingDirty);
    assert!(gate.finish_drain(true), "must re-drain before sleeping");
    assert_eq!(gate.state(), DrainState::Draining);

    // Draining to idle returns to Idle cleanly.
    assert!(!gate.finish_drain(false));
    assert_eq!(gate.state(), DrainState::Idle);
}

#[test]
fn registration_namespace_tracks_capability_loss_per_backend() {
    let mut ns = RegistrationNamespace::empty();
    ns.record_registered(Backend::LinuxLibaio);
    ns.record_declined(Backend::WinIoRing);
    assert!(ns.is_registered(Backend::LinuxLibaio));
    assert!(!ns.is_declined(Backend::LinuxLibaio));
    assert!(ns.is_declined(Backend::WinIoRing));
    assert!(!ns.is_registered(Backend::WinIoRing));

    ns.clear(Backend::LinuxLibaio);
    assert!(!ns.is_registered(Backend::LinuxLibaio));
    assert!(ns.is_declined(Backend::WinIoRing));
}

#[test]
fn two_file_namespace_registers_on_both_and_declines_on_either() {
    let mut target = RegistrationNamespace::empty();
    let mut input = RegistrationNamespace::empty();
    target.record_registered(Backend::LinuxLibaio);
    input.record_registered(Backend::LinuxLibaio);
    target.record_registered(Backend::WinRio);
    input.record_declined(Backend::WinIoRing);
    let both = target.both(input);
    assert!(both.is_registered(Backend::LinuxLibaio));
    assert!(!both.is_registered(Backend::WinRio), "registered on one file only");
    assert!(both.is_declined(Backend::WinIoRing), "declined on the input");
    assert!(!both.is_declined(Backend::LinuxLibaio));
}
