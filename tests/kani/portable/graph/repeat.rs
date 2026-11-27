use super::{End, Lane, Lanes, MAX_REPEAT_IN_FLIGHT, Phase, Repeat, Stop, StreamEnd, need};
use crate::error::ErrorKind;
use crate::graph::steps::{Ending, bit};

/// Lanes explored: three hold an old item, a young one and a waiter,
/// which is what the order gate, a stop and the lost race need.
const N: usize = 3;

/// Targets explored: two, so one can open while the other stays held.
const TARGETS: u64 = 0b11;

fn any_lane() -> Lane {
    let seq = kani::any();
    match kani::any_where(|kind: &u8| *kind < 4) {
        0 => Lane::Idle,
        1 => Lane::Waiting,
        2 => Lane::Running {
            seq,
            todo: kani::any::<u64>() & TARGETS,
            sending: kani::any::<u64>() & TARGETS,
        },
        _ => Lane::Reporting { seq },
    }
}

fn any_phase() -> Phase {
    match kani::any_where(|kind: &u8| *kind < 5) {
        0 => Phase::Running,
        1 => Phase::Draining,
        2 => Phase::Stopping(Stop::Failed),
        3 => Phase::Stopping(Stop::Canceled),
        _ => Phase::Ended,
    }
}

fn any_valid() -> Repeat<N> {
    let repeat = Repeat {
        lanes: [any_lane(), any_lane(), any_lane()],
        cap: kani::any(),
        targets: kani::any::<u64>() & TARGETS,
        next_seq: kani::any(),
        phase: any_phase(),
    };
    kani::assume(repeat.valid());
    repeat
}

fn any_lane_index() -> usize {
    kani::any_where(|lane: &usize| *lane <= N)
}

fn any_target() -> usize {
    kani::any_where(|target: &usize| *target <= 2)
}

fn any_ending() -> Ending {
    if kani::any() { Ending::Succeeded } else { Ending::Failed }
}

/// What every transition keeps: the invariant; a terminal event exactly
/// when the repeater ends; an armed lane that held no instance in flight
/// (idle, or the event just taken) and now waits;
/// cancels only for instances in flight, and for every one of them
/// when the repeater stops; every lane released whose gate opened
/// while it kept running.
fn keeps_every_rule(before: &Repeat<N>, after: &Repeat<N>, step: Lanes) {
    assert!(after.valid());
    assert_eq!(step.end.is_some(), before.phase != Phase::Ended && after.phase == Phase::Ended);
    if let Some(lane) = step.arm {
        assert!(before.lane(lane).is_some_and(|held| !held.in_flight()));
        assert_eq!(after.lane(lane), Some(Lane::Waiting));
    }
    let stopped =
        !matches!(before.phase, Phase::Stopping(_)) && matches!(after.phase, Phase::Stopping(_));
    let in_flight = (0..N).fold(0, |mask, lane| {
        if after.lane(lane).is_some_and(Lane::in_flight) { mask | bit(lane) } else { mask }
    });
    assert_eq!(step.cancel & !in_flight, 0);
    assert!(!stopped || step.cancel == in_flight);
    for lane in 0..N {
        let (Some(was), Some(now)) = (before.lane(lane), after.lane(lane)) else {
            continue;
        };
        let kept = matches!((was, now), (Lane::Running { seq: a, .. }, Lane::Running { seq: b, .. }) if a == b);
        let opened = after.openable(now) & !before.openable(was);
        assert!(!kept || opened == 0 || step.release & bit(lane) != 0);
    }
}

/// For any target set and cap, the first lane waits on a valid repeater.
#[kani::proof]
#[kani::unwind(5)]
fn begin_is_valid() {
    if let Some((repeat, step)) = Repeat::<N>::begin(kani::any(), kani::any::<u64>() & TARGETS) {
        assert!(repeat.valid());
        assert_eq!(step, Lanes { arm: Some(0), ..Lanes::default() });
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn received_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let step = after.received(any_lane_index());
    keeps_every_rule(&before, &after, step);
}

#[kani::proof]
#[kani::unwind(5)]
fn waiter_ended_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let (lane, how) =
        (any_lane_index(), if kani::any() { StreamEnd::Closed } else { StreamEnd::Failed });
    let step = after.waiter_ended(lane, how);
    keeps_every_rule(&before, &after, step);
    // While claiming, a failed stream stops the repeater as failed, and a
    // closed one drains it.
    if before.phase == Phase::Running && before.lane(lane) == Some(Lane::Waiting) {
        let stopped = matches!(after.phase, Phase::Stopping(Stop::Failed))
            || (after.phase == Phase::Ended && step.end == Some(End::Failed));
        let drained = after.phase == Phase::Draining
            || (after.phase == Phase::Ended && matches!(step.end, Some(End::Completed { .. })));
        assert!(if how == StreamEnd::Failed { stopped } else { drained });
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn target_done_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let step = after.target_done(any_lane_index(), any_target());
    keeps_every_rule(&before, &after, step);
}

#[kani::proof]
#[kani::unwind(5)]
fn item_ended_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let (lane, ending) = (any_lane_index(), any_ending());
    let step = after.item_ended(lane, ending);
    keeps_every_rule(&before, &after, step);
    // A failed item stops a claiming or draining repeater as failed.
    let running = matches!(before.lane(lane), Some(Lane::Running { .. }));
    if running
        && ending == Ending::Failed
        && matches!(before.phase, Phase::Running | Phase::Draining)
    {
        assert_eq!(after.phase, Phase::Stopping(Stop::Failed));
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn cancel_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let step = after.cancel();
    keeps_every_rule(&before, &after, step);
}

#[kani::proof]
#[kani::unwind(5)]
fn take_event_keeps_every_rule() {
    let before = any_valid();
    let mut after = before;
    let step = after.take_event(any_lane_index()).map_or_default(|(_, step)| step);
    keeps_every_rule(&before, &after, step);
}

/// A sink sends to a target only when every older item's sinks to it
/// ended, and the state stays valid.
#[kani::proof]
#[kani::unwind(5)]
fn sends_follow_receive_order() {
    let before = any_valid();
    let mut after = before;
    let (lane, target) = (any_lane_index(), any_target());
    let sent = after.request_send(lane, target);
    assert!(after.valid());
    if sent {
        let Some(Lane::Running { seq, .. }) = before.lane(lane) else {
            panic!("only a running item sends");
        };
        for other in 0..N {
            if let Some(Lane::Running { seq: theirs, todo, .. }) = before.lane(other)
                && theirs < seq
            {
                assert_eq!(todo & bit(target), 0);
            }
        }
    }
}

/// The oldest running item that holds a target may always send to it,
/// so the gate never holds every item back.
#[kani::proof]
#[kani::unwind(5)]
fn the_oldest_holder_may_send() {
    let mut repeat = any_valid();
    let (lane, target) = (any_lane_index(), any_target());
    let Some(Lane::Running { seq, todo, .. }) = repeat.lane(lane) else {
        return;
    };
    kani::assume(todo & bit(target) != 0);
    let oldest = (0..N).all(|other| match repeat.lane(other) {
        Some(Lane::Running { seq: theirs, todo: held, .. }) => {
            held & bit(target) == 0 || theirs >= seq
        }
        _ => true,
    });
    kani::assume(oldest);
    assert!(repeat.request_send(lane, target));
}

/// A valid repeater that has not ended has an instance in flight or an
/// event to take: nothing is stranded.
#[kani::proof]
#[kani::unwind(5)]
fn nothing_is_stranded() {
    let repeat = any_valid();
    if repeat.phase != Phase::Ended {
        assert!((0..N).any(|lane| repeat.lane(lane).is_some_and(|held| held != Lane::Idle)));
    }
}

/// Once ended, no transition changes anything or reports again.
#[kani::proof]
#[kani::unwind(5)]
fn ended_is_final() {
    let before = any_valid();
    kani::assume(before.phase == Phase::Ended);
    let mut after = before;
    let (lane, target) = (any_lane_index(), any_target());
    let step = match kani::any_where(|op: &u8| *op < 7) {
        0 => after.received(lane),
        1 => after.waiter_ended(lane, StreamEnd::Closed),
        2 => after.target_done(lane, target),
        3 => after.item_ended(lane, any_ending()),
        4 => after.cancel(),
        5 => after.take_event(lane).map_or_default(|(_, step)| step),
        _ => Lanes { arm: after.request_send(lane, target).then_some(0), ..Lanes::default() },
    };
    assert_eq!(step, Lanes::default());
    assert_eq!(after, before);
}

/// Admission holds a slot for every node of every lane's instance and
/// a record per lane, exactly, and refuses just the lane counts that
/// could never all run.
#[kani::proof]
fn need_is_exact_and_refuses_only_what_cannot_run() {
    let (cap, nodes, buffers): (usize, usize, u16) = (kani::any(), kani::any(), kani::any());
    let runnable = (1..=MAX_REPEAT_IN_FLIGHT).contains(&cap) && cap <= usize::from(buffers);
    match need(cap, nodes, buffers) {
        Ok(held) => {
            assert!(runnable);
            assert_eq!(
                u128::try_from(held.slots),
                Ok(u128::try_from(cap).unwrap_or(0) * u128::try_from(nodes).unwrap_or(0))
            );
            assert_eq!(held.graphs, cap);
        }
        Err(kind) => {
            assert_eq!(kind, ErrorKind::InvalidInput);
            let product = cap.checked_mul(nodes);
            assert!(!runnable || product.is_none());
        }
    }
}
