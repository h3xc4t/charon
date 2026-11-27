use super::{End, Lane, Lanes, Need, Phase, Repeat, StreamEnd, need};
use crate::error::ErrorKind;
use crate::graph::steps::{Ending, bit};

/// Two targets, 0 and 1.
const BOTH: u64 = 0b11;

fn armed(step: Lanes) -> usize {
    step.arm.unwrap_or(usize::MAX)
}

#[test]
fn need_holds_every_lane_and_refuses_what_could_never_run() {
    assert_eq!(need(4, 3, 8), Ok(Need { slots: 12, graphs: 4 }));
    assert_eq!(need(8, 1, 8), Ok(Need { slots: 8, graphs: 8 }), "as many lanes as buffers");
    assert_eq!(need(1, 1, 1), Ok(Need { slots: 1, graphs: 1 }));
    assert_eq!(need(0, 3, 8), Err(ErrorKind::InvalidInput));
    assert_eq!(need(9, 3, 8), Err(ErrorKind::InvalidInput), "more lanes than buffers");
    assert_eq!(need(65, 1, 1024), Err(ErrorKind::InvalidInput), "more lanes than bits");
    assert_eq!(need(64, 1, 1024), Ok(Need { slots: 64, graphs: 64 }));
    assert_eq!(need(2, 1, 0), Err(ErrorKind::InvalidInput), "no receive buffers");
}

#[test]
fn begin_rejects_no_lanes_and_too_many() {
    assert!(Repeat::<4>::begin(0, BOTH).is_none());
    assert!(Repeat::<4>::begin(5, BOTH).is_none());
    let Some((repeat, step)) = Repeat::<4>::begin(4, BOTH) else {
        panic!("four lanes fit");
    };
    assert_eq!(step, Lanes { arm: Some(0), ..Lanes::default() });
    assert!(repeat.valid());
}

#[test]
fn items_run_in_parallel_up_to_the_cap_then_wait_for_an_event() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let first = armed(step);
    let second = armed(repeat.received(first));
    assert_ne!(first, second);
    // Both lanes busy: no third instance.
    assert_eq!(repeat.received(second), Lanes::default());
    assert!(repeat.valid());
    // The younger item's targets open.
    assert_eq!(repeat.item_ended(first, Ending::Succeeded).release, bit(second));
    // The lane frees only when its event is taken.
    assert_eq!(repeat.take_event(first), Some((0, Lanes { arm: Some(first), ..Lanes::default() })));
    assert!(repeat.valid());
}

#[test]
fn a_younger_item_waits_for_an_older_one_on_each_target() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(3, BOTH) else {
        panic!("three lanes fit");
    };
    let old = armed(step);
    let young = armed(repeat.received(old));
    repeat.received(young);
    assert!(repeat.request_send(old, 0));
    // Held back on both targets while the old item holds them.
    assert!(!repeat.request_send(young, 0));
    assert!(!repeat.request_send(young, 1));
    // Target 1 done for the old item: the young one is released for it.
    assert_eq!(repeat.target_done(old, 1).release, bit(young));
    assert!(repeat.request_send(young, 1));
    assert!(!repeat.request_send(young, 0));
    // A second sink of the same item to target 1 is not held back.
    assert!(repeat.request_send(young, 1));
    // The old item ends: target 0 opens too.
    assert_eq!(repeat.item_ended(old, Ending::Succeeded).release, bit(young));
    assert!(repeat.request_send(young, 0));
    assert!(repeat.valid());
}

#[test]
fn a_skipped_sink_opens_its_target() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let old = armed(step);
    let young = armed(repeat.received(old));
    repeat.received(young);
    // The old item's sinks were skipped: it ends without sending.
    assert_eq!(repeat.item_ended(old, Ending::Succeeded).release, bit(young));
    assert!(repeat.request_send(young, 0));
}

#[test]
fn end_of_stream_drains_then_completes() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let first = armed(step);
    let waiter = armed(repeat.received(first));
    assert_eq!(repeat.waiter_ended(waiter, StreamEnd::Closed), Lanes::default());
    assert_eq!(repeat.phase, Phase::Draining);
    repeat.item_ended(first, Ending::Succeeded);
    assert!(!repeat.is_ended());
    assert_eq!(
        repeat.take_event(first),
        Some((0, Lanes { end: Some(End::Completed { items: 1 }), ..Lanes::default() }))
    );
    assert!(repeat.is_ended());
    assert!(repeat.valid());
}

#[test]
fn a_failed_item_cancels_every_instance_in_flight_but_not_the_stream() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(3, BOTH) else {
        panic!("three lanes fit");
    };
    let a = armed(step);
    let b = armed(repeat.received(a));
    let waiter = armed(repeat.received(b));
    let step = repeat.item_ended(a, Ending::Failed);
    // The other item and the waiter are cancelled; the waiter's cancel
    // withdraws it from the stream, which stays armed.
    assert_eq!(step.cancel, bit(b) | bit(waiter));
    assert!(repeat.valid());
    // A cancelled item that succeeds anyway still reports.
    repeat.item_ended(b, Ending::Succeeded);
    assert_eq!(repeat.waiter_ended(waiter, StreamEnd::Closed), Lanes::default());
    assert_eq!(repeat.take_event(b).map(|(seq, _)| seq), Some(1));
    assert_eq!(
        repeat.take_event(a),
        Some((0, Lanes { end: Some(End::Failed), ..Lanes::default() }))
    );
    assert!(repeat.valid());
}

#[test]
fn a_waiter_that_receives_after_a_stop_is_cancelled() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let waiter = armed(step);
    assert_eq!(repeat.cancel().cancel, bit(waiter));
    // The withdrawal lost the race: the item runs and is cancelled.
    assert_eq!(repeat.received(waiter), Lanes { cancel: bit(waiter), ..Lanes::default() });
    repeat.item_ended(waiter, Ending::Failed);
    assert_eq!(
        repeat.take_event(waiter),
        Some((0, Lanes { end: Some(End::Canceled), ..Lanes::default() }))
    );
    assert!(repeat.valid());
}

#[test]
fn a_failed_stream_stops_the_repeater() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(1, BOTH) else {
        panic!("one lane fits");
    };
    let waiter = armed(step);
    assert_eq!(
        repeat.waiter_ended(waiter, StreamEnd::Failed),
        Lanes { end: Some(End::Failed), ..Lanes::default() }
    );
    assert!(repeat.is_ended());
}

#[test]
fn the_last_number_drains_the_repeater() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let waiter = armed(step);
    repeat.next_seq = u64::MAX - 1;
    // The last number is used: no lane waits, and the repeater drains.
    assert_eq!(repeat.received(waiter), Lanes::default());
    assert_eq!(repeat.phase, Phase::Draining);
    assert!(repeat.valid());
    repeat.item_ended(waiter, Ending::Succeeded);
    assert_eq!(
        repeat.take_event(waiter),
        Some((
            u64::MAX - 1,
            Lanes { end: Some(End::Completed { items: u64::MAX }), ..Lanes::default() }
        ))
    );
}

#[test]
fn stale_events_change_nothing() {
    let Some((mut repeat, step)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    let waiter = armed(step);
    let before = repeat;
    // Idle, past the cap, past the array, and the wrong state.
    assert_eq!(repeat.received(1), Lanes::default());
    assert_eq!(repeat.received(3), Lanes::default());
    assert_eq!(repeat.waiter_ended(9, StreamEnd::Closed), Lanes::default());
    assert_eq!(repeat.item_ended(waiter, Ending::Succeeded), Lanes::default());
    assert_eq!(repeat.target_done(waiter, 0), Lanes::default());
    assert!(!repeat.request_send(waiter, 0));
    assert_eq!(repeat.take_event(waiter), None);
    assert_eq!(repeat, before);
    // A target outside the template, and one already done.
    repeat.received(waiter);
    assert!(!repeat.request_send(waiter, 2));
    repeat.target_done(waiter, 0);
    let after = repeat;
    assert_eq!(repeat.target_done(waiter, 0), Lanes::default());
    assert!(!repeat.request_send(waiter, 0));
    assert_eq!(repeat, after);
    // Once ended, nothing moves.
    repeat.cancel();
    repeat.item_ended(waiter, Ending::Failed);
    let lanes = repeat.lanes;
    let other = lanes.iter().position(|&lane| lane == Lane::Waiting).unwrap_or(usize::MAX);
    repeat.waiter_ended(other, StreamEnd::Closed);
    repeat.take_event(waiter);
    assert!(repeat.is_ended());
    let ended = repeat;
    assert_eq!(repeat.cancel(), Lanes::default());
    assert_eq!(repeat, ended);
}

#[test]
fn invalid_states_are_told_apart() {
    let Some((repeat, _)) = Repeat::<4>::begin(2, BOTH) else {
        panic!("two lanes fit");
    };
    assert!(repeat.valid());
    // Claiming with an idle lane and no waiter.
    assert!(!Repeat { lanes: [Lane::Idle; 4], ..repeat }.valid());
    // A lane above the cap in use.
    let mut lanes = repeat.lanes;
    lanes[3] = Lane::Waiting;
    assert!(!Repeat { lanes, ..repeat }.valid());
    // A younger item sending to a target an older one holds.
    let order = [
        Lane::Running { seq: 0, todo: 0b01, sending: 0 },
        Lane::Running { seq: 1, todo: 0b01, sending: 0b01 },
        Lane::Idle,
        Lane::Idle,
    ];
    assert!(!Repeat { lanes: order, next_seq: 2, ..repeat }.valid());
    // Two items with one number.
    let twins = [Lane::Reporting { seq: 0 }, Lane::Reporting { seq: 0 }, Lane::Idle, Lane::Idle];
    assert!(!Repeat { lanes: twins, next_seq: 1, ..repeat }.valid());
}
