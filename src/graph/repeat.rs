//! Which items of a repeated stream subgraph run, wait and end (step 6
//! of "Order from here" in `docs/architecture.md`; ruled in journal
//! `COMPLETION-ENGINE:0145`, defaults `0146`).
//!
//! A repeater runs one instance of a template graph per item of a
//! receive stream, with at most `cap` instances at a time. Each instance
//! occupies a *lane*:
//!
//! | Lane | Holds |
//! |---|---|
//! | idle | nothing |
//! | waiting | an instance whose stream node waits for the next item |
//! | running | an instance with its item, numbered `seq` in receive order |
//! | reporting | an ended item whose event the caller has not taken |
//!
//! At most one lane waits, so items are numbered in the order the stream
//! delivers them. A lane frees only when its event is taken, so at most
//! `cap` item events are ever queued, and the one terminal event follows
//! once every lane is idle.
//!
//! The template sends to registered sequential *targets*, each a bit of
//! `targets`. A running lane keeps `todo`, the targets some of its sinks
//! have not ended on (by success, failure or skipping), and `sending`,
//! the targets it was allowed to send to. The order gate: a lane may send
//! to a target only when no older running lane still has it in `todo`.
//! The gate is derived from the lanes, not kept in a counter, so it
//! cannot drift from them.
//!
//! The stream itself is never cancelled here: stopping withdraws the
//! waiting instance, and the stream stays armed for its own
//! `StreamTicket` (ruling `0148`).
//!
//! [`Repeat::valid`] is the invariant. The proofs show that
//! [`Repeat::begin`] establishes it and every transition keeps it, that a
//! lane sends to a target only after every older item's sinks to that
//! target ended, that a lane whose gate opens is released to the engine,
//! that a stop cancels every instance in flight, that the terminal event
//! is reported exactly once, and that a valid state that has not ended
//! always has an instance or an event to make progress with.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "unwired until stage 3 of the repeat slice (journal COMPLETION-ENGINE:0146)"
    )
)]

use super::MAX_REPEAT_IN_FLIGHT;
use super::steps::{Ending, bit};
use crate::error::ErrorKind;

/// How the stream's waiting instance ended without an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StreamEnd {
    /// End of stream, or the stream was cancelled through its own ticket:
    /// no item follows.
    Closed,
    /// The stream failed.
    Failed,
}

/// How a repeater ended: its terminal event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum End {
    /// The stream closed, or 2^64 − 1 items were numbered, and every item
    /// ended. `items` counts the items received.
    Completed {
        /// Items received.
        items: u64,
    },
    /// An item or the stream failed; the items in flight were cancelled.
    Failed,
    /// The repeater was cancelled; the items in flight were cancelled.
    Canceled,
}

/// Why a repeater stops before its stream closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Stop {
    Failed,
    Canceled,
}

/// Where a repeater stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Phase {
    /// Claiming items.
    Running,
    /// The stream closed; the items in flight run to their end.
    Draining,
    /// Stopped; the items in flight were cancelled.
    Stopping(Stop),
    /// Every lane is idle and the terminal event was reported.
    Ended,
}

/// One instance slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Lane {
    Idle,
    Waiting,
    Running { seq: u64, todo: u64, sending: u64 },
    Reporting { seq: u64 },
}

impl Lane {
    /// The item's number, for a lane that holds an item.
    const fn seq(self) -> Option<u64> {
        match self {
            Self::Running { seq, .. } | Self::Reporting { seq } => Some(seq),
            Self::Idle | Self::Waiting => None,
        }
    }

    /// Whether the lane holds an instance the engine can cancel.
    const fn in_flight(self) -> bool {
        match self {
            Self::Waiting | Self::Running { .. } => true,
            Self::Idle | Self::Reporting { .. } => false,
        }
    }
}

/// What one transition asks of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) struct Lanes {
    /// A lane to start a fresh instance in, waiting on the stream.
    pub(crate) arm: Option<usize>,
    /// Lanes whose instances to cancel.
    pub(crate) cancel: u64,
    /// Lanes whose held-back sinks to offer again ([`Repeat::request_send`]).
    pub(crate) release: u64,
    /// The terminal event, reported once.
    pub(crate) end: Option<End>,
}

/// A repeater's lanes; `L` is the most lanes it can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Repeat<const L: usize> {
    lanes: [Lane; L],
    cap: usize,
    targets: u64,
    /// The number the next item gets. Checked, never wrapping, so a lower
    /// number is always an older item; at `u64::MAX` the repeater stops
    /// claiming and drains, as if the stream had closed.
    next_seq: u64,
    phase: Phase,
}

impl<const L: usize> Repeat<L> {
    const FITS: () = assert!(L <= 64, "a lane is a bit of a u64");

    /// Starts a repeater of `cap` lanes over the targets in `targets`, with
    /// its first lane waiting. `None` if `cap` is zero or above `L`.
    pub(crate) fn begin(cap: usize, targets: u64) -> Option<(Self, Lanes)> {
        let () = Self::FITS;
        (1..=L).contains(&cap).then_some(())?;
        let mut repeat =
            Self { lanes: [Lane::Idle; L], cap, targets, next_seq: 0, phase: Phase::Running };
        let mut step = Lanes::default();
        repeat.arm(&mut step);
        Some((repeat, step))
    }

    /// Whether the terminal event was reported.
    pub(crate) fn is_ended(&self) -> bool {
        self.phase == Phase::Ended
    }

    /// The lanes below `cap`.
    fn live(&self) -> impl Iterator<Item = Lane> + '_ {
        self.lanes.iter().take(self.cap).copied()
    }

    fn lane(&self, lane: usize) -> Option<Lane> {
        self.lanes.get(..self.cap)?.get(lane).copied()
    }

    fn lane_mut(&mut self, lane: usize) -> Option<&mut Lane> {
        self.lanes.get_mut(..self.cap)?.get_mut(lane)
    }

    /// The targets `lane` may start sending to now: in its `todo`, not yet
    /// sending, and in no older running lane's `todo`.
    fn openable(&self, lane: Lane) -> u64 {
        let Lane::Running { seq, todo, sending } = lane else {
            return 0;
        };
        let blocked = self.live().fold(0, |mask, other| {
            if let Lane::Running { seq: theirs, todo: held, .. } = other
                && theirs < seq
            {
                mask | held
            } else {
                mask
            }
        });
        todo & !sending & !blocked
    }

    fn openings(&self) -> [u64; L] {
        core::array::from_fn(|lane| self.lane(lane).map_or(0, |held| self.openable(held)))
    }

    /// The lanes with a target that was not openable in `before`.
    fn released(&self, before: &[u64; L]) -> u64 {
        before.iter().zip(self.openings()).enumerate().fold(0, |mask, (lane, (&was, now))| {
            if now & !was == 0 { mask } else { mask | bit(lane) }
        })
    }

    /// Makes an idle lane wait on the stream if the repeater claims items
    /// and none waits. With every number used, drains instead.
    fn arm(&mut self, step: &mut Lanes) {
        if self.phase != Phase::Running || self.live().any(|lane| lane == Lane::Waiting) {
            return;
        }
        if self.next_seq == u64::MAX {
            self.phase = Phase::Draining;
            return;
        }
        let Some(lane) = self.live().position(|lane| lane == Lane::Idle) else {
            return;
        };
        if let Some(slot) = self.lane_mut(lane) {
            *slot = Lane::Waiting;
            step.arm = Some(lane);
        }
    }

    /// Stops claiming items and cancels every instance in flight.
    fn stop(&mut self, why: Stop, step: &mut Lanes) {
        self.phase = Phase::Stopping(why);
        step.cancel |= self
            .live()
            .enumerate()
            .fold(0, |mask, (lane, held)| if held.in_flight() { mask | bit(lane) } else { mask });
    }

    /// Ends a stopped or draining repeater once every lane is idle.
    fn settle(&mut self, step: &mut Lanes) {
        let end = match self.phase {
            Phase::Draining => End::Completed { items: self.next_seq },
            Phase::Stopping(Stop::Failed) => End::Failed,
            Phase::Stopping(Stop::Canceled) => End::Canceled,
            Phase::Running | Phase::Ended => return,
        };
        if self.live().all(|lane| lane == Lane::Idle) {
            self.phase = Phase::Ended;
            step.end = Some(end);
        }
    }

    /// The waiting instance in `lane` received an item: it runs as the next
    /// item, and another idle lane waits. A stopped repeater cancels it at
    /// once (its cancel lost the race). Anything else changes nothing.
    pub(crate) fn received(&mut self, lane: usize) -> Lanes {
        let (seq, targets) = (self.next_seq, self.targets);
        let Some(next) = seq.checked_add(1) else {
            return Lanes::default();
        };
        let Some(slot) = self.lane_mut(lane).filter(|slot| **slot == Lane::Waiting) else {
            return Lanes::default();
        };
        *slot = Lane::Running { seq, todo: targets, sending: 0 };
        self.next_seq = next;
        let mut step = Lanes::default();
        if let Phase::Stopping(_) = self.phase {
            step.cancel = bit(lane);
        }
        self.arm(&mut step);
        step
    }

    /// The waiting instance in `lane` ended without an item. A closed
    /// stream drains the repeater; a failed one stops it. Anything else
    /// changes nothing.
    pub(crate) fn waiter_ended(&mut self, lane: usize, how: StreamEnd) -> Lanes {
        let Some(slot) = self.lane_mut(lane).filter(|slot| **slot == Lane::Waiting) else {
            return Lanes::default();
        };
        *slot = Lane::Idle;
        let mut step = Lanes::default();
        match (self.phase, how) {
            (Phase::Running, StreamEnd::Closed) => self.phase = Phase::Draining,
            (Phase::Running, StreamEnd::Failed) => self.stop(Stop::Failed, &mut step),
            (Phase::Draining | Phase::Stopping(_) | Phase::Ended, _) => {}
        }
        self.settle(&mut step);
        step
    }

    /// Whether a sink of `lane`'s item may start sending to `target` now;
    /// once it may, every later sink of the item to that target may too.
    /// `false` holds the sink back until a [`Lanes::release`] names the lane.
    pub(crate) fn request_send(&mut self, lane: usize, target: usize) -> bool {
        let wanted = bit(target) & self.targets;
        let Some(held) = self.lane(lane) else {
            return false;
        };
        let open = self.openable(held) & wanted != 0;
        let Some(Lane::Running { sending, .. }) = self.lane_mut(lane) else {
            return false;
        };
        if *sending & wanted != 0 {
            return true;
        }
        if open {
            *sending |= wanted;
        }
        open
    }

    /// Every sink of `lane`'s item to `target` ended, by any outcome:
    /// younger items may send to it. Anything else changes nothing.
    pub(crate) fn target_done(&mut self, lane: usize, target: usize) -> Lanes {
        let before = self.openings();
        let Some(Lane::Running { todo, .. }) = self.lane_mut(lane) else {
            return Lanes::default();
        };
        let done = *todo & bit(target);
        if done == 0 {
            return Lanes::default();
        }
        *todo &= !done;
        Lanes { release: self.released(&before), ..Lanes::default() }
    }

    /// `lane`'s instance ended, every node of it: its item reports, and
    /// every target it still held is done. A failure stops the repeater.
    /// Anything else changes nothing.
    pub(crate) fn item_ended(&mut self, lane: usize, ending: Ending) -> Lanes {
        let before = self.openings();
        let Some(slot) = self.lane_mut(lane) else {
            return Lanes::default();
        };
        let Lane::Running { seq, .. } = *slot else {
            return Lanes::default();
        };
        *slot = Lane::Reporting { seq };
        let mut step = Lanes { release: self.released(&before), ..Lanes::default() };
        if ending == Ending::Failed && matches!(self.phase, Phase::Running | Phase::Draining) {
            self.stop(Stop::Failed, &mut step);
        }
        step
    }

    /// The caller cancelled the repeater: it stops, and every instance in
    /// flight is cancelled. The stream stays armed. Anything else changes
    /// nothing.
    pub(crate) fn cancel(&mut self) -> Lanes {
        let mut step = Lanes::default();
        if matches!(self.phase, Phase::Running | Phase::Draining) {
            self.stop(Stop::Canceled, &mut step);
            self.settle(&mut step);
        }
        step
    }

    /// The caller took `lane`'s item event: returns the item's number, and
    /// the lane is free for the next item. `None` if the lane holds no
    /// event.
    pub(crate) fn take_event(&mut self, lane: usize) -> Option<(u64, Lanes)> {
        let slot = self.lane_mut(lane)?;
        let Lane::Reporting { seq } = *slot else {
            return None;
        };
        *slot = Lane::Idle;
        let mut step = Lanes::default();
        self.arm(&mut step);
        self.settle(&mut step);
        Some((seq, step))
    }

    /// The invariant every transition keeps:
    ///
    /// - `cap` lanes in `1..=L`, the lanes above it idle, at most one waiting;
    /// - a running lane's `todo` and `sending` are targets;
    /// - items have distinct numbers below `next_seq`;
    /// - a running lane sends to no target an older running lane still holds;
    /// - claiming, a lane waits unless none is idle; draining, none waits;
    ///   claiming, a number is left; stopped or draining, some lane is not
    ///   idle; ended, every lane is.
    #[cfg(any(test, kani))]
    pub(crate) fn valid(&self) -> bool {
        let Some((live, rest)) = self.lanes.split_at_checked(self.cap) else {
            return false;
        };
        let waiting = live.iter().filter(|&&lane| lane == Lane::Waiting).count();
        let idle = live.iter().all(|&lane| lane == Lane::Idle);
        let phase_ok = match self.phase {
            Phase::Running => {
                self.next_seq != u64::MAX && (waiting == 1 || !live.contains(&Lane::Idle))
            }
            Phase::Draining => waiting == 0 && !idle,
            Phase::Stopping(_) => !idle,
            Phase::Ended => idle,
        };
        self.cap != 0
            && rest.iter().all(|&lane| lane == Lane::Idle)
            && waiting <= 1
            && phase_ok
            && live.iter().all(|&lane| self.lane_ok(lane))
            && live.iter().enumerate().all(|(i, &older)| {
                live.iter().enumerate().all(|(j, &younger)| i == j || Self::pair_ok(older, younger))
            })
    }

    #[cfg(any(test, kani))]
    fn lane_ok(&self, lane: Lane) -> bool {
        let fits = match lane {
            Lane::Running { todo, sending, .. } => (todo | sending) & !self.targets == 0,
            Lane::Idle | Lane::Waiting | Lane::Reporting { .. } => true,
        };
        fits && lane.seq().is_none_or(|seq| seq < self.next_seq)
    }

    /// Distinct numbers, and the order gate where `older` is older.
    #[cfg(any(test, kani))]
    const fn pair_ok(older: Lane, younger: Lane) -> bool {
        let (Some(a), Some(b)) = (older.seq(), younger.seq()) else {
            return true;
        };
        if a == b {
            return false;
        }
        match (older, younger) {
            (Lane::Running { todo, .. }, Lane::Running { sending, .. }) if a < b => {
                todo & sending == 0
            }
            _ => true,
        }
    }
}

/// What admitting a repeater holds for its whole run, so that it is never
/// `Busy` once it runs: a slot per node of every lane's instance, and a
/// graph record per lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Need {
    /// Operation slots: `cap` × the template's nodes.
    pub(crate) slots: usize,
    /// Graph records: one per lane.
    pub(crate) graphs: usize,
}

/// What a repeater of `cap` lanes over a template of `nodes` nodes holds,
/// on an engine with `stream_buffers` receive buffers.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `cap` is zero or above
/// [`MAX_REPEAT_IN_FLIGHT`] or `stream_buffers`: an item in flight holds a
/// receive buffer, so more lanes than buffers could never all run.
pub(crate) fn need(cap: usize, nodes: usize, stream_buffers: u16) -> Result<Need, ErrorKind> {
    let fits = (1..=MAX_REPEAT_IN_FLIGHT).contains(&cap) && cap <= usize::from(stream_buffers);
    fits.ok_or(ErrorKind::InvalidInput)?;
    // `cap <= 64` and `nodes <= MAX_NODES` in every caller; a product that
    // still overflows is a template no table could hold.
    let slots = cap.checked_mul(nodes).ok_or(ErrorKind::InvalidInput)?;
    Ok(Need { slots, graphs: cap })
}

#[cfg(test)]
mod tests {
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
        assert_eq!(
            repeat.take_event(first),
            Some((0, Lanes { arm: Some(first), ..Lanes::default() }))
        );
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
        let twins =
            [Lane::Reporting { seq: 0 }, Lane::Reporting { seq: 0 }, Lane::Idle, Lane::Idle];
        assert!(!Repeat { lanes: twins, next_seq: 1, ..repeat }.valid());
    }
}

#[cfg(kani)]
mod proofs {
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
        let stopped = !matches!(before.phase, Phase::Stopping(_))
            && matches!(after.phase, Phase::Stopping(_));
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
        if let Some((repeat, step)) = Repeat::<N>::begin(kani::any(), kani::any::<u64>() & TARGETS)
        {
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
}
