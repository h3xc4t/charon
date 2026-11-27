//! Which items of a repeated stream subgraph run, wait and end.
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
//! `StreamTicket`.
//!
//! [`Repeat::valid`] is the invariant. The proofs show that
//! [`Repeat::begin`] establishes it and every transition keeps it, that a
//! lane sends to a target only after every older item's sinks to that
//! target ended, that a lane whose gate opens is released to the engine,
//! that a stop cancels every instance in flight, that the terminal event
//! is reported exactly once, and that a valid state that has not ended
//! always has an instance or an event to make progress with.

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
pub enum End {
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
    #[cfg(any(test, kani))]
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
    #[cfg(any(test, kani))]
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
#[path = "../../tests/unit/portable/graph/repeat.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/graph/repeat.rs"]
mod proofs;
