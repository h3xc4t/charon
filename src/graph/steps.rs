//! Which nodes of an [`OpGraph`](super::OpGraph) start and end when one of
//! them ends. Dependents of a failed or
//! cancelled node are cancelled, as io_uring's `IOSQE_IO_LINK` does.
//!
//! A pure function over bit masks, one bit per node. `preds[j]` holds the
//! nodes that must succeed before node `j` starts, all below `j` (the
//! builder only adds edges `src < dst`). At any time each node is in one
//! of four states:
//!
//! | State | `started` | `ended` |
//! |---|---|---|
//! | pending | no | no |
//! | running | yes | no |
//! | finished | yes | yes |
//! | skipped | no | yes |
//!
//! and `succeeded` is the finished nodes whose completion lets their
//! successors start. A node starts once every predecessor succeeded. A node
//! that fails, or is cancelled, ends every pending descendant at once; the
//! engine reports those as cancelled without effect. A running node that
//! is cancelled may still succeed (the cancellation lost the race); its
//! descendants stay ended.
//!
//! [`Progress::valid`] is the invariant. The proofs show that
//! [`Progress::begin`] establishes it, that [`Progress::finish`] and
//! [`Progress::cancel`] keep it while starting and ending only pending
//! nodes, and that a valid state with nothing running has nothing pending:
//! every node starts at most once, ends exactly once, and only after its
//! predecessors succeeded.

use super::MAX_NODES;
use crate::num::usize_from;

const _: () = assert!(MAX_NODES <= 64, "a node is a bit of a u64");

/// The mask holding only `node`; empty from node 64 on.
pub(crate) fn bit(node: usize) -> u64 {
    u32::try_from(node).ok().and_then(|shift| 1_u64.checked_shl(shift)).unwrap_or(0)
}

/// The mask holding nodes `0..len`.
fn below(len: usize) -> u64 {
    // `bit(64)` is empty, so 64 nodes wrap to all of them.
    bit(len).wrapping_sub(1)
}

/// The nodes of `mask`, lowest first.
pub(crate) const fn nodes(mask: u64) -> Nodes {
    Nodes(mask)
}

/// Iterator over the nodes of a mask ([`nodes`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Nodes(u64);

impl Iterator for Nodes {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let index = self.0.lowest_one()?;
        self.0 ^= self.0.isolate_lowest_one();
        Some(usize_from(index))
    }
}

/// How a running node ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Ending {
    /// Its successors may start.
    Succeeded,
    /// Failed, was cancelled, or fell short: its pending descendants end.
    Failed,
}

/// What one transition asks of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) struct Step {
    /// Nodes to start now.
    pub(crate) start: u64,
    /// Nodes that end now without having started.
    pub(crate) end: u64,
    /// Running kernel-linked descendants to cancel with the backend.
    pub(crate) cancel_linked: u64,
}

/// Where a graph's nodes stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Progress {
    started: u64,
    ended: u64,
    succeeded: u64,
    linked: u64,
}

impl Progress {
    /// Starts the nodes without predecessors.
    pub(crate) fn begin(preds: &[u64]) -> (Self, Step) {
        let mut roots = 0;
        for (node, &pred) in preds.iter().enumerate() {
            if pred == 0 {
                roots |= bit(node);
            }
        }
        (
            Self { started: roots, ended: 0, succeeded: 0, linked: 0 },
            Step { start: roots, end: 0, cancel_linked: 0 },
        )
    }

    /// Whether every node of a graph of `len` nodes has ended.
    pub(crate) fn is_done(self, len: usize) -> bool {
        self.ended == below(len)
    }

    /// Mask of every node that has ended (finished or skipped).
    pub(crate) const fn ended(self) -> u64 {
        self.ended
    }

    /// Mask of running nodes submitted as successors in a kernel link.
    #[cfg(any(test, kani))]
    pub(crate) const fn linked(self) -> u64 {
        self.linked
    }

    const fn running(self) -> u64 {
        self.started & !self.ended
    }

    pub(crate) const fn is_pending(self, node: u64) -> bool {
        (self.started | self.ended) & node == 0
    }

    /// Marks `chain[1..]` as running kernel-linked successors after `chain[0]`,
    /// which must already be running. Changes nothing and returns `false` if
    /// any node or predecessor fails validation.
    pub(crate) fn link_chain(&mut self, preds: &[u64], chain: &[usize]) -> bool {
        let Some((&first, tail)) = chain.split_first() else {
            return false;
        };
        if tail.is_empty() || first >= preds.len() || self.running() & bit(first) == 0 {
            return false;
        }
        let mut cursor = first;
        let mut tail_mask = 0_u64;
        for &node in tail {
            let Some(&pred) = preds.get(node) else {
                return false;
            };
            let me = bit(node);
            if me == 0 || tail_mask & me != 0 || !self.is_pending(me) || pred != bit(cursor) {
                return false;
            }
            tail_mask |= me;
            cursor = node;
        }
        self.started |= tail_mask;
        self.linked |= tail_mask;
        true
    }

    /// Pending nodes reachable from `seed` along unstarted or kernel-linked
    /// edges (`pending_descendants`), stopping before already-ended nodes.
    fn pending_descendants(self, preds: &[u64], seed: u64) -> u64 {
        let mut reached = seed;
        for (node, &pred) in preds.iter().enumerate() {
            let me = bit(node);
            if pred & reached != 0 && (self.is_pending(me) || self.linked & me != 0) {
                reached |= me;
            }
        }
        reached & !(self.started | self.ended)
    }

    /// Running kernel-linked nodes reachable from `seed`.
    fn linked_descendants(self, preds: &[u64], seed: u64) -> u64 {
        let mut reached = seed;
        for (node, &pred) in preds.iter().enumerate() {
            let me = bit(node);
            if pred & reached != 0 && self.linked & me != 0 {
                reached |= me;
            }
        }
        reached & !seed & self.linked
    }

    /// The pending nodes whose predecessors all succeeded.
    fn ready(self, preds: &[u64]) -> u64 {
        let mut ready = 0;
        for (node, &pred) in preds.iter().enumerate() {
            let me = bit(node);
            if pred & !self.succeeded == 0 && self.is_pending(me) {
                ready |= me;
            }
        }
        ready
    }

    /// Records that running `node` ended. A node that is not running (a
    /// stale or repeated event) changes nothing and asks nothing.
    pub(crate) fn finish(&mut self, preds: &[u64], node: usize, ending: Ending) -> Step {
        let me = bit(node);
        if node >= preds.len() || self.running() & me == 0 {
            return Step::default();
        }
        self.ended |= me;
        self.linked &= !me;
        match ending {
            Ending::Succeeded => {
                self.succeeded |= me;
                let start = self.ready(preds);
                self.started |= start;
                Step { start, end: 0, cancel_linked: 0 }
            }
            Ending::Failed => {
                let end = self.pending_descendants(preds, me);
                self.ended |= end;
                Step { start: 0, end, cancel_linked: 0 }
            }
        }
    }

    /// Cancels `node`: a pending node ends now with its pending
    /// descendants; a running one ends its pending descendants now, reports
    /// its running kernel-linked descendants for backend cancellation, and
    /// ends itself when its own event arrives ([`finish`](Self::finish)). A
    /// node that has ended changes nothing.
    pub(crate) fn cancel(&mut self, preds: &[u64], node: usize) -> Step {
        let me = bit(node);
        if node >= preds.len() {
            return Step::default();
        }
        let (end, cancel_linked) = if self.is_pending(me) {
            (me | self.pending_descendants(preds, me), 0)
        } else if self.running() & me != 0 {
            (self.pending_descendants(preds, me), self.linked_descendants(preds, me))
        } else {
            return Step::default();
        };
        self.ended |= end;
        Step { start: 0, end, cancel_linked }
    }

    /// The invariant every transition keeps, for the graph `preds`:
    ///
    /// - edges point upwards, and the masks name only the graph's nodes;
    /// - a node succeeded only if it started and ended, and only a running
    ///   node is `linked`;
    /// - an unlinked running node's predecessors all succeeded;
    /// - a `linked` node has a single started predecessor;
    /// - a pending node waits on a predecessor that has not succeeded,
    ///   and none of its predecessors failed or was skipped.
    #[cfg(any(test, kani))]
    pub(crate) fn valid(self, preds: &[u64]) -> bool {
        let all = below(preds.len());
        if (self.started | self.ended | self.succeeded | self.linked) & !all != 0
            || self.succeeded & !(self.started & self.ended) != 0
            || self.linked & !self.running() != 0
        {
            return false;
        }
        let failed = self.ended & !self.succeeded;
        preds.iter().enumerate().all(|(node, &pred)| {
            let me = bit(node);
            let waiting = pred & !self.succeeded != 0;
            let running_ok = if self.linked & me != 0 {
                pred.is_power_of_two() && pred & !self.started == 0
            } else {
                self.running() & me == 0 || !waiting
            };
            pred & !below(node) == 0
                && running_ok
                && (!self.is_pending(me) || (waiting && pred & failed == 0))
        })
    }
}

/// A node's part in a graph's descriptor handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffRole {
    /// Neither produces nor consumes a handed-off descriptor.
    Neither,
    /// Produces one descriptor: an open, an accept or a socket with a typed output.
    Producer,
    /// Produces the two ends of a pipe.
    PairProducer,
    /// Uses the producer's descriptor, or the read end of its pipe.
    Consumer,
    /// Uses the write end of the producer's pipe.
    WriteEndConsumer,
}

/// Finds a graph's one descriptor producer and the nodes that use each descriptor it
/// makes, one bit each, given each node's role and planned index. No roles give `Ok(None)`.
/// A descriptor without a user, a user without its producer, a second producer, or a role
/// without a planned index below [`MAX_NODES`] gives `Err(())`.
pub(crate) fn plan_handoff(
    nodes: impl IntoIterator<Item = (HandoffRole, Option<usize>)>,
) -> Result<Option<(usize, [u64; 2])>, ()> {
    let mut producer = None;
    let (mut first, mut second) = (0, 0);
    for (role, index) in nodes {
        if role == HandoffRole::Neither {
            continue;
        }
        let index = index.filter(|&index| index < MAX_NODES).ok_or(())?;
        match role {
            HandoffRole::Neither => {}
            HandoffRole::Producer | HandoffRole::PairProducer => {
                if producer.replace((index, role == HandoffRole::PairProducer)).is_some() {
                    return Err(());
                }
            }
            HandoffRole::Consumer => first |= bit(index),
            HandoffRole::WriteEndConsumer => second |= bit(index),
        }
    }
    match producer {
        None if first | second == 0 => Ok(None),
        Some((producer, pair)) if first != 0 && pair == (second != 0) => {
            Ok(Some((producer, [first, second])))
        }
        None | Some(_) => Err(()),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/graph/steps.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/graph/steps.rs"]
mod proofs;
