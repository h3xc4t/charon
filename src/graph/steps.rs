//! Which nodes of an [`OpGraph`](super::OpGraph) start and end when one of
//! them ends (decision 40; ruling 0133: dependents of a failed or
//! cancelled node are cancelled, as io_uring's `IOSQE_IO_LINK` does).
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
        let lowest = self.0.isolate_lowest_one();
        if lowest == 0 {
            return None;
        }
        self.0 ^= lowest;
        Some(usize_from(lowest.trailing_zeros()))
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

#[cfg(test)]
mod tests {
    use super::{Ending, Progress, Step, bit, nodes};

    /// The masks of `nodes`.
    fn set(of: &[usize]) -> u64 {
        of.iter().fold(0, |mask, &node| mask | bit(node))
    }

    #[test]
    fn a_chain_runs_in_order() {
        let preds = [0, set(&[0]), set(&[1])];
        let (mut progress, step) = Progress::begin(&preds);
        assert_eq!(step, Step { start: set(&[0]), end: 0, cancel_linked: 0 });
        assert_eq!(progress.finish(&preds, 0, Ending::Succeeded).start, set(&[1]));
        assert_eq!(progress.finish(&preds, 1, Ending::Succeeded).start, set(&[2]));
        assert!(!progress.is_done(3));
        assert_eq!(progress.finish(&preds, 2, Ending::Succeeded), Step::default());
        assert!(progress.is_done(3));
        assert!(progress.valid(&preds));
    }

    #[test]
    fn a_join_waits_for_every_predecessor() {
        // 0 and 1 run together; 2 needs both.
        let preds = [0, 0, set(&[0, 1])];
        let (mut progress, step) = Progress::begin(&preds);
        assert_eq!(step.start, set(&[0, 1]));
        assert_eq!(progress.finish(&preds, 1, Ending::Succeeded), Step::default());
        assert_eq!(progress.finish(&preds, 0, Ending::Succeeded).start, set(&[2]));
    }

    #[test]
    fn a_failure_ends_every_pending_descendant() {
        // 0 → 1 → 2, and 3 independent of 0.
        let preds = [0, set(&[0]), set(&[1]), 0];
        let (mut progress, _) = Progress::begin(&preds);
        assert_eq!(
            progress.finish(&preds, 0, Ending::Failed),
            Step { start: 0, end: set(&[1, 2]), cancel_linked: 0 }
        );
        assert!(!progress.is_done(4));
        progress.finish(&preds, 3, Ending::Succeeded);
        assert!(progress.is_done(4));
        assert!(progress.valid(&preds));
    }

    #[test]
    fn cancelling_a_pending_node_ends_it_and_its_descendants() {
        let preds = [0, set(&[0]), set(&[1]), set(&[0])];
        let (mut progress, _) = Progress::begin(&preds);
        assert_eq!(
            progress.cancel(&preds, 1),
            Step { start: 0, end: set(&[1, 2]), cancel_linked: 0 }
        );
        // Its sibling still starts.
        assert_eq!(progress.finish(&preds, 0, Ending::Succeeded).start, set(&[3]));
        assert!(progress.valid(&preds));
    }

    #[test]
    fn a_cancelled_node_that_succeeds_anyway_starts_nothing() {
        // A diamond's two sides, 0 and 1; 2 joins them.
        let preds = [0, 0, set(&[0, 1])];
        let (mut progress, _) = Progress::begin(&preds);
        assert_eq!(progress.cancel(&preds, 0), Step { start: 0, end: set(&[2]), cancel_linked: 0 });
        assert!(progress.valid(&preds));
        // The cancellation lost the race.
        assert_eq!(progress.finish(&preds, 0, Ending::Succeeded), Step::default());
        assert_eq!(progress.finish(&preds, 1, Ending::Succeeded), Step::default());
        assert!(progress.is_done(3));
    }

    #[test]
    fn stale_events_change_nothing() {
        let preds = [0, set(&[0])];
        let (mut progress, _) = Progress::begin(&preds);
        let before = progress;
        // Pending, past the end, and (below) already ended.
        assert_eq!(progress.finish(&preds, 1, Ending::Succeeded), Step::default());
        assert_eq!(progress.finish(&preds, 2, Ending::Failed), Step::default());
        assert_eq!(progress.cancel(&preds, 64), Step::default());
        assert_eq!(progress, before);
        progress.finish(&preds, 0, Ending::Succeeded);
        let after = progress;
        assert_eq!(progress.finish(&preds, 0, Ending::Failed), Step::default());
        assert_eq!(progress.cancel(&preds, 0), Step::default());
        assert_eq!(progress, after);
    }

    #[test]
    fn invalid_states_are_told_apart() {
        let preds = [0, set(&[0])];
        let (progress, _) = Progress::begin(&preds);
        assert!(progress.valid(&preds));
        // Node 1 running before 0 succeeded.
        assert!(!Progress { started: set(&[0, 1]), ..progress }.valid(&preds));
        // Node 1 pending though 0 failed.
        assert!(!Progress { ended: set(&[0]), ..progress }.valid(&preds));
        // An edge pointing down.
        assert!(!progress.valid(&[set(&[1]), 0]));
    }

    #[test]
    fn nodes_lists_a_mask_lowest_first() {
        assert!(nodes(0).eq([]));
        assert!(nodes(set(&[0, 5, 63])).eq([0, 5, 63]));
        assert_eq!(bit(64), 0);
    }

    #[test]
    fn linked_chains_advance_cancel_and_keep_buffers() {
        // 0 -> 1 -> 2, plus sibling fan-out 3 waiting on 1, and trailing 4 after 2.
        let preds = [0, set(&[0]), set(&[1]), set(&[1]), set(&[2])];
        let (mut progress, _) = Progress::begin(&preds);
        assert!(!progress.link_chain(&preds, &[0]), "single node rejected");
        assert!(!progress.link_chain(&preds, &[1, 2]), "unstarted head rejected");
        assert!(progress.link_chain(&preds, &[0, 1, 2]));
        assert!(progress.valid(&preds));
        assert_eq!(progress.linked(), set(&[1, 2]));

        // Ending 0 starts nothing for already-linked 1.
        assert_eq!(progress.finish(&preds, 0, Ending::Succeeded), Step::default());
        // Ending 1 starts fan-out 3, while already-linked 2 waits for its own completion.
        assert_eq!(progress.finish(&preds, 1, Ending::Succeeded).start, set(&[3]));
        assert_eq!(progress.linked(), set(&[2]));
        assert!(!progress.is_done(5));
        assert_eq!(progress.finish(&preds, 2, Ending::Succeeded).start, set(&[4]));
        assert_eq!(progress.finish(&preds, 3, Ending::Succeeded), Step::default());
        assert_eq!(progress.finish(&preds, 4, Ending::Succeeded), Step::default());
        assert!(progress.is_done(5));

        // Cancelling linked head ends trailing pending nodes and returns linked descendants.
        let (mut p2, _) = Progress::begin(&preds);
        assert!(p2.link_chain(&preds, &[0, 1, 2]));
        let c = p2.cancel(&preds, 0);
        assert_eq!(c, Step { start: 0, end: set(&[3, 4]), cancel_linked: set(&[1, 2]) });
        for n in [0, 1, 2] {
            assert_eq!(p2.finish(&preds, n, Ending::Failed), Step::default());
        }
        assert!(p2.is_done(5));
    }
}

#[cfg(kani)]
mod proofs {
    use super::{Ending, Progress, Step, below, bit};

    /// Nodes explored: four hold a diamond (two sides joined by a third
    /// node) beside a lone node, and a chain of three after a root, which
    /// is what every rule here needs to show: joins, transitive ends and
    /// the lost race.
    const N: usize = 4;

    /// Any graph of up to [`N`] nodes whose edges point upwards.
    fn any_preds() -> ([u64; N], usize) {
        let len: usize = kani::any_where(|&len| len <= N);
        let preds = core::array::from_fn(|node| {
            let pred: u64 = kani::any();
            if node < len { pred & below(node) } else { 0 }
        });
        (preds, len)
    }

    fn any_valid(preds: &[u64]) -> Progress {
        let progress = Progress {
            started: kani::any(),
            ended: kani::any(),
            succeeded: kani::any(),
            linked: kani::any(),
        };
        kani::assume(progress.valid(preds));
        progress
    }

    fn pending(progress: Progress, len: usize) -> u64 {
        !(progress.started | progress.ended) & below(len)
    }

    /// A running node with an ended successor: a cancellation that may
    /// still lose its race.
    fn lost_race(progress: Progress, preds: &[u64], node: usize) -> bool {
        progress.running() & bit(node) != 0
            && preds.iter().any(|&pred| pred & bit(node) != 0)
            && preds
                .iter()
                .enumerate()
                .all(|(next, &pred)| pred & bit(node) == 0 || progress.ended & bit(next) != 0)
    }

    /// What every transition from `before` keeps; `finished` is the node
    /// whose own event it handled, if any.
    fn keeps_every_rule(
        before: Progress,
        after: Progress,
        step: Step,
        preds: &[u64],
        finished: u64,
    ) {
        let pending = pending(before, preds.len());
        assert!(after.valid(preds));
        assert_eq!(step.start & !pending, 0, "started twice");
        assert_eq!(step.end & !pending, 0, "ended twice");
        assert_eq!(step.start & step.end, 0);
        assert_eq!(after.started, before.started | step.start);
        assert_eq!(after.ended, before.ended | step.end | finished);
        assert_eq!(after.succeeded & before.succeeded, before.succeeded);
        assert_eq!(after.linked, before.linked & !finished);
        assert_eq!(step.cancel_linked & !after.linked, 0, "only linked running nodes cancel");
        for (node, &pred) in preds.iter().enumerate() {
            if step.start & bit(node) != 0 {
                assert_eq!(pred & !after.succeeded, 0, "started before its predecessors");
            }
        }
    }

    /// `step.end` is exactly the pending descendants of `node` (and
    /// `node` itself, if it was pending), including pending nodes behind any
    /// linked descendants of `node`.
    fn ends_exactly_the_descendants(after: Progress, step: Step, preds: &[u64], node: usize) {
        let linked_desc = after.linked_descendants(preds, bit(node));
        let seed = step.end | linked_desc | bit(node);
        for (next, &pred) in preds.iter().enumerate() {
            let me = bit(next);
            if after.is_pending(me) {
                assert_eq!(
                    pred & (bit(node) | linked_desc | step.end),
                    0,
                    "a descendant left pending"
                );
            }
            if step.end & me != 0 && next != node {
                assert_ne!(pred & seed, 0, "ended a node that does not descend");
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn begin_is_valid() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let (progress, step) = Progress::begin(preds);
        assert!(progress.valid(preds));
        assert_eq!(step, Step { start: progress.started, end: 0, cancel_linked: 0 });
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn finish_keeps_every_rule() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let before = any_valid(preds);
        let node: usize = kani::any_where(|&node| node <= N);
        let ending = if kani::any() { Ending::Succeeded } else { Ending::Failed };
        kani::cover!(lost_race(before, preds, node) && ending == Ending::Succeeded);
        let mut after = before;
        let step = after.finish(preds, node, ending);
        if node < len && before.running() & bit(node) != 0 {
            keeps_every_rule(before, after, step, preds, bit(node));
            match ending {
                Ending::Succeeded => {
                    assert_eq!(step.end, 0);
                    assert_eq!(step.cancel_linked, 0);
                }
                Ending::Failed => {
                    assert_eq!(step.start, 0);
                    assert_eq!(step.cancel_linked, 0);
                    ends_exactly_the_descendants(after, step, preds, node);
                }
            }
        } else {
            assert_eq!((after, step), (before, Step::default()));
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn cancel_keeps_every_rule() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let before = any_valid(preds);
        let node: usize = kani::any_where(|&node| node <= N);
        let mut after = before;
        let step = after.cancel(preds, node);
        keeps_every_rule(before, after, step, preds, 0);
        assert_eq!(step.start, 0);
        if node < len && before.ended & bit(node) == 0 {
            assert_eq!(step.cancel_linked, after.linked_descendants(preds, bit(node)));
            ends_exactly_the_descendants(after, step, preds, node);
        }
        if node < len && pending(before, len) & bit(node) != 0 {
            assert_ne!(step.end & bit(node), 0, "a cancelled pending node ends");
        }
        if node >= len || before.ended & bit(node) != 0 {
            assert_eq!((after, step), (before, Step::default()));
        }
    }

    /// Nothing waits forever: once nothing runs, every node has ended.
    #[kani::proof]
    #[kani::unwind(6)]
    fn nothing_is_stranded() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let progress = any_valid(preds);
        kani::cover!(progress.ended & !progress.started != 0);
        if progress.running() == 0 {
            assert!(progress.is_done(len));
        }
    }

    /// A graph buffer whose holders (`producer | consumers`) have all ended has
    /// neither running nor pending holders, can never see a holder start under
    /// any later `finish` or `cancel`, and is always released once the graph
    /// finishes.
    #[kani::proof]
    #[kani::unwind(6)]
    fn handoff_buffer_released_only_when_no_holder_can_run() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let progress = any_valid(preds);
        let producer: usize = kani::any_where(|&p| p < N);
        if producer >= len {
            return;
        }
        let mut holders = bit(producer);
        for (node, &pred) in preds.iter().enumerate() {
            if pred & bit(producer) != 0 {
                holders |= bit(node);
            }
        }
        if holders & !progress.ended() == 0 {
            assert_eq!(holders & progress.running(), 0, "no running holder");
            assert_eq!(holders & pending(progress, len), 0, "no pending holder");
            let node: usize = kani::any_where(|&n| n < len);
            let mut next = progress;
            let step = if kani::any() {
                let ending = if kani::any() { Ending::Succeeded } else { Ending::Failed };
                next.finish(preds, node, ending)
            } else {
                next.cancel(preds, node)
            };
            assert_eq!(step.start & holders, 0, "no holder starts after release");
        }
        if progress.is_done(len) {
            assert_eq!(holders & !progress.ended(), 0, "done implies released");
        }
    }

    /// Linking an arbitrary chain preserves `Progress::valid`, starts only
    /// pending nodes with unique predecessors along the chain, marks them
    /// `linked`, and changes nothing when rejected.
    #[kani::proof]
    #[kani::unwind(6)]
    fn link_chain_keeps_every_rule() {
        let (preds, len) = any_preds();
        let preds = &preds[..len];
        let before = any_valid(preds);
        let chain_len: usize = kani::any_where(|&k| k <= N);
        let raw: [usize; N] = core::array::from_fn(|_| kani::any_where(|&n| n <= N));
        let chain = raw.get(..chain_len).unwrap_or(&[]);
        let mut after = before;
        let ok = after.link_chain(preds, chain);
        assert!(after.valid(preds));
        if !ok {
            assert_eq!(after, before);
            return;
        }
        let Some((&first, tail)) = chain.split_first() else {
            panic!("accepted chain must have head");
        };
        assert!(!tail.is_empty());
        assert_ne!(before.running() & bit(first), 0);
        assert_eq!(after.ended, before.ended);
        assert_eq!(after.succeeded, before.succeeded);
        let mut prev = first;
        for &node in tail {
            assert_ne!(pending(before, len) & bit(node), 0);
            assert_ne!(after.linked & after.running() & bit(node), 0);
            assert_eq!(preds.get(node).copied(), Some(bit(prev)));
            prev = node;
        }
    }
}
