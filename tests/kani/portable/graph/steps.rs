use super::{Ending, HandoffRole, MAX_NODES, Progress, Step, below, bit, plan_handoff};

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
fn keeps_every_rule(before: Progress, after: Progress, step: Step, preds: &[u64], finished: u64) {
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
            assert_eq!(pred & (bit(node) | linked_desc | step.end), 0, "a descendant left pending");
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

fn any_role() -> HandoffRole {
    match kani::any::<u8>() % 5 {
        0 => HandoffRole::Neither,
        1 => HandoffRole::Producer,
        2 => HandoffRole::PairProducer,
        3 => HandoffRole::Consumer,
        _ => HandoffRole::WriteEndConsumer,
    }
}

/// A plan has exactly one producer, and each descriptor's users are exactly the nodes with
/// that role: at least one per descriptor, and none for a write end that does not exist. No
/// roles give no plan, and every other mix is refused.
#[kani::proof]
#[kani::unwind(5)]
fn handoff_plan_has_one_producer_and_a_user_for_each_end() {
    let nodes: [(HandoffRole, Option<usize>); N] = core::array::from_fn(|_| {
        let index: Option<u8> = kani::any();
        (any_role(), index.map(usize::from))
    });
    let count = |role| nodes.iter().filter(|(r, _)| *r == role).count();
    let users = |role| {
        nodes
            .iter()
            .filter(|(r, _)| *r == role)
            .fold(0, |mask, (_, index)| mask | index.map_or(0, bit))
    };
    let indexed = nodes.iter().all(|(role, index)| {
        *role == HandoffRole::Neither || index.is_some_and(|index| index < MAX_NODES)
    });
    let (single, pair) = (count(HandoffRole::Producer), count(HandoffRole::PairProducer));
    let (first, second) = (count(HandoffRole::Consumer), count(HandoffRole::WriteEndConsumer));
    let valid = indexed && single + pair == 1 && first > 0 && (pair == 1) == (second > 0);
    let result = plan_handoff(nodes);
    match result {
        Ok(None) => assert_eq!(single + pair + first + second, 0),
        Ok(Some((producer, ends))) => {
            assert!(valid);
            assert!(nodes.iter().any(|(role, index)| {
                matches!(role, HandoffRole::Producer | HandoffRole::PairProducer)
                    && *index == Some(producer)
            }));
            // Comparing the arrays would unroll a byte loop.
            let [read, write] = ends;
            assert_eq!(read, users(HandoffRole::Consumer));
            assert_eq!(write, users(HandoffRole::WriteEndConsumer));
        }
        Err(()) => assert!(!valid && single + pair + first + second > 0),
    }
    kani::cover!(matches!(result, Ok(Some((_, [_, 0])))));
    kani::cover!(matches!(result, Ok(Some((_, [_, second]))) if second != 0));
    kani::cover!(matches!(result, Err(())) && single + pair == 1 && first > 0);
}
