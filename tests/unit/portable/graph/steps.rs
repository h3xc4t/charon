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
    assert_eq!(progress.cancel(&preds, 1), Step { start: 0, end: set(&[1, 2]), cancel_linked: 0 });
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
