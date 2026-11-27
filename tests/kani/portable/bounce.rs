use super::*;

fn any_error() -> Error {
    let kind = match kani::any::<u8>() {
        0 => ErrorKind::BrokenPipe,
        1 => ErrorKind::InvalidInput,
        2 => ErrorKind::BadAddress,
        3 => ErrorKind::LimitReached,
        _ => ErrorKind::Other,
    };
    Error::new(kind)
}

/// Any outcome a single backend driver step (`engine::outcome`) can emit.
fn any_driver_outcome() -> TerminalOutcome {
    let nonzero = NonZeroU32::new(kani::any()).unwrap_or(NonZeroU32::MIN);
    match kani::any::<u8>() {
        0 => TerminalOutcome::Completed(kani::any()),
        1 => TerminalOutcome::Canceled(CancelEffect::NoEffect),
        2 => TerminalOutcome::Canceled(CancelEffect::Partial(nonzero)),
        3 => TerminalOutcome::Canceled(CancelEffect::Committed),
        4 => TerminalOutcome::Canceled(CancelEffect::Uncertain),
        5 => TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::NoEffect },
        6 => {
            TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::Partial(nonzero) }
        }
        _ => TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::Uncertain },
    }
}

/// For a `Sequential` source: once Step 1 read bytes (`n > 0` within
/// `buf_cap`), `step` and `write_refused` never report `NoEffect` and never
/// silently report `Completed(n)` with fewer than `read` bytes; any
/// `PartialLoss` accounts for `transferred + lost == read`, and every
/// re-queued `StartWrite` strictly increases `written` toward `read`.
#[kani::proof]
fn sequential_loss_is_never_no_effect() {
    let buf_cap: u32 = kani::any();
    let canceling: bool = kani::any();
    let event = any_driver_outcome();

    // Reading stage:
    if let TerminalOutcome::Completed(raw_read) = event {
        if raw_read > 0 && buf_cap > 0 {
            match step(BounceSource::Sequential, BounceStage::Reading, canceling, buf_cap, event) {
                BounceAction::StartWrite { read, written } => {
                    assert_eq!(written, 0);
                    assert!(read > 0 && read <= buf_cap);
                }
                BounceAction::Finish(out) => {
                    assert!(!matches!(
                        out,
                        TerminalOutcome::Canceled(CancelEffect::NoEffect)
                            | TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
                            | TerminalOutcome::Completed(_)
                    ));
                    assert_eq!(out.transferred(), 0);
                    assert!(out.lost() > 0 && out.lost() <= buf_cap);
                }
            }
        }
    }

    // Writing stage:
    let read: u32 = kani::any_where(|&r| r > 0 && r <= buf_cap);
    let written: u32 = kani::any_where(|&w| w < read);
    let action = step(
        BounceSource::Sequential,
        BounceStage::Writing { read, written },
        canceling,
        buf_cap,
        event,
    );
    match action {
        BounceAction::StartWrite { read: next_r, written: next_w } => {
            assert_eq!(next_r, read);
            assert!(next_w > written && next_w < read);
        }
        BounceAction::Finish(out) => {
            assert!(!matches!(
                out,
                TerminalOutcome::Canceled(CancelEffect::NoEffect)
                    | TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
            ));
            match out {
                TerminalOutcome::Completed(done) => assert_eq!(done, read),
                TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred, lost })
                | TerminalOutcome::Failed {
                    effect: FailureEffect::PartialLoss { transferred, lost },
                    ..
                } => {
                    assert_eq!(transferred.checked_add(lost.get()), Some(read));
                }
                TerminalOutcome::Canceled(CancelEffect::Partial(done))
                | TerminalOutcome::Failed { effect: FailureEffect::Partial(done), .. } => {
                    assert_eq!(done.get(), read);
                }
                TerminalOutcome::Canceled(CancelEffect::Uncertain)
                | TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. } => {}
                TerminalOutcome::Canceled(CancelEffect::NoEffect | CancelEffect::Committed)
                | TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. } => {
                    unreachable!();
                }
            }
        }
    }

    let refused = write_refused(BounceSource::Sequential, read, written, any_error());
    assert_eq!(refused.transferred(), written);
    assert_eq!(refused.lost(), read.saturating_sub(written));
    assert!(refused.lost() > 0);
}

/// For a `Seekable` source: bytes never leave a sequential stream, so
/// neither `step` nor `write_refused` ever emits `PartialLoss`; Step 2
/// finishes in a single attempt; and reported transferred bytes never exceed
/// `read`.
#[kani::proof]
fn seekable_source_never_reports_loss() {
    let buf_cap: u32 = kani::any();
    let canceling: bool = kani::any();
    let event = any_driver_outcome();

    let action_r = step(BounceSource::Seekable, BounceStage::Reading, canceling, buf_cap, event);
    if let BounceAction::Finish(out) = action_r {
        assert_eq!(out.lost(), 0);
        assert!(!matches!(
            out,
            TerminalOutcome::Canceled(CancelEffect::PartialLoss { .. })
                | TerminalOutcome::Failed { effect: FailureEffect::PartialLoss { .. }, .. }
        ));
    }

    let read: u32 = kani::any_where(|&r| r > 0 && r <= buf_cap);
    let written: u32 = kani::any_where(|&w| w < read);
    let action_w = step(
        BounceSource::Seekable,
        BounceStage::Writing { read, written },
        canceling,
        buf_cap,
        event,
    );
    let BounceAction::Finish(out_w) = action_w else {
        panic!("seekable Step 2 always finishes in one step");
    };
    assert_eq!(out_w.lost(), 0);
    assert!(out_w.transferred() <= read);

    let refused = write_refused(BounceSource::Seekable, read, written, any_error());
    assert_eq!(refused.lost(), 0);
    assert_eq!(refused.transferred(), written);
}
