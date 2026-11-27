use core::num::NonZeroU32;

use super::*;

const fn nz(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(v) => v,
        None => NonZeroU32::MIN,
    }
}

#[test]
fn reading_zero_or_failed_finishes_without_starting_write() {
    for source in [BounceSource::Seekable, BounceSource::Sequential] {
        assert_eq!(
            step(source, BounceStage::Reading, false, 64, TerminalOutcome::Completed(0)),
            BounceAction::Finish(TerminalOutcome::Completed(0))
        );
        let failed = TerminalOutcome::Failed {
            error: Error::new(ErrorKind::BrokenPipe),
            effect: FailureEffect::NoEffect,
        };
        assert_eq!(
            step(source, BounceStage::Reading, false, 64, failed),
            BounceAction::Finish(failed)
        );
        assert_eq!(
            step(
                source,
                BounceStage::Reading,
                true,
                64,
                TerminalOutcome::Canceled(CancelEffect::NoEffect),
            ),
            BounceAction::Finish(TerminalOutcome::Canceled(CancelEffect::NoEffect))
        );
    }
}

#[test]
fn reading_data_starts_write_or_records_cancel_loss() {
    assert_eq!(
        step(
            BounceSource::Seekable,
            BounceStage::Reading,
            false,
            16,
            TerminalOutcome::Completed(10)
        ),
        BounceAction::StartWrite { read: 10, written: 0 }
    );
    assert_eq!(
        step(
            BounceSource::Seekable,
            BounceStage::Reading,
            false,
            8,
            TerminalOutcome::Completed(12)
        ),
        BounceAction::StartWrite { read: 8, written: 0 }
    );
    // Cancel requested during Step 1, after read already returned bytes:
    // Seekable keeps its bytes in the file (`NoEffect`), Sequential lost them.
    assert_eq!(
        step(BounceSource::Seekable, BounceStage::Reading, true, 16, TerminalOutcome::Completed(5)),
        BounceAction::Finish(TerminalOutcome::Canceled(CancelEffect::NoEffect))
    );
    assert_eq!(
        step(
            BounceSource::Sequential,
            BounceStage::Reading,
            true,
            16,
            TerminalOutcome::Completed(5)
        ),
        BounceAction::Finish(TerminalOutcome::Canceled(CancelEffect::PartialLoss {
            transferred: 0,
            lost: nz(5),
        }))
    );
}

#[test]
fn writing_handles_full_short_cancel_and_failure_for_both_sources() {
    // Seekable source: short write returns Completed(written); no loss.
    assert_eq!(
        step(
            BounceSource::Seekable,
            BounceStage::Writing { read: 10, written: 0 },
            false,
            16,
            TerminalOutcome::Completed(4),
        ),
        BounceAction::Finish(TerminalOutcome::Completed(4))
    );
    // Sequential source: partial completion continues writing remaining slice.
    assert_eq!(
        step(
            BounceSource::Sequential,
            BounceStage::Writing { read: 10, written: 0 },
            false,
            16,
            TerminalOutcome::Completed(4),
        ),
        BounceAction::StartWrite { read: 10, written: 4 }
    );
    // Second chunk finishes all 10 bytes.
    assert_eq!(
        step(
            BounceSource::Sequential,
            BounceStage::Writing { read: 10, written: 4 },
            false,
            16,
            TerminalOutcome::Completed(6),
        ),
        BounceAction::Finish(TerminalOutcome::Completed(10))
    );
    // Zero-progress write on Sequential fails with PartialLoss (never loops).
    assert_eq!(
        step(
            BounceSource::Sequential,
            BounceStage::Writing { read: 10, written: 4 },
            false,
            16,
            TerminalOutcome::Completed(0),
        ),
        BounceAction::Finish(TerminalOutcome::Failed {
            error: Error::new(ErrorKind::Other),
            effect: FailureEffect::PartialLoss { transferred: 4, lost: nz(6) },
        })
    );
    // Sequential write failure after 0 bytes written still marks `lost: 10`.
    let broken = Error::new(ErrorKind::BrokenPipe);
    assert_eq!(
        step(
            BounceSource::Sequential,
            BounceStage::Writing { read: 10, written: 4 },
            false,
            16,
            TerminalOutcome::Failed { error: broken, effect: FailureEffect::NoEffect },
        ),
        BounceAction::Finish(TerminalOutcome::Failed {
            error: broken,
            effect: FailureEffect::PartialLoss { transferred: 4, lost: nz(6) },
        })
    );
    // Seekable write failure after prior bytes written reports Partial(4), no loss.
    assert_eq!(
        step(
            BounceSource::Seekable,
            BounceStage::Writing { read: 10, written: 4 },
            false,
            16,
            TerminalOutcome::Failed { error: broken, effect: FailureEffect::NoEffect },
        ),
        BounceAction::Finish(TerminalOutcome::Failed {
            error: broken,
            effect: FailureEffect::Partial(nz(4)),
        })
    );
    // Refusal starting Step 2:
    assert_eq!(
        write_refused(BounceSource::Sequential, 8, 3, broken),
        TerminalOutcome::Failed {
            error: broken,
            effect: FailureEffect::PartialLoss { transferred: 3, lost: nz(5) },
        }
    );
    assert_eq!(
        write_refused(BounceSource::Seekable, 8, 0, broken),
        TerminalOutcome::Failed { error: broken, effect: FailureEffect::NoEffect }
    );
}
