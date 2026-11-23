//! Pure state machine for two-step
//! [`Transfer`](crate::op::SyscallOp::Transfer) lowering through an
//! engine-owned bounce buffer (decision 39).
//!
//! When a descriptor-to-descriptor transfer has no single kernel operation
//! (file ↔ socket, socket ↔ socket, device ends, or file/pipe/socket cells
//! without `splice` or `copy_file_range`), the engine runs Step 1 (read or
//! receive into a preallocated bounce buffer) and, once Step 1 yields bytes,
//! issues Step 2 (write or send from that buffer until drained or stopped).
//!
//! If the source is [`BounceSource::Sequential`] and Step 2 fails, is
//! cancelled, or stops short after Step 1 consumed bytes from the stream,
//! [`step`] and [`write_refused`] never downgrade the outcome to `NoEffect`:
//! lost bytes are reported via `CancelEffect::PartialLoss` or
//! `FailureEffect::PartialLoss`.

use core::num::NonZeroU32;

use crate::error::{Error, ErrorKind};
use crate::op::{CancelEffect, FailureEffect, TerminalOutcome};

/// Whether bytes read in Step 1 stay addressable if Step 2 stops short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum BounceSource {
    /// A seekable descriptor (`Regular file` or block device): bytes not
    /// written in Step 2 remain intact at their file offset.
    Seekable,
    /// A sequential descriptor (socket, pipe or character device): Step 1
    /// consumed the bytes from the stream, so any byte not written in Step 2
    /// is lost.
    Sequential,
}

/// Phase of a two-step bounce transfer inside its engine slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum BounceStage {
    /// Step 1: reading from the source into the bounce buffer.
    Reading,
    /// Step 2: writing `[written..read]` from the bounce buffer to the
    /// destination.
    Writing {
        /// Total bytes produced by Step 1 (`<= buf_cap`).
        read: u32,
        /// Bytes already written to the destination (`< read`).
        written: u32,
    },
}

/// What the engine does next after a bounce step's terminal event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum BounceAction {
    /// Start (or continue) Step 2 writing `[written..read]` to the
    /// destination.
    StartWrite {
        /// Total bytes captured by Step 1.
        read: u32,
        /// Byte offset inside the bounce buffer where the next write starts.
        written: u32,
    },
    /// Finish the transfer operation and emit this terminal outcome.
    Finish(TerminalOutcome),
}

const fn min_u32(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

const fn cancel_moved(effect: CancelEffect) -> u32 {
    match effect {
        CancelEffect::Partial(bytes) => bytes.get(),
        CancelEffect::PartialLoss { transferred, .. } => transferred,
        CancelEffect::NoEffect | CancelEffect::Committed | CancelEffect::Uncertain => 0,
    }
}

const fn failure_moved(effect: FailureEffect) -> u32 {
    match effect {
        FailureEffect::Partial(bytes) => bytes.get(),
        FailureEffect::PartialLoss { transferred, .. } => transferred,
        FailureEffect::NoEffect | FailureEffect::Uncertain => 0,
    }
}

/// Advances a two-step bounce transfer by one completed kernel/driver step.
#[must_use]
pub(crate) const fn step(
    source: BounceSource,
    stage: BounceStage,
    canceling: bool,
    buf_cap: u32,
    event: TerminalOutcome,
) -> BounceAction {
    match stage {
        BounceStage::Reading => step_reading(source, canceling, buf_cap, event),
        BounceStage::Writing { read, written } => {
            step_writing(source, read, written, canceling, event)
        }
    }
}

const fn step_reading(
    source: BounceSource,
    canceling: bool,
    buf_cap: u32,
    event: TerminalOutcome,
) -> BounceAction {
    let raw_read = match event {
        TerminalOutcome::Completed(n) => n,
        TerminalOutcome::Canceled(_) | TerminalOutcome::Failed { .. } => {
            return BounceAction::Finish(event);
        }
    };
    let read = min_u32(raw_read, buf_cap);
    let Some(lost) = NonZeroU32::new(read) else {
        return BounceAction::Finish(TerminalOutcome::Completed(0));
    };
    if canceling {
        return BounceAction::Finish(match source {
            BounceSource::Seekable => TerminalOutcome::Canceled(CancelEffect::NoEffect),
            BounceSource::Sequential => {
                TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred: 0, lost })
            }
        });
    }
    BounceAction::StartWrite { read, written: 0 }
}

const fn step_writing(
    source: BounceSource,
    read: u32,
    written: u32,
    canceling: bool,
    event: TerminalOutcome,
) -> BounceAction {
    let remaining = read.saturating_sub(written);
    if remaining == 0 {
        return BounceAction::Finish(TerminalOutcome::Completed(written));
    }
    match event {
        TerminalOutcome::Completed(raw_n) => {
            writing_completed(source, read, written, remaining, canceling, raw_n)
        }
        TerminalOutcome::Canceled(effect) => {
            BounceAction::Finish(writing_canceled(source, read, written, remaining, effect))
        }
        TerminalOutcome::Failed { error, effect } => {
            BounceAction::Finish(writing_failed(source, read, written, remaining, error, effect))
        }
    }
}

const fn writing_completed(
    source: BounceSource,
    read: u32,
    written: u32,
    remaining: u32,
    canceling: bool,
    raw_n: u32,
) -> BounceAction {
    let n = min_u32(raw_n, remaining);
    let new_written = written.saturating_add(n);
    if new_written >= read {
        return BounceAction::Finish(TerminalOutcome::Completed(read));
    }
    let Some(lost) = NonZeroU32::new(read.saturating_sub(new_written)) else {
        return BounceAction::Finish(TerminalOutcome::Completed(new_written));
    };
    match source {
        BounceSource::Seekable => BounceAction::Finish(TerminalOutcome::Completed(new_written)),
        BounceSource::Sequential if canceling => {
            BounceAction::Finish(TerminalOutcome::Canceled(CancelEffect::PartialLoss {
                transferred: new_written,
                lost,
            }))
        }
        // A zero-progress completion must fail immediately instead of looping.
        BounceSource::Sequential if n == 0 => BounceAction::Finish(TerminalOutcome::Failed {
            error: Error::new(ErrorKind::Other),
            effect: FailureEffect::PartialLoss { transferred: new_written, lost },
        }),
        BounceSource::Sequential => BounceAction::StartWrite { read, written: new_written },
    }
}

const fn writing_canceled(
    source: BounceSource,
    read: u32,
    written: u32,
    remaining: u32,
    effect: CancelEffect,
) -> TerminalOutcome {
    let moved = min_u32(cancel_moved(effect), remaining);
    let new_written = written.saturating_add(moved);
    match source {
        BounceSource::Seekable => match NonZeroU32::new(new_written) {
            Some(partial) => TerminalOutcome::Canceled(CancelEffect::Partial(partial)),
            None => TerminalOutcome::Canceled(effect),
        },
        BounceSource::Sequential => {
            if matches!(effect, CancelEffect::Uncertain) {
                return TerminalOutcome::Canceled(CancelEffect::Uncertain);
            }
            if new_written >= read {
                return match NonZeroU32::new(read) {
                    Some(partial) => TerminalOutcome::Canceled(CancelEffect::Partial(partial)),
                    None => TerminalOutcome::Canceled(effect),
                };
            }
            match NonZeroU32::new(read.saturating_sub(new_written)) {
                Some(lost) => TerminalOutcome::Canceled(CancelEffect::PartialLoss {
                    transferred: new_written,
                    lost,
                }),
                None => TerminalOutcome::Canceled(effect),
            }
        }
    }
}

const fn writing_failed(
    source: BounceSource,
    read: u32,
    written: u32,
    remaining: u32,
    error: Error,
    effect: FailureEffect,
) -> TerminalOutcome {
    let moved = min_u32(failure_moved(effect), remaining);
    let new_written = written.saturating_add(moved);
    match source {
        BounceSource::Seekable => {
            let final_effect = match NonZeroU32::new(new_written) {
                Some(partial) => FailureEffect::Partial(partial),
                None => effect,
            };
            TerminalOutcome::Failed { error, effect: final_effect }
        }
        BounceSource::Sequential => {
            if matches!(effect, FailureEffect::Uncertain) {
                return TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
            }
            if new_written >= read {
                let final_effect = match NonZeroU32::new(read) {
                    Some(partial) => FailureEffect::Partial(partial),
                    None => effect,
                };
                return TerminalOutcome::Failed { error, effect: final_effect };
            }
            let final_effect = match NonZeroU32::new(read.saturating_sub(new_written)) {
                Some(lost) => FailureEffect::PartialLoss { transferred: new_written, lost },
                None => effect,
            };
            TerminalOutcome::Failed { error, effect: final_effect }
        }
    }
}

/// Terminal outcome when starting (or continuing) Step 2 is refused by all
/// candidate backends or rejected before a driver accepts it.
#[must_use]
pub(crate) const fn write_refused(
    source: BounceSource,
    read: u32,
    written: u32,
    error: Error,
) -> TerminalOutcome {
    let lost = read.saturating_sub(written);
    let effect = match source {
        BounceSource::Seekable => match NonZeroU32::new(written) {
            Some(partial) => FailureEffect::Partial(partial),
            None => FailureEffect::NoEffect,
        },
        BounceSource::Sequential => match NonZeroU32::new(lost) {
            Some(lost) => FailureEffect::PartialLoss { transferred: written, lost },
            None => match NonZeroU32::new(written) {
                Some(partial) => FailureEffect::Partial(partial),
                None => FailureEffect::NoEffect,
            },
        },
    };
    TerminalOutcome::Failed { error, effect }
}

#[cfg(test)]
mod tests {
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
            step(
                BounceSource::Seekable,
                BounceStage::Reading,
                true,
                16,
                TerminalOutcome::Completed(5)
            ),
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
}

#[cfg(kani)]
mod proofs {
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
            6 => TerminalOutcome::Failed {
                error: any_error(),
                effect: FailureEffect::Partial(nonzero),
            },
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
                match step(
                    BounceSource::Sequential,
                    BounceStage::Reading,
                    canceling,
                    buf_cap,
                    event,
                ) {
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

        let action_r =
            step(BounceSource::Seekable, BounceStage::Reading, canceling, buf_cap, event);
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
}
