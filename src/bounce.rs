//! Pure state machine for two-step
//! [`Transfer`](crate::op::SyscallOp::Transfer) lowering through an
//! engine-owned bounce buffer.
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
#[path = "../tests/unit/portable/bounce.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/bounce.rs"]
mod proofs;
