//! Placeholder reservations: commits, decommits, file views and unmaps
//! split and coalesce placeholders without touching other granules, and
//! every refused or failed change leaves its granules reserved.

use core::num::NonZeroU32;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::windows::io::AsHandle as _;

use super::*;
use crate::slab::GranuleOrder;
use crate::state::ReadOnly;
use crate::vm::{Reservation, VmId, VmRange, VmSlice, Vouch};

const GRANULE: u64 = 1 << 16;

const fn range(region: VmId<'_>, first: u32, count: u32) -> VmRange<'_> {
    VmRange { region, first, count: NonZeroU32::new(count).expect("granules") }
}

/// A file of four granules: each starts with its index as a word.
fn file() -> (File, PathBuf) {
    let (mut file, path) = scratch_file_and_path("placeholder", 0);
    file.set_len(4 * GRANULE).expect("length");
    for (offset, word) in
        [(0, b"zero"), (GRANULE, b"one_"), (2 * GRANULE, b"two_"), (3 * GRANULE, b"thre")]
    {
        file.seek(SeekFrom::Start(offset)).expect("seek");
        file.write_all(word).expect("seed");
    }
    (file, path)
}

const fn vouch() -> Vouch {
    // SAFETY: nothing else maps or truncates the scratch file while a
    // view lives; it is deleted only after the reservation is dropped.
    unsafe { Vouch::new() }
}

fn first_word(reservation: &Reservation, index: u32) -> [u8; 4] {
    let mut buf = IoBuf::new(reservation.take(index).expect("backed granule"));
    buf.set_len(4);
    let mut word = [0; 4];
    word.copy_from_slice(buf.as_slice());
    word
}

/// Submits `op` and returns how it ended.
macro_rules! run {
    ($engine:expr, $op:expr) => {{
        let _ticket = $engine.submit($op).expect("accepted");
        only($engine).outcome
    }};
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one walk over the placeholders: each step builds on the last"
)]
fn windows_placeholder_reservations_split_commit_and_map() {
    let order = GranuleOrder::new(16).expect("order");
    for backends in ALL {
        let reservation = Reservation::new(order, 6).expect("reserve");
        let (file, path) = file();
        let read_only = File::open(&path).expect("read-only handle");
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            assert!(engine.supports(SyscallOpKind::MemMap));
            assert!(engine.supports(SyscallOpKind::MemUnmap));
            let id = engine.register_reservation(&reservation).expect("register");

            // A commit in the middle of the one placeholder splits it.
            assert_eq!(
                run!(engine, SyscallOp::VmCommit { range: range(id, 0, 1) }),
                TerminalOutcome::Completed(0)
            );
            let mut kept = IoBuf::new(reservation.take(0).expect("committed"));
            kept.fill_from(b"keep");
            drop(kept);

            // A view of two granules replaces their coalesced placeholder.
            let map = SyscallOp::MemMap {
                target: file.as_handle().into(),
                offset: 0,
                range: range(id, 2, 2),
                vouch: Some(vouch()),
            };
            assert_eq!(run!(engine, map), TerminalOutcome::Completed(0));
            assert_eq!(&first_word(&reservation, 2), b"zero");
            assert_eq!(&first_word(&reservation, 3), b"one_");
            let mut through = IoBuf::new(reservation.take(2).expect("mapped"));
            through.set_len(4);
            through.as_mut_slice().copy_from_slice(b"ZERO");
            drop(through);

            // Half a view is not taken out: nothing moves.
            let outcome = run!(engine, SyscallOp::MemUnmap { range: range(id, 2, 1) });
            core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { ref error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::InvalidInput
            );
            assert_eq!(&first_word(&reservation, 2), b"ZERO");

            assert_eq!(
                run!(engine, SyscallOp::MemUnmap { range: range(id, 2, 2) }),
                TerminalOutcome::Completed(0)
            );
            assert!(reservation.take(2).is_none());
            let mut word = [0; 4];
            (&file).seek(SeekFrom::Start(0)).expect("seek");
            (&file).read_exact(&mut word).expect("read file");
            assert_eq!(&word, b"ZERO");

            // The restored placeholders commit again, across the old
            // view's edge, zeroed.
            assert_eq!(
                run!(engine, SyscallOp::VmCommit { range: range(id, 1, 3) }),
                TerminalOutcome::Completed(0)
            );
            assert_eq!(first_word(&reservation, 2), [0; 4]);
            assert_eq!(&first_word(&reservation, 0), b"keep");

            // A decommit gives the placeholder back, so a view fits there.
            assert_eq!(
                run!(engine, SyscallOp::VmDecommit { range: range(id, 0, 2) }),
                TerminalOutcome::Completed(0)
            );
            let map = SyscallOp::MemMap {
                target: file.as_handle().into(),
                offset: GRANULE,
                range: range(id, 0, 1),
                vouch: Some(vouch()),
            };
            assert_eq!(run!(engine, map), TerminalOutcome::Completed(0));
            assert_eq!(&first_word(&reservation, 0), b"one_");
            assert_eq!(first_word(&reservation, 2), [0; 4]);

            // A file without write access fails with no effect: the
            // granule stays a placeholder that commits.
            let map = SyscallOp::MemMap {
                target: read_only.as_handle().into(),
                offset: 0,
                range: range(id, 1, 1),
                vouch: Some(vouch()),
            };
            core::assert_matches!(
                run!(engine, map),
                TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
            );
            assert_eq!(
                run!(engine, SyscallOp::VmCommit { range: range(id, 1, 1) }),
                TerminalOutcome::Completed(0)
            );

            // Refused before any change: no word for a CPU view, or a file
            // too short for the view.
            let unvouched = SyscallOp::MemMap {
                target: file.as_handle().into(),
                offset: 0,
                range: range(id, 4, 1),
                vouch: None,
            };
            let refused = engine.submit(unvouched).expect_err("no word");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            let past = SyscallOp::MemMap {
                target: file.as_handle().into(),
                offset: 4 * GRANULE,
                range: range(id, 4, 1),
                vouch: Some(vouch()),
            };
            let refused = engine.submit(past).expect_err("past the end");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(
                run!(engine, SyscallOp::VmCommit { range: range(id, 4, 2) }),
                TerminalOutcome::Completed(0)
            );
        })
        .expect("engine");
        // Dropping the reservation releases every view, allocation and
        // placeholder; the file's last view is gone, so it can be resized.
        drop(reservation);
        file.set_len(GRANULE).expect("no view left");
    }
}

/// A read-only reservation needs a sealed file, which Windows lacks.
#[test]
fn windows_placeholder_reservations_refuse_read_only_views() {
    let order = GranuleOrder::new(16).expect("order");
    let reservation = Reservation::<ReadOnly>::with_access(order, 1).expect("reserve");
    let (file, _) = file();
    Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &config(POOL), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        for vouch in [None, Some(vouch())] {
            let op = SyscallOp::MemMap {
                target: file.as_handle().into(),
                offset: 0,
                range: range(id, 0, 1),
                vouch,
            };
            assert_eq!(
                engine.submit(op).expect_err("sealed only").error.kind(),
                ErrorKind::Unsupported
            );
        }
    })
    .expect("engine");
}
