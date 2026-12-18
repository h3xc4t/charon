use core::num::NonZeroU32;

use arbitrary_int::u24;

use super::*;

const CANCELED: Error = Error::new(ErrorKind::Canceled);
const OTHER: Error = Error::new(ErrorKind::Other);
const SEVEN: NonZeroU32 = NonZeroU32::MIN.saturating_add(6);

fn event(result: Result<u32, Error>, moved: Moved) -> Event {
    let cookie = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(1), 0);
    Event { cookie, result, moved, ..Event::new(cookie, result) }
}

#[test]
fn success_ignores_moved() {
    let got =
        outcome(event(Ok(5), Moved::Unknown), FailureEffect::Uncertain, CancelEffect::NoEffect);
    assert_eq!(got, TerminalOutcome::Completed(5));
    assert_eq!(got.transferred(), 5);
}

#[test]
fn cancel_effects() {
    let cases = [
        (Moved::Nothing, CancelEffect::NoEffect),
        (Moved::Bytes(SEVEN), CancelEffect::Partial(SEVEN)),
        (Moved::Unknown, CancelEffect::Uncertain),
    ];
    for (moved, effect) in cases {
        // The kind's quiet-failure rule never applies to a cancel, and
        // a reported `Moved` overrides the kind's quiet-cancel rule.
        let got =
            outcome(event(Err(CANCELED), moved), FailureEffect::Uncertain, CancelEffect::NoEffect);
        assert_eq!(got, TerminalOutcome::Canceled(effect));
        assert_eq!(got.to_result(), Err(CANCELED));
    }
}

#[test]
fn failure_effects() {
    let failed = |moved, quiet| outcome(event(Err(OTHER), moved), quiet, CancelEffect::NoEffect);
    for quiet in [FailureEffect::NoEffect, FailureEffect::Uncertain] {
        let got = failed(Moved::Nothing, quiet);
        assert_eq!(got, TerminalOutcome::Failed { error: OTHER, effect: quiet });
        assert_eq!(got.transferred(), 0);
    }
    let partial = failed(Moved::Bytes(SEVEN), FailureEffect::Uncertain);
    let expected = TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::Partial(SEVEN) };
    assert_eq!(partial, expected);
    assert_eq!(partial.transferred(), 7);
    // A fault may come after the kernel consumed the input.
    let fault = Error::new(ErrorKind::BadAddress);
    let got =
        outcome(event(Err(fault), Moved::Nothing), FailureEffect::NoEffect, CancelEffect::NoEffect);
    assert_eq!(got, TerminalOutcome::Failed { error: fault, effect: FailureEffect::Uncertain });
    // A limit refuses before anything happens, whatever the kind.
    let limit = Error::new(ErrorKind::LimitReached);
    let got = outcome(
        event(Err(limit), Moved::Nothing),
        FailureEffect::Uncertain,
        CancelEffect::NoEffect,
    );
    assert_eq!(got, TerminalOutcome::Failed { error: limit, effect: FailureEffect::NoEffect });
    let unknown = failed(Moved::Unknown, FailureEffect::NoEffect);
    assert_eq!(unknown, TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::Uncertain });
}

#[test]
fn only_connect_cancels_uncertainly() {
    use crate::buf::Heap;
    assert_eq!(Held::<Heap, Running>::Connect(None).quiet_cancel(), CancelEffect::Uncertain);
    assert_eq!(
        Held::<Heap, Running>::Accept { setup: None }.quiet_cancel(),
        CancelEffect::NoEffect
    );
    let got = outcome(
        event(Err(CANCELED), Moved::Nothing),
        FailureEffect::NoEffect,
        Held::<Heap, Running>::Connect(None).quiet_cancel(),
    );
    assert_eq!(got, TerminalOutcome::Canceled(CancelEffect::Uncertain));
}

/// `madvise` may fail part-way, after `DontNeed` emptied some pages;
/// every other advice leaves the bytes, and a cancelled advice never
/// ran.
#[test]
fn only_dont_need_fails_uncertainly() {
    use crate::buf::{Heap, IoBuf};
    use crate::op::{Advice, SyscallOp};
    for advice in [
        Advice::WillNeed,
        Advice::DontNeed,
        Advice::Cold,
        Advice::PageOut,
        Advice::PopulateRead,
        Advice::PopulateWrite,
        Advice::HugePage,
        Advice::NoHugePage,
    ] {
        let buf = IoBuf::try_heap(8).expect("heap");
        let held = Held::<Heap, Running>::submit(SyscallOp::MemAdvise { buf, advice });
        let expected = if advice == Advice::DontNeed {
            FailureEffect::Uncertain
        } else {
            FailureEffect::NoEffect
        };
        assert_eq!(held.quiet_failure(), expected, "{advice:?}");
        assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect, "{advice:?}");
    }
}

/// Both changes may fail after part of their work (a commit's undo
/// can fail too); neither has started when a cancel stops it.
/// A map that failed says whether it left its granules unknown
/// (`Moved::Unknown`), so its quiet failure did nothing; an unmap
/// fails only when it could not reserve them again. Neither has
/// started when a cancel stops it.
#[test]
fn maps_fail_quietly_and_unmaps_uncertainly() {
    use crate::buf::Heap;
    use crate::vm::{VmId, VmRange};
    let region = VmId::new(0, 0);
    let range = VmRange { region, first: 0, count: NonZeroU32::MIN }.unbranded();
    let (map, unmap) = (Held::<Heap, Running>::MemMap(range), Held::MemUnmap(range));
    assert_eq!(map.quiet_failure(), FailureEffect::NoEffect);
    assert_eq!(unmap.quiet_failure(), FailureEffect::Uncertain);
    for held in [map, unmap] {
        assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect);
    }
}

/// A commit or decommit undoes what it did when it fails, and says
/// when it could not (`Moved::Unknown`).
#[test]
fn reservation_changes_fail_quietly() {
    use crate::buf::Heap;
    use crate::vm::{VmId, VmRange};
    let region = VmId::new(0, 0);
    let range = VmRange { region, first: 0, count: NonZeroU32::MIN }.unbranded();
    for held in [Held::<Heap, Running>::VmCommit(range), Held::VmDecommit(range)] {
        assert_eq!(held.quiet_failure(), FailureEffect::NoEffect);
        assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect);
    }
}

#[test]
fn only_fsync_fails_uncertainly() {
    use crate::buf::Heap;
    assert_eq!(Held::<Heap, Running>::FsSync.quiet_failure(), FailureEffect::Uncertain);
    assert_eq!(Held::<Heap, Running>::Timeout.quiet_failure(), FailureEffect::NoEffect);
}

#[test]
fn graph_nodes_report_outcomes_for_each_role() {
    let done = TerminalOutcome::Completed;
    let canceled = TerminalOutcome::Canceled(CancelEffect::NoEffect);
    let failed = TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::NoEffect };
    assert_eq!(Expect::Success.ending(done(0)), Ending::Succeeded);
    assert_eq!(Expect::Bytes(4).ending(done(4)), Ending::Succeeded);
    assert_eq!(Expect::Bytes(4).ending(done(5)), Ending::Succeeded);
    // Short.
    assert_eq!(Expect::Bytes(4).ending(done(3)), Ending::Failed);
    // An expiring timeout.
    assert_eq!(Expect::Never.ending(done(0)), Ending::Failed);
    for expect in [Expect::Success, Expect::Bytes(0), Expect::Never] {
        assert_eq!(expect.ending(canceled), Ending::Failed);
        assert_eq!(expect.ending(failed), Ending::Failed);
    }
}

#[test]
fn unstarted_nodes_have_no_effect() {
    let cookie = CompletionCookie::for_slot(SyscallOpKind::Write, u24::new(1), 0);
    assert_eq!(
        unstarted_outcome(Event::canceled(cookie)),
        TerminalOutcome::Canceled(CancelEffect::NoEffect)
    );
    // Refused when it was to start, even by an error that otherwise
    // leaves the effect uncertain.
    let fault = Error::new(ErrorKind::BadAddress);
    assert_eq!(
        unstarted_outcome(Event::new(cookie, Err(fault))),
        TerminalOutcome::Failed { error: fault, effect: FailureEffect::NoEffect }
    );
    let mut buf = IoBuf::try_heap(4).expect("heap");
    buf.fill_from(b"styx");
    let read = SyscallOp::Read {
        target: TargetDescriptor::Registered(ResourceId::new(0, 0)),
        buf,
        offset: None,
    };
    let Done::Read(buf) = unstarted(PlannedOp::Direct(GraphOp::Syscall(read))) else {
        panic!("a read");
    };
    assert!(buf.as_slice().is_empty(), "nothing read");
    let mut buf = IoBuf::try_heap(4).expect("heap");
    buf.fill_from(b"obol");
    let write = SyscallOp::Write {
        target: TargetDescriptor::Registered(ResourceId::new(0, 0)),
        buf,
        offset: None,
    };
    let Done::Write(buf) = unstarted(PlannedOp::Direct(GraphOp::Syscall(write))) else {
        panic!("a write");
    };
    assert_eq!(buf.as_slice(), b"obol", "handed back as given");
    let handoff = PlannedOp::Direct(GraphOp::<Heap>::ReadSeekable {
        file: Registered::new(ResourceId::new(0, 0)),
        offset: 0,
        len: 4,
    });
    core::assert_matches!(unstarted(handoff), Done::Handoff);
    let fused_cfr = PlannedOp::<Heap>::FusedCopyFileRange {
        from: Registered::new(ResourceId::new(0, 0)),
        from_offset: 0,
        to: Registered::new(ResourceId::new(1, 0)),
        to_offset: 0,
        len: 4,
        partner: cookie,
    };
    core::assert_matches!(unstarted(fused_cfr), Done::Handoff);
    let fused_splice = PlannedOp::<Heap>::FusedSplice {
        from: ResourceId::new(0, 0),
        from_offset: None,
        to: ResourceId::new(1, 0),
        to_offset: Some(0),
        len: 4,
        partner: cookie,
    };
    core::assert_matches!(unstarted(fused_splice), Done::Handoff);
}

#[cfg(feature = "crypto")]
#[test]
fn zeroize_uninit_buf_wipes_uninitialized_and_partial_buffers() {
    let mut uninit = IoBuf::try_heap(16).expect("uninit");
    let (ptr, cap, _) = uninit.raw_parts();
    // SAFETY: `uninit` is exclusively owned for `cap` bytes with 0 initialised.
    unsafe { zeroize_uninit_buf(ptr, cap, uninit.initialized_len()) };
    // SAFETY: `zeroize_uninit_buf` wrote zeroes across all `cap` bytes.
    unsafe { uninit.assume_init_to(cap) };
    assert_eq!(uninit.initialized_slice(), &[0_u8; 16]);

    let mut partial = IoBuf::try_heap(16).expect("partial");
    partial.fill_from(b"secret");
    let (ptr, cap, _) = partial.raw_parts();
    // SAFETY: `partial` is exclusively owned for `cap` bytes with 6 initialised.
    unsafe { zeroize_uninit_buf(ptr, cap, partial.initialized_len()) };
    // SAFETY: `zeroize_uninit_buf` wrote zeroes across all `cap` bytes.
    unsafe { partial.assume_init_to(cap) };
    assert_eq!(partial.initialized_slice(), &[0_u8; 16]);
}

#[test]
fn handoff_pool_allocates_uninitialized_buffers_fallibly() {
    let mut pool = HandoffPool::new(2, 64).expect("pool");
    assert_eq!(pool.total(), 2);
    assert_eq!(pool.available(), 2);
    assert_eq!(pool.buffer_size(), 64);
    let first = pool.take().expect("first");
    assert_eq!(first.capacity(), 64);
    assert_eq!(first.initially_initialized(), 0);
    pool.give_back(first);
    assert_eq!(pool.available(), 2);
}
