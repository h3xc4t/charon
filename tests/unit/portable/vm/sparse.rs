use super::*;

fn cookie(generation: u16) -> CompletionCookie {
    CompletionCookie::new_with_raw_value(u64::from(generation) << 48)
}

/// The host and device can each write the whole granule. Each read
/// observes initialized data only after the appropriate handoff.
#[test]
fn sparse_visibility_requires_separate_flush_and_invalidate() -> Result<(), ErrorKind> {
    use Operation::*;
    let mut table = [Granule::Stable(Stable::Unbound)];
    for (op, expected) in [
        (Bind, Some(Stable::Uninitialized)),
        (HostRead, None),
        (DeviceRead, None),
        (HostWriteAll, Some(Stable::HostDirty)),
        (DeviceRead, None),
        (Flush, Some(Stable::Visible)),
        (DeviceRead, Some(Stable::Visible)),
        (DeviceWriteAll, Some(Stable::DeviceDirty)),
        (HostRead, None),
        (Unbind, None),
        (Invalidate, Some(Stable::Visible)),
        (HostRead, Some(Stable::Visible)),
        (Unbind, Some(Stable::Unbound)),
    ] {
        let before = table;
        let admitted = Transaction::begin(&mut table, 0, NonZeroU32::MIN, op, true, cookie(1));
        if let Some(expected) = expected {
            admitted?.finish(&mut table, cookie(1), Ended::Done)?;
            assert_eq!(table, [Granule::Stable(expected)]);
        } else {
            assert_eq!(admitted.err(), Some(ErrorKind::InvalidInput));
            assert_eq!(table, before);
        }
    }
    Ok(())
}

#[test]
fn sparse_ranges_reject_overlap_and_stale_completions_intact() -> Result<(), ErrorKind> {
    let two = NonZeroU32::MIN.saturating_add(1);
    let mut table = [Granule::Stable(Stable::Unbound); 3];
    let token = Transaction::begin(&mut table, 1, two, Operation::Bind, true, cookie(2))?;
    let pending = table;
    assert_eq!(
        Transaction::begin(&mut table, 0, two, Operation::Bind, true, cookie(3)).err(),
        Some(ErrorKind::Busy),
    );
    assert_eq!(
        Transaction::begin(&mut table, u32::MAX, two, Operation::Bind, true, cookie(3)).err(),
        Some(ErrorKind::InvalidInput),
    );
    assert_eq!(token.finish(&mut table, cookie(1), Ended::Done), Err(ErrorKind::BadDescriptor));
    let stale = Transaction { first: 1, count: two, cookie: cookie(1) };
    assert_eq!(stale.finish(&mut table, cookie(1), Ended::Done), Err(ErrorKind::BadDescriptor));
    assert_eq!(table, pending);
    token.finish(&mut table, cookie(2), Ended::Undone)?;
    assert_eq!(token.finish(&mut table, cookie(2), Ended::Done), Err(ErrorKind::BadDescriptor));
    assert_eq!(table, [Granule::Stable(Stable::Unbound); 3]);

    let token = Transaction::begin(&mut table, 1, two, Operation::Bind, true, cookie(3))?;
    token.finish(&mut table, cookie(3), Ended::Unknown)?;
    assert_eq!(table, [Granule::Stable(Stable::Unbound), Granule::Poisoned, Granule::Poisoned]);
    assert_eq!(
        Transaction::begin(&mut table, 1, two, Operation::Unbind, true, cookie(4)).err(),
        Some(ErrorKind::InvalidInput),
    );
    Ok(())
}

#[test]
fn sparse_ranges_check_table_edges_and_spans_intact() -> Result<(), ErrorKind> {
    let two = NonZeroU32::MIN.saturating_add(1);
    let mut table = [Granule::Stable(Stable::Unbound); 3];
    let token =
        Transaction::begin(&mut table, 2, NonZeroU32::MIN, Operation::Bind, true, cookie(1))?;
    let pending = table;
    for (first, count) in [(2, two), (3, NonZeroU32::MIN), (u32::MAX, NonZeroU32::MAX)] {
        assert_eq!(
            Transaction::begin(&mut table, first, count, Operation::Bind, true, cookie(2)).err(),
            Some(ErrorKind::InvalidInput),
        );
        assert_eq!(table, pending);
    }
    // A matching cookie over a span the operation does not own commits nothing.
    let wider = Transaction { first: 1, count: two, cookie: cookie(1) };
    assert_eq!(wider.finish(&mut table, cookie(1), Ended::Done), Err(ErrorKind::BadDescriptor));
    assert_eq!(table, pending);
    token.finish(&mut table, cookie(1), Ended::Done)?;
    assert_eq!(table[2], Granule::Stable(Stable::Uninitialized));
    Ok(())
}

/// Cancellation commits, restores or poisons the span according to the
/// effect the backend reports.
#[test]
fn sparse_cancellation_follows_the_reported_effect() -> Result<(), ErrorKind> {
    use crate::op::{CancelEffect, TerminalOutcome};
    for (effect, expected) in [
        (CancelEffect::NoEffect, Granule::Stable(Stable::Unbound)),
        (CancelEffect::Committed, Granule::Stable(Stable::Uninitialized)),
        (CancelEffect::Uncertain, Granule::Poisoned),
    ] {
        let mut table = [Granule::Stable(Stable::Unbound)];
        let token =
            Transaction::begin(&mut table, 0, NonZeroU32::MIN, Operation::Bind, true, cookie(1))?;
        token.finish(&mut table, cookie(1), Ended::from(TerminalOutcome::Canceled(effect)))?;
        assert_eq!(table, [expected]);
    }
    Ok(())
}
