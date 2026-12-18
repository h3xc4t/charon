use super::*;

#[kani::proof]
fn sparse_reads_require_current_initialized_bytes() {
    let before: Stable = kani::any();
    let host_visible: bool = kani::any();
    assert_eq!(
        before.after(Operation::HostRead, host_visible).is_some(),
        host_visible && matches!(before, Stable::Visible | Stable::HostDirty)
    );
    assert_eq!(
        before.after(Operation::DeviceRead, host_visible).is_some(),
        before == Stable::Visible
    );
    if !host_visible {
        assert!(before.after(Operation::HostWriteAll, false).is_none());
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn sparse_range_admission_and_completion_are_atomic() {
    let first: Stable = kani::any();
    let second: Stable = kani::any();
    let op: Operation = kani::any();
    let has_host = kani::any();
    let cookie = CompletionCookie::new_with_raw_value(u64::from(kani::any::<u16>()));
    let before = [Granule::Stable(first), Granule::Stable(second)];
    let two = NonZeroU32::MIN.saturating_add(1);
    let mut table = before;
    let accepted = Transaction::begin(&mut table, 0, two, op, has_host, cookie);
    let allowed = first.after(op, has_host).zip(second.after(op, has_host));
    assert_eq!(accepted.is_ok(), allowed.is_some());
    let (Ok(token), Some((a, b))) = (accepted, allowed) else {
        assert_eq!(table, before);
        return;
    };
    let pending = table;
    let stale = CompletionCookie::new_with_raw_value(cookie.raw_value() ^ (1 << 48));
    let old = Transaction { first: 0, count: two, cookie: stale };
    assert_eq!(old.finish(&mut table, stale, Ended::Done), Err(ErrorKind::BadDescriptor));
    assert_eq!(table, pending);
    let ended = match kani::any::<u8>() {
        0 => Ended::Done,
        1 => Ended::Undone,
        _ => Ended::Unknown,
    };
    assert_eq!(token.finish(&mut table, cookie, ended), Ok(()));
    assert_eq!(
        table,
        match ended {
            Ended::Done => [Granule::Stable(a), Granule::Stable(b)],
            Ended::Undone => before,
            Ended::Unknown => [Granule::Poisoned; 2],
        }
    );
}

#[kani::proof]
fn sparse_pending_and_poisoned_granules_refuse_every_operation() {
    let op: Operation = kani::any();
    let host_visible = kani::any();
    let cookie = CompletionCookie::new_with_raw_value(kani::any());
    let pending = Granule::Pending { before: kani::any(), after: kani::any(), cookie };
    assert_eq!(pending.admit(op, host_visible), Err(ErrorKind::Busy));
    assert_eq!(Granule::Poisoned.admit(op, host_visible), Err(ErrorKind::InvalidInput));
}

#[kani::proof]
#[kani::unwind(5)]
fn sparse_disjoint_spans_settle_independently() {
    let mut table = [
        Granule::Stable(Stable::Unbound),
        Granule::Stable(kani::any()),
        Granule::Stable(Stable::Unbound),
    ];
    let middle = table[1];
    let first = CompletionCookie::new_with_raw_value(kani::any());
    let second = CompletionCookie::new_with_raw_value(first.raw_value() ^ (1 << 48));
    let left = Transaction::begin(&mut table, 0, NonZeroU32::MIN, Operation::Bind, true, first)
        .expect("unbound left");
    let right = Transaction::begin(&mut table, 2, NonZeroU32::MIN, Operation::Bind, true, second)
        .expect("unbound right");
    let right_pending = table[2];
    let ended = match kani::any::<u8>() {
        0 => Ended::Done,
        1 => Ended::Undone,
        _ => Ended::Unknown,
    };
    assert_eq!(left.finish(&mut table, second, ended), Err(ErrorKind::BadDescriptor));
    assert_eq!(left.finish(&mut table, first, ended), Ok(()));
    assert_eq!(table[1], middle);
    assert_eq!(table[2], right_pending);
    let left_done = table[0];
    assert_eq!(right.finish(&mut table, second, ended), Ok(()));
    assert_eq!(table[0], left_done);
    assert_eq!(table[1], middle);
}
