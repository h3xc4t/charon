use super::*;

/// Keys from a small set, so the solver meets collisions.
fn any_key() -> SocketKey {
    let inode: u64 = kani::any();
    kani::assume(inode < 3);
    SocketKey { device: 0, inode }
}

/// Any table of up to two distinct keys, with room for a third so
/// that no step reallocates (which the solver cannot afford).
fn any_shared() -> Shared {
    let mut shared = Shared { entries: Vec::with_capacity(3) };
    for _ in 0..2 {
        let key = any_key();
        let count: NonZeroU32 = kani::any();
        if kani::any() && !shared.listed(key) {
            shared.entries.push((key, count));
        }
    }
    shared
}

/// `join` adds one to `key`'s count and nothing else; `leave` takes
/// one away, reports `Last` exactly when it reached zero, and leaves
/// every other key alone.
#[kani::proof]
#[kani::unwind(4)]
fn join_and_leave_count() {
    let mut shared = any_shared();
    let key = any_key();
    let other = any_key();
    kani::assume(other != key);
    let (before, others_before) = (shared.count(key), shared.count(other));
    if kani::any() {
        match shared.join(key) {
            Some(()) => assert_eq!(shared.count(key), before + 1),
            None => assert_eq!(shared.count(key), before),
        }
    } else {
        let found = shared.leave(key);
        assert_eq!(found == Leave::Absent, before == 0);
        assert_eq!(found == Leave::Last, before == 1);
        assert_eq!(shared.count(key), before.saturating_sub(1));
    }
    assert_eq!(shared.count(other), others_before);
    assert_eq!(shared.listed(key), shared.count(key) > 0);
}

/// Preflight permits both increments exactly when every counter can
/// represent its new value. This includes no claims and aliasing.
#[kani::proof]
fn pair_claims_fit_exactly_if_neither_count_overflows() {
    let before_a: u32 = kani::any();
    let before_b: u32 = kani::any();
    let first: Option<bool> = kani::any();
    let second: Option<bool> = kani::any();
    let count = |choice: Option<bool>| choice.map(|a| if a { before_a } else { before_b });
    let extra_a = u64::from(first == Some(true)) + u64::from(second == Some(true));
    let extra_b = u64::from(first == Some(false)) + u64::from(second == Some(false));
    let limit = u64::from(u32::MAX);
    let fits = claims_fit([count(first), count(second)], first.is_some() && first == second);
    assert_eq!(
        fits,
        u64::from(before_a) + extra_a <= limit && u64::from(before_b) + extra_b <= limit
    );
}
