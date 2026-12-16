use super::*;

/// Granule tables the release proof explores: up to this many
/// granules, enough for a run on each side of a poisoned one.
const TABLE: usize = 4;

fn any_granule() -> Granule {
    let backing = if kani::any() { Backing::Anonymous } else { Backing::File };
    match kani::any::<u8>() {
        0 => Granule::Reserved,
        1 => Granule::Changing,
        2 => Granule::Backed(backing),
        3 => Granule::Taken(backing),
        _ => Granule::Poisoned,
    }
}

fn any_change() -> Change {
    match kani::any::<u8>() {
        0 => Change::Commit,
        1 => Change::Decommit,
        2 => Change::Map,
        _ => Change::Unmap,
    }
}

#[cfg(kqueue)]
#[kani::proof]
#[kani::unwind(3)]
fn uncertain_fixed_decommit_cannot_release_or_reuse_granules() {
    let granule = settle(Change::Decommit, Ended::Unknown);
    assert_eq!(granule, Granule::Poisoned);
    assert!(refusal(any_change(), granule).is_some());
    let table = [granule];
    assert!(releasable(&table).is_some_and(|mut runs| runs.next().is_none()));
}

fn any_backs() -> Backs {
    match kani::any::<u8>() {
        0 => Backs::Anonymous,
        1 => Backs::AnyFile,
        _ => Backs::SealedFile,
    }
}

fn any_assurance() -> Assurance {
    if kani::any() { Assurance::Checked } else { Assurance::Vouched }
}

/// For every access rule, word, starting granule, change and ending:
/// a change the rule admits, starting where it may start, leaves a
/// granule backed only by what the rule allows. Anonymous memory
/// never lies in a sealed file's reservation, and a file comes to lie
/// in an anonymous one only by a map on the caller's word, or by an
/// unmap that did nothing to a file already there: by induction over
/// changes, every file in an anonymous reservation was mapped on a
/// word.
#[kani::proof]
fn granules_are_backed_only_as_their_access_allows() {
    let (backs, assurance, start) = (any_backs(), any_assurance(), any_granule());
    let (change, ended) = (any_change(), any_ended());
    kani::assume(admits(backs, change, assurance));
    kani::assume(refusal(change, start).is_none());
    match settle(change, ended) {
        Granule::Backed(Backing::Anonymous) => assert!(backs != Backs::SealedFile),
        Granule::Backed(Backing::File) => assert!(
            backs != Backs::Anonymous
                || (change == Change::Map && assurance == Assurance::Vouched)
                || start == Granule::Backed(Backing::File)
        ),
        Granule::Reserved | Granule::Changing | Granule::Taken(_) | Granule::Poisoned => {}
    }
}

fn any_ended() -> Ended {
    match kani::any::<u8>() {
        0 => Ended::Done,
        1 => Ended::Undone,
        _ => Ended::Unknown,
    }
}

/// The change that undoes `change`.
const fn inverse(change: Change) -> Change {
    match change {
        Change::Commit => Change::Decommit,
        Change::Decommit => Change::Commit,
        Change::Map => Change::Unmap,
        Change::Unmap => Change::Map,
    }
}

/// For every change, granule state and ending: a change starts only
/// from its own state, and is busy exactly on a changing or taken
/// granule; nothing starts on a poisoned one; an ending never leaves
/// a granule changing or taken; an undone change leaves it where the
/// change starts again, a done one where its inverse starts.
#[kani::proof]
fn granules_change_only_as_allowed() {
    let (change, state, ended) = (any_change(), any_granule(), any_ended());
    let refused = refusal(change, state);
    let busy = matches!(state, Granule::Changing | Granule::Taken(_));
    assert_eq!(refused == Some(ErrorKind::Busy), busy);
    if state == Granule::Poisoned {
        assert!(refused.is_some());
    }
    let after = settle(change, ended);
    assert!(!matches!(after, Granule::Changing | Granule::Taken(_)));
    assert_eq!(refusal(change, settle(change, Ended::Undone)), None);
    assert_eq!(refusal(inverse(change), settle(change, Ended::Done)), None);
    if refusal(change, state).is_none() {
        assert_eq!(settle(change, Ended::Undone), state);
    }
    // Only a replacement can poison. File backing comes from a map
    // or an unmap that made no changes.
    let file = Granule::Backed(Backing::File);
    let maps = matches!(change, Change::Map | Change::Unmap);
    let replaces = maps || (cfg!(kqueue) && matches!(change, Change::Decommit));
    assert_eq!(after == Granule::Poisoned, replaces && ended == Ended::Unknown);
    if after == file {
        assert!(maps);
    }
}

/// For every table of up to `TABLE` granules: nothing is released
/// while a granule is changing or taken; otherwise the runs are in
/// order, disjoint, non-empty and maximal, and cover exactly the
/// granules that are not poisoned.
#[kani::proof]
#[kani::unwind(6)]
fn releases_exactly_the_unpoisoned_runs() {
    let table: [Granule; TABLE] = core::array::from_fn(|_| any_granule());
    let len: usize = kani::any_where(|&len| len <= TABLE);
    let table = &table[..len];
    let busy = table.iter().any(|g| matches!(g, Granule::Changing | Granule::Taken(_)));
    let Some(runs) = releasable(table) else {
        assert!(busy);
        return;
    };
    assert!(!busy);
    let mut covered = [false; TABLE];
    let mut next = 0;
    for (first, count) in runs {
        assert!(count > 0 && first >= next && first + count <= len);
        // Maximal: poison (or an end) on each side.
        assert!(first == 0 || table[first - 1] == Granule::Poisoned);
        assert!(first + count == len || table[first + count] == Granule::Poisoned);
        for index in first..first + count {
            covered[index] = true;
        }
        next = first + count;
    }
    for index in 0..len {
        assert_eq!(covered[index], table[index] != Granule::Poisoned);
    }
}

/// Every span `span` returns lies inside the reservation, and every
/// range inside it gets one.
#[kani::proof]
fn spans_are_exactly_the_ranges_inside() {
    let order = GranuleOrder::new(kani::any()).unwrap_or(GranuleOrder::new(0).unwrap());
    let (total, first, count): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
    let whole = usize::try_from(total).ok().and_then(|t| t.checked_mul(order.bytes()));
    match span(order, total, first, count) {
        Some((offset, len)) => {
            let end = offset.checked_add(len);
            assert!(end.is_some_and(|end| whole.is_some_and(|whole| end <= whole)));
            assert_eq!(offset, usize::try_from(first).unwrap() * order.bytes());
            assert_eq!(len, usize::try_from(count).unwrap() * order.bytes());
        }
        None => {
            let inside = first.checked_add(count).is_some_and(|end| end <= total);
            assert!(!inside || whole.is_none());
        }
    }
}
