use super::*;

#[test]
#[cfg(not(miri))]
fn granules_move_between_states_only_as_allowed() {
    let reservation = Reservation::new(GranuleOrder::new(16).expect("order"), 4).expect("reserve");
    let two = NonZeroU32::new(2).expect("two");
    assert!(reservation.take(0).is_none(), "nothing committed");
    let decommit = reservation.core().check(0, one(), Change::Decommit).expect_err("reserved");
    assert_eq!(decommit.kind(), ErrorKind::InvalidInput);
    let (_, len) = reservation.core().check(1, two, Change::Commit).expect("reserved");
    assert_eq!(len, 2 << 16);
    let past = reservation.core().check(3, two, Change::Commit).expect_err("past the end");
    assert_eq!(past.kind(), ErrorKind::InvalidInput);

    reservation.core().begin(1, two);
    let busy = reservation.core().check(0, two, Change::Commit).expect_err("changing");
    assert_eq!(busy.kind(), ErrorKind::Busy);
    assert!(reservation.take(1).is_none(), "changing");
    reservation.core().end(1, two, Change::Commit, Ended::Undone);
    assert!(!reservation.is_committed(1), "a failed commit leaves it reserved");
    reservation.core().check(1, two, Change::Commit).expect("reserved again");
}

/// A slice gives its granule back with the memory it had, and a
/// dropped reservation releases every run but a poisoned one.
#[test]
#[cfg(not(miri))]
fn slices_give_back_what_they_took() {
    let reservation = Reservation::new(GranuleOrder::new(16).expect("order"), 4).expect("reserve");
    reservation.core().begin(0, one());
    reservation.core().end(0, one(), Change::Commit, Ended::Done);
    let slice = reservation.take(0).expect("committed");
    assert!(reservation.take(0).is_none(), "taken");
    let busy = reservation.core().check(0, one(), Change::Decommit).expect_err("taken");
    assert_eq!(busy.kind(), ErrorKind::Busy);
    drop(slice);
    assert_eq!(reservation.core().state(0), Some(Granule::Backed(Backing::Anonymous)));
    reservation.core().check(0, one(), Change::Decommit).expect("given back");
}
