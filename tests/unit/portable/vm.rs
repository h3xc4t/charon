use super::*;

/// Each access admits the changes its backing allows: anonymous
/// memory commits and decommits, and maps a file only on the caller's
/// word; a sealed file's view only maps and unmaps; a kernel-only
/// reservation does both. An unmap is admitted everywhere, and
/// refused by granule state where no file lies.
#[test]
fn accesses_admit_only_their_backing() {
    let changes = [Change::Commit, Change::Decommit, Change::Map, Change::Unmap];
    let admitted = |backs, assurance| changes.map(|change| admits(backs, change, assurance));
    let (checked, vouched) = (Assurance::Checked, Assurance::Vouched);
    assert_eq!(admitted(Backs::Anonymous, checked), [true, true, false, true]);
    assert_eq!(admitted(Backs::Anonymous, vouched), [true; 4]);
    assert_eq!(admitted(Backs::AnyFile, checked), [true; 4]);
    assert_eq!(admitted(Backs::AnyFile, vouched), [true; 4]);
    assert_eq!(admitted(Backs::SealedFile, checked), [false, false, true, true]);
    assert_eq!(admitted(Backs::SealedFile, vouched), [false, false, true, true]);
}

#[test]
fn spans_stay_inside_the_reservation() {
    let order = GranuleOrder::new(16).expect("order");
    assert_eq!(span(order, 4, 0, 4), Some((0, 4 << 16)));
    assert_eq!(span(order, 4, 3, 1), Some((3 << 16, 1 << 16)));
    assert_eq!(span(order, 4, 3, 2), None, "past the end");
    assert_eq!(span(order, 4, u32::MAX, 2), None, "overflow");
}

// Miri maps only readable and writable memory, not a reservation.

/// Each access lets the CPU do what its markers' traits promise: a
/// copy may load `ReadOnly` and `ReadWrite` slices and store only to
/// `ReadWrite` ones; `KernelOnly` memory it never touches.
#[test]
fn slices_tell_the_cpu_what_their_access_allows() {
    use crate::state::{KernelOnly, ReadOnly};
    const fn view<A: Access>() -> CpuView {
        cpu_view_of(A::BACKS)
    }
    assert_eq!(view::<KernelOnly>(), CpuView::Kernel);
    assert_eq!(view::<ReadOnly>(), CpuView::Read);
    assert_eq!(view::<ReadWrite>(), CpuView::ReadWrite);
}

#[test]
fn releases_every_run_without_poison() {
    use Granule::{Changing, Poisoned, Reserved, Taken};
    let anon = Granule::Backed(Backing::Anonymous);
    let runs = |table: &[Granule]| releasable(table).map(Iterator::collect::<Vec<_>>);
    assert_eq!(runs(&[Reserved, anon, Reserved]), Some(vec![(0, 3)]));
    assert_eq!(runs(&[Poisoned, anon, Poisoned, Poisoned, Reserved]), Some(vec![(1, 1), (4, 1)]));
    assert_eq!(runs(&[Poisoned, Poisoned]), Some(vec![]));
    assert_eq!(runs(&[Reserved, Changing]), None, "in flight");
    assert_eq!(runs(&[Taken(Backing::Anonymous)]), None, "leaked slice");
}

#[test]
fn outcomes_say_how_granules_were_left() {
    let error = Error::new(ErrorKind::Other);
    let failed = |effect| TerminalOutcome::Failed { error, effect };
    let seven = NonZeroU32::new(7).expect("seven");
    let cases = [
        (TerminalOutcome::Completed(0), Ended::Done),
        (TerminalOutcome::Canceled(CancelEffect::Committed), Ended::Done),
        (TerminalOutcome::Canceled(CancelEffect::NoEffect), Ended::Undone),
        (failed(FailureEffect::NoEffect), Ended::Undone),
        (TerminalOutcome::Canceled(CancelEffect::Uncertain), Ended::Unknown),
        (TerminalOutcome::Canceled(CancelEffect::Partial(seven)), Ended::Unknown),
        (failed(FailureEffect::Uncertain), Ended::Unknown),
        (failed(FailureEffect::Partial(seven)), Ended::Unknown),
    ];
    for (outcome, ended) in cases {
        assert_eq!(Ended::from(outcome), ended, "{outcome:?}");
    }
}

#[test]
fn construction_rejects_empty_and_sub_page_granules() {
    let page = u8::try_from(sys::os::page_size().trailing_zeros()).expect("page order");
    let page = GranuleOrder::new(page).expect("order");
    let small = GranuleOrder::new(4).expect("order");
    let empty = Reservation::new(page, 0).expect_err("no granules");
    assert_eq!(empty.kind(), ErrorKind::InvalidInput);
    let sub = Reservation::new(small, 1).expect_err("below a page");
    assert_eq!(sub.kind(), ErrorKind::InvalidInput);
}

#[cfg(not(miri))]
fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

#[cfg(not(miri))]
#[path = "../../kernel/portable/vm.rs"]
mod native;

#[cfg(all(target_os = "linux", not(miri)))]
#[path = "../../kernel/linux/vm.rs"]
mod linux;
