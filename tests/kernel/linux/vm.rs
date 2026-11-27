use super::*;

/// A poisoned granule refuses every change, and a dropped
/// reservation leaves it mapped while releasing the rest.
#[test]
#[cfg(all(target_os = "linux", not(miri)))]
fn poisoned_granules_stay_behind() {
    // Low and fixed, apart from `reserving_again_replaces_nothing`'s:
    // the kernel places other mappings high, so no other test's
    // thread maps into the granules released below.
    let low = NonNull::new(core::ptr::without_provenance_mut::<u8>(1 << 38)).expect("low");
    let order = GranuleOrder::new(16).expect("order");
    let reservation =
        Reservation::<crate::state::KernelOnly>::at(order, 3, low).expect("reserve low");
    reservation.core().begin(1, one());
    reservation.core().end(1, one(), Change::Map, Ended::Unknown);
    assert_eq!(reservation.core().state(1), Some(Granule::Poisoned));
    for change in [Change::Commit, Change::Decommit, Change::Map, Change::Unmap] {
        let refused = reservation.core().check(1, one(), change).expect_err("poisoned");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{change:?}");
    }
    assert!(reservation.take(1).is_none());
    let granule = |index: u32| {
        let (ptr, len) = reservation.core().check(0, one(), Change::Commit).expect("reserved");
        let offset = usize::try_from(index).expect("index") * len;
        let ptr = NonNull::new(ptr.as_ptr().wrapping_add(offset)).expect("in");
        sys::RawRange { ptr, len, tag: reservation.core().tag() }
    };
    let (first, poisoned, last) = (granule(0), granule(1), granule(2));
    drop(reservation);
    // SAFETY: left mapped by the reservation, and referred to by
    // nothing; `MAP_FIXED_NOREPLACE` replaces nothing.
    assert_eq!(unsafe { sys::os::reserve_again(poisoned) }, sys::os::Left::Unknown);
    for range in [first, last] {
        // SAFETY: as above.
        let left = unsafe { sys::os::reserve_again(range) };
        assert_eq!(left, sys::os::Left::Reserved, "released by the drop");
        // SAFETY: just reserved by this test; nothing refers to it.
        unsafe { sys::os::unmap(range.ptr, range.len) }.expect("release");
    }
    // SAFETY: left behind by the reservation, which is gone; nothing
    // refers to it.
    unsafe { sys::os::unmap(poisoned.ptr, poisoned.len) }.expect("release");
}
