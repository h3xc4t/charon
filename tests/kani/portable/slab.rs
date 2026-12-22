use super::*;

fn any_order() -> GranuleOrder {
    let order: u8 = kani::any();
    kani::assume(order <= GranuleOrder::MAX);
    GranuleOrder(order)
}

/// Every power of two from 4 KiB to 1 GiB: any base page a kernel may
/// use, and both huge sizes.
fn any_page() -> usize {
    let order: u8 = kani::any();
    kani::assume((12..=GranuleOrder::MAX).contains(&order));
    GranuleOrder(order).bytes()
}

/// Granules are whole powers of two, never zero.
#[kani::proof]
fn granules_are_powers_of_two() {
    let bytes = any_order().bytes();
    assert!(bytes.is_power_of_two());
}

/// Every granule `Slab::take` can hand out lies wholly inside the
/// mapping `Slab::new` made, and two granules never overlap.
#[kani::proof]
fn granules_fit_the_mapping() {
    let (order, count, page) = (any_order(), kani::any::<u32>(), any_page());
    let Some(mapped) = mapped_len(order, count, page) else { return };
    assert_eq!(mapped % page, 0, "the mapping is whole pages");
    let (first, second): (u32, u32) = (kani::any(), kani::any());
    kani::assume(first < second && second < count);
    let start = granule_offset(order, first);
    let next = granule_offset(order, second);
    let (Some(start), Some(next)) = (start, next) else {
        panic!("an in-range granule's offset overflowed");
    };
    let end = next.checked_add(order.bytes());
    assert!(end.is_some_and(|end| end <= mapped), "a granule runs past the mapping");
    assert!(start.checked_add(order.bytes()).is_some_and(|end| end <= next), "granules overlap");
}
