use super::*;

/// Every operation in flight has room for its three completion
/// entries, beside the two kept for the wakeup poll, for every queue
/// size the kernel can report; and the cap is never zero.
#[kani::proof]
fn capacity_leaves_room_for_every_entry() {
    let cq_entries: u32 = kani::any();
    let capacity = capacity_for(cq_entries);
    assert!(capacity >= 1);
    if cq_entries >= 5 {
        let needed = u64::from(capacity) * 3 + 2;
        assert!(needed <= u64::from(cq_entries));
    }
}

/// A transfer lowers to a fixed opcode only with the index of a slab that
/// holds every byte of it, the first such slab; one that crosses a slab
/// edge or wraps the address space stays a plain transfer. A nonempty
/// transfer inside a pinned slab overlaps it, so deregistration sees it.
#[kani::proof]
#[kani::unwind(3)]
fn fixed_lookup_names_a_slab_holding_the_whole_transfer() {
    let table: [(usize, usize); 2] = core::array::from_fn(|_| {
        let low: usize = kani::any();
        (low, kani::any_where(|&high: &usize| high > low))
    });
    let count: usize = kani::any_where(|&count| count <= 2);
    let ranges = table.get(..count).unwrap_or_default();
    let start: usize = kani::any();
    let len: u32 = kani::any();
    let end = start.checked_add(usize_from(len));
    let holds = |&(low, high): &(usize, usize)| end.is_some_and(|end| low <= start && end <= high);
    let found = first_holding(ranges, start, len);
    match found {
        Some(index) => {
            assert!(ranges.get(index).is_some_and(holds));
            assert!(!ranges.iter().take(index).any(holds));
            assert!(len == 0 || overlaps_any(ranges, start, len));
        }
        None => assert!(!ranges.iter().any(holds)),
    }
    kani::cover!(found.is_some() && len > 0);
}
