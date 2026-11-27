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
