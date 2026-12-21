use super::*;

#[kani::proof]
fn message_chunks_fit_and_leave_room_for_continuation() {
    let used: usize = kani::any();
    let count: usize = kani::any();
    let more: bool = kani::any();
    let boundary = if more { LocalRead::More } else { LocalRead::End };
    let end = record_end(used, count, boundary);
    let room = PACKET_LIMIT.checked_sub(used);
    assert_eq!(end.is_some(), room.is_some_and(|n| if more { count < n } else { count <= n }));
    if let Some(end) = end {
        assert!(end <= PACKET_LIMIT);
        assert_eq!(end.checked_sub(used), Some(count));
    }
}
