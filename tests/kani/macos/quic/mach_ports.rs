use super::*;

/// An accepted ID and size are the ones a packet of that length gets, and the
/// packet lies inside the message.
#[kani::proof]
fn accepted_headers_are_canonical() {
    let (id, size): (u32, u32) = (kani::any(), kani::any());
    let Some(len) = decode(id, size) else { return };
    assert!(len >= 1 && len <= PACKET_LIMIT);
    assert!(encode(len) == Some((id, size)));
    assert!(HEADER_LEN + len <= size as usize && size as usize <= HEADER_LEN + PACKET_LIMIT);
}

/// Negative control: a message may be padded.
#[kani::proof]
#[kani::should_panic]
fn negative_control_messages_are_never_padded() {
    let (id, size): (u32, u32) = (kani::any(), kani::any());
    let Some(len) = decode(id, size) else { return };
    assert!(HEADER_LEN + len == size as usize);
}
