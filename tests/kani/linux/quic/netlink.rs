use super::*;

/// Payload bytes the solver explores. Longer ones take the same path.
const PAYLOAD: usize = 8;

/// An accepted datagram is exactly one message: encoding what it decodes to
/// gives every byte back.
#[kani::proof]
#[kani::unwind(10)]
fn accepted_messages_are_canonical() {
    let input: [u8; NetlinkHeader::HEADER_LEN + PAYLOAD] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= input.len());
    let input = input.split_at(len).0;
    let from: NonZeroU32 = kani::any();
    let Ok((token, packet)) = decode(input, from) else { return };
    assert!(!packet.is_empty() && packet.len() <= PAYLOAD);
    let end = NetlinkHeader::HEADER_LEN + packet.len();
    assert!(input.len() == end.next_multiple_of(4));
    let header = NetlinkHeader::new(end as u32, KIND, NetlinkFlags::empty(), token, from.get());
    let wire = input.first_chunk().map(|bytes| u128::from_ne_bytes(*bytes));
    assert!(wire == Some(u128::from_ne_bytes(header.encode())));
    let at: usize = kani::any();
    kani::assume(at < input.len() && at >= end);
    assert!(input[at] == 0);
}

/// Negative control: a message may be padded, so its length is not always
/// the packet's.
#[kani::proof]
#[kani::unwind(10)]
#[kani::should_panic]
fn negative_control_messages_are_never_padded() {
    let input: [u8; NetlinkHeader::HEADER_LEN + 4] = kani::any();
    let from: NonZeroU32 = kani::any();
    let Ok((_, packet)) = decode(&input, from) else { return };
    assert!(packet.len() == 4);
}
