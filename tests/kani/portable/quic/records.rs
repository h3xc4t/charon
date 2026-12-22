use super::*;

/// Payload bytes the solver explores. Longer payloads take the same range
/// checks and copy loop, so four bytes cover every branch.
const PAYLOAD: usize = 4;

/// Every accepted fragment decodes to the fields it was encoded from.
#[kani::proof]
#[kani::unwind(6)]
fn segment_round_trips_every_accepted_fragment() {
    let (id, offset, total): (u32, u16, u16) = (kani::any(), kani::any(), kani::any());
    let bytes: [u8; PAYLOAD] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PAYLOAD);
    let payload = bytes.split_at(len).0;
    let Ok(encoded) = Segment::new(id, offset, total, payload) else {
        assert!(
            len == 0
                || total == 0
                || usize::from(total) > PACKET_LIMIT
                || usize::from(offset) + len > usize::from(total)
        );
        return;
    };
    let decoded = Segment::decode(encoded.as_bytes()).expect("encoded segments decode");
    assert_eq!(decoded, DecodedSegment { id, offset, total, payload });
}

/// Decoding accepts only canonical segments whose range fits the record.
#[kani::proof]
#[kani::unwind(22)]
fn segment_decode_accepts_only_canonical_in_range_segments() {
    let input: [u8; SEGMENT_HEADER_LEN + PAYLOAD] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= input.len());
    let input = input.split_at(len).0;
    let Ok(decoded) = Segment::decode(input) else { return };
    let end = usize::from(decoded.offset) + decoded.payload.len();
    assert!(!decoded.payload.is_empty() && end <= usize::from(decoded.total));
    assert!(usize::from(decoded.total) <= PACKET_LIMIT);
    let encoded = Segment::new(decoded.id, decoded.offset, decoded.total, decoded.payload)
        .expect("decoded segments re-encode");
    assert_eq!(encoded.as_bytes(), input);
}

/// Marking an ID makes the window reject it and keeps rejecting every ID
/// it rejected before.
#[kani::proof]
fn replay_window_rejects_marked_ids_forever() {
    let mut window = ReplayWindow { highest: kani::any(), seen: kani::any() };
    // A reachable window always records its highest ID as delivered.
    kani::assume(window.highest.is_none() || window.seen & 1 == 1);
    let (id, other): (u32, u32) = (kani::any(), kani::any());
    kani::assume(!window.rejects(id));
    let rejected = window.rejects(other);
    window.mark(id);
    assert!(window.rejects(id));
    assert!(!rejected || window.rejects(other));
}

/// A truncated ID widens to one with the same low bits. It is the sender's
/// ID whenever that lies in the 1024 IDs from the window's oldest on.
#[kani::proof]
fn truncated_ids_widen_to_the_senders_id() {
    const MASK: u32 = 0x3ff;
    let window = ReplayWindow { highest: kani::any(), seen: kani::any() };
    let low: u32 = kani::any();
    kani::assume(low <= MASK);
    if let Some(id) = window.widen(low, MASK) {
        assert_eq!(id & MASK, low);
    }
    let sent: u32 = kani::any();
    let oldest = window.highest.map_or(0, |highest| highest.saturating_sub(REPLAY_WINDOW - 1));
    kani::assume(sent.checked_sub(oldest).is_some_and(|ahead| ahead <= MASK));
    assert_eq!(window.widen(sent & MASK, MASK), Some(sent));
}
