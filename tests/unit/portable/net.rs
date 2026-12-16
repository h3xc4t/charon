use core::num::NonZeroU16;

use super::*;

fn message(segments: ReceivedSegments) -> ReceivedMessage {
    ReceivedMessage {
        source: None,
        payload_truncated: false,
        control: ReceivedControl::NotRequested,
        segments,
    }
}

fn ranges(segments: ReceivedSegments, bytes: u32) -> Option<Vec<(u32, u32)>> {
    Some(message(segments).datagrams(bytes)?.map(|range| (range.start, range.end)).collect())
}

#[test]
fn datagrams_split_coalesced_payloads_and_keep_empty_single_datagrams() {
    let three = ReceivedSegments::Coalesced(NonZeroU16::new(3).expect("nonzero"));
    assert_eq!(ranges(ReceivedSegments::Single, 0), Some(vec![(0, 0)]));
    assert_eq!(ranges(ReceivedSegments::Single, 5), Some(vec![(0, 5)]));
    assert_eq!(ranges(three, 0), Some(vec![]));
    assert_eq!(ranges(three, 6), Some(vec![(0, 3), (3, 6)]));
    assert_eq!(ranges(three, 7), Some(vec![(0, 3), (3, 6), (6, 7)]));
    assert_eq!(ranges(three, 2), Some(vec![(0, 2)]));
    assert_eq!(ranges(ReceivedSegments::Unknown, 7), None);
    let max = ReceivedSegments::Coalesced(NonZeroU16::MAX);
    assert_eq!(
        ranges(max, u32::MAX).map(|r| r.last().copied()),
        Some(Some((u32::MAX - 65_535, u32::MAX)))
    );
}
