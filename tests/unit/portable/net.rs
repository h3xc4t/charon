use core::num::NonZeroU16;

use super::*;

fn message(segments: ReceivedSegments) -> ReceivedMessage {
    ReceivedMessage {
        source: None,
        payload_truncated: false,
        control: ReceivedControl::NotRequested,
        segments,
        timestamp: None,
        hop_limit: None,
        traffic_class: None,
        transmit: None,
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

/// A reported `sun_path` ends at its first NUL, as OpenBSD reports the
/// whole field; nothing, or only NULs off Linux, is unnamed; a name too
/// long for this system is the caller's input.
#[test]
fn a_reported_sun_path_ends_at_its_nul() {
    assert_eq!(SocketName::from_sun_path(&[]), Ok(SocketName::Unnamed));
    let path = UnixAddress::from_path_bytes(b"/tmp/x").expect("path");
    assert_eq!(SocketName::from_sun_path(b"/tmp/x\0\0\0"), Ok(SocketName::Unix(path)));
    assert_eq!(SocketName::from_sun_path(b"/tmp/x"), Ok(SocketName::Unix(path)));
    assert_eq!(path.name(), b"/tmp/x");
    assert!(!path.is_abstract());
    let long = [b'a'; UnixAddress::CAPACITY];
    let error = SocketName::from_sun_path(&long).expect_err("too long");
    assert_eq!(error.kind(), crate::error::ErrorKind::InvalidInput);
}

/// On Linux a leading NUL marks an abstract name whose every byte counts;
/// elsewhere it is an empty path.
#[test]
fn a_leading_nul_is_abstract_only_on_linux() {
    let reported = SocketName::from_sun_path(b"\0name\0").expect("decoded");
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let SocketName::Unix(name) = reported else { panic!("{reported:?}") };
        assert!(name.is_abstract());
        assert_eq!(name.name(), b"name\0");
    } else {
        assert_eq!(reported, SocketName::Unnamed);
    }
}
