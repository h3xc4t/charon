use super::*;

const A: SocketKey = SocketKey { device: 1, inode: 7 };
const B: SocketKey = SocketKey { device: 1, inode: 8 };

#[test]
fn the_last_registration_restores() {
    let mut shared = Shared::new();
    assert_eq!(shared.leave(A), Leave::Absent);
    assert_eq!(shared.join(A), Some(()));
    assert_eq!(shared.join(B), Some(()));
    assert_eq!(shared.join(A), Some(()));
    assert!(shared.listed(A));
    assert_eq!(shared.leave(A), Leave::Others);
    assert_eq!(shared.leave(B), Leave::Last);
    assert!(!shared.listed(B), "unlisted at zero");
    assert_eq!(shared.leave(A), Leave::Last);
    assert_eq!(shared.leave(A), Leave::Absent);
}

#[test]
fn an_overflowing_join_changes_nothing() {
    let mut shared = Shared { entries: vec![(A, NonZeroU32::MAX)] };
    assert_eq!(shared.join(A), None);
    assert_eq!(shared.count(A), u32::MAX);
}

#[test]
fn a_pair_overflow_preserves_both_counts() {
    let mut shared = Shared { entries: vec![(B, NonZeroU32::MAX)] };
    assert_eq!(shared.join_pair([Some(A), Some(B)]), None);
    assert_eq!((shared.count(A), shared.count(B)), (0, u32::MAX));
    let before_max = NonZeroU32::new(u32::MAX - 1).unwrap_or(NonZeroU32::MIN);
    let mut shared = Shared { entries: vec![(A, before_max)] };
    assert_eq!(shared.join_pair([Some(A), Some(A)]), None);
    assert_eq!(shared.count(A), before_max.get());
}
