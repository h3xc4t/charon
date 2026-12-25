use super::*;

#[test]
fn round_trip_and_layout() {
    let cookie = CompletionCookie::for_slot(SyscallOpKind::Write, u24::new(0x00AB_CDEF), 0x1234);
    assert_eq!(cookie.raw_value(), 0x1234_ABCD_EF00_0001);
    assert_eq!(cookie.kind(), Some(SyscallOpKind::Write));
    assert_eq!(cookie.slot().value(), 0x00AB_CDEF);
    assert_eq!(cookie.slot_index(), 0x00AB_CDEF);
    assert_eq!(cookie.generation(), 0x1234);
    assert_eq!(cookie.slab(), 0);
    assert_eq!(CompletionCookie::new_with_raw_value(cookie.raw_value()), cookie);
}

#[test]
fn internal_cookies_never_look_like_user_ones() {
    let internal = CompletionCookie::internal(3);
    assert!(internal.is_internal());
    assert!(!CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(0), 0).is_internal());
    assert_ne!(internal, CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(0), 0));
}

#[test]
fn foreign_kind_is_rejected() {
    assert_eq!(CompletionCookie::new_with_raw_value(0xFF).kind(), None);
}
