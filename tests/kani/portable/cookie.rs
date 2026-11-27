use super::*;

fn any_kind() -> SyscallOpKind {
    let index: usize = kani::any();
    kani::assume(index < SyscallOpKind::COUNT);
    SyscallOpKind::from_index(index).unwrap_or(SyscallOpKind::Read)
}

fn any_slot() -> u24 {
    let raw: u32 = kani::any();
    kani::assume(raw <= CompletionCookie::MAX_SLOT);
    u24::new(raw)
}

/// Every field a cookie is built from comes back unchanged.
#[kani::proof]
fn user_cookies_round_trip() {
    let (kind, slot, generation) = (any_kind(), any_slot(), kani::any::<u16>());
    let cookie = CompletionCookie::for_slot(kind, slot, generation);
    assert_eq!(cookie.kind(), Some(kind));
    assert_eq!(cookie.slot(), slot);
    assert_eq!(cookie.generation(), generation);
    assert_eq!(cookie.slab(), 0);
    assert!(!cookie.is_internal());
    assert_eq!(CompletionCookie::new_with_raw_value(cookie.raw_value()), cookie);
}

/// Two operations share a cookie only if they share kind, slot and
/// generation: a stale cookie cannot name a slot's next occupant.
#[kani::proof]
fn user_cookies_are_injective() {
    let a = (any_kind(), any_slot(), kani::any::<u16>());
    let b = (any_kind(), any_slot(), kani::any::<u16>());
    if CompletionCookie::for_slot(a.0, a.1, a.2) == CompletionCookie::for_slot(b.0, b.1, b.2) {
        assert!(a == b);
    }
}

/// No driver-internal cookie equals any user cookie.
#[kani::proof]
fn internal_cookies_are_disjoint() {
    let internal = CompletionCookie::internal(kani::any());
    let user = CompletionCookie::for_slot(any_kind(), any_slot(), kani::any());
    assert!(internal.is_internal());
    assert_ne!(internal, user);
}

/// Decoding any 64 bits from the kernel names a kind exactly when its
/// low byte is a valid discriminant.
#[kani::proof]
fn any_bits_decode_safely() {
    let raw: u64 = kani::any();
    let low = u8::try_from(raw & 0xFF).unwrap_or(u8::MAX);
    match CompletionCookie::new_with_raw_value(raw).kind() {
        Some(kind) => assert_eq!(kind.discriminant(), low),
        None => assert!(usize::from(low) >= SyscallOpKind::COUNT),
    }
}
