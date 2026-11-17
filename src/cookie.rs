//! The 64-bit value that travels with an operation through the kernel.

use arbitrary_int::u24;
use bitbybit::bitfield;

use crate::op::SyscallOpKind;

/// Identifies one submitted operation.
///
/// It is the `user_data` of an `io_uring` SQE/CQE, and is meant to fit an
/// `OVERLAPPED` key or a `kevent` `udata` equally.
#[bitfield(u64, default = 0, debug)]
#[derive(PartialEq, Eq, Hash)]
pub struct CompletionCookie {
    /// [`SyscallOpKind`] discriminant.
    #[bits(0..=7, rw)]
    kind_index: u8,
    /// Registered slab the buffer belongs to. Zero for every user operation
    /// until registered slabs exist; [`CompletionCookie::INTERNAL_SLAB`]
    /// marks a driver's own bookkeeping operations.
    #[bits(8..=23, rw)]
    slab: u16,
    /// Index into the engine's table of in-flight operations.
    #[bits(24..=47, rw)]
    slot: u24,
    /// Generation of that slot, so a stale cookie cannot name its successor.
    #[bits(48..=63, rw)]
    generation: u16,
}

// The kind must fit the cookie's 8-bit field.
const _: () = assert!(SyscallOpKind::COUNT <= 1 << 8);

impl CompletionCookie {
    /// Largest slot index a cookie can carry.
    pub const MAX_SLOT: u32 = (1 << 24) - 1;

    /// Slab value reserved for operations a driver issues for itself
    /// (cancel requests, wakeups). They never reach the engine.
    pub const INTERNAL_SLAB: u16 = u16::MAX;

    /// A driver-internal cookie with the given tag.
    #[cfg_attr(
        not(any(target_os = "linux", test)),
        expect(dead_code, reason = "only io_uring and epoll issue internal operations")
    )]
    pub(crate) const fn internal(tag: u8) -> Self {
        Self::DEFAULT.with_kind_index(tag).with_slab(Self::INTERNAL_SLAB)
    }

    /// Whether this cookie belongs to a driver rather than a user operation.
    #[must_use]
    pub const fn is_internal(&self) -> bool {
        self.slab() == Self::INTERNAL_SLAB
    }

    /// Builds a cookie for an operation stored at `slot`. The slot's
    /// 24-bit range is part of its type.
    #[must_use]
    pub const fn for_slot(kind: SyscallOpKind, slot: u24, generation: u16) -> Self {
        Self::DEFAULT
            .with_kind_index(kind.discriminant())
            .with_slot(slot)
            .with_generation(generation)
    }

    /// The operation kind, or `None` if the cookie was not made by this
    /// crate.
    #[must_use]
    pub fn kind(&self) -> Option<SyscallOpKind> {
        SyscallOpKind::from_index(usize::from(self.kind_index()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_layout() {
        let cookie =
            CompletionCookie::for_slot(SyscallOpKind::Write, u24::new(0x00AB_CDEF), 0x1234);
        assert_eq!(cookie.raw_value(), 0x1234_ABCD_EF00_0001);
        assert_eq!(cookie.kind(), Some(SyscallOpKind::Write));
        assert_eq!(cookie.slot().value(), 0x00AB_CDEF);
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
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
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
}
