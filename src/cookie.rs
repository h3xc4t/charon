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
        expect(
            dead_code,
            reason = "only io_uring and epoll issue internal operations"
        )
    )]
    pub(crate) const fn internal(tag: u8) -> Self {
        Self::DEFAULT
            .with_kind_index(tag)
            .with_slab(Self::INTERNAL_SLAB)
    }

    /// Whether this cookie belongs to a driver rather than a user operation.
    #[must_use]
    pub const fn is_internal(&self) -> bool {
        self.slab() == Self::INTERNAL_SLAB
    }

    /// Builds a cookie for an operation stored at `slot`.
    ///
    /// # Panics
    ///
    /// If `slot` exceeds [`MAX_SLOT`](Self::MAX_SLOT).
    #[must_use]
    pub fn for_slot(kind: SyscallOpKind, slot: u32, generation: u16) -> Self {
        Self::DEFAULT
            .with_kind_index(kind as u8)
            .with_slot(u24::new(slot))
            .with_generation(generation)
    }

    /// The operation kind, or `None` if the cookie was not made by this
    /// crate.
    #[must_use]
    pub fn kind(&self) -> Option<SyscallOpKind> {
        SyscallOpKind::from_index(self.kind_index() as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_layout() {
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Write, 0x00AB_CDEF, 0x1234);
        assert_eq!(cookie.raw_value(), 0x1234_ABCD_EF00_0001);
        assert_eq!(cookie.kind(), Some(SyscallOpKind::Write));
        assert_eq!(cookie.slot().value(), 0x00AB_CDEF);
        assert_eq!(cookie.generation(), 0x1234);
        assert_eq!(cookie.slab(), 0);
        assert_eq!(
            CompletionCookie::new_with_raw_value(cookie.raw_value()),
            cookie
        );
    }

    #[test]
    fn internal_cookies_never_look_like_user_ones() {
        let internal = CompletionCookie::internal(3);
        assert!(internal.is_internal());
        assert!(!CompletionCookie::for_slot(SyscallOpKind::Read, 0, 0).is_internal());
        assert_ne!(
            internal,
            CompletionCookie::for_slot(SyscallOpKind::Read, 0, 0)
        );
    }

    #[test]
    fn foreign_kind_is_rejected() {
        assert_eq!(CompletionCookie::new_with_raw_value(0xFF).kind(), None);
    }
}
