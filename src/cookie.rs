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
        not(any(target_os = "linux", windows, event_ports, target_os = "redox", test)),
        expect(
            dead_code,
            reason = "only io_uring, epoll, event ports and IoRing issue internal operations"
        )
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

    /// The operation's slot, below the engine's
    /// [`capacity`](crate::engine::Engine::capacity). A caller can index a table of its own
    /// by it: no two operations in flight share a slot.
    #[must_use]
    pub const fn slot_index(&self) -> usize {
        crate::num::usize_from(self.slot().value())
    }

    /// The operation kind, or `None` if the cookie was not made by this
    /// crate.
    #[must_use]
    pub fn kind(&self) -> Option<SyscallOpKind> {
        SyscallOpKind::from_index(usize::from(self.kind_index()))
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/cookie.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/cookie.rs"]
mod proofs;
