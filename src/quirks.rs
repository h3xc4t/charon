//! Choices about operating-system behaviour that would otherwise break a
//! promise the engine makes.
//!
//! A quirk is something a kernel does that charon cannot hide without
//! a cost: waiting indefinitely, leaking memory, copying, or refusing an
//! operation. Each one is described in `docs/quirks.md`: what the system
//! does, which promise it threatens, the options and why the default is
//! the default. The engine never picks the costly side on its own; a flag
//! in [`Config::quirks`](crate::engine::Config::quirks) does.
//!
//! The empty set is the default for every quirk. Each flag opts into the
//! alternative, so adding a quirk never changes an existing configuration.

use bitflags::bitflags;

bitflags! {
    /// Opt-in alternatives to the default handling of each quirk. See
    /// `docs/quirks.md` for each entry by its number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Quirks: u32 {
        /// **Q1, zero-copy release at teardown (io_uring).** A zero-copy
        /// send's buffer comes back only when the kernel stops reading it,
        /// which for TCP is when the peer acknowledges the data or the
        /// socket closes. Cancelling cannot shorten that. By default,
        /// dropping the engine waits for it, so a peer that stops reading
        /// keeps [`Engine::scope`](crate::engine::Engine::scope) from
        /// returning.
        ///
        /// With this flag, once every operation still in flight is such a
        /// send, teardown waits at most
        /// [`Config::release_grace`](crate::engine::Config::release_grace)
        /// and then leaks those buffers: they are never freed, and the
        /// kernel keeps the pages it holds. Nothing else is leaked.
        const LEAK_UNRELEASED_ZERO_COPY = 1 << 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_opts_into_nothing() {
        assert_eq!(Quirks::default(), Quirks::empty());
    }
}
