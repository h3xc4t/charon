//! The atomics and the lock of the code `loom` model-checks (the console
//! [`Block`](crate::sys::console::Block), AGENTS.md §11): `portable_atomic`
//! and the standard library's lock in every build, `loom`'s under
//! `--cfg loom`, which replace them to explore every interleaving.

#[cfg(all(not(loom), any(windows, test, kani)))]
pub(crate) use portable_atomic::AtomicUsize;
#[cfg(not(loom))]
pub(crate) use portable_atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(all(not(loom), any(windows, test, kani)))]
pub(crate) use std::sync::RwLock;

#[cfg(loom)]
pub(crate) use loom::sync::RwLock;
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[cfg(all(not(loom), feature = "quic"))]
pub(crate) use core::sync::atomic::fence;
#[cfg(loom)]
pub(crate) use loom::sync::atomic::fence;
