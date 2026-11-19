//! Objects on their way from one engine to another (decision 46 in
//! `docs/architecture.md`).
//!
//! Charon is thread-per-core: an engine stays on its thread, and an
//! object moves to another engine only through an explicit hand-over.
//! [`Engine::detach`](crate::engine::Engine::detach) turns a registered
//! descriptor into a [`Descriptor`] parcel, which names no engine and is
//! `Send`; [`Engine::adopt`](crate::engine::Engine::adopt) on the
//! receiving engine registers it there and brands it again. Charon
//! provides the types, not a mailbox: the parcel travels over a channel
//! of the caller's choice, and the caller wakes the receiving engine with
//! its [`Remote`](crate::engine::Remote) after posting it.
//!
//! The parcels are a closed set, sealed:
//!
//! ```compile_fail,E0277
//! struct Mine;
//! impl charon::parcel::Parcel for Mine {}
//! ```
//!
//! A parcel is no engine's, so it carries no id:
//!
//! ```compile_fail,E0521
//! # use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
//! # use charon::resource::Seekable;
//! static PCB: ProcessControlBlock = ProcessControlBlock::new();
//! let config = Config::default();
//! Engine::<Heap>::scope(&PCB, &config, |outer| {
//!     let file = std::fs::File::open("/dev/null").unwrap();
//!     let id = outer.register_as::<Seekable>(file).unwrap();
//!     Engine::<Heap>::scope(&PCB, &config, |inner| {
//!         inner.detach(&PCB, id).ok(); // `id` is branded with `outer`
//!     })
//!     .ok();
//! })
//! .ok();
//! ```

use core::marker::PhantomData;

use crate::op::OwnedDescriptor;
use crate::process::ProcessControlBlock;
use crate::resource::Kind;
use crate::sys::ModeChange;

mod sealed {
    // `pub` on purpose: `pub(crate)` would put a private trait in the
    // public bound of `Parcel`.
    pub trait Sealed {}
}

/// An object in transit between engines: it names no engine and may cross
/// threads. Sealed; the set is closed (decision 46).
pub trait Parcel: sealed::Sealed + Send {}

/// What a descriptor parcel holds, taken out whole by
/// [`Engine::adopt`](crate::engine::Engine::adopt).
#[derive(Debug)]
pub(crate) struct Contents {
    pub(crate) descriptor: OwnedDescriptor,
    /// The mode registration set, still counted in the block's mode
    /// table (Q8): the parcel holds that count until it is adopted or
    /// dropped, so the mode does not flap on the way.
    pub(crate) mode: ModeChange,
    /// Whether the `Inline` backend may run transfers on it, as found at
    /// registration.
    pub(crate) inline: bool,
}

/// A registered descriptor of kind `K`, detached from its engine by
/// [`Engine::detach`](crate::engine::Engine::detach) under the
/// [`ProcessControlBlock`] of lifetime `'p`, to be adopted by another
/// engine on the same block.
///
/// It keeps the kind it was classified as, and the blocking mode a
/// readiness primary set (`docs/quirks.md`, Q8) stays counted while it
/// travels. Dropped unadopted, it lets go of that count (restoring the
/// mode registration found if no other registration needs it) and closes
/// the descriptor.
#[derive(Debug)]
pub struct Descriptor<'p, K: Kind> {
    /// Always `Some` until adopted or dropped.
    contents: Option<Contents>,
    pcb: &'p ProcessControlBlock,
    kind: PhantomData<fn() -> K>,
}

impl<'p, K: Kind> Descriptor<'p, K> {
    pub(crate) const fn new(contents: Contents, pcb: &'p ProcessControlBlock) -> Self {
        Self { contents: Some(contents), pcb, kind: PhantomData }
    }

    /// The block it was detached under.
    pub(crate) const fn pcb(&self) -> &'p ProcessControlBlock {
        self.pcb
    }

    /// Takes the contents out; the emptied parcel's drop does nothing.
    /// Hands back an empty parcel as it is, which the engine never makes.
    pub(crate) fn take(mut self) -> Result<Contents, Self> {
        match self.contents.take() {
            Some(contents) => Ok(contents),
            None => Err(self),
        }
    }
}

impl<K: Kind> Drop for Descriptor<'_, K> {
    fn drop(&mut self) {
        let Some(contents) = self.contents.take() else { return };
        // Nobody is left to report a failure to: the count then stays
        // (Q8), and the descriptor is closed regardless.
        contents.mode.undo(&contents.descriptor, self.pcb).ok();
    }
}

impl<K: Kind> sealed::Sealed for Descriptor<'_, K> {}
impl<K: Kind> Parcel for Descriptor<'_, K> {}

const _: () = {
    const fn parcel<T: Parcel>() {}
    parcel::<Descriptor<'static, crate::resource::Seekable>>();
    parcel::<Descriptor<'static, crate::resource::Listener>>();
};
