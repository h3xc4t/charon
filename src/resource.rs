//! Descriptors handed to an engine, and the branded, typed ids that name
//! them (decision 38 in `docs/architecture.md`).
//!
//! [`Engine::register`](crate::engine::Engine::register) takes ownership
//! of a descriptor, classifies it once, and returns a [`Resource`]: the
//! id, typed by what the descriptor is.
//! [`Engine::register_as`](crate::engine::Engine::register_as) checks for
//! one kind and returns the typed id directly.
//!
//! An id is branded with the engine's lifetime: it cannot be used with
//! another engine, nor outlive the engine's scope. Inside, it is an index
//! plus a generation, so an id kept past
//! [`unregister`](crate::engine::Engine::unregister) is rejected rather
//! than naming whatever was registered in its place.
//!
//! An id from another engine does not compile:
//!
//! ```compile_fail,E0521
//! # use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
//! static PCB: ProcessControlBlock = ProcessControlBlock::new();
//! let config = Config::default();
//! Engine::<Heap>::scope(&PCB, &config, |outer| {
//!     let file = std::fs::File::open("/dev/null").unwrap();
//!     let id = outer.register(file).unwrap();
//!     Engine::<Heap>::scope(&PCB, &config, |inner| {
//!         inner.unregister(id).ok(); // `id` is branded with `outer`
//!     })
//!     .ok();
//! })
//! .ok();
//! ```
//!
//! Nor does one carried out of its scope:
//!
//! ```compile_fail
//! # use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
//! static PCB: ProcessControlBlock = ProcessControlBlock::new();
//! let id = Engine::<Heap>::scope(&PCB, &Config::default(), |engine| {
//!     let file = std::fs::File::open("/dev/null").unwrap();
//!     engine.register(file).unwrap()
//! });
//! ```
//!
//! Only a [`Directory`] may be where a path operation starts:
//!
//! ```compile_fail,E0277
//! use charon::op::DirectoryDescriptor;
//! use charon::resource::{Registered, Seekable};
//!
//! fn start<'e>(file: Registered<'e, Seekable>) -> DirectoryDescriptor<'e, 'static> {
//!     file.into()
//! }
//! ```
//!
//! The kinds are sealed:
//!
//! ```compile_fail,E0277
//! enum Mine {}
//! impl charon::resource::Kind for Mine {
//!     const KIND: charon::resource::ResourceKind = charon::resource::ResourceKind::Seekable;
//! }
//! ```

use core::marker::PhantomData;

/// The invariant brand of an engine's lifetime.
type Brand<'e> = PhantomData<fn(&'e ()) -> &'e ()>;

mod sealed {
    // `pub` on purpose: `pub(crate)` would put a private trait in the
    // public bound of `Kind`.
    pub trait Sealed {}
}

flat_enum! {
    /// What a registered descriptor is, found once at registration.
    pub enum ResourceKind {
        /// A regular file or a block device: positional offsets.
        Seekable,
        /// A stream socket, pipe, FIFO, character device, or another
        /// descriptor with no offset (an eventfd, say).
        Sequential,
        /// A datagram or sequenced-packet socket: messages keep their
        /// boundaries.
        Datagram,
        /// A listening socket.
        Listener,
        /// A directory, which path operations start from.
        Directory,
    }
}

/// A kind of registered descriptor, as a type. Sealed.
pub trait Kind: sealed::Sealed {
    /// The kind as a value.
    const KIND: ResourceKind;
}

macro_rules! kinds {
    ($($(#[$meta:meta])* $name:ident,)+) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {}

        impl sealed::Sealed for $name {}

        impl Kind for $name {
            const KIND: ResourceKind = ResourceKind::$name;
        }
    )+};
}

kinds! {
    /// A regular file or a block device ([`ResourceKind::Seekable`]).
    Seekable,
    /// A stream socket, pipe, FIFO or character device
    /// ([`ResourceKind::Sequential`]).
    Sequential,
    /// A datagram or sequenced-packet socket ([`ResourceKind::Datagram`]).
    Datagram,
    /// A listening socket ([`ResourceKind::Listener`]).
    Listener,
    /// A directory ([`ResourceKind::Directory`]).
    Directory,
}

/// A registered descriptor of any kind: what operations name as their
/// target. Made from a [`Registered`] or a [`Resource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceId<'e> {
    pub(crate) index: u32,
    pub(crate) generation: u16,
    brand: Brand<'e>,
}

impl ResourceId<'_> {
    /// The id of the engine's slot `index` at `generation`.
    pub(crate) const fn new(index: u32, generation: u16) -> Self {
        Self { index, generation, brand: PhantomData }
    }
}

/// A descriptor registered with the engine of lifetime `'e`, known to be
/// of kind `K`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Registered<'e, K: Kind> {
    id: ResourceId<'e>,
    kind: PhantomData<fn() -> K>,
}

impl<'e, K: Kind> Registered<'e, K> {
    /// `id`, of kind `K`: only for an id the engine classified as `K`.
    pub(crate) const fn new(id: ResourceId<'e>) -> Self {
        Self { id, kind: PhantomData }
    }

    /// The id without its kind.
    #[must_use]
    pub const fn id(self) -> ResourceId<'e> {
        self.id
    }
}

impl<'e, K: Kind> From<Registered<'e, K>> for ResourceId<'e> {
    fn from(registered: Registered<'e, K>) -> Self {
        registered.id
    }
}

/// A registered descriptor, typed by its kind: what
/// [`Engine::register`](crate::engine::Engine::register) returns. Match on
/// it for the typed id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource<'e> {
    /// A regular file or a block device.
    Seekable(Registered<'e, Seekable>),
    /// A stream socket, pipe, FIFO or character device.
    Sequential(Registered<'e, Sequential>),
    /// A datagram or sequenced-packet socket.
    Datagram(Registered<'e, Datagram>),
    /// A listening socket.
    Listener(Registered<'e, Listener>),
    /// A directory.
    Directory(Registered<'e, Directory>),
}

impl<'e> Resource<'e> {
    /// The resource of kind `kind` at `id`.
    pub(crate) const fn new(id: ResourceId<'e>, kind: ResourceKind) -> Self {
        match kind {
            ResourceKind::Seekable => Self::Seekable(Registered::new(id)),
            ResourceKind::Sequential => Self::Sequential(Registered::new(id)),
            ResourceKind::Datagram => Self::Datagram(Registered::new(id)),
            ResourceKind::Listener => Self::Listener(Registered::new(id)),
            ResourceKind::Directory => Self::Directory(Registered::new(id)),
        }
    }

    /// What it is.
    #[must_use]
    pub const fn kind(self) -> ResourceKind {
        match self {
            Self::Seekable(_) => ResourceKind::Seekable,
            Self::Sequential(_) => ResourceKind::Sequential,
            Self::Datagram(_) => ResourceKind::Datagram,
            Self::Listener(_) => ResourceKind::Listener,
            Self::Directory(_) => ResourceKind::Directory,
        }
    }

    /// The id without its kind.
    #[must_use]
    pub const fn id(self) -> ResourceId<'e> {
        match self {
            Self::Seekable(registered) => registered.id(),
            Self::Sequential(registered) => registered.id(),
            Self::Datagram(registered) => registered.id(),
            Self::Listener(registered) => registered.id(),
            Self::Directory(registered) => registered.id(),
        }
    }

    /// The typed id, if it is of kind `K`.
    #[must_use]
    pub const fn typed<K: Kind>(self) -> Option<Registered<'e, K>> {
        if self.kind().index() == K::KIND.index() { Some(Registered::new(self.id())) } else { None }
    }
}

impl<'e> From<Resource<'e>> for ResourceId<'e> {
    fn from(resource: Resource<'e>) -> Self {
        resource.id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip() {
        let id = ResourceId::new(3, 7);
        for kind in ResourceKind::ALL {
            let resource = Resource::new(id, kind);
            assert_eq!(resource.kind(), kind);
            assert_eq!(resource.id(), id);
        }
    }

    #[test]
    fn typed_checks_the_kind() {
        let resource = Resource::new(ResourceId::new(0, 1), ResourceKind::Directory);
        assert!(resource.typed::<Directory>().is_some());
        assert!(resource.typed::<Seekable>().is_none());
        assert!(resource.typed::<Listener>().is_none());
    }
}
