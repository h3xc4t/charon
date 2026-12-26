//! Objects on their way from one engine to another.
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
//! An unsubmitted operation moves the same way, through
//! [`Engine::detach_op`](crate::engine::Engine::detach_op) and
//! [`Engine::adopt_op`](crate::engine::Engine::adopt_op), as an
//! [`Operation`] parcel: only one that names nothing of its engine (no
//! registered descriptor, no reservation's range), borrows no descriptor
//! for less than `'static`, and whose buffer may leave its engine
//! ([`Portable`]: a [`Heap`] buffer, not a slab's):
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/parcel/overview.md")]
//!
//! The portable sources are sealed:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/parcel/overview_2.md")]
//!
//! The parcels are a closed set, sealed:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/parcel/overview_3.md")]
//!
//! A parcel is no engine's, so it carries no id:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/parcel/overview_4.md")]

use core::marker::PhantomData;

use alloc::sync::Arc;

use crate::buf::{Heap, KernelSource};
use crate::op::{OwnedDescriptor, SyscallOp};
use crate::process::ProcessControlBlock;
use crate::resource::{Kind, Registered, ResourceId};
use crate::sys::{Attachment, ModeChange, RegisteredFile};

mod sealed {
    // `pub` on purpose: `pub(crate)` would put a private trait in the
    // public bound of `Parcel`.
    pub trait Sealed {}
}

/// An object in transit between engines: it names no engine and may cross
/// threads. Sealed; the set is closed.
pub trait Parcel: sealed::Sealed + Send {}

/// A buffer source whose memory may leave its engine with an operation:
/// it names no engine's slab or reservation, which stay bound to the
/// engine they are from. Sealed.
pub trait Portable: KernelSource + Send + sealed::Sealed {}

impl sealed::Sealed for Heap {}
impl Portable for Heap {}

/// An unsubmitted operation detached from its engine by
/// [`Engine::detach_op`](crate::engine::Engine::detach_op), to be adopted
/// by another engine with
/// [`Engine::adopt_op`](crate::engine::Engine::adopt_op). It names no
/// registered descriptor or reservation, and its descriptors are
/// borrowed for `'static` or owned; dropping it drops the operation, as
/// dropping an unsubmitted operation does.
#[derive(Debug)]
pub struct Operation<S: Portable> {
    op: SyscallOp<'static, 'static, S>,
}

impl<S: Portable> Operation<S> {
    pub(crate) const fn new(op: SyscallOp<'static, 'static, S>) -> Self {
        Self { op }
    }

    pub(crate) fn into_op(self) -> SyscallOp<'static, 'static, S> {
        self.op
    }
}

impl<S: Portable> sealed::Sealed for Operation<S> {}
impl<S: Portable> Parcel for Operation<S> {}

/// An unsubmitted operation traveling with its registered descriptor.
///
/// The operation and descriptor move together. Dropping the bundle lets
/// the descriptor go as for [`Descriptor`].
#[derive(Debug)]
pub struct OperationBundle<'p, K: Kind, S: Portable> {
    pub(crate) op: SyscallOp<'static, 'static, S>,
    pub(crate) descriptor: Descriptor<'p, K>,
}

impl<K: Kind, S: Portable> sealed::Sealed for OperationBundle<'_, K, S> {}
impl<K: Kind, S: Portable> Parcel for OperationBundle<'_, K, S> {}

/// A bundle adopted by the destination engine.
#[derive(Debug)]
pub struct AdoptedBundle<'e, K: Kind, S: Portable> {
    /// Descriptor registered with the destination engine.
    pub descriptor: Registered<'e, K>,
    /// Rebound operation, ready for submission by the caller.
    pub op: SyscallOp<'e, 'static, S>,
}

/// An unsubmitted operation traveling with two distinct registrations.
#[derive(Debug)]
pub struct OperationPair<'p, A: Kind, B: Kind, S: Portable> {
    pub(crate) op: SyscallOp<'static, 'static, S>,
    pub(crate) first: Descriptor<'p, A>,
    pub(crate) second: Descriptor<'p, B>,
}

impl<A: Kind, B: Kind, S: Portable> sealed::Sealed for OperationPair<'_, A, B, S> {}
impl<A: Kind, B: Kind, S: Portable> Parcel for OperationPair<'_, A, B, S> {}

/// A pair registered by the destination engine in argument order.
#[derive(Debug)]
pub struct AdoptedPair<'e, A: Kind, B: Kind, S: Portable> {
    /// Destination registration for the first descriptor.
    pub first: Registered<'e, A>,
    /// Destination registration for the second descriptor.
    pub second: Registered<'e, B>,
    /// Rebound operation, ready for submission by the caller.
    pub op: SyscallOp<'e, 'static, S>,
}

/// Refused pair adoption with the entire portable operation and descriptors.
#[derive(Debug)]
pub struct RejectedPair<'p, A: Kind, B: Kind, S: Portable> {
    /// Reason adoption was refused.
    pub error: crate::error::Error,
    /// Pair available for retry or drop.
    pub pair: OperationPair<'p, A, B, S>,
}

/// Private operand placeholder. No engine can resolve it from a parcel.
pub(crate) const BUNDLE_OPERAND: ResourceId<'static> = ResourceId::new(0, 0);
pub(crate) const SECOND_OPERAND: ResourceId<'static> = ResourceId::new(1, 0);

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
    /// Whether the `Inline` backend may try locks on it or control
    /// it, as found at registration.
    #[cfg(windows)]
    pub(crate) calls_inline: bool,
    /// Whether it is a Unix-domain stream.
    #[cfg(windows)]
    pub(crate) unix_stream: bool,
    /// What carries its bytes, as found at registration.
    pub(crate) medium: crate::sys::Medium,
    /// Direct I/O alignment constraints if the descriptor was opened in
    /// direct mode, preserved across `detach`/`adopt`.
    pub(crate) direct: Option<crate::direct::DirectAlign>,
}

impl Contents {
    pub(crate) fn into_registration(
        self,
        index: u32,
        attachment: Attachment,
        mode: ModeChange,
        secondary: crate::sys::secondary::RegistrationNamespace,
    ) -> RegisteredFile {
        let tls = core::cfg_select! {
            unix => { crate::sys::os::probe_descriptor_tls(std::os::fd::AsFd::as_fd(&self.descriptor)) }
            windows => { crate::sys::os::probe_descriptor_tls(self.descriptor.as_handle()) }
        };
        RegisteredFile {
            index,
            inline: self.inline,
            #[cfg(windows)]
            calls_inline: self.calls_inline,
            #[cfg(windows)]
            unix_stream: self.unix_stream,
            medium: self.medium,
            #[cfg(any(
                target_os = "linux",
                bsd_dstaddr,
                target_os = "macos",
                event_ports,
                windows
            ))]
            udp: core::cfg_select! {
                unix => { crate::sys::os::udp_domain(std::os::fd::AsFd::as_fd(&self.descriptor)).ok() }
                windows => { crate::sys::os::udp_domain(self.descriptor.as_handle()).ok() }
            },
            direct: self.direct,
            tls,
            secondary,
            descriptor: Arc::new(self.descriptor),
            attachment,
            mode,
            flights: 0,
            #[cfg(target_os = "linux")]
            load: crate::sys::Load::None,
        }
    }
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

    pub(crate) const fn contents_mut(&mut self) -> Option<&mut Contents> {
        self.contents.as_mut()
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
    parcel::<Operation<Heap>>();
    parcel::<OperationBundle<'static, crate::resource::Seekable, Heap>>();
    parcel::<OperationPair<'static, crate::resource::Seekable, crate::resource::Sequential, Heap>>(
    );
};
