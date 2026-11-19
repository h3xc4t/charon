//! Typestate markers.
//!
//! Two shapes are used throughout the crate:
//!
//! * **Simple states** are empty enums. They have no values, so they can only
//!   ever appear as type parameters.
//! * **States that carry a state of their own** are zero-sized structs with a
//!   type parameter, e.g. [`InFlight<P>`], which is in flight *and* either
//!   [`Running`] or [`Canceling`].
//!
//! Every marker trait has the private `Sealed` supertrait. `Sealed` is a
//! `pub` trait inside a private module: public enough that no private item
//! appears in a public bound (the crate denies `private_bounds` and
//! `private_interfaces`), yet unnameable from outside, so the set of states
//! a generic `impl` accepts is closed.
//!
//! ```compile_fail,E0277
//! enum Mine {}
//! impl charon::state::BufState for Mine {} // `Sealed` is not implemented
//! ```
//!
//! ```compile_fail,E0603
//! enum Mine {}
//! impl charon::state::sealed::Sealed for Mine {} // module is private
//! ```
//!
//! The bounds themselves stay nameable downstream:
//!
//! ```
//! use charon::buf::{CpuAccessible, IoBuf};
//! use charon::state::UserOwned;
//!
//! fn bytes<S: CpuAccessible, St: UserOwned>(buf: &IoBuf<S, St>) -> &[u8] {
//!     buf.as_slice()
//! }
//! ```
//!
//! Every marker derives the full trait set, so containers generic over a
//! state never pick up a bound a state cannot meet.

use core::marker::PhantomData;

mod sealed {
    // `pub` on purpose: `pub(crate)` here would put a private trait in the
    // public bounds of `BufState` and `Phase`.
    pub trait Sealed {}

    /// What the crate reads from an [`Access`](super::Access), unnameable
    /// downstream.
    pub trait AccessRule {
        /// What may back a reservation of this access.
        const BACKS: Backs;
    }

    /// What may back a reservation's granules, by its access: only memory
    /// that keeps every promise its slices make.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Backs {
        /// Anonymous memory the reservation commits, readable and
        /// writable; a file only where the caller vouched for it
        /// (`vm::Vouch`, an opt-in of tier T2).
        Anonymous,
        /// Any file, mapped readable and writable, whose pages another
        /// mapping may write or a truncation may take away, or committed
        /// anonymous memory.
        AnyFile,
        /// Only a `memfd` sealed against writing and shrinking
        /// (`F_SEAL_WRITE`, `F_SEAL_SHRINK`), mapped read-only, and only
        /// as far as it reaches: nothing writes its pages or takes them
        /// away; or any regular file where the caller vouched for it
        /// (`vm::Vouch`, T2), also mapped read-only. No anonymous memory.
        SealedFile,
    }
}

pub(crate) use sealed::Backs;

/// A lifecycle state of an [`IoBuf`](crate::buf::IoBuf).
pub trait BufState: sealed::Sealed {}

/// A [`BufState`] in which user code owns the memory and may read and write
/// it. The kernel holds no pointer into the buffer.
pub trait UserOwned: BufState {}

/// Sub-state of an operation the kernel currently owns.
pub trait Phase: sealed::Sealed {}

/// What user code may do with the memory of a
/// [`Reservation`](crate::vm::Reservation)'s granules, and so what may back
/// them.
///
/// A granule that may map a file is not loaded from:
///
/// ```compile_fail,E0277
/// use charon::buf::CpuAccessible;
/// use charon::state::KernelOnly;
/// use charon::vm::VmSlice;
///
/// fn load<S: CpuAccessible>(_: &S) {}
/// fn run(slice: &VmSlice<'_, KernelOnly>) {
///     load(slice);
/// }
/// ```
///
/// and the set of accesses is closed:
///
/// ```compile_fail,E0277
/// enum Mine {}
/// impl charon::state::Access for Mine {} // `Sealed` is not implemented
/// ```
pub trait Access: sealed::Sealed + sealed::AccessRule {}

/// An [`Access`] under which user code may load the memory.
///
/// Only the crate's accesses are readable:
///
/// ```compile_fail,E0277
/// enum Mine {}
/// impl charon::state::Readable for Mine {} // `Access` is not implemented
/// ```
pub trait Readable: Access {}

/// An [`Access`] under which user code may also store to the memory.
///
/// Only the crate's accesses are writable:
///
/// ```compile_fail,E0277
/// enum Mine {}
/// impl charon::state::Writable for Mine {} // `Readable` is not implemented
/// ```
pub trait Writable: Readable {}

/// Only the kernel reaches the memory, through its address: granules may
/// map a file, whose pages another mapping may write or a truncation may
/// take away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelOnly {}

/// Anonymous memory, which user code reads and writes; or, on the
/// caller's word ([`Vouch`](crate::vm::Vouch), an opt-in of tier T2), a
/// file mapped readable and writable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReadWrite {}

/// A sealed `memfd`, mapped read-only, which user code reads but does
/// not write; nor does the kernel, so an operation that would write it
/// (a read or a receive into it) is rejected at submit. On the caller's
/// word ([`Vouch`](crate::vm::Vouch), an opt-in of tier T2), any regular
/// file, mapped read-only the same way.
///
/// It is not writable:
///
/// ```compile_fail,E0599
/// use charon::buf::IoBuf;
/// use charon::state::{ReadOnly, Unsubmitted};
/// use charon::vm::VmSlice;
///
/// fn fill(buf: &mut IoBuf<VmSlice<'_, ReadOnly>, Unsubmitted>) {
///     buf.as_mut_slice(); // the pages are mapped read-only
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReadOnly {}

/// Not handed to the kernel; the user fills or inspects the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unsubmitted {}

/// The kernel has reported a terminal result and released the memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Completed {}

/// The operation is in flight and nobody has asked for it to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Running {}

/// Cancellation was requested; the kernel has not yet confirmed that it let
/// go of the memory. This is the "limbo" state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Canceling {}

/// The kernel owns the memory. There is no accessor in this state, and only
/// the engine can hold a value in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InFlight<P: Phase>(PhantomData<fn() -> P>);

impl sealed::Sealed for Unsubmitted {}
impl sealed::Sealed for Completed {}
impl sealed::Sealed for Running {}
impl sealed::Sealed for Canceling {}
impl<P: Phase> sealed::Sealed for InFlight<P> {}

impl sealed::Sealed for KernelOnly {}
impl sealed::Sealed for ReadWrite {}
impl sealed::Sealed for ReadOnly {}

impl sealed::AccessRule for KernelOnly {
    const BACKS: Backs = Backs::AnyFile;
}
impl sealed::AccessRule for ReadWrite {
    const BACKS: Backs = Backs::Anonymous;
}
impl sealed::AccessRule for ReadOnly {
    const BACKS: Backs = Backs::SealedFile;
}

impl Access for KernelOnly {}
impl Access for ReadWrite {}
impl Access for ReadOnly {}
impl Readable for ReadWrite {}
impl Readable for ReadOnly {}
impl Writable for ReadWrite {}

impl BufState for Unsubmitted {}
impl BufState for Completed {}
impl<P: Phase> BufState for InFlight<P> {}

impl UserOwned for Unsubmitted {}
impl UserOwned for Completed {}

impl Phase for Running {}
impl Phase for Canceling {}

// What `VmSlice`'s `MemorySource` and `CpuWritable` rest on, one line per
// marker (the set is sealed): a `Readable` access never maps just any
// file, and a `Writable` one only anonymous memory, unless the caller
// vouches for a file (`vm::Vouch`, T2), which `admits` in `vm.rs` checks
// apart from these rules.
const _: () = {
    const fn readable<A: Readable>() -> bool {
        !matches!(A::BACKS, Backs::AnyFile)
    }
    const fn writable<A: Writable>() -> bool {
        matches!(A::BACKS, Backs::Anonymous)
    }
    assert!(readable::<ReadWrite>());
    assert!(readable::<ReadOnly>());
    assert!(writable::<ReadWrite>());
};

// The trait set every marker must keep.
const _: () = {
    const fn assert_marker<T: core::fmt::Debug + Copy + Ord + core::hash::Hash + Send + Sync>() {}

    assert_marker::<Unsubmitted>();
    assert_marker::<Completed>();
    assert_marker::<Running>();
    assert_marker::<Canceling>();
    assert_marker::<InFlight<Running>>();
    assert_marker::<InFlight<Canceling>>();
    assert_marker::<KernelOnly>();
    assert_marker::<ReadWrite>();
    assert_marker::<ReadOnly>();
};
