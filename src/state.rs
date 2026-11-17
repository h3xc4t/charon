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
}

/// A lifecycle state of an [`IoBuf`](crate::buf::IoBuf).
pub trait BufState: sealed::Sealed {}

/// A [`BufState`] in which user code owns the memory and may read and write
/// it. The kernel holds no pointer into the buffer.
pub trait UserOwned: BufState {}

/// Sub-state of an operation the kernel currently owns.
pub trait Phase: sealed::Sealed {}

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

impl BufState for Unsubmitted {}
impl BufState for Completed {}
impl<P: Phase> BufState for InFlight<P> {}

impl UserOwned for Unsubmitted {}
impl UserOwned for Completed {}

impl Phase for Running {}
impl Phase for Canceling {}

// The trait set every marker must keep.
const _: () = {
    const fn assert_marker<T: core::fmt::Debug + Copy + Ord + core::hash::Hash + Send + Sync>() {}

    assert_marker::<Unsubmitted>();
    assert_marker::<Completed>();
    assert_marker::<Running>();
    assert_marker::<Canceling>();
    assert_marker::<InFlight<Running>>();
    assert_marker::<InFlight<Canceling>>();
};
