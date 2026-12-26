//! Fallible allocation for engine state.
//!
//! The crate creates every `Vec`, `VecDeque` and `Box` through these
//! helpers, so an allocation failure is an
//! [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) error
//! instead of an abort. Clippy bans `Vec::with_capacity`,
//! `VecDeque::with_capacity`, `Box::new` and `vec!` (AGENTS.md §0).
//!
//! Stable Rust has no fallible `Box`, `Rc` or `Arc` constructor:
//! [`uninit_box`] reserves one element through `Vec::try_reserve_exact`
//! and reinterprets it. `Rc::new` and `Arc::new` stay infallible.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::MaybeUninit;

use crate::error::Error;

/// An empty `Vec` that holds `capacity` elements without reallocating.
///
/// # Errors
///
/// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) when
/// the allocator refuses or the size overflows.
pub(crate) fn vec<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)?;
    Ok(out)
}

/// An empty `VecDeque` that holds `capacity` elements without
/// reallocating.
///
/// # Errors
///
/// As [`vec`].
pub(crate) fn deque<T>(capacity: usize) -> Result<VecDeque<T>, Error> {
    let mut out = VecDeque::new();
    out.try_reserve_exact(capacity)?;
    Ok(out)
}

/// A boxed slice of `len` elements, element `i` being `fill(i)`.
///
/// # Errors
///
/// As [`vec`].
pub(crate) fn boxed_slice<T>(len: usize, fill: impl FnMut(usize) -> T) -> Result<Box<[T]>, Error> {
    let mut out = vec(len)?;
    out.extend((0..len).map(fill));
    // `try_reserve_exact` on an empty `Vec` reserves exactly `len`, so
    // `into_boxed_slice` does not shrink (reallocate).
    Ok(out.into_boxed_slice())
}

/// A boxed array of `N` elements, element `i` being `fill(i)`, built on the
/// heap rather than moved from the stack.
///
/// # Errors
///
/// As [`vec`].
pub(crate) fn boxed_array<T, const N: usize>(
    fill: impl FnMut(usize) -> T,
) -> Result<Box<[T; N]>, Error> {
    boxed_slice(N, fill)?
        .try_into()
        .map_err(|_: Box<[T]>| Error::new(crate::error::ErrorKind::OutOfMemory))
}

/// An uninitialised heap slot for one `T`; fill it with [`Box::write`].
///
/// Allocate before taking ownership of the value, so a refusal leaves the
/// caller's value intact.
///
/// # Errors
///
/// As [`vec`].
#[expect(
    unsafe_code,
    reason = "reinterprets a one-element boxed array as a box; stable Rust has no fallible Box constructor"
)]
pub(crate) fn uninit_box<T>() -> Result<Box<MaybeUninit<T>>, Error> {
    let one: Box<[MaybeUninit<T>; 1]> = boxed_array(|_| MaybeUninit::uninit())?;
    // SAFETY: `[MaybeUninit<T>; 1]` and `MaybeUninit<T>` have the same size
    // and alignment, so the allocation `one` owns is a valid `Box` allocation
    // for `MaybeUninit<T>`; a zero-sized `T` keeps the dangling pointer that
    // `Box` uses for zero-sized values.
    Ok(unsafe { Box::from_raw(Box::into_raw(one).cast::<MaybeUninit<T>>()) })
}

/// `value` on the heap.
///
/// # Errors
///
/// As [`vec`]; `value` is dropped. Use [`uninit_box`] first when the caller
/// must keep `value` on refusal.
pub(crate) fn boxed<T>(value: T) -> Result<Box<T>, Error> {
    Ok(Box::write(uninit_box()?, value))
}

#[cfg_attr(
    not(any(test, unix, feature = "crypto", feature = "quic")),
    expect(dead_code, reason = "only paths on Unix, record decryption and QUIC copy slices")
)]
/// A copy of `src` in a new `Vec`.
///
/// # Errors
///
/// As [`vec`].
pub(crate) fn to_vec<T: Clone>(src: &[T]) -> Result<Vec<T>, Error> {
    let mut out = vec(src.len())?;
    out.extend_from_slice(src);
    Ok(out)
}

/// A copy of `src` in a new `String`.
///
/// # Errors
///
/// As [`vec`].
pub(crate) fn string(src: &str) -> Result<String, Error> {
    let mut out = String::new();
    out.try_reserve_exact(src.len())?;
    out.push_str(src);
    Ok(out)
}

#[cfg(test)]
#[path = "../tests/unit/portable/fallible.rs"]
mod tests;
