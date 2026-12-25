//! Allocations that report a lack of memory instead of ending the process.

use alloc::collections::VecDeque;
use core::mem::MaybeUninit;

use charon::error::{Error, ErrorKind};

pub(crate) const NO_MEMORY: Error = Error::new(ErrorKind::OutOfMemory);

/// A list of `len` values.
pub(crate) fn vec<T>(len: usize, make: impl FnMut() -> T) -> Result<Vec<T>, Error> {
    let mut list = list(len)?;
    list.extend(core::iter::repeat_with(make).take(len));
    Ok(list)
}

/// An empty list with room for `capacity` values.
pub(crate) fn list<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut list = Vec::new();
    list.try_reserve_exact(capacity).map_err(|_| NO_MEMORY)?;
    Ok(list)
}

/// An empty queue with room for `capacity` values.
pub(crate) fn deque<T>(capacity: usize) -> Result<VecDeque<T>, Error> {
    let mut queue = VecDeque::new();
    queue.try_reserve_exact(capacity).map_err(|_| NO_MEMORY)?;
    Ok(queue)
}

/// Room for one value, to fill with [`Box::write`].
pub(crate) fn room<T>() -> Result<Box<MaybeUninit<T>>, Error> {
    let one = vec(1, MaybeUninit::<T>::uninit)?.into_boxed_slice();
    #[expect(unsafe_code, reason = "stable Rust has no fallible `Box`")]
    // SAFETY: the slice has one element, so its allocation is that of one `MaybeUninit<T>`.
    Ok(unsafe { Box::from_raw(Box::into_raw(one).cast::<MaybeUninit<T>>()) })
}
