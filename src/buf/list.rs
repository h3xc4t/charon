//! The buffers of one vectored operation.

use alloc::vec::{self, Vec};
use core::ops::{Deref, DerefMut};
use core::{fmt, option, slice};

use super::{IoBuf, KernelSource, OpaqueSource};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::MAX_IOV;
use crate::state::{
    BufState, Canceling, Completed, InFlight, Phase, Running, Unsubmitted, UserOwned,
};

/// Up to [`MAX_IOV`] buffers that one operation fills or drains in order.
///
/// The first buffer is stored in the list. A second one moves both to the
/// heap, so an operation with one buffer allocates nothing. The list comes back
/// with the completion, and [`reset`](Self::reset) keeps its memory for the
/// next operation.
pub struct IoBufs<S: OpaqueSource, St: BufState>(Repr<S, St>);

enum Repr<S: OpaqueSource, St: BufState> {
    Inline(Option<IoBuf<S, St>>),
    Heap(Vec<IoBuf<S, St>>),
}

impl<S: OpaqueSource, St: BufState> IoBufs<S, St> {
    /// The same buffers in another state, in the same memory.
    fn retag<To: BufState>(self) -> IoBufs<S, To> {
        IoBufs(match self.0 {
            Repr::Inline(buf) => Repr::Inline(buf.map(IoBuf::retag)),
            Repr::Heap(bufs) => {
                let (ptr, len, capacity) = bufs.into_raw_parts();
                // SAFETY: the parts are those of a `Vec` given up just now.
                // `IoBuf` is `repr(C)` and names its state only in a
                // `PhantomData`, so both element types have one layout and
                // the same valid values.
                Repr::Heap(unsafe {
                    Vec::from_raw_parts(ptr.cast::<IoBuf<S, To>>(), len, capacity)
                })
            }
        })
    }
}

impl<S: OpaqueSource, St: UserOwned> IoBufs<S, St> {
    /// An empty list, without an allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self(Repr::Inline(None))
    }

    /// An empty list that takes `capacity` buffers without another allocation.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for more than [`MAX_IOV`], and
    /// [`ErrorKind::OutOfMemory`].
    pub fn try_with_capacity(capacity: usize) -> Result<Self, Error> {
        match capacity {
            0 | 1 => Ok(Self::new()),
            2..=MAX_IOV => crate::fallible::vec(capacity).map(|bufs| Self(Repr::Heap(bufs))),
            _ => Err(Error::new(ErrorKind::InvalidInput)),
        }
    }

    /// The list of `bufs`.
    ///
    /// # Errors
    ///
    /// Those of [`push`](Self::push). The buffers are dropped then.
    pub fn try_from_iter(bufs: impl IntoIterator<Item = IoBuf<S, St>>) -> Result<Self, Error> {
        let mut list = Self::new();
        for buf in bufs {
            list.push(buf).map_err(|(error, _buf)| error)?;
        }
        Ok(list)
    }

    /// Adds `buf` at the end.
    ///
    /// # Errors
    ///
    /// Gives `buf` back with [`ErrorKind::InvalidInput`] if the list has
    /// [`MAX_IOV`] buffers, or with [`ErrorKind::OutOfMemory`].
    pub fn push(&mut self, buf: IoBuf<S, St>) -> Result<(), (Error, IoBuf<S, St>)> {
        if self.len() >= MAX_IOV {
            return Err((Error::new(ErrorKind::InvalidInput), buf));
        }
        match &mut self.0 {
            Repr::Inline(slot @ None) => *slot = Some(buf),
            Repr::Inline(slot @ Some(_)) => {
                let mut bufs = match crate::fallible::vec(4) {
                    Ok(bufs) => bufs,
                    Err(error) => return Err((error, buf)),
                };
                bufs.extend(slot.take());
                bufs.push(buf);
                self.0 = Repr::Heap(bufs);
            }
            Repr::Heap(bufs) => {
                if let Err(error) = bufs.try_reserve(1) {
                    return Err((error.into(), buf));
                }
                bufs.push(buf);
            }
        }
        Ok(())
    }

    /// Takes the last buffer out.
    pub fn pop(&mut self) -> Option<IoBuf<S, St>> {
        match &mut self.0 {
            Repr::Inline(buf) => buf.take(),
            Repr::Heap(bufs) => bufs.pop(),
        }
    }

    /// Drops the buffers and keeps the memory of the list.
    pub fn clear(&mut self) {
        match &mut self.0 {
            Repr::Inline(buf) => *buf = None,
            Repr::Heap(bufs) => bufs.clear(),
        }
    }
}

impl<S: OpaqueSource> IoBufs<S, Completed> {
    /// Makes the buffers submittable again, as [`IoBuf::reset`] does, and keeps
    /// the memory of the list.
    #[must_use]
    pub fn reset(self) -> IoBufs<S, Unsubmitted> {
        self.retag()
    }
}

impl<S: KernelSource> IoBufs<S, Unsubmitted> {
    pub(crate) fn submit(self) -> IoBufs<S, InFlight<Running>> {
        self.retag()
    }

    /// As [`IoBuf::unsent`].
    pub(crate) fn unsent(self) -> IoBufs<S, Completed> {
        self.retag()
    }

    /// As [`IoBuf::unread`].
    pub(crate) fn unread(mut self) -> IoBufs<S, Completed> {
        for buf in &mut *self {
            buf.len = 0;
        }
        self.retag()
    }
}

impl<S: KernelSource> IoBufs<S, InFlight<Running>> {
    pub(crate) fn cancel(self) -> IoBufs<S, InFlight<Canceling>> {
        self.retag()
    }
}

impl<S: KernelSource, P: Phase> IoBufs<S, InFlight<P>> {
    /// Takes the memory back from the kernel.
    ///
    /// # Safety
    ///
    /// That of [`IoBuf::complete`], for each buffer.
    pub(crate) unsafe fn complete(self) -> IoBufs<S, Completed> {
        self.retag()
    }

    /// As [`complete`](Self::complete), and records `total` bytes written to
    /// the buffers from first to last.
    ///
    /// # Safety
    ///
    /// That of [`IoBuf::complete_with_len`], for each buffer and its share.
    pub(crate) unsafe fn complete_with_total(mut self, total: u32) -> IoBufs<S, Completed> {
        let mut rest = usize_from(total);
        for buf in &mut *self {
            let share = rest.min(buf.source.capacity());
            rest = rest.saturating_sub(share);
            buf.record(share);
        }
        self.retag()
    }
}

impl<S: OpaqueSource, St: BufState> Deref for IoBufs<S, St> {
    type Target = [IoBuf<S, St>];

    fn deref(&self) -> &Self::Target {
        match &self.0 {
            Repr::Inline(buf) => buf.as_slice(),
            Repr::Heap(bufs) => bufs,
        }
    }
}

impl<S: OpaqueSource, St: BufState> DerefMut for IoBufs<S, St> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.0 {
            Repr::Inline(buf) => buf.as_mut_slice(),
            Repr::Heap(bufs) => bufs,
        }
    }
}

impl<S: OpaqueSource, St: UserOwned> Default for IoBufs<S, St> {
    fn default() -> Self {
        Self::new()
    }
}

/// A list of one buffer, without an allocation.
impl<S: OpaqueSource, St: UserOwned> From<IoBuf<S, St>> for IoBufs<S, St> {
    fn from(buf: IoBuf<S, St>) -> Self {
        Self(Repr::Inline(Some(buf)))
    }
}

impl<S: OpaqueSource, St: BufState> fmt::Debug for IoBufs<S, St> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// The buffers of an [`IoBufs`], from first to last.
#[derive(Debug)]
pub struct IntoIter<S: OpaqueSource, St: UserOwned>(Iter<S, St>);

#[derive(Debug)]
enum Iter<S: OpaqueSource, St: UserOwned> {
    Inline(option::IntoIter<IoBuf<S, St>>),
    Heap(vec::IntoIter<IoBuf<S, St>>),
}

impl<S: OpaqueSource, St: UserOwned> Iterator for IntoIter<S, St> {
    type Item = IoBuf<S, St>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Iter::Inline(buf) => buf.next(),
            Iter::Heap(bufs) => bufs.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Iter::Inline(buf) => buf.size_hint(),
            Iter::Heap(bufs) => bufs.size_hint(),
        }
    }
}

impl<S: OpaqueSource, St: UserOwned> ExactSizeIterator for IntoIter<S, St> {}

impl<S: OpaqueSource, St: UserOwned> IntoIterator for IoBufs<S, St> {
    type Item = IoBuf<S, St>;
    type IntoIter = IntoIter<S, St>;

    fn into_iter(self) -> Self::IntoIter {
        IntoIter(match self.0 {
            Repr::Inline(buf) => Iter::Inline(buf.into_iter()),
            Repr::Heap(bufs) => Iter::Heap(bufs.into_iter()),
        })
    }
}

impl<'a, S: OpaqueSource, St: BufState> IntoIterator for &'a IoBufs<S, St> {
    type Item = &'a IoBuf<S, St>;
    type IntoIter = slice::Iter<'a, IoBuf<S, St>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, S: OpaqueSource, St: BufState> IntoIterator for &'a mut IoBufs<S, St> {
    type Item = &'a mut IoBuf<S, St>;
    type IntoIter = slice::IterMut<'a, IoBuf<S, St>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

const _: () = assert!(
    size_of::<IoBufs<super::Heap, Unsubmitted>>()
        <= size_of::<IoBuf<super::Heap, Unsubmitted>>() + size_of::<usize>(),
    "a list is about as large as one buffer"
);

#[cfg(test)]
#[path = "../../tests/unit/portable/buf/list.rs"]
mod tests;
