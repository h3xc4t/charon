//! Byte streams on a [`Handle`](super::Handle), and how their operations end.
//!
//! A read or write takes its buffer and gives it back with the number of bytes.
//! It starts when the method is called, not when the future is polled.
//!
//! # Dropping a future
//!
//! This asks to cancel the operation. If the operation was faster, its effect
//! stays: bytes that a dropped read took from a socket or pipe are lost, and a
//! dropped write may have sent some of its bytes. [`Chunks`] keeps its
//! operation between two items, so dropping [`Chunks::next`] loses nothing.
//!
//! # Limits
//!
//! Each operation that has not ended takes one of the places of the engine
//! ([`Config::capacity`](crate::engine::Config::capacity)), also a read that
//! waits for a silent peer. An operation without a place fails with
//! [`ErrorKind::Busy`] and gives its buffer back.

use core::fmt;
use core::future::{Future, poll_fn};
use core::num::NonZeroU32;
use core::pin::Pin;
use core::task::{Context, Poll, ready};

use super::handle::{Finished, Submission, polled_again};
use crate::buf::{Heap, IoBuf};
use crate::error::{Error, ErrorKind};
use crate::num::{u64_from_usize, usize_from};
use crate::op::{CancelEffect, Done, FailureEffect, TerminalOutcome};
use crate::state::{Completed, Unsubmitted};

/// The bytes that an operation moved, and its buffer.
pub type Transferred = (usize, IoBuf<Heap, Completed>);

/// Why an operation failed, and what it did all the same.
#[derive(Debug)]
pub struct Failure {
    /// The error. [`ErrorKind::Canceled`] if it was canceled or its engine
    /// ended.
    pub error: Error,
    /// What the operation did.
    /// [`FailureEffect::Uncertain`] if the engine ended without it.
    pub outcome: TerminalOutcome,
    /// The buffer of a read or write. `None` if the engine ended without the
    /// operation, and for operations without a buffer.
    pub buf: Option<IoBuf<Heap, Completed>>,
}

impl Failure {
    /// Refused before it had an effect.
    pub(super) const fn refused(error: Error) -> Self {
        let outcome = TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect };
        Self { error, outcome, buf: None }
    }

    /// The engine ended without the operation.
    pub(super) const fn abandoned(error: Error) -> Self {
        let outcome = TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
        Self { error, outcome, buf: None }
    }

    /// Counts the bytes of the operations before this one.
    fn after(mut self, sent: usize) -> Self {
        let sum = |count| {
            let sent = u32::try_from(sent).unwrap_or(u32::MAX);
            NonZeroU32::new(sent.saturating_add(count))
        };
        match &mut self.outcome {
            TerminalOutcome::Failed { effect, .. } => match *effect {
                FailureEffect::NoEffect => {
                    *effect = sum(0).map_or(*effect, FailureEffect::Partial);
                }
                FailureEffect::Partial(count) => {
                    *effect = sum(count.get()).map_or(*effect, FailureEffect::Partial);
                }
                FailureEffect::PartialLoss { .. } | FailureEffect::Uncertain => {}
            },
            TerminalOutcome::Canceled(effect) => match *effect {
                CancelEffect::NoEffect => {
                    *effect = sum(0).map_or(*effect, CancelEffect::Partial);
                }
                CancelEffect::Partial(count) => {
                    *effect = sum(count.get()).map_or(*effect, CancelEffect::Partial);
                }
                CancelEffect::PartialLoss { .. }
                | CancelEffect::Committed
                | CancelEffect::Uncertain => {}
            },
            TerminalOutcome::Completed(_) => {}
        }
        self
    }

    fn with(mut self, buf: IoBuf<Heap, Completed>) -> Self {
        self.buf = Some(buf);
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl core::error::Error for Failure {}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        failure.error
    }
}

impl From<Failure> for std::io::Error {
    fn from(failure: Failure) -> Self {
        failure.error.into()
    }
}

/// What an operation returned that cannot return anything else.
#[cold]
pub(super) const fn mismatched() -> Failure {
    Failure::abandoned(Error::new(ErrorKind::Other))
}

/// The error of a future that was refused, once.
pub(super) fn refusal(failure: &mut Option<Failure>) -> Failure {
    failure.take().unwrap_or_else(|| polled_again())
}

/// Splits what ended well from what did not.
pub(super) fn check(ended: Result<Finished, Error>) -> Result<(u32, Done<Heap>), Failure> {
    let Finished { outcome, done } = ended.map_err(Failure::abandoned)?;
    match outcome.to_result() {
        Ok(count) => Ok((count, done)),
        Err(error) => {
            let buf = into_buf(done);
            Err(Failure { error, outcome, buf })
        }
    }
}

/// Waits for an operation that has no buffer.
pub(super) async fn finish<P>(
    submitted: Result<Submission, (Error, P)>,
) -> Result<Done<Heap>, Failure> {
    let submission = submitted.map_err(|(error, _payload)| Failure::refused(error))?;
    check(submission.await).map(|(_, done)| done)
}

#[expect(clippy::wildcard_enum_match_arm, reason = "only these have the one buffer of a transfer")]
pub(super) fn into_buf(done: Done<Heap>) -> Option<IoBuf<Heap, Completed>> {
    match done {
        Done::Read(buf) | Done::Write(buf) | Done::Recv(buf) | Done::Send(buf) => Some(buf),
        Done::RecvMsg { mut bufs, .. } | Done::SendMsg(mut bufs) => bufs.pop(),
        other => {
            other.discard();
            None
        }
    }
}

#[derive(Debug)]
enum State {
    Running(Submission),
    Refused(Option<Failure>),
}

/// The future of a read or write.
#[derive(Debug)]
#[must_use = "dropping it asks to cancel the operation"]
pub struct Transfer {
    state: State,
    /// The buffer of an empty datagram, which the operation does not name.
    kept: Option<IoBuf<Heap, Completed>>,
}

impl Transfer {
    pub(super) fn read(submitted: Result<Submission, (Error, IoBuf<Heap, Unsubmitted>)>) -> Self {
        Self::new(submitted, IoBuf::unread)
    }

    pub(super) fn write(submitted: Result<Submission, (Error, IoBuf<Heap, Unsubmitted>)>) -> Self {
        Self::new(submitted, IoBuf::unsent)
    }

    fn new(
        submitted: Result<Submission, (Error, IoBuf<Heap, Unsubmitted>)>,
        give_back: fn(IoBuf<Heap, Unsubmitted>) -> IoBuf<Heap, Completed>,
    ) -> Self {
        let state = match submitted {
            Ok(submission) => State::Running(submission),
            Err((error, buf)) => State::Refused(Some(Failure::refused(error).with(give_back(buf)))),
        };
        Self { state, kept: None }
    }

    /// An operation without a buffer, which `buf` did not fit.
    pub(super) fn empty(
        submitted: Result<Submission, (Error, ())>,
        buf: IoBuf<Heap, Unsubmitted>,
    ) -> Self {
        let state = match submitted {
            Ok(submission) => State::Running(submission),
            Err((error, ())) => State::Refused(Some(Failure::refused(error))),
        };
        Self { state, kept: Some(buf.unsent()) }
    }

    /// Asks to cancel the operation. The future still tells how it ended, and
    /// gives its buffer back.
    pub fn cancel(&self) {
        if let State::Running(submission) = &self.state {
            submission.cancel();
        }
    }
}

impl Future for Transfer {
    type Output = Result<Transferred, Failure>;

    /// # Panics
    ///
    /// If it is polled after it was ready.
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let ended = match &mut self.state {
            State::Running(submission) => check(ready!(Pin::new(submission).poll(context))),
            State::Refused(failure) => Err(refusal(failure)),
        };
        let kept = self.kept.take();
        Poll::Ready(match ended {
            Ok((count, done)) => match into_buf(done).or(kept) {
                Some(buf) => Ok((usize_from(count), buf)),
                None => Err(mismatched()),
            },
            Err(mut failure) => {
                failure.buf = failure.buf.or(kept);
                Err(failure)
            }
        })
    }
}

mod sealed {
    /// Seals the traits of byte streams.
    pub trait Sealed {
        /// Tells the other end that no more bytes come, where that is possible
        /// without closing.
        #[cfg(any(feature = "futures", feature = "tokio"))]
        fn end_writes(&self) -> Option<Result<super::Submission, super::Error>> {
            None
        }
    }
}
pub(super) use sealed::Sealed;

#[cfg(any(feature = "futures", feature = "tokio"))]
pub use super::buffered::Buffered;

/// What bytes can be read from: a connection, the reading end of a pipe, or a
/// file.
pub trait ByteSource: Sealed {
    /// Reads up to the capacity of `buf`. No bytes mean the end, unless `buf`
    /// has no capacity.
    ///
    /// A file is read at `position`. A stream has no positions and gives the
    /// next bytes.
    fn read_from(&self, position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer;

    /// Everything from the current position, or from the start of a file, in
    /// buffers of up to `capacity` bytes.
    fn chunks(self, capacity: usize) -> Chunks<Self>
    where
        Self: Sized,
    {
        Chunks { source: self, capacity, position: 0, reading: None, ended: false }
    }
}

/// What bytes can be written to: a connection, the writing end of a pipe, or a
/// file.
pub trait ByteSink: Sealed {
    /// Writes the filled part of `buf`, or its beginning.
    ///
    /// A file is written at `position`. A stream has no positions and takes
    /// the bytes after those that came before.
    fn write_to(&self, position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer;

    /// Writes all of the filled part of `buf`, with as many operations as it
    /// takes. Copies what is left after a short write.
    ///
    /// # Errors
    ///
    /// Those of [`write_to`](Self::write_to). The outcome counts the bytes of
    /// all operations. [`ErrorKind::Other`] if a write took no bytes.
    fn write_all_to(
        &self,
        position: u64,
        buf: IoBuf<Heap, Unsubmitted>,
    ) -> impl Future<Output = Result<IoBuf<Heap, Completed>, Failure>> + Send
    where
        Self: Sync,
    {
        write_all(self, position, buf)
    }
}

async fn write_all<T: ByteSink + Sync + ?Sized>(
    sink: &T,
    position: u64,
    buf: IoBuf<Heap, Unsubmitted>,
) -> Result<IoBuf<Heap, Completed>, Failure> {
    let (mut sent, whole) = sink.write_to(position, buf).await?;
    while let Some(rest) = whole.as_slice().get(sent..).filter(|rest| !rest.is_empty()) {
        let copied = IoBuf::try_heap(rest.len()).map(|mut copy| {
            copy.put_slice(rest);
            copy
        });
        let next = match copied {
            // Within the length of a buffer, so the sum fits.
            Ok(copy) => sink.write_to(position.saturating_add(u64_from_usize(sent)), copy).await,
            Err(error) => Err(Failure::refused(error)),
        };
        match next {
            Ok((0, _)) => {
                let failure = Failure::refused(Error::new(ErrorKind::Other));
                return Err(failure.after(sent).with(whole));
            }
            Ok((count, _)) => sent = sent.saturating_add(count),
            Err(failure) => return Err(failure.after(sent).with(whole)),
        }
    }
    Ok(whole)
}

/// The [`chunks`](ByteSource::chunks) of a source, in order.
///
/// It starts a read when it is asked for a chunk. With the feature `futures` it is a `futures_core::Stream`.
#[derive(Debug)]
#[must_use = "it reads only when asked for the next chunk"]
pub struct Chunks<T> {
    source: T,
    capacity: usize,
    position: u64,
    /// Kept between two polls, so that no bytes are lost.
    reading: Option<Transfer>,
    ended: bool,
}

impl<T: ByteSource> Chunks<T> {
    /// The next chunk, or `None` at the end and after an error other than
    /// [`ErrorKind::Busy`].
    ///
    /// Dropping the future loses no bytes: the read goes on, and the next call
    /// waits for it.
    ///
    /// # Errors
    ///
    /// Those of [`read_from`](ByteSource::read_from), and
    /// [`ErrorKind::OutOfMemory`] without memory for a buffer.
    pub async fn next(&mut self) -> Option<Result<IoBuf<Heap, Completed>, Failure>> {
        poll_fn(|context| self.poll_chunk(context)).await
    }

    pub(super) fn poll_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<IoBuf<Heap, Completed>, Failure>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let mut reading = match self.reading.take() {
            Some(reading) => reading,
            None => match IoBuf::try_heap(self.capacity) {
                Ok(buf) => self.source.read_from(self.position, buf),
                Err(error) => return Poll::Ready(Some(Err(Failure::refused(error)))),
            },
        };
        let Poll::Ready(read) = Pin::new(&mut reading).poll(context) else {
            self.reading = Some(reading);
            return Poll::Pending;
        };
        Poll::Ready(match read {
            Ok((0, _)) => {
                self.ended = true;
                None
            }
            Ok((count, buf)) => {
                self.position = self.position.saturating_add(u64_from_usize(count));
                Some(Ok(buf))
            }
            Err(failure) => {
                self.ended = failure.error.kind() != ErrorKind::Busy;
                Some(Err(failure))
            }
        })
    }
}
