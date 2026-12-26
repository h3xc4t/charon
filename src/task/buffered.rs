//! The traits of `futures-io`, `futures-core` and Tokio.
//!
//! `poll_read` and `poll_write` borrow the buffer of their caller, which the
//! kernel must not use after they return. So [`Buffered`] has buffers of its
//! own and copies.

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use super::handle::Submission;
use super::io::{ByteSink, ByteSource, Transfer, check};
use crate::buf::{Heap, IoBuf};
use crate::error::{Error, ErrorKind};
use crate::num::u64_from_usize;
use crate::state::Completed;

/// A byte stream or file with the traits `AsyncRead`, `AsyncBufRead` and
/// `AsyncWrite` of `futures-io` (feature `futures`) and of Tokio (feature
/// `tokio`).
///
/// # Reading
///
/// It reads ahead, up to its capacity. A dropped read loses nothing: the
/// operation goes on, and the next read gets its bytes.
///
/// # Writing
///
/// A write copies up to the capacity, starts the operation and returns. Its
/// error comes with the next write, flush or shutdown. As with
/// [`std::io::BufWriter`], flush before dropping it: the last write is canceled
/// otherwise.
///
/// Closing or shutting down flushes, and then ends the sending direction of a
/// connection. A pipe ends when the last clone of its writer is dropped.
///
/// # Files
///
/// Reads and writes have a position each, which starts at 0 or where
/// [`at`](Self::at) puts it.
#[derive(Debug)]
pub struct Buffered<T> {
    inner: T,
    capacity: usize,
    read_position: u64,
    write_position: u64,
    reading: Option<Transfer>,
    /// What was read. The first `taken` bytes have been given out.
    filled: Option<IoBuf<Heap, Completed>>,
    taken: usize,
    writing: Option<Transfer>,
    /// The buffer of the last write.
    spare: Option<IoBuf<Heap, Completed>>,
    closing: Option<Submission>,
    closed: bool,
}

impl<T> Buffered<T> {
    /// Allocates one buffer of `capacity` bytes at the first read and one at
    /// the first write.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `capacity` is zero.
    pub fn new(inner: T, capacity: usize) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Self {
            inner,
            capacity,
            read_position: 0,
            write_position: 0,
            reading: None,
            filled: None,
            taken: 0,
            writing: None,
            spare: None,
            closing: None,
            closed: false,
        })
    }

    /// Reads and writes a file from `position` on. For use before the first
    /// read or write.
    #[must_use]
    pub const fn at(mut self, position: u64) -> Self {
        self.read_position = position;
        self.write_position = position;
        self
    }

    /// The stream or file.
    #[must_use]
    pub const fn get_ref(&self) -> &T {
        &self.inner
    }

    /// The bytes that were read ahead.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        let filled = self.filled.as_ref().map_or_default(IoBuf::as_slice);
        filled.get(self.taken..).unwrap_or_default()
    }

    /// The stream or file. Loses [`buffer`](Self::buffer), and cancels a read
    /// or write in progress.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }

    const fn take(&mut self, count: usize) {
        self.taken = self.taken.saturating_add(count);
    }
}

impl<T: ByteSource> Buffered<T> {
    /// Waits until bytes are there, or the end.
    fn poll_fill(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.buffer().is_empty() {
            return Poll::Ready(Ok(()));
        }
        let reading = if let Some(reading) = &mut self.reading {
            reading
        } else {
            let buf = match self.filled.take() {
                Some(buf) => buf.reset(),
                None => IoBuf::try_heap(self.capacity)?,
            };
            self.taken = 0;
            self.reading.insert(self.inner.read_from(self.read_position, buf))
        };
        let read = ready!(Pin::new(reading).poll(context));
        self.reading = None;
        let (count, buf) = read?;
        self.read_position = self.read_position.saturating_add(u64_from_usize(count));
        self.filled = Some(buf);
        Poll::Ready(Ok(()))
    }
}

impl<T: ByteSink> Buffered<T> {
    /// Waits until the last write has ended.
    fn poll_written(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(writing) = &mut self.writing {
            let written = ready!(Pin::new(writing).poll(context));
            self.writing = None;
            let (count, buf) = written?;
            self.write_position = self.write_position.saturating_add(u64_from_usize(count));
            if count >= buf.len() {
                self.spare = Some(buf);
                break;
            }
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let mut rest = buf.reset();
            let left = rest.len().saturating_sub(count);
            rest.as_mut_slice().copy_within(count.., 0);
            rest.set_len(left);
            self.writing = Some(self.inner.write_to(self.write_position, rest));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_put(&mut self, context: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_written(context))?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut buf = match self.spare.take() {
            Some(buf) => buf.reset(),
            None => IoBuf::try_heap(self.capacity)?,
        };
        buf.clear();
        let count = buf.put_slice(bytes);
        self.writing = Some(self.inner.write_to(self.write_position, buf));
        Poll::Ready(Ok(count))
    }

    fn poll_end(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_written(context))?;
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        let closing = match &mut self.closing {
            Some(closing) => closing,
            None => match self.inner.end_writes() {
                Some(submitted) => self.closing.insert(submitted?),
                None => return Poll::Ready(Ok(())),
            },
        };
        let ended = check(ready!(Pin::new(closing).poll(context)));
        self.closing = None;
        match ended {
            // The peer was faster.
            Err(failure) if failure.error.kind() != ErrorKind::NotConnected => {
                Poll::Ready(Err(failure.into()))
            }
            Ok(_) | Err(_) => {
                self.closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(feature = "futures")]
mod futures {
    use futures_core::Stream;
    use futures_io::{AsyncBufRead, AsyncRead, AsyncWrite};
    use std::time::Instant;

    use super::{
        Buffered, ByteSink, ByteSource, Completed, Context, Heap, IoBuf, Pin, Poll, io, ready,
    };
    use crate::task::io::{Chunks, Failure};
    use crate::task::net::{Datagram, Datagrams, Incoming};
    use crate::task::time::Interval;

    impl<T: ByteSource + Unpin> AsyncRead for Buffered<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            into: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if into.is_empty() {
                return Poll::Ready(Ok(0));
            }
            ready!(self.poll_fill(context))?;
            let count = io::Read::read(&mut self.buffer(), into)?;
            self.take(count);
            Poll::Ready(Ok(count))
        }
    }

    impl<T: ByteSource + Unpin> AsyncBufRead for Buffered<T> {
        fn poll_fill_buf(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<&[u8]>> {
            let this = self.get_mut();
            ready!(this.poll_fill(context))?;
            Poll::Ready(Ok(this.buffer()))
        }

        fn consume(mut self: Pin<&mut Self>, count: usize) {
            self.take(count);
        }
    }

    impl<T: ByteSink + Unpin> AsyncWrite for Buffered<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_put(context, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_written(context)
        }

        fn poll_close(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_end(context)
        }
    }

    impl<T: ByteSource + Unpin> Stream for Chunks<T> {
        type Item = Result<IoBuf<Heap, Completed>, Failure>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.poll_chunk(context)
        }
    }

    impl<S> Stream for Incoming<S> {
        type Item = Result<S, Failure>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.poll_connection(context)
        }
    }

    impl Stream for Datagrams {
        type Item = Result<Datagram, Failure>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.poll_datagram(context)
        }
    }

    impl Stream for Interval {
        type Item = Result<Instant, Failure>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.poll_tick(context).map(Some)
        }
    }
}

#[cfg(feature = "tokio")]
mod tokio {
    use ::tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

    use super::{Buffered, ByteSink, ByteSource, Context, Pin, Poll, io, ready};

    impl<T: ByteSource + Unpin> AsyncRead for Buffered<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            into: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if into.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_fill(context))?;
            let ready = self.buffer();
            let count = ready.len().min(into.remaining());
            into.put_slice(ready.get(..count).unwrap_or_default());
            self.take(count);
            Poll::Ready(Ok(()))
        }
    }

    impl<T: ByteSource + Unpin> AsyncBufRead for Buffered<T> {
        fn poll_fill_buf(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<&[u8]>> {
            let this = self.get_mut();
            ready!(this.poll_fill(context))?;
            Poll::Ready(Ok(this.buffer()))
        }

        fn consume(mut self: Pin<&mut Self>, count: usize) {
            self.take(count);
        }
    }

    impl<T: ByteSink + Unpin> AsyncWrite for Buffered<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_put(context, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_written(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_end(context)
        }
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_buffered.rs"]
mod tests;
