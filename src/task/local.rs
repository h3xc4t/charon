//! An engine in a task, without a thread between it and the executor.
#![cfg_attr(
    feature = "tokio",
    expect(unsafe_code, reason = "Tokio takes a descriptor on the promise that it stays open")
)]

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::os::fd::OwnedFd;

use super::handle::{Handle, Reactor, drive};
use crate::buf::Heap;
use crate::engine::Engine;
use crate::error::Error;

#[cfg(feature = "tokio")]
struct Tokio<'a> {
    descriptor: ::tokio::io::unix::AsyncFd<OwnedFd>,
    /// Whether a readiness was reported and forgotten since the last look at
    /// the descriptor. Tokio reports only changes, and the engine may have left
    /// events for its next turn.
    forgotten: bool,
    sleep: Pin<&'a mut ::tokio::time::Sleep>,
}

#[cfg(feature = "tokio")]
fn is_readable(descriptor: &OwnedFd) -> Result<bool, Error> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut wanted = [PollFd::new(descriptor, PollFlags::IN)];
    match poll(&mut wanted, Some(&Timespec::default())) {
        Ok(ready) => Ok(ready != 0),
        Err(rustix::io::Errno::INTR) => Ok(true),
        Err(errno) => Err(errno.into()),
    }
}

#[cfg(feature = "tokio")]
impl Reactor for Tokio<'_> {
    fn poll_ready(
        &mut self,
        timeout: Option<Duration>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        if let Poll::Ready(ready) = self.descriptor.poll_read_ready(context) {
            ready?.clear_ready();
            self.forgotten = true;
            return Poll::Ready(Ok(()));
        }
        if core::mem::take(&mut self.forgotten) && is_readable(self.descriptor.get_ref())? {
            self.forgotten = true;
            return Poll::Ready(Ok(()));
        }
        let Some(timeout) = timeout else { return Poll::Pending };
        let now = ::tokio::time::Instant::now();
        let Some(deadline) = now.checked_add(timeout) else { return Poll::Pending };
        self.sleep.as_mut().reset(deadline);
        self.sleep.as_mut().poll(context).map(Ok)
    }
}

/// Runs `engine` in the task that polls this future, on Tokio's reactor, until
/// `main` has ended.
///
/// The [`Handle`] that `main` gets is the same as that of an
/// [`EngineThread`](super::EngineThread), so tasks that `main` spawns can use
/// it. The engine moves on only while this future is polled: give it to
/// `block_on` and use a runtime with one thread, whose tasks then share the
/// thread with the engine. A runtime with more threads works too, but its
/// tasks wake each other across threads.
///
/// When `main` has ended, what still runs is canceled and waited for. Dropping
/// this future ends the futures of the handle with
/// [`ErrorKind::Canceled`](crate::error::ErrorKind::Canceled) and cancels their
/// operations. The engine can then be driven again, but keeps the descriptors
/// of the handle open until its scope ends.
///
/// Completions of operations submitted to `engine` directly are discarded.
///
/// In place of an engine thread this saves two changes of thread per
/// operation, which pays off on Linux with few operations at a time
/// and is slower than the thread on macOS (`docs/architecture.md`).
///
#[doc = include_str!("../../tests/doctest/examples/unix/task/drive_on_tokio.md")]
///
/// # Errors
///
/// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported) if the
/// engine has no descriptor to wait on: with `poll`, `/dev/poll` or the pool
/// alone. The error of a failed wait.
///
/// # Panics
///
/// Outside a Tokio runtime with I/O and time enabled.
#[cfg(feature = "tokio")]
pub async fn drive_on_tokio<F: Future>(
    engine: &mut Engine<'_, Heap>,
    main: impl FnOnce(Handle) -> F,
) -> Result<F::Output, Error> {
    use ::tokio::io::{Interest, unix::AsyncFd};

    let descriptor = engine.task_descriptor()?;
    // SAFETY: the `AsyncFd` owns the `OwnedFd`, which keeps one descriptor open
    // until it is dropped.
    let registered = unsafe { AsyncFd::register_with_interest(descriptor, Interest::READABLE) };
    let descriptor = registered.map_err(std::io::Error::from)?;
    let sleep = core::pin::pin!(::tokio::time::sleep(Duration::ZERO));
    drive(engine, Tokio { descriptor, forgotten: false, sleep }, main).await
}

#[cfg(feature = "async-io")]
struct AsyncIo {
    descriptor: ::async_io::Async<OwnedFd>,
    timer: ::async_io::Timer,
}

#[cfg(feature = "async-io")]
impl Reactor for AsyncIo {
    fn poll_ready(
        &mut self,
        timeout: Option<Duration>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        if let Poll::Ready(ready) = self.descriptor.poll_readable(context) {
            return Poll::Ready(ready.map_err(Error::from));
        }
        let Some(timeout) = timeout else { return Poll::Pending };
        self.timer.set_after(timeout);
        Pin::new(&mut self.timer).poll(context).map(|_| Ok(()))
    }
}

/// Runs `engine` in the task that polls this future, on the reactor of async-io,
/// which smol uses, until `main` has ended.
///
/// The [`Handle`] that `main` gets is the same as that of an
/// [`EngineThread`](super::EngineThread), so tasks that `main` spawns can use
/// it. The engine moves on only while this future is polled. When `main` has
/// ended, what still runs is canceled and waited for. Dropping this future ends
/// the futures of the handle with
/// [`ErrorKind::Canceled`](crate::error::ErrorKind::Canceled) and cancels their
/// operations. The engine can then be driven again, but keeps the descriptors
/// of the handle open until its scope ends.
///
/// Completions of operations submitted to `engine` directly are discarded.
///
/// `async_io::block_on` and `smol::block_on` run that reactor on the calling
/// thread. Elsewhere it has a thread of its own.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported) if the
/// engine has no descriptor to wait on: with `poll`, `/dev/poll` or the pool
/// alone. The error of a failed wait.
#[cfg(feature = "async-io")]
pub async fn drive_on_async_io<F: Future>(
    engine: &mut Engine<'_, Heap>,
    main: impl FnOnce(Handle) -> F,
) -> Result<F::Output, Error> {
    let descriptor = ::async_io::Async::new_nonblocking(engine.task_descriptor()?)?;
    let timer = ::async_io::Timer::never();
    drive(engine, AsyncIo { descriptor, timer }, main).await
}
