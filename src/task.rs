//! `Future` frontend over the [`Engine`]: the owned-buffer future.
//!
//! [`Driver::submit`] returns an [`Operation`], a future that resolves to
//! the operation's [`Completion`], buffer included.
//!
//! # Dropping an operation
//!
//! Dropping an [`Operation`] *detaches observation* and asks the kernel to
//! cancel. It never releases in-flight resources: the buffer stays inside
//! the engine until the kernel posts the terminal completion, and is freed
//! only then. This is what makes the future cancellation-safe without a
//! borrowed buffer ever crossing a suspension point.
//!
//! # Scheduling
//!
//! A [`Driver`] is a strict shard: it is neither `Send` nor `Sync`, and the
//! futures it hands out must be polled on the thread that owns it.
//! [`Driver::block_on`] is a minimal single-future executor for that thread.
//! Its waker may be called from any thread: it wakes the engine's wait
//! through a [`Remote`], so a future waiting on
//! something other than this driver's operations is polled again promptly
//! even while operations are in flight.
//! For external executors, [`Driver::readiness`] attaches a single native
//! wait source and [`Readiness::run`] drives a local future on it.
//! Their tasks can also use an engine on a thread of its own ([`EngineThread`]),
//! whose futures are `Send` and `'static`. [`fs`], [`net`], [`process`] and
//! [`time`] have files, sockets, pipes, children and timers for them.

use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::cell::RefCell;
use core::future::Future;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use portable_atomic::{AtomicBool, Ordering};
use std::thread::{self, Thread};

use crate::buf::KernelSource;
use crate::engine::{Engine, Rejected, Remote, Wakeup};
use crate::error::{Error, ErrorKind};
use crate::offload::{OffloadOutput, OffloadPlaces, OffloadRejected, OffloadTicket};
use crate::op::{Completion, SyscallOp, Ticket};
use crate::slots::BySlot;
use crate::state::Running;

#[cfg(any(feature = "futures", feature = "tokio"))]
mod buffered;
pub mod fs;
pub(crate) mod handle;
pub mod io;
#[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
mod local;
pub mod net;
pub mod process;
pub(crate) mod readiness;
pub mod time;
pub use handle::{
    Attaching, Descriptor, EngineThread, Finished, Handle, Refused, Started, Submission, Submitter,
};
#[cfg(all(unix, feature = "async-io"))]
pub use local::drive_on_async_io;
#[cfg(all(unix, feature = "tokio"))]
pub use local::drive_on_tokio;
pub use readiness::Readiness;

/// What an operation future knows about its submission.
#[derive(Debug)]
struct Watch<S: KernelSource> {
    waker: Option<Waker>,
    result: Option<Completion<S>>,
}

impl<S: KernelSource> Drop for Watch<S> {
    fn drop(&mut self) {
        // The future went away before it took the result.
        if let Some(completion) = self.result.take() {
            completion.discard();
        }
    }
}

/// What [`Shared::next`] found.
enum Next {
    /// Nothing finished.
    Idle,
    /// One operation finished; wake its future's waker, if it has one.
    Delivered(Option<Waker>),
}

#[derive(Debug)]
struct Shared<'e, 'env, S: KernelSource> {
    engine: &'e mut Engine<'env, S>,
    /// One watch per live engine slot. A terminal result belongs to its future
    /// even after the engine reuses the slot.
    watches: BySlot<Rc<RefCell<Watch<S>>>>,
}

impl<S: KernelSource> Shared<'_, '_, S> {
    /// Routes one completion to its watcher. Returns a waker to call once
    /// the `RefCell` borrow has ended.
    fn dispatch(&mut self, completion: Completion<S>) -> Option<Waker> {
        let Some(watch) = self.watches.remove(completion.cookie) else {
            completion.discard();
            return None;
        };
        let mut watch = watch.borrow_mut();
        debug_assert!(watch.result.is_none(), "an operation completes once");
        watch.result = Some(completion);
        watch.waker.take()
    }

    /// Takes one finished operation from the engine and routes it. With
    /// `wait`, blocks until one has finished, unless none is in flight.
    fn next(&mut self, wait: bool) -> Result<Next, Error> {
        let completion = if wait {
            match self.engine.wait_or_wake()? {
                Wakeup::Completion(completion) => Some(completion),
                Wakeup::Remote | Wakeup::Idle => None,
            }
        } else {
            self.engine.reap()
        };
        Ok(completion.map_or(Next::Idle, |completion| Next::Delivered(self.dispatch(completion))))
    }
}

/// Borrows an [`Engine`] and resolves [`Operation`] futures from its
/// completions.
#[derive(Debug)]
pub struct Driver<'e, 'env, S: KernelSource> {
    shared: Rc<RefCell<Shared<'e, 'env, S>>>,
}

impl<S: KernelSource> Clone for Driver<'_, '_, S> {
    fn clone(&self) -> Self {
        Self { shared: Rc::clone(&self.shared) }
    }
}

impl<'e, 'env, S: KernelSource> Driver<'e, 'env, S> {
    /// Wraps `engine`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`] if
    /// the per-slot watch table cannot be allocated.
    pub fn try_new(engine: &'e mut Engine<'env, S>) -> Result<Self, Error> {
        let watches = BySlot::new(engine.capacity())?;
        Ok(Self { shared: Rc::new(RefCell::new(Shared { engine, watches })) })
    }

    /// Hands `op` to the kernel. The operation is in flight when this
    /// returns, whether or not the future is ever polled.
    ///
    /// # Errors
    ///
    /// As for [`Engine::submit`]: the operation comes back untouched.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn submit<'fd>(
        &self,
        op: SyscallOp<'env, 'fd, S>,
    ) -> Result<Operation<'e, 'env, S>, Rejected<'env, 'fd, S>> {
        let mut shared = self.shared.borrow_mut();
        let ticket = shared.engine.submit(op)?;
        Ok(self.watch(&mut shared, ticket))
    }

    /// Runs `closure` on another thread ([`Engine::offload`]). It is queued when this
    /// returns, whether or not the future is ever polled.
    ///
    /// # Errors
    ///
    /// As for [`Engine::offload`]: the closure comes back unrun.
    pub fn offload<F, R>(
        &self,
        places: OffloadPlaces,
        closure: F,
    ) -> Result<Offload<'e, 'env, S, R>, OffloadRejected<F>>
    where
        F: FnOnce() -> R + Send + 'env,
        R: Send + 'env,
    {
        let mut shared = self.shared.borrow_mut();
        let OffloadTicket { ticket, output } = shared.engine.offload(places, closure)?;
        Ok(Offload { operation: self.watch(&mut shared, ticket), output: Some(output) })
    }

    /// The future of the operation behind `ticket`, which was just submitted.
    fn watch(
        &self,
        shared: &mut Shared<'e, 'env, S>,
        ticket: Ticket<'env, Running>,
    ) -> Operation<'e, 'env, S> {
        // A finished future can outlive the engine slot it occupied. Give
        // it its own result cell so reusing the slot cannot discard it.
        let watch = Rc::new(RefCell::new(Watch { waker: None, result: None }));
        let inserted = shared.watches.insert(ticket.cookie(), Rc::clone(&watch));
        debug_assert!(inserted.is_ok(), "a new flight has no watch");
        shared.engine.notify_task_waiter();
        Operation { shared: Rc::clone(&self.shared), watch, ticket: Some(ticket) }
    }

    /// Delivers finished operations to their futures. With `wait`, blocks
    /// until at least one operation has finished, unless none is in flight
    /// or a [`Remote`] wakes the engine.
    ///
    /// Returns the number of completions delivered.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails, or a [`Readiness`] registration is
    /// active on this driver (`Busy`). Drive that registration instead.
    pub fn turn(&self, wait: bool) -> Result<usize, Error> {
        if self.shared.borrow().engine.has_task_waiter() {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.collect(wait)
    }

    /// Delivers every finished operation, blocking for the first one with
    /// `wait`. Returns how many were delivered.
    fn collect(&self, wait: bool) -> Result<usize, Error> {
        let mut delivered = 0_usize;
        loop {
            // The borrow ends with this statement: a waker may re-enter the
            // driver.
            let next = self.shared.borrow_mut().next(wait && delivered == 0)?;
            let Next::Delivered(waker) = next else {
                return Ok(delivered);
            };
            delivered = delivered.saturating_add(1);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    /// Attaches a native wait to this driver for a local executor.
    ///
    /// # Errors
    ///
    /// Returns `Busy` if any clone already has an active registration, or
    /// the OS error if the waiter cannot start.
    pub fn readiness(&self) -> Result<Readiness<'e, 'env, S>, Error> {
        Readiness::new(self)
    }

    /// Runs a local future and this driver from outside a Tokio runtime.
    ///
    /// Use [`Readiness::run`] instead if already inside an executor.
    ///
    /// # Errors
    ///
    /// If readiness attachment or waiting fails.
    ///
    /// # Panics
    ///
    /// Tokio panics if a runtime already drives the current thread.
    #[cfg(feature = "tokio")]
    pub fn block_on_tokio<F: Future>(
        &self,
        runtime: &tokio::runtime::Runtime,
        future: F,
    ) -> Result<F::Output, Error> {
        runtime.block_on(self.readiness()?.run(future))
    }

    /// Runs a local future and this driver with the async-io executor.
    ///
    /// Use [`Readiness::run`] to await it inside a Smol executor.
    ///
    /// # Errors
    ///
    /// If readiness attachment or waiting fails.
    #[cfg(feature = "async-io")]
    pub fn block_on_async_io<F: Future>(&self, future: F) -> Result<F::Output, Error> {
        async_io::block_on(self.readiness()?.run(future))
    }

    /// Runs `future` to completion on the current thread, turning the
    /// driver whenever the future is pending.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails or a [`Readiness`] registration is active.
    pub fn block_on<F: Future>(&self, future: F) -> Result<F::Output, Error> {
        let shared = self.shared.borrow();
        if shared.engine.has_task_waiter() {
            return Err(Error::new(ErrorKind::Busy));
        }
        let remote = shared.engine.remote();
        drop(shared);
        let signal =
            Arc::new(Signal { woken: AtomicBool::new(false), thread: thread::current(), remote });
        let waker = Waker::from(Arc::clone(&signal));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);

        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return Ok(output);
            }
            self.wait_for(&signal)?;
        }
    }

    /// Turns the driver until `signal` has been woken.
    fn wait_for(&self, signal: &Signal) -> Result<(), Error> {
        // Acquire pairs with the Release in `Signal::wake`.
        while !signal.woken.swap(false, Ordering::Acquire) {
            // `turn` returned without a completion. With nothing of ours in
            // flight the future waits for something else, which will unpark
            // this thread; otherwise the engine was woken, so look again.
            if self.turn(true)? == 0
                && self.shared.borrow().engine.in_flight() == 0
                && !signal.woken.load(Ordering::Acquire)
            {
                thread::park();
            }
        }
        Ok(())
    }
}

/// Wakes the thread running [`Driver::block_on`].
struct Signal {
    woken: AtomicBool,
    thread: Thread,
    /// Interrupts the engine's wait in the kernel.
    remote: Remote,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        // Release pairs with the Acquire in `Driver::wait_for`.
        self.woken.store(true, Ordering::Release);
        self.thread.unpark();
        self.remote.wake();
    }
}

/// A submitted operation; resolves to its [`Completion`].
///
/// See the [module documentation](self) for what dropping it does.
#[derive(Debug)]
#[must_use = "dropping an operation requests its cancellation"]
pub struct Operation<'e, 'env, S: KernelSource> {
    shared: Rc<RefCell<Shared<'e, 'env, S>>>,
    watch: Rc<RefCell<Watch<S>>>,
    /// `None` once the completion has been handed out.
    ticket: Option<Ticket<'env, Running>>,
}

/// `Future` lets an implementation panic when polled after completion; this
/// one does, since a caller doing so has a bug no result could report.
#[cold]
#[expect(clippy::panic, reason = "Future contract: polling after Ready is a caller bug")]
fn polled_after_completion() -> ! {
    panic!("operation polled after completion")
}

impl<S: KernelSource> Future for Operation<'_, '_, S> {
    type Output = Completion<S>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        if self.ticket.is_none() {
            polled_after_completion();
        }
        let mut watch = self.watch.borrow_mut();
        if let Some(completion) = watch.result.take() {
            drop(watch);
            self.ticket = None;
            return Poll::Ready(completion);
        }
        if let Some(waker) = &mut watch.waker {
            waker.clone_from(context.waker());
        } else {
            watch.waker = Some(context.waker().clone());
        }
        Poll::Pending
    }
}

impl<S: KernelSource> Drop for Operation<'_, '_, S> {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        if self.watch.borrow().result.is_some() {
            return;
        }
        let cookie = ticket.cookie();
        // A panic elsewhere may have left the driver borrowed; then the
        // watch simply stays and the completion is kept until the driver
        // goes away.
        let Ok(mut shared) = self.shared.try_borrow_mut() else {
            return;
        };
        if shared.watches.remove(cookie).is_some() {
            // Best effort: the engine keeps the buffer until the terminal
            // completion whether or not it can cancel.
            drop(shared.engine.cancel(ticket));
            shared.engine.notify_task_waiter();
        }
    }
}

/// A closure on another thread ([`Driver::offload`]); resolves to its result.
///
/// The error is [`ErrorKind::Other`] if the closure panicked. Dropping the future
/// withdraws a closure that has not started. One that has goes on, its result is
/// dropped, and the engine waits for it when it is torn down.
#[derive(Debug)]
#[must_use = "dropping it withdraws the closure"]
pub struct Offload<'e, 'env, S: KernelSource, R> {
    operation: Operation<'e, 'env, S>,
    /// `None` once the result has been handed out.
    output: Option<OffloadOutput<R>>,
}

impl<S: KernelSource, R> Future for Offload<'_, '_, S, R> {
    type Output = Result<R, Error>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let Poll::Ready(completion) = Pin::new(&mut self.operation).poll(context) else {
            return Poll::Pending;
        };
        let output = self.output.take();
        Poll::Ready(completion.outcome.to_result().and_then(|_| {
            output.and_then(|output| output.take().ok()).ok_or(Error::new(ErrorKind::Other))
        }))
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
#[expect(
    clippy::expect_used,
    clippy::excessive_nesting,
    reason = "test helpers fail by panicking, and each test body runs inside per-backend closures"
)]
#[path = "../tests/kernel/unix/task.rs"]
mod tests;

#[cfg(all(
    test,
    any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox"),
    not(miri)
))]
#[path = "../tests/support/portable/task.rs"]
pub(crate) mod test_support;
