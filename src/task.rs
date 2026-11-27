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
use crate::cookie::CompletionCookie;
use crate::engine::{Engine, Rejected, Remote, Wakeup};
use crate::error::Error;
use crate::op::{Completion, SyscallOp, Ticket};
use crate::slots::BySlot;
use crate::state::Running;

/// What the driver knows about one submitted operation.
#[derive(Debug)]
enum Watch<S: KernelSource> {
    /// A future is interested; wake it on completion.
    Pending(Option<Waker>),
    /// Completed, not yet collected by its future.
    Ready(Completion<S>),
    /// The future is gone; discard the completion when it arrives.
    Detached,
}

#[derive(Debug)]
struct Shared<'e, 'env, S: KernelSource> {
    engine: &'e mut Engine<'env, S>,
    /// One watch per engine slot.
    watches: BySlot<Watch<S>>,
}

impl<S: KernelSource> Shared<'_, '_, S> {
    /// Sets the watch for `cookie`, replacing any earlier one.
    fn watch(&mut self, cookie: CompletionCookie, watch: Watch<S>) {
        drop(self.watches.remove(cookie));
        // The slot was just emptied, so the insert cannot fail; if it did,
        // the operation would simply complete unobserved.
        self.watches.insert(cookie, watch).ok();
    }

    /// Routes one completion to its watcher. Returns a waker to call once
    /// the `RefCell` borrow has ended.
    fn dispatch(&mut self, completion: Completion<S>) -> Option<Waker> {
        let cookie = completion.cookie;
        match self.watches.remove(cookie)? {
            Watch::Pending(waker) => {
                self.watch(cookie, Watch::Ready(completion));
                waker
            }
            // Terminal completion of a dropped future: this is the point at
            // which its buffer may finally be freed.
            Watch::Detached => None,
            Watch::Ready(earlier) => {
                debug_assert!(false, "an operation completes once");
                self.watch(cookie, Watch::Ready(earlier));
                None
            }
        }
    }

    /// Takes finished operations from the engine and routes them. With
    /// `wait`, blocks until at least one has finished, unless none is in
    /// flight. Returns how many were delivered and whom to wake.
    fn collect(&mut self, wait: bool) -> Result<(usize, Vec<Waker>), Error> {
        let mut wakers = Vec::new();
        let mut delivered = 0_usize;
        loop {
            let completion = if wait && delivered == 0 {
                match self.engine.wait_or_wake()? {
                    Wakeup::Completion(completion) => Some(completion),
                    Wakeup::Remote | Wakeup::Idle => None,
                }
            } else {
                self.engine.reap()
            };
            let Some(completion) = completion else {
                return Ok((delivered, wakers));
            };
            delivered = delivered.saturating_add(1);
            wakers.extend(self.dispatch(completion));
        }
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
    #[must_use]
    pub fn new(engine: &'e mut Engine<'env, S>) -> Self {
        let watches = BySlot::new(engine.capacity());
        Self { shared: Rc::new(RefCell::new(Shared { engine, watches })) }
    }

    /// Hands `op` to the kernel. The operation is in flight when this
    /// returns, whether or not the future is ever polled.
    ///
    /// # Errors
    ///
    /// As for [`Engine::submit`]: the operation comes back untouched.
    pub fn submit<'fd>(
        &self,
        op: SyscallOp<'env, 'fd, S>,
    ) -> Result<Operation<'e, 'env, S>, Rejected<'env, 'fd, S>> {
        let mut shared = self.shared.borrow_mut();
        let ticket = shared.engine.submit(op)?;
        shared.watch(ticket.cookie(), Watch::Pending(None));
        Ok(Operation { shared: Rc::clone(&self.shared), ticket: Some(ticket) })
    }

    /// Delivers finished operations to their futures. With `wait`, blocks
    /// until at least one operation has finished, unless none is in flight
    /// or a [`Remote`] wakes the engine.
    ///
    /// Returns the number of completions delivered.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn turn(&self, wait: bool) -> Result<usize, Error> {
        let (delivered, wakers) = self.shared.borrow_mut().collect(wait)?;
        // Wake outside the borrow: a waker may re-enter the driver.
        wakers.into_iter().for_each(Waker::wake);
        Ok(delivered)
    }

    /// Runs `future` to completion on the current thread, turning the
    /// driver whenever the future is pending.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn block_on<F: Future>(&self, future: F) -> Result<F::Output, Error> {
        let remote = self.shared.borrow().engine.remote();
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
    /// `None` once the completion has been handed out.
    ticket: Option<Ticket<'env, Running>>,
}

/// `Future` lets an implementation panic when polled after completion; this
/// one does, since a caller doing so has a bug no result could report.
#[expect(clippy::panic, reason = "Future contract: polling after Ready is a caller bug")]
#[cold]
fn polled_after_completion() -> ! {
    panic!("operation polled after completion")
}

impl<S: KernelSource> Future for Operation<'_, '_, S> {
    type Output = Completion<S>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(cookie) = self.ticket.as_ref().map(Ticket::cookie) else {
            polled_after_completion();
        };
        let mut shared = self.shared.borrow_mut();
        match shared.watches.remove(cookie) {
            Some(Watch::Ready(completion)) => {
                drop(shared);
                self.ticket = None;
                Poll::Ready(completion)
            }
            Some(Watch::Pending(_) | Watch::Detached) | None => {
                shared.watch(cookie, Watch::Pending(Some(context.waker().clone())));
                Poll::Pending
            }
        }
    }
}

impl<S: KernelSource> Drop for Operation<'_, '_, S> {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        let cookie = ticket.cookie();
        // A panic elsewhere may have left the driver borrowed; then the
        // watch simply stays and the completion is kept until the driver
        // goes away.
        let Ok(mut shared) = self.shared.try_borrow_mut() else {
            return;
        };
        match shared.watches.remove(cookie) {
            // Already terminal: dropping the completion frees the buffer.
            Some(Watch::Ready(_)) | None => {}
            Some(Watch::Pending(_) | Watch::Detached) => {
                shared.watch(cookie, Watch::Detached);
                // Best effort: the engine keeps the buffer until the
                // terminal completion either way.
                drop(shared.engine.cancel(ticket));
            }
        }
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
