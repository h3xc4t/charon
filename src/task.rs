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
mod tests {
    use core::time::Duration;
    use std::os::fd::AsFd;

    use super::*;
    use crate::backend::BackendMask;
    use crate::buf::{Heap, IoBuf};
    use crate::engine::Config;
    use crate::error::ErrorKind;
    use crate::op::{Done, TerminalOutcome};
    use crate::process::ProcessControlBlock;

    /// Shared by every test engine (`ProcessControlBlock`).
    static PCB: ProcessControlBlock = ProcessControlBlock::new();

    /// Runs `test` once with each native kernel primary backend.
    fn each_primary(test: impl Fn(&Driver<'_, '_, Heap>)) {
        let primaries = core::cfg_select! {
            target_os = "linux" => [BackendMask::LINUX_IO_URING, BackendMask::LINUX_EPOLL],
            target_vendor = "apple" => [BackendMask::DARWIN_KQUEUE],
            _ => [BackendMask::BSD_KQUEUE],
        };
        for primary in primaries {
            let config = Config::default()
                .with_capacity(8)
                .with_backends(primary | BackendMask::BLOCKING_POOL);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                assert!(engine.active_backends().contains(primary), "{primary:?}");
                test(&Driver::new(engine));
            })
            .expect("engine");
        }
    }

    /// Ready once another thread has set its flag and woken it.
    struct External<'a> {
        flag: &'a AtomicBool,
        waker: &'a std::sync::Mutex<Option<Waker>>,
    }

    impl Future for External<'_> {
        type Output = ();

        fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            if self.flag.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            *self.waker.lock().expect("lock") = Some(context.waker().clone());
            // Re-check after publishing the waker, so a set in between is seen.
            if self.flag.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
        }
    }

    #[test]
    fn foreign_wakeup_interrupts_the_kernel_wait() {
        each_primary(|driver| {
            // Keeps the engine busy, so `block_on` waits in the kernel, not
            // in `park`.
            let timeout = driver
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                .expect("submit");
            let flag = AtomicBool::new(false);
            let waker = std::sync::Mutex::new(None::<Waker>);
            let started = std::time::Instant::now();
            thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(20));
                    flag.store(true, Ordering::Release);
                    if let Some(waker) = waker.lock().expect("lock").take() {
                        waker.wake();
                    }
                });
                driver.block_on(External { flag: &flag, waker: &waker }).expect("block_on");
            });
            assert!(started.elapsed() < Duration::from_secs(60));
            drop(timeout); // requests cancellation; teardown drains it
        });
    }

    #[test]
    fn awaits_a_round_trip() {
        each_primary(|driver| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let received = driver
                .block_on(async {
                    let mut buf = IoBuf::new(Heap::new(16));
                    buf.fill_from(b"styx");
                    let write = driver
                        .submit(SyscallOp::Write {
                            target: writer.as_fd().into(),
                            buf,
                            offset: None,
                        })
                        .expect("submit");
                    let Done::Write(buf) = write.await.done else { panic!("not a write") };

                    let read = driver
                        .submit(SyscallOp::Read {
                            target: reader.as_fd().into(),
                            buf: buf.reset(),
                            offset: None,
                        })
                        .expect("submit");
                    let completion = read.await;
                    assert_eq!(completion.outcome, TerminalOutcome::Completed(4));
                    let Done::Read(buf) = completion.done else { panic!("not a read") };
                    buf.as_slice().to_vec()
                })
                .expect("block_on");
            assert_eq!(received, b"styx");
        });
    }

    #[test]
    fn dropping_a_future_cancels_but_keeps_the_buffer_until_the_backend_is_done() {
        each_primary(|driver| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let read = driver
                .submit(SyscallOp::Read {
                    target: reader.as_fd().into(),
                    buf: IoBuf::new(Heap::new(4096)),
                    offset: None,
                })
                .expect("submit");
            drop(read);

            // Observation is detached, the operation is in limbo, the buffer
            // is still owned by the engine.
            {
                let shared = driver.shared.borrow();
                assert_eq!(shared.engine.in_flight(), 1);
                assert_eq!(shared.engine.in_limbo(), 1);
                core::assert_matches!(shared.watches.get_slot(0), Some((_, Watch::Detached)));
            }

            // The terminal completion releases everything.
            assert_eq!(driver.turn(true).expect("turn"), 1);
            let shared = driver.shared.borrow();
            assert_eq!(shared.engine.in_flight(), 0);
            assert!(shared.watches.get_slot(0).is_none());
        });
    }

    #[test]
    fn operations_complete_out_of_submission_order() {
        each_primary(|driver| {
            let slow = driver
                .submit(SyscallOp::Timeout { duration: Duration::from_millis(40) })
                .expect("submit");
            let fast = driver
                .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
                .expect("submit");

            let (first, second) = driver
                .block_on(async {
                    let first = fast.await;
                    // `slow` was submitted first and has been running all
                    // along.
                    (first, slow.await)
                })
                .expect("block_on");
            assert_eq!(
                (first.outcome, second.outcome),
                (TerminalOutcome::Completed(0), TerminalOutcome::Completed(0))
            );
        });
    }

    #[test]
    fn completion_before_first_poll_is_kept() {
        each_primary(|driver| {
            let timeout = driver
                .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
                .expect("submit");
            assert_eq!(driver.turn(true).expect("turn"), 1);
            let completion = driver.block_on(timeout).expect("block_on");
            assert_eq!(completion.outcome, TerminalOutcome::Completed(0));
        });
    }

    #[test]
    fn rejection_passes_through() {
        each_primary(|driver| {
            let capacity = driver.shared.borrow().engine.capacity();
            let held: Vec<_> = (0..capacity)
                .map(|_| {
                    driver
                        .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                        .expect("submit")
                })
                .collect();
            let rejected =
                driver.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect_err("full");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            drop(held);
        });
    }
}
