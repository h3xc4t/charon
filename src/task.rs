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
//! While it waits in the kernel it can only be woken by this driver's own
//! completions; a wakeup from another thread is noticed at the next
//! completion (a descriptor-free cross-thread wakeup is not built yet).

use core::cell::RefCell;
use core::future::Future;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Wake;
use std::thread::{self, Thread};

use crate::buf::MemorySource;
use crate::engine::{Engine, Rejected};
use crate::error::Error;
use crate::op::{Completion, SyscallOp, Ticket};
use crate::state::Running;

/// What the driver knows about one submitted operation.
#[derive(Debug)]
enum Watch<S: MemorySource> {
    /// A future is interested; wake it on completion.
    Pending(Option<Waker>),
    /// Completed, not yet collected by its future.
    Ready(Completion<S>),
    /// The future is gone; discard the completion when it arrives.
    Detached,
}

#[derive(Debug)]
struct Shared<'e, 'env, S: MemorySource> {
    engine: &'e mut Engine<'env, S>,
    /// Keyed by the raw completion cookie.
    watches: HashMap<u64, Watch<S>>,
}

impl<S: MemorySource> Shared<'_, '_, S> {
    /// Routes one completion to its watcher. Returns a waker to call once
    /// the `RefCell` borrow has ended.
    fn dispatch(&mut self, completion: Completion<S>) -> Option<Waker> {
        let key = completion.cookie.raw_value();
        match self.watches.remove(&key)? {
            Watch::Pending(waker) => {
                self.watches.insert(key, Watch::Ready(completion));
                waker
            }
            // Terminal completion of a dropped future: this is the point at
            // which its buffer may finally be freed.
            Watch::Detached => None,
            Watch::Ready(_) => unreachable!("an operation completes once"),
        }
    }
}

/// Borrows an [`Engine`] and resolves [`Operation`] futures from its
/// completions.
#[derive(Debug)]
pub struct Driver<'e, 'env, S: MemorySource> {
    shared: Rc<RefCell<Shared<'e, 'env, S>>>,
}

impl<S: MemorySource> Clone for Driver<'_, '_, S> {
    fn clone(&self) -> Self {
        Self {
            shared: Rc::clone(&self.shared),
        }
    }
}

impl<'e, 'env, S: MemorySource> Driver<'e, 'env, S> {
    /// Wraps `engine`.
    #[must_use]
    pub fn new(engine: &'e mut Engine<'env, S>) -> Self {
        Self {
            shared: Rc::new(RefCell::new(Shared {
                engine,
                watches: HashMap::new(),
            })),
        }
    }

    /// Hands `op` to the kernel. The operation is in flight when this
    /// returns, whether or not the future is ever polled.
    ///
    /// # Errors
    ///
    /// As for [`Engine::submit`]: the operation comes back untouched.
    pub fn submit<'fd>(
        &self,
        op: SyscallOp<'fd, S>,
    ) -> Result<Operation<'e, 'env, S>, Rejected<'fd, S>> {
        let mut shared = self.shared.borrow_mut();
        let ticket = shared.engine.submit(op)?;
        shared
            .watches
            .insert(ticket.cookie().raw_value(), Watch::Pending(None));
        Ok(Operation {
            shared: Rc::clone(&self.shared),
            ticket: Some(ticket),
        })
    }

    /// Delivers finished operations to their futures. With `wait`, blocks
    /// until at least one operation has finished, unless none is in flight.
    ///
    /// Returns the number of completions delivered.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn turn(&self, wait: bool) -> Result<usize, Error> {
        let mut wakers = Vec::new();
        let mut delivered = 0;
        {
            let mut shared = self.shared.borrow_mut();
            loop {
                let completion = if wait && delivered == 0 {
                    shared.engine.wait()?
                } else {
                    shared.engine.reap()
                };
                let Some(completion) = completion else { break };
                delivered += 1;
                wakers.extend(shared.dispatch(completion));
            }
        }
        // Wake outside the borrow: a waker may re-enter the driver.
        for waker in wakers {
            waker.wake();
        }
        Ok(delivered)
    }

    /// Runs `future` to completion on the current thread, turning the
    /// driver whenever the future is pending.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn block_on<F: Future>(&self, future: F) -> Result<F::Output, Error> {
        let signal = Arc::new(Signal {
            woken: AtomicBool::new(false),
            thread: thread::current(),
        });
        let waker = Waker::from(Arc::clone(&signal));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);

        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return Ok(output);
            }
            while !signal.woken.swap(false, Ordering::Acquire) {
                // Nothing of ours in flight: the future waits for something
                // else, which will unpark this thread.
                if self.turn(true)? == 0 && !signal.woken.load(Ordering::Acquire) {
                    thread::park();
                }
            }
        }
    }
}

/// Wakes the thread running [`Driver::block_on`].
struct Signal {
    woken: AtomicBool,
    thread: Thread,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

/// A submitted operation; resolves to its [`Completion`].
///
/// See the [module documentation](self) for what dropping it does.
#[derive(Debug)]
#[must_use = "dropping an operation requests its cancellation"]
pub struct Operation<'e, 'env, S: MemorySource> {
    shared: Rc<RefCell<Shared<'e, 'env, S>>>,
    /// `None` once the completion has been handed out.
    ticket: Option<Ticket<Running>>,
}

impl<S: MemorySource> Future for Operation<'_, '_, S> {
    type Output = Completion<S>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(key) = self
            .ticket
            .as_ref()
            .map(|ticket| ticket.cookie().raw_value())
        else {
            panic!("operation polled after completion");
        };
        let mut shared = self.shared.borrow_mut();
        if let Some(Watch::Ready(completion)) = shared.watches.remove(&key) {
            drop(shared);
            self.ticket = None;
            return Poll::Ready(completion);
        }
        let waker = Some(context.waker().clone());
        shared.watches.insert(key, Watch::Pending(waker));
        Poll::Pending
    }
}

impl<S: MemorySource> Drop for Operation<'_, '_, S> {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        let key = ticket.cookie().raw_value();
        // A panic elsewhere may have left the driver borrowed; then the
        // watch simply stays and the completion is kept until the driver
        // goes away.
        let Ok(mut shared) = self.shared.try_borrow_mut() else {
            return;
        };
        match shared.watches.remove(&key) {
            // Already terminal: dropping the completion frees the buffer.
            Some(Watch::Ready(_)) | None => {}
            Some(Watch::Pending(_) | Watch::Detached) => {
                shared.watches.insert(key, Watch::Detached);
                // Best effort. If the request cannot be queued the operation
                // runs to its natural end; either way the engine keeps the
                // buffer until the terminal completion.
                let _ = shared.engine.cancel(ticket);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux", not(miri)))]
mod tests {
    use core::time::Duration;
    use std::os::fd::AsFd;

    use super::*;
    use crate::backend::BackendMask;
    use crate::buf::{Heap, IoBuf};
    use crate::engine::Config;
    use crate::error::ErrorKind;
    use crate::op::Done;

    /// Runs `test` once with each Linux primary backend.
    fn each_primary(test: impl Fn(&Driver<'_, '_, Heap>)) {
        for primary in [BackendMask::LINUX_IO_URING, BackendMask::LINUX_EPOLL] {
            let config = Config::default()
                .with_capacity(8)
                .with_backends(primary | BackendMask::BLOCKING_POOL);
            Engine::<Heap>::scope(&config, |engine| {
                assert!(engine.active_backends().contains(primary), "{primary:?}");
                test(&Driver::new(engine));
            })
            .expect("engine");
        }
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
                    let Done::Write(buf) = write.await.done else {
                        panic!("not a write")
                    };

                    let read = driver
                        .submit(SyscallOp::Read {
                            target: reader.as_fd().into(),
                            buf: buf.reset(),
                            offset: None,
                        })
                        .expect("submit");
                    let completion = read.await;
                    assert_eq!(completion.result, Ok(4));
                    let Done::Read(buf) = completion.done else {
                        panic!("not a read")
                    };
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
                assert!(matches!(
                    shared.watches.values().next(),
                    Some(Watch::Detached)
                ));
            }

            // The terminal completion releases everything.
            assert_eq!(driver.turn(true).expect("turn"), 1);
            let shared = driver.shared.borrow();
            assert_eq!(shared.engine.in_flight(), 0);
            assert!(shared.watches.is_empty());
        });
    }

    #[test]
    fn operations_complete_out_of_submission_order() {
        each_primary(|driver| {
            let slow = driver
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_millis(40),
                })
                .expect("submit");
            let fast = driver
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_millis(1),
                })
                .expect("submit");

            let (first, second) = driver
                .block_on(async {
                    let first = fast.await;
                    // `slow` was submitted first and has been running all
                    // along.
                    (first, slow.await)
                })
                .expect("block_on");
            assert_eq!((first.result, second.result), (Ok(0), Ok(0)));
        });
    }

    #[test]
    fn completion_before_first_poll_is_kept() {
        each_primary(|driver| {
            let timeout = driver
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_millis(1),
                })
                .expect("submit");
            assert_eq!(driver.turn(true).expect("turn"), 1);
            let completion = driver.block_on(timeout).expect("block_on");
            assert_eq!(completion.result, Ok(0));
        });
    }

    #[test]
    fn rejection_passes_through() {
        each_primary(|driver| {
            let capacity = driver.shared.borrow().engine.capacity();
            let held: Vec<_> = (0..capacity)
                .map(|_| {
                    driver
                        .submit(SyscallOp::Timeout {
                            duration: Duration::from_secs(3600),
                        })
                        .expect("submit")
                })
                .collect();
            let rejected = driver
                .submit(SyscallOp::Timeout {
                    duration: Duration::ZERO,
                })
                .expect_err("full");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            drop(held);
        });
    }
}
