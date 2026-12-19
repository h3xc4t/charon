use super::Driver;
use crate::buf::KernelSource;
use crate::engine::Engine;
use crate::error::{Error, ErrorKind};
use atomic_waker::AtomicWaker;
use core::future::{Future, poll_fn};
use core::task::{Context, Poll};
use core::time::Duration;
use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded};
use std::thread::{Builder, Scope, ScopedJoinHandle};

#[derive(Debug)]
pub(crate) enum WaitSource {
    #[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
    Fd(std::os::fd::OwnedFd),
    #[cfg(windows)]
    Port(std::os::windows::io::OwnedHandle),
    Pool(Receiver<()>),
}

#[derive(Debug)]
pub(crate) enum Notification {
    Ready,
    #[cfg(windows)]
    Packet(crate::sys::iocp::PortPacket),
}

impl Notification {
    #[cfg(windows)]
    pub(crate) fn deliver<S: KernelSource>(&self, engine: &mut Engine<'_, S>) {
        if let Self::Packet(packet) = self {
            engine.receive_task_packet(packet);
        }
    }

    #[cfg(not(windows))]
    pub(crate) const fn deliver<S: KernelSource>(&self, _engine: &mut Engine<'_, S>) {
        match self {
            Self::Ready => {}
        }
    }
}

impl WaitSource {
    fn wait(&self, timeout: Option<Duration>) -> Result<Notification, Error> {
        #[cfg(not(any(target_os = "linux", kqueue, windows, event_ports, target_os = "redox")))]
        let _ = timeout;
        match self {
            #[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
            Self::Fd(fd) => {
                wait_fd(fd, timeout)?;
            }
            #[cfg(windows)]
            Self::Port(port) => {
                return crate::sys::iocp::wait_packet(port, timeout)
                    .map(|packet| packet.map_or(Notification::Ready, Notification::Packet));
            }
            Self::Pool(receiver) => receiver.recv().map_err(|_| Error::new(ErrorKind::Other))?,
        }
        Ok(Notification::Ready)
    }
}

#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
fn wait_fd(fd: &std::os::fd::OwnedFd, timeout: Option<Duration>) -> Result<(), Error> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;

    let mut interests = [PollFd::new(fd, PollFlags::IN)];
    let timeout = timeout.map(|duration| Timespec {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(duration.subsec_nanos()),
    });
    match poll(&mut interests, timeout.as_ref()) {
        Ok(_)
            if interests[0]
                .revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) =>
        {
            Err(Error::new(ErrorKind::BadDescriptor))
        }
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Debug)]
pub(crate) struct TaskSpawner<'scope, 'env> {
    pub(crate) scope: &'scope Scope<'scope, 'env>,
    pub(crate) waker: &'env AtomicWaker,
}

pub(crate) trait TaskScope<'s>: core::fmt::Debug {
    fn waker(&self) -> &'s AtomicWaker;
    fn spawn_waiter(
        &self,
        builder: Builder,
        source: WaitSource,
        requests: Receiver<Option<Duration>>,
        results: Sender<Result<Notification, Error>>,
    ) -> std::io::Result<ScopedJoinHandle<'s, ()>>;
}

impl<'s, 'scope: 's, 'env: 'scope> TaskScope<'s> for TaskSpawner<'scope, 'env> {
    fn waker(&self) -> &'s AtomicWaker {
        self.waker
    }

    fn spawn_waiter(
        &self,
        builder: Builder,
        source: WaitSource,
        requests: Receiver<Option<Duration>>,
        results: Sender<Result<Notification, Error>>,
    ) -> std::io::Result<ScopedJoinHandle<'s, ()>> {
        let waker = self.waker;
        builder.spawn_scoped(self.scope, move || {
            Waiter::wait(&source, &requests, &results, waker);
        })
    }
}

#[derive(Debug)]
pub(crate) struct Waiter<'env> {
    armed: bool,
    arm: Sender<Option<Duration>>,
    ready: Receiver<Result<Notification, Error>>,
    waker: &'env AtomicWaker,
    thread: ScopedJoinHandle<'env, ()>,
}

impl<'env> Waiter<'env> {
    pub(crate) fn new(scope: &'env dyn TaskScope<'env>, source: WaitSource) -> Result<Self, Error> {
        let (arm, requests) = bounded(1);
        let (results, ready) = bounded(1);
        let name = crate::fallible::string("charon-readiness")?;
        let thread = scope.spawn_waiter(Builder::new().name(name), source, requests, results)?;
        Ok(Self { armed: false, arm, ready, waker: scope.waker(), thread })
    }

    fn wait(
        source: &WaitSource,
        requests: &Receiver<Option<Duration>>,
        results: &Sender<Result<Notification, Error>>,
        waker: &AtomicWaker,
    ) {
        for timeout in requests {
            // The owner arms again only after receiving this result.
            if results.try_send(source.wait(timeout)).is_err() {
                break;
            }
            // Publish the result before waking the owner's future.
            waker.wake();
        }
    }

    pub(crate) fn poll(&mut self) -> Poll<Result<Option<Notification>, Error>> {
        if !self.armed {
            return Poll::Ready(Ok(None));
        }
        let result = match self.ready.try_recv() {
            Ok(result) => result.map(Some),
            Err(TryRecvError::Empty) => return Poll::Pending,
            Err(TryRecvError::Disconnected) => Err(Error::new(ErrorKind::Other)),
        };
        self.armed = false;
        Poll::Ready(result)
    }

    pub(crate) fn arm(&mut self, timeout: Option<Duration>) -> Result<(), Error> {
        debug_assert!(!self.armed, "a wait is already armed");
        self.arm.try_send(timeout).map_err(|_| Error::new(ErrorKind::Other))?;
        self.armed = true;
        Ok(())
    }

    pub(crate) const fn waker(&self) -> &'env AtomicWaker {
        self.waker
    }

    pub(crate) fn shutdown(self, interrupt: impl FnOnce()) -> Option<Notification> {
        // Disconnect requests before interrupting. The outstanding wait
        // may already have dequeued a packet before observing the interrupt.
        drop(self.waker.take());
        drop(self.arm);
        if self.armed {
            interrupt();
        }
        self.thread.join().ok();
        self.ready.try_recv().ok()?.ok()
    }
}

/// One owner-thread readiness registration for a [`Driver`].
///
/// Use [`Self::poll_turn`] from a local reactor, or [`Self::run`] to drive
/// a future. A helper waits for one native notification at a time. The
/// owner alone submits, cancels, interprets and dispatches completions.
/// Dropping a run leaves this registration usable. Dropping the registration
/// interrupts and joins its waiter and hands any dequeued IOCP packet back to
/// the engine before it resumes direct waiting. Create and drop the
/// registration outside the executor's poll loop.
#[derive(Debug)]
#[must_use = "keep the registration alive while driving the engine"]
pub struct Readiness<'e, 'env, S: KernelSource> {
    driver: Driver<'e, 'env, S>,
    waker: &'env AtomicWaker,
}

impl<'e, 'env, S: KernelSource> Readiness<'e, 'env, S> {
    pub(super) fn new(driver: &Driver<'e, 'env, S>) -> Result<Self, Error> {
        let waker = driver.shared.borrow_mut().engine.start_task_waiter()?;
        Ok(Self { driver: driver.clone(), waker })
    }

    /// Drains engine completions without blocking and dispatches task wakes.
    ///
    /// Returns the number of completions drained. Zero means the native wait
    /// returned without a completion, or a remote wake was pending. Poll again
    /// to drain and rearm. Only one task can poll this registration at a time.
    ///
    /// # Errors
    ///
    /// Returns an error if the native wait fails or the waiter exits.
    pub fn poll_turn(&mut self, context: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        // Register before checking the result. Registration can wake this
        // waker synchronously if it races a notification, so do it unborrowed.
        self.waker.register(context.waker());
        // Don't drain the primary while the waiter is armed. The kernel
        // wake might be what interrupts it for a newly submitted deadline.
        let Poll::Ready(notified) = self.driver.shared.borrow_mut().engine.poll_task_waiter()
        else {
            return Poll::Pending;
        };
        let notified = notified?;
        let delivered = self.driver.collect(false)?;
        let mut shared = self.driver.shared.borrow_mut();
        if delivered != 0 || shared.engine.take_remote_wakeup() || notified {
            return Poll::Ready(Ok(delivered));
        }
        shared.engine.arm_task_waiter()?;
        Poll::Pending
    }

    /// Runs a future and the engine on the current thread.
    ///
    /// The future may await driver operations or other local futures. Dropping
    /// it follows the cancellation contract of each operation it owns.
    ///
    /// # Errors
    ///
    /// Returns an error if [`Self::poll_turn`] fails.
    pub async fn run<F: Future>(&mut self, future: F) -> Result<F::Output, Error> {
        let mut future = core::pin::pin!(future);
        poll_fn(|context| {
            if let Poll::Ready(output) = future.as_mut().poll(context) {
                return Poll::Ready(Ok(output));
            }
            if self.poll_turn(context)?.is_ready() {
                context.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    }
}

impl<S: KernelSource> Drop for Readiness<'_, '_, S> {
    fn drop(&mut self) {
        drop(self.waker.take());
        self.driver.shared.borrow_mut().engine.stop_task_waiter();
    }
}
