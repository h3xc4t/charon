//! An engine on a thread of its own, for the tasks of any executor.
//!
//! A future that borrows an [`Engine`] is not `'static`, so Tokio, compio and
//! monoio refuse to spawn it. [`EngineThread`] runs the engine on a thread and
//! gives out [`Handle`]s, which are `Send`, `Sync` and `'static`. So are the
//! futures of [`Handle::submit`]. They need no reactor: the engine thread
//! wakes them through their ordinary [`Waker`].
//!
//! Dropping a future asks to cancel its operation, whose buffers stay in the
//! engine until it has ended. The closure of an operation runs on the engine
//! thread, between other operations, so it must not block.
//!
//! ```
//! use charon::buf::IoBuf;
//! use charon::op::{SyscallOp, TerminalOutcome};
//! use charon::process::ProcessControlBlock;
//! use charon::task::EngineThread;
//! use core::time::Duration;
//!
//! static PCB: ProcessControlBlock = ProcessControlBlock::new();
//!
//! async fn pause(handle: charon::task::Handle) -> Result<(), charon::error::Error> {
//!     let timer = handle.submit([], |engine, []| {
//!         engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
//!     })?;
//!     assert_eq!(timer.await?.outcome, TerminalOutcome::Completed(0));
//!     Ok(())
//! }
//! # let thread = EngineThread::start(&PCB, &charon::engine::Config::default()).unwrap();
//! # fn spawnable<F: Future + Send + 'static>(future: F) -> F { future }
//! # drop(spawnable(pause(thread.handle())));
//! ```

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, Builder, JoinHandle};

use atomic_waker::AtomicWaker;

use crate::buf::Heap;
use crate::cookie::CompletionCookie;
use crate::engine::{Config, Engine, Rejected, Remote, Wakeup, unstarted_syscall};
use crate::error::{Error, ErrorKind};
use crate::fallible;
use crate::net::SocketName;
use crate::num::usize_from;
use crate::op::{
    CancelEffect, Done, FailureEffect, OwnedDescriptor, SyscallOp, TargetDescriptor,
    TerminalOutcome, Ticket,
};
use crate::process::ProcessControlBlock;
use crate::resource::{Resource, ResourceId, ResourceKind};
use crate::slots::BySlot;
use crate::state::Running;

/// Requests handled before completions get their turn.
const TURN: usize = 64;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // No critical section leaves broken state behind if it unwinds.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How an operation ended, with the resources it gives back.
#[derive(Debug)]
#[must_use = "it carries the buffers and descriptors of the operation"]
pub struct Finished {
    /// How the operation ended, and what it did. An operation that the engine
    /// refused has failed without an effect.
    pub outcome: TerminalOutcome,
    /// Resources returned to the caller, also of an operation that the engine
    /// refused.
    pub done: Done<Heap>,
}

/// Starts the one operation of a [`Handle::submit`].
#[derive(Debug)]
pub struct Submitter<'a, 'env> {
    engine: &'a mut Engine<'env, Heap>,
    canceled: bool,
}

/// Proof that a [`Submitter`] was used.
#[derive(Debug)]
#[must_use = "return it from the closure"]
pub struct Started<'env>(Start<'env>);

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "lives on the stack of the engine thread for one submission"
)]
enum Start<'env> {
    Running(Ticket<'env, Running>),
    Ended(Finished),
}

impl<'env> Submitter<'_, 'env> {
    /// The address of a registered socket.
    pub(super) fn local_address(
        &self,
        target: TargetDescriptor<'env, 'static>,
    ) -> Result<SocketName, Error> {
        self.engine.local_address(target)
    }

    /// Ends the operation without starting one.
    #[expect(clippy::unused_self, reason = "takes the place of the operation")]
    pub(super) const fn nothing(self) -> Started<'env> {
        let outcome = TerminalOutcome::Completed(0);
        Started(Start::Ended(Finished { outcome, done: Done::Offload }))
    }

    /// Hands `op` to the engine. If the engine refuses it, or it was canceled
    /// before its turn, the future gives back its buffers with that outcome.
    pub fn submit(self, op: SyscallOp<'env, '_, Heap>) -> Started<'env> {
        if self.canceled {
            return Started::canceled(op);
        }
        Started::by_engine(self.engine.submit(op))
    }

    /// Like [`submit`](Self::submit), as [`Engine::queue`] does it: on
    /// io_uring, operations that other tasks start at the same time share one
    /// system call. The engine hands them to the kernel before it waits.
    pub fn queue(self, op: SyscallOp<'env, 'static, Heap>) -> Started<'env> {
        if self.canceled {
            return Started::canceled(op);
        }
        Started::by_engine(self.engine.queue(op))
    }
}

impl<'env> Started<'env> {
    fn canceled(op: SyscallOp<'env, '_, Heap>) -> Self {
        let outcome = TerminalOutcome::Canceled(CancelEffect::NoEffect);
        Self(Start::Ended(Finished { outcome, done: unstarted_syscall(op) }))
    }

    fn by_engine(admitted: Result<Ticket<'env, Running>, Rejected<'env, '_, Heap>>) -> Self {
        Self(match admitted {
            Ok(ticket) => Start::Running(ticket),
            Err(rejected) => Start::Ended(Finished {
                outcome: TerminalOutcome::Failed {
                    error: rejected.error,
                    effect: FailureEffect::NoEffect,
                },
                done: unstarted_syscall(rejected.op),
            }),
        })
    }
}

/// Where the engine thread leaves a result for a future.
#[derive(Debug)]
struct Slot<T> {
    waker: Option<Waker>,
    result: Option<T>,
    /// The future is gone.
    abandoned: bool,
}

impl<T> Slot<T> {
    const EMPTY: Self = Self { waker: None, result: None, abandoned: false };

    /// Stores the result and returns whom to wake, or gives the result back if
    /// nobody waits.
    fn end(&mut self, result: T) -> Result<Option<Waker>, T> {
        if self.abandoned {
            return Err(result);
        }
        self.result = Some(result);
        Ok(self.waker.take())
    }

    /// Takes the result, or leaves `waker`. Returns the waker that is no longer
    /// needed, to be dropped without the lock.
    fn poll(&mut self, waker: Waker) -> (Poll<T>, Option<Waker>) {
        match self.result.take() {
            Some(result) => (Poll::Ready(result), Some(waker)),
            None => (Poll::Pending, self.waker.replace(waker)),
        }
    }

    /// The future goes away. What this returns is to be dropped without the lock.
    const fn abandon(&mut self) -> (Option<T>, Option<Waker>) {
        self.abandoned = true;
        (self.result.take(), self.waker.take())
    }
}

enum Request {
    Start(Arc<dyn Job>),
    Cancel(Arc<dyn Job>),
    Attach(Arc<Attachment>),
    Detach(ResourceKey),
}

/// Slot and generation of a registered descriptor.
type ResourceKey = (u32, u16);

struct Queue {
    /// Has room for three requests of each operation and two of each
    /// descriptor. An operation has a start and a cancel. The cancel of the one
    /// before it in the same place can still wait, but no older one: that one
    /// ended after its own start, which came after them.
    requests: VecDeque<Request>,
    /// Operations that have not ended, or whose result nobody took.
    operations: usize,
    /// Descriptors registered, being registered or being released.
    files: usize,
    /// No new work: the [`EngineThread`] is gone, or its engine is.
    closed: bool,
    /// The engine thread takes no requests any more.
    ended: bool,
    /// The engine thread found no request and is about to wait, or waits. The
    /// next request must wake it; until then a wakeup would only cost a system
    /// call.
    asleep: bool,
}

/// What the handles and the engine thread share.
struct Shared {
    queue: Mutex<Queue>,
    /// Signaled for the engine thread when its engine has nothing to wait for.
    ready: Condvar,
    /// Wakes the task that runs the engine, if it is not a thread.
    task: Option<AtomicWaker>,
    remote: Remote,
    operations: usize,
    files: usize,
}

impl core::fmt::Debug for Shared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shared")
            .field("operations", &self.operations)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

impl Shared {
    fn wake(&self) {
        if let Some(task) = &self.task {
            return task.wake();
        }
        self.ready.notify_one();
        self.remote.wake();
    }

    /// Queues a request that has its room, or gives it back after the end of
    /// the engine thread.
    fn push(&self, request: Request) -> Result<(), Request> {
        let asleep = {
            let mut queue = lock(&self.queue);
            if queue.ended {
                return Err(request);
            }
            queue.requests.push_back(request);
            core::mem::take(&mut queue.asleep)
        };
        if asleep || self.task.is_some() {
            self.wake();
        }
        Ok(())
    }

    fn close(&self) {
        lock(&self.queue).closed = true;
        self.wake();
    }

    /// Reserves the room of one operation.
    fn admit_operation(&self) -> Result<(), Error> {
        let mut queue = lock(&self.queue);
        if queue.closed {
            return Err(Error::new(ErrorKind::Canceled));
        }
        if queue.operations >= self.operations {
            return Err(Error::new(ErrorKind::Busy));
        }
        queue.operations = queue.operations.saturating_add(1);
        Ok(())
    }

    fn release_operation(&self) {
        let mut queue = lock(&self.queue);
        queue.operations = queue.operations.saturating_sub(1);
    }

    /// Reserves the room of one descriptor.
    fn admit_file(&self) -> Result<(), Error> {
        let mut queue = lock(&self.queue);
        if queue.closed {
            return Err(Error::new(ErrorKind::Canceled));
        }
        if queue.files >= self.files {
            return Err(Error::new(ErrorKind::LimitReached));
        }
        queue.files = queue.files.saturating_add(1);
        Ok(())
    }

    fn release_file(&self) {
        let mut queue = lock(&self.queue);
        queue.files = queue.files.saturating_sub(1);
    }
}

/// One operation, shared by its future and the engine thread.
struct Cell<B, const N: usize> {
    state: Mutex<State<B>>,
    /// Keeps the descriptors registered until the operation has ended.
    targets: [Descriptor; N],
    shared: Arc<Shared>,
}

struct State<B> {
    build: Option<B>,
    cookie: Option<CompletionCookie>,
    canceled: bool,
    ended: bool,
    slot: Slot<Result<Finished, Error>>,
}

/// A [`Cell`] whose closure type is erased.
trait Job: Send + Sync {
    /// Starts the operation, or ends it at once.
    fn start<'env>(&self, engine: &mut Engine<'env, Heap>) -> Option<Ticket<'env, Running>>;
    fn end(&self, result: Result<Finished, Error>);
    /// The running operation.
    fn cookie(&self) -> Option<CompletionCookie>;
    /// Marks it as canceled. Returns whether the engine thread must be told:
    /// not if it has ended, or was told before.
    fn cancel(&self) -> bool;
    fn poll(&self, waker: Waker) -> Poll<Result<Finished, Error>>;
    /// The future is gone. Returns the same as [`cancel`](Self::cancel).
    fn abandon(&self) -> bool;
}

/// The closure of an operation and what it owns.
struct Bound<P, B> {
    payload: P,
    build: B,
}

impl<P, B, const N: usize> Job for Cell<Bound<P, B>, N>
where
    P: Send,
    B: for<'a, 'env> FnOnce(
            P,
            Submitter<'a, 'env>,
            [TargetDescriptor<'env, 'static>; N],
        ) -> Started<'env>
        + Send,
{
    fn start<'env>(&self, engine: &mut Engine<'env, Heap>) -> Option<Ticket<'env, Running>> {
        let (Bound { payload, build }, canceled) = {
            let mut state = lock(&self.state);
            (state.build.take()?, state.canceled)
        };
        // `Handle::submit` checked that they are descriptors of this engine,
        // and `targets` keeps them registered.
        let targets = self.targets.each_ref().map(|descriptor| {
            let (index, generation) = descriptor.0.key;
            TargetDescriptor::Registered(ResourceId::new(index, generation))
        });
        match build(payload, Submitter { engine, canceled }, targets).0 {
            Start::Running(ticket) => {
                lock(&self.state).cookie = Some(ticket.cookie());
                Some(ticket)
            }
            Start::Ended(finished) => {
                self.end(Ok(finished));
                None
            }
        }
    }

    fn end(&self, result: Result<Finished, Error>) {
        let ended = {
            let mut state = lock(&self.state);
            state.cookie = None;
            state.ended = true;
            state.slot.end(result)
        };
        match ended {
            Ok(Some(waker)) => waker.wake(),
            Ok(None) => {}
            Err(unwanted) => {
                self.shared.release_operation();
                if let Ok(finished) = unwanted {
                    finished.done.discard();
                }
            }
        }
    }

    fn cookie(&self) -> Option<CompletionCookie> {
        lock(&self.state).cookie
    }

    fn cancel(&self) -> bool {
        let mut state = lock(&self.state);
        !state.ended && !core::mem::replace(&mut state.canceled, true)
    }

    fn poll(&self, waker: Waker) -> Poll<Result<Finished, Error>> {
        let (polled, _unneeded) = lock(&self.state).slot.poll(waker);
        if polled.is_ready() {
            // Now, and not when the engine thread lets go of this, so that the
            // task can start its next operation.
            self.shared.release_operation();
        }
        polled
    }

    fn abandon(&self) -> bool {
        let (result, _waker) = lock(&self.state).slot.abandon();
        if let Some(result) = result {
            self.shared.release_operation();
            if let Ok(finished) = result {
                finished.done.discard();
            }
        }
        self.cancel()
    }
}

/// Room for one descriptor, given back if nothing is attached.
pub(super) struct Place(Option<Arc<Shared>>);

impl core::fmt::Debug for Place {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}

impl Place {
    /// [`Handle::attach`] that cannot run out of room, and that refuses a
    /// descriptor which is not of the `expected` kind.
    pub(super) fn attach(
        mut self,
        descriptor: OwnedDescriptor,
        expected: Option<ResourceKind>,
    ) -> Attaching {
        let state = AttachState { descriptor: Some(descriptor), expected, slot: Slot::EMPTY };
        let attachment = Arc::new(Attachment { state: Mutex::new(state) });
        let request = Request::Attach(Arc::clone(&attachment));
        if self.0.as_ref().is_some_and(|shared| shared.push(request).is_ok()) {
            // The engine thread gives the room back.
            self.0 = None;
        } else {
            attachment.refuse(Error::new(ErrorKind::Canceled));
        }
        Attaching(attachment)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(shared) = &self.0 {
            shared.release_file();
        }
    }
}

/// A descriptor on its way to the engine.
struct Attachment {
    state: Mutex<AttachState>,
}

struct AttachState {
    descriptor: Option<OwnedDescriptor>,
    expected: Option<ResourceKind>,
    slot: Slot<Attached>,
}

type Attached = Result<Descriptor, (Error, OwnedDescriptor)>;

impl Attachment {
    fn end(&self, result: Attached) {
        // What nobody waits for is dropped here, without the lock.
        let ended = lock(&self.state).slot.end(result);
        if let Ok(Some(waker)) = ended {
            waker.wake();
        }
    }

    fn refuse(&self, error: Error) {
        let descriptor = lock(&self.state).descriptor.take();
        if let Some(descriptor) = descriptor {
            self.end(Err((error, descriptor)));
        }
    }
}

/// A descriptor registered with the engine of a [`Handle`].
///
/// Once the last clone is gone and the operations on it have ended, the engine
/// closes it.
#[derive(Debug, Clone)]
pub struct Descriptor(Arc<Registration>);

#[derive(Debug)]
struct Registration {
    key: ResourceKey,
    kind: ResourceKind,
    shared: Arc<Shared>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        // After its end the engine has closed them all.
        self.shared.push(Request::Detach(self.key)).ok();
    }
}

impl Descriptor {
    /// What it is, as found when it was registered.
    #[must_use]
    pub fn kind(&self) -> ResourceKind {
        self.0.kind
    }
}

/// An operation that [`Handle::submit`] did not accept.
pub struct Refused<B> {
    /// Why.
    pub error: Error,
    /// The closure, not called.
    pub build: B,
}

impl<B> core::fmt::Debug for Refused<B> {
    /// Without the closure, which has no `Debug`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Refused").field("error", &self.error).finish_non_exhaustive()
    }
}

impl<B> From<Refused<B>> for Error {
    fn from(refused: Refused<B>) -> Self {
        refused.error
    }
}

/// Gives operations to the engine of an [`EngineThread`], from any thread.
#[derive(Debug, Clone)]
pub struct Handle {
    shared: Arc<Shared>,
}

impl Handle {
    /// Registers a descriptor with the engine, as [`Engine::register`] does.
    ///
    /// The future gives the descriptor back with the errors of
    /// [`Engine::register`], with [`ErrorKind::LimitReached`] if
    /// [`Config::registered_files`] are registered, and with
    /// [`ErrorKind::Canceled`] after the end of the engine. Dropping the
    /// future closes the descriptor.
    ///
    /// # Errors
    ///
    /// The same limits, if they are known at once.
    pub fn attach(
        &self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Attaching, (Error, OwnedDescriptor)> {
        let descriptor = descriptor.into();
        match self.place() {
            Ok(place) => Ok(place.attach(descriptor, None)),
            Err(error) => Err((error, descriptor)),
        }
    }

    /// Reserves the room of one descriptor, before the operation that makes
    /// the descriptor.
    pub(super) fn place(&self) -> Result<Place, Error> {
        self.shared.admit_file()?;
        Ok(Place(Some(Arc::clone(&self.shared))))
    }

    /// Starts an operation. The engine thread calls `build` with `targets` as
    /// the operation names them, and `build` hands one operation to its
    /// [`Submitter`]. What else it needs, such as a buffer, it owns.
    ///
    /// The operation goes to the engine whether or not the future is polled.
    ///
    /// # Errors
    ///
    /// Gives `build` back, with [`ErrorKind::Busy`] if as many operations as
    /// the engine has room for have not ended or have a result that nobody
    /// took, [`ErrorKind::InvalidInput`] if a target belongs to another engine,
    /// and [`ErrorKind::Canceled`] after the end of the engine.
    pub fn submit<B, const N: usize>(
        &self,
        targets: [Descriptor; N],
        build: B,
    ) -> Result<Submission, Refused<B>>
    where
        B: for<'a, 'env> FnOnce(
                Submitter<'a, 'env>,
                [TargetDescriptor<'env, 'static>; N],
            ) -> Started<'env>
            + Send
            + 'static,
    {
        self.submit_with(targets, build, |build, engine, targets| build(engine, targets))
            .map_err(|(error, build)| Refused { error, build })
    }

    /// [`submit`](Self::submit) that gives back what the operation owns if it
    /// is refused.
    pub(super) fn submit_with<P, B, const N: usize>(
        &self,
        targets: [Descriptor; N],
        payload: P,
        build: B,
    ) -> Result<Submission, (Error, P)>
    where
        P: Send + 'static,
        B: for<'a, 'env> FnOnce(
                P,
                Submitter<'a, 'env>,
                [TargetDescriptor<'env, 'static>; N],
            ) -> Started<'env>
            + Send
            + 'static,
    {
        if !targets.iter().all(|target| Arc::ptr_eq(&target.0.shared, &self.shared)) {
            return Err((Error::new(ErrorKind::InvalidInput), payload));
        }
        if let Err(error) = self.shared.admit_operation() {
            return Err((error, payload));
        }
        let build = Bound { payload, build };
        let state = State {
            build: Some(build),
            cookie: None,
            canceled: false,
            ended: false,
            slot: Slot::EMPTY,
        };
        let shared = Arc::clone(&self.shared);
        let job: Arc<dyn Job> = Arc::new(Cell { state: Mutex::new(state), targets, shared });
        if self.shared.push(Request::Start(Arc::clone(&job))).is_err() {
            job.end(Err(Error::new(ErrorKind::Canceled)));
        }
        Ok(Submission { job: Some(job), shared: Arc::clone(&self.shared) })
    }
}

/// The future of a [`Handle::submit`].
///
/// It fails only if the engine ended without this operation: with the error of
/// the engine, or with [`ErrorKind::Canceled`]. Its buffers are then lost.
#[must_use = "dropping it asks to cancel the operation"]
pub struct Submission {
    /// `None` once the result was taken.
    job: Option<Arc<dyn Job>>,
    shared: Arc<Shared>,
}

impl core::fmt::Debug for Submission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Submission").field("taken", &self.job.is_none()).finish_non_exhaustive()
    }
}

impl Submission {
    /// Asks to cancel the operation. The future still tells how it ended, and
    /// gives its buffers back.
    pub fn cancel(&self) {
        if let Some(job) = &self.job
            && job.cancel()
        {
            // After its end the engine has ended the operation too.
            self.shared.push(Request::Cancel(Arc::clone(job))).ok();
        }
    }
}

impl Future for Submission {
    type Output = Result<Finished, Error>;

    /// # Panics
    ///
    /// If it is polled after it was ready.
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(job) = &self.job else { polled_again() };
        let polled = job.poll(context.waker().clone());
        if polled.is_ready() {
            self.job = None;
        }
        polled
    }
}

impl Drop for Submission {
    fn drop(&mut self) {
        if let Some(job) = self.job.take()
            && job.abandon()
        {
            self.shared.push(Request::Cancel(job)).ok();
        }
    }
}

#[cold]
#[expect(clippy::panic, reason = "a broken contract of `Future`, as in the standard library")]
pub(super) fn polled_again() -> ! {
    panic!("a future of an engine thread was polled after it was ready")
}

/// The future of a [`Handle::attach`].
#[must_use = "dropping it closes the descriptor"]
pub struct Attaching(Arc<Attachment>);

impl core::fmt::Debug for Attaching {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Attaching").finish_non_exhaustive()
    }
}

impl Future for Attaching {
    type Output = Result<Descriptor, (Error, OwnedDescriptor)>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let (polled, _unneeded) = lock(&self.0.state).slot.poll(context.waker().clone());
        polled
    }
}

impl Drop for Attaching {
    fn drop(&mut self) {
        let _unlocked = lock(&self.0.state).slot.abandon();
    }
}

/// An engine on a thread of its own.
///
/// Dropping it cancels what runs, waits until that has ended, and leaves the
/// results to their futures. It blocks for that long, so drop it outside the
/// tasks of an executor.
#[derive(Debug)]
pub struct EngineThread {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

type Ready = Result<Arc<Shared>, Error>;

impl EngineThread {
    /// Starts an engine. Waits until it is ready.
    ///
    /// # Errors
    ///
    /// Those of [`Engine::scope`], or the error if no thread could start.
    pub fn start(pcb: &'static ProcessControlBlock, config: &Config) -> Result<Self, Error> {
        let (started, start) = sync_channel(1);
        let config = config.clone();
        #[expect(
            clippy::disallowed_methods,
            reason = "the thread outlives this call; `Drop` joins it"
        )]
        let thread = Builder::new()
            .name("charon-engine".into())
            .spawn(move || own(pcb, &config, &started))
            .map_err(Error::from)?;
        let shared = start.recv().map_err(|_| Error::new(ErrorKind::Other))??;
        Ok(Self { shared, thread: Some(thread) })
    }

    /// A handle for the tasks. It does not keep the engine alive.
    #[must_use]
    pub fn handle(&self) -> Handle {
        Handle { shared: Arc::clone(&self.shared) }
    }
}

impl Drop for EngineThread {
    fn drop(&mut self) {
        self.shared.close();
        if let Some(thread) = self.thread.take()
            // A closure of an operation or a waker may hold the last owner.
            && thread.thread().id() != thread::current().id()
        {
            // If it panicked, `Owner` ended every operation.
            thread.join().ok();
        }
    }
}

/// The engine thread.
fn own(pcb: &'static ProcessControlBlock, config: &Config, started: &SyncSender<Ready>) {
    let ran = Engine::<Heap>::scope(pcb, config, |engine| {
        match Owner::new(engine, usize_from(config.registered_files), None) {
            Ok(owner) => {
                // It fails if `EngineThread::start` is gone.
                if started.send(Ok(Arc::clone(&owner.shared))).is_ok() {
                    owner.run();
                }
            }
            Err(error) => drop(started.send(Err(error))),
        }
    });
    if let Err(error) = ran {
        started.send(Err(error)).ok();
    }
}

struct Pending<'env> {
    job: Arc<dyn Job>,
    /// `None` once the engine was asked to cancel.
    ticket: Option<Ticket<'env, Running>>,
}

struct Owner<'a, 'env> {
    engine: &'a mut Engine<'env, Heap>,
    pending: BySlot<Pending<'env>>,
    /// Requests taken from the queue, all at once, and not handled yet. It has
    /// the same room, as it changes places with the queue's.
    taken: VecDeque<Request>,
    /// The operation whose closure runs, which may panic.
    starting: Option<Arc<dyn Job>>,
    shared: Arc<Shared>,
    /// What the operations end with that the engine did not end.
    failure: Error,
}

impl<'a, 'env> Owner<'a, 'env> {
    fn new(
        engine: &'a mut Engine<'env, Heap>,
        files: usize,
        task: Option<AtomicWaker>,
    ) -> Result<Self, Error> {
        let operations = engine.capacity();
        let room =
            operations.checked_mul(3).and_then(|room| room.checked_add(files.checked_mul(2)?));
        let room = room.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let requests = fallible::deque(room)?;
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                requests,
                operations: 0,
                files: 0,
                closed: false,
                ended: false,
                asleep: false,
            }),
            ready: Condvar::new(),
            task,
            remote: engine.remote(),
            operations,
            files,
        });
        let pending = BySlot::new(operations)?;
        Ok(Self {
            engine,
            pending,
            taken: fallible::deque(room)?,
            starting: None,
            shared,
            failure: Error::new(ErrorKind::Canceled),
        })
    }

    fn run(mut self) {
        let mut canceled = false;
        loop {
            let more = self.requests();
            // Under one lock with the test for requests, so that none is left
            // without a wakeup.
            let (more, closed) = {
                let mut queue = lock(&self.shared.queue);
                queue.asleep = !more && queue.requests.is_empty();
                (!queue.asleep, queue.closed)
            };
            if !canceled && closed {
                canceled = true;
                self.cancel_all();
            }
            if more {
                self.reap();
                continue;
            }
            match self.engine.wait_or_wake() {
                Ok(Wakeup::Completion(completion)) => self.finish(completion),
                Ok(Wakeup::Idle) if self.ends() => return,
                Ok(Wakeup::Idle | Wakeup::Remote) => {}
                Err(error) => {
                    self.failure = error;
                    return;
                }
            }
        }
    }

    fn reap(&mut self) {
        while let Some(completion) = self.engine.reap() {
            self.finish(completion);
        }
    }

    /// Waits for a request. Returns whether the thread is to end instead.
    fn ends(&self) -> bool {
        let mut queue = lock(&self.shared.queue);
        while queue.requests.is_empty() {
            if queue.closed {
                queue.ended = true;
                return true;
            }
            queue.asleep = true;
            queue = self.shared.ready.wait(queue).unwrap_or_else(PoisonError::into_inner);
        }
        false
    }

    /// Handles what waits, up to a limit, and tells whether more may wait.
    fn requests(&mut self) -> bool {
        if self.taken.is_empty() {
            core::mem::swap(&mut lock(&self.shared.queue).requests, &mut self.taken);
        }
        for _ in 0..TURN {
            let Some(request) = self.taken.pop_front() else { return false };
            self.handle(request);
        }
        !self.taken.is_empty()
    }

    fn handle(&mut self, request: Request) {
        match request {
            Request::Start(job) => self.start(job),
            Request::Cancel(job) => {
                if let Some(cookie) = job.cookie() {
                    self.cancel(cookie);
                }
            }
            Request::Attach(attachment) => self.attach(&attachment),
            Request::Detach((index, generation)) => {
                // Without operations on it, it stays registered only if the
                // system refuses to restore its mode. The engine then closes
                // it at its end.
                if self.engine.unregister(ResourceId::new(index, generation)).is_ok() {
                    self.shared.release_file();
                }
            }
        }
    }

    fn start(&mut self, job: Arc<dyn Job>) {
        if lock(&self.shared.queue).closed {
            job.cancel();
        }
        self.starting = Some(Arc::clone(&job));
        let started = job.start(self.engine);
        self.starting = None;
        let Some(ticket) = started else { return };
        let cookie = ticket.cookie();
        let pending = Pending { job, ticket: Some(ticket) };
        let inserted = self.pending.insert(cookie, pending);
        debug_assert!(inserted.is_ok(), "the engine reused the slot of a running operation");
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let ticket = self.pending.get_mut(cookie).and_then(|pending| pending.ticket.take());
        if let Some(ticket) = ticket {
            let _canceling = self.engine.cancel(ticket);
        }
    }

    fn cancel_all(&mut self) {
        for slot in 0..self.pending.capacity() {
            if let Some((cookie, _)) = self.pending.get_slot(slot) {
                self.cancel(cookie);
            }
        }
    }

    fn attach(&mut self, attachment: &Attachment) {
        let (descriptor, expected) = {
            let mut state = lock(&attachment.state);
            // Nobody waits for it, so it is not worth registering.
            let wanted = if state.slot.abandoned { None } else { state.descriptor.take() };
            (wanted, state.expected)
        };
        let Some(descriptor) = descriptor else {
            return self.shared.release_file();
        };
        match register(self.engine, descriptor, expected) {
            Ok(resource) => {
                let id = resource.id();
                let key = (id.index, id.generation);
                let shared = Arc::clone(&self.shared);
                let registration = Registration { key, kind: resource.kind(), shared };
                attachment.end(Ok(Descriptor(Arc::new(registration))));
            }
            Err(refused) => {
                self.shared.release_file();
                attachment.end(Err(refused));
            }
        }
    }

    fn finish(&mut self, completion: crate::op::Completion<Heap>) {
        let Some(pending) = self.pending.remove(completion.cookie) else {
            return completion.discard();
        };
        pending.job.end(Ok(Finished { outcome: completion.outcome, done: completion.done }));
    }
}

/// Registers a descriptor. NetBSD and OpenBSD do not tell internet sockets
/// apart, so the engine cannot count who made one non-blocking and refuses a
/// blocking one. The typed API, which names the kind it expects, is the only
/// owner of its sockets and changes the mode for good.
fn register<'env>(
    engine: &mut Engine<'env, Heap>,
    descriptor: OwnedDescriptor,
    expected: Option<ResourceKind>,
) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    {
        use crate::sys::os::set_nonblocking;
        use std::os::fd::AsFd as _;

        let refused = match engine.register_expecting(descriptor, expected) {
            Err((error, socket))
                if error.kind() == ErrorKind::Unsupported && expected.is_some() =>
            {
                socket
            }
            result => return result,
        };
        if let Err(error) = set_nonblocking(refused.as_fd(), true) {
            return Err((error, refused));
        }
        engine.register_expecting(refused, expected).inspect_err(|(_, socket)| {
            set_nonblocking(socket.as_fd(), false).ok();
        })
    }
    #[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
    engine.register_expecting(descriptor, expected)
}

impl Drop for Owner<'_, '_> {
    /// Also after a failed wait or a panic, no future may wait for ever.
    fn drop(&mut self) {
        {
            let mut queue = lock(&self.shared.queue);
            queue.closed = true;
            queue.ended = true;
        }
        if let Some(job) = self.starting.take() {
            job.end(Err(self.failure));
        }
        loop {
            let next = self.taken.pop_front();
            let request = next.or_else(|| lock(&self.shared.queue).requests.pop_front());
            match request {
                Some(Request::Start(job)) => job.end(Err(self.failure)),
                Some(Request::Attach(attachment)) => attachment.refuse(self.failure),
                Some(Request::Cancel(_) | Request::Detach(_)) => {}
                None => break,
            }
        }
        // The engine of a task outlives this. That of a thread ends with it.
        if self.shared.task.is_some() {
            self.cancel_all();
        }
        for slot in 0..self.pending.capacity() {
            let cookie = self.pending.get_slot(slot).map(|(cookie, _)| cookie);
            if let Some(pending) = cookie.and_then(|cookie| self.pending.remove(cookie)) {
                pending.job.end(Err(self.failure));
            }
        }
    }
}

/// What a task that runs an engine waits on, in the reactor of its executor.
#[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
pub(super) trait Reactor {
    /// Ready when the descriptor of the engine is, or after `timeout`. It must
    /// forget the readiness it reports, since the engine is drained next.
    fn poll_ready(
        &mut self,
        timeout: Option<core::time::Duration>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Error>>;
}

/// Runs `main` and `engine` until `main` has ended and nothing runs any more.
#[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
pub(super) async fn drive<F: Future>(
    engine: &mut Engine<'_, Heap>,
    mut reactor: impl Reactor,
    main: impl FnOnce(Handle) -> F,
) -> Result<F::Output, Error> {
    let files = engine.file_capacity();
    let mut owner = Owner::new(engine, files, Some(AtomicWaker::new()))?;
    let shared = Arc::clone(&owner.shared);
    let mut main = core::pin::pin!(main(Handle { shared: Arc::clone(&shared) }));
    let mut output = None;
    let ended = core::future::poll_fn(|context| {
        // What `main` asks for is handled below, so it need not wake this task.
        drop(shared.task.as_ref().and_then(AtomicWaker::take));
        if output.is_none()
            && let Poll::Ready(value) = main.as_mut().poll(context)
        {
            output = Some(value);
            lock(&shared.queue).closed = true;
            owner.cancel_all();
        }
        if let Some(task) = &shared.task {
            task.register(context.waker());
        }
        owner.poll(&mut reactor, output.is_some(), context)
    })
    .await;
    if let Err(error) = ended {
        owner.failure = error;
        return Err(error);
    }
    output.ok_or(Error::new(ErrorKind::Other))
}

#[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
impl Owner<'_, '_> {
    /// One turn. Ready when nothing runs any more after `main` has ended.
    fn poll(
        &mut self,
        reactor: &mut impl Reactor,
        ending: bool,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        if self.requests() {
            context.waker().wake_by_ref();
        }
        // Also hands the kernel what the requests have submitted.
        self.reap();
        // Not `in_flight`: the engine may run operations that are not from here.
        if ending && self.is_idle() && self.closes() {
            return Poll::Ready(Ok(()));
        }
        let timeout = self.engine.task_timeout()?;
        // It forgets the readiness before the engine is drained, so that it
        // sees what comes after that.
        if let Poll::Ready(ready) = reactor.poll_ready(timeout, context) {
            ready?;
            self.engine.take_remote_wakeup();
            self.reap();
            // Next the tasks that this has woken, then this one again.
            context.waker().wake_by_ref();
        }
        Poll::Pending
    }

    const fn is_idle(&self) -> bool {
        self.pending.is_empty()
    }

    /// Takes no more requests, unless some wait.
    fn closes(&self) -> bool {
        let mut queue = lock(&self.shared.queue);
        queue.ended = self.taken.is_empty() && queue.requests.is_empty();
        queue.ended
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_handle.rs"]
mod tests;
