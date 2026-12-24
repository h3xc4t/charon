//! A caller's blocking closures on the engine's own pool workers, or on
//! rayon's threads.
//!
//! [`Engine::scoped_offload`](crate::engine::Engine::scoped_offload) runs a
//! function that hands closures to those threads and joins every one of them
//! before it returns, so a closure can borrow whatever outlives the call.
//!
//! [`Engine::offload`](crate::engine::Engine::offload) makes one closure an operation
//! like any other, which ends with a completion.

use alloc::{boxed::Box, sync::Arc};
use core::{
    fmt,
    marker::PhantomData,
    mem::{self, ManuallyDrop, MaybeUninit},
    panic::AssertUnwindSafe,
};
use std::{
    panic::catch_unwind,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crossbeam_channel::{Receiver, Sender};

#[cfg(feature = "rayon")]
use crate::cpu::CpuPool;
use crate::{
    cookie::CompletionCookie,
    engine::RemoteShared,
    error::{Error, ErrorKind},
    fallible,
    op::Ticket,
    pool::{self, Pool},
    state::Running,
    sys::{Event, Moved},
};

bitflags::bitflags! {
    /// Where a closure may run. It runs nowhere else: a place that is not
    /// available is refused, never replaced.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct OffloadPlaces: u8 {
        /// The engine's own pool workers. Needs
        /// [`Quirks::OFFLOAD_MAY_BLOCK`](crate::quirks::Quirks::OFFLOAD_MAY_BLOCK)
        /// and, beside a shared pool,
        /// [`Config::local_workers`](crate::engine::Config::local_workers)
        /// or
        /// [`Config::elastic_workers`](crate::engine::Config::elastic_workers).
        const LOCAL = 1 << 0;
        /// The threads of rayon's global pool, for closures that compute.
        /// Needs [`ProcessControlBlock::with_rayon_offload`](crate::process::ProcessControlBlock::with_rayon_offload)
        /// and [`BackendMask::CPU_BOUND`](crate::backend::BackendMask::CPU_BOUND),
        /// and an engine that does not itself run on a rayon thread.
        ///
        /// One thread stays free of closures, so a pool of one takes none. Beside
        /// [`LOCAL`](Self::LOCAL) this place comes first, unless the engine has an
        /// unreaped [`CpuBound`](crate::backend::Backend::CpuBound) operation for each of
        /// the other threads and a worker of its own is free.
        #[cfg(feature = "rayon")]
        const RAYON = 1 << 1;
    }
}

/// A closure the workers did not take, returned unrun.
pub struct OffloadRejected<F> {
    /// Why it was refused.
    pub error: Error,
    /// The closure.
    pub closure: F,
}

impl<F> fmt::Debug for OffloadRejected<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffloadRejected").field("error", &self.error).finish_non_exhaustive()
    }
}

/// How far a closure has come.
#[derive(Debug)]
enum Progress<R> {
    Queued,
    Withdrawn,
    Running,
    /// `None` if it panicked.
    Done(Option<R>),
}

/// What a closure and its handle share.
#[derive(Debug)]
struct Packet<R>(Mutex<Progress<R>>);

impl<R> Packet<R> {
    /// No code of the caller's runs under the lock, so a poisoned one holds
    /// a whole value.
    fn lock(&self) -> MutexGuard<'_, Progress<R>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The progress, with the result moved out if there is one.
    fn take(&self) -> Progress<R> {
        let mut progress = self.lock();
        match *progress {
            Progress::Queued => Progress::Queued,
            Progress::Running => Progress::Running,
            Progress::Done(_) | Progress::Withdrawn => {
                mem::replace(&mut *progress, Progress::Withdrawn)
            }
        }
    }

    /// Runs `closure` unless it was withdrawn. The worker's side.
    fn run(&self, closure: impl FnOnce() -> R) {
        {
            let mut progress = self.lock();
            if !matches!(*progress, Progress::Queued) {
                return;
            }
            *progress = Progress::Running;
        }
        let result = catch_unwind(AssertUnwindSafe(closure));
        let (result, panic) = match result {
            Ok(result) => (Some(result), None),
            Err(panic) => (None, Some(panic)),
        };
        *self.lock() = Progress::Done(result);
        // Last: dropping the payload is the caller's code and may panic.
        drop(panic);
    }
}

/// The result of one closure, for
/// [`OffloadScope::join`](OffloadScope::join). Dropping it lets the closure
/// go on; the scope still waits for it.
///
/// `'scope` is unique to one scope, so a handle can neither leave it nor be
/// joined through another.
#[derive(Debug)]
#[must_use = "the closure's result is lost without a join"]
pub struct OffloadHandle<'scope, R> {
    packet: Arc<Packet<R>>,
    scope: PhantomData<fn(&'scope ()) -> &'scope ()>,
}

/// An erased closure on its way to a worker. Fields drop in order: the
/// closure, with everything it borrows, is gone before its end is signalled,
/// whether it ran or not.
pub(crate) struct Closure {
    run: Erased,
    ended: Ended,
}

/// A closure without the lifetime of its borrows, which only [`erase`] makes.
pub(crate) struct Erased(Box<dyn FnOnce() + Send>);

impl fmt::Debug for Erased {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Erased").finish_non_exhaustive()
    }
}

impl Erased {
    /// Runs the closure and drops it. Never unwinds. `false` if it panicked.
    fn run(self) -> bool {
        contained(self.0)
    }

    /// Runs the closure as the operation `cookie`, unless `state` says that it was
    /// withdrawn. It is gone, with everything it borrows, when this returns.
    pub(crate) fn run_operation(
        self,
        cookie: CompletionCookie,
        state: Option<&portable_atomic::AtomicU8>,
    ) -> Event {
        if !state.is_some_and(pool::start_job) {
            contained(|| drop(self));
            return Event::canceled(cookie);
        }
        if self.run() {
            return Event::new(cookie, Ok(0));
        }
        Event { moved: Moved::Unknown, ..Event::new(cookie, Err(Error::new(ErrorKind::Other))) }
    }
}

/// Runs the caller's code and keeps it from unwinding. `false` if it panicked.
///
/// The drop of a capture, a result or a panic's payload may panic, and so may the drop
/// of that panic's own payload: leak what a second one leaves, so that the worker goes
/// on.
fn contained(run: impl FnOnce()) -> bool {
    let Err(panic) = catch_unwind(AssertUnwindSafe(run)) else { return true };
    if let Err(panic) = catch_unwind(AssertUnwindSafe(|| drop(panic))) {
        let _leaked = ManuallyDrop::new(panic);
    }
    false
}

impl fmt::Debug for Closure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Closure").finish_non_exhaustive()
    }
}

/// Reports one closure's end when dropped. It owns its way to the engine:
/// the scope, and what the closure borrowed, may be gone once it reports.
#[must_use = "dropping it reports the end"]
pub(crate) struct Ended {
    post: Sender<()>,
    remote: Arc<RemoteShared>,
}

impl Drop for Ended {
    /// Post, then notify.
    fn drop(&mut self) {
        if self.post.try_send(()).is_ok() {
            self.remote.notify();
        }
    }
}

/// Where the ends of an engine's closures arrive.
#[derive(Debug)]
pub(crate) struct Ends {
    post: Sender<()>,
    posted: Receiver<()>,
    /// Most closures that have not ended. The channel has room for as many,
    /// so it is never full.
    room: usize,
    remote: Arc<RemoteShared>,
}

impl Ends {
    pub(crate) fn new(room: usize, remote: Arc<RemoteShared>) -> Self {
        let (post, posted) = crossbeam_channel::bounded(room);
        Self { post, posted, room, remote }
    }

    fn one(&self) -> Ended {
        Ended { post: self.post.clone(), remote: Arc::clone(&self.remote) }
    }
}

/// Where a closure was claimed for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Place {
    Local,
    #[cfg(feature = "rayon")]
    Rayon,
}

impl Closure {
    /// Runs the closure and drops it. Never unwinds. The caller reports the
    /// end by dropping what this returns.
    pub(crate) fn run(self) -> Ended {
        let Self { run, ended } = self;
        // `Packet::run` caught the closure's own panic.
        run.run();
        ended
    }
}

/// What a scope needs of its engine. Each is the same one for as long as the
/// scope exists.
pub(crate) trait Host {
    /// `None` if no place is enabled.
    fn ends(&self) -> Option<&Ends>;

    fn pool(&self) -> Option<&Pool<'_>>;

    #[cfg(feature = "rayon")]
    fn cpu(&self) -> Option<&CpuPool<'_>>;

    /// Waits until a backend has an event or a worker has notified the
    /// engine, and keeps what finished for the caller to reap. `false` if
    /// the engine cannot wait.
    fn drive(&mut self) -> bool;
}

/// Counts a closure in the first of `places` that takes one more, if there is `room`:
/// rayon, unless this engine's operations crowd it and a worker of its own is free.
/// The caller must then hand it over there.
///
/// # Errors
///
/// `InvalidInput` for no place, `Unsupported` for one that is not available, `Busy`
/// without room.
pub(crate) fn claim(
    host: &dyn Host,
    places: OffloadPlaces,
    room: impl FnOnce(&Ends) -> bool,
) -> Result<Place, Error> {
    if places.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let local = host.pool().filter(|pool| pool.takes_closures());
    let mut enabled = OffloadPlaces::empty();
    enabled.set(OffloadPlaces::LOCAL, local.is_some());
    #[cfg(feature = "rayon")]
    let rayon = host.cpu().filter(|cpu| cpu.takes_closures());
    #[cfg(feature = "rayon")]
    enabled.set(OffloadPlaces::RAYON, rayon.is_some());
    // `from_bits_retain` can name places that do not exist.
    let ends = host
        .ends()
        .filter(|_| enabled.contains(places))
        .ok_or(Error::new(ErrorKind::Unsupported))?;
    if !room(ends) {
        return Err(Error::new(ErrorKind::Busy));
    }
    // Queued operations would run before it on rayon's threads, for tens of milliseconds.
    #[cfg(feature = "rayon")]
    if places.contains(OffloadPlaces::all())
        && rayon.is_some_and(CpuPool::crowded)
        && local.is_some_and(Pool::claim_free_closure)
    {
        return Ok(Place::Local);
    }
    #[cfg(feature = "rayon")]
    if places.contains(OffloadPlaces::RAYON) && rayon.is_some_and(CpuPool::claim_closure) {
        return Ok(Place::Rayon);
    }
    if places.contains(OffloadPlaces::LOCAL) && local.is_some_and(Pool::claim_closure) {
        return Ok(Place::Local);
    }
    Err(Error::new(ErrorKind::Busy))
}

/// Proof that `'data` outlives the engine of lifetime `'env`, so that closures handed to
/// [`Engine::offload`](crate::engine::Engine::offload) can borrow data of the caller of
/// [`Engine::scope_with`](crate::engine::Engine::scope_with), which gives it out.
#[derive(Debug, Clone, Copy)]
pub struct Outside<'env, 'data>(PhantomData<&'env &'data ()>);

impl<'env, 'data: 'env> Outside<'env, 'data> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

/// What [`Engine::offload`](crate::engine::Engine::offload) returns: the operation's
/// ticket, and where the closure's result will be.
#[derive(Debug)]
#[must_use = "the ticket matches the completion, and the output has the result"]
pub struct OffloadTicket<'env, R> {
    /// The operation, to match its completion or [cancel](crate::engine::Engine::cancel)
    /// it.
    pub ticket: Ticket<'env, Running>,
    /// The closure's result, once the completion says that it finished.
    pub output: OffloadOutput<R>,
}

/// The result of one closure. Dropping it drops the result, whether it is there yet or
/// not.
#[derive(Debug)]
#[must_use = "it has the closure's result"]
pub struct OffloadOutput<R>(Arc<Mutex<Option<R>>>);

impl<R> OffloadOutput<R> {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    /// The same place, for the closure to put its result.
    pub(crate) fn share(&self) -> Self {
        Self(Arc::clone(&self.0))
    }

    pub(crate) fn put(self, result: R) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
    }

    /// Takes the result.
    ///
    /// # Errors
    ///
    /// Returns `self` if there is none: the closure has not finished, was cancelled or
    /// panicked. Its completion says which, and after a completion that says
    /// [`Completed`](crate::op::TerminalOutcome::Completed) there is one.
    pub fn take(self) -> Result<R, Self> {
        // No code of the caller's runs under the lock.
        let result = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        result.ok_or(self)
    }
}

/// Hands closures to other threads, inside
/// [`Engine::scoped_offload`](crate::engine::Engine::scoped_offload).
///
/// `'data` is what the closures may borrow.
pub struct OffloadScope<'scope, 'data> {
    host: &'scope mut (dyn Host + 'scope),
    /// Closures handed over whose end is not yet received.
    running: usize,
    /// Closures handed over whose result no join has taken.
    unjoined: usize,
    /// Invariant: neither lifetime may be exchanged for another.
    #[expect(clippy::type_complexity, reason = "a marker for two invariant lifetimes")]
    brand: PhantomData<(fn(&'scope ()) -> &'scope (), fn(&'data ()) -> &'data ())>,
}

impl fmt::Debug for OffloadScope<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffloadScope").field("running", &self.running).finish_non_exhaustive()
    }
}

/// Runs `body` with a scope on `host` and joins its closures.
pub(crate) fn scoped<'data, T>(
    host: &mut dyn Host,
    body: impl for<'scope> FnOnce(&mut OffloadScope<'scope, 'data>) -> T,
) -> T {
    let mut scope = OffloadScope { host, running: 0, unjoined: 0, brand: PhantomData };
    let result = body(&mut scope);
    while scope.running > 0 {
        scope.next_end();
    }
    result
    // A `body` that unwinds joins in `OffloadScope::drop`.
}

impl<'scope, 'data> OffloadScope<'scope, 'data> {
    /// Queues `closure` for a thread in one of `places`: rayon while it may
    /// take one more, else the engine's own workers.
    ///
    /// On those, work the engine queued earlier runs first. A closure may take every
    /// local worker, elastic ones included, for as long as it likes, which
    /// delays the engine's other work there.
    ///
    /// # Errors
    ///
    /// Every refusal returns the closure unrun:
    ///
    /// - [`ErrorKind::InvalidInput`]: `places` is empty.
    /// - [`ErrorKind::Unsupported`]: a place in `places` is not available.
    /// - [`ErrorKind::Busy`]: as many closures as the engine has slots have
    ///   not ended, or every place is full: rayon with a closure on all but
    ///   one of its threads, or an engine with only elastic workers and no
    ///   thread for one.
    /// - [`ErrorKind::OutOfMemory`]: no memory for the closure.
    pub fn spawn<F, R>(
        &mut self,
        places: OffloadPlaces,
        closure: F,
    ) -> Result<OffloadHandle<'scope, R>, OffloadRejected<F>>
    where
        F: FnOnce() -> R + Send + 'data,
        R: Send + 'data,
    {
        self.receive_ends();
        // Before the closure moves, so that a refusal can return it. The
        // place comes last: the closure is counted there.
        let admitted = fallible::uninit_box()
            .and_then(|room| self.admit(places).map(|(ended, place)| (room, ended, place)));
        let (room, ended, place) = match admitted {
            Ok(admitted) => admitted,
            Err(error) => return Err(OffloadRejected { error, closure }),
        };
        let packet = Arc::new(Packet(Mutex::new(Progress::Queued)));
        let shared = Arc::clone(&packet);
        // SAFETY: `running` counts the closure, and `Ended` reports it only once the box
        // is dropped. `scoped` owns the `OffloadScope`, whose `Drop` waits for that
        // report, also when unwinding, and the brand keeps the caller from moving another
        // scope into its place. `'data` is a parameter of `scoped`, so it outlives that
        // wait.
        #[expect(unsafe_code, reason = "a worker outlives the borrows of the closures it runs")]
        let run = unsafe { erase(room, move || shared.run(closure)) };
        // From here its end is reported, even if no worker takes it.
        self.running = self.running.saturating_add(1);
        self.unjoined = self.unjoined.saturating_add(1);
        let closure = Closure { run, ended };
        match place {
            Place::Local => {
                if let Some(pool) = self.host.pool() {
                    pool.offload(closure);
                }
            }
            #[cfg(feature = "rayon")]
            Place::Rayon => {
                if let Some(cpu) = self.host.cpu() {
                    cpu.offload(closure);
                }
            }
        }
        Ok(OffloadHandle { packet, scope: PhantomData })
    }

    /// The first of `places` that takes one more closure, which is counted
    /// there, and its way back.
    fn admit(&self, places: OffloadPlaces) -> Result<(Ended, Place), Error> {
        let place = claim(self.host, places, |ends| self.running < ends.room)?;
        let ends = self.host.ends().ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok((ends.one(), place))
    }

    /// Withdraws a closure that no worker has started: it never runs, and
    /// is dropped before the scope ends. `false` if it has started: it then
    /// goes on and keeps its own result.
    #[must_use = "a started closure goes on"]
    pub fn withdraw<R>(&mut self, handle: &OffloadHandle<'scope, R>) -> bool {
        let mut progress = handle.packet.lock();
        if matches!(*progress, Progress::Queued) {
            *progress = Progress::Withdrawn;
        }
        matches!(*progress, Progress::Withdrawn)
    }

    /// Waits for a closure and returns its result. The engine's operations
    /// go on meanwhile; their completions wait for the next
    /// [`reap`](crate::engine::Engine::reap), and so does what depends on
    /// them.
    ///
    /// A closure that waits for this engine to do something else than
    /// that blocks the join for ever.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Canceled`]: it was [withdrawn](Self::withdraw).
    /// - [`ErrorKind::Other`]: it panicked. What it did is unknown.
    #[expect(clippy::needless_pass_by_value, reason = "a result can be taken once")]
    pub fn join<R>(&mut self, handle: OffloadHandle<'scope, R>) -> Result<R, Error> {
        loop {
            match handle.packet.take() {
                Progress::Done(result) => {
                    self.unjoined = self.unjoined.saturating_sub(1);
                    return result.ok_or(Error::new(ErrorKind::Other));
                }
                Progress::Withdrawn => return Err(Error::new(ErrorKind::Canceled)),
                Progress::Queued | Progress::Running => {}
            }
            // A closure posts its result before its end, so this one was
            // dropped unrun, by a pool that lost its workers.
            if self.running == 0 {
                return Err(Error::new(ErrorKind::Other));
            }
            self.next_end();
        }
    }

    /// Receives the ends that are there, and waits for as many as closures
    /// were joined: a worker posts the end right after the result, so a
    /// joined closure no longer takes room.
    fn receive_ends(&mut self) {
        while self.host.ends().is_some_and(|ends| ends.posted.try_recv().is_ok()) {
            self.running = self.running.saturating_sub(1);
        }
        while self.running > self.unjoined {
            self.next_end_alone();
        }
    }

    /// Waits for a closure to end or for the engine to have an event.
    fn next_end(&mut self) {
        if self.host.ends().is_some_and(|ends| ends.posted.try_recv().is_ok()) {
            self.running = self.running.saturating_sub(1);
        } else if !self.host.drive() {
            self.next_end_alone();
        }
    }

    /// Waits for a closure to end, whatever state the engine is in.
    fn next_end_alone(&mut self) {
        // `Ends` holds a sender, so the channel stays connected.
        if let Some(ends) = self.host.ends() {
            ends.posted.recv().ok();
        }
        self.running = self.running.saturating_sub(1);
    }
}

impl Drop for OffloadScope<'_, '_> {
    /// Joins what is left when the scope's function unwinds. It must not
    /// return while a closure can still use a borrow, so it depends on the
    /// workers alone.
    fn drop(&mut self) {
        while self.running > 0 {
            self.next_end_alone();
        }
    }
}

/// `closure` in `room`, without the lifetime of its borrows.
///
/// # Safety
///
/// The box must be run or dropped before `'data` ends.
#[expect(unsafe_code, reason = "a worker outlives the borrows of the closures it runs")]
pub(crate) unsafe fn erase<'data, F: FnOnce() + Send + 'data>(
    room: Box<MaybeUninit<F>>,
    closure: F,
) -> Erased {
    let closure: Box<dyn FnOnce() + Send + 'data> = Box::write(room, closure);
    // SAFETY: only the lifetime bound changes, and the caller keeps to it.
    Erased(unsafe {
        mem::transmute::<Box<dyn FnOnce() + Send + 'data>, Box<dyn FnOnce() + Send + 'static>>(
            closure,
        )
    })
}

#[cfg(test)]
#[path = "../tests/kernel/portable/offload.rs"]
mod tests;
