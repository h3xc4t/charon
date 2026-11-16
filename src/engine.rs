//! The completion engine.
//!
//! The public contract is: [`submit`](Engine::submit) an operation, keep the
//! [`Ticket`], and later take the [`Completion`] from
//! [`reap`](Engine::reap) or [`wait`](Engine::wait).
//!
//! # Scope
//!
//! An engine exists only inside [`Engine::scope`]. The blocking pool's
//! workers are scoped threads that borrow state living in that scope, and
//! the scope cannot end before every worker has finished, so no worker can
//! outlive the memory it was given.
//!
//! # Routing
//!
//! An operation goes to the first active backend, in priority order, that
//! accepts it (see [`crate::backend`]). A backend may decline a particular
//! target (epoll declines regular files, the pool declines pipes); then the
//! next one is tried. If none accepts, the operation comes back intact.
//!
//! # Ownership of in-flight memory
//!
//! Submitting moves the operation's buffer into the engine's slot table,
//! where it stays until the backend reports the operation's terminal result.
//! User code never holds an in-flight buffer, so it cannot free or reuse
//! one. Cancelling only *requests* cancellation: the buffer moves to the
//! `Canceling` phase (the limbo set) and still comes back through a
//! completion. Dropping the engine cancels everything and waits for every
//! backend to let go; if waiting fails, the buffers are leaked rather than
//! freed.

use core::marker::PhantomData;
use std::collections::VecDeque;
use std::sync::Arc;
use std::thread;

use crate::backend::{Backend, BackendMask, candidates};
use crate::buf::{IoBuf, MemorySource};
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::{
    Completion, Done, FileId, OwnedDescriptor, SyscallOp, SyscallOpKind, TargetDescriptor, Ticket,
};
use crate::pool::{self, Pool};
use crate::slots::Slots;
use crate::state::{Canceling, InFlight, Phase, Running};
use crate::sys::{Driver as _, Event, Primary, RawBuf, Registered, Request, Start, Target, Wait};

/// How to set up an engine. Start from [`Config::default`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Most operations in flight at once. A backend with a smaller limit
    /// (io_uring's completion queue) lowers it further.
    pub capacity: u32,
    /// Submission-queue entries for io_uring.
    pub ring_entries: u32,
    /// Blocking-pool threads. Zero disables the pool.
    pub workers: usize,
    /// Backends the engine may use. Each one is used only if this build has
    /// a driver for it and its runtime probe passes.
    pub backends: BackendMask,
    /// Most descriptors registered at once.
    pub registered_files: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            capacity: 256,
            ring_entries: 256,
            workers: 4,
            backends: BackendMask::all(),
            registered_files: 1024,
        }
    }
}

impl Config {
    /// Sets [`capacity`](Self::capacity).
    #[must_use]
    pub const fn with_capacity(mut self, capacity: u32) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets [`ring_entries`](Self::ring_entries).
    #[must_use]
    pub const fn with_ring_entries(mut self, entries: u32) -> Self {
        self.ring_entries = entries;
        self
    }

    /// Sets [`workers`](Self::workers).
    #[must_use]
    pub const fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }

    /// Sets [`backends`](Self::backends).
    #[must_use]
    pub const fn with_backends(mut self, backends: BackendMask) -> Self {
        self.backends = backends;
        self
    }

    /// Sets [`registered_files`](Self::registered_files).
    #[must_use]
    pub const fn with_registered_files(mut self, files: u32) -> Self {
        self.registered_files = files;
        self
    }
}

/// An operation parked in the slot table while a backend owns it.
#[derive(Debug)]
enum Held<S: MemorySource, P: Phase> {
    Read(IoBuf<S, InFlight<P>>),
    Write(IoBuf<S, InFlight<P>>),
    FsSync,
    Timeout,
}

impl<S: MemorySource> Held<S, Running> {
    fn cancel(self) -> Held<S, Canceling> {
        match self {
            Self::Read(buf) => Held::Read(buf.cancel()),
            Self::Write(buf) => Held::Write(buf.cancel()),
            Self::FsSync => Held::FsSync,
            Self::Timeout => Held::Timeout,
        }
    }
}

impl<S: MemorySource, P: Phase> Held<S, P> {
    const fn kind(&self) -> SyscallOpKind {
        match self {
            Self::Read(_) => SyscallOpKind::Read,
            Self::Write(_) => SyscallOpKind::Write,
            Self::FsSync => SyscallOpKind::FsSync,
            Self::Timeout => SyscallOpKind::Timeout,
        }
    }

    /// Takes everything back from the backend.
    ///
    /// # Safety
    ///
    /// The backend must hold no pointer into the operation's memory: it
    /// either reported the terminal result or never accepted the operation.
    unsafe fn complete(self, transferred: Option<u32>) -> Done<S> {
        match self {
            Self::Read(buf) => {
                let len = transferred.unwrap_or(0) as usize;
                // SAFETY: forwarded from the caller.
                Done::Read(unsafe { buf.complete_with_len(len) })
            }
            // SAFETY: forwarded from the caller.
            Self::Write(buf) => Done::Write(unsafe { buf.complete() }),
            Self::FsSync => Done::FsSync,
            Self::Timeout => Done::Timeout,
        }
    }
}

/// A slot's content: which backend runs it, and whether it is running or in
/// limbo after a cancellation request.
#[derive(Debug)]
struct Flight<S: MemorySource> {
    backend: Backend,
    phase: FlightPhase<S>,
}

#[derive(Debug)]
enum FlightPhase<S: MemorySource> {
    Running(Held<S, Running>),
    Canceling(Held<S, Canceling>),
}

impl<S: MemorySource> FlightPhase<S> {
    /// # Safety
    ///
    /// As for [`Held::complete`].
    unsafe fn complete(self, transferred: Option<u32>) -> Done<S> {
        match self {
            // SAFETY: forwarded from the caller.
            Self::Running(held) => unsafe { held.complete(transferred) },
            // SAFETY: forwarded from the caller.
            Self::Canceling(held) => unsafe { held.complete(transferred) },
        }
    }
}

/// An operation the engine did not accept, handed back intact.
#[derive(Debug)]
pub struct Rejected<'fd, S: MemorySource> {
    /// Why it was not accepted: [`ErrorKind::Unsupported`] if no active
    /// backend takes it, [`ErrorKind::Busy`] if the engine is full.
    pub error: Error,
    /// The operation, buffers included, exactly as submitted.
    pub op: SyscallOp<'fd, S>,
}

/// A completion engine: one primary backend (io_uring or epoll on Linux,
/// kqueue on macOS and FreeBSD, an I/O completion port on Windows) plus
/// the blocking pool.
///
/// Not `Send` or `Sync`: one engine belongs to one thread.
#[derive(Debug)]
pub struct Engine<'env, S: MemorySource> {
    slots: Slots<Flight<S>>,
    files: Slots<Registered>,
    active: BackendMask,
    primary: Primary<'env>,
    pool: Option<Pool<'env>>,
    /// Terminal events taken from backends, not yet turned into
    /// completions.
    ready: VecDeque<Event>,
    _thread: PhantomData<*const ()>,
}

impl<S: MemorySource> Engine<'_, S> {
    /// Creates an engine, runs `f` with it, and tears it down.
    ///
    /// Teardown cancels every operation still in flight and waits for each
    /// to finish, then joins the pool's workers. This also happens if `f`
    /// panics.
    ///
    /// # Errors
    ///
    /// If a notifier or pool threads could not be created. A primary
    /// backend that fails its probe is skipped instead (see
    /// [`active_backends`](Self::active_backends)).
    pub fn scope<R>(config: &Config, f: impl FnOnce(&mut Engine<'_, S>) -> R) -> Result<R, Error> {
        let allowed = config.backends & BackendMask::IMPLEMENTED;
        let limit = config.capacity.clamp(1, CompletionCookie::MAX_SLOT + 1);
        let shared = pool::Shared::new(limit as usize, Primary::notifier(allowed)?);
        let primary = Primary::open(allowed, config.ring_entries, shared.notifier());
        let capacity = primary.capacity().map_or(limit, |cap| cap.min(limit));
        let workers = if allowed.contains(BackendMask::BLOCKING_POOL) {
            config.workers
        } else {
            0
        };
        let files = config.registered_files.max(1);
        let shared = &shared;

        thread::scope(move |scope| {
            let pool = if workers > 0 {
                Some(Pool::start(scope, workers, shared)?)
            } else {
                None
            };
            let mut active = primary
                .backend()
                .map_or(BackendMask::empty(), Backend::mask);
            if pool.is_some() {
                active |= BackendMask::BLOCKING_POOL;
            }
            let mut engine = Engine {
                slots: Slots::with_max_index(capacity - 1),
                files: Slots::with_max_index(files - 1),
                active,
                primary,
                pool,
                ready: VecDeque::new(),
                _thread: PhantomData,
            };
            // Dropping the engine drains it and disconnects the workers,
            // also while unwinding, so the scope's join cannot hang on them.
            Ok(f(&mut engine))
        })
    }
}

impl<S: MemorySource> Engine<'_, S> {
    /// Maximum number of operations in flight at once.
    /// [`submit`](Self::submit) rejects with [`ErrorKind::Busy`] beyond it.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    /// The backends this engine routes to: its primary backend, if one
    /// passed its probe, and the blocking pool, if it has workers.
    #[must_use]
    pub const fn active_backends(&self) -> BackendMask {
        self.active
    }

    /// Number of operations not yet completed, including those in limbo.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.slots.len()
    }

    /// Number of operations waiting for a backend to confirm a
    /// cancellation.
    #[must_use]
    pub fn in_limbo(&self) -> usize {
        self.slots
            .iter()
            .filter(|(_, _, flight)| matches!(flight.phase, FlightPhase::Canceling(_)))
            .count()
    }

    /// Whether some active backend can run `kind` for at least some
    /// targets.
    #[must_use]
    pub fn supports(&self, kind: SyscallOpKind) -> bool {
        candidates(kind, self.active).any(|backend| match backend {
            Backend::BlockingPool => self.pool.as_ref().is_some_and(|pool| pool.supports(kind)),
            _ => self.primary.supports(kind),
        })
    }

    /// Hands `descriptor` to the engine and returns a [`FileId`] that
    /// operations can target.
    ///
    /// On Windows this associates the handle with the engine's completion
    /// port, which is what lets that port serve it; the association is
    /// permanent, even after [`unregister`](Self::unregister).
    ///
    /// # Errors
    ///
    /// Returns the descriptor if the table is full ([`ErrorKind::Busy`]) or
    /// the backend refuses it.
    pub fn register(
        &mut self,
        descriptor: OwnedDescriptor,
    ) -> Result<FileId, (Error, OwnedDescriptor)> {
        let mut registered = Registered {
            descriptor: Arc::new(descriptor),
            #[cfg(windows)]
            associated: false,
        };
        let unwrap = |registered: Registered| match Arc::try_unwrap(registered.descriptor) {
            Ok(descriptor) => descriptor,
            Err(_) => unreachable!("a fresh registration is not shared"),
        };
        if let Err(error) = self.primary.register(&mut registered) {
            return Err((error, unwrap(registered)));
        }
        match self.files.insert(registered) {
            Ok((index, generation)) => Ok(FileId { index, generation }),
            Err(registered) => Err((Error::new(ErrorKind::Busy), unwrap(registered))),
        }
    }

    /// Takes a registered descriptor back.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more),
    /// [`ErrorKind::Busy`] while an operation that holds the descriptor is
    /// in flight.
    pub fn unregister(&mut self, id: FileId) -> Result<OwnedDescriptor, Error> {
        let Some(registered) = self.files.get(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        if Arc::strong_count(&registered.descriptor) > 1 {
            return Err(Error::new(ErrorKind::Busy));
        }
        let Some(registered) = self.files.remove(id.index, id.generation) else {
            unreachable!("looked up above");
        };
        Arc::try_unwrap(registered.descriptor).map_err(|_| Error::new(ErrorKind::Busy))
    }

    /// Hands `op` to the first active backend that accepts it.
    ///
    /// # Errors
    ///
    /// Returns the operation back, untouched, if no backend takes it
    /// ([`ErrorKind::Unsupported`]), the engine is full
    /// ([`ErrorKind::Busy`]: reap completions and retry), a registered
    /// target is stale ([`ErrorKind::BadDescriptor`]), or the chosen
    /// backend refuses it right now.
    pub fn submit<'fd>(
        &mut self,
        op: SyscallOp<'fd, S>,
    ) -> Result<Ticket<Running>, Rejected<'fd, S>> {
        let kind = op.kind();
        if candidates(kind, self.active).next().is_none() {
            return Err(Rejected {
                error: Error::new(ErrorKind::Unsupported),
                op,
            });
        }
        let target = match op.target().map(|target| resolve(&self.files, target)) {
            Some(Err(error)) => return Err(Rejected { error, op }),
            Some(Ok(target)) => Some(target),
            None => None,
        };

        // Move the buffer into its in-flight state and describe it to the
        // backends. `restore` rebuilds the caller's operation on rejection.
        let (held, restore) = into_held(op);
        let request = describe(&held, &restore, target);
        let flight = Flight {
            backend: Backend::BlockingPool,
            phase: FlightPhase::Running(held),
        };
        let (index, generation) = match self.slots.insert(flight) {
            Ok(key) => key,
            Err(flight) => {
                // SAFETY: no backend has seen the operation.
                let done = unsafe { flight.phase.complete(None) };
                return Err(restore.reject(Error::new(ErrorKind::Busy), done));
            }
        };
        let cookie = CompletionCookie::for_slot(kind, index, generation);

        let mut error = Error::new(ErrorKind::Unsupported);
        for backend in candidates(kind, self.active) {
            let start = match backend {
                Backend::BlockingPool => match &mut self.pool {
                    Some(pool) => pool.start(cookie, &request),
                    None => Start::Declined,
                },
                _ => self.primary.start(cookie, &request),
            };
            match start {
                Start::Accepted => {
                    if let Some(flight) = self.slots.get_mut(index, generation) {
                        flight.backend = backend;
                    }
                    return Ok(Ticket::new(cookie));
                }
                Start::Declined => {}
                Start::Rejected(rejected) => {
                    error = rejected;
                    break;
                }
            }
        }

        let Some(flight) = self.slots.remove(index, generation) else {
            unreachable!("slot was just filled");
        };
        // SAFETY: no backend accepted the operation.
        let done = unsafe { flight.phase.complete(None) };
        Err(restore.reject(error, done))
    }

    /// Asks the backend running the operation behind `ticket` to cancel it.
    ///
    /// The operation still completes through [`reap`](Self::reap) or
    /// [`wait`](Self::wait): with [`ErrorKind::Canceled`] if it was stopped,
    /// or with its real result if it finished first. Its buffer stays with
    /// the engine until then. Cancelling an operation whose completion was
    /// already reaped does nothing.
    pub fn cancel(&mut self, ticket: Ticket<Running>) -> Ticket<Canceling> {
        self.request_cancel(ticket.cookie());
        ticket.into_canceling()
    }

    fn request_cancel(&mut self, cookie: CompletionCookie) {
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        // Only a running operation gets a cancel request; this keeps
        // io_uring's completion-queue budget of two entries per operation.
        let backend = match self.slots.get(index, generation) {
            Some(Flight {
                backend,
                phase: FlightPhase::Running(_),
            }) => *backend,
            _ => return,
        };
        match backend {
            Backend::BlockingPool => {
                if let Some(pool) = &mut self.pool {
                    pool.cancel(cookie);
                }
            }
            _ => self.primary.cancel(cookie),
        }
        self.slots.update(index, generation, |flight| Flight {
            backend: flight.backend,
            phase: match flight.phase {
                FlightPhase::Running(held) => FlightPhase::Canceling(held.cancel()),
                limbo @ FlightPhase::Canceling(_) => limbo,
            },
        });
    }

    /// Takes one finished operation, without blocking.
    pub fn reap(&mut self) -> Option<Completion<S>> {
        loop {
            if let Some(event) = self.ready.pop_front() {
                match self.finish(event) {
                    Some(completion) => return Some(completion),
                    None => continue,
                }
            }
            // Primary first: consuming its wakeup resets the notifier, and
            // only then is the pool's channel read. A worker that posts
            // after that read notifies again, so its result is never left
            // behind while the engine sleeps.
            let _ = self.primary.poll(&mut self.ready, Wait::No);
            if let Some(pool) = &mut self.pool {
                let _ = pool.poll(&mut self.ready, Wait::No);
            }
            if self.ready.is_empty() {
                return None;
            }
        }
    }

    /// Takes one finished operation, blocking until there is one.
    ///
    /// Returns `Ok(None)` if nothing is in flight.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn wait(&mut self) -> Result<Option<Completion<S>>, Error> {
        loop {
            if let Some(completion) = self.reap() {
                return Ok(Some(completion));
            }
            if self.slots.is_empty() {
                return Ok(None);
            }
            match (self.primary.backend(), &mut self.pool) {
                (Some(_), _) => self.primary.poll(&mut self.ready, Wait::Yes)?,
                (None, Some(pool)) => pool.wait(&mut self.ready)?,
                (None, None) => unreachable!("an operation was accepted by no backend"),
            }
        }
    }

    fn finish(&mut self, event: Event) -> Option<Completion<S>> {
        let cookie = event.cookie;
        let Some(flight) = self
            .slots
            .remove(cookie.slot().value(), cookie.generation())
        else {
            debug_assert!(false, "completion for an unknown operation: {cookie:?}");
            return None;
        };
        // SAFETY: this is the operation's terminal event, so its backend
        // holds no pointer into the operation's memory any more.
        let done = unsafe { flight.phase.complete(event.result.as_ref().ok().copied()) };
        Some(Completion {
            cookie,
            result: event.result,
            done,
        })
    }

    /// Cancels everything and waits until every backend has released every
    /// buffer.
    fn drain(&mut self) -> Result<(), Error> {
        let running: Vec<(u32, u16)> = self
            .slots
            .iter()
            .filter(|(_, _, flight)| matches!(flight.phase, FlightPhase::Running(_)))
            .map(|(index, generation, _)| (index, generation))
            .collect();
        for (index, generation) in running {
            // Drivers key operations by the full cookie, kind included.
            let Some(kind) = self
                .slots
                .get(index, generation)
                .map(|flight| flight.phase.kind())
            else {
                continue;
            };
            self.request_cancel(CompletionCookie::for_slot(kind, index, generation));
        }
        while self.wait()?.is_some() {}
        Ok(())
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn decline_on_uring(&mut self, kind: SyscallOpKind) {
        if let Primary::Uring(driver) = &mut self.primary {
            driver.declined = Some(kind);
        }
    }
}

impl<S: MemorySource> FlightPhase<S> {
    const fn kind(&self) -> SyscallOpKind {
        match self {
            Self::Running(held) => held.kind(),
            Self::Canceling(held) => held.kind(),
        }
    }
}

impl<S: MemorySource> Drop for Engine<'_, S> {
    fn drop(&mut self) {
        if self.drain().is_err() {
            // A backend may still write into these buffers; never free
            // them.
            self.slots.leak();
        }
    }
}

/// Resolves what an operation acts on.
fn resolve<'a>(
    files: &'a Slots<Registered>,
    target: TargetDescriptor<'a>,
) -> Result<Target<'a>, Error> {
    match target {
        TargetDescriptor::Borrowed(descriptor) => Ok(Target {
            descriptor,
            registered: None,
        }),
        TargetDescriptor::Registered(id) => {
            #[cfg(unix)]
            use std::os::fd::AsFd as _;
            #[cfg(windows)]
            use std::os::windows::io::AsHandle as _;

            let registered = files
                .get(id.index, id.generation)
                .ok_or(Error::new(ErrorKind::BadDescriptor))?;
            Ok(Target {
                #[cfg(unix)]
                descriptor: registered.descriptor.as_fd(),
                #[cfg(windows)]
                descriptor: registered.descriptor.as_handle(),
                registered: Some(registered),
            })
        }
    }
}

/// The non-buffer parts of an operation, kept to rebuild it on rejection.
#[derive(Debug, Clone, Copy)]
enum Restore<'fd> {
    Read {
        target: TargetDescriptor<'fd>,
        offset: Option<u64>,
    },
    Write {
        target: TargetDescriptor<'fd>,
        offset: Option<u64>,
    },
    FsSync {
        target: TargetDescriptor<'fd>,
        data_only: bool,
    },
    Timeout {
        duration: core::time::Duration,
    },
}

impl<'fd> Restore<'fd> {
    fn reject<S: MemorySource>(self, error: Error, done: Done<S>) -> Rejected<'fd, S> {
        let op = match (self, done) {
            (Self::Read { target, offset }, Done::Read(buf)) => SyscallOp::Read {
                target,
                buf: buf.reset(),
                offset,
            },
            (Self::Write { target, offset }, Done::Write(buf)) => SyscallOp::Write {
                target,
                buf: buf.reset(),
                offset,
            },
            (Self::FsSync { target, data_only }, Done::FsSync) => {
                SyscallOp::FsSync { target, data_only }
            }
            (Self::Timeout { duration }, Done::Timeout) => SyscallOp::Timeout { duration },
            _ => unreachable!("an operation completes as its own kind"),
        };
        Rejected { error, op }
    }
}

/// Moves an operation's buffer into its in-flight state.
fn into_held<S: MemorySource>(op: SyscallOp<'_, S>) -> (Held<S, Running>, Restore<'_>) {
    match op {
        SyscallOp::Read {
            target,
            buf,
            offset,
        } => (Held::Read(buf.submit()), Restore::Read { target, offset }),
        SyscallOp::Write {
            target,
            buf,
            offset,
        } => (Held::Write(buf.submit()), Restore::Write { target, offset }),
        SyscallOp::FsSync { target, data_only } => {
            (Held::FsSync, Restore::FsSync { target, data_only })
        }
        SyscallOp::Timeout { duration } => (Held::Timeout, Restore::Timeout { duration }),
    }
}

/// What the backends are told about a parked operation.
fn describe<'a, S: MemorySource>(
    held: &Held<S, Running>,
    restore: &Restore<'_>,
    target: Option<Target<'a>>,
) -> Request<'a> {
    let target = || target.unwrap_or_else(|| unreachable!("operation without a target"));
    match (held, *restore) {
        (Held::Read(buf), Restore::Read { offset, .. }) => {
            let (address, capacity, _) = buf.raw_parts();
            Request::Read {
                target: target(),
                buf: RawBuf::new(address, capacity),
                offset,
            }
        }
        (Held::Write(buf), Restore::Write { offset, .. }) => {
            let (address, _, len) = buf.raw_parts();
            Request::Write {
                target: target(),
                buf: RawBuf::new(address, len),
                offset,
            }
        }
        (Held::FsSync, Restore::FsSync { data_only, .. }) => Request::FsSync {
            target: target(),
            data_only,
        },
        (Held::Timeout, Restore::Timeout { duration }) => Request::Timeout { duration },
        _ => unreachable!("an operation is held as its own kind"),
    }
}

#[cfg(all(test, target_os = "linux"))]
impl<S: MemorySource> Engine<'_, S> {
    /// The backend running an operation, while it is in flight.
    fn backend_of(&self, cookie: CompletionCookie) -> Option<Backend> {
        self.slots
            .get(cookie.slot().value(), cookie.generation())
            .map(|flight| flight.backend)
    }
}

#[cfg(all(test, target_os = "linux", not(miri)))]
mod tests {
    use core::time::Duration;
    use std::os::fd::{AsFd, OwnedFd};
    use std::time::Instant;

    use super::*;
    use crate::buf::Heap;
    use crate::state::Unsubmitted;

    const URING: BackendMask = BackendMask::LINUX_IO_URING.union(BackendMask::BLOCKING_POOL);
    const EPOLL: BackendMask = BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL);
    const POOL: BackendMask = BackendMask::BLOCKING_POOL;
    const ALL: [BackendMask; 3] = [URING, EPOLL, POOL];
    const POLLERS: [BackendMask; 2] = [URING, EPOLL];

    fn config(backends: BackendMask) -> Config {
        Config::default().with_capacity(8).with_backends(backends)
    }

    /// Runs `test` with an engine on each of `backends`, checking that
    /// exactly those backends passed their probes.
    fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
        for &backends in backends {
            Engine::scope(&config(backends), |engine| {
                assert_eq!(engine.active_backends(), backends);
                test(engine);
            })
            .expect("engine");
        }
    }

    fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
        let mut buf = IoBuf::new(Heap::new(bytes.len()));
        buf.fill_from(bytes);
        buf
    }

    fn only<S: MemorySource>(engine: &mut Engine<'_, S>) -> Completion<S> {
        engine
            .wait()
            .expect("wait")
            .expect("an operation is in flight")
    }

    fn memfd() -> OwnedFd {
        rustix::fs::memfd_create("charon-test", rustix::fs::MemfdFlags::CLOEXEC).expect("memfd")
    }

    fn read_op(target: TargetDescriptor<'_>, len: usize) -> SyscallOp<'_, Heap> {
        SyscallOp::Read {
            target,
            buf: IoBuf::new(Heap::new(len)),
            offset: None,
        }
    }

    #[test]
    fn supported_kinds_follow_the_active_backends() {
        each(&[URING], |engine| {
            for kind in [
                SyscallOpKind::Read,
                SyscallOpKind::Write,
                SyscallOpKind::FsSync,
                SyscallOpKind::Timeout,
                SyscallOpKind::AsyncCancel,
            ] {
                assert!(engine.supports(kind), "{kind:?}");
            }
            assert!(
                !engine.supports(SyscallOpKind::OpenAt),
                "no driver code for it yet"
            );
            assert!(!engine.supports(SyscallOpKind::ResolveDns));
        });
        each(&[EPOLL], |engine| {
            // fsync is not a readiness operation; the pool provides it.
            assert!(engine.supports(SyscallOpKind::FsSync));
            assert!(engine.supports(SyscallOpKind::Timeout));
        });
        each(&[POOL], |engine| {
            assert!(engine.supports(SyscallOpKind::Read));
            assert!(!engine.supports(SyscallOpKind::Timeout));
        });
    }

    #[test]
    fn file_write_sync_read() {
        each(&ALL, |engine| {
            let file = memfd();
            let target = TargetDescriptor::Borrowed(file.as_fd());

            let ticket = engine
                .submit(SyscallOp::Write {
                    target,
                    buf: filled(b"hello, styx"),
                    offset: Some(0),
                })
                .expect("submit write");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.result, Ok(11));
            assert!(matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx"));

            let _ = engine
                .submit(SyscallOp::FsSync {
                    target,
                    data_only: true,
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.result, Ok(0));
            assert!(matches!(done.done, Done::FsSync));

            let _ = engine
                .submit(SyscallOp::Read {
                    target,
                    buf: IoBuf::new(Heap::new(64)),
                    offset: Some(7),
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.result, Ok(4));
            let Done::Read(buf) = done.done else {
                panic!("not a read")
            };
            assert_eq!(buf.as_slice(), b"styx");

            assert_eq!(engine.in_flight(), 0);
            assert!(engine.wait().expect("wait").is_none());
        });
    }

    #[test]
    fn routing_falls_back_by_target() {
        each(&[EPOLL], |engine| {
            let file = memfd();
            let (reader, _writer) = std::io::pipe().expect("pipe");

            // epoll refuses regular files; the pool takes them.
            let disk = engine
                .submit(read_op(file.as_fd().into(), 8))
                .expect("submit");
            assert_eq!(
                engine.backend_of(disk.cookie()),
                Some(Backend::BlockingPool)
            );
            let pipe = engine
                .submit(read_op(reader.as_fd().into(), 8))
                .expect("submit");
            assert_eq!(engine.backend_of(pipe.cookie()), Some(Backend::LinuxEpoll));
        });
        each(&[URING], |engine| {
            let file = memfd();
            let ticket = engine
                .submit(read_op(file.as_fd().into(), 8))
                .expect("submit");
            assert_eq!(
                engine.backend_of(ticket.cookie()),
                Some(Backend::LinuxIoUring)
            );
        });
    }

    #[test]
    fn pool_refuses_descriptors_that_can_block_forever() {
        each(&[POOL], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let rejected = engine
                .submit(read_op(reader.as_fd().into(), 8))
                .expect_err("a pipe read could block a worker forever");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let SyscallOp::Read { buf, .. } = rejected.op else {
                panic!("not the read that was submitted")
            };
            assert_eq!(buf.capacity(), 8);

            let rejected = engine
                .submit(SyscallOp::Timeout {
                    duration: Duration::ZERO,
                })
                .expect_err("the pool has no timers");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        });
    }

    #[test]
    fn pipe_round_trip() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let _ = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(b"obol"),
                    offset: None,
                })
                .expect("submit");
            assert_eq!(only(engine).result, Ok(4));
            let _ = engine
                .submit(read_op(reader.as_fd().into(), 16))
                .expect("submit");
            let done = only(engine);
            assert!(matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol"));
        });
    }

    /// A readiness backend must never block the engine thread: a write
    /// larger than the pipe completes short instead of waiting for a
    /// reader.
    #[test]
    fn large_pipe_write_completes_short() {
        each(&POLLERS, |engine| {
            let (_reader, writer) = std::io::pipe().expect("pipe");
            let started = Instant::now();
            let _ = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(&vec![7; 1 << 20]),
                    offset: None,
                })
                .expect("submit");
            let written = only(engine).result.expect("write");
            assert!(written > 0 && written < 1 << 20, "{written}");
            assert!(started.elapsed() < Duration::from_secs(5));
        });
    }

    #[test]
    fn timeout_completes_without_a_descriptor() {
        each(&POLLERS, |engine| {
            let started = Instant::now();
            let ticket = engine
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_millis(30),
                })
                .expect("submit");
            assert!(engine.reap().is_none());
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.result, Ok(0));
            assert!(started.elapsed() >= Duration::from_millis(30));
        });
    }

    #[test]
    fn cancelled_read_returns_its_buffer() {
        each(&POLLERS, |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let ticket = engine
                .submit(read_op(reader.as_fd().into(), 32))
                .expect("submit");
            assert!(engine.reap().is_none(), "nothing was written to the pipe");
            assert_eq!((engine.in_flight(), engine.in_limbo()), (1, 0));

            let ticket = engine.cancel(ticket);
            assert_eq!(engine.in_limbo(), 1);
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(
                done.result.expect_err("cancelled").kind(),
                ErrorKind::Canceled
            );
            let Done::Read(buf) = done.done else {
                panic!("not a read")
            };
            assert!(buf.is_empty());
            assert_eq!(buf.capacity(), 32);
            assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
        });
    }

    #[test]
    fn cancelled_timeout_completes_cancelled() {
        each(&POLLERS, |engine| {
            let ticket = engine
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_secs(3600),
                })
                .expect("submit");
            let _ = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(
                done.result.expect_err("cancelled").kind(),
                ErrorKind::Canceled
            );
        });
    }

    #[test]
    fn cancel_after_completion_is_harmless() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let _ = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(b"obol"),
                    offset: None,
                })
                .expect("submit");
            assert_eq!(only(engine).result, Ok(4));

            let read = engine
                .submit(read_op(reader.as_fd().into(), 8))
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.result, Ok(4));
            // Reaped already: cancelling is a no-op.
            let _ = engine.cancel(read);
            assert_eq!(engine.in_flight(), 0);
            assert!(engine.wait().expect("wait").is_none());
        });
    }

    /// The claim eager submission rests on: once `submit` returns, the
    /// backend holds its own reference to the file, so the borrow may end.
    #[test]
    fn target_may_be_closed_once_submitted() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let ticket = engine
                .submit(read_op(reader.as_fd().into(), 8))
                .expect("submit");
            drop(reader);

            std::io::Write::write_all(&mut &writer, b"lethe").expect("write");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.result, Ok(5));
            assert!(matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"lethe"));
        });
    }

    #[test]
    fn kernel_errors_are_normalised() {
        each(&ALL, |engine| {
            // A regular file opened read-only: every backend reaches the
            // kernel (io_uring itself, epoll through the pool).
            let file = std::fs::File::open("/proc/self/exe").expect("open");
            let _ = engine
                .submit(SyscallOp::Write {
                    target: file.as_fd().into(),
                    buf: filled(b"x"),
                    offset: Some(0),
                })
                .expect("submit");
            let done = only(engine);
            let error = done.result.expect_err("not writable");
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(error.os_code(), rustix::io::Errno::BADF.raw_os_error());
            assert!(matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"x"));
        });
    }

    #[test]
    fn admission_control_pushes_back() {
        each(&ALL, |engine| {
            let file = memfd();
            let capacity = engine.capacity();
            let op = |engine: &Engine<'_, Heap>| {
                if engine.active_backends() == POOL {
                    read_op(file.as_fd().into(), 8)
                } else {
                    SyscallOp::Timeout {
                        duration: Duration::from_millis(1),
                    }
                }
            };
            let (mut accepted, mut seen, mut rejections) = (Vec::new(), Vec::new(), 0);
            while accepted.len() < capacity * 8 {
                match engine.submit(op(engine)) {
                    Ok(ticket) => accepted.push(ticket.cookie()),
                    Err(rejected) => {
                        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                        assert_eq!(engine.in_flight(), capacity);
                        rejections += 1;
                        seen.push(only(engine).cookie);
                    }
                }
            }
            while let Some(done) = engine.wait().expect("wait") {
                seen.push(done.cookie);
            }
            assert!(rejections > 0);
            seen.sort_by_key(CompletionCookie::raw_value);
            accepted.sort_by_key(CompletionCookie::raw_value);
            assert_eq!(seen, accepted);
        });
    }

    #[test]
    fn rejected_operation_comes_back_intact() {
        let config = config(URING).with_capacity(1);
        Engine::<Heap>::scope(&config, |engine| {
            let file = memfd();
            let _first = engine
                .submit(SyscallOp::Timeout {
                    duration: Duration::from_secs(3600),
                })
                .expect("submit");
            let rejected = engine
                .submit(SyscallOp::Write {
                    target: file.as_fd().into(),
                    buf: filled(b"acheron"),
                    offset: Some(3),
                })
                .expect_err("the engine is full");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            let SyscallOp::Write { buf, offset, .. } = rejected.op else {
                panic!("not the write that was submitted")
            };
            assert_eq!((buf.as_slice(), offset), (&b"acheron"[..], Some(3)));
            assert_eq!(engine.in_flight(), 1);
        })
        .expect("engine");
    }

    #[test]
    fn registered_files() {
        each(&ALL, |engine| {
            let id = engine.register(memfd()).expect("register");
            let _ = engine
                .submit(SyscallOp::Write {
                    target: id.into(),
                    buf: filled(b"charon"),
                    offset: Some(0),
                })
                .expect("submit");
            assert_eq!(only(engine).result, Ok(6));
            let _ = engine
                .submit(SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(8)),
                    offset: Some(0),
                })
                .expect("submit");
            assert!(
                matches!(only(engine).done, Done::Read(ref buf) if buf.as_slice() == b"charon")
            );

            let _file = engine.unregister(id).expect("unregister");
            assert_eq!(
                engine.unregister(id).expect_err("gone").kind(),
                ErrorKind::BadDescriptor
            );
            let stale = engine
                .submit(read_op(id.into(), 8))
                .expect_err("stale registration");
            assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
        });
    }

    /// Several operations may be in flight on one registered descriptor.
    #[test]
    fn concurrent_operations_on_one_registered_descriptor() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader.into()).expect("register");
            let first = engine.submit(read_op(id.into(), 4)).expect("first");
            let second = engine.submit(read_op(id.into(), 4)).expect("second");
            assert!(engine.reap().is_none());

            std::io::Write::write_all(&mut &writer, b"abcdefgh").expect("write");
            let mut cookies = vec![only(engine).cookie, only(engine).cookie];
            cookies.sort_by_key(CompletionCookie::raw_value);
            let mut expected = vec![first.cookie(), second.cookie()];
            expected.sort_by_key(CompletionCookie::raw_value);
            assert_eq!(cookies, expected);
        });
    }

    /// A descriptor opened in the wrong direction fails instead of waiting
    /// for a readiness that never comes.
    #[test]
    fn wrong_direction_fails() {
        each(&POLLERS, |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let _ = engine
                .submit(SyscallOp::Write {
                    target: reader.as_fd().into(),
                    buf: filled(b"x"),
                    offset: None,
                })
                .expect("submit");
            let error = only(engine).result.expect_err("read end is not writable");
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        });
    }

    #[test]
    fn unregister_waits_for_operations_holding_the_descriptor() {
        each(&[EPOLL], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader.into()).expect("register");
            let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
            assert_eq!(
                engine.unregister(id).expect_err("in use").kind(),
                ErrorKind::Busy
            );
            let _ = engine.cancel(ticket);
            let _ = only(engine);
            engine.unregister(id).expect("unregister");
        });
    }

    #[test]
    fn drop_with_operations_in_flight_does_not_hang() {
        for backends in ALL {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let file = memfd();
            Engine::<Heap>::scope(&config(backends), |engine| {
                for _ in 0..2 {
                    let _ = engine.submit(read_op(reader.as_fd().into(), 4096));
                    let _ = engine.submit(read_op(file.as_fd().into(), 4096));
                }
                let _ = engine.submit(SyscallOp::Timeout {
                    duration: Duration::from_secs(3600),
                });
                assert!(engine.in_flight() >= 2);
            })
            .expect("engine");
        }
    }

    #[test]
    fn panic_inside_the_scope_does_not_hang() {
        for backends in ALL {
            let outcome = std::panic::catch_unwind(|| {
                let (reader, _writer) = std::io::pipe().expect("pipe");
                let file = memfd();
                Engine::<Heap>::scope(&config(backends), |engine| {
                    let _ = engine.submit(read_op(reader.as_fd().into(), 64));
                    let _ = engine.submit(read_op(file.as_fd().into(), 64));
                    panic!("inside the scope");
                })
            });
            assert!(outcome.is_err(), "{backends:?}");
        }
    }

    /// A pool result posted while the engine is about to sleep must still
    /// wake it: many short pool jobs, each awaited with a blocking wait.
    #[test]
    fn pool_results_always_wake_the_engine() {
        let rounds = 500;
        each(&[EPOLL, URING, POOL], |engine| {
            // Push reads to the pool even when io_uring could serve them.
            engine.decline_on_uring(SyscallOpKind::Read);
            let file = memfd();
            for _ in 0..rounds {
                let ticket = engine
                    .submit(read_op(file.as_fd().into(), 8))
                    .expect("submit");
                assert_eq!(
                    engine.backend_of(ticket.cookie()),
                    Some(Backend::BlockingPool)
                );
                assert_eq!(only(engine).cookie, ticket.cookie());
            }
        });
    }

    /// Cancelling races workers picking jobs up: every job still completes
    /// exactly once, either cancelled or done, with its buffer.
    #[test]
    fn pool_cancellation_races_workers() {
        for backends in [EPOLL, POOL] {
            let config = config(backends).with_capacity(64).with_workers(2);
            Engine::<Heap>::scope(&config, |engine| {
                let file = memfd();
                for _ in 0..20 {
                    let tickets: Vec<_> = (0..engine.capacity())
                        .map(|_| {
                            engine
                                .submit(read_op(file.as_fd().into(), 8))
                                .expect("submit")
                        })
                        .collect();
                    for ticket in tickets {
                        let _ = engine.cancel(ticket);
                    }
                    let mut completed = 0;
                    while let Some(done) = engine.wait().expect("wait") {
                        assert!(
                            done.result.is_ok()
                                || done.result.is_err_and(|e| e.kind() == ErrorKind::Canceled)
                        );
                        assert!(matches!(done.done, Done::Read(ref buf) if buf.capacity() == 8));
                        completed += 1;
                    }
                    assert_eq!(completed, engine.capacity());
                }
            })
            .expect("engine");
        }
    }
}
