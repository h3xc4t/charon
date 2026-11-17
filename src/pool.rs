//! The blocking pool: worker threads that run storage operations no kernel
//! interface can run asynchronously (all file I/O on macOS, regular files
//! under epoll, unregistered handles on Windows).
//!
//! Workers are scoped threads (`std::thread::scope`) that borrow the pool's
//! shared state and the primary driver's notifier from the engine's scope,
//! with jobs and results passed over `crossbeam-channel` channels. A worker
//! posts each result to the channel first and then wakes the primary, so a
//! result is never left unseen while the engine sleeps.
//!
//! The pool only accepts descriptors whose operations end in bounded time
//! (regular files and block devices, or disk handles on Windows). Pipes,
//! sockets and terminals are declined: a worker blocked on one forever
//! would keep the engine's scope from ever ending. The exceptions are
//! socket calls that never wait (Unix only): creating a socket and
//! shutting one down.
//!
//! Cancellation withdraws a job no worker has started. A job already
//! running finishes normally.
#![allow(unsafe_code, reason = "jobs carry raw buffer pointers to worker threads")]

use alloc::collections::VecDeque;
use core::panic::AssertUnwindSafe;
use core::sync::atomic::{AtomicU8, Ordering};
use std::panic::catch_unwind;
use std::thread::{self, Scope};

use crossbeam_channel::{Receiver, Sender};

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::SyscallOpKind;
#[cfg(unix)]
use crate::op::{SocketDomain, SocketType};
use crate::sys::{
    self, Driver, Event, HeldDescriptor, Moved, RawBuf, Request, Start, Target, Wait,
};

/// Job states, one per engine slot.
const QUEUED: u8 = 0;
const RUNNING: u8 = 1;
const WITHDRAWN: u8 = 2;

/// State shared with the workers for the whole scope.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Indexed by engine slot. A slot is reused only after its job's result
    /// has been reaped, so one entry never serves two live jobs.
    states: Box<[AtomicU8]>,
    notifier: sys::Notifier,
}

impl Shared {
    pub(crate) fn new(slots: usize, notifier: sys::Notifier) -> Self {
        Self { states: (0..slots).map(|_| AtomicU8::new(QUEUED)).collect(), notifier }
    }

    pub(crate) const fn notifier(&self) -> &sys::Notifier {
        &self.notifier
    }

    fn state(&self, cookie: CompletionCookie) -> Option<&AtomicU8> {
        self.states.get(usize_from(cookie.slot().value()))
    }
}

/// What a worker does. The buffer belongs to the engine's slot until the
/// result has been reported.
#[derive(Debug)]
enum Work {
    Read {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: Option<u64>,
    },
    Write {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: Option<u64>,
    },
    FsSync {
        descriptor: HeldDescriptor,
        data_only: bool,
    },
    /// `socket(2)` returns at once.
    #[cfg(unix)]
    Socket {
        domain: SocketDomain,
        kind: SocketType,
    },
    /// `shutdown(2)` returns at once; lingering applies to `close`.
    #[cfg(unix)]
    Shutdown {
        descriptor: HeldDescriptor,
        how: std::net::Shutdown,
    },
}

impl Work {
    fn run(&self) -> Result<u32, Error> {
        let (descriptor, request) = match *self {
            #[cfg(unix)]
            Self::Socket { domain, kind } => return sys::os::create_socket(domain, kind),
            Self::Read { ref descriptor, buf, offset } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::Read { target, buf, offset })
            }
            Self::Write { ref descriptor, buf, offset } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::Write { target, buf, offset })
            }
            Self::FsSync { ref descriptor, data_only } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::FsSync { target, data_only })
            }
            #[cfg(unix)]
            Self::Shutdown { ref descriptor, how } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::Shutdown { target, how })
            }
        };
        sys::os::perform_blocking(&request, descriptor.borrow())
    }
}

#[derive(Debug)]
struct Job {
    cookie: CompletionCookie,
    work: Work,
}

// SAFETY: the raw buffer pointer inside `Work` refers to memory the engine
// keeps alive and untouched until the job's result is reported, and the
// `MemorySource` contract allows access from any thread while in flight.
unsafe impl Send for Job {}

/// The engine's side of the pool.
#[derive(Debug)]
pub(crate) struct Pool<'env> {
    jobs: Sender<Job>,
    results: Receiver<Event>,
    shared: &'env Shared,
}

impl<'env> Pool<'env> {
    /// Spawns `workers` threads in `scope`.
    ///
    /// # Errors
    ///
    /// If no thread could be spawned.
    pub(crate) fn start<'scope>(
        scope: &'scope Scope<'scope, 'env>,
        workers: usize,
        shared: &'env Shared,
    ) -> Result<Self, Error> {
        let capacity = shared.states.len();
        let (jobs, queue) = crossbeam_channel::bounded::<Job>(capacity);
        let (done, results) = crossbeam_channel::bounded::<Event>(capacity);
        let mut spawned = 0_usize;
        for index in 0..workers {
            let (queue, done) = (queue.clone(), done.clone());
            let worker = thread::Builder::new()
                .name(format!("charon-pool-{index}"))
                .spawn_scoped(scope, move || worker(&queue, &done, shared));
            match worker {
                Ok(_) => spawned = spawned.saturating_add(1_usize),
                Err(error) if spawned == 0 => return Err(error.into()),
                Err(_) => break,
            }
        }
        Ok(Self { jobs, results, shared })
    }

    /// Hands `work` to the workers.
    fn enqueue(&self, cookie: CompletionCookie, work: Work) -> Start {
        let Some(state) = self.shared.state(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        state.store(QUEUED, Ordering::Release);
        // The queue holds as many jobs as the engine has slots, so it is
        // never full; it only fails if every worker is gone.
        match self.jobs.try_send(Job { cookie, work }) {
            Ok(()) => Start::Accepted,
            Err(_) => Start::Rejected(Error::new(ErrorKind::Busy)),
        }
    }

    /// Blocks until one result arrives or `wake` is signalled, then takes
    /// whatever else is ready.
    pub(crate) fn wait(
        &mut self,
        out: &mut VecDeque<Event>,
        wake: &Receiver<()>,
    ) -> Result<(), Error> {
        crossbeam_channel::select! {
            recv(self.results) -> event => {
                out.push_back(event.map_err(|_| Error::new(ErrorKind::Other))?);
            }
            // Only the engine's own sender could disconnect it, and the
            // engine outlives this call.
            recv(wake) -> _ => {}
        }
        self.poll(out, Wait::No)
    }
}

fn worker(queue: &Receiver<Job>, done: &Sender<Event>, shared: &Shared) {
    for Job { cookie, work } in queue {
        let started = shared.state(cookie).is_some_and(|state| {
            state.compare_exchange(QUEUED, RUNNING, Ordering::AcqRel, Ordering::Acquire).is_ok()
        });
        let event = if !started {
            Event::canceled(cookie)
        } else if let Ok(result) = catch_unwind(AssertUnwindSafe(|| work.run())) {
            Event::new(cookie, result)
        } else {
            // The work panicked part-way: nobody knows what it did.
            Event { cookie, result: Err(Error::new(ErrorKind::Other)), moved: Moved::Unknown }
        };
        // Close the duplicate before reporting, so the descriptor is
        // released by the time the caller sees the completion.
        drop(work);
        if done.send(event).is_err() {
            return;
        }
        shared.notifier().notify();
    }
}

impl Driver for Pool<'_> {
    fn backend(&self) -> Backend {
        Backend::BlockingPool
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        matches!(
            kind,
            SyscallOpKind::Read
                | SyscallOpKind::Write
                | SyscallOpKind::FsSync
                | SyscallOpKind::AsyncCancel
        ) || (cfg!(unix) && matches!(kind, SyscallOpKind::Socket | SyscallOpKind::Shutdown))
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, offset) = match *request {
            Request::Read { target, offset, .. } | Request::Write { target, offset, .. } => {
                (target, offset)
            }
            // No position involved.
            Request::FsSync { target, .. } => (target, Some(0)),
            // Calls that never wait, so any socket will do.
            #[cfg(unix)]
            Request::Socket { domain, kind } => {
                return self.enqueue(cookie, Work::Socket { domain, kind });
            }
            #[cfg(unix)]
            Request::Shutdown { target, how } => {
                return match target.persist() {
                    Ok(descriptor) => self.enqueue(cookie, Work::Shutdown { descriptor, how }),
                    Err(error) => Start::Rejected(error),
                };
            }
            #[cfg(windows)]
            Request::Socket { .. } | Request::Shutdown { .. } => return Start::Declined,
            // Transfers on sockets, and waiting for a connection, can block
            // forever; the pool takes none.
            Request::Timeout { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::Accept { .. }
            | Request::Connect { .. } => {
                return Start::Declined;
            }
        };
        match sys::os::is_disk(target.descriptor) {
            Ok(true) => {}
            Ok(false) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
        if let Err(error) = sys::os::pool_position_ok(target.descriptor, offset) {
            return Start::Rejected(error);
        }
        let descriptor = match target.persist() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let work = match *request {
            Request::Read { buf, offset, .. } => Work::Read { descriptor, buf, offset },
            Request::Write { buf, offset, .. } => Work::Write { descriptor, buf, offset },
            Request::FsSync { data_only, .. } => Work::FsSync { descriptor, data_only },
            Request::Timeout { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. } => {
                return Start::Declined;
            }
        };
        self.enqueue(cookie, work)
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        // The worker that dequeues a withdrawn job reports it cancelled.
        if let Some(state) = self.shared.state(cookie) {
            // Failure means a worker already started it; it then finishes.
            // AcqRel pairs with the worker's start exchange.
            state.compare_exchange(QUEUED, WITHDRAWN, Ordering::AcqRel, Ordering::Acquire).ok();
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        out.extend(self.results.try_iter());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;

    #[test]
    fn wait_returns_when_woken_from_another_thread() {
        let shared = Shared::new(1, sys::Notifier::None);
        let (wake, woken) = crossbeam_channel::bounded::<()>(1);
        thread::scope(|scope| {
            // An idle worker and no jobs: only the wakeup can arrive. (The
            // engine never starts a pool without workers.)
            let mut pool = Pool::start(scope, 1, &shared).expect("pool");
            scope.spawn(move || {
                thread::sleep(Duration::from_millis(20));
                wake.send(()).expect("waiter alive");
            });
            let mut out = VecDeque::new();
            pool.wait(&mut out, &woken).expect("wait");
            assert!(out.is_empty(), "woken, not completed");
            // Dropping the pool disconnects the worker, so the scope joins.
            drop(pool);
        });
    }
}
