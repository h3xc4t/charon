//! Coexistence and bounded notification protocol for optional secondary
//! completion backends alongside a primary driver (`docs/architecture.md`).
//!
//! A secondary backend (such as Linux `libaio` via `IOCB_FLAG_RESFD`, Windows
//! `IoRing` via `SetIoRingCompletionEvent`, or Windows `RIO` via
//! `RIO_IOCP_COMPLETION`) never owns the engine thread's blocking wait when a
//! primary driver is active. Instead:
//!
//! 1. The engine assigns each admitted operation a `(slot, generation)` cookie
//!    and records the owning [`Backend`] on the slot (`Flight::backend`), so
//!    cancellation routes strictly to the owning driver.
//! 2. The secondary maintains a bounded [`ActiveRegistry`] of its own in-flight
//!    cookies and rejects duplicate, stale-generation, or foreign-backend
//!    completions before they can reach `Engine::finish`.
//! 3. Completion wakeups flow through [`DrainGate`]: the engine arms it with
//!    [`DrainGate::arm`] after admitting and before submitting an operation;
//!    producers publish completions before calling
//!    [`DrainGate::notify_ready`]; the engine resets
//!    notification state via [`DrainGate::begin_drain`], drains completions
//!    until empty, and rearms via [`DrainGate::finish_drain`], looping if a
//!    concurrent producer dirtied the gate during drain (zero lost wakeups,
//!    coalesced to at most one OS wakeup per arm cycle).
//! 4. Descriptor and slab registration namespaces track per-backend success and
//!    capability loss in [`RegistrationNamespace`]: an optional secondary that
//!    refuses registration degrades only itself on that resource without
//!    failing primary registration.

use crate::backend::{Backend, BackendMask};
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::sync::{AtomicU32, Ordering};

/// Observable state of a [`DrainGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DrainState {
    /// No notification armed and no pending wakeup.
    Idle,
    /// Consumer armed a one-shot wakeup before sleeping; producer must ring
    /// the OS notifier on the next transition.
    Armed,
    /// Producer rang the OS notifier from `Armed`; further producer
    /// notifications coalesce until the consumer drains.
    Notified,
    /// Consumer reset the notification and is draining completions.
    Draining,
    /// Producer posted additional completion(s) while consumer was draining;
    /// consumer must loop and re-drain before sleeping.
    DrainingDirty,
}

impl DrainState {
    const IDLE: u32 = 0;
    const ARMED: u32 = 1;
    const NOTIFIED: u32 = 2;
    const DRAINING: u32 = 3;
    const DRAINING_DIRTY: u32 = 4;

    const fn from_raw(raw: u32) -> Self {
        match raw {
            Self::ARMED => Self::Armed,
            Self::NOTIFIED => Self::Notified,
            Self::DRAINING => Self::Draining,
            Self::DRAINING_DIRTY => Self::DrainingDirty,
            _ => Self::Idle,
        }
    }
}

/// Lock-free five-state wakeup coalescing gate shared between a secondary
/// completion producer and the engine thread.
///
/// Enforces the `AGENTS.md` §11 reset-before-drain / post-before-notify
/// contract with bounded wakeups (at most one OS notification per arm cycle)
/// and zero lost wakeups across concurrent producer/consumer interleavings.
#[derive(Debug)]
pub(crate) struct DrainGate {
    state: AtomicU32,
}

impl DrainGate {
    /// Creates a new gate in [`DrainState::Idle`].
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(
            dead_code,
            reason = "used by follow-up secondary backends and prototype/loom/Kani suites"
        )
    )]
    #[cfg_attr(
        not(loom),
        expect(
            clippy::missing_const_for_fn,
            reason = "loom::sync::atomic::AtomicU32::new is not const"
        )
    )]
    pub(crate) fn new() -> Self {
        Self { state: AtomicU32::new(DrainState::IDLE) }
    }

    /// Current state snapshot (for diagnostics, proofs, and tests).
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(dead_code, reason = "inspected by unit, loom, and Kani checks")
    )]
    pub(crate) fn state(&self) -> DrainState {
        DrainState::from_raw(self.state.load(Ordering::Acquire))
    }

    /// Called by a producer **after** publishing one or more completions into
    /// the secondary completion queue.
    ///
    /// Returns `true` iff this call transitioned `Armed -> Notified` and the
    /// caller must trigger the OS wakeup (`eventfd`, `PostQueuedCompletionStatus`,
    /// `EVFILT_USER`, or `RIONotify`). All other transitions coalesce without
    /// issuing redundant wakeups.
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(dead_code, reason = "called by secondary producers and loom/Kani models")
    )]
    pub(crate) fn notify_ready(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (next, ring) = match cur {
                DrainState::ARMED => (DrainState::NOTIFIED, true),
                DrainState::DRAINING => (DrainState::DRAINING_DIRTY, false),
                // `Idle` means nothing is in flight: the notify trails the drain
                // of its own completion (or is stale), so nothing must ring.
                _ => return false,
            };
            // Release publishes completions written before this call to the
            // consumer's Acquire on `begin_drain` / `finish_drain`.
            match self.state.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return ring,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Arms the gate for a newly admitted operation: `Idle -> Armed`, every
    /// other state unchanged.
    ///
    /// Call after admission and before submitting the operation, so its
    /// producer can never notify into `Idle`. A pending `Notified` or a drain
    /// in progress already guarantees a further drain.
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(dead_code, reason = "called by secondary backends and loom/Kani models")
    )]
    pub(crate) fn arm(&self) {
        // Failure means the gate is already armed, notified or draining.
        self.state
            .compare_exchange(
                DrainState::IDLE,
                DrainState::ARMED,
                Ordering::SeqCst,
                Ordering::Acquire,
            )
            .ok();
    }

    /// Called by the engine thread **after** consuming the primary wakeup and
    /// **before** draining secondary completions.
    ///
    /// Transitions any state into [`DrainState::Draining`], clearing pending
    /// `Notified` / `DrainingDirty` flags before the queue is read.
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(dead_code, reason = "called by secondary drain consumers and loom/Kani models")
    )]
    pub(crate) fn begin_drain(&self) {
        // A read-modify-write, not a store: with a plain store loom finds a
        // producer's `Armed -> Notified` surviving the reset (`secondary::model`).
        self.state.swap(DrainState::DRAINING, Ordering::SeqCst);
    }

    /// Called by the engine thread **after** draining all currently available
    /// completions from the secondary queue.
    ///
    /// Returns `true` if a producer published new completion(s) during drain
    /// (`DrainingDirty`), resetting the state to `Draining` so the caller loops
    /// immediately without sleeping.
    ///
    /// Returns `false` once safely transitioned to [`DrainState::Armed`] (when
    /// `has_in_flight` is `true`) or [`DrainState::Idle`] (when `false`).
    #[cfg_attr(
        not(any(test, kani, loom)),
        expect(dead_code, reason = "called by secondary drain consumers and loom/Kani models")
    )]
    pub(crate) fn finish_drain(&self, has_in_flight: bool) -> bool {
        let target = if has_in_flight { DrainState::ARMED } else { DrainState::IDLE };
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            match cur {
                DrainState::DRAINING => {
                    match self.state.compare_exchange_weak(
                        DrainState::DRAINING,
                        target,
                        Ordering::SeqCst,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return false,
                        Err(observed) => cur = observed,
                    }
                }
                DrainState::DRAINING_DIRTY | DrainState::NOTIFIED => {
                    match self.state.compare_exchange_weak(
                        cur,
                        DrainState::DRAINING,
                        Ordering::SeqCst,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(observed) => cur = observed,
                    }
                }
                _ => {
                    match self.state.compare_exchange_weak(
                        cur,
                        target,
                        Ordering::SeqCst,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return false,
                        Err(observed) => cur = observed,
                    }
                }
            }
        }
    }
}

/// Per-resource secondary backend registration state and capability-loss mask.
///
/// Stored on each registered descriptor or slab alongside the primary driver's
/// `Attachment`. When an optional secondary backend fails to register a
/// resource, [`record_declined`](Self::record_declined) marks capability loss
/// for that backend only; the primary registration stays valid and the
/// declined secondary declines operations targeting that resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegistrationNamespace {
    registered: BackendMask,
    declined: BackendMask,
}

impl RegistrationNamespace {
    /// No secondary registrations or refusals recorded yet.
    pub(crate) const fn empty() -> Self {
        Self { registered: BackendMask::empty(), declined: BackendMask::empty() }
    }

    /// Marks `backend` as holding a valid registration for this resource.
    #[cfg_attr(
        not(any(test, kani, target_os = "linux", posix_aio, windows)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn record_registered(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.registered |= bit;
        self.declined.remove(bit);
    }

    /// Marks `backend` as having declined registration (capability loss).
    #[cfg_attr(
        not(any(test, kani, target_os = "linux", posix_aio, windows)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn record_declined(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.declined |= bit;
        self.registered.remove(bit);
    }

    /// Clears registration state for `backend` after unregistration.
    #[cfg_attr(
        not(any(test, kani, target_os = "linux", posix_aio, windows)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn clear(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.registered.remove(bit);
        self.declined.remove(bit);
    }

    /// Whether `backend` holds an active registration for this resource.
    #[cfg_attr(
        not(any(test, kani, target_os = "linux", posix_aio, windows)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) const fn is_registered(self, backend: Backend) -> bool {
        self.registered.contains(backend.mask())
    }

    /// The namespace of an operation on two resources: registered only
    /// where both are, declined where either is.
    pub(crate) const fn both(self, other: Self) -> Self {
        Self {
            registered: self.registered.intersection(other.registered),
            declined: self.declined.union(other.declined),
        }
    }

    /// Whether `backend` previously declined registration on this resource.
    pub(crate) const fn is_declined(self, backend: Backend) -> bool {
        self.declined.contains(backend.mask())
    }
}

/// One active entry tracked by [`ActiveRegistry`].
#[cfg_attr(
    not(any(test, kani)),
    expect(dead_code, reason = "only prototype secondary drivers use this table")
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    cookie: CompletionCookie,
    canceling: bool,
}

/// Bounded, generation-checked per-secondary active operation table.
///
/// Preallocated inline with constant bound `CAP` (no heap allocation, no hash
/// collections, `AGENTS.md` §0). Guards against:
/// - **Queue exhaustion:** admissions past `CAP` return `ErrorKind::Busy`
///   without mutating existing state.
/// - **Duplicate completions:** a cookie is completed at most once.
/// - **Stale-generation / foreign completions:** cookies that do not match an
///   active `(slot, generation, kind)` entry are rejected cleanly.
#[cfg_attr(
    not(any(test, kani)),
    expect(dead_code, reason = "only prototype secondary drivers use this table")
)]
#[derive(Debug, Clone)]
pub(crate) struct ActiveRegistry<const CAP: usize> {
    entries: [Option<Entry>; CAP],
    len: usize,
}

#[cfg_attr(
    not(any(test, kani)),
    expect(dead_code, reason = "used by follow-up secondary backends and prototype/Kani suites")
)]
impl<const CAP: usize> ActiveRegistry<CAP> {
    /// Creates an empty bounded registry of capacity `CAP`.
    pub(crate) const fn new() -> Self {
        Self { entries: [None; CAP], len: 0 }
    }

    /// Number of operations currently tracked as in flight.
    pub(crate) const fn in_flight(&self) -> usize {
        self.len
    }

    /// Whether no operations are tracked as in flight.
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Admits `cookie` into a free slot, or returns [`ErrorKind::Busy`] if full
    /// or [`ErrorKind::InvalidInput`] if `cookie` is already active.
    pub(crate) fn admit(&mut self, cookie: CompletionCookie) -> Result<(), Error> {
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            match slot {
                Some(entry) if entry.cookie == cookie => {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                None if free_idx.is_none() => free_idx = Some(idx),
                Some(_) | None => {}
            }
        }
        let Some(idx) = free_idx else {
            return Err(Error::new(ErrorKind::Busy));
        };
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = Some(Entry { cookie, canceling: false });
            self.len = self.len.saturating_add(1);
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Busy))
        }
    }

    /// Marks `cookie` as canceling; returns `true` iff `cookie` was active.
    pub(crate) fn mark_canceling(&mut self, cookie: CompletionCookie) -> bool {
        for entry in self.entries.iter_mut().flatten() {
            if entry.cookie == cookie {
                entry.canceling = true;
                return true;
            }
        }
        false
    }

    /// Whether `cookie` is active and marked canceling.
    pub(crate) fn is_canceling(&self, cookie: CompletionCookie) -> bool {
        self.entries.iter().flatten().any(|entry| entry.cookie == cookie && entry.canceling)
    }

    /// Validates and removes `cookie` upon terminal completion.
    ///
    /// Returns `true` iff `cookie` was active (exactly-once terminal delivery).
    /// Duplicate completions, stale generations after slot reuse, and cookies
    /// belonging to another backend return `false` without mutating state.
    pub(crate) fn complete(&mut self, cookie: CompletionCookie) -> bool {
        for slot in &mut self.entries {
            if matches!(slot, Some(entry) if entry.cookie == cookie) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }
}

#[cfg(any(target_os = "linux", posix_aio, windows))]
use super::Driver as _;
use super::{Event, Notifier, Primary, Request, Start, Wait};
use crate::engine::Config;
use crate::op::{OwnedDescriptor, SyscallOpKind};
use crate::process::ProcessControlBlock;
use alloc::boxed::Box;
use alloc::collections::VecDeque;

/// Each wait group can fit every kernel backend of the largest platform.
/// Common Unix candidates apply to each Unix family, including illumos.
const DRIVER_CAPACITY: usize = {
    const UNIX: usize = 1; // `poll(2)`
    let counts = [
        Backend::LinuxLibaio.index() - Backend::LinuxIoUring.index() + 1 + UNIX,
        Backend::WinApc.index() - Backend::WinIoRing.index() + 1,
        Backend::DarwinPosixAio.index() - Backend::DarwinKqueue.index() + 1 + UNIX,
        Backend::BsdKernelAio.index() - Backend::BsdKqueue.index() + 1 + UNIX,
        Backend::SolarisDevPoll.index() - Backend::SolarisEventPorts.index() + 1 + UNIX,
        1 + UNIX, // Redox event scheme
    ];
    let mut largest = 0;
    let mut counts = counts.as_slice();
    while let Some((&count, rest)) = counts.split_first() {
        if count > largest {
            largest = count;
        }
        counts = rest;
    }
    largest
};

/// An owner-thread driver. Wakeup producers never own these queues.
#[derive(Debug)]
pub(crate) enum DriverEntry<'env> {
    Primary(Box<Primary<'env>>),
    #[cfg(target_os = "linux")]
    Epoll(Box<super::epoll::Driver<'env>>),
    #[cfg(target_os = "linux")]
    Libaio(Box<super::libaio::Driver<'env>>),
    #[cfg(posix_aio)]
    PosixAio(Box<super::posix_aio::Driver<'env>>),
    #[cfg(windows)]
    IoRing(Box<super::ioring::Driver<'env>>),
    #[cfg(windows)]
    Rio(Box<super::rio::Driver<'env>>),
    #[cfg(windows)]
    Apc(Box<super::apc::Driver>),
    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    Prototype(Box<prototype::Driver>),
}

impl DriverEntry<'_> {
    const fn secondary_backend(&self) -> Option<Backend> {
        match self {
            Self::Primary(_) => None,
            #[cfg(target_os = "linux")]
            Self::Epoll(_) => Some(Backend::LinuxEpoll),
            #[cfg(target_os = "linux")]
            Self::Libaio(_) => Some(Backend::LinuxLibaio),
            #[cfg(posix_aio)]
            Self::PosixAio(_) => Some(super::posix_aio::BACKEND),
            #[cfg(windows)]
            Self::IoRing(_) => Some(Backend::WinIoRing),
            #[cfg(windows)]
            Self::Rio(_) => Some(Backend::WinRio),
            #[cfg(windows)]
            Self::Apc(_) => Some(Backend::WinApc),
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            Self::Prototype(driver) => Some(driver.backend()),
        }
    }

    pub(crate) fn supports(&self, kind: SyscallOpKind) -> bool {
        match self {
            Self::Primary(driver) => driver.supports(kind),
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.supports(kind),
            #[cfg(target_os = "linux")]
            Self::Libaio(driver) => driver.supports(kind),
            #[cfg(posix_aio)]
            Self::PosixAio(driver) => driver.supports(kind),
            #[cfg(windows)]
            Self::IoRing(driver) => driver.supports(kind),
            #[cfg(windows)]
            Self::Rio(driver) => driver.supports(kind),
            #[cfg(windows)]
            Self::Apc(driver) => driver.supports(kind),
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            Self::Prototype(driver) => driver.supports(kind),
        }
    }

    pub(crate) fn start(
        &mut self,
        cookie: CompletionCookie,
        request: &Request<'_>,
        registration: RegistrationNamespace,
    ) -> Start {
        let _ = registration;
        match self {
            Self::Primary(driver) => driver.start(cookie, request),
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.start(cookie, request),
            #[cfg(target_os = "linux")]
            Self::Libaio(driver) => driver.start(cookie, request),
            #[cfg(posix_aio)]
            Self::PosixAio(driver) => driver.start(cookie, request),
            #[cfg(windows)]
            Self::IoRing(driver) => driver.start(cookie, request),
            #[cfg(windows)]
            Self::Rio(driver) => driver.start(cookie, request),
            #[cfg(windows)]
            Self::Apc(driver) => driver.start(cookie, request),
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            Self::Prototype(driver) => driver.start(cookie, request, registration),
        }
    }

    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) {
        match self {
            Self::Primary(driver) => driver.cancel(cookie),
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.cancel(cookie),
            #[cfg(target_os = "linux")]
            Self::Libaio(driver) => driver.cancel(cookie),
            #[cfg(posix_aio)]
            Self::PosixAio(driver) => driver.cancel(cookie),
            #[cfg(windows)]
            Self::IoRing(driver) => driver.cancel(cookie),
            #[cfg(windows)]
            Self::Rio(driver) => driver.cancel(cookie),
            #[cfg(windows)]
            Self::Apc(driver) => driver.cancel(cookie),
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            Self::Prototype(driver) => driver.cancel(cookie),
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        match self {
            Self::Primary(driver) => driver.poll(out, Wait::No),
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.poll(out, Wait::No),
            #[cfg(target_os = "linux")]
            Self::Libaio(driver) => driver.poll(out, Wait::No),
            #[cfg(posix_aio)]
            Self::PosixAio(driver) => driver.poll(out, Wait::No),
            #[cfg(windows)]
            Self::IoRing(driver) => driver.poll(out, Wait::No),
            #[cfg(windows)]
            Self::Rio(driver) => driver.poll(out, Wait::No),
            #[cfg(windows)]
            Self::Apc(driver) => driver.poll(out, Wait::No),
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            Self::Prototype(driver) => {
                driver.poll(out);
                Ok(())
            }
        }
    }

    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    pub(crate) fn in_flight(&self) -> usize {
        match self {
            Self::Prototype(driver) => driver.in_flight(),
            Self::Primary(_) => 0,
            #[cfg(target_os = "linux")]
            Self::Epoll(_) => 0,
            #[cfg(target_os = "linux")]
            Self::Libaio(_) => 0,
            #[cfg(posix_aio)]
            Self::PosixAio(_) => 0,
            #[cfg(windows)]
            Self::IoRing(_) | Self::Rio(_) | Self::Apc(_) => 0,
        }
    }
}

/// The notifications a bridge forwards to the engine's wait target. The
/// channel is the target when no kernel primary passed its probe.
#[derive(Debug)]
#[cfg_attr(
    not(all(test, any(target_os = "linux", kqueue), not(miri))),
    expect(dead_code, reason = "native independent wait loops are added with their drivers")
)]
pub(crate) struct BridgeWake {
    notifier: Notifier,
    wake: crossbeam_channel::Sender<()>,
}

#[cfg_attr(
    not(all(test, any(target_os = "linux", kqueue), not(miri))),
    expect(dead_code, reason = "native independent wait loops are added with their drivers")
)]
impl BridgeWake {
    pub(crate) const fn new(notifier: Notifier, wake: crossbeam_channel::Sender<()>) -> Self {
        Self { notifier, wake }
    }

    pub(crate) fn signal(&self) {
        self.notifier.notify();
        self.wake.try_send(()).ok();
    }
}

/// One independently blocking wait loop, owned by its engine. Its interrupt
/// must unblock the wait and tell the loop to exit, even before its first wait.
pub(crate) struct WaitBridge<'env> {
    interrupt: Option<Box<dyn FnOnce() + 'env>>,
    stopped: crossbeam_channel::Receiver<()>,
}

impl core::fmt::Debug for WaitBridge<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WaitBridge").finish_non_exhaustive()
    }
}

#[cfg_attr(
    not(all(test, any(target_os = "linux", kqueue), not(miri))),
    expect(dead_code, reason = "native independent wait loops are added with their drivers")
)]
impl<'env> WaitBridge<'env> {
    /// The wait loop publishes readiness before calling `wake.signal()`.
    /// It owns only its wait source. Submission, CQ draining and resource
    /// ownership stay with the engine. The caller supplies the driver's
    /// interrupt and any one-shot rearm required by its wait source.
    pub(crate) fn start<'scope, 'thread>(
        scope: &'scope std::thread::Scope<'scope, 'thread>,
        wake: BridgeWake,
        run: impl FnOnce(BridgeWake) + Send + 'scope,
        interrupt: impl FnOnce() + 'env,
    ) -> Result<Self, Error> {
        // Allocate before the thread starts, so a refusal leaves nothing running.
        let interrupt: Box<dyn FnOnce() + 'env> = crate::fallible::boxed(interrupt)?;
        let name = crate::fallible::string("charon-backend-wait")?;
        let (running, stopped) = crossbeam_channel::bounded::<()>(0);
        std::thread::Builder::new().name(name).spawn_scoped(scope, move || {
            run(wake);
            drop(running);
        })?;
        Ok(Self { interrupt: Some(interrupt), stopped })
    }
}

impl Drop for WaitBridge<'_> {
    fn drop(&mut self) {
        if let Some(interrupt) = self.interrupt.take() {
            interrupt();
        }
        // Disconnection also acknowledges unwind. The outer scope joins.
        self.stopped.recv().ok();
    }
}

#[derive(Debug)]
struct BridgedDriver<'env> {
    // Stop waiting before dropping the owner's driver.
    _wait: WaitBridge<'env>,
    driver: DriverEntry<'env>,
}

/// Two fixed-capacity groups. The engine's wait target is at index zero
/// of the registered group. If that target needs a separate waiting loop,
/// its wait producer runs alongside the other scoped bridge threads.
#[derive(Debug)]
pub(crate) struct Drivers<'env> {
    registered: heapless::Vec<DriverEntry<'env>, DRIVER_CAPACITY>,
    bridged: heapless::Vec<BridgedDriver<'env>, DRIVER_CAPACITY>,
    secondary_error: Option<Error>,
}

impl<'env> Drivers<'env> {
    pub(crate) fn open(
        config: &Config,
        capacity: usize,
        notifier: &'env Notifier,
        pcb: &'env ProcessControlBlock,
    ) -> Result<Self, Error> {
        #[allow(unused_mut, reason = "Linux attaches an epoll secondary to io_uring")]
        let mut primary = Primary::open(config, capacity, notifier, pcb)?;
        #[cfg(any(target_os = "linux", posix_aio))]
        let has_primary = primary.backend().is_some();
        #[cfg(windows)]
        let primary_is_port = primary.backend().is_some() && matches!(notifier, Notifier::Port(_));
        #[cfg(target_os = "linux")]
        let libaio_capacity =
            primary.capacity().map_or(capacity, |cap| capacity.min(crate::num::usize_from(cap)));
        #[cfg(target_os = "linux")]
        let epoll = primary.configure_linux_wake(config, capacity, pcb);
        let mut registered = heapless::Vec::new();
        registered
            .push(DriverEntry::Primary(crate::fallible::boxed(primary)?))
            .map_err(|_| Error::new(ErrorKind::Other))?;
        #[cfg(target_os = "linux")]
        if let Some(driver) = epoll {
            registered
                .push(DriverEntry::Epoll(crate::fallible::boxed(driver)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
        }
        #[cfg(target_os = "linux")]
        if has_primary
            && config.backends.contains(Backend::LinuxLibaio.mask())
            && let Notifier::EventFd(eventfd) = notifier
            && let Ok(driver) =
                super::libaio::Driver::new(libaio_capacity, std::os::fd::AsFd::as_fd(eventfd))
        {
            registered
                .push(DriverEntry::Libaio(crate::fallible::boxed(driver)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
        }
        #[cfg(posix_aio)]
        if has_primary
            && config.backends.contains(super::posix_aio::BACKEND.mask())
            && let Notifier::Kqueue(kq) = notifier
            && let Ok(driver) =
                super::posix_aio::Driver::new(capacity, std::os::fd::AsFd::as_fd(kq), pcb)
        {
            registered
                .push(DriverEntry::PosixAio(crate::fallible::boxed(driver)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
        }
        #[cfg(windows)]
        if primary_is_port
            && config.backends.contains(Backend::WinIoRing.mask())
            && let Notifier::Port(port) = notifier
            && let Ok(driver) = super::ioring::Driver::new(
                capacity,
                config.ring_entries,
                config.registered_buffers,
                port,
            )
        {
            registered
                .push(DriverEntry::IoRing(crate::fallible::boxed(driver)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
        }
        #[cfg(windows)]
        if primary_is_port
            && config.backends.contains(Backend::WinRio.mask())
            && let Notifier::Port(port) = notifier
            && let Ok(driver) = super::rio::Driver::new(
                capacity,
                config.registered_buffers,
                config.rio_queue_depth,
                port,
                pcb.winsock(),
            )
        {
            registered
                .push(DriverEntry::Rio(crate::fallible::boxed(driver)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
        }
        #[cfg(windows)]
        if primary_is_port
            && config.backends.contains(Backend::WinApc.mask())
            && config.quirks.contains(crate::quirks::Quirks::ALERTABLE_WAITS)
        {
            registered
                .push(DriverEntry::Apc(crate::fallible::boxed(super::apc::Driver::new(capacity)?)?))
                .map_err(|_| Error::new(ErrorKind::Other))?;
            if let Some(DriverEntry::Primary(primary)) = registered.first_mut() {
                primary.wait_alertably();
            }
        }
        Ok(Self { registered, bridged: heapless::Vec::new(), secondary_error: None })
    }

    pub(crate) fn primary(&self) -> &Primary<'env> {
        if let Some(DriverEntry::Primary(driver)) = self.registered.first() {
            return driver;
        }
        missing_primary()
    }

    pub(crate) fn primary_mut(&mut self) -> &mut Primary<'env> {
        if let Some(DriverEntry::Primary(driver)) = self.registered.first_mut() {
            return driver;
        }
        missing_primary()
    }

    pub(crate) fn active(&self) -> BackendMask {
        self.registered
            .iter()
            .skip(1)
            .chain(self.bridged.iter().map(|entry| &entry.driver))
            .filter_map(DriverEntry::secondary_backend)
            .fold(self.primary().backend().map_or(BackendMask::empty(), Backend::mask), |set, b| {
                set | b.mask()
            })
    }

    fn secondaries_mut(&mut self) -> impl Iterator<Item = &mut DriverEntry<'env>> {
        self.registered
            .iter_mut()
            .skip(1)
            .chain(self.bridged.iter_mut().map(|entry| &mut entry.driver))
    }

    pub(crate) fn secondary(&self, backend: Backend) -> Option<&DriverEntry<'env>> {
        self.registered
            .iter()
            .skip(1)
            .chain(self.bridged.iter().map(|entry| &entry.driver))
            .find(|driver| driver.secondary_backend() == Some(backend))
    }

    pub(crate) fn secondary_mut(&mut self, backend: Backend) -> Option<&mut DriverEntry<'env>> {
        self.secondaries_mut().find(|driver| driver.secondary_backend() == Some(backend))
    }

    /// The IoRing driver, if this engine runs one.
    #[cfg(windows)]
    pub(crate) fn ioring_mut(&mut self) -> Option<&mut super::ioring::Driver<'env>> {
        self.secondaries_mut().find_map(|driver| {
            if let DriverEntry::IoRing(driver) = driver { Some(&mut **driver) } else { None }
        })
    }

    /// The IoRing driver, if this engine runs one.
    #[cfg(all(test, windows, not(miri)))]
    pub(crate) fn ioring(&self) -> Option<&super::ioring::Driver<'env>> {
        self.registered.iter().skip(1).find_map(|driver| {
            if let DriverEntry::IoRing(driver) = driver { Some(&**driver) } else { None }
        })
    }

    /// The alertable I/O driver, if this engine runs one.
    #[cfg(windows)]
    pub(crate) fn apc_mut(&mut self) -> Option<&mut super::apc::Driver> {
        self.secondaries_mut().find_map(|driver| {
            if let DriverEntry::Apc(driver) = driver { Some(&mut **driver) } else { None }
        })
    }

    /// The RIO driver, if this engine runs one.
    #[cfg(windows)]
    pub(crate) fn rio_mut(&mut self) -> Option<&mut super::rio::Driver<'env>> {
        self.secondaries_mut().find_map(|driver| {
            if let DriverEntry::Rio(driver) = driver { Some(&mut **driver) } else { None }
        })
    }

    /// The RIO driver, if this engine runs one.
    #[cfg(all(test, windows, not(miri)))]
    pub(crate) fn rio(&self) -> Option<&super::rio::Driver<'env>> {
        self.registered.iter().skip(1).find_map(|driver| {
            if let DriverEntry::Rio(driver) = driver { Some(&**driver) } else { None }
        })
    }

    pub(crate) fn has_secondary(&self, backend: Backend) -> bool {
        self.secondary(backend).is_some()
    }

    pub(crate) fn has_secondaries(&self) -> bool {
        self.registered.len() > 1 || !self.bridged.is_empty()
    }

    pub(crate) fn register_file(
        &mut self,
        descriptor: &OwnedDescriptor,
        direct: Option<crate::direct::DirectAlign>,
        attachment: super::Attachment,
        ns: &mut RegistrationNamespace,
    ) {
        for driver in self.secondaries_mut() {
            #[cfg(target_os = "linux")]
            if let DriverEntry::Libaio(_) = driver {
                super::libaio::Driver::register_file(descriptor, direct, ns);
            }
            #[cfg(posix_aio)]
            if let DriverEntry::PosixAio(_) = driver {
                super::posix_aio::Driver::register_file(descriptor, ns);
            }
            #[cfg(windows)]
            if let DriverEntry::IoRing(_) = driver {
                super::ioring::Driver::register_file(descriptor, attachment, ns);
            }
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            if let DriverEntry::Prototype(driver) = driver {
                driver.register_file(descriptor, ns);
            }
            let _ = (driver, descriptor, direct, attachment, &ns);
        }
    }

    pub(crate) fn unregister_file(
        &mut self,
        descriptor: &OwnedDescriptor,
        ns: &mut RegistrationNamespace,
    ) {
        for driver in self.secondaries_mut() {
            #[cfg(target_os = "linux")]
            if let DriverEntry::Libaio(_) = driver {
                super::libaio::Driver::unregister_file(ns);
            }
            #[cfg(posix_aio)]
            if let DriverEntry::PosixAio(_) = driver {
                super::posix_aio::Driver::unregister_file(ns);
            }
            #[cfg(windows)]
            if let DriverEntry::IoRing(_) = driver {
                super::ioring::Driver::unregister_file(ns);
            }
            #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
            if let DriverEntry::Prototype(driver) = driver {
                driver.unregister_file(descriptor, ns);
            }
            let _ = (driver, descriptor, &ns);
        }
    }

    #[cfg(windows)]
    pub(crate) fn poll_secondaries(&mut self, wakes: BackendMask, out: &mut VecDeque<Event>) {
        let mut polled = false;
        let mut failure = None;
        for driver in self.secondaries_mut() {
            let should_poll = match driver {
                DriverEntry::IoRing(ring) => {
                    wakes.contains(BackendMask::WIN_IORING) || ring.needs_poll()
                }
                DriverEntry::Rio(rio) => wakes.contains(BackendMask::WIN_RIO) || rio.needs_poll(),
                DriverEntry::Apc(apc) => apc.needs_poll(),
                DriverEntry::Primary(_) => false,
            };
            if !should_poll {
                continue;
            }
            polled = true;
            if let Err(error) = driver.poll(out) {
                failure = Some(error);
            }
        }
        if polled {
            self.secondary_error = failure;
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn poll_secondaries(&mut self, out: &mut VecDeque<Event>) {
        let mut failure = None;
        #[cfg(posix_aio)]
        let aio_ready = self.primary_mut().take_aio_ready();
        for driver in self.secondaries_mut() {
            // Most engines never use them, and a poll is a system call.
            let idle = match driver {
                #[cfg(target_os = "linux")]
                DriverEntry::Epoll(driver) => driver.is_idle(),
                #[cfg(target_os = "linux")]
                DriverEntry::Libaio(driver) => driver.is_idle(),
                #[cfg(posix_aio)]
                DriverEntry::PosixAio(_) => !aio_ready,
                DriverEntry::Primary(_) => false,
                #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
                DriverEntry::Prototype(_) => false,
            };
            if idle {
                continue;
            }
            if let Err(error) = driver.poll(out) {
                failure = Some(error);
            }
        }
        self.secondary_error = failure;
    }

    pub(crate) fn check_wait(&self) -> Result<(), Error> {
        self.secondary_error.map_or(Ok(()), Err)
    }

    pub(crate) fn stop_bridges(&mut self) {
        self.bridged.clear();
    }

    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    pub(crate) fn push_prototype(
        &mut self,
        driver: prototype::Driver,
        bridge: Option<WaitBridge<'env>>,
    ) -> Option<()> {
        let backend = driver.backend();
        if self.has_secondary(backend) || self.primary().backend() == Some(backend) {
            return None;
        }
        let driver = DriverEntry::Prototype(crate::fallible::boxed(driver).ok()?);
        if let Some(wait) = bridge {
            self.bridged.push(BridgedDriver { _wait: wait, driver }).ok()
        } else {
            self.registered.push(driver).ok()
        }
    }
}

#[cold]
#[expect(clippy::panic, reason = "the wait target is inserted at index zero during startup")]
fn missing_primary() -> ! {
    panic!("engine has no wait target")
}

#[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
pub(crate) mod prototype {
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use std::sync::Mutex;

    use super::{ActiveRegistry, BridgeWake, DrainGate, RegistrationNamespace};
    use crate::backend::Backend;
    use crate::cookie::CompletionCookie;
    use crate::coverage::KindSet;
    use crate::error::ErrorKind;
    use crate::op::{OwnedDescriptor, SyscallOpKind};
    use crate::sys::{Event, Request, Start};

    pub(crate) const PROTOTYPE_CAP: usize = 8;

    #[derive(Debug)]
    pub(crate) enum Wake {
        Direct(BridgeWake),
        Bridge(crossbeam_channel::Sender<()>),
    }

    impl Wake {
        fn signal(&self) {
            match self {
                Self::Direct(wake) => wake.signal(),
                Self::Bridge(source) => {
                    source.try_send(()).ok();
                }
            }
        }
    }

    #[derive(Debug)]
    struct Shared {
        gate: DrainGate,
        wake: Wake,
        completed: Mutex<VecDeque<Event>>,
        canceled: Mutex<Vec<CompletionCookie>>,
        auto_cancel: bool,
    }

    /// Test-side controller for pushing completions (including duplicate,
    /// stale, or cross-thread wakeup events) into a live [`Driver`].
    #[derive(Debug, Clone)]
    pub(crate) struct Controller {
        shared: Arc<Shared>,
    }

    impl Controller {
        /// Posts `event` from any thread and rings the engine's [`Notifier`]
        /// iff [`DrainGate::notify_ready`] observes an armed consumer.
        pub(crate) fn post(&self, event: Event) -> bool {
            {
                let mut queue =
                    self.shared.completed.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                queue.push_back(event);
            }
            let rang = self.shared.gate.notify_ready();
            if rang {
                self.shared.wake.signal();
            }
            rang
        }

        /// Cookies for which `Engine::cancel` targeted this secondary.
        pub(crate) fn canceled(&self) -> Vec<CompletionCookie> {
            self.shared.canceled.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    /// Configuration for a prototype secondary driver in coexistence tests.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Spec {
        pub(crate) backend: Backend,
        pub(crate) kinds: KindSet,
        pub(crate) capacity: usize,
        pub(crate) probe_ok: bool,
        pub(crate) auto_cancel: bool,
        /// Optional raw descriptor value on which registration simulates
        /// capability loss (`record_declined`).
        pub(crate) decline_fd: Option<std::os::fd::RawFd>,
    }

    /// Bounded prototype secondary backend driving `DrainGate` +
    /// `ActiveRegistry` inside a live `Engine`.
    #[derive(Debug)]
    pub(crate) struct Driver {
        backend: Backend,
        kinds: KindSet,
        limit: usize,
        active: ActiveRegistry<PROTOTYPE_CAP>,
        shared: Arc<Shared>,
        decline_fd: Option<std::os::fd::RawFd>,
    }

    impl Driver {
        /// Probes and opens the prototype secondary, returning `None` if the
        /// simulated probe fails.
        pub(crate) fn open(spec: Spec, wake: Wake) -> Option<(Self, Controller)> {
            if !spec.probe_ok {
                return None;
            }
            let shared = Arc::new(Shared {
                gate: DrainGate::new(),
                wake,
                completed: Mutex::new(VecDeque::new()),
                canceled: Mutex::new(Vec::new()),
                auto_cancel: spec.auto_cancel,
            });
            let controller = Controller { shared: Arc::clone(&shared) };
            let driver = Self {
                backend: spec.backend,
                kinds: spec.kinds,
                limit: spec.capacity.min(PROTOTYPE_CAP),
                active: ActiveRegistry::new(),
                shared,
                decline_fd: spec.decline_fd,
            };
            Some((driver, controller))
        }

        pub(crate) const fn backend(&self) -> Backend {
            self.backend
        }

        pub(crate) const fn supports(&self, kind: SyscallOpKind) -> bool {
            self.kinds.contains(kind)
        }

        pub(crate) const fn in_flight(&self) -> usize {
            self.active.in_flight()
        }

        pub(crate) fn register_file(
            &mut self,
            descriptor: &OwnedDescriptor,
            ns: &mut RegistrationNamespace,
        ) {
            if self.is_declined_fd(descriptor) {
                ns.record_declined(self.backend);
                return;
            }
            ns.record_registered(self.backend);
        }

        fn is_declined_fd(&self, descriptor: &OwnedDescriptor) -> bool {
            use std::os::fd::AsRawFd as _;
            self.decline_fd == Some(descriptor.as_raw_fd())
        }

        pub(crate) fn unregister_file(
            &mut self,
            _descriptor: &OwnedDescriptor,
            ns: &mut RegistrationNamespace,
        ) {
            ns.clear(self.backend);
        }

        pub(crate) fn start(
            &mut self,
            cookie: CompletionCookie,
            request: &Request<'_>,
            registration: RegistrationNamespace,
        ) -> Start {
            if !self.supports(request.kind()) || registration.is_declined(self.backend) {
                return Start::Declined;
            }
            if self.active.in_flight() >= self.limit {
                return Start::Rejected(crate::error::Error::new(ErrorKind::Busy));
            }
            if let Err(err) = self.active.admit(cookie) {
                return Start::Rejected(err);
            }
            // Arm before the operation can complete; see `DrainGate::arm`.
            self.shared.gate.arm();
            Start::Accepted
        }

        pub(crate) fn cancel(&mut self, cookie: CompletionCookie) {
            if !self.active.mark_canceling(cookie) {
                return;
            }
            self.shared
                .canceled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(cookie);
            if !self.shared.auto_cancel {
                return;
            }
            self.shared
                .completed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_back(Event::canceled(cookie));
            self.ring_if_armed();
        }

        fn ring_if_armed(&self) {
            if self.shared.gate.notify_ready() {
                self.shared.wake.signal();
            }
        }

        fn pop_completed(&self) -> Option<Event> {
            self.shared
                .completed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
        }

        fn push_if_live(&mut self, event: Event, out: &mut VecDeque<Event>) {
            // Drop duplicate, stale-generation, or foreign-backend events
            // at the secondary boundary.
            if self.active.complete(event.cookie) {
                out.push_back(event);
            }
        }

        fn drain_once(&mut self, out: &mut VecDeque<Event>) {
            while let Some(event) = self.pop_completed() {
                self.push_if_live(event, out);
            }
        }

        fn drain_step(&mut self, out: &mut VecDeque<Event>) -> bool {
            self.drain_once(out);
            self.shared.gate.finish_drain(self.active.in_flight() > 0)
        }

        pub(crate) fn poll(&mut self, out: &mut VecDeque<Event>) {
            self.shared.gate.begin_drain();
            while self.drain_step(out) {}
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/sys/secondary.rs"]
mod tests;

/// Exhaustive concurrency model of [`DrainGate`] under every interleaving:
/// `cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib secondary::model`.
#[cfg(all(test, loom))]
#[path = "../../tests/loom/portable/sys/secondary.rs"]
mod model;

#[cfg(kani)]
#[path = "../../tests/kani/portable/sys/secondary.rs"]
mod proofs;
