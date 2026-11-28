//! Coexistence and bounded notification protocol for optional secondary
//! completion backends alongside a primary driver (`docs/roadmap/backend-completion-integration.md`).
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
        not(any(test, kani)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn record_registered(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.registered |= bit;
        self.declined.remove(bit);
    }

    /// Marks `backend` as having declined registration (capability loss).
    #[cfg_attr(
        not(any(test, kani)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn record_declined(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.declined |= bit;
        self.registered.remove(bit);
    }

    /// Clears registration state for `backend` after unregistration.
    #[cfg_attr(
        not(any(test, kani)),
        expect(dead_code, reason = "used by optional secondary backends")
    )]
    pub(crate) fn clear(&mut self, backend: Backend) {
        let bit = backend.mask();
        self.registered.remove(bit);
        self.declined.remove(bit);
    }

    /// Whether `backend` holds an active registration for this resource.
    #[cfg_attr(
        not(any(test, kani)),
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

/// Optional secondary completion backend coexisting alongside a [`Primary`](super::Primary).
///
/// Zero-sized (`None`) when no secondary backend is active. Concrete platform
/// drivers (`LinuxLibaio`, `WinIoRing`, `WinRio`, `BsdKernelAio`) plug in as
/// variants in follow-up slices; the test build includes [`Prototype`] to
/// verify coexistence, bounded wakeup draining, capability loss, cross-driver
/// cancellation, and teardown end-to-end inside `Engine`.
#[derive(Debug)]
pub(crate) enum Secondary {
    /// No secondary backend active.
    None,
    #[cfg(test)]
    #[cfg_attr(not(unix), expect(dead_code, reason = "the coexistence kernel tests are unix-only"))]
    Prototype(prototype::Driver),
}

#[cfg_attr(
    not(test),
    expect(
        clippy::missing_const_for_fn,
        reason = "methods dispatch to runtime secondary drivers once platform variants are enabled"
    )
)]
impl Secondary {
    /// The secondary's [`Backend`] identity, if active.
    pub(crate) const fn backend(&self) -> Option<Backend> {
        match self {
            Self::None => None,
            #[cfg(test)]
            Self::Prototype(driver) => Some(driver.backend()),
        }
    }

    /// Whether this secondary handles `kind`.
    pub(crate) const fn supports(&self, kind: crate::op::SyscallOpKind) -> bool {
        match self {
            Self::None => {
                let _ = kind;
                false
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.supports(kind),
        }
    }

    /// Offers `request` to the secondary driver.
    pub(crate) fn start(
        &mut self,
        cookie: CompletionCookie,
        request: &super::Request<'_>,
        registration: RegistrationNamespace,
    ) -> super::Start {
        match self {
            Self::None => {
                let _ = (cookie, request, registration);
                super::Start::Declined
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.start(cookie, request, registration),
        }
    }

    /// Requests cancellation of an in-flight operation owned by this secondary.
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) {
        match self {
            Self::None => {
                let _ = cookie;
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.cancel(cookie),
        }
    }

    /// Resets the secondary notification gate, drains validated completions
    /// into `out`, and rearms if operations remain in flight.
    pub(crate) fn poll(&mut self, out: &mut alloc::collections::VecDeque<super::Event>) {
        match self {
            Self::None => {
                let _ = out;
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.poll(out),
        }
    }

    /// Registers a descriptor with the optional secondary, updating `ns` with
    /// either registration success or capability loss. Never fails primary
    /// registration.
    pub(crate) fn register_file(
        &mut self,
        descriptor: &crate::op::OwnedDescriptor,
        ns: &mut RegistrationNamespace,
    ) {
        match self {
            Self::None => {
                let _ = (descriptor, ns);
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.register_file(descriptor, ns),
        }
    }

    /// Releases a descriptor's secondary registration when unregistered.
    pub(crate) fn unregister_file(
        &mut self,
        descriptor: &crate::op::OwnedDescriptor,
        ns: &mut RegistrationNamespace,
    ) {
        match self {
            Self::None => {
                let _ = (descriptor, ns);
            }
            #[cfg(test)]
            Self::Prototype(driver) => driver.unregister_file(descriptor, ns),
        }
    }

    /// Number of operations currently tracked as in flight by this secondary.
    #[cfg_attr(
        not(all(test, unix)),
        expect(dead_code, reason = "inspected by the unix coexistence kernel tests")
    )]
    pub(crate) const fn in_flight(&self) -> usize {
        match self {
            Self::None => 0,
            #[cfg(test)]
            Self::Prototype(driver) => driver.in_flight(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(not(unix), expect(dead_code, reason = "the coexistence kernel tests are unix-only"))]
pub(crate) mod prototype {
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use std::sync::Mutex;

    use super::{ActiveRegistry, DrainGate, RegistrationNamespace};
    use crate::backend::Backend;
    use crate::cookie::CompletionCookie;
    use crate::coverage::KindSet;
    use crate::error::ErrorKind;
    use crate::op::{OwnedDescriptor, SyscallOpKind};
    use crate::sys::{Event, Notifier, Request, Start};

    pub(crate) const PROTOTYPE_CAP: usize = 8;

    #[derive(Debug)]
    struct Shared {
        gate: DrainGate,
        notifier: Notifier,
        wake: crossbeam_channel::Sender<()>,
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
                self.shared.notifier.notify();
                self.shared.wake.try_send(()).ok();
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
        #[cfg(unix)]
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
        #[cfg(unix)]
        decline_fd: Option<std::os::fd::RawFd>,
    }

    impl Driver {
        /// Probes and opens the prototype secondary, returning `None` if the
        /// simulated probe fails.
        pub(crate) fn open(
            spec: Spec,
            notifier: Notifier,
            wake: crossbeam_channel::Sender<()>,
        ) -> Option<(Self, Controller)> {
            if !spec.probe_ok {
                return None;
            }
            let shared = Arc::new(Shared {
                gate: DrainGate::new(),
                notifier,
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
                #[cfg(unix)]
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
            #[cfg(unix)]
            if self.is_declined_fd(descriptor) {
                ns.record_declined(self.backend);
                return;
            }
            #[cfg(not(unix))]
            let _ = descriptor;
            ns.record_registered(self.backend);
        }

        #[cfg(unix)]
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
                self.shared.notifier.notify();
                self.shared.wake.try_send(()).ok();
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
