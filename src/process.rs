//! [`ProcessControlBlock`]: the state charon keeps for the whole process,
//! passed explicitly to every engine instead of hidden in a `static`
//! (AGENTS.md §11).

use crate::error::Error;
use crate::op::SignalSet;
pub use crate::process_ops::{ChildHandle, ExitStatus, FutexWord, PipeSetup, WaitMode};
pub use crate::spawn::ChildCommand;

/// The state that belongs to the process rather than to one engine.
///
/// Today that is Windows' console handler: the signals it takes, the ones
/// that came and no wait has taken, the waits that arm it and the engines'
/// ports it wakes (`docs/quirks.md`, Q3 and Q4); and whether Winsock is
/// started, for name lookups and for classifying a pipe at registration. On Linux and kqueue systems it is the
/// sockets registration made non-blocking for a readiness primary, and
/// how many registrations, in any engine, need them so: the mode is
/// restored only when the last lets go. Built
/// [`with_shared_pool`](Self::with_shared_pool), it also owns one blocking
/// pool for every engine. Pass it on every system, so code stays portable.
///
/// Create it with [`new`](Self::new), which is `const`, where you like: a
/// `static` (needed to block signals, [`block_signals`](Self::block_signals))
/// or the stack. [`Engine::scope`](crate::engine::Engine::scope) borrows it
/// for as long as the engine lives.
///
/// **Give every engine of the process the same block.** The system has
/// this state once; engines on different blocks each hold a copy and
/// disagree about it, and behave erratically: an engine whose block did not
/// block a signal rejects waits for it, and a second block cannot install
/// the console handler at all.
///
#[doc = include_str!("../tests/doctest/examples/portable/process/process_control_block.md")]
#[derive(Debug)]
pub struct ProcessControlBlock {
    /// The hardware probe, taken once for every engine (`caps`).
    caps: crate::caps::Probed,
    /// The blocking pool's workers, if every engine shares them
    /// ([`with_shared_pool`](Self::with_shared_pool)).
    blocking_pool: crate::pool::ProcessPool,
    /// Whether rayon's global pool runs for `CpuBound` (`cpu::start_pool`).
    #[cfg(feature = "rayon")]
    cpu_pool: portable_atomic::AtomicBool,
    /// Whether rayon's threads take closures
    /// ([`with_rayon_offload`](Self::with_rayon_offload)), and how many
    /// have not ended.
    #[cfg(feature = "rayon")]
    rayon_offload: bool,
    #[cfg(feature = "rayon")]
    rayon_closures: portable_atomic::AtomicUsize,
    /// The console handler's state (`sys::console`).
    #[cfg(windows)]
    console: crate::sys::console::Block,
    /// Whether Winsock is started, for name lookups and for telling a
    /// pipe from a socket at registration (`sys::lookup`).
    #[cfg(windows)]
    winsock: crate::sys::lookup::Winsock,
    /// The sockets registration made non-blocking, and how many
    /// registrations need them so (`sys::modes`). Read and changed with
    /// the mode, under the lock.
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    modes: crate::sys::modes::Lock,
    /// The signal NetBSD or pre-26 macOS kernel AIO completions raise, or 0
    /// before [`claim_aio_signal`](Self::claim_aio_signal).
    #[cfg(any(target_os = "netbsd", target_os = "macos"))]
    aio_signal: portable_atomic::AtomicI32,
    /// Forces the macOS `SIGEV_SIGNAL` fallback path in tests on macOS 26+.
    #[cfg(all(test, not(miri), target_os = "macos"))]
    force_aio_signal: portable_atomic::AtomicBool,
    /// Keeps the fields private on every system.
    _private: (),
}

// Shared by every engine, on any thread, and usable in a `static`.
const _: () = {
    const fn assert_shared<T: Send + Sync>() {}
    assert_shared::<ProcessControlBlock>();
};

impl Default for ProcessControlBlock {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessControlBlock {
    /// An empty block: no signal blocked, nothing pending.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            caps: crate::caps::Probed::new(),
            blocking_pool: crate::pool::ProcessPool::new(),
            #[cfg(feature = "rayon")]
            cpu_pool: portable_atomic::AtomicBool::new(false),
            #[cfg(feature = "rayon")]
            rayon_offload: false,
            #[cfg(feature = "rayon")]
            rayon_closures: portable_atomic::AtomicUsize::new(0),
            #[cfg(windows)]
            console: crate::sys::console::Block::new(),
            #[cfg(windows)]
            winsock: crate::sys::lookup::Winsock::new(),
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            modes: std::sync::Mutex::new(crate::sys::modes::Shared::new()),
            #[cfg(any(target_os = "netbsd", target_os = "macos"))]
            aio_signal: portable_atomic::AtomicI32::new(0),
            #[cfg(all(test, not(miri), target_os = "macos"))]
            force_aio_signal: portable_atomic::AtomicBool::new(false),
            _private: (),
        }
    }

    /// This block with one blocking pool for every engine on it, instead
    /// of each engine starting [`Config::workers`](crate::engine::Config::workers)
    /// threads of its own: `workers` threads that take jobs from a queue of
    /// `jobs`, shared by all those engines.
    ///
    /// The first engine that allows the pool starts the threads; they serve
    /// every engine until the block drops, which joins them. An engine with
    /// [`Config::workers`](crate::engine::Config::workers) zero, or without
    /// [`BackendMask::BLOCKING_POOL`](crate::backend::BackendMask::BLOCKING_POOL),
    /// still uses no pool; for the others the number only turns the pool on.
    ///
    /// What changes for an engine:
    ///
    /// - A full queue rejects a submit with
    ///   [`ErrorKind::Busy`](crate::error::ErrorKind::Busy), also when the
    ///   engine has free slots: the other engines' jobs fill it too. An
    ///   engine with workers of its own beside these
    ///   ([`Config::local_workers`](crate::engine::Config::local_workers),
    ///   [`Config::elastic_workers`](crate::engine::Config::elastic_workers))
    ///   runs the job there while all of these are busy, and queues it there
    ///   when this queue is full.
    /// - Jobs of one engine wait behind those of the others.
    /// - The shared workers never run work that may wait without bound,
    ///   even under
    ///   [`Quirks::DNS_MAY_BLOCK`](crate::quirks::Quirks::DNS_MAY_BLOCK),
    ///   [`Quirks::RAW_CONTROL_MAY_BLOCK`](crate::quirks::Quirks::RAW_CONTROL_MAY_BLOCK),
    ///   or [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT):
    ///   it would hold a thread the engines that did not opt in rely on.
    ///   An engine can keep threads of its own for it beside the shared
    ///   ones, fixed or elastic; without them it declines such work.
    ///
    /// The threads keep the signal mask of the thread that started them,
    /// for as long as they run: start the first engine after
    /// [`block_signals`](Self::block_signals).
    ///
    #[doc = include_str!("../tests/doctest/examples/portable/process/with_shared_pool.md")]
    #[must_use]
    pub const fn with_shared_pool(
        mut self,
        workers: core::num::NonZeroUsize,
        jobs: core::num::NonZeroUsize,
    ) -> Self {
        self.blocking_pool.share(workers, jobs);
        self
    }

    /// This block with rayon's global pool as a place for the closures of
    /// [`Engine::scoped_offload`](crate::engine::Engine::scoped_offload)
    /// ([`OffloadPlaces::RAYON`](crate::offload::OffloadPlaces::RAYON)), for
    /// every engine on it (P8).
    ///
    /// Nothing bounds a closure. The engines on the block keep one of
    /// rayon's threads free of them, and closures can hold all the others:
    /// this delays the `CpuBound` work of every engine and the program's
    /// own use of rayon. Rayon does not replace a thread that waits, so
    /// give it closures that compute.
    #[cfg(feature = "rayon")]
    #[must_use]
    pub const fn with_rayon_offload(mut self) -> Self {
        self.rayon_offload = true;
        self
    }

    /// The count of closures on rayon's threads, if they take any.
    #[cfg(feature = "rayon")]
    pub(crate) fn rayon_closures(&self) -> Option<&portable_atomic::AtomicUsize> {
        self.rayon_offload.then_some(&self.rayon_closures)
    }

    /// The blocking pool's workers every engine shares, if any.
    pub(crate) const fn blocking_pool(&self) -> &crate::pool::ProcessPool {
        &self.blocking_pool
    }

    /// Blocks every signal in `signals` so that
    /// [`SyscallOp::SignalWait`](crate::op::SyscallOp::SignalWait) can take
    /// them. A wait needs its signals blocked on every thread of the
    /// process.
    ///
    /// On Unix this blocks them on the calling thread
    /// (`pthread_sigmask(SIG_BLOCK)`), adding to the signals already
    /// blocked there; threads started afterwards inherit the mask, so call
    /// it on the main thread before starting any. The block is not needed
    /// there, but asked for everywhere, so the call is the same on every
    /// system.
    ///
    /// On Windows, which has no signal mask, it installs charon's console
    /// control handler for this block (once per process) and has it take
    /// the console events of `signals`, for the whole process: Ctrl-C
    /// ([`Signal::Interrupt`](crate::op::Signal::Interrupt)) and Ctrl-Break
    /// ([`Signal::Quit`](crate::op::Signal::Quit)) then no longer end the
    /// process, but stay pending until a wait takes them.
    /// [`Signal::Hangup`](crate::op::Signal::Hangup) (the console closed)
    /// and [`Signal::Terminate`](crate::op::Signal::Terminate) (log-off,
    /// shutdown) are accepted, but their events end the process anyway:
    /// they are only reported, to a wait under
    /// [`Quirks::CONSOLE_END_NOTIFY_ONLY`](crate::quirks::Quirks::CONSOLE_END_NOTIFY_ONLY).
    /// Ctrl-C is taken once blocked, with or without
    /// [`Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME`](crate::quirks::Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME),
    /// which a wait for it needs: block it only where such a wait follows.
    /// The handler is called by Windows with no context and stays installed
    /// for the rest of the process, so it keeps a pointer to this block:
    /// hence `&'static self`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// for a real-time signal past this system's `SIGRTMAX` (Apple systems
    /// have none) or, on Windows, for a signal no console event stands for
    /// or a second block (the handler already serves another); the C
    /// library's or the system's error if it refuses; and
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
    /// outside Linux, macOS, FreeBSD, DragonFly and Windows, so far.
    /// Nothing is blocked on an error.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows)),
        expect(clippy::missing_const_for_fn, reason = "calls the C library on Unix")
    )]
    pub fn block_signals(
        &'static self,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, windows)),
            expect(unused_variables, reason = "no signal mask without a signal driver")
        )]
        signals: SignalSet,
    ) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", kqueue))]
        return crate::sys::signal::block(signals);
        #[cfg(windows)]
        return crate::sys::console::block(&self.console, signals);
        #[cfg(not(any(target_os = "linux", kqueue, windows)))]
        return Err(Error::new(crate::error::ErrorKind::Unsupported));
    }

    /// Whether every signal of `signals` is blocked where a wait needs it:
    /// on the calling thread on Unix, by this block's handler on Windows.
    #[cfg(any(target_os = "linux", kqueue))]
    #[expect(clippy::unused_self, reason = "the signature of Windows', which reads the block")]
    pub(crate) fn blocked(&self, signals: SignalSet) -> Result<bool, Error> {
        crate::sys::signal::blocked(signals)
    }

    /// Whether every signal of `signals` is blocked where a wait needs it:
    /// on the calling thread on Unix, by this block's handler on Windows.
    #[cfg(windows)]
    #[expect(clippy::unnecessary_wraps, reason = "the signature of Unix's, which can fail")]
    pub(crate) fn blocked(&self, signals: SignalSet) -> Result<bool, Error> {
        Ok(self.console.blocked(signals))
    }

    /// The process's hardware capabilities, probed by the first caller.
    pub(crate) fn hardware_caps(&self) -> crate::caps::HardwareCaps {
        self.caps.get()
    }

    /// Starts rayon's global pool for `CpuBound`, or adopts the one the
    /// caller built, once for every engine of the process.
    ///
    /// # Errors
    ///
    /// If the pool's threads could not start ([`crate::cpu::start_pool`]).
    #[cfg(feature = "rayon")]
    pub(crate) fn cpu_pool(&self) -> Result<(), Error> {
        crate::cpu::start_pool(&self.cpu_pool)
    }

    /// The sockets registration made non-blocking, for readiness
    /// primaries.
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    pub(crate) const fn modes(&self) -> &crate::sys::modes::Lock {
        &self.modes
    }

    /// The console handler's state, for the IOCP driver.
    #[cfg(windows)]
    pub(crate) const fn console(&self) -> &crate::sys::console::Block {
        &self.console
    }

    /// Winsock's start-up, for the IOCP driver's name lookups.
    #[cfg(windows)]
    pub(crate) const fn winsock(&self) -> &crate::sys::lookup::Winsock {
        &self.winsock
    }

    /// Lets transfers past the file-size limit fail instead of ending the
    /// process: sets `SIGXFSZ` to `SIG_IGN` if its action is the default
    /// (`SIG_DFL`).
    ///
    /// By default a `Write`, `Fallocate`, `CopyFileRange` or `Splice` into
    /// a file that starts at or past `RLIMIT_FSIZE` raises `SIGXFSZ`,
    /// whose default action ends the process (`docs/quirks.md`,
    /// "Limits"). After this call it fails with
    /// [`ErrorKind::LimitReached`](crate::error::ErrorKind::LimitReached)
    /// and [`NoEffect`](crate::op::FailureEffect::NoEffect) by default.
    /// An opted-in FreeBSD file reservation can fail with
    /// [`Uncertain`](crate::op::FailureEffect::Uncertain).
    /// A write that crosses the limit can complete short at it.
    ///
    /// **The change is the whole process's, and outlives it:** the
    /// ignored action is inherited by children started with `fork` and
    /// kept across `exec`, so a program the process starts afterwards gets
    /// `EFBIG` at its limit instead of being ended, unless it sets
    /// `SIG_DFL` again. Charon never makes this call for you.
    ///
    /// A handler the process installed is left in place: it runs, and the
    /// transfer then fails with `LimitReached` as above. The action is
    /// read on every call, so calling again after something set `SIG_DFL`
    /// ignores the signal again. Reading and setting are two calls, not
    /// one atomic step: a handler another thread installs between them is
    /// replaced. Hence `&'static self`, as for
    /// [`block_signals`](Self::block_signals): a change for the rest of
    /// the process, made through the block every engine shares.
    ///
    /// Windows has no such signal: a write past the file system's
    /// maximum fails, and the call does nothing there.
    ///
    /// # Errors
    ///
    /// The C library's error if `sigaction` refuses; nothing is changed
    /// then. [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
    /// outside Linux, macOS, FreeBSD, DragonFly and Windows, so far.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "calls the C library on Unix")
    )]
    pub fn ignore_file_size_signal(&'static self) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", kqueue))]
        return crate::sys::signal::ignore_file_size();
        #[cfg(windows)]
        return Ok(());
        #[cfg(not(any(target_os = "linux", kqueue, windows)))]
        return Err(Error::new(crate::error::ErrorKind::Unsupported));
    }

    /// Claims the real-time signal `SIGRTMIN + signal` for NetBSD kernel
    /// AIO (`BsdKernelAio`), so engines opened afterwards with that backend
    /// in their configuration start the driver. Each request then raises
    /// the signal, whose disposition becomes `SIG_IGN` for the rest of the
    /// process; the driver learns of it through `EVFILT_SIGNAL`. Calling
    /// again with the same signal does nothing.
    ///
    /// # Safety
    ///
    /// For the rest of the process nothing else may install a handler for
    /// the signal, wait for it (`sigwait`, a `SignalWait` operation) or
    /// send it: a handler would run for every AIO completion, a waiter
    /// would consume completions' signals, and a stray signal is taken for
    /// a completion. `SIGRTMIN` is 33 on NetBSD.
    ///
    /// # Errors
    ///
    /// `InvalidInput` past `SIGRTMAX` (63); `Busy` if another signal is
    /// claimed; the C library's error if `sigaction` refuses, when nothing
    /// is claimed.
    #[cfg(target_os = "netbsd")]
    #[expect(unsafe_code, reason = "the caller keeps the signal to AIO for the process")]
    pub unsafe fn claim_aio_signal(
        &'static self,
        signal: crate::op::RealtimeSignal,
    ) -> Result<(), Error> {
        use portable_atomic::Ordering;
        let signo = crate::sys::posix_aio::realtime_number(signal)
            .ok_or(Error::new(crate::error::ErrorKind::InvalidInput))?;
        // Acquire pairs with the Release store below: a second caller sees
        // the claim only after its disposition is set.
        match self.aio_signal.load(Ordering::Acquire) {
            0 => {}
            claimed if claimed == signo => return Ok(()),
            _ => return Err(Error::new(crate::error::ErrorKind::Busy)),
        }
        crate::sys::signal::ignore(signo)?;
        self.aio_signal
            .compare_exchange(0, signo, Ordering::Release, Ordering::Acquire)
            .or_else(|claimed| {
                if claimed == signo {
                    Ok(0)
                } else {
                    Err(Error::new(crate::error::ErrorKind::Busy))
                }
            })
            .map(|_| ())
    }

    /// Claims the standard signal `signal` for macOS kernel AIO
    /// (`DarwinPosixAio`) on macOS before 26, where the kernel does not bind
    /// AIO completions to a kqueue (`SIGEV_KEVENT`). Engines opened afterwards
    /// with `DarwinPosixAio` fall back to `SIGEV_SIGNAL` when the kqueue
    /// probe is unsupported. Each request then raises `signal`, whose
    /// disposition becomes `SIG_IGN` for the rest of the process; the driver
    /// observes it through `EVFILT_SIGNAL` and reaps finished requests with
    /// `aio_error` and `aio_return`. Calling again with the same signal does
    /// nothing. `SignalWait` refuses any set containing the claimed signal
    /// with `Busy`.
    ///
    /// # Safety
    ///
    /// For the rest of the process nothing else may install a handler for
    /// the signal, wait for it (`sigwait`, a `SignalWait` operation) or
    /// send it: a handler would run for every AIO completion, a waiter
    /// would consume completions' signals, and a stray signal causes an
    /// extra completion scan.
    ///
    /// # Errors
    ///
    /// `Busy` if another signal is claimed; the C library's error if
    /// `sigaction` refuses, when nothing is claimed.
    #[cfg(target_os = "macos")]
    #[expect(unsafe_code, reason = "the caller keeps the signal to AIO for the process")]
    pub unsafe fn claim_aio_signal(&'static self, signal: crate::op::Signal) -> Result<(), Error> {
        use portable_atomic::Ordering;
        let signo = crate::sys::signal::standard_number(signal);
        // Acquire pairs with the Release store below: a second caller sees
        // the claim only after its disposition is set.
        match self.aio_signal.load(Ordering::Acquire) {
            0 => {}
            claimed if claimed == signo => return Ok(()),
            _ => return Err(Error::new(crate::error::ErrorKind::Busy)),
        }
        crate::sys::signal::ignore(signo)?;
        self.aio_signal
            .compare_exchange(0, signo, Ordering::Release, Ordering::Acquire)
            .or_else(|claimed| {
                if claimed == signo {
                    Ok(0)
                } else {
                    Err(Error::new(crate::error::ErrorKind::Busy))
                }
            })
            .map(|_| ())
    }

    /// The signal [`claim_aio_signal`](Self::claim_aio_signal) claimed.
    #[cfg(any(target_os = "netbsd", target_os = "macos"))]
    pub(crate) fn aio_signal(&self) -> Option<libc::c_int> {
        // Acquire pairs with the claim's Release store.
        match self.aio_signal.load(portable_atomic::Ordering::Acquire) {
            0 => None,
            signo => Some(signo),
        }
    }

    /// Whether `set` contains the signal claimed for kernel AIO.
    #[cfg(any(target_os = "netbsd", target_os = "macos"))]
    pub(crate) fn aio_signal_collides(&self, set: SignalSet) -> bool {
        let Some(claimed) = self.aio_signal() else {
            return false;
        };
        set.iter().any(|signal| crate::sys::signal::number(signal).ok() == Some(claimed))
    }

    /// Forces the macOS `SIGEV_SIGNAL` fallback path in tests on macOS 26+.
    #[cfg(all(test, not(miri), target_os = "macos"))]
    pub(crate) fn force_aio_signal_fallback(&self, enabled: bool) {
        self.force_aio_signal.store(enabled, portable_atomic::Ordering::Release);
    }

    /// Whether tests forced the macOS `SIGEV_SIGNAL` fallback path.
    #[cfg(all(test, not(miri), target_os = "macos"))]
    pub(crate) fn aio_signal_forced(&self) -> bool {
        self.force_aio_signal.load(portable_atomic::Ordering::Acquire)
    }
}
