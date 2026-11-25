//! Signals for `SignalWait`, through `libc`, since `rustix` has none of
//! this: the calling thread's signal mask (`pthread_sigmask(3)`) on every
//! target here, signals as descriptors (`signalfd(2)`) on Linux, and taking
//! a pending signal on the kqueue targets (`sigtimedwait(2)`, or
//! `sigpending(2)` and `sigwait(3)` on Apple systems).
#![allow(
    unsafe_code,
    reason = "libc calls for the signal mask, signalfd and sigtimedwait (AGENTS §9)"
)]

#[cfg(kqueue)]
mod kqueue;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(kqueue)]
pub(crate) use kqueue::{RECORD_LEN, Record, Taken, decode, ignored, take};
#[cfg(target_os = "linux")]
pub(crate) use linux::{RECORD_LEN, Record, decode, open};

use crate::error::{Error, ErrorKind};
use crate::op::{AnySignal, RealtimeSignal, Signal, SignalSet};

/// Sets `SIGXFSZ` to `SIG_IGN` if its action is `SIG_DFL`, so that a
/// transfer past `RLIMIT_FSIZE` fails with `EFBIG`
/// ([`ErrorKind::LimitReached`]) instead of ending the
/// process. A handler the process installed, or `SIG_IGN` already set, is
/// left in place. The action is read on every call, never cached, so a
/// `SIG_DFL` set again later is seen. Reading and setting are two calls:
/// a handler another thread installs between them is replaced.
pub(crate) fn ignore_file_size() -> Result<(), Error> {
    let mut current = core::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a null new action only reads the current one into
    // `current`, writable storage for one `sigaction`.
    if unsafe { libc::sigaction(libc::SIGXFSZ, core::ptr::null(), current.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `sigaction` succeeded, so it filled `current`.
    let mut action = unsafe { current.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL {
        return Ok(());
    }
    action.sa_sigaction = libc::SIG_IGN;
    // SAFETY: `action` was filled by `sigaction` and its handler replaced
    // with `SIG_IGN`; no old action is asked for.
    if unsafe { libc::sigaction(libc::SIGXFSZ, &raw const action, core::ptr::null_mut()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// The C library's number for a standard signal.
const fn standard_number(signal: Signal) -> libc::c_int {
    match signal {
        Signal::Hangup => libc::SIGHUP,
        Signal::Interrupt => libc::SIGINT,
        Signal::Quit => libc::SIGQUIT,
        Signal::Terminate => libc::SIGTERM,
        Signal::User1 => libc::SIGUSR1,
        Signal::User2 => libc::SIGUSR2,
        Signal::Pipe => libc::SIGPIPE,
        Signal::Alarm => libc::SIGALRM,
        Signal::VirtualAlarm => libc::SIGVTALRM,
        Signal::Profile => libc::SIGPROF,
        Signal::Child => libc::SIGCHLD,
        Signal::Continue => libc::SIGCONT,
        Signal::TerminalStop => libc::SIGTSTP,
        Signal::TerminalInput => libc::SIGTTIN,
        Signal::TerminalOutput => libc::SIGTTOU,
        Signal::WindowChange => libc::SIGWINCH,
        Signal::Urgent => libc::SIGURG,
        Signal::Io => libc::SIGIO,
        Signal::CpuLimit => libc::SIGXCPU,
    }
}

// Every standard number is below 32, so below every real-time range
// (`Realtime::signal` tries the range first), and no two are equal, so a
// number names one signal.
const _: () = {
    let mut signals: &[Signal] = &Signal::ALL;
    while let [signal, rest @ ..] = signals {
        let signo = standard_number(*signal);
        assert!(signo > 0 && signo < 32, "a classic signal number");
        let mut others = rest;
        while let [other, more @ ..] = others {
            assert!(standard_number(*other) != signo, "two signals share a number");
            others = more;
        }
        signals = rest;
    }
};

/// The real-time signals this process may use: `SIGRTMIN()` to
/// `SIGRTMAX()`, both included. The C library fixes them at start-up
/// (Linux), or the kernel does (FreeBSD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Realtime {
    pub(crate) min: libc::c_int,
    pub(crate) max: libc::c_int,
}

impl Realtime {
    /// No real-time signals: an empty range, which numbers nothing.
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    const NONE: Self = Self { min: 1, max: 0 };

    /// This process's range.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::missing_const_for_fn, reason = "asks the C library on Linux")
    )]
    pub(crate) fn current() -> Self {
        #[cfg(target_os = "linux")]
        return Self { min: libc::SIGRTMIN(), max: libc::SIGRTMAX() };
        // FreeBSD's `SIGRTMIN` and `SIGRTMAX` (`sys/sys/signal.h`), which
        // the libc crate does not define. The FreeBSD signal tests queue
        // real-time signals by these numbers; nothing compares them with
        // the header.
        #[cfg(target_os = "freebsd")]
        return Self { min: 65, max: 126 };
        // Apple systems have none; DragonFly's are not wired up yet.
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        return Self::NONE;
    }

    /// The number for `signal`, if it is in the range.
    pub(crate) fn number(self, signal: AnySignal) -> Option<libc::c_int> {
        match signal {
            AnySignal::Standard(signal) => Some(standard_number(signal)),
            AnySignal::Realtime(signal) => {
                let signo = self.min.checked_add(libc::c_int::from(signal.offset()))?;
                (signo <= self.max).then_some(signo)
            }
        }
    }

    /// The signal numbered `signo`: the inverse of [`number`](Self::number)
    /// over the signals it numbers.
    pub(crate) fn signal(self, signo: libc::c_int) -> Option<AnySignal> {
        if (self.min..=self.max).contains(&signo) {
            let offset = u8::try_from(signo.checked_sub(self.min)?).ok()?;
            return RealtimeSignal::new(offset).map(AnySignal::Realtime);
        }
        Signal::ALL
            .into_iter()
            .find(|&signal| standard_number(signal) == signo)
            .map(AnySignal::Standard)
    }
}

/// The number for `signal` in this process, or `InvalidInput` for a
/// real-time signal past `SIGRTMAX`.
pub(crate) fn number(signal: AnySignal) -> Result<libc::c_int, Error> {
    Realtime::current().number(signal).ok_or(Error::new(ErrorKind::InvalidInput))
}

/// `set` as the C library's `sigset_t`.
pub(super) fn sigset(set: SignalSet) -> Result<libc::sigset_t, Error> {
    let mut raw = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `raw` is writable storage for one `sigset_t`.
    if unsafe { libc::sigemptyset(raw.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `sigemptyset` initialised it.
    let mut raw = unsafe { raw.assume_init() };
    for signal in set.iter() {
        let signo = number(signal)?;
        // SAFETY: `raw` is an initialised `sigset_t`.
        if unsafe { libc::sigaddset(&raw mut raw, signo) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(raw)
}

/// Whether `set` can be waited for here: not empty, and every signal
/// numbered.
///
/// # Errors
///
/// `InvalidInput` if not, and the C library's error if it refuses.
#[cfg(kqueue)]
pub(crate) fn check(set: SignalSet) -> Result<(), Error> {
    if set.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    sigset(set).map(drop)
}

/// The calling thread's signal mask.
fn mask() -> Result<libc::sigset_t, Error> {
    let mut current = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: a null new set only reads the mask into `current`.
    let failed =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, core::ptr::null(), current.as_mut_ptr()) };
    if failed != 0 {
        return Err(std::io::Error::from_raw_os_error(failed).into());
    }
    // SAFETY: `pthread_sigmask` succeeded and wrote the mask.
    Ok(unsafe { current.assume_init() })
}

/// Whether every signal in `set` is blocked on the calling thread.
pub(crate) fn blocked(set: SignalSet) -> Result<bool, Error> {
    let current = mask()?;
    for signal in set.iter() {
        let signo = number(signal)?;
        // SAFETY: `current` is an initialised `sigset_t`.
        if unsafe { libc::sigismember(&raw const current, signo) } != 1 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Blocks every signal in `set` on the calling thread.
pub(crate) fn block(set: SignalSet) -> Result<(), Error> {
    let add = sigset(set)?;
    // SAFETY: `add` is an initialised `sigset_t`; the old mask is not
    // asked for.
    let failed =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const add, core::ptr::null_mut()) };
    if failed != 0 {
        return Err(std::io::Error::from_raw_os_error(failed).into());
    }
    Ok(())
}

/// Test helpers: sending a signal to one thread, and looking at and taking
/// pending ones.
#[cfg(all(test, any(target_os = "linux", target_os = "freebsd"), not(miri)))]
pub(crate) mod testing {
    #![expect(
        clippy::expect_used,
        reason = "test helpers, outside a #[test] function: failing is panicking"
    )]
    use super::{AnySignal, RealtimeSignal, SignalSet, number, sigset};

    /// The calling thread, to send signals to.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Thread(libc::pthread_t);

    impl Thread {
        pub(crate) fn current() -> Self {
            // SAFETY: `pthread_self` has no preconditions.
            Self(unsafe { libc::pthread_self() })
        }

        /// Sends `signal` to this thread alone (`pthread_kill`). The thread
        /// must still be running.
        pub(crate) fn send(self, signal: impl Into<AnySignal>) {
            let signo = number(signal.into()).expect("in range");
            // SAFETY: the caller keeps the thread alive; the tests join
            // senders before the target returns.
            let failed = unsafe { libc::pthread_kill(self.0, signo) };
            assert_eq!(failed, 0, "pthread_kill");
        }

        /// Queues the real-time `signal` to this thread with `value`
        /// (`pthread_sigqueue`, glibc only). The thread must still be
        /// running.
        #[cfg(target_env = "gnu")]
        pub(crate) fn queue(self, signal: RealtimeSignal, value: u64) {
            let signo = number(signal.into()).expect("in range");
            let address = usize::try_from(value).expect("an address");
            let value = libc::sigval { sival_ptr: core::ptr::without_provenance_mut(address) };
            // SAFETY: as in `send`; `value` is plain data, never read
            // through.
            let failed = unsafe { libc::pthread_sigqueue(self.0, signo, value) };
            assert_eq!(failed, 0, "pthread_sigqueue");
        }
    }

    /// Queues the real-time `signal` to the calling thread with `value`
    /// (`sigqueue(2)` with FreeBSD's `__SIGQUEUE_TID`).
    #[cfg(target_os = "freebsd")]
    pub(crate) fn queue_here(signal: RealtimeSignal, value: u64) {
        /// `sys/signal.h`: the target is a thread ID, not a process ID.
        const SIGQUEUE_TID: libc::c_int = libc::c_int::MIN;
        let signo = number(signal.into()).expect("in range");
        let address = usize::try_from(value).expect("an address");
        let value = libc::sigval { sival_ptr: core::ptr::without_provenance_mut(address) };
        // SAFETY: no preconditions; returns the calling thread's ID.
        let tid = unsafe { libc::pthread_getthreadid_np() };
        // SAFETY: `value` is plain data, never read through.
        let failed = unsafe { libc::sigqueue(tid, signo | SIGQUEUE_TID, value) };
        assert_eq!(failed, 0, "sigqueue");
    }

    /// A real-time signal no test waits for: each one sent queues and
    /// wakes every signalfd of the process, so a stream of them stands in
    /// for unwanted signals.
    #[cfg(target_os = "linux")]
    fn realtime() -> libc::c_int {
        libc::SIGRTMIN().saturating_add(5)
    }

    #[cfg(target_os = "linux")]
    impl Thread {
        /// Sends the stand-in real-time signal to this thread.
        pub(crate) fn send_realtime(self) {
            // SAFETY: as in `send`.
            let failed = unsafe { libc::pthread_kill(self.0, realtime()) };
            assert_eq!(failed, 0, "pthread_kill");
        }
    }

    /// The real-time signal, as a set of the C library's.
    #[cfg(target_os = "linux")]
    fn realtime_set() -> libc::sigset_t {
        let mut set = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: writes one `sigset_t`.
        assert_eq!(unsafe { libc::sigemptyset(set.as_mut_ptr()) }, 0, "sigemptyset");
        // SAFETY: initialised by `sigemptyset`.
        let mut set = unsafe { set.assume_init() };
        // SAFETY: `set` is initialised.
        assert_eq!(unsafe { libc::sigaddset(&raw mut set, realtime()) }, 0, "sigaddset");
        set
    }

    /// Blocks the real-time signal on the calling thread.
    #[cfg(target_os = "linux")]
    pub(crate) fn block_realtime() {
        let set = realtime_set();
        // SAFETY: `set` is initialised; the old mask is not asked for.
        let failed = unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut())
        };
        assert_eq!(failed, 0, "pthread_sigmask");
    }

    /// Takes every pending instance of the real-time signal.
    #[cfg(target_os = "linux")]
    pub(crate) fn take_realtime() {
        let set = realtime_set();
        let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: as in `take`.
        while unsafe { libc::sigtimedwait(&raw const set, core::ptr::null_mut(), &raw const now) }
            == realtime()
        {}
    }

    /// Whether `signal` is pending for the calling thread or the process.
    pub(crate) fn pending(signal: impl Into<AnySignal>) -> bool {
        let signo = number(signal.into()).expect("in range");
        let mut set = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: writes one `sigset_t`.
        assert_eq!(unsafe { libc::sigpending(set.as_mut_ptr()) }, 0, "sigpending");
        // SAFETY: `sigpending` succeeded and wrote it.
        let set = unsafe { set.assume_init() };
        // SAFETY: `set` is initialised.
        unsafe { libc::sigismember(&raw const set, signo) == 1 }
    }

    /// Takes every pending instance of `signal`, without waiting.
    pub(crate) fn take(signal: impl Into<AnySignal>) {
        let signal = signal.into();
        let signo = number(signal).expect("in range");
        let set = sigset(match signal {
            AnySignal::Standard(signal) => SignalSet::of(signal),
            AnySignal::Realtime(signal) => SignalSet::of_realtime(signal),
        })
        .expect("sigset");
        let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `set` and `now` are initialised; no info is asked for.
        while unsafe { libc::sigtimedwait(&raw const set, core::ptr::null_mut(), &raw const now) }
            == signo
        {}
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::{AnySignal, Realtime, RealtimeSignal, Signal};

    /// Every signal this process can number decodes back to itself, so a
    /// record of a signal a wait took is never dropped as unknown.
    #[test]
    fn every_signal_round_trips_in_this_process() {
        let range = Realtime::current();
        let realtime = (0..RealtimeSignal::LIMIT).filter_map(RealtimeSignal::new);
        let all = Signal::ALL.into_iter().map(AnySignal::from).chain(realtime.map(AnySignal::from));
        let mut numbered = 0_usize;
        for signal in all {
            let Some(signo) = range.number(signal) else { continue };
            assert_eq!(range.signal(signo), Some(signal), "{signal:?} as {signo}");
            numbered = numbered.checked_add(1).expect("count");
        }
        let realtime = (range.min..=range.max).count();
        assert_eq!(numbered, Signal::COUNT.checked_add(realtime).expect("count"));
    }
}

#[cfg(kani)]
mod proofs {
    use super::{AnySignal, Realtime, RealtimeSignal, Signal};

    fn any_signal() -> AnySignal {
        if kani::any() {
            let index: usize = kani::any();
            kani::assume(index < Signal::COUNT);
            AnySignal::Standard(Signal::from_index(index).unwrap_or(Signal::Hangup))
        } else {
            let offset: u8 = kani::any();
            kani::assume(offset < RealtimeSignal::LIMIT);
            RealtimeSignal::new(offset)
                .map_or(AnySignal::Standard(Signal::Hangup), AnySignal::Realtime)
        }
    }

    /// For any real-time range above the standard signals (32 and up on
    /// Linux, 65 on FreeBSD), and for an empty one (`Realtime::NONE`, on
    /// Apple systems and DragonFly), every signal the range numbers
    /// decodes back to itself.
    #[kani::proof]
    fn numbers_round_trip() {
        let (min, max): (libc::c_int, libc::c_int) = (kani::any(), kani::any());
        kani::assume(min > max || (min >= 32 && min <= max));
        let range = Realtime { min, max };
        let signal = any_signal();
        if let Some(signo) = range.number(signal) {
            assert_eq!(range.signal(signo), Some(signal));
        }
    }
}
