//! Signals as descriptors (`signalfd(2)`) and the calling thread's signal
//! mask (`pthread_sigmask(3)`), through `libc`: `rustix` has neither.
#![allow(unsafe_code, reason = "libc calls for signalfd and the signal mask (AGENTS §9)")]

use std::os::fd::{FromRawFd as _, OwnedFd};

use crate::error::{Error, ErrorKind};
use crate::op::{AnySignal, RealtimeSignal, Signal, SignalInfo, SignalSet, SignalValue};

/// `struct signalfd_siginfo` (`include/uapi/linux/signalfd.h`): what a
/// read from a signalfd returns, one record per signal. Only the fields
/// charon reports are named; every field is an integer, so any bytes the
/// kernel writes are a valid value.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Record {
    signo: u32,
    errno: i32,
    code: i32,
    pid: u32,
    uid: u32,
    /// `ssi_fd`, `ssi_tid`, `ssi_band`, `ssi_overrun`, `ssi_trapno` and
    /// `ssi_status`.
    middle: [u32; 6],
    /// `ssi_int`: the `int` half of the `sigval`.
    int: i32,
    /// `ssi_ptr`: the whole `sigval`, as an address.
    ptr: u64,
    /// `ssi_utime` to the end of the padding.
    rest: [u8; 72],
}

/// The size the kernel writes, and the least a read must ask for.
pub(crate) const RECORD_LEN: usize = 128;
const _: () = assert!(size_of::<Record>() == RECORD_LEN);
// The payload's offsets in the kernel's header.
const _: () = assert!(core::mem::offset_of!(Record, int) == 44);
const _: () = assert!(core::mem::offset_of!(Record, ptr) == 48);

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

/// The real-time signals this process may use: `SIGRTMIN()` to
/// `SIGRTMAX()`, both included. The C library fixes them at start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Realtime {
    pub(crate) min: libc::c_int,
    pub(crate) max: libc::c_int,
}

impl Realtime {
    /// This process's range.
    pub(crate) fn current() -> Self {
        Self { min: libc::SIGRTMIN(), max: libc::SIGRTMAX() }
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
fn number(signal: AnySignal) -> Result<libc::c_int, Error> {
    Realtime::current().number(signal).ok_or(Error::new(ErrorKind::InvalidInput))
}

/// `set` as the C library's `sigset_t`.
fn sigset(set: SignalSet) -> Result<libc::sigset_t, Error> {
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

/// A non-blocking, close-on-exec signalfd for `set`.
pub(crate) fn open(set: SignalSet) -> Result<OwnedFd, Error> {
    if set.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let mask = sigset(set)?;
    // SAFETY: `mask` is an initialised `sigset_t`; -1 asks for a new
    // descriptor.
    let fd = unsafe { libc::signalfd(-1, &raw const mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `signalfd` returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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

/// What `record` says. The kernel only writes signals of the descriptor's
/// set, each of which [`Realtime::signal`] names (the round trip is
/// proven), but the bytes are not trusted.
pub(crate) fn decode(record: &Record) -> Option<SignalInfo> {
    let signo = libc::c_int::try_from(record.signo).ok()?;
    Some(SignalInfo {
        signal: Realtime::current().signal(signo)?,
        code: record.code,
        sender_pid: record.pid,
        sender_uid: record.uid,
        value: SignalValue { int: record.int, ptr: record.ptr },
    })
}

/// Test helpers: sending a signal to one thread, and looking at and taking
/// pending ones.
#[cfg(all(test, not(miri)))]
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

    /// A real-time signal no test waits for: each one sent queues and
    /// wakes every signalfd of the process, so a stream of them stands in
    /// for unwanted signals.
    fn realtime() -> libc::c_int {
        libc::SIGRTMIN().saturating_add(5)
    }

    impl Thread {
        /// Sends the stand-in real-time signal to this thread.
        pub(crate) fn send_realtime(self) {
            // SAFETY: as in `send`.
            let failed = unsafe { libc::pthread_kill(self.0, realtime()) };
            assert_eq!(failed, 0, "pthread_kill");
        }
    }

    /// The real-time signal, as a set of the C library's.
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
    pub(crate) fn block_realtime() {
        let set = realtime_set();
        // SAFETY: `set` is initialised; the old mask is not asked for.
        let failed = unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut())
        };
        assert_eq!(failed, 0, "pthread_sigmask");
    }

    /// Takes every pending instance of the real-time signal.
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
        let realtime = usize::try_from(range.max.checked_sub(range.min).expect("range"))
            .expect("non-negative")
            .checked_add(1)
            .expect("count");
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
    /// Linux, 65 on FreeBSD), every signal the range numbers decodes back
    /// to itself.
    #[kani::proof]
    fn numbers_round_trip() {
        let (min, max): (libc::c_int, libc::c_int) = (kani::any(), kani::any());
        kani::assume(min >= 32 && min <= max);
        let range = Realtime { min, max };
        let signal = any_signal();
        if let Some(signo) = range.number(signal) {
            assert_eq!(range.signal(signo), Some(signal));
        }
    }
}
