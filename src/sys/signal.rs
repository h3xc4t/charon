//! Signals as descriptors (`signalfd(2)`) and the calling thread's signal
//! mask (`pthread_sigmask(3)`), through `libc`: `rustix` has neither.
#![allow(unsafe_code, reason = "libc calls for signalfd and the signal mask (AGENTS §9)")]

use std::os::fd::{FromRawFd as _, OwnedFd};

use crate::error::{Error, ErrorKind};
use crate::op::{Signal, SignalInfo, SignalSet};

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
    /// `ssi_fd` to the end of the padding.
    rest: [u8; 108],
}

/// The size the kernel writes, and the least a read must ask for.
pub(crate) const RECORD_LEN: usize = 128;
const _: () = assert!(size_of::<Record>() == RECORD_LEN);

/// The C library's number for `signal`.
const fn number(signal: Signal) -> libc::c_int {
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

/// The [`Signal`] the kernel numbers `signo`, if charon offers it.
fn from_number(signo: u32) -> Option<Signal> {
    let signo = libc::c_int::try_from(signo).ok()?;
    Signal::ALL.into_iter().find(|&signal| number(signal) == signo)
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
        // SAFETY: `raw` is an initialised `sigset_t`.
        if unsafe { libc::sigaddset(&raw mut raw, number(signal)) } != 0 {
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
    // SAFETY: `current` is an initialised `sigset_t`.
    Ok(set
        .iter()
        .all(|signal| unsafe { libc::sigismember(&raw const current, number(signal)) } == 1))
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

/// What `record` says, if it names a signal charon offers. The kernel only
/// writes signals of the descriptor's set, but the bytes are not trusted.
pub(crate) fn decode(record: &Record) -> Option<SignalInfo> {
    Some(SignalInfo {
        signal: from_number(record.signo)?,
        code: record.code,
        sender_pid: record.pid,
        sender_uid: record.uid,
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
    use super::{Signal, SignalSet, number, sigset};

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
        pub(crate) fn send(self, signal: Signal) {
            // SAFETY: the caller keeps the thread alive; the tests join
            // senders before the target returns.
            let failed = unsafe { libc::pthread_kill(self.0, number(signal)) };
            assert_eq!(failed, 0, "pthread_kill");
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
    pub(crate) fn pending(signal: Signal) -> bool {
        let mut set = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: writes one `sigset_t`.
        assert_eq!(unsafe { libc::sigpending(set.as_mut_ptr()) }, 0, "sigpending");
        // SAFETY: `sigpending` succeeded and wrote it.
        let set = unsafe { set.assume_init() };
        // SAFETY: `set` is initialised.
        unsafe { libc::sigismember(&raw const set, number(signal)) == 1 }
    }

    /// Takes every pending instance of `signal`, without waiting.
    pub(crate) fn take(signal: Signal) {
        let set = sigset(SignalSet::of(signal)).expect("sigset");
        let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `set` and `now` are initialised; no info is asked for.
        while unsafe { libc::sigtimedwait(&raw const set, core::ptr::null_mut(), &raw const now) }
            == number(signal)
        {}
    }
}
