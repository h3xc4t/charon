#![expect(
    clippy::expect_used,
    reason = "test helpers, outside a #[test] function: failing is panicking"
)]
#[cfg(any(target_env = "gnu", target_os = "freebsd"))]
use super::RealtimeSignal;
use super::{AnySignal, SignalSet, number, sigset};

/// The calling thread, to send signals to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Thread(libc::pthread_t);

// SAFETY: musl makes `pthread_t` a pointer. It only names the thread here, and nothing reads
// through it.
#[cfg(target_env = "musl")]
unsafe impl Send for Thread {}
// SAFETY: as for `Send`.
#[cfg(target_env = "musl")]
unsafe impl Sync for Thread {}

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
    let failed =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut()) };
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
