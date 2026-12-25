//! Taking a pending signal without waiting, for the kqueue driver: kqueue
//! reports that a signal came (`EVFILT_SIGNAL`), and the driver then takes
//! it here so that it is delivered once, to the wait.
//!
//! Exercised on macOS by `sys::kqueue`'s tests and on FreeBSD by
//! `engine::unix_tests::signals`, in native runs.

#[cfg(not(any(target_vendor = "apple", target_os = "openbsd")))]
use super::Realtime;
use super::{number, sigset};
use crate::error::Error;
use crate::op::{AnySignal, Signal, SignalInfo, SignalSet};
#[cfg(not(any(target_vendor = "apple", target_os = "openbsd")))]
use crate::op::{SignalOrigin, SignalValue};

/// What the kqueue driver writes for a wait it ended: the signal, already
/// decoded, since the driver takes it rather than the kernel writing it.
pub(crate) type Record = SignalInfo;

/// The size the driver writes.
pub(crate) const RECORD_LEN: usize = size_of::<Record>();

/// What `record` says: the driver wrote a valid value.
#[expect(clippy::unnecessary_wraps, reason = "the signature of Linux's, which can fail")]
pub(crate) const fn decode(record: &Record) -> Option<SignalInfo> {
    Some(*record)
}

/// Whether the process ignores a signal of `set`: its action is `SIG_IGN`,
/// or `SIG_DFL` for a signal whose default is to ignore it (`SIGCHLD`,
/// `SIGWINCH`, `SIGURG`, `SIGIO`). FreeBSD discards such a signal when it
/// is sent, blocked or not (`kern.sig_discard_ign`, on by default), after
/// `EVFILT_SIGNAL` has reported it, so a wait for it would never end.
/// `SIGCONT` is not discarded (FreeBSD keeps it out of `ps_sigignore`).
/// Apple systems are assumed to do the same; not checked.
///
/// # Errors
///
/// `InvalidInput` for a real-time signal past `SIGRTMAX`, and the C
/// library's error if it refuses.
pub(crate) fn ignored(set: SignalSet) -> Result<bool, Error> {
    for signal in set.iter() {
        let signo = number(signal)?;
        let mut action = core::mem::MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a null new action only reads the current one into
        // `action`, writable storage for one `sigaction`.
        if unsafe { libc::sigaction(signo, core::ptr::null(), action.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `sigaction` succeeded, so it filled `action`.
        let handler = unsafe { action.assume_init() }.sa_sigaction;
        let ignores_by_default = matches!(
            signal,
            AnySignal::Standard(Signal::Child | Signal::WindowChange | Signal::Urgent | Signal::Io)
        );
        if handler == libc::SIG_IGN || (handler == libc::SIG_DFL && ignores_by_default) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A signal taken: what it decodes to, `None` only for a number this
/// process does not name, which the round trip (`numbers_round_trip`)
/// rules out for every number of the set taken from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taken(pub(crate) Option<SignalInfo>);

/// Takes one signal of `set` pending for this thread or the process, if
/// there is one, without waiting: `sigtimedwait(2)` with a zero timeout,
/// which also reports the sender.
///
/// # Errors
///
/// `InvalidInput` for a real-time signal past `SIGRTMAX`, and the C
/// library's error if it refuses.
#[cfg(not(any(target_vendor = "apple", target_os = "openbsd")))]
pub(crate) fn take(set: SignalSet) -> Result<Option<Taken>, Error> {
    let mask = sigset(set)?;
    let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    loop {
        let mut info = core::mem::MaybeUninit::<libc::siginfo_t>::uninit();
        // SAFETY: `mask` and `zero` are initialised, and `info` is writable
        // storage for one `siginfo_t`.
        let signo =
            unsafe { libc::sigtimedwait(&raw const mask, info.as_mut_ptr(), &raw const zero) };
        if signo < 0 {
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return Ok(None),
                _ => return Err(error.into()),
            }
        }
        // SAFETY: `sigtimedwait` succeeded, so it filled `info`.
        let info = unsafe { info.assume_init() };
        // `SI_NOINFO` (0): the kernel recorded no sender, as DragonFly
        // 6.4.2 does for `kill(2)` (native probe).
        let origin = (info.si_code != 0).then(|| origin(&info));
        let signal = Realtime::current().signal(signo);
        return Ok(Some(Taken(signal.map(|signal| SignalInfo { signal, origin }))));
    }
}

/// The sender and value `info` reports. The `sigval` union's `int` member
/// is its first four bytes, in the machine's byte order.
#[cfg(not(any(target_vendor = "apple", target_os = "openbsd")))]
fn origin(info: &libc::siginfo_t) -> SignalOrigin {
    let (value, pid, uid) = sender(info);
    let address = value.sival_ptr.addr();
    let int = address
        .to_ne_bytes()
        .split_first_chunk()
        .map_or_default(|(int, _)| i32::from_ne_bytes(*int));
    SignalOrigin {
        code: info.si_code,
        sender_pid: pid.cast_unsigned(),
        sender_uid: uid,
        // An address fits 64 bits on every target charon builds for.
        value: SignalValue { int, ptr: u64::try_from(address).unwrap_or(u64::MAX) },
    }
}

/// The value, sender pid and sender uid fields of `info`.
#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
const fn sender(info: &libc::siginfo_t) -> (libc::sigval, libc::pid_t, libc::uid_t) {
    (info.si_value, info.si_pid, info.si_uid)
}

/// The value, sender pid and sender uid fields of `info`, which NetBSD
/// keeps in a union that libc reads through accessors.
#[cfg(target_os = "netbsd")]
fn sender(info: &libc::siginfo_t) -> (libc::sigval, libc::pid_t, libc::uid_t) {
    // SAFETY: `sigtimedwait` filled `info`; a pending signal's union holds
    // the sender layout for every code it delivers here.
    let value = unsafe { info.si_value() };
    // SAFETY: as above.
    let pid = unsafe { info.si_pid() };
    // SAFETY: as above.
    let uid = unsafe { info.si_uid() };
    (value, pid, uid)
}

/// Takes one signal of `set` pending for this thread or the process, if
/// there is one: the first of the set (in `SignalSet::iter` order) that
/// `sigpending(2)` reports, taken by `sigwait(3)`, since Apple systems and
/// OpenBSD have no `sigtimedwait`. The sender is not reported.
///
/// The `Quirks::SIGNAL_WAIT_MAY_BLOCK` opt-in (Q2): another thread may take
/// the signal between the two calls, and `sigwait` then blocks the engine
/// thread until one comes (P6).
///
/// # Errors
///
/// The C library's error if it refuses.
#[cfg(any(target_vendor = "apple", target_os = "openbsd"))]
pub(crate) fn take(set: SignalSet) -> Result<Option<Taken>, Error> {
    for signal in set.iter() {
        let signo = number(signal)?;
        if pending(signo)? {
            wait_for(signal)?;
            return Ok(Some(Taken(Some(SignalInfo { signal, origin: None }))));
        }
    }
    Ok(None)
}

/// Whether `sigpending(2)` reports `signo` to the calling thread.
#[cfg(any(target_vendor = "apple", target_os = "openbsd"))]
fn pending(signo: libc::c_int) -> Result<bool, Error> {
    let mut pending = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `pending` is writable storage for one `sigset_t`.
    if unsafe { libc::sigpending(pending.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `sigpending` succeeded, so it filled `pending`.
    Ok(unsafe { libc::sigismember(pending.as_ptr(), signo) } == 1)
}

/// Takes `signal`, and blocks until there is one.
#[cfg(any(target_vendor = "apple", target_os = "openbsd"))]
fn wait_for(signal: AnySignal) -> Result<(), Error> {
    let only = sigset(SignalSet::EMPTY.with_any(signal))?;
    let mut signo: libc::c_int = 0;
    loop {
        // SAFETY: `only` is an initialised `sigset_t`, and `signo` is
        // writable.
        match unsafe { libc::sigwait(&raw const only, &raw mut signo) } {
            0 => return Ok(()),
            libc::EINTR => {}
            error => return Err(std::io::Error::from_raw_os_error(error).into()),
        }
    }
}

/// Takes one signal of `set` that is pending for the process, where
/// [`take`] found none for this thread.
///
/// XNU keeps a signal that every thread blocks with one thread, the first
/// of the process, and `sigpending(2)` reports only what the calling thread
/// has. `sigwait(3)` searches all threads in the same order. So this sends
/// the signal to the calling thread and takes one: if the thread's own is
/// still pending after that, the one taken was with another thread. There
/// is always one to take, so it does not wait, except where another thread
/// takes the signal (Q2).
///
/// A signal that someone sends to this very thread meanwhile merges with
/// the one sent here and is lost. The driver therefore calls this only when
/// a wait starts and when kqueue reports the signal, which it does not for
/// a signal to a thread.
///
/// # Errors
///
/// The C library's error if it refuses.
#[cfg(target_vendor = "apple")]
pub(crate) fn take_from_process(set: SignalSet) -> Result<Option<Taken>, Error> {
    // SAFETY: the function takes nothing and only reads the thread.
    let is_main = unsafe { libc::pthread_main_np() } == 1;
    // The main thread is the first, so `take` saw what the process has. An
    // unblocked signal would be delivered instead of staying pending.
    if is_main || !super::blocked(set)? {
        return Ok(None);
    }
    for signal in set.iter() {
        let signo = number(signal)?;
        // SAFETY: it takes nothing and only names the thread.
        let this = unsafe { libc::pthread_self() };
        // SAFETY: the calling thread is alive, and blocks the signal.
        let failed = unsafe { libc::pthread_kill(this, signo) };
        if failed != 0 {
            return Err(std::io::Error::from_raw_os_error(failed).into());
        }
        // Discarded, if the process ignores it by now.
        if !pending(signo)? {
            continue;
        }
        wait_for(signal)?;
        if pending(signo)? {
            wait_for(signal)?;
            return Ok(Some(Taken(Some(SignalInfo { signal, origin: None }))));
        }
    }
    Ok(None)
}

/// Nothing: [`take`] sees what is pending for the process.
#[cfg(not(target_vendor = "apple"))]
#[expect(clippy::unnecessary_wraps, reason = "the signature of Apple's, which can fail")]
pub(crate) const fn take_from_process(_: SignalSet) -> Result<Option<Taken>, Error> {
    Ok(None)
}
