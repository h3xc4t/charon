//! Taking a pending signal without waiting, for the kqueue driver: kqueue
//! reports that a signal came (`EVFILT_SIGNAL`), and the driver then takes
//! it here so that it is delivered once, to the wait.
//!
//! Exercised on macOS by `sys::kqueue`'s tests and on FreeBSD by
//! `engine::unix_tests::signals`, in native runs.

use super::{Realtime, number, sigset};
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
    let mut pending = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `pending` is writable storage for one `sigset_t`.
    if unsafe { libc::sigpending(pending.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `sigpending` succeeded, so it filled `pending`.
    let pending = unsafe { pending.assume_init() };
    let mut first = None;
    for signal in set.iter() {
        let signo = number(signal)?;
        // SAFETY: `pending` is an initialised `sigset_t`.
        if unsafe { libc::sigismember(&raw const pending, signo) } == 1 {
            first = Some(signal);
            break;
        }
    }
    let Some(signal) = first else {
        return Ok(None);
    };
    let only = sigset(SignalSet::EMPTY.with_any(signal))?;
    let mut signo: libc::c_int = 0;
    loop {
        // SAFETY: `only` is an initialised `sigset_t`, and `signo` is
        // writable.
        match unsafe { libc::sigwait(&raw const only, &raw mut signo) } {
            0 => break,
            libc::EINTR => {}
            error => return Err(std::io::Error::from_raw_os_error(error).into()),
        }
    }
    let signal = Realtime::current().signal(signo);
    Ok(Some(Taken(signal.map(|signal| SignalInfo { signal, origin: None }))))
}
