//! Windows console control events as signals, for `SignalWait`: Ctrl-C is
//! [`Signal::Interrupt`], Ctrl-Break [`Signal::Quit`], closing the console
//! [`Signal::Hangup`], and logging off or shutting down
//! [`Signal::Terminate`].
//!
//! Windows calls a process's console control handlers on a thread of its
//! own. Charon installs one handler for the process
//! (`SetConsoleCtrlHandler`), the first time
//! [`SignalSet::block_on_this_thread`](crate::op::SignalSet::block_on_this_thread)
//! asks for it. The handler only records the signal as pending and posts a
//! wakeup to the completion port of every engine with a signal wait in
//! flight; the engine's own thread then takes the signal and writes the
//! wait's record (`sys::iocp`). The handler never touches a wait's memory.
//!
//! Ctrl-C and Ctrl-Break are taken: once blocked, the handler reports them
//! handled, so they no longer end the process, and one stays pending until
//! a wait takes it. Closing and shutting down end the process whatever a
//! handler does, and log-off reaches only services, which outlive it;
//! their signals are only notified, behind
//! [`Quirks::CONSOLE_END_NOTIFY_ONLY`](crate::quirks::Quirks::CONSOLE_END_NOTIFY_ONLY)
//! (Q3, `docs/quirks.md`).
//!
//! The mapping and the pending set are plain functions, tested and proven
//! on every target; the handler and its state are Windows-only,
//! type-checked for Windows and not executed by the test suite, which runs
//! on Linux.
#![cfg_attr(windows, allow(unsafe_code, reason = "the console handler and its port wakeups"))]
#![cfg_attr(kani, expect(dead_code, reason = "the proofs use only the predicate and `take`"))]

use crate::op::{AnySignal, Signal, SignalSet};

/// `CTRL_C_EVENT` (`wincon.h`).
const CTRL_C: u32 = 0;
/// `CTRL_BREAK_EVENT`.
const CTRL_BREAK: u32 = 1;
/// `CTRL_CLOSE_EVENT`.
const CTRL_CLOSE: u32 = 2;
/// `CTRL_LOGOFF_EVENT`.
const CTRL_LOGOFF: u32 = 5;
/// `CTRL_SHUTDOWN_EVENT`.
const CTRL_SHUTDOWN: u32 = 6;

#[cfg(windows)]
const _: () = {
    use windows_sys::Win32::System::Console as C;
    assert!(CTRL_C == C::CTRL_C_EVENT && CTRL_BREAK == C::CTRL_BREAK_EVENT);
    assert!(CTRL_CLOSE == C::CTRL_CLOSE_EVENT);
    assert!(CTRL_LOGOFF == C::CTRL_LOGOFF_EVENT && CTRL_SHUTDOWN == C::CTRL_SHUTDOWN_EVENT);
};

/// The signal a console control event stands for. The event comes from the
/// system as a number, so one this crate does not know is `None` (§10).
pub(crate) const fn signal_of(event: u32) -> Option<Signal> {
    match event {
        CTRL_C => Some(Signal::Interrupt),
        CTRL_BREAK => Some(Signal::Quit),
        CTRL_CLOSE => Some(Signal::Hangup),
        CTRL_LOGOFF | CTRL_SHUTDOWN => Some(Signal::Terminate),
        _ => None,
    }
}

/// Every signal a console event stands for.
pub(crate) const CONSOLE: SignalSet = SignalSet::of(Signal::Interrupt)
    .with(Signal::Quit)
    .with(Signal::Hangup)
    .with(Signal::Terminate);

/// The signals whose events end the process whatever the handler does:
/// waiting for one needs `Quirks::CONSOLE_END_NOTIFY_ONLY` (Q3).
pub(crate) const ENDING: SignalSet = SignalSet::of(Signal::Hangup).with(Signal::Terminate);

/// Whether a wait for `set` can be served here: it is not empty and has
/// only signals a console event stands for.
pub(crate) const fn supported(set: SignalSet) -> bool {
    !set.is_empty() && set.is_subset(CONSOLE)
}

/// Whether a wait for `set` needs `Quirks::CONSOLE_END_NOTIFY_ONLY`: it has
/// a signal whose event ends the process anyway.
pub(crate) const fn needs_opt_in(set: SignalSet) -> bool {
    set.intersects(ENDING)
}

/// Takes the first signal of `set` (in `SignalSet::iter` order) that is
/// in `pending`, removing it. Standard signals do not queue, so a signal
/// is pending or not, never counted.
pub(crate) fn take(pending: &mut SignalSet, set: SignalSet) -> Option<AnySignal> {
    let signal = set.iter().find(|&signal| pending.contains(signal))?;
    *pending = pending.difference(SignalSet::EMPTY.with_any(signal));
    Some(signal)
}

/// What the IOCP driver writes for a wait it ended, as on kqueue: the
/// signal, already decoded. Windows reports no sender.
#[cfg(windows)]
pub(crate) type Record = crate::op::SignalInfo;

/// The size the driver writes.
#[cfg(windows)]
pub(crate) const RECORD_LEN: usize = size_of::<Record>();

/// What `record` says: the driver wrote a valid value.
#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "the signature of Linux's, which can fail")]
pub(crate) const fn decode(record: &Record) -> Option<crate::op::SignalInfo> {
    Some(*record)
}

#[cfg(windows)]
pub(crate) use process::{arm, block, blocked, check, disarm, listen, take_pending, unlisten};

/// The handler and the process-wide state it shares with the engines.
#[cfg(windows)]
mod process {
    use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};
    use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

    use windows_sys::Win32::Foundation::{FALSE, TRUE};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::IO::PostQueuedCompletionStatus;
    use windows_sys::Win32::System::Threading::{INFINITE, Sleep};
    use windows_sys::core::BOOL;

    use super::{CONSOLE, CTRL_LOGOFF, ENDING, signal_of, supported};
    use crate::error::{Error, ErrorKind};
    use crate::op::{AnySignal, Signal, SignalSet};
    use crate::sys::iocp::SIGNAL_KEY;

    /// Everything the handler and the engines share, behind one lock: no
    /// lock-free code to model-check (AGENTS §11), and the handler is
    /// rare.
    #[derive(Debug)]
    struct State {
        /// The signals whose events the handler takes: those
        /// `block_on_this_thread` was asked for.
        blocked: SignalSet,
        /// Signals that came and no wait has taken yet.
        pending: SignalSet,
        /// Waits in flight for `Hangup` and for `Terminate`, by drivers
        /// that took `CONSOLE_END_NOTIFY_ONLY`. While none is, the handler
        /// leaves their events to the default.
        armed_hangup: usize,
        armed_terminate: usize,
        /// Completion ports to wake, one per engine with a signal wait in
        /// flight, as addresses (a handle is an opaque value). A port is
        /// removed under this lock before it closes, and the handler posts
        /// under it, so it never posts to a closed port whose value was
        /// reused. Grows to the number of engines at most.
        ports: Vec<usize>,
    }

    static STATE: Mutex<State> = Mutex::new(State {
        blocked: SignalSet::EMPTY,
        pending: SignalSet::EMPTY,
        armed_hangup: 0,
        armed_terminate: 0,
        ports: Vec::new(),
    });

    /// Whether the handler is installed: the result of the one
    /// `SetConsoleCtrlHandler` call.
    static INSTALLED: OnceLock<Result<(), Error>> = OnceLock::new();

    /// The state, also after a panic elsewhere: every update to it is a
    /// single assignment, so a poisoned lock holds a consistent value.
    fn state() -> MutexGuard<'static, State> {
        STATE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the handler should act on `signal`, given `state`.
    const fn wanted(state: &State, signal: Signal) -> bool {
        match signal {
            Signal::Hangup => state.armed_hangup > 0,
            Signal::Terminate => state.armed_terminate > 0,
            Signal::Interrupt
            | Signal::Quit
            | Signal::User1
            | Signal::User2
            | Signal::Pipe
            | Signal::Alarm
            | Signal::VirtualAlarm
            | Signal::Profile
            | Signal::Child
            | Signal::Continue
            | Signal::TerminalStop
            | Signal::TerminalInput
            | Signal::TerminalOutput
            | Signal::WindowChange
            | Signal::Urgent
            | Signal::Io
            | Signal::CpuLimit => state.blocked.contains(AnySignal::Standard(signal)),
        }
    }

    /// The console control handler, called by Windows on a thread of its
    /// own. Records the signal as pending and wakes every listening
    /// engine. For Ctrl-C and Ctrl-Break it then reports the event handled;
    /// for close and shutdown, which end the process, it parks the thread
    /// instead, since returning lets the system end the process at once,
    /// and the process ends when it exits or when the system's grace runs
    /// out. Log-off, which only services get and which they outlive
    /// (Microsoft's `HandlerRoutine` documentation), it reports and then
    /// leaves to the default handler. `FALSE` leaves an event to the next
    /// handler and the default.
    unsafe extern "system" fn handler(event: u32) -> BOOL {
        let Some(signal) = signal_of(event) else {
            return FALSE;
        };
        {
            let mut state = state();
            if !wanted(&state, signal) {
                return FALSE;
            }
            state.pending = state.pending.with(signal);
            for &port in &state.ports {
                let port = core::ptr::without_provenance_mut(port);
                // SAFETY: the port is open: it is in the list, and its
                // driver removes it under this lock before it closes. The
                // packet carries no OVERLAPPED.
                let posted =
                    unsafe { PostQueuedCompletionStatus(port, 0, SIGNAL_KEY, core::ptr::null()) };
                // A failed post means the port itself is broken, and its
                // engine's own wait reports that.
                crate::sys::windows::check(posted).ok();
            }
        }
        if event == CTRL_LOGOFF {
            // Only services get log-off, and a service outlives it: the
            // default handler decides, without parking a thread per
            // log-off (ruled by the user).
            return FALSE;
        }
        if ENDING.contains(AnySignal::Standard(signal)) {
            park();
        }
        TRUE
    }

    /// Never returns: the process ends by itself or by the system.
    fn park() -> ! {
        loop {
            // SAFETY: no argument to uphold.
            unsafe { Sleep(INFINITE) };
        }
    }

    /// Checks that a buffer can wait for `set` here.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an empty set or a signal no console event stands
    /// for.
    pub(crate) const fn check(set: SignalSet) -> Result<(), Error> {
        if supported(set) { Ok(()) } else { Err(Error::new(ErrorKind::InvalidInput)) }
    }

    /// Installs the handler, if it is not yet, and has it take the events
    /// of `set` from now on.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a signal no console event stands for, and the
    /// system's error if it refuses the handler. Nothing changes on an
    /// error.
    pub(crate) fn block(set: SignalSet) -> Result<(), Error> {
        if !set.is_subset(CONSOLE) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let installed = INSTALLED.get_or_init(|| {
            // SAFETY: `handler` matches `PHANDLER_ROUTINE` and lives for
            // the whole process; it is never removed.
            let added = unsafe { SetConsoleCtrlHandler(Some(handler), TRUE) };
            crate::sys::windows::check(added).map_err(Error::from_win32)
        });
        (*installed)?;
        let mut state = state();
        state.blocked = state.blocked | set;
        Ok(())
    }

    /// Whether the handler takes the events of every signal of `set`.
    /// Process-wide: Windows has no per-thread mask.
    pub(crate) fn blocked(set: SignalSet) -> bool {
        set.is_subset(state().blocked)
    }

    /// Takes a pending signal of `set`, if there is one.
    pub(crate) fn take_pending(set: SignalSet) -> Option<AnySignal> {
        super::take(&mut state().pending, set)
    }

    /// Has the handler act on the ending events of `set`, for a wait in
    /// flight under `CONSOLE_END_NOTIFY_ONLY`; undone by `disarm`.
    pub(crate) fn arm(set: SignalSet) {
        let mut state = state();
        if set.contains(AnySignal::Standard(Signal::Hangup)) {
            state.armed_hangup = state.armed_hangup.saturating_add(1);
        }
        if set.contains(AnySignal::Standard(Signal::Terminate)) {
            state.armed_terminate = state.armed_terminate.saturating_add(1);
        }
    }

    /// Undoes one `arm(set)`.
    pub(crate) fn disarm(set: SignalSet) {
        let mut state = state();
        if set.contains(AnySignal::Standard(Signal::Hangup)) {
            state.armed_hangup = state.armed_hangup.saturating_sub(1);
        }
        if set.contains(AnySignal::Standard(Signal::Terminate)) {
            state.armed_terminate = state.armed_terminate.saturating_sub(1);
        }
    }

    /// Has the handler wake `port`, until `unlisten`.
    ///
    /// # Errors
    ///
    /// `Busy` if the list cannot grow.
    pub(crate) fn listen(port: BorrowedHandle<'_>) -> Result<(), Error> {
        let mut state = state();
        // One entry per engine with a wait in flight, not per operation.
        state.ports.try_reserve(1).map_err(|_| Error::new(ErrorKind::Busy))?;
        state.ports.push(port.as_raw_handle().addr());
        Ok(())
    }

    /// Stops waking `port`. Called before the port closes.
    pub(crate) fn unlisten(port: BorrowedHandle<'_>) {
        let address = port.as_raw_handle().addr();
        state().ports.retain(|&listed| listed != address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_map_to_their_signals() {
        assert_eq!(signal_of(CTRL_C), Some(Signal::Interrupt));
        assert_eq!(signal_of(CTRL_BREAK), Some(Signal::Quit));
        assert_eq!(signal_of(CTRL_CLOSE), Some(Signal::Hangup));
        assert_eq!(signal_of(CTRL_LOGOFF), Some(Signal::Terminate));
        assert_eq!(signal_of(CTRL_SHUTDOWN), Some(Signal::Terminate));
        // Controls: the unused numbers between them, and one past.
        assert_eq!(signal_of(3), None);
        assert_eq!(signal_of(4), None);
        assert_eq!(signal_of(7), None);
    }

    #[test]
    fn only_console_sets_are_supported() {
        assert!(supported(SignalSet::of(Signal::Interrupt)));
        assert!(supported(CONSOLE));
        assert!(!supported(SignalSet::EMPTY), "control: empty");
        assert!(!supported(SignalSet::of(Signal::Interrupt).with(Signal::User1)), "control");
        let realtime = crate::op::RealtimeSignal::new(0).expect("offset");
        assert!(!supported(SignalSet::of(Signal::Quit).with_realtime(realtime)), "control");
    }

    #[test]
    fn only_ending_signals_need_the_opt_in() {
        assert!(needs_opt_in(SignalSet::of(Signal::Hangup)));
        assert!(needs_opt_in(SignalSet::of(Signal::Interrupt).with(Signal::Terminate)));
        assert!(!needs_opt_in(SignalSet::of(Signal::Interrupt).with(Signal::Quit)), "control");
        assert!(!needs_opt_in(SignalSet::EMPTY), "control: empty");
    }

    #[test]
    fn take_removes_one_pending_signal_of_the_set() {
        let mut pending = SignalSet::of(Signal::Interrupt).with(Signal::Quit);
        let set = SignalSet::of(Signal::Quit).with(Signal::Hangup);
        assert_eq!(take(&mut pending, set), Some(Signal::Quit.into()));
        assert_eq!(pending, SignalSet::of(Signal::Interrupt), "the other stays pending");
        // Controls: nothing of the set is pending any more.
        assert_eq!(take(&mut pending, set), None);
        assert_eq!(pending, SignalSet::of(Signal::Interrupt), "a miss changes nothing");
    }
}

#[cfg(kani)]
mod proofs {
    use super::{needs_opt_in, take};
    use crate::op::{AnySignal, RealtimeSignal, Signal, SignalSet};

    fn any_standard() -> Signal {
        let index: usize = kani::any();
        kani::assume(index < Signal::COUNT);
        Signal::from_index(index).unwrap_or(Signal::Hangup)
    }

    /// A set of up to two signals of any kind.
    fn any_set() -> SignalSet {
        let mut set = SignalSet::EMPTY;
        for _ in 0..2 {
            if kani::any() {
                set = set.with(any_standard());
            } else if kani::any() {
                let offset: u8 = kani::any();
                kani::assume(offset < RealtimeSignal::LIMIT);
                set = RealtimeSignal::new(offset).map_or(set, |signal| set.with_realtime(signal));
            }
        }
        set
    }

    /// The predicate at submit, against its specification written out: a
    /// set needs the opt-in exactly when it holds `Hangup` or `Terminate`,
    /// whatever else it holds.
    #[kani::proof]
    fn the_opt_in_is_needed_exactly_for_ending_signals() {
        let set = any_set();
        let ending = set.contains(AnySignal::Standard(Signal::Hangup))
            || set.contains(AnySignal::Standard(Signal::Terminate));
        assert_eq!(needs_opt_in(set), ending);
    }

    /// A take returns a signal of both sets and removes only it; a miss
    /// changes nothing.
    #[kani::proof]
    #[kani::unwind(90)]
    fn take_removes_exactly_what_it_returns() {
        let set = any_set();
        let before = any_set();
        let mut pending = before;
        match take(&mut pending, set) {
            Some(signal) => {
                assert!(set.contains(signal) && before.contains(signal));
                assert_eq!(pending, before.difference(SignalSet::EMPTY.with_any(signal)));
            }
            None => {
                assert!(!set.intersects(before));
                assert_eq!(pending, before);
            }
        }
    }
}
