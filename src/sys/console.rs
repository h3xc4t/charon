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
//! a wait takes it. Ctrl-C can be disabled for the process in ways charon
//! cannot see, so a wait for it may never end; it needs
//! [`Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME`](crate::quirks::Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME)
//! (Q4). Closing and shutting down end the process whatever a handler
//! does, and log-off reaches only services, which outlive it; their
//! signals are only notified, behind
//! [`Quirks::CONSOLE_END_NOTIFY_ONLY`](crate::quirks::Quirks::CONSOLE_END_NOTIFY_ONLY)
//! (Q3, `docs/quirks.md`).
//!
//! The mapping, the predicates, the pending set and the process-wide
//! blocked set are plain code, tested and proven on every target; the
//! handler and its state are Windows-only, type-checked for Windows and
//! not executed by the test suite, which runs on Linux.
#![cfg_attr(windows, allow(unsafe_code, reason = "the console handler and its port wakeups"))]
#![cfg_attr(
    kani,
    expect(dead_code, reason = "the proofs use only the predicates, the conversions and `take`")
)]

use core::sync::atomic::{AtomicU32, Ordering};

use bitflags::bitflags;

use crate::op::{AnySignal, Signal, SignalSet};
use crate::quirks::Quirks;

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

/// The signal whose event the process can have disabled unseen: waiting
/// for it needs `Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME` (Q4).
/// Ctrl-Break is always delivered (Microsoft's `SetConsoleCtrlHandler`
/// documentation), so `Quit` is not here.
pub(crate) const UNSEEN: SignalSet = SignalSet::of(Signal::Interrupt);

/// Whether a wait for `set` can be served here: it is not empty and has
/// only signals a console event stands for.
pub(crate) const fn supported(set: SignalSet) -> bool {
    !set.is_empty() && set.is_subset(CONSOLE)
}

/// Whether `set` has a signal whose event ends the process anyway: a wait
/// for it arms the handler for those events.
pub(crate) const fn ending(set: SignalSet) -> bool {
    set.intersects(ENDING)
}

/// The opt-ins a wait for `set` needs, all of them: a set is accepted or
/// refused as a whole, never served with a signal dropped.
pub(crate) const fn required(set: SignalSet) -> Quirks {
    let end = if ending(set) { Quirks::CONSOLE_END_NOTIFY_ONLY } else { Quirks::empty() };
    let unseen = if set.intersects(UNSEEN) {
        Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME
    } else {
        Quirks::empty()
    };
    end.union(unseen)
}

bitflags! {
    /// The console signals as bits of one word, for [`Shared`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub(crate) struct Events: u32 {
        /// Ctrl-C, `Interrupt`.
        const INTERRUPT = 1 << 0;
        /// Ctrl-Break, `Quit`.
        const QUIT = 1 << 1;
        /// Console closed, `Hangup`.
        const HANGUP = 1 << 2;
        /// Log-off or shutdown, `Terminate`.
        const TERMINATE = 1 << 3;
    }
}

/// `event` if `set` has `signal`, else nothing.
const fn event_if(set: SignalSet, signal: Signal, event: Events) -> Events {
    if set.contains(AnySignal::Standard(signal)) { event } else { Events::empty() }
}

/// `signal` alone if `events` has `event`, else nothing.
const fn signal_if(events: Events, event: Events, signal: Signal) -> SignalSet {
    if events.contains(event) { SignalSet::of(signal) } else { SignalSet::EMPTY }
}

/// The console signals of `set` as bits; the others are dropped.
pub(crate) const fn events_of(set: SignalSet) -> Events {
    event_if(set, Signal::Interrupt, Events::INTERRUPT)
        .union(event_if(set, Signal::Quit, Events::QUIT))
        .union(event_if(set, Signal::Hangup, Events::HANGUP))
        .union(event_if(set, Signal::Terminate, Events::TERMINATE))
}

/// The signals `events` stand for.
pub(crate) const fn set_of(events: Events) -> SignalSet {
    let set = signal_if(events, Events::INTERRUPT, Signal::Interrupt);
    let set = set.union(signal_if(events, Events::QUIT, Signal::Quit));
    let set = set.union(signal_if(events, Events::HANGUP, Signal::Hangup));
    set.union(signal_if(events, Events::TERMINATE, Signal::Terminate))
}

/// A set of console signals that only grows, shared by every thread of the
/// process without a lock: a `static` holds the state that is the
/// process's, not an engine's (ruled by the user).
///
/// One atomic word, only ever `fetch_or`ed and loaded: no value is
/// computed from it and written back, and nothing else must change with
/// it, so no interleaving can lose or reorder an update and there is
/// nothing for `loom` to explore (AGENTS §11). What it publishes besides
/// itself is named at each access.
#[derive(Debug)]
pub(crate) struct Shared(AtomicU32);

impl Shared {
    /// The empty set.
    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Adds the console signals of `set`. `Release`, the partner of the
    /// `Acquire` in [`Self::get`]: whatever the caller did before (for the
    /// blocked set, installing the handler) happens before a thread that
    /// sees the signals.
    pub(crate) fn insert(&self, set: SignalSet) {
        self.0.fetch_or(events_of(set).bits(), Ordering::Release);
    }

    /// The signals added so far. `Acquire`, the partner of the `Release`
    /// in [`Self::insert`].
    pub(crate) fn get(&self) -> SignalSet {
        set_of(Events::from_bits_truncate(self.0.load(Ordering::Acquire)))
    }
}

/// Takes the first signal of `set` (in `SignalSet::iter` order) that is
/// in `pending`, removing it. A signal is pending or not, never counted:
/// the handler could count Ctrl-C presses, but standard signals do not
/// queue on Unix, and a wait means the same everywhere (ruled by the user:
/// the lowest common denominator).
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

    use super::{CONSOLE, CTRL_LOGOFF, ENDING, Shared, signal_of, supported};
    use crate::error::{Error, ErrorKind};
    use crate::op::{AnySignal, Signal, SignalSet};
    use crate::sys::iocp::SIGNAL_KEY;

    /// The signals whose events the handler takes: those
    /// `block_on_this_thread` was asked for, in any thread. Only grows, so
    /// it needs no lock (`Shared`).
    static BLOCKED: Shared = Shared::new();

    /// What the handler and the engines share that changes both ways,
    /// behind one lock: the counts and the port list are updated together
    /// with what the handler does with them, and the handler is rare.
    #[derive(Debug)]
    struct State {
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
    fn wanted(state: &State, signal: Signal) -> bool {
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
            | Signal::CpuLimit => BLOCKED.get().contains(AnySignal::Standard(signal)),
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
        // After the install: a thread that sees `set` blocked sees the
        // handler installed (`Shared::insert`).
        BLOCKED.insert(set);
        Ok(())
    }

    /// Whether the handler takes the events of every signal of `set`.
    /// Process-wide: Windows has no per-thread mask.
    pub(crate) fn blocked(set: SignalSet) -> bool {
        set.is_subset(BLOCKED.get())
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
    fn each_opt_in_is_required_by_its_signals() {
        let (end, unseen) =
            (Quirks::CONSOLE_END_NOTIFY_ONLY, Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME);
        assert_eq!(required(SignalSet::of(Signal::Hangup)), end);
        assert_eq!(required(SignalSet::of(Signal::Quit).with(Signal::Terminate)), end);
        assert_eq!(required(SignalSet::of(Signal::Interrupt)), unseen);
        assert_eq!(required(SignalSet::of(Signal::Interrupt).with(Signal::Hangup)), end | unseen);
        assert_eq!(required(SignalSet::of(Signal::Quit)), Quirks::empty(), "control: Ctrl-Break");
        assert_eq!(required(SignalSet::EMPTY), Quirks::empty(), "control: empty");
        assert!(ending(SignalSet::of(Signal::Terminate)));
        assert!(!ending(SignalSet::of(Signal::Interrupt).with(Signal::Quit)), "control");
    }

    #[test]
    fn events_round_trip() {
        for signal in CONSOLE.iter() {
            let set = SignalSet::EMPTY.with_any(signal);
            assert_eq!(events_of(set).bits().count_ones(), 1);
            assert_eq!(set_of(events_of(set)), set);
        }
        assert_eq!(set_of(events_of(CONSOLE)), CONSOLE);
        assert_eq!(events_of(SignalSet::of(Signal::User1)), Events::empty(), "control: dropped");
    }

    #[test]
    fn the_shared_set_only_grows() {
        let shared = Shared::new();
        assert_eq!(shared.get(), SignalSet::EMPTY);
        shared.insert(SignalSet::of(Signal::Quit));
        shared.insert(SignalSet::of(Signal::Interrupt).with(Signal::User1));
        assert_eq!(shared.get(), SignalSet::of(Signal::Quit).with(Signal::Interrupt));
        shared.insert(SignalSet::EMPTY);
        assert_eq!(shared.get(), SignalSet::of(Signal::Quit).with(Signal::Interrupt), "control");
    }

    #[test]
    fn the_shared_set_keeps_every_thread_s_insert() {
        let shared = Shared::new();
        std::thread::scope(|scope| {
            for signal in [Signal::Interrupt, Signal::Quit, Signal::Hangup, Signal::Terminate] {
                let shared = &shared;
                scope.spawn(move || shared.insert(SignalSet::of(signal)));
            }
        });
        assert_eq!(shared.get(), CONSOLE);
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
    use super::{Events, ending, events_of, required, set_of, take};
    use crate::op::{AnySignal, RealtimeSignal, Signal, SignalSet};
    use crate::quirks::Quirks;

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

    fn has(set: SignalSet, signal: Signal) -> bool {
        set.contains(AnySignal::Standard(signal))
    }

    /// The predicate at submit, against its specification written out per
    /// flag: Q3's flag exactly when the set holds `Hangup` or `Terminate`,
    /// Q4's exactly when it holds `Interrupt`, and no other flag ever,
    /// whatever else the set holds.
    #[kani::proof]
    fn each_opt_in_is_required_exactly_for_its_signals() {
        let set = any_set();
        let quirks = required(set);
        let end = has(set, Signal::Hangup) || has(set, Signal::Terminate);
        assert_eq!(quirks.contains(Quirks::CONSOLE_END_NOTIFY_ONLY), end);
        assert_eq!(ending(set), end);
        let unseen = has(set, Signal::Interrupt);
        assert_eq!(quirks.contains(Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME), unseen);
        let others = Quirks::CONSOLE_END_NOTIFY_ONLY | Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME;
        assert!(others.contains(quirks));
    }

    /// The bits of the shared set stand for exactly the console signals:
    /// any word of known bits comes back unchanged, and a set keeps
    /// exactly its console signals.
    #[kani::proof]
    fn events_stand_for_exactly_the_console_signals() {
        let events = Events::from_bits_truncate(kani::any());
        assert_eq!(events_of(set_of(events)), events);
        let set = any_set();
        let kept = set_of(events_of(set));
        for signal in [Signal::Interrupt, Signal::Quit, Signal::Hangup, Signal::Terminate] {
            assert_eq!(has(kept, signal), has(set, signal));
        }
        assert!(kept.is_subset(set));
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
