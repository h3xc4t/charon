//! Windows console control events as signals, for `SignalWait`: Ctrl-C is
//! [`Signal::Interrupt`], Ctrl-Break [`Signal::Quit`], closing the console
//! [`Signal::Hangup`], and logging off or shutting down
//! [`Signal::Terminate`].
//!
//! Windows calls a process's console control handlers on a thread of its
//! own. Charon installs one handler for the process
//! (`SetConsoleCtrlHandler`), the first time
//! [`ProcessControlBlock::block_signals`](crate::process::ProcessControlBlock::block_signals)
//! asks for it. The state it shares with the engines is a [`Block`] inside
//! the user's control block; the handler, which Windows calls with no
//! context, reaches it through one `static` pointer set from that
//! `&'static` block (the exception AGENTS.md §11 allows). The handler only
//! records the signal as pending and posts a wakeup to the completion port
//! of every engine with a signal wait in flight; the engine's own thread
//! then takes the signal and writes the wait's record (`sys::iocp`). The
//! handler never touches a wait's memory.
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
//! The mapping, the predicates and the [`Block`] are plain code, tested and
//! proven on every target, and the `Block`'s wakeup race is model-checked
//! with `loom` (`--cfg loom`); the handler itself is Windows-only,
//! type-checked for Windows and not executed by the test suite, which runs
//! on Linux.
#![cfg_attr(windows, allow(unsafe_code, reason = "the console handler and its port wakeups"))]
#![cfg_attr(
    kani,
    expect(dead_code, reason = "the proofs use only the predicates, the conversions and `take`")
)]

#[cfg(windows)]
use std::sync::OnceLock;
use std::sync::PoisonError;

use bitflags::bitflags;

use crate::error::{Error, ErrorKind};
use crate::op::{AnySignal, Signal, SignalSet};
use crate::quirks::Quirks;
use crate::sync::{AtomicU32, AtomicUsize, Ordering, RwLock};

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

/// Checks that a buffer can wait for `set` here.
///
/// # Errors
///
/// `InvalidInput` for an empty set or a signal no console event stands
/// for.
#[cfg(windows)]
pub(crate) const fn check(set: SignalSet) -> Result<(), Error> {
    if supported(set) { Ok(()) } else { Err(Error::new(ErrorKind::InvalidInput)) }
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

/// What the console handler and the engines share: the part of the
/// process's state that is the console's, held in the user's
/// [`ProcessControlBlock`](crate::process::ProcessControlBlock).
///
/// Lock-free where it can be (AGENTS.md §11): the blocked and pending sets
/// are one atomic word each and the armed waits two counters. The port
/// list is behind a read-mostly lock: the handler reads it to post, and an
/// engine writes it only when its first wait starts or its last one ends.
/// The lock is what keeps the handler from posting to a port its engine
/// has closed, and, with the pending word, what keeps a signal from being
/// missed: an engine lists its port and then takes a pending signal; the
/// handler marks the signal pending and then reads the list. Whichever
/// takes the lock second sees the other's work (`loom` model
/// `a_wait_never_misses_a_signal`).
#[derive(Debug)]
pub(crate) struct Block {
    /// The signals whose events the handler takes (`Events` bits): those
    /// blocked through this block. Only grows.
    blocked: AtomicU32,
    /// Signals that came and no wait has taken yet (`Events` bits). One bit
    /// per signal, never a count: the handler could count Ctrl-C presses,
    /// but standard signals do not queue on Unix, and a wait means the same
    /// everywhere (ruled by the user: the lowest common denominator).
    pending: AtomicU32,
    /// Waits in flight for `Hangup` and for `Terminate`, by drivers that
    /// took `CONSOLE_END_NOTIFY_ONLY`. While none is, the handler leaves
    /// their events to the default.
    armed_hangup: AtomicUsize,
    armed_terminate: AtomicUsize,
    /// Completion ports to wake, one per engine with a signal wait in
    /// flight, as addresses (a handle is an opaque value). Grows to the
    /// number of engines at most, which is known only at run time.
    ports: RwLock<Vec<usize>>,
    /// The result of installing the handler for this block, once.
    #[cfg(windows)]
    installed: OnceLock<Result<(), Error>>,
}

/// A new, empty [`Block`]; `const` except under `loom`, whose types are not.
macro_rules! empty_block {
    () => {
        Block {
            blocked: AtomicU32::new(0),
            pending: AtomicU32::new(0),
            armed_hangup: AtomicUsize::new(0),
            armed_terminate: AtomicUsize::new(0),
            ports: RwLock::new(Vec::new()),
            #[cfg(windows)]
            installed: OnceLock::new(),
        }
    };
}

impl Block {
    /// An empty block: nothing blocked, pending, armed or listening.
    #[cfg(not(loom))]
    pub(crate) const fn new() -> Self {
        empty_block!()
    }

    /// An empty block (`loom`'s types have no `const` constructor).
    #[cfg(loom)]
    pub(crate) fn new() -> Self {
        empty_block!()
    }

    /// Has the handler take the events of `set` from now on. `Release`,
    /// the partner of the `Acquire` in [`Self::blocked`] and
    /// [`Self::wanted`]: the handler's installation, before this call,
    /// happens before a thread that sees the signals blocked.
    pub(crate) fn block(&self, set: SignalSet) {
        self.blocked.fetch_or(events_of(set).bits(), Ordering::Release);
    }

    /// Whether the handler takes the events of every signal of `set`.
    pub(crate) fn blocked(&self, set: SignalSet) -> bool {
        set.is_subset(set_of(Events::from_bits_truncate(self.blocked.load(Ordering::Acquire))))
    }

    /// The outcome of installing the handler for this block, computed by
    /// `install` the first time.
    #[cfg(windows)]
    pub(crate) fn installed(
        &self,
        install: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        *self.installed.get_or_init(install)
    }

    /// Whether the handler should act on `signal`. `Acquire`: the partner
    /// of the `Release` in [`Self::block`] and [`Self::arm`].
    pub(crate) fn wanted(&self, signal: Signal) -> bool {
        match signal {
            Signal::Hangup => self.armed_hangup.load(Ordering::Acquire) > 0,
            Signal::Terminate => self.armed_terminate.load(Ordering::Acquire) > 0,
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
            | Signal::CpuLimit => self.blocked(SignalSet::of(signal)),
        }
    }

    /// The handler's part: if `signal` is wanted, marks it pending and
    /// calls `post` with every listed port, under the read lock, so no
    /// port is closed meanwhile. Returns whether it acted.
    ///
    /// `AcqRel` on the pending word, the partner of [`Self::take`]'s; the
    /// lock orders the rest (see [`Block`]).
    pub(crate) fn deliver(&self, signal: Signal, mut post: impl FnMut(usize)) -> bool {
        if !self.wanted(signal) {
            return false;
        }
        self.pending.fetch_or(events_of(SignalSet::of(signal)).bits(), Ordering::AcqRel);
        let ports = self.ports.read().unwrap_or_else(PoisonError::into_inner);
        for &port in ports.iter() {
            post(port);
        }
        true
    }

    /// Takes a pending signal of `set`, the first in `SignalSet::iter`
    /// order, if there is one: [`take`] applied atomically to the pending
    /// word. `AcqRel`, the partner of [`Self::deliver`]'s.
    pub(crate) fn take(&self, set: SignalSet) -> Option<AnySignal> {
        let before = self
            .pending
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                let mut pending = set_of(Events::from_bits_truncate(bits));
                take(&mut pending, set).map(|_| events_of(pending).bits())
            })
            .ok()?;
        take(&mut set_of(Events::from_bits_truncate(before)), set)
    }

    /// Has the handler act on the ending events of `set`, for a wait in
    /// flight under `CONSOLE_END_NOTIFY_ONLY`; undone by `disarm`.
    /// `Release`, the partner of the `Acquire` in [`Self::wanted`].
    pub(crate) fn arm(&self, set: SignalSet) {
        for counter in self.counters(set) {
            counter.fetch_add(1, Ordering::Release);
        }
    }

    /// Undoes one `arm(set)`; a count already zero stays zero.
    pub(crate) fn disarm(&self, set: SignalSet) {
        for counter in self.counters(set) {
            // Fails only at zero, which `arm` before it rules out.
            counter
                .fetch_update(Ordering::Release, Ordering::Relaxed, |count| count.checked_sub(1))
                .ok();
        }
    }

    /// The armed-wait counters of the ending signals in `set`.
    fn counters(&self, set: SignalSet) -> impl Iterator<Item = &AtomicUsize> {
        let hangup =
            set.contains(AnySignal::Standard(Signal::Hangup)).then_some(&self.armed_hangup);
        let terminate =
            set.contains(AnySignal::Standard(Signal::Terminate)).then_some(&self.armed_terminate);
        hangup.into_iter().chain(terminate)
    }

    /// Has the handler wake `port`, until `unlisten`.
    ///
    /// # Errors
    ///
    /// `Busy` if the list cannot grow.
    pub(crate) fn listen(&self, port: usize) -> Result<(), Error> {
        let mut ports = self.ports.write().unwrap_or_else(PoisonError::into_inner);
        // One entry per engine with a wait in flight, not per operation.
        ports.try_reserve(1).map_err(|_| Error::new(ErrorKind::Busy))?;
        ports.push(port);
        Ok(())
    }

    /// Stops waking `port`. Called before the port closes: once it
    /// returns, the handler cannot be posting to it.
    pub(crate) fn unlisten(&self, port: usize) {
        self.ports.write().unwrap_or_else(PoisonError::into_inner).retain(|&listed| listed != port);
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
pub(crate) use process::{block, port};

/// The handler and its one pointer to the user's block.
#[cfg(windows)]
mod process {
    use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

    use portable_atomic::{AtomicPtr, Ordering};
    use windows_sys::Win32::Foundation::{FALSE, TRUE};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::IO::PostQueuedCompletionStatus;
    use windows_sys::Win32::System::Threading::{INFINITE, Sleep};
    use windows_sys::core::BOOL;

    use super::{Block, CONSOLE, CTRL_LOGOFF, ENDING, signal_of};
    use crate::error::{Error, ErrorKind};
    use crate::op::{AnySignal, SignalSet};
    use crate::sys::iocp::SIGNAL_KEY;

    /// The block the handler serves. Windows calls the handler with the
    /// event alone (`PHANDLER_ROUTINE` has no context argument) and cannot
    /// unregister it while one of its threads may be running it, so the
    /// handler reaches the user's block through this pointer: null until
    /// the first [`block`], then a `&'static Block` for the rest of the
    /// process. The one `static` holding state in the library (AGENTS.md
    /// §11).
    static HANDLED: AtomicPtr<Block> = AtomicPtr::new(core::ptr::null_mut());

    /// A port's value, as the block lists it.
    pub(crate) fn port(port: BorrowedHandle<'_>) -> usize {
        port.as_raw_handle().addr()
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
        // `Acquire`: the partner of the `Release` in `block`, so the block
        // it points to is seen whole.
        let block = HANDLED.load(Ordering::Acquire);
        // SAFETY: null, or set once from a `&'static Block` and never
        // changed (`block`).
        let Some(block) = (unsafe { block.as_ref() }) else {
            return FALSE;
        };
        let delivered = block.deliver(signal, |port| {
            let port = core::ptr::without_provenance_mut(port);
            // SAFETY: the port is open: `deliver` holds the list's read
            // lock, and its driver removes it under the write lock before
            // it closes. The packet carries no OVERLAPPED.
            let posted =
                unsafe { PostQueuedCompletionStatus(port, 0, SIGNAL_KEY, core::ptr::null()) };
            // A failed post means the port itself is broken, and its
            // engine's own wait reports that.
            crate::sys::windows::check(posted).ok();
        });
        if !delivered {
            return FALSE;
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

    /// Has the handler serve `block`, installing it the first time, and
    /// take the events of `set` from now on.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a signal no console event stands for, or if the
    /// handler already serves another block (every engine of the process
    /// must share one); the system's error if it refuses the handler.
    /// Nothing is blocked on an error.
    pub(crate) fn block(block: &'static Block, set: SignalSet) -> Result<(), Error> {
        if !set.is_subset(CONSOLE) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let ours = core::ptr::from_ref(block).cast_mut();
        // `Release`: the partner of the handler's `Acquire`.
        let claimed = HANDLED.compare_exchange(
            core::ptr::null_mut(),
            ours,
            Ordering::Release,
            Ordering::Acquire,
        );
        if claimed.is_err_and(|current| current != ours) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        block.installed(|| {
            // SAFETY: `handler` matches `PHANDLER_ROUTINE` and lives for
            // the whole process; it is never removed.
            let added = unsafe { SetConsoleCtrlHandler(Some(handler), TRUE) };
            crate::sys::windows::check(added).map_err(Error::from_win32)
        })?;
        block.block(set);
        Ok(())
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
    fn the_blocked_set_only_grows() {
        let block = Block::new();
        assert!(!block.blocked(SignalSet::of(Signal::Quit)));
        block.block(SignalSet::of(Signal::Quit));
        block.block(SignalSet::of(Signal::Interrupt));
        assert!(block.blocked(SignalSet::of(Signal::Quit).with(Signal::Interrupt)));
        block.block(SignalSet::EMPTY);
        assert!(block.blocked(SignalSet::of(Signal::Quit)), "control: still blocked");
        assert!(!block.blocked(SignalSet::of(Signal::Hangup)), "control: never blocked");
    }

    #[test]
    fn the_blocked_set_keeps_every_thread_s_block() {
        let block = Block::new();
        std::thread::scope(|scope| {
            for signal in [Signal::Interrupt, Signal::Quit, Signal::Hangup, Signal::Terminate] {
                let block = &block;
                scope.spawn(move || block.block(SignalSet::of(signal)));
            }
        });
        assert!(block.blocked(CONSOLE));
    }

    #[test]
    fn a_delivered_signal_wakes_every_port_and_is_taken_once() {
        let block = Block::new();
        block.block(SignalSet::of(Signal::Interrupt));
        block.listen(10).expect("listen");
        block.listen(20).expect("listen");
        let mut posted = heapless::Vec::<_, 2>::new();
        assert!(block.deliver(Signal::Interrupt, |port| posted.push(port).expect("two ports")));
        assert_eq!(posted, [10, 20]);
        let set = SignalSet::of(Signal::Interrupt).with(Signal::Quit);
        assert_eq!(block.take(set), Some(Signal::Interrupt.into()));
        assert_eq!(block.take(set), None, "control: taken once");
    }

    #[test]
    fn an_unwanted_signal_is_left_to_the_default() {
        let block = Block::new();
        block.listen(10).expect("listen");
        let mut posted = 0_u32;
        assert!(!block.deliver(Signal::Quit, |_| posted = posted.wrapping_add(1)), "not blocked");
        assert!(!block.deliver(Signal::Hangup, |_| posted = posted.wrapping_add(1)), "not armed");
        assert_eq!(posted, 0);
        assert_eq!(block.take(CONSOLE), None);
    }

    #[test]
    fn arming_counts_waits() {
        let block = Block::new();
        let both = SignalSet::of(Signal::Hangup).with(Signal::Terminate);
        block.arm(both);
        block.arm(SignalSet::of(Signal::Hangup));
        block.disarm(both);
        assert!(block.wanted(Signal::Hangup), "one wait still arms it");
        assert!(!block.wanted(Signal::Terminate));
        block.disarm(SignalSet::of(Signal::Hangup));
        block.disarm(SignalSet::of(Signal::Hangup));
        assert!(!block.wanted(Signal::Hangup), "control: a count at zero stays there");
        block.arm(SignalSet::of(Signal::Hangup));
        assert!(block.wanted(Signal::Hangup));
    }

    #[test]
    fn an_unlistened_port_is_not_posted_to() {
        let block = Block::new();
        block.block(SignalSet::of(Signal::Quit));
        block.listen(10).expect("listen");
        block.listen(20).expect("listen");
        block.unlisten(10);
        let mut posted = heapless::Vec::<_, 1>::new();
        assert!(block.deliver(Signal::Quit, |port| posted.push(port).expect("one port")));
        assert_eq!(posted, [20]);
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

/// The wakeup race between the handler and an engine, under every
/// interleaving: `cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']"
/// test --release --lib console::model`.
#[cfg(all(test, loom))]
mod model {
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, Ordering};

    use super::Block;
    use crate::op::{Signal, SignalSet};

    /// An engine that lists its port and then takes a pending signal,
    /// against a handler that delivers one: the engine takes it, or the
    /// handler posts to its port, so the engine is woken to take it.
    #[test]
    fn a_wait_never_misses_a_signal() {
        loom::model(|| {
            let block = Arc::new(Block::new());
            block.block(SignalSet::of(Signal::Interrupt));
            let posted = Arc::new(AtomicBool::new(false));
            let handler = {
                let (block, posted) = (Arc::clone(&block), Arc::clone(&posted));
                loom::thread::spawn(move || {
                    block.deliver(Signal::Interrupt, |_| posted.store(true, Ordering::SeqCst));
                })
            };
            block.listen(1).expect("listen");
            let took = block.take(SignalSet::of(Signal::Interrupt)).is_some();
            handler.join().expect("handler");
            assert!(took || posted.load(Ordering::SeqCst));
        });
    }

    /// Once `unlisten` returns, the handler does not post to the port: its
    /// engine may close it.
    #[test]
    fn no_post_after_unlisten() {
        loom::model(|| {
            let block = Arc::new(Block::new());
            block.block(SignalSet::of(Signal::Quit));
            block.listen(1).expect("listen");
            let closed = Arc::new(AtomicBool::new(false));
            let handler = {
                let (block, closed) = (Arc::clone(&block), Arc::clone(&closed));
                loom::thread::spawn(move || {
                    block.deliver(Signal::Quit, |_| assert!(!closed.load(Ordering::SeqCst)));
                })
            };
            block.unlisten(1);
            closed.store(true, Ordering::SeqCst);
            handler.join().expect("handler");
        });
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
