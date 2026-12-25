//! The functions that take signals sent to this process.

use charon::op::{AnySignal, RealtimeSignal, Signal, SignalInfo, SignalSet};

use super::{
    charon_completion, charon_engine, charon_error, child_signal, guarded, invalid, submit,
};
use crate::host::{self, HostError, Operation, Output, ProcessOperation};

/// The first real-time signal of the system. Add 0 to 63 for the others. Only for
/// charon_block_signals() and charon_wait_signal().
pub const CHARON_SIGNAL_REAL_TIME: u32 = 100;

/// A signal that came. All but `signal` is 0 without `known`.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_signal {
    /// One of CHARON_SIGNAL_*, or CHARON_SIGNAL_REAL_TIME and more.
    pub signal: u32,
    /// 1 if the system told how the signal was sent, else 0. macOS and Windows never do.
    pub known: u32,
    /// How it was sent, as the system's own `si_code`.
    pub code: i32,
    /// The process that sent it, or 0 if `code` names none.
    pub sender: u32,
    /// The user of that process.
    pub sender_user: u32,
    /// The value sent with it, as an `int`.
    pub value: i32,
    /// The same value, as a pointer.
    pub pointer: u64,
}

/// The number of a signal in the C API.
pub(crate) fn signal_number(signal: AnySignal) -> u32 {
    match signal {
        AnySignal::Realtime(signal) => {
            CHARON_SIGNAL_REAL_TIME.saturating_add(signal.offset().into())
        }
        AnySignal::Standard(signal) => standard_number(signal),
    }
}

const fn standard_number(signal: Signal) -> u32 {
    match signal {
        Signal::Hangup => super::CHARON_SIGNAL_HANGUP,
        Signal::Interrupt => super::CHARON_SIGNAL_INTERRUPT,
        Signal::Quit => super::CHARON_SIGNAL_QUIT,
        Signal::Terminate => super::CHARON_SIGNAL_TERMINATE,
        Signal::User1 => super::CHARON_SIGNAL_USER1,
        Signal::User2 => super::CHARON_SIGNAL_USER2,
        Signal::Pipe => super::CHARON_SIGNAL_PIPE,
        Signal::Alarm => super::CHARON_SIGNAL_ALARM,
        Signal::VirtualAlarm => super::CHARON_SIGNAL_VIRTUAL_ALARM,
        Signal::Profile => super::CHARON_SIGNAL_PROFILE,
        Signal::Child => super::CHARON_SIGNAL_CHILD,
        Signal::Continue => super::CHARON_SIGNAL_CONTINUE,
        Signal::TerminalStop => super::CHARON_SIGNAL_TERMINAL_STOP,
        Signal::TerminalInput => super::CHARON_SIGNAL_TERMINAL_INPUT,
        Signal::TerminalOutput => super::CHARON_SIGNAL_TERMINAL_OUTPUT,
        Signal::WindowChange => super::CHARON_SIGNAL_WINDOW_CHANGE,
        Signal::Urgent => super::CHARON_SIGNAL_URGENT,
        Signal::Io => super::CHARON_SIGNAL_IO,
        Signal::CpuLimit => super::CHARON_SIGNAL_CPU_LIMIT,
    }
}

fn standard(number: u32) -> Option<Signal> {
    child_signal(number).ok().flatten()
}

fn any(number: u32) -> Option<AnySignal> {
    let Some(offset) = number.checked_sub(CHARON_SIGNAL_REAL_TIME) else {
        return standard(number).map(AnySignal::Standard);
    };
    RealtimeSignal::new(offset.try_into().ok()?).map(AnySignal::Realtime)
}

/// The set of these numbers of the C API. Nothing can wait for CHARON_SIGNAL_KILL.
///
/// # Errors
///
/// `InvalidInput` for no signal or an unknown one.
pub fn signal_set(numbers: &[u32]) -> Result<SignalSet, HostError> {
    if numbers.is_empty() {
        return Err(invalid());
    }
    numbers.iter().try_fold(SignalSet::EMPTY, |set, &number| {
        any(number).map(|signal| set.with_any(signal)).ok_or_else(invalid)
    })
}

impl From<&SignalInfo> for charon_signal {
    fn from(info: &SignalInfo) -> Self {
        let signal = signal_number(info.signal);
        let Some(origin) = info.origin else {
            return Self {
                signal,
                known: 0,
                code: 0,
                sender: 0,
                sender_user: 0,
                value: 0,
                pointer: 0,
            };
        };
        Self {
            signal,
            known: 1,
            code: origin.code,
            sender: origin.sender_pid,
            sender_user: origin.sender_uid,
            value: origin.value.int,
            pointer: origin.value.ptr,
        }
    }
}

/// # Safety
///
/// `signals` is null or readable for `count` numbers during the call.
unsafe fn set(signals: *const u32, count: usize) -> Result<SignalSet, HostError> {
    if signals.is_null() || !signals.is_aligned() || count > 128 {
        return Err(invalid());
    }
    // SAFETY: aligned, not null, short, and readable as the caller promises.
    signal_set(unsafe { core::slice::from_raw_parts(signals, count) })
}

/// Keep `count` signals for charon_wait_signal(), so that they no longer do what they usually do.
/// CHARON_SIGNAL_KILL is refused.
///
/// On Unix this blocks them on this thread and on those that it starts later. A signal still ends
/// the process if any other thread does not block it. So call this first in main(), before any
/// thread or engine starts. Child processes do not inherit it.
///
/// On Windows console events stand for signals, for the whole process and until it ends:
/// CHARON_SIGNAL_INTERRUPT for Ctrl-C, CHARON_SIGNAL_QUIT for Ctrl-Break, CHARON_SIGNAL_HANGUP for
/// the end of the console, and CHARON_SIGNAL_TERMINATE for a log-off or shutdown. The last two are
/// only told: Windows ends the process anyway.
///
/// illumos, Solaris and Redox give CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// `signals` is null or readable for `count` numbers during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_block_signals(signals: *const u32, count: usize) -> charon_error {
    // SAFETY: as the caller promises.
    guarded(|| host::block_signals(unsafe { set(signals, count) }?))
}

/// Start to wait for one of `count` signals, and take it. charon_completion_signal() tells which.
/// charon_block_signals() must have named them before the engine started, or this gives
/// CHARON_ERROR_INVALID_INPUT.
///
/// One wait takes one signal. A signal that came earlier is still there, but one that came several
/// times counts once, except for a real-time signal. A canceled wait takes none.
///
/// macOS needs CHARON_QUIRK_SIGNAL_WAIT_MAY_BLOCK. On Windows CHARON_SIGNAL_INTERRUPT needs
/// CHARON_QUIRK_CONSOLE_INTERRUPT_MAY_NEVER_COME, and CHARON_SIGNAL_HANGUP and
/// CHARON_SIGNAL_TERMINATE need CHARON_QUIRK_CONSOLE_END_NOTIFY_ONLY.
///
/// # Safety
///
/// As for charon_read(). `signals` is null or readable for `count` numbers during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_wait_signal(
    engine: *const charon_engine,
    signals: *const u32,
    count: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let signals = unsafe { set(signals, count) }?;
        Ok(Operation::Process(ProcessOperation::signal(signals)?))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write the signal that charon_wait_signal() took to `*signal`. A completion without one is
/// CHARON_ERROR_INVALID_INPUT.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `signal` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_signal(
    completion: *const charon_completion,
    signal: *mut charon_signal,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let completion = unsafe { completion.as_ref() }.ok_or_else(invalid)?;
        // SAFETY: null, or memory that `charon_wait` made and nothing released.
        let Some(Output::Signal(info)) = unsafe { completion.buffer.as_ref() }.map(|b| &b.0) else {
            return Err(invalid());
        };
        if signal.is_null() || !signal.is_aligned() {
            return Err(invalid());
        }
        // SAFETY: not null, aligned, and writable as the caller promises.
        unsafe { signal.write(info.into()) };
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::super::{CHARON_SIGNAL_CPU_LIMIT, CHARON_SIGNAL_HANGUP};
    use super::*;

    #[test]
    fn numbers_and_signals_match_both_ways() {
        let last = CHARON_SIGNAL_REAL_TIME + u32::from(RealtimeSignal::LIMIT);
        for number in
            (CHARON_SIGNAL_HANGUP..=CHARON_SIGNAL_CPU_LIMIT).chain(CHARON_SIGNAL_REAL_TIME..last)
        {
            assert_eq!(any(number).map(signal_number), Some(number));
        }
        for number in
            [0, 1, CHARON_SIGNAL_CPU_LIMIT + 1, CHARON_SIGNAL_REAL_TIME - 1, last, u32::MAX]
        {
            assert_eq!(any(number), None, "{number}");
        }
        signal_set(&[]).expect_err("no signal");
        signal_set(&[3, 1]).expect_err("nothing can wait for a kill");
    }
}
