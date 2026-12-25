//! The functions for child processes.

use core::ffi::c_char;

use charon::op::Signal;
use charon::process::WaitMode;

use super::{bytes, charon_engine, charon_error, guarded, host, invalid, submit};
use crate::host::{ChildId, FileId, HostError, Operation, ProcessOperation, command};

/// Give the child the variables of this process too.
pub const CHARON_SPAWN_INHERIT_ENVIRONMENT: u32 = 1;
/// Leave the child to be waited for again, also after its end.
pub const CHARON_WAIT_OBSERVE: u32 = 1;

/// End the process at once. Windows has only this one.
pub const CHARON_SIGNAL_KILL: u32 = 1;
/// The terminal hung up, or a daemon is to read its settings again.
pub const CHARON_SIGNAL_HANGUP: u32 = 2;
/// Interrupt from the terminal.
pub const CHARON_SIGNAL_INTERRUPT: u32 = 3;
/// Quit from the terminal.
pub const CHARON_SIGNAL_QUIT: u32 = 4;
/// A polite request to stop.
pub const CHARON_SIGNAL_TERMINATE: u32 = 5;
/// For any use.
pub const CHARON_SIGNAL_USER1: u32 = 6;
/// For any use.
pub const CHARON_SIGNAL_USER2: u32 = 7;
/// Nobody reads the pipe or socket.
pub const CHARON_SIGNAL_PIPE: u32 = 8;
/// A timer ran out.
pub const CHARON_SIGNAL_ALARM: u32 = 9;
/// A timer of processor time ran out.
pub const CHARON_SIGNAL_VIRTUAL_ALARM: u32 = 10;
/// A timer for profiling ran out.
pub const CHARON_SIGNAL_PROFILE: u32 = 11;
/// A child stopped, continued or ended.
pub const CHARON_SIGNAL_CHILD: u32 = 12;
/// Go on after a stop.
pub const CHARON_SIGNAL_CONTINUE: u32 = 13;
/// Stop from the terminal.
pub const CHARON_SIGNAL_TERMINAL_STOP: u32 = 14;
/// A background process read from its terminal.
pub const CHARON_SIGNAL_TERMINAL_INPUT: u32 = 15;
/// A background process wrote to its terminal.
pub const CHARON_SIGNAL_TERMINAL_OUTPUT: u32 = 16;
/// The window of the terminal changed its size.
pub const CHARON_SIGNAL_WINDOW_CHANGE: u32 = 17;
/// Urgent data arrived on a socket.
pub const CHARON_SIGNAL_URGENT: u32 = 18;
/// A file is ready.
pub const CHARON_SIGNAL_IO: u32 = 19;
/// The process used up its processor time.
pub const CHARON_SIGNAL_CPU_LIMIT: u32 = 20;

/// What charon_spawn() starts. Set what you do not use to 0. The child gets nothing that is not
/// named here. Texts are UTF-8 on Windows and any bytes elsewhere.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_command {
    /// The path of the program, without a zero byte. PATH is not searched.
    pub program: *const c_char,
    /// Number of bytes at `program`.
    pub program_len: usize,
    /// The arguments after the program's own name, each with a zero byte after it.
    pub arguments: *const c_char,
    /// Number of bytes at `arguments`, with the zero bytes.
    pub arguments_len: usize,
    /// The variables, each as NAME=value with a zero byte after it. A later one replaces an
    /// earlier one.
    pub environment: *const c_char,
    /// Number of bytes at `environment`, with the zero bytes.
    pub environment_len: usize,
    /// The path of the directory to start in. The program's path must then not be relative.
    pub directory: *const c_char,
    /// Number of bytes at `directory`. 0 means the directory of this process.
    pub directory_len: usize,
    /// The file for the standard input, or 0 for the null device.
    pub input: u64,
    /// The file for the standard output, or 0 for the null device.
    pub output: u64,
    /// The file for the standard error, which may be that of `output`, or 0 for the null device.
    pub error: u64,
    /// 0 or CHARON_SPAWN_INHERIT_ENVIRONMENT.
    pub flags: u32,
}

/// The signal with a number of the C API, for [`Host::signal`](crate::host::Host::signal), or
/// `None` to end the process.
///
/// # Errors
///
/// `InvalidInput` for another number.
pub fn child_signal(number: u32) -> Result<Option<Signal>, HostError> {
    Ok(match number {
        CHARON_SIGNAL_KILL => None,
        CHARON_SIGNAL_HANGUP => Some(Signal::Hangup),
        CHARON_SIGNAL_INTERRUPT => Some(Signal::Interrupt),
        CHARON_SIGNAL_QUIT => Some(Signal::Quit),
        CHARON_SIGNAL_TERMINATE => Some(Signal::Terminate),
        CHARON_SIGNAL_USER1 => Some(Signal::User1),
        CHARON_SIGNAL_USER2 => Some(Signal::User2),
        CHARON_SIGNAL_PIPE => Some(Signal::Pipe),
        CHARON_SIGNAL_ALARM => Some(Signal::Alarm),
        CHARON_SIGNAL_VIRTUAL_ALARM => Some(Signal::VirtualAlarm),
        CHARON_SIGNAL_PROFILE => Some(Signal::Profile),
        CHARON_SIGNAL_CHILD => Some(Signal::Child),
        CHARON_SIGNAL_CONTINUE => Some(Signal::Continue),
        CHARON_SIGNAL_TERMINAL_STOP => Some(Signal::TerminalStop),
        CHARON_SIGNAL_TERMINAL_INPUT => Some(Signal::TerminalInput),
        CHARON_SIGNAL_TERMINAL_OUTPUT => Some(Signal::TerminalOutput),
        CHARON_SIGNAL_WINDOW_CHANGE => Some(Signal::WindowChange),
        CHARON_SIGNAL_URGENT => Some(Signal::Urgent),
        CHARON_SIGNAL_IO => Some(Signal::Io),
        CHARON_SIGNAL_CPU_LIMIT => Some(Signal::CpuLimit),
        _ => return Err(invalid()),
    })
}

pub(crate) fn standard_files(files: [u64; 3]) -> [Option<FileId>; 3] {
    files.map(|file| (file != 0).then_some(FileId(file)))
}

pub(crate) fn inherits(flags: u32) -> Result<bool, HostError> {
    match flags {
        0 => Ok(false),
        CHARON_SPAWN_INHERIT_ENVIRONMENT => Ok(true),
        _ => Err(invalid()),
    }
}

pub(crate) fn wait_mode(flags: u32) -> Result<WaitMode, HostError> {
    match flags {
        0 => Ok(WaitMode::Reap),
        CHARON_WAIT_OBSERVE => Ok(WaitMode::Observe),
        _ => Err(invalid()),
    }
}

/// Start a program. The completion has the number of the child once the program runs, or the
/// error for which it could not. A child needs room like an open file.
///
/// Once this returns success, the engine closes `input`, `output` and `error`, whatever happens
/// to the program. The child then has the only end of its pipes. If this fails, they stay open.
///
/// End each child with charon_wait_child() or charon_child_release(). charon_engine_free() ends no
/// child, but forgets all.
///
/// # Safety
///
/// As for charon_read(). `what` is null or readable, and its texts are readable for their lengths.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_spawn(
    engine: *const charon_engine,
    what: *const charon_command,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        if what.is_null() || !what.is_aligned() {
            return Err(invalid());
        }
        // SAFETY: aligned, not null, and readable as the caller promises.
        let what = unsafe { *what };
        let inherit = inherits(what.flags)?;
        // SAFETY: as the caller promises.
        let program = unsafe { bytes(what.program.cast(), what.program_len) }?;
        // SAFETY: as the caller promises.
        let arguments = unsafe { bytes(what.arguments.cast(), what.arguments_len) }?;
        // SAFETY: as the caller promises.
        let environment = unsafe { bytes(what.environment.cast(), what.environment_len) }?;
        // SAFETY: as the caller promises.
        let directory = unsafe { bytes(what.directory.cast(), what.directory_len) }?;
        let command = command(program, arguments, environment, directory, inherit)?;
        let files = standard_files([what.input, what.output, what.error]);
        Ok(Operation::Process(ProcessOperation::Spawn { command, files }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait for the end of a child. The completion has its exit code. `flags` are 0, after
/// which the child's number is gone, or CHARON_WAIT_OBSERVE.
///
/// While the wait runs, every other use of the child gives CHARON_ERROR_BUSY. To end a child then,
/// cancel the wait, send the signal, and wait again. After charon_cancel(), these calls wait until
/// the canceled one has ended.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_wait_child(
    engine: *const charon_engine,
    child: u64,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let wait = || Ok(ProcessOperation::Wait(ChildId(child), wait_mode(flags)?));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, || wait().map(Operation::Process)) }
}

/// Send one of CHARON_SIGNAL_* to a child. It must still be waited for. Windows, illumos and
/// Solaris have only CHARON_SIGNAL_KILL, which on Windows makes the exit code 1.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_child_signal(
    engine: *const charon_engine,
    child: u64,
    number: u32,
) -> charon_error {
    // SAFETY: as the caller promises.
    guarded(|| unsafe { host(engine) }?.signal(ChildId(child), child_signal(number)?))
}

/// Forget a child, which runs on. On Unix it stays a zombie from its end to that of this process.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_child_release(
    engine: *const charon_engine,
    child: u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    guarded(|| unsafe { host(engine) }?.release(ChildId(child)))
}
