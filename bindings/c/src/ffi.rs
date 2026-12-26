//! The functions of `include/charon.h`. The comments here become the header's.
#![expect(unsafe_code, reason = "C passes pointers; each function states what they must be")]
#![expect(clippy::doc_markdown, reason = "the comments are for C, where backticks are noise")]

use core::ffi::{CStr, c_char, c_void};
use core::fmt::Write;
use core::mem::MaybeUninit;
use core::panic::AssertUnwindSafe;
use core::ptr;
use core::time::Duration;
use std::fs::OpenOptions;
use std::panic::catch_unwind;
use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{SyncSender, sync_channel};

use charon::engine::Config;
use charon::error::{Error, ErrorKind};
use charon::offload::OffloadPlaces;
use charon::op::{CancelEffect, FailureEffect, SyscallOpKind, TerminalOutcome};
use charon::process::ExitStatus;

use crate::fallible;
use crate::host::{
    FileId, Finished, Host, HostError, Operation, OperationId, Output, Settings, Step, copy,
};

mod chains;
pub(crate) mod compute;
mod datagrams;
mod devices;
mod files;
mod memory;
mod pipes;
mod processes;
mod raw;
mod settings;
mod setups;
mod signals;
mod sockets;
mod transfer;
mod words;

use chains::add;
pub use chains::*;
pub use compute::*;
pub use datagrams::*;
pub use devices::*;
pub use files::*;
pub use memory::*;
pub use pipes::*;
pub use processes::*;
pub use raw::*;
pub use settings::*;
pub use setups::*;
pub use signals::*;
pub use sockets::*;
pub use transfer::*;
pub use words::*;

/// Version of this interface. A library with another number is not compatible.
pub const CHARON_ABI_VERSION: u32 = 3;
/// Wait without a limit.
pub const CHARON_FOREVER: u64 = u64::MAX;
/// Use and move the file's own position instead of an offset, which is at most INT64_MAX.
/// Pipes and other files without offsets need it. Windows keeps no position for the files of
/// an engine, so there a file with offsets gives CHARON_ERROR_INVALID_INPUT.
pub const CHARON_CURRENT_POSITION: u64 = u64::MAX;

/// Open for reading.
pub const CHARON_OPEN_READ: u32 = 1;
/// Open for writing.
pub const CHARON_OPEN_WRITE: u32 = 2;
/// Create the file if it does not exist. Needs CHARON_OPEN_WRITE.
pub const CHARON_OPEN_CREATE: u32 = 4;
/// Empty the file. Needs CHARON_OPEN_WRITE.
pub const CHARON_OPEN_TRUNCATE: u32 = 8;
/// Fail if the file exists. Needs CHARON_OPEN_CREATE.
pub const CHARON_OPEN_EXCLUSIVE: u32 = 16;

/// The operation ran to its end.
pub const CHARON_COMPLETED: u32 = 1;
/// A cancellation stopped the operation first.
pub const CHARON_CANCELED: u32 = 2;
/// The operation failed. The error says why.
pub const CHARON_FAILED: u32 = 3;

/// The completion has only an outcome.
pub const CHARON_CARRIES_NOTHING: u32 = 0;
/// `value` is the result of an offloaded function, or what charon_poll() found.
pub const CHARON_CARRIES_VALUE: u32 = 1;
/// `value` is the number of a file or socket. Close it.
pub const CHARON_CARRIES_FILE: u32 = 2;
/// `value` is the end of a pipe to read and `second` the end to write. Close both.
pub const CHARON_CARRIES_PIPE: u32 = 3;
/// `data` has bytes.
pub const CHARON_CARRIES_BYTES: u32 = 4;
/// `second` is the number of parts, for charon_completion_part().
pub const CHARON_CARRIES_PARTS: u32 = 5;
/// charon_completion_metadata() has the metadata of a file.
pub const CHARON_CARRIES_METADATA: u32 = 6;
/// `second` is the number of addresses, for charon_completion_address().
pub const CHARON_CARRIES_ADDRESSES: u32 = 7;
/// `data` has a datagram, `value` is 1 if it was cut short, and charon_completion_address() with
/// the index 0 has its sender. charon_completion_datagram() has the rest.
pub const CHARON_CARRIES_DATAGRAM: u32 = 8;
/// `second` is the number of files, for charon_completion_file(). `value` is the byte that came
/// with them.
pub const CHARON_CARRIES_FILES: u32 = 9;
/// `value` is the number of a child process, and `second` its number in the system.
pub const CHARON_CARRIES_CHILD: u32 = 10;
/// `value` is the exit code of a child process, as 32 bits. If a signal ended it, `value` is 0 and
/// `second` is the system's number of the signal.
pub const CHARON_CARRIES_EXIT: u32 = 11;
/// A signal, which charon_completion_signal() gives. `value` is its number, one of CHARON_SIGNAL_*.
pub const CHARON_CARRIES_SIGNAL: u32 = 12;

/// An operation that did not complete changed nothing.
pub const CHARON_EFFECT_NONE: u32 = 0;
/// `transferred` bytes moved first.
pub const CHARON_EFFECT_PARTIAL: u32 = 1;
/// `transferred` bytes moved first, and `lost` more are gone.
pub const CHARON_EFFECT_PARTIAL_LOSS: u32 = 2;
/// It took full effect although it was canceled.
pub const CHARON_EFFECT_COMMITTED: u32 = 3;
/// What it did is unknown.
pub const CHARON_EFFECT_UNCERTAIN: u32 = 4;

/// An engine on a thread of its own, or a chain of charon_chain_new(). Any thread may use it.
#[allow(non_camel_case_types)]
#[derive(Debug)]
pub struct charon_engine(Inner);

#[derive(Debug)]
enum Inner {
    Engine(Host),
    /// What a chain will start.
    Chain(Mutex<Vec<Step>>),
}

/// Memory of the library that a completion refers to.
#[allow(non_camel_case_types)]
#[derive(Debug)]
pub struct charon_buffer(Output);

/// What went wrong: one of CHARON_ERROR_*, and the code of the operating system, or 0 if it
/// gave none.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct charon_error {
    /// One of CHARON_ERROR_*. CHARON_ERROR_NONE means success.
    pub kind: u32,
    /// `errno`, or `GetLastError` on Windows.
    pub os_code: i32,
}

/// Settings of an engine. Set `size` to `sizeof(charon_config)` and what you do not use to 0.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_config {
    /// Size of this record in the caller's version of the header.
    pub size: u32,
    /// The most operations that run or wait to be taken, and the most open files. 0 means 256.
    pub capacity: u32,
    /// Threads for calls that block and for charon_offload(). 0 means 4.
    pub workers: u32,
    /// CHARON_QUIRK_*, or 0: what the engine may do that it refuses by default.
    pub quirks: u32,
    /// CHARON_BACKEND_*: what the engine may use of what the system has. 0 means all.
    pub backends: u32,
    /// Submission entries of Linux io_uring. 0 means 256.
    pub ring_entries: u32,
    /// Threads that the engine may add to its workers under load.
    pub elastic_workers: u32,
    /// How long such a thread waits for work before it ends. 0 means 10 seconds.
    pub elastic_idle_ms: u32,
    /// How long charon_engine_free() waits for the system to let go of buffers under
    /// CHARON_QUIRK_LEAK_UNRELEASED_ZERO_COPY. 0 means 5 seconds.
    pub release_grace_ms: u32,
    /// Buffers for charon_receive_stream() and charon_read_stream(), a power of two up to 32768.
    /// 0 means that the engine has no such streams.
    pub stream_buffers: u32,
    /// The size of each. 0 means 4096 bytes.
    pub stream_buffer_size: u32,
}

/// How one operation ended, or with `more` what a stream gave so far. Release it with charon_completion_free().
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug)]
pub struct charon_completion {
    /// The operation.
    pub operation: u64,
    /// The tag that the caller gave it.
    pub tag: u64,
    /// What `carries` says, or 0.
    pub value: u64,
    /// What `carries` says, or 0.
    pub second: u64,
    /// The bytes that a read returned, valid until the completion is released.
    pub data: *const u8,
    /// Number of bytes at `data`.
    pub data_len: usize,
    /// Owns `data`. Do not use it.
    pub buffer: *mut charon_buffer,
    /// CHARON_COMPLETED, CHARON_CANCELED or CHARON_FAILED.
    pub outcome: u32,
    /// One of CHARON_EFFECT_*, for an operation that did not complete.
    pub effect: u32,
    /// Bytes that moved.
    pub transferred: u32,
    /// Bytes that were taken from their source and are gone.
    pub lost: u32,
    /// Why it failed.
    pub error: charon_error,
    /// One of CHARON_CARRIES_*: what else is in this record.
    pub carries: u32,
    /// 1 if the operation goes on and has more completions, else 0.
    pub more: u32,
}

/// A function that a worker of the engine calls. It must return, and no exception, longjmp or
/// thread exit may leave it.
#[allow(non_camel_case_types)]
pub type charon_function = Option<unsafe extern "C" fn(context: *mut c_void) -> u64>;

/// Give each kind a fixed number. Never change or reuse one.
macro_rules! errors {
    ($($constant:ident = $number:literal, $kind:ident, $name:literal;)+) => {
        /// The number of a kind. A kind newer than this table is CHARON_ERROR_OTHER.
        const fn number(kind: ErrorKind) -> u32 {
            match kind {
                $(ErrorKind::$kind => $constant,)+
                _ => CHARON_ERROR_OTHER,
            }
        }

        const fn name(kind: u32) -> &'static CStr {
            match kind {
                CHARON_ERROR_NONE => c"None",
                CHARON_ERROR_CLOSED => c"Closed",
                CHARON_ERROR_PANIC => c"Panic",
                $($constant => $name,)+
                _ => c"Unknown",
            }
        }

        #[cfg(test)]
        const NUMBERS: &[u32] =
            &[CHARON_ERROR_NONE, CHARON_ERROR_CLOSED, CHARON_ERROR_PANIC, $($number,)+];
    };
}

/// Success.
pub const CHARON_ERROR_NONE: u32 = 0;
/// The operation was canceled, or the engine is shutting down.
pub const CHARON_ERROR_CANCELED: u32 = 1;
/// The time limit passed.
pub const CHARON_ERROR_TIMED_OUT: u32 = 2;
/// It would have to wait.
pub const CHARON_ERROR_WOULD_BLOCK: u32 = 3;
/// A signal interrupted the call.
pub const CHARON_ERROR_INTERRUPTED: u32 = 4;
/// There is no such file or operation.
pub const CHARON_ERROR_NOT_FOUND: u32 = 5;
/// The system does not allow it.
pub const CHARON_ERROR_PERMISSION_DENIED: u32 = 6;
/// The file is closed, or not open for this.
pub const CHARON_ERROR_BAD_DESCRIPTOR: u32 = 7;
/// An argument is wrong.
pub const CHARON_ERROR_INVALID_INPUT: u32 = 8;
/// The engine is full, or the file is in use.
pub const CHARON_ERROR_BUSY: u32 = 9;
/// This system or engine cannot do it.
pub const CHARON_ERROR_UNSUPPORTED: u32 = 10;
/// The reader is gone.
pub const CHARON_ERROR_BROKEN_PIPE: u32 = 11;
/// The peer refused the connection.
pub const CHARON_ERROR_CONNECTION_REFUSED: u32 = 12;
/// The peer reset the connection.
pub const CHARON_ERROR_CONNECTION_RESET: u32 = 13;
/// The connection was aborted.
pub const CHARON_ERROR_CONNECTION_ABORTED: u32 = 14;
/// The socket is not connected.
pub const CHARON_ERROR_NOT_CONNECTED: u32 = 15;
/// The address is in use.
pub const CHARON_ERROR_ADDRESS_IN_USE: u32 = 16;
/// The address is not of this machine.
pub const CHARON_ERROR_ADDRESS_NOT_AVAILABLE: u32 = 17;
/// The file exists.
pub const CHARON_ERROR_ALREADY_EXISTS: u32 = 18;
/// A part of the path is not a directory.
pub const CHARON_ERROR_NOT_A_DIRECTORY: u32 = 19;
/// It is a directory.
pub const CHARON_ERROR_IS_A_DIRECTORY: u32 = 20;
/// The directory is not empty.
pub const CHARON_ERROR_DIRECTORY_NOT_EMPTY: u32 = 21;
/// The paths are on two file systems.
pub const CHARON_ERROR_CROSSES_DEVICES: u32 = 22;
/// The system is short of something for now.
pub const CHARON_ERROR_TRY_AGAIN: u32 = 23;
/// There is no memory.
pub const CHARON_ERROR_OUT_OF_MEMORY: u32 = 24;
/// A limit of the system is reached.
pub const CHARON_ERROR_LIMIT_REACHED: u32 = 25;
/// A pointer is wrong.
pub const CHARON_ERROR_BAD_ADDRESS: u32 = 26;
/// The data is malformed.
pub const CHARON_ERROR_INVALID_DATA: u32 = 27;
/// A step before it in a graph failed.
pub const CHARON_ERROR_FENCE_FAILED: u32 = 28;
/// Anything else. The code of the operating system may tell more.
pub const CHARON_ERROR_OTHER: u32 = 29;
/// The engine is shut down, and every completion was taken.
pub const CHARON_ERROR_CLOSED: u32 = 1000;
/// The library failed inside. Release the engine.
pub const CHARON_ERROR_PANIC: u32 = 1001;

errors! {
    CHARON_ERROR_CANCELED = 1, Canceled, c"Canceled";
    CHARON_ERROR_TIMED_OUT = 2, TimedOut, c"TimedOut";
    CHARON_ERROR_WOULD_BLOCK = 3, WouldBlock, c"WouldBlock";
    CHARON_ERROR_INTERRUPTED = 4, Interrupted, c"Interrupted";
    CHARON_ERROR_NOT_FOUND = 5, NotFound, c"NotFound";
    CHARON_ERROR_PERMISSION_DENIED = 6, PermissionDenied, c"PermissionDenied";
    CHARON_ERROR_BAD_DESCRIPTOR = 7, BadDescriptor, c"BadDescriptor";
    CHARON_ERROR_INVALID_INPUT = 8, InvalidInput, c"InvalidInput";
    CHARON_ERROR_BUSY = 9, Busy, c"Busy";
    CHARON_ERROR_UNSUPPORTED = 10, Unsupported, c"Unsupported";
    CHARON_ERROR_BROKEN_PIPE = 11, BrokenPipe, c"BrokenPipe";
    CHARON_ERROR_CONNECTION_REFUSED = 12, ConnectionRefused, c"ConnectionRefused";
    CHARON_ERROR_CONNECTION_RESET = 13, ConnectionReset, c"ConnectionReset";
    CHARON_ERROR_CONNECTION_ABORTED = 14, ConnectionAborted, c"ConnectionAborted";
    CHARON_ERROR_NOT_CONNECTED = 15, NotConnected, c"NotConnected";
    CHARON_ERROR_ADDRESS_IN_USE = 16, AddressInUse, c"AddressInUse";
    CHARON_ERROR_ADDRESS_NOT_AVAILABLE = 17, AddressNotAvailable, c"AddressNotAvailable";
    CHARON_ERROR_ALREADY_EXISTS = 18, AlreadyExists, c"AlreadyExists";
    CHARON_ERROR_NOT_A_DIRECTORY = 19, NotADirectory, c"NotADirectory";
    CHARON_ERROR_IS_A_DIRECTORY = 20, IsADirectory, c"IsADirectory";
    CHARON_ERROR_DIRECTORY_NOT_EMPTY = 21, DirectoryNotEmpty, c"DirectoryNotEmpty";
    CHARON_ERROR_CROSSES_DEVICES = 22, CrossesDevices, c"CrossesDevices";
    CHARON_ERROR_TRY_AGAIN = 23, TryAgain, c"TryAgain";
    CHARON_ERROR_OUT_OF_MEMORY = 24, OutOfMemory, c"OutOfMemory";
    CHARON_ERROR_LIMIT_REACHED = 25, LimitReached, c"LimitReached";
    CHARON_ERROR_BAD_ADDRESS = 26, BadAddress, c"BadAddress";
    CHARON_ERROR_INVALID_DATA = 27, InvalidData, c"InvalidData";
    CHARON_ERROR_FENCE_FAILED = 28, FenceFailed, c"FenceFailed";
    CHARON_ERROR_OTHER = 29, Other, c"Other";
}

/// The name of an error, such as "NotFound", for messages. Never null, and never released.
// Outside the macro, because cbindgen does not expand macros.
#[unsafe(no_mangle)]
#[must_use]
pub const extern "C" fn charon_error_name(kind: u32) -> *const c_char {
    name(kind).as_ptr()
}

// The layouts of the header, on 64-bit targets for those with pointers.
const _: () = assert!(size_of::<charon_error>() == 8 && align_of::<charon_error>() == 4);
const _: () = assert!(size_of::<charon_config>() == 44 && align_of::<charon_config>() == 4);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<charon_completion>() == 88 && align_of::<charon_completion>() == 8);

const SUCCESS: charon_error = charon_error { kind: CHARON_ERROR_NONE, os_code: 0 };

impl From<Error> for charon_error {
    fn from(error: Error) -> Self {
        Self { kind: number(error.kind()), os_code: error.os_code() }
    }
}

impl From<HostError> for charon_error {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Engine(error) => error.into(),
            HostError::Closed => Self { kind: CHARON_ERROR_CLOSED, os_code: 0 },
        }
    }
}

fn invalid() -> HostError {
    ErrorKind::InvalidInput.into()
}

/// Run a function's body. No panic crosses into C.
fn guarded(body: impl FnOnce() -> Result<(), HostError>) -> charon_error {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => SUCCESS,
        Ok(Err(error)) => error.into(),
        Err(_) => charon_error { kind: CHARON_ERROR_PANIC, os_code: 0 },
    }
}

/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
unsafe fn host<'a>(engine: *const charon_engine) -> Result<&'a Host, HostError> {
    // SAFETY: as the caller promises.
    match unsafe { engine.as_ref() } {
        Some(charon_engine(Inner::Engine(host))) => Ok(host),
        // A chain only collects operations.
        Some(charon_engine(Inner::Chain(_))) | None => Err(invalid()),
    }
}

/// # Safety
///
/// `data` is null, or `len` bytes there are readable for `'a`.
unsafe fn bytes<'a>(data: *const u8, len: usize) -> Result<&'a [u8], HostError> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || isize::try_from(len).is_err() {
        return Err(invalid());
    }
    // SAFETY: not null, of a possible length, and readable as the caller promises.
    Ok(unsafe { core::slice::from_raw_parts(data, len) })
}

/// The version of the library's interface, to compare with CHARON_ABI_VERSION.
#[unsafe(no_mangle)]
#[must_use]
pub const extern "C" fn charon_abi_version() -> u32 {
    CHARON_ABI_VERSION
}

/// # Safety
///
/// `config` points to a readable `u32`, which is the size of the whole readable record.
unsafe fn settings(config: *const charon_config) -> Result<Config, HostError> {
    /// More than any later version of the record needs.
    const LARGEST: usize = 4096;
    const KNOWN: usize = size_of::<charon_config>();

    // SAFETY: as the caller promises.
    let size = unsafe { ptr::read_unaligned(config.cast::<u32>()) };
    let size = usize::try_from(size).map_err(|_| invalid())?;
    if !(KNOWN..=LARGEST).contains(&size) {
        return Err(invalid());
    }
    // SAFETY: at least the known record is readable.
    let known = unsafe { ptr::read_unaligned(config) };
    // SAFETY: `size` is not below `KNOWN`.
    let later = unsafe { config.cast::<u8>().add(KNOWN) };
    // SAFETY: the record is readable for `size` bytes.
    let later = unsafe { bytes(later, size.saturating_sub(KNOWN)) }?;
    if later.iter().any(|&byte| byte != 0) {
        // A newer client asks for what this library does not know.
        return Err(ErrorKind::Unsupported.into());
    }
    Settings {
        capacity: known.capacity,
        workers: known.workers,
        quirks: known.quirks,
        backends: known.backends,
        ring_entries: known.ring_entries,
        elastic_workers: known.elastic_workers,
        elastic_idle_ms: known.elastic_idle_ms,
        release_grace_ms: known.release_grace_ms,
        stream_buffers: known.stream_buffers,
        stream_buffer_size: known.stream_buffer_size,
    }
    .config()
}

/// Start an engine. `config` may be null for the default settings. Give the engine back with
/// charon_engine_free().
///
/// # Safety
///
/// `config` is null, or points to a record that is readable for the size it states. `engine`
/// is null, or points to memory for one pointer.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_engine_new(
    config: *const charon_config,
    engine: *mut *mut charon_engine,
) -> charon_error {
    guarded(|| {
        if engine.is_null() {
            return Err(invalid());
        }
        let config = if config.is_null() {
            Config::default()
        } else {
            // SAFETY: as the caller promises.
            unsafe { settings(config) }?
        };
        let room = fallible::room()?;
        let host = Host::start(&config)?;
        let made = Box::into_raw(Box::write(room, charon_engine(Inner::Engine(host))));
        // SAFETY: not null, and writable as the caller promises.
        unsafe { engine.write(made) };
        Ok(())
    })
}

/// Accept nothing more and cancel what runs. charon_wait() still gives every completion, then
/// CHARON_ERROR_CLOSED. Calling it again changes nothing.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_engine_shutdown(engine: *const charon_engine) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        unsafe { host(engine) }?.shutdown();
        Ok(())
    })
}

/// Shut the engine down, wait until nothing runs, close its files, release it and set
/// `*engine` to null. Completions that nobody took are lost. It waits for an offloaded
/// function that runs, so do not call it from one. Null changes nothing.
///
/// # Safety
///
/// `engine` is null, or points to null or to an engine that no other thread uses.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn charon_engine_free(engine: *mut *mut charon_engine) {
    let freed = guarded(|| {
        // SAFETY: null, or valid for reads and writes as the caller promises.
        let Some(place) = (unsafe { engine.as_mut() }) else { return Ok(()) };
        let engine = core::mem::replace(place, ptr::null_mut());
        if !engine.is_null() {
            // SAFETY: `charon_engine_new` made it, and it was in use here only.
            drop(unsafe { Box::from_raw(engine) });
        }
        Ok(())
    });
    debug_assert_eq!(freed, SUCCESS);
}

/// Set `*supported` to 1 if the engine can run an operation of the charon library, such as
/// "Read" or "Splice", and to 0 if not. Many operations have no C function yet. An engine can
/// still refuse one form of an operation that it supports, with CHARON_ERROR_UNSUPPORTED. An
/// unknown name is CHARON_ERROR_NOT_FOUND.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `name` is readable
/// for `name_len` bytes. `supported` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_engine_supports(
    engine: *const charon_engine,
    name: *const c_char,
    name_len: usize,
    supported: *mut u8,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        // SAFETY: as the caller promises.
        let name = unsafe { bytes(name.cast(), name_len) }?;
        if supported.is_null() {
            return Err(invalid());
        }
        let kind = SyscallOpKind::ALL
            .into_iter()
            .find(|&kind| Rest(name).is(kind))
            .ok_or(ErrorKind::NotFound)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { supported.write(u8::from(host.supports(kind))) };
        Ok(())
    })
}

/// What is left of a name to compare.
struct Rest<'a>(&'a [u8]);

impl Rest<'_> {
    /// Whether this is all of the kind's name.
    fn is(mut self, kind: SyscallOpKind) -> bool {
        write!(self, "{kind:?}").is_ok() && self.0.is_empty()
    }
}

impl Write for Rest<'_> {
    fn write_str(&mut self, part: &str) -> core::fmt::Result {
        self.0 = self.0.strip_prefix(part.as_bytes()).ok_or(core::fmt::Error)?;
        Ok(())
    }
}

#[cfg(unix)]
#[expect(clippy::unnecessary_wraps, reason = "Windows paths must be UTF-8")]
fn path(bytes: &[u8]) -> Result<&Path, HostError> {
    use std::os::unix::ffi::OsStrExt as _;
    Ok(Path::new(std::ffi::OsStr::from_bytes(bytes)))
}

#[cfg(windows)]
fn path(bytes: &[u8]) -> Result<&Path, HostError> {
    core::str::from_utf8(bytes).map(Path::new).map_err(|_| invalid())
}

/// Open a file for the engine. The calling thread waits for the system to open it. The path is
/// UTF-8 on Windows and any bytes elsewhere, without a zero byte. `flags` are CHARON_OPEN_*.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `path_bytes` is
/// readable for `path_len` bytes. `file` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_file_open(
    engine: *const charon_engine,
    path_bytes: *const c_char,
    path_len: usize,
    flags: u32,
    file: *mut u64,
) -> charon_error {
    guarded(|| {
        const KNOWN: u32 = CHARON_OPEN_READ
            | CHARON_OPEN_WRITE
            | CHARON_OPEN_CREATE
            | CHARON_OPEN_TRUNCATE
            | CHARON_OPEN_EXCLUSIVE;
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        // SAFETY: as the caller promises.
        let name = unsafe { bytes(path_bytes.cast(), path_len) }?;
        let has = |flag| flags & flag != 0;
        if file.is_null()
            || flags & !KNOWN != 0
            || (has(CHARON_OPEN_EXCLUSIVE) && !has(CHARON_OPEN_CREATE))
        {
            return Err(invalid());
        }
        let mut options = OpenOptions::new();
        options
            .read(has(CHARON_OPEN_READ))
            .write(has(CHARON_OPEN_WRITE))
            .create(has(CHARON_OPEN_CREATE))
            .create_new(has(CHARON_OPEN_EXCLUSIVE))
            .truncate(has(CHARON_OPEN_TRUNCATE));
        let id = host.open(path(name)?, &mut options)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { file.write(id.0) };
        Ok(())
    })
}

/// Close a file. CHARON_ERROR_BUSY means that an operation still uses it.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_file_close(
    engine: *const charon_engine,
    file: u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    guarded(|| unsafe { host(engine) }?.detach(FileId(file)))
}

/// Start `operation` and write its number, which is never 0.
///
/// # Safety
///
/// As for [`host`], and `out` is null or writable.
unsafe fn submit(
    engine: *const charon_engine,
    tag: u64,
    out: *mut u64,
    operation: impl FnOnce() -> Result<Operation, HostError>,
) -> charon_error {
    guarded(|| {
        if out.is_null() {
            return Err(invalid());
        }
        // SAFETY: as the caller promises.
        let id = match unsafe { engine.as_ref() }.ok_or_else(invalid)? {
            charon_engine(Inner::Engine(host)) => host.submit(operation()?, tag)?,
            charon_engine(Inner::Chain(steps)) => {
                add(steps, operation()?, tag)?;
                OperationId(0)
            }
        };
        // SAFETY: not null, and writable as the caller promises.
        unsafe { out.write(id.0) };
        Ok(())
    })
}

pub(crate) const fn position(offset: u64) -> Option<u64> {
    if offset == CHARON_CURRENT_POSITION { None } else { Some(offset) }
}

/// Start to read up to `len` bytes. The completion has them. 0 bytes mean the end of the file.
///
/// This and the next functions write the operation's number to `*operation`. An error means
/// that nothing started and no completion will come. The completion carries `tag`, any number
/// or pointer of yours: another thread may take it before this returns.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `operation` is null
/// or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_read(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let read = || Ok(Operation::Read { file: FileId(file), offset: position(offset), len });
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, read) }
}

/// Start to write `len` bytes. They are copied first, so the memory is free again when this
/// returns. The completion tells how many bytes were written, which may be fewer.
///
/// # Safety
///
/// As for charon_read(), and `data` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_write(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let write = || {
        // SAFETY: as the caller promises.
        let data = copy(unsafe { bytes(data, len) }?)?;
        Ok(Operation::Write { file: FileId(file), offset: position(offset), data })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, write) }
}

/// Start a timer that completes after `duration_ns` nanoseconds.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_sleep(
    engine: *const charon_engine,
    duration_ns: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let sleep = || Ok(Operation::Sleep(Duration::from_nanos(duration_ns)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, sleep) }
}

/// What a worker calls.
struct Call {
    function: unsafe extern "C" fn(*mut c_void) -> u64,
    context: *mut c_void,
}

// SAFETY: `charon_offload` requires a function and a context that another thread may use.
unsafe impl Send for Call {}

impl Call {
    fn run(self) -> u64 {
        // SAFETY: `charon_offload` requires that this one call is sound.
        unsafe { (self.function)(self.context) }
    }
}

/// A place for offloaded functions: the workers of the engine, which needs
/// CHARON_QUIRK_OFFLOAD_MAY_BLOCK.
pub const CHARON_OFFLOAD_LOCAL: u32 = 1;
/// The threads of rayon's global pool, for functions that compute. One thread stays free of them.
/// Only in a library that was built with the feature `rayon`.
pub const CHARON_OFFLOAD_RAYON: u32 = 2;

fn offload_places(places: u32) -> Result<OffloadPlaces, HostError> {
    let mut found = OffloadPlaces::empty();
    if places & CHARON_OFFLOAD_LOCAL != 0 {
        found |= OffloadPlaces::LOCAL;
    }
    match places & !CHARON_OFFLOAD_LOCAL {
        0 => {}
        #[cfg(feature = "rayon")]
        CHARON_OFFLOAD_RAYON => found |= OffloadPlaces::RAYON,
        #[cfg(not(feature = "rayon"))]
        CHARON_OFFLOAD_RAYON => return Err(ErrorKind::Unsupported.into()),
        _ => return Err(invalid()),
    }
    Ok(found)
}

/// Call `function(context)` in one of `places`, a combination of CHARON_OFFLOAD_*. The completion
/// has its result in `value`. A place that the engine does not have is
/// CHARON_ERROR_UNSUPPORTED. CHARON_CANCELED means that it was never called. One that runs cannot be stopped.
///
/// # Safety
///
/// As for charon_read(). `function` may run on another thread with `context`, which stays
/// valid until the completion or the return of charon_engine_free().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_offload(
    engine: *const charon_engine,
    places: u32,
    function: charon_function,
    context: *mut c_void,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let offload = || {
        let call = Call { function: function.ok_or_else(invalid)?, context };
        Ok(Operation::offload(offload_places(places)?, move || call.run())?)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, offload) }
}

/// A function for charon_scoped_offload(), and what came of it.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_call {
    /// What to call.
    pub function: charon_function,
    /// What it gets.
    pub context: *mut c_void,
    /// What it returned.
    pub result: u64,
    /// Why it was not called, or CHARON_ERROR_NONE. CHARON_ERROR_CANCELED means that the engine shut
    /// down first.
    pub error: charon_error,
}

/// One call of a scope. Its end drops `done`, whether it ran or not.
struct Scoped {
    function: unsafe extern "C" fn(*mut c_void) -> u64,
    call: charon_call,
    record: *mut charon_call,
    done: SyncSender<()>,
}

// SAFETY: `charon_scoped_offload` requires a function and a context that another thread may use. It
// waits for `done` before it or its caller touches the record.
unsafe impl Send for Scoped {}

impl Scoped {
    fn run(self) -> u64 {
        let Self { function, call, record, done } = self;
        let result = Call { function, context: call.context }.run();
        // SAFETY: the record is writable, and only this call uses it until `done` is dropped.
        unsafe { record.write(charon_call { result, error: SUCCESS, ..call }) };
        drop(done);
        result
    }
}

/// Call `count` functions in `places`, as charon_offload() does, and wait until all that were
/// accepted have returned. So a context can be on the stack of the caller. There are no completions:
/// each record gets its own result. The return value is the first error in the records.
///
/// The operations of the engine go on, and other threads can use it. The calls take places of the
/// engine, so with more than its capacity some are CHARON_ERROR_BUSY. Calling this from a function
/// that itself holds a worker can wait for ever.
///
/// # Safety
///
/// `engine` is an engine that no thread frees during the call. `calls` points to `count` records,
/// which nothing else uses until this returns. Each function may run on another thread with its
/// context.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_scoped_offload(
    engine: *const charon_engine,
    places: u32,
    calls: *mut charon_call,
    count: usize,
) -> charon_error {
    let mut first = SUCCESS;
    let failed = guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        let places = offload_places(places)?;
        if calls.is_null() && count != 0 {
            return Err(invalid());
        }
        let (done, ended) = sync_channel(1);
        for index in 0..count {
            // SAFETY: within the records of the caller.
            let record = unsafe { calls.add(index) };
            // SAFETY: readable, and nothing uses this record yet.
            let call = unsafe { record.read() };
            let never = HostError::from(ErrorKind::Canceled).into();
            // SAFETY: writable, and nothing uses this record yet.
            unsafe { record.write(charon_call { error: never, ..call }) };
            let start = |function| {
                let scoped = Scoped { function, call, record, done: done.clone() };
                host.run(places, move || scoped.run())
            };
            if let Err(error) = call.function.ok_or_else(invalid).and_then(start) {
                // SAFETY: it was refused, so no other thread has the record.
                unsafe { record.write(charon_call { error: error.into(), ..call }) };
            }
        }
        drop(done);
        // Nobody sends. It fails once every call has dropped its end.
        while ended.recv().is_ok() {}
        for index in 0..count {
            // SAFETY: within the records of the caller.
            let record = unsafe { calls.add(index) };
            // SAFETY: readable, and every call has ended.
            let charon_call { error, .. } = unsafe { record.read() };
            if first.kind == SUCCESS.kind {
                first = error;
            }
        }
        Ok(())
    });
    if failed.kind == SUCCESS.kind { first } else { failed }
}

/// Ask the engine to stop an operation. Its completion still comes and tells what happened: it
/// may have completed first. CHARON_ERROR_NOT_FOUND means that it has ended.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_cancel(
    engine: *const charon_engine,
    operation: u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    guarded(|| unsafe { host(engine) }?.cancel(OperationId(operation)))
}

/// The outcome, the effect, and the bytes moved and lost.
const fn describe(outcome: TerminalOutcome) -> (u32, u32, u32, u32) {
    match outcome {
        TerminalOutcome::Completed(moved) => (CHARON_COMPLETED, CHARON_EFFECT_NONE, moved, 0),
        TerminalOutcome::Canceled(effect) => match effect {
            CancelEffect::NoEffect => (CHARON_CANCELED, CHARON_EFFECT_NONE, 0, 0),
            CancelEffect::Partial(moved) => {
                (CHARON_CANCELED, CHARON_EFFECT_PARTIAL, moved.get(), 0)
            }
            CancelEffect::PartialLoss { transferred, lost } => {
                (CHARON_CANCELED, CHARON_EFFECT_PARTIAL_LOSS, transferred, lost.get())
            }
            CancelEffect::Committed => (CHARON_CANCELED, CHARON_EFFECT_COMMITTED, 0, 0),
            CancelEffect::Uncertain => (CHARON_CANCELED, CHARON_EFFECT_UNCERTAIN, 0, 0),
        },
        TerminalOutcome::Failed { effect, .. } => match effect {
            FailureEffect::NoEffect => (CHARON_FAILED, CHARON_EFFECT_NONE, 0, 0),
            FailureEffect::Partial(moved) => (CHARON_FAILED, CHARON_EFFECT_PARTIAL, moved.get(), 0),
            FailureEffect::PartialLoss { transferred, lost } => {
                (CHARON_FAILED, CHARON_EFFECT_PARTIAL_LOSS, transferred, lost.get())
            }
            FailureEffect::Uncertain => (CHARON_FAILED, CHARON_EFFECT_UNCERTAIN, 0, 0),
        },
    }
}

fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// The exit code of a child, and the signal that ended it or 0.
pub(crate) fn ended(status: ExitStatus) -> (u64, u64) {
    match status {
        ExitStatus::Exited(code) => (code.cast_unsigned().into(), 0),
        #[cfg(unix)]
        ExitStatus::Signaled(signal) => (0, signal.cast_unsigned().into()),
    }
}

const fn carries(output: &Output) -> u32 {
    match output {
        Output::None => CHARON_CARRIES_NOTHING,
        Output::Value(_) => CHARON_CARRIES_VALUE,
        Output::File(_) => CHARON_CARRIES_FILE,
        Output::Pipe(..) => CHARON_CARRIES_PIPE,
        Output::Bytes(_) | Output::Item(_) | Output::Secret(_) | Output::Digest(_) => {
            CHARON_CARRIES_BYTES
        }
        Output::Parts(_) => CHARON_CARRIES_PARTS,
        Output::Metadata(_) => CHARON_CARRIES_METADATA,
        Output::Addresses(_) => CHARON_CARRIES_ADDRESSES,
        Output::Datagram { .. } => CHARON_CARRIES_DATAGRAM,
        Output::Files { .. } => CHARON_CARRIES_FILES,
        Output::Child(..) => CHARON_CARRIES_CHILD,
        Output::Exit(_) => CHARON_CARRIES_EXIT,
        Output::Signal(_) => CHARON_CARRIES_SIGNAL,
    }
}

fn completion(finished: Finished, room: Box<MaybeUninit<charon_buffer>>) -> charon_completion {
    let (outcome, effect, transferred, lost) = describe(finished.outcome);
    let error = match finished.outcome {
        TerminalOutcome::Failed { error, .. } => error.into(),
        TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_) => SUCCESS,
    };
    let value = match finished.output {
        Output::Value(value) | Output::File(FileId(value)) | Output::Pipe(FileId(value), _) => {
            value
        }
        Output::Datagram { message, .. } => message.payload_truncated.into(),
        Output::Files { marker, .. } => marker.map_or(0, u64::from),
        Output::Child(child, _) => child.0,
        Output::Exit(status) => ended(status).0,
        Output::Signal(info) => signal_number(info.signal).into(),
        Output::None
        | Output::Bytes(_)
        | Output::Item(_)
        | Output::Secret(_)
        | Output::Digest(_)
        | Output::Parts(_)
        | Output::Metadata(_)
        | Output::Addresses(_) => 0,
    };
    let second = if let Output::Pipe(_, FileId(writer)) = finished.output {
        writer
    } else if let Output::Addresses(found) = &finished.output {
        count(found.addresses().len())
    } else if let Output::Files { files, .. } = &finished.output {
        count(files.len())
    } else if let Output::Child(_, pid) = finished.output {
        pid.into()
    } else if let Output::Exit(status) = finished.output {
        ended(status).1
    } else {
        count(finished.output.parts().len())
    };
    let carries = carries(&finished.output);
    let owned = !matches!(
        finished.output,
        Output::None
            | Output::Value(_)
            | Output::File(_)
            | Output::Pipe(..)
            | Output::Child(..)
            | Output::Exit(_)
    );
    // Boxed first: the bytes then stay where they are.
    let buffer = owned.then(|| Box::write(room, charon_buffer(finished.output)));
    let (data, data_len) = buffer
        .as_ref()
        .and_then(|buffer| buffer.0.bytes())
        .filter(|data| !data.is_empty())
        .map_or((ptr::null(), 0), |data| (data.as_ptr(), data.len()));
    charon_completion {
        operation: finished.id.0,
        tag: finished.tag,
        value,
        second,
        data,
        data_len,
        buffer: buffer.map_or(ptr::null_mut(), Box::into_raw),
        outcome,
        effect,
        transferred,
        lost,
        error,
        carries,
        more: finished.more.into(),
    }
}

/// Take the next completion, in the order in which operations end, and wait for it up to
/// `limit_ns` nanoseconds or CHARON_FOREVER. Several threads may wait. Each completion goes to
/// one of them.
///
/// The error is CHARON_ERROR_TIMED_OUT after the limit and CHARON_ERROR_CLOSED after a
/// shutdown once every completion was taken. `*completion` is written only on success.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `out` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_wait(
    engine: *const charon_engine,
    limit_ns: u64,
    out: *mut charon_completion,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        if out.is_null() {
            return Err(invalid());
        }
        let limit = (limit_ns != CHARON_FOREVER).then(|| Duration::from_nanos(limit_ns));
        // First, so that a lack of memory loses no completion.
        let room = fallible::room()?;
        let finished = host.wait(limit)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { out.write(completion(finished, room)) };
        Ok(())
    })
}

/// Release what a completion owns and clear its data. Null, and a second call for the same
/// record, change nothing. It works after charon_engine_free() too.
///
/// # Safety
///
/// `completion` is null, or points to a record from charon_wait() of which no copy was
/// released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn charon_completion_free(completion: *mut charon_completion) {
    // SAFETY: null, or valid for reads and writes as the caller promises.
    let Some(completion) = (unsafe { completion.as_mut() }) else { return };
    completion.data = ptr::null();
    completion.data_len = 0;
    let buffer = core::mem::replace(&mut completion.buffer, ptr::null_mut());
    if !buffer.is_null() {
        // SAFETY: `completion` made it, and nothing else released it.
        drop(unsafe { Box::from_raw(buffer) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_number_is_used_once() {
        let mut numbers = NUMBERS.to_vec();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), NUMBERS.len());
        assert_eq!(number(ErrorKind::Other), CHARON_ERROR_OTHER);
        assert_eq!(number(ErrorKind::FenceFailed), CHARON_ERROR_FENCE_FAILED);
    }
}
