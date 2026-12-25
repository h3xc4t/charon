//! The functions for commands that the caller names by their numbers.

use charon::op::FcntlAccess;

use super::{bytes, charon_engine, charon_error, invalid, submit};
use crate::host::{FileId, HostError, Operation, RawArgument, RawOperation, RawPayload, copy};

/// The command has no argument.
pub const CHARON_ARGUMENT_NONE: u32 = 0;
/// The argument is a number.
pub const CHARON_ARGUMENT_INTEGER: u32 = 1;
/// The argument points to memory that the system reads.
pub const CHARON_ARGUMENT_READ: u32 = 2;
/// The argument points to memory that the system writes.
pub const CHARON_ARGUMENT_WRITE: u32 = 3;
/// The argument points to memory that the system reads and writes.
pub const CHARON_ARGUMENT_READ_WRITE: u32 = 4;

/// `CHARON_ARGUMENT_*`. What the argument does not use is 0 or empty.
pub(crate) fn raw_argument(kind: u32, value: i32, data: &[u8]) -> Result<RawArgument, HostError> {
    let access = match kind {
        CHARON_ARGUMENT_NONE if value == 0 && data.is_empty() => return Ok(RawArgument::None),
        CHARON_ARGUMENT_INTEGER if data.is_empty() => return Ok(RawArgument::Integer(value)),
        CHARON_ARGUMENT_READ => FcntlAccess::Read,
        CHARON_ARGUMENT_WRITE => FcntlAccess::Write,
        CHARON_ARGUMENT_READ_WRITE => FcntlAccess::ReadWrite,
        _ => return Err(invalid()),
    };
    if value != 0 || data.is_empty() {
        return Err(invalid());
    }
    Ok(RawArgument::Memory(copy(data)?, access))
}

/// The bytes of a command of io_uring, which are 16 or 80.
pub(crate) fn raw_payload(bytes: &[u8]) -> Result<RawPayload, HostError> {
    if let Ok(short) = bytes.try_into() {
        return Ok(RawPayload::Short(short));
    }
    bytes.try_into().map(RawPayload::Wide).map_err(|_| invalid())
}

/// Start an `fcntl(2)` command whose argument is a number, or null for none. The completion's
/// `transferred` is what the command returned, as the bits of an `int32_t`.
///
/// It takes the commands that charon knows. CHARON_ERROR_UNSUPPORTED for others, and
/// CHARON_ERROR_INVALID_INPUT for those that take memory or change what the engine relies on, such as
/// F_SETFD and F_DUPFD. A command that may wait needs CHARON_QUIRK_RAW_CONTROL_MAY_BLOCK, and once it
/// runs a cancellation cannot end it. Windows has no such commands.
///
/// # Safety
///
/// As for charon_read(). `value` is null or readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_fcntl(
    engine: *const charon_engine,
    file: u64,
    command: i32,
    value: *const i32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: null or readable, as the caller promises.
        let value = unsafe { value.as_ref() }.copied();
        Ok(Operation::Raw(RawOperation::fcntl(FileId(file), command, value)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start any `fcntl(2)` command. `argument` is one of CHARON_ARGUMENT_*, and tells whether the command
/// gets nothing, `value`, or the address of a copy of `data`, which has at least the size of the
/// command's structure. The completion has what the command returned, as for charon_fcntl(), and the
/// memory after the command as `data`.
///
/// A command that charon does not know needs a library built with `--cfg charon_hazmat` and
/// CHARON_QUIRK_RAW_CONTROL_MAY_BLOCK. Else the error is CHARON_ERROR_UNSUPPORTED. A chain refuses
/// a command with memory.
///
/// # Safety
///
/// As for charon_read(). `data` is null or readable for `len` bytes. The command uses the memory as
/// `argument` tells, and pointers in it are valid until the completion. A command that charon does
/// not know uses no other memory, keeps no pointer, and changes nothing that the engine relies on:
/// O_NONBLOCK, close-on-exec, duplicates of the descriptor, and signals to the process.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unsafe_fcntl(
    engine: *const charon_engine,
    file: u64,
    command: i32,
    argument: u32,
    value: i32,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let argument = raw_argument(argument, value, unsafe { bytes(data, len) }?)?;
        // SAFETY: the caller vouches for the command.
        Ok(Operation::Raw(unsafe { RawOperation::any_fcntl(FileId(file), command, argument) }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start an `ioctl(2)` request. The arguments and the completion are as for charon_unsafe_fcntl().
///
/// It needs a library built with `--cfg charon_hazmat` and CHARON_QUIRK_RAW_CONTROL_MAY_BLOCK. Else
/// the error is CHARON_ERROR_UNSUPPORTED. On Windows `request` is a control code, of which only
/// FSCTL_GET_COMPRESSION with CHARON_ARGUMENT_WRITE is possible.
///
/// # Safety
///
/// As for charon_read(). `data` is null or readable for `len` bytes. The request uses only the memory
/// that `argument` tells, keeps no pointer, and changes nothing that the engine relies on, such as
/// FIONBIO, FIOCLEX and FIOASYNC do. Pointers in the memory are valid until the completion.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unsafe_ioctl(
    engine: *const charon_engine,
    file: u64,
    request: u64,
    argument: u32,
    value: i32,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let argument = raw_argument(argument, value, unsafe { bytes(data, len) }?)?;
        // SAFETY: the caller vouches for the request.
        Ok(Operation::Raw(unsafe { RawOperation::ioctl(FileId(file), request, argument) }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start a command of io_uring to the driver of a file, `IORING_OP_URING_CMD`. `payload` has the 16
/// bytes of the command, or the 80 bytes of `IORING_OP_URING_CMD128`. The driver gets the address and
/// the length of a copy of `data`, if that is not empty. The completion's `transferred` is the result
/// of the command, and its `data` the memory after it.
///
/// It needs a library built with `--cfg charon_hazmat`, and an engine with io_uring. Else the error is
/// CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// As for charon_read(). `payload` and `data` are readable for their lengths. The driver uses only the
/// memory that the command names, none after the completion, and changes nothing that the engine
/// relies on. Pointers in the payload are valid until the completion.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unsafe_uring_command(
    engine: *const charon_engine,
    file: u64,
    command: u32,
    payload: *const u8,
    payload_len: usize,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let payload = raw_payload(unsafe { bytes(payload, payload_len) }?)?;
        // SAFETY: as the caller promises.
        let data = unsafe { bytes(data, len) }?;
        let memory = if data.is_empty() { None } else { Some(copy(data)?) };
        // SAFETY: the caller vouches for the command.
        let raw = unsafe { RawOperation::uring(FileId(file), command, payload, memory) };
        Ok(Operation::Raw(raw))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
