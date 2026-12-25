//! The functions for named pipes of Windows.

use core::ffi::c_char;

use super::{
    CHARON_OPEN_EXCLUSIVE, CHARON_OPEN_READ, CHARON_OPEN_WRITE, bytes, charon_engine, charon_error,
    guarded, host, invalid, submit,
};
use crate::host::{DeviceOperation, FileId, Operation, PipeServer};

/// Create a server end of a named pipe and write its number to `*file`. It is read, written and
/// closed like a file, at CHARON_CURRENT_POSITION. `name` is UTF-8 and starts with "\\\\.\\pipe\\",
/// as C writes it. `flags` are CHARON_OPEN_READ, CHARON_OPEN_WRITE or both, seen from the server,
/// and CHARON_OPEN_EXCLUSIVE to fail if the pipe exists. Each server end serves one client at a
/// time; create more of them to serve several. A client opens the name with charon_file_open().
///
/// The pipe carries bytes and refuses clients of other computers. It has the default security of
/// Windows: programs of the same user can use it, and every user of the computer can read from it.
/// Windows only.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `name` is readable for
/// `name_len` bytes. `file` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_pipe_server(
    engine: *const charon_engine,
    name: *const c_char,
    name_len: usize,
    flags: u32,
    file: *mut u64,
) -> charon_error {
    guarded(|| {
        const KNOWN: u32 = CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_EXCLUSIVE;
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        // SAFETY: as the caller promises.
        let name = unsafe { bytes(name.cast(), name_len) }?;
        let name = core::str::from_utf8(name).map_err(|_| invalid())?;
        let server = PipeServer {
            read: flags & CHARON_OPEN_READ != 0,
            write: flags & CHARON_OPEN_WRITE != 0,
            first: flags & CHARON_OPEN_EXCLUSIVE != 0,
        };
        if file.is_null() || flags & !KNOWN != 0 || !(server.read || server.write) {
            return Err(invalid());
        }
        let id = host.pipe_server(name, server)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { file.write(id.0) };
        Ok(())
    })
}

/// Start to wait until a client opens the pipe of a server end. A client that came before ends the
/// wait at once. Windows only.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_pipe_connect(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Device(DeviceOperation::ConnectPipe(FileId(file))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to disconnect the client of a server end, which can then wait for another. What the client
/// did not read is lost. Windows only.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_pipe_disconnect(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Device(DeviceOperation::DisconnectPipe(FileId(file))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
