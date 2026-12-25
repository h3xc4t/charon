//! The server end of a named pipe of Windows.

use super::{FileId, Host, HostError};

/// What a client may do with a named pipe, seen from its server.
#[derive(Debug, Clone, Copy)]
pub struct PipeServer {
    /// The server reads.
    pub read: bool,
    /// The server writes.
    pub write: bool,
    /// Fail if the pipe exists already.
    pub first: bool,
}

impl Host {
    /// Create a server end of the named pipe `name`, such as `\\.\pipe\name`, and register it. It
    /// carries bytes and refuses clients of other computers.
    ///
    /// # Errors
    ///
    /// `Unsupported` except on Windows, `InvalidInput` if the server neither reads nor writes or
    /// the name has a zero, and what the system reports.
    #[cfg(windows)]
    pub fn pipe_server(&self, name: &str, server: PipeServer) -> Result<FileId, HostError> {
        let place = self.ask(super::Request::Reserve)?;
        match create(name, server) {
            Ok(pipe) => self.fill(place, Some(pipe)).map(|()| place),
            Err(error) => {
                // It fails only if the engine is gone, and the place with it.
                self.fill(place, None).ok();
                Err(HostError::Engine(error))
            }
        }
    }

    /// Create a server end of a named pipe, which only Windows has.
    ///
    /// # Errors
    ///
    /// Always `Unsupported`.
    #[cfg(not(windows))]
    pub const fn pipe_server(&self, _: &str, _: PipeServer) -> Result<FileId, HostError> {
        Err(HostError::Engine(charon::error::Error::new(charon::error::ErrorKind::Unsupported)))
    }
}

#[cfg(windows)]
fn create(name: &str, server: PipeServer) -> Result<std::fs::File, charon::error::Error> {
    use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

    use charon::error::{Error, ErrorKind};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
        PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
    };

    /// The size of each buffer that the system is asked for.
    const BUFFER: u32 = 64 << 10;

    let access = match (server.read, server.write) {
        (true, true) => PIPE_ACCESS_DUPLEX,
        (true, false) => PIPE_ACCESS_INBOUND,
        (false, true) => PIPE_ACCESS_OUTBOUND,
        (false, false) => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    let first = if server.first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    if name.contains('\0') {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    // UTF-16 has no more units than UTF-8 has bytes.
    let mut wide = crate::fallible::list(name.len().saturating_add(1))?;
    wide.extend(name.encode_utf16().chain([0]));
    #[expect(unsafe_code, reason = "the standard library does not create named pipes")]
    // SAFETY: the name ends with a zero, and null asks for the default security.
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            access | FILE_FLAG_OVERLAPPED | first,
            PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            core::ptr::null(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    #[expect(unsafe_code, reason = "the handle came from the system")]
    // SAFETY: the call returned a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) }.into())
}
