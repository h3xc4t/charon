//! Errors, normalised across operating systems.

use core::fmt;

/// Platform-independent classification of a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The operation was cancelled before it finished.
    Canceled,
    /// A deadline passed.
    TimedOut,
    /// The operation could not proceed without blocking.
    WouldBlock,
    /// A signal interrupted the call.
    Interrupted,
    /// The path or object does not exist.
    NotFound,
    /// The caller lacks permission.
    PermissionDenied,
    /// The descriptor is closed or of the wrong type.
    BadDescriptor,
    /// An argument was rejected.
    InvalidInput,
    /// A queue is full; reap completions and retry.
    Busy,
    /// No active backend can run the operation.
    Unsupported,
    /// The other end went away: a send to a closed socket or pipe.
    BrokenPipe,
    /// Nothing listens at the address a connection was attempted to.
    ConnectionRefused,
    /// The peer reset the connection.
    ConnectionReset,
    /// The connection was aborted on this side (by the network stack)
    /// before it was accepted or while it was in use.
    ConnectionAborted,
    /// The socket is not connected.
    NotConnected,
    /// Another socket holds the local address
    /// ([`Bind`](crate::op::SyscallOp::Bind)), or no local port was free.
    AddressInUse,
    /// No local interface has the address
    /// ([`Bind`](crate::op::SyscallOp::Bind)).
    AddressNotAvailable,
    /// The path names an existing entry where none may exist.
    AlreadyExists,
    /// A path component that must be a directory is not one.
    NotADirectory,
    /// The path names a directory where none is allowed.
    IsADirectory,
    /// The directory to remove is not empty.
    DirectoryNotEmpty,
    /// The operation cannot span two file systems (a rename or a
    /// file-range copy between them).
    CrossesDevices,
    /// A temporary failure: the same call may succeed later (a name
    /// server that did not answer, `EAI_AGAIN`).
    TryAgain,
    /// The system has not enough memory for the request (`ENOMEM`; a
    /// commit past the commit limit on Windows).
    OutOfMemory,
    /// A system limit refused the operation: the limit of
    /// mappings (`vm.max_map_count`) for a
    /// [`MemMap`](crate::op::SyscallOp::MemMap); of mappings or data
    /// (`RLIMIT_DATA`) for a [`VmCommit`](crate::op::SyscallOp::VmCommit)
    /// or [`VmDecommit`](crate::op::SyscallOp::VmDecommit); of locked
    /// memory (`RLIMIT_MEMLOCK`) for a
    /// [`SendZeroCopy`](crate::op::SyscallOp::SendZeroCopy) and for
    /// [`Engine::register_slab`](crate::engine::Engine::register_slab); of
    /// file size (`RLIMIT_FSIZE`, or the file system's maximum, `EFBIG`)
    /// for a [`Write`](crate::op::SyscallOp::Write),
    /// [`Fallocate`](crate::op::SyscallOp::Fallocate),
    /// [`CopyFileRange`](crate::op::SyscallOp::CopyFileRange) or
    /// [`Splice`](crate::op::SyscallOp::Splice) (on Unix, the kernel may
    /// end the process with `SIGXFSZ` instead, unless
    /// [`ignore_file_size_signal`](crate::process::ProcessControlBlock::ignore_file_size_signal)
    /// was called); of descriptors (`EMFILE`, `ENFILE`) for any operation.
    /// A failure has [`NoEffect`](crate::op::FailureEffect::NoEffect) by
    /// default. On FreeBSD, opted-in creating or truncating opens on
    /// `EMFILE` and file reservations on `EFBIG` report
    /// [`Uncertain`](crate::op::FailureEffect::Uncertain).
    /// At `submit`, where a
    /// backend could not take the reference it needs (a duplicate of the
    /// descriptor), the operation comes back rejected, intact. Apart from
    /// [`Busy`](Self::Busy), charon's own capacity, and from
    /// [`OutOfMemory`](Self::OutOfMemory), the system's memory; the
    /// operation decides which `ENOMEM` means.
    LimitReached,
    /// The kernel could not reach a byte of a buffer (`EFAULT`): memory
    /// unmapped, or a file mapping truncated under it. A failure of this
    /// kind is always uncertain: a fault while copying out may already
    /// have consumed what was read (a datagram, an eventfd count).
    BadAddress,
    /// Data failed validation or cryptographic authentication (`EBADMSG` on
    /// Unix kTLS receive, or software AEAD / TLS record authentication
    /// failure).
    InvalidData,
    /// The GPU work behind a [`FenceWait`](crate::op::SyscallOp::FenceWait)
    /// failed. [`Error::os_code`] is the driver's code: some use
    /// `ECANCELED` for work lost to a reset, which is still this kind and
    /// never [`Canceled`](Self::Canceled).
    FenceFailed,
    /// Anything else; see [`Error::os_code`].
    Other,
}

/// A failed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    kind: ErrorKind,
    os_code: i32,
}

impl Error {
    /// An error that did not come from the operating system.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind, os_code: 0 }
    }

    /// An error of `kind`, keeping the operating system's `code` where
    /// charon classifies it differently from the usual mapping.
    #[cfg(any(unix, windows))]
    pub(crate) const fn with_os_code(kind: ErrorKind, code: i32) -> Self {
        Self { kind, os_code: code }
    }

    /// The platform-independent classification.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The raw code the operating system reported (`errno` on Unix), or
    /// zero if the error originated in this crate.
    #[must_use]
    pub const fn os_code(&self) -> i32 {
        self.os_code
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.os_code == 0 {
            write!(f, "{:?}", self.kind)
        } else {
            write!(f, "{:?} (os error {})", self.kind, self.os_code)
        }
    }
}

impl core::error::Error for Error {}

// Error types cross threads and outlive their source (guide §14).
const _: () = {
    const fn assert_error<T: core::error::Error + Copy + Send + Sync + 'static>() {}
    assert_error::<Error>();
};

#[cfg(unix)]
impl From<rustix::io::Errno> for Error {
    fn from(errno: rustix::io::Errno) -> Self {
        use rustix::io::Errno;

        /// The kernel's internal restart code (`include/linux/errno.h`).
        #[cfg(target_os = "linux")]
        const ERESTARTSYS: Errno = Errno::from_raw_os_error(512);

        let kind = match errno {
            Errno::CANCELED => ErrorKind::Canceled,
            Errno::TIMEDOUT => ErrorKind::TimedOut,
            #[cfg(target_os = "linux")]
            Errno::TIME => ErrorKind::TimedOut,
            Errno::AGAIN => ErrorKind::WouldBlock,
            Errno::INTR => ErrorKind::Interrupted,
            // `ERESTARTSYS`, which never reaches user space through a
            // system call. Some kernels (7.0.0-aws on GitHub's runners)
            // leak it in the completion of an io_uring operation
            // interrupted in a worker thread, where others report `EINTR`.
            #[cfg(target_os = "linux")]
            ERESTARTSYS => ErrorKind::Interrupted,
            Errno::NOENT => ErrorKind::NotFound,
            Errno::ACCESS | Errno::PERM => ErrorKind::PermissionDenied,
            Errno::BADF => ErrorKind::BadDescriptor,
            Errno::INVAL => ErrorKind::InvalidInput,
            Errno::BUSY => ErrorKind::Busy,
            Errno::NOMEM => ErrorKind::OutOfMemory,
            // The process's descriptors (`RLIMIT_NOFILE`), the system's
            // open files (`fs.file-max`), or the file-size limit
            // (`RLIMIT_FSIZE`, the file system's maximum).
            Errno::MFILE | Errno::NFILE | Errno::FBIG => ErrorKind::LimitReached,
            Errno::NOSYS | Errno::OPNOTSUPP => ErrorKind::Unsupported,
            Errno::PIPE => ErrorKind::BrokenPipe,
            Errno::CONNREFUSED => ErrorKind::ConnectionRefused,
            Errno::CONNRESET => ErrorKind::ConnectionReset,
            Errno::CONNABORTED => ErrorKind::ConnectionAborted,
            Errno::NOTCONN => ErrorKind::NotConnected,
            Errno::ADDRINUSE => ErrorKind::AddressInUse,
            Errno::ADDRNOTAVAIL => ErrorKind::AddressNotAvailable,
            Errno::EXIST => ErrorKind::AlreadyExists,
            Errno::NOTDIR => ErrorKind::NotADirectory,
            Errno::ISDIR => ErrorKind::IsADirectory,
            Errno::NOTEMPTY => ErrorKind::DirectoryNotEmpty,
            Errno::XDEV => ErrorKind::CrossesDevices,
            Errno::FAULT => ErrorKind::BadAddress,
            Errno::BADMSG => ErrorKind::InvalidData,
            _ => ErrorKind::Other,
        };
        Self { kind, os_code: errno.raw_os_error() }
    }
}

#[cfg(windows)]
impl Error {
    /// Classifies a Win32 error code.
    pub(crate) fn from_win32(code: u32) -> Self {
        use windows_sys::Win32::Foundation as F;
        use windows_sys::Win32::Networking::WinSock as W;

        // Winsock's codes are `i32`s; as Win32 codes they are the same
        // numbers, unsigned.
        const WSAHOST_NOT_FOUND: u32 = W::WSAHOST_NOT_FOUND.cast_unsigned();
        const WSANO_DATA: u32 = W::WSANO_DATA.cast_unsigned();
        const WSATRY_AGAIN: u32 = W::WSATRY_AGAIN.cast_unsigned();
        const WSA_E_CANCELLED: u32 = W::WSA_E_CANCELLED.cast_unsigned();
        const WSAECANCELLED: u32 = W::WSAECANCELLED.cast_unsigned();
        const WSAEAFNOSUPPORT: u32 = W::WSAEAFNOSUPPORT.cast_unsigned();
        const WSAEINVAL: u32 = W::WSAEINVAL.cast_unsigned();
        const WSAEFAULT: u32 = W::WSAEFAULT.cast_unsigned();
        const WSAEMFILE: u32 = W::WSAEMFILE.cast_unsigned();
        const WSAEADDRINUSE: u32 = W::WSAEADDRINUSE.cast_unsigned();
        const WSAEADDRNOTAVAIL: u32 = W::WSAEADDRNOTAVAIL.cast_unsigned();
        const WSAECONNREFUSED: u32 = W::WSAECONNREFUSED.cast_unsigned();
        const WSAECONNRESET: u32 = W::WSAECONNRESET.cast_unsigned();
        const WSAECONNABORTED: u32 = W::WSAECONNABORTED.cast_unsigned();
        const WSAENOTCONN: u32 = W::WSAENOTCONN.cast_unsigned();
        const WSAETIMEDOUT: u32 = W::WSAETIMEDOUT.cast_unsigned();

        let kind = match code {
            // Winsock's two for a cancelled name lookup (`GetAddrInfoExW`).
            F::ERROR_OPERATION_ABORTED | WSA_E_CANCELLED | WSAECANCELLED => ErrorKind::Canceled,
            F::ERROR_TIMEOUT | F::WAIT_TIMEOUT | F::ERROR_SEM_TIMEOUT | WSAETIMEDOUT => {
                ErrorKind::TimedOut
            }
            // Winsock's: no such name, or a name with no address.
            F::ERROR_FILE_NOT_FOUND | F::ERROR_PATH_NOT_FOUND | WSAHOST_NOT_FOUND | WSANO_DATA => {
                ErrorKind::NotFound
            }
            F::ERROR_ACCESS_DENIED | F::ERROR_PRIVILEGE_NOT_HELD => ErrorKind::PermissionDenied,
            F::ERROR_INVALID_HANDLE => ErrorKind::BadDescriptor,
            F::ERROR_INVALID_PARAMETER | WSAEAFNOSUPPORT | WSAEINVAL => ErrorKind::InvalidInput,
            F::ERROR_BUSY => ErrorKind::Busy,
            // A lock that would wait, asked to fail at once
            // (`LOCKFILE_FAIL_IMMEDIATELY`), as `EWOULDBLOCK` from `flock`.
            F::ERROR_LOCK_VIOLATION => ErrorKind::WouldBlock,
            F::ERROR_NOT_ENOUGH_MEMORY | F::ERROR_OUTOFMEMORY | F::ERROR_COMMITMENT_LIMIT => {
                ErrorKind::OutOfMemory
            }
            F::ERROR_TOO_MANY_OPEN_FILES | F::ERROR_FILE_TOO_LARGE | WSAEMFILE => {
                ErrorKind::LimitReached
            }
            F::ERROR_NOT_SUPPORTED | F::ERROR_EAS_NOT_SUPPORTED | F::ERROR_INVALID_FUNCTION => {
                ErrorKind::Unsupported
            }
            F::ERROR_BROKEN_PIPE | F::ERROR_NO_DATA => ErrorKind::BrokenPipe,
            F::ERROR_CONNECTION_REFUSED | WSAECONNREFUSED => ErrorKind::ConnectionRefused,
            F::ERROR_NETNAME_DELETED | WSAECONNRESET => ErrorKind::ConnectionReset,
            F::ERROR_CONNECTION_ABORTED | WSAECONNABORTED => ErrorKind::ConnectionAborted,
            F::ERROR_NOT_CONNECTED | WSAENOTCONN => ErrorKind::NotConnected,
            F::ERROR_ADDRESS_ALREADY_ASSOCIATED | WSAEADDRINUSE => ErrorKind::AddressInUse,
            WSAEADDRNOTAVAIL => ErrorKind::AddressNotAvailable,
            F::ERROR_ALREADY_EXISTS | F::ERROR_FILE_EXISTS => ErrorKind::AlreadyExists,
            F::ERROR_DIRECTORY => ErrorKind::NotADirectory,
            F::ERROR_DIR_NOT_EMPTY => ErrorKind::DirectoryNotEmpty,
            F::ERROR_NOT_SAME_DEVICE => ErrorKind::CrossesDevices,
            F::ERROR_NOACCESS | F::ERROR_INVALID_USER_BUFFER | WSAEFAULT => ErrorKind::BadAddress,
            // A name server failed for now.
            WSATRY_AGAIN => ErrorKind::TryAgain,
            _ => ErrorKind::Other,
        };
        Self {
            kind,
            // Win32 codes fit `i32`; anything else is reported as `Other`
            // with a saturated code rather than misread.
            os_code: i32::try_from(code).unwrap_or(i32::MAX),
        }
    }
}

impl From<alloc::collections::TryReserveError> for Error {
    /// [`ErrorKind::OutOfMemory`]: the allocator refused, or the size
    /// overflowed `isize`.
    fn from(_: alloc::collections::TryReserveError) -> Self {
        Self::new(ErrorKind::OutOfMemory)
    }
}

impl From<std::io::Error> for Error {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "io::ErrorKind is foreign and non-exhaustive"
    )]
    fn from(error: std::io::Error) -> Self {
        #[cfg(unix)]
        if let Some(code) = error.raw_os_error() {
            return rustix::io::Errno::from_raw_os_error(code).into();
        }
        #[cfg(windows)]
        if let Some(code) = error.raw_os_error() {
            return Self::from_win32(code.cast_unsigned());
        }
        let kind = match error.kind() {
            std::io::ErrorKind::TimedOut => ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock => ErrorKind::WouldBlock,
            std::io::ErrorKind::Interrupted => ErrorKind::Interrupted,
            std::io::ErrorKind::NotFound => ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            std::io::ErrorKind::Unsupported => ErrorKind::Unsupported,
            std::io::ErrorKind::BrokenPipe => ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionRefused => ErrorKind::ConnectionRefused,
            std::io::ErrorKind::ConnectionReset => ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted => ErrorKind::ConnectionAborted,
            std::io::ErrorKind::NotConnected => ErrorKind::NotConnected,
            std::io::ErrorKind::AddrInUse => ErrorKind::AddressInUse,
            std::io::ErrorKind::AddrNotAvailable => ErrorKind::AddressNotAvailable,
            std::io::ErrorKind::AlreadyExists => ErrorKind::AlreadyExists,
            std::io::ErrorKind::NotADirectory => ErrorKind::NotADirectory,
            std::io::ErrorKind::IsADirectory => ErrorKind::IsADirectory,
            std::io::ErrorKind::DirectoryNotEmpty => ErrorKind::DirectoryNotEmpty,
            std::io::ErrorKind::CrossesDevices => ErrorKind::CrossesDevices,
            std::io::ErrorKind::OutOfMemory => ErrorKind::OutOfMemory,
            std::io::ErrorKind::InvalidData => ErrorKind::InvalidData,
            _ => ErrorKind::Other,
        };
        Self::new(kind)
    }
}

impl From<Error> for std::io::Error {
    /// The system's error if it has a code. Otherwise an error of the closest
    /// kind, whose source is the [`Error`]. A cancellation is
    /// [`Other`](std::io::ErrorKind::Other), since callers repeat what was
    /// [`Interrupted`](std::io::ErrorKind::Interrupted).
    fn from(error: Error) -> Self {
        if error.os_code != 0 {
            return Self::from_raw_os_error(error.os_code);
        }
        let kind = match error.kind {
            ErrorKind::TimedOut => std::io::ErrorKind::TimedOut,
            ErrorKind::WouldBlock => std::io::ErrorKind::WouldBlock,
            ErrorKind::Interrupted => std::io::ErrorKind::Interrupted,
            ErrorKind::NotFound => std::io::ErrorKind::NotFound,
            ErrorKind::PermissionDenied => std::io::ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput => std::io::ErrorKind::InvalidInput,
            ErrorKind::Busy => std::io::ErrorKind::ResourceBusy,
            ErrorKind::Unsupported => std::io::ErrorKind::Unsupported,
            ErrorKind::BrokenPipe => std::io::ErrorKind::BrokenPipe,
            ErrorKind::ConnectionRefused => std::io::ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset => std::io::ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted => std::io::ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected => std::io::ErrorKind::NotConnected,
            ErrorKind::AddressInUse => std::io::ErrorKind::AddrInUse,
            ErrorKind::AddressNotAvailable => std::io::ErrorKind::AddrNotAvailable,
            ErrorKind::AlreadyExists => std::io::ErrorKind::AlreadyExists,
            ErrorKind::NotADirectory => std::io::ErrorKind::NotADirectory,
            ErrorKind::IsADirectory => std::io::ErrorKind::IsADirectory,
            ErrorKind::DirectoryNotEmpty => std::io::ErrorKind::DirectoryNotEmpty,
            ErrorKind::CrossesDevices => std::io::ErrorKind::CrossesDevices,
            ErrorKind::OutOfMemory => std::io::ErrorKind::OutOfMemory,
            ErrorKind::InvalidData => std::io::ErrorKind::InvalidData,
            ErrorKind::Canceled
            | ErrorKind::BadDescriptor
            | ErrorKind::TryAgain
            | ErrorKind::LimitReached
            | ErrorKind::BadAddress
            | ErrorKind::FenceFailed
            | ErrorKind::Other => std::io::ErrorKind::Other,
        };
        Self::new(kind, error)
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/error.rs"]
mod io_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/unit/linux/error.rs"]
mod tests;
