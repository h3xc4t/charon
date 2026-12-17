//! Per-system closed command table and classification for
//! [`SyscallOp::RawFcntl`](crate::op::SyscallOp::RawFcntl)
//! (`docs/options.md`, "Raw controls").
//!
//! Compiled on every target so unit tests, Miri and Kani cover every OS
//! table (`FcntlOs`). Commands in the closed per-system table are T2
//! (`Allowed`, with each pointer argument's direction and minimum byte
//! extent checked at submit by [`admit`]); commands that mutate
//! engine-owned descriptor state (`FD_CLOEXEC`, clearing `O_NONBLOCK`,
//! setting `O_APPEND`, `O_DIRECT` or `O_ASYNC`, duplicating descriptors)
//! or have the kernel send a signal for it (`F_SETOWN`, `F_SETSIG`,
//! `F_NOTIFY`, `F_SETLEASE`) are refused (`GuardedEngineState`); anything
//! outside the table is T3 (`UnknownCommand`): refused, unless
//! `charon::hazmat::unchecked_fcntl` vouches for it. The argument types of
//! [`SyscallOp::RawIoctl`](crate::op::SyscallOp::RawIoctl), which only
//! `charon::hazmat` builds, live here too.

use core::ffi::{c_int, c_void};
use core::ptr::NonNull;

use crate::error::ErrorKind;

/// How the kernel uses the memory a [`FcntlCall`] points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FcntlAccess {
    /// The command reads the memory.
    Read,
    /// The command writes the memory.
    Write,
    /// The command reads and writes the memory.
    ReadWrite,
}

/// One `fcntl(2)` command and its third argument, for
/// [`SyscallOp::RawFcntl`](crate::op::SyscallOp::RawFcntl).
///
/// Commands in charon's per-system table are accepted (others only through
/// `charon::hazmat::unchecked_fcntl`); the table
/// gives each command's argument shape (none, an integer, or memory of at
/// least a given size read or written), checked at submit, and refuses
/// commands that change state the engine relies on. Neither `Clone` nor
/// `Copy`: a pointer argument is vouched for one operation.
#[derive(Debug)]
#[expect(missing_copy_implementations, reason = "a vouched pointer covers one operation")]
pub struct FcntlCall(pub(crate) RawCall);

impl FcntlCall {
    /// A command that takes no argument (`F_GETFL`, `F_GETFD`, ...).
    #[must_use]
    pub const fn void(cmd: c_int) -> Self {
        Self(RawCall { cmd, third: RawArg::Void, arg: FcntlArg::Void, vetting: Vetting::Table })
    }

    /// A command that takes an integer (`F_SETFL`, `F_SETPIPE_SZ`, ...).
    /// The table refuses an integer for a command that takes memory.
    #[must_use]
    pub const fn int(cmd: c_int, value: c_int) -> Self {
        let arg = FcntlArg::Int(crate::num::usize_from(value.cast_unsigned()));
        Self(RawCall { cmd, third: RawArg::Int(value), arg, vetting: Vetting::Table })
    }

    /// A command that reads or writes `len` bytes at `ptr` (`F_GETLK`,
    /// `F_OFD_SETLKW`, ...). The table refuses a length below the
    /// command's structure and a direction the command does not use.
    ///
    /// # Safety
    ///
    /// From the operation's submission until its terminal completion,
    /// `ptr` must be valid for `len` bytes in the direction `access`
    /// names, and so must any pointer stored in that memory which the
    /// command follows. No Rust reference may read memory the command
    /// writes, or write memory it reads, in that time. An `Inline` run
    /// finishes inside `submit`; a blocking command on the pool runs on
    /// another thread, later, and cannot be stopped once it starts.
    #[must_use]
    pub const unsafe fn pointer(
        cmd: c_int,
        ptr: NonNull<u8>,
        len: usize,
        access: FcntlAccess,
    ) -> Self {
        let arg = match access {
            FcntlAccess::Read => FcntlArg::ReadPtr(len),
            FcntlAccess::Write => FcntlArg::WritePtr(len),
            FcntlAccess::ReadWrite => FcntlArg::ReadWritePtr(len),
        };
        Self(RawCall { cmd, third: RawArg::Ptr(ptr.cast()), arg, vetting: Vetting::Table })
    }

    /// The command number.
    #[must_use]
    pub const fn cmd(&self) -> c_int {
        self.0.cmd
    }

    /// The same call, admitted for a command outside the table, which is
    /// then taken to wait (`charon::hazmat::unchecked_fcntl`).
    #[cfg_attr(not(charon_hazmat), expect(dead_code, reason = "only charon::hazmat calls it"))]
    pub(crate) const fn unchecked(self) -> Self {
        Self(RawCall { vetting: Vetting::Hazmat, ..self.0 })
    }
}

/// The third argument of a raw control call, as the system call takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawArg {
    /// None.
    Void,
    /// An integer.
    Int(c_int),
    /// The caller's memory.
    Ptr(NonNull<c_void>),
}

/// Who vouches for a [`RawCall`]'s command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Vetting {
    /// The table: a command outside it is refused.
    Table,
    /// The caller, through `charon::hazmat` (T3): a command outside the
    /// table is admitted, and taken to wait.
    Hazmat,
}

/// A [`FcntlCall`], copied into the driver request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawCall {
    pub(crate) cmd: c_int,
    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(dead_code, reason = "no fcntl(2) binding here; the table is empty")
    )]
    pub(crate) third: RawArg,
    /// What [`admit`] checks against the table.
    pub(crate) arg: FcntlArg,
    /// Whether a command outside the table may run.
    pub(crate) vetting: Vetting,
}

/// The type of `ioctl(2)`'s request on this system: `libc`'s on Linux,
/// where glibc and musl differ, `unsigned long` elsewhere.
#[cfg(target_os = "linux")]
pub type IoctlRequest = libc::Ioctl;
/// The type of `ioctl(2)`'s request on this system: `libc`'s on Linux,
/// where glibc and musl differ, `unsigned long` elsewhere.
#[cfg(not(target_os = "linux"))]
pub type IoctlRequest = core::ffi::c_ulong;

/// One `ioctl(2)` request and its argument, for
/// [`SyscallOp::RawIoctl`](crate::op::SyscallOp::RawIoctl). Only
/// `charon::hazmat::ioctl` makes one (T3). Neither `Clone` nor `Copy`: the
/// caller's word covers one operation.
#[derive(Debug)]
#[expect(missing_copy_implementations, reason = "the caller's word covers one operation")]
pub struct IoctlCall(pub(crate) RawIoctlCall);

impl IoctlCall {
    /// The request number.
    #[must_use]
    pub const fn request(&self) -> IoctlRequest {
        self.0.request
    }
}

/// One `IORING_OP_URING_CMD` command for
/// [`SyscallOp::RawUringCmd`](crate::op::SyscallOp::RawUringCmd): the
/// command number (`cmd_op`) and its payload. Only the
/// `charon::hazmat` command constructors make one (T3). Neither `Clone`
/// nor `Copy`: the caller's word covers one operation.
#[derive(Debug)]
#[expect(missing_copy_implementations, reason = "the caller's word covers one operation")]
pub struct UringCmd {
    pub(crate) cmd_op: u32,
    pub(crate) cmd: UringPayload,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(all(target_os = "linux", charon_hazmat)),
    expect(dead_code, reason = "only Linux hazmat constructs raw commands")
)]
pub(crate) enum UringPayload {
    Short([u8; 16]),
    Wide([u8; 80]),
}

impl UringCmd {
    /// The command number.
    #[must_use]
    pub const fn cmd_op(&self) -> u32 {
        self.cmd_op
    }
}

/// An [`IoctlCall`], copied into the driver request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawIoctlCall {
    pub(crate) request: IoctlRequest,
    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(dead_code, reason = "no ioctl(2) binding here")
    )]
    pub(crate) arg: RawArg,
}

// SAFETY: as for `RawCall`, under `charon::hazmat::ioctl`'s contract.
unsafe impl Send for RawIoctlCall {}
// SAFETY: as for `Send`; shared access only copies the pointer.
unsafe impl Sync for RawIoctlCall {}

// SAFETY: the only pointer is the caller's argument memory, which
// `FcntlCall::pointer`'s contract keeps valid until the terminal
// completion for whichever thread runs the call (the pool's worker).
unsafe impl Send for RawCall {}
// SAFETY: as for `Send`; shared access only copies the pointer.
unsafe impl Sync for RawCall {}

/// The submit check of a [`RawCall`]: whether the command may block, or
/// why it is refused. Refused: a command that changes engine state, or an
/// argument of the wrong shape or too short ([`ErrorKind::InvalidInput`]);
/// a command outside the table ([`ErrorKind::Unsupported`]) unless the
/// caller vouched for it ([`Vetting::Hazmat`]), which admits it as able to
/// wait.
pub(crate) const fn admit(
    os: FcntlOs,
    cmd: i32,
    arg: FcntlArg,
    vetting: Vetting,
) -> Result<bool, ErrorKind> {
    if let (FcntlVerdict::UnknownCommand, Vetting::Hazmat) = (classify(os, cmd, arg), vetting) {
        return Ok(true);
    }
    match classify(os, cmd, arg) {
        FcntlVerdict::Allowed { shape, may_block } if arg_satisfies_shape(arg, shape) => {
            Ok(may_block)
        }
        FcntlVerdict::Allowed { .. } | FcntlVerdict::GuardedEngineState => {
            Err(ErrorKind::InvalidInput)
        }
        FcntlVerdict::UnknownCommand => Err(ErrorKind::Unsupported),
    }
}

/// Operating system whose `fcntl(2)` command table is queried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FcntlOs {
    /// Linux.
    Linux,
    /// FreeBSD.
    FreeBsd,
    /// DragonFly BSD.
    DragonFly,
    /// NetBSD.
    NetBsd,
    /// OpenBSD.
    OpenBsd,
    /// macOS and the other Apple systems.
    Apple,
    /// Any other system: no closed command table is defined.
    Other,
}

impl FcntlOs {
    /// Every [`FcntlOs`] variant.
    pub(crate) const ALL: [Self; 7] = [
        Self::Linux,
        Self::FreeBsd,
        Self::DragonFly,
        Self::NetBsd,
        Self::OpenBsd,
        Self::Apple,
        Self::Other,
    ];

    /// The system this crate is built for.
    pub(crate) const CURRENT: Self = if cfg!(target_os = "linux") {
        Self::Linux
    } else if cfg!(target_os = "freebsd") {
        Self::FreeBsd
    } else if cfg!(target_os = "dragonfly") {
        Self::DragonFly
    } else if cfg!(target_os = "netbsd") {
        Self::NetBsd
    } else if cfg!(target_os = "openbsd") {
        Self::OpenBsd
    } else if cfg!(target_vendor = "apple") {
        Self::Apple
    } else {
        Self::Other
    };
}

/// Expected shape and minimum byte length of a known `fcntl(2)` command's
/// third argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FcntlArgShape {
    /// No third argument.
    Void,
    /// A scalar integer argument (`c_int` / `usize`).
    Int,
    /// A pointer from which the kernel reads at least `usize` bytes.
    ReadPtr(usize),
    /// A pointer into which the kernel writes up to `usize` bytes.
    WritePtr(usize),
    /// A pointer that the kernel both reads from and writes into, of at
    /// least `usize` bytes.
    ReadWritePtr(usize),
}

/// Argument description passed to [`classify`] and
/// [`arg_satisfies_shape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FcntlArg {
    /// No third argument.
    Void,
    /// A scalar integer argument.
    Int(usize),
    /// A readable buffer of `usize` bytes.
    ReadPtr(usize),
    /// A writable buffer of `usize` bytes.
    WritePtr(usize),
    /// A readable and writable buffer of `usize` bytes.
    ReadWritePtr(usize),
}

/// Restriction on a command that can mutate engine-owned descriptor state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum GuardRule {
    /// Unconditionally refused (`F_SETFD`, `F_DUPFD`, `F_DUPFD_CLOEXEC`,
    /// `F_DUP2FD`, `F_DUP2FD_CLOEXEC`, `F_SETNOSIGPIPE`), and the commands
    /// that have the kernel send a signal for the descriptor: `F_SETOWN`,
    /// `F_SETOWN_EX`, `F_SETSIG`, `F_NOTIFY`, and `F_SETLEASE`, which makes
    /// the caller the owner a lease break signals (`SIGIO` by default, whose
    /// default action ends the process).
    Always,
    /// Allowed only when an integer argument keeps every bit of `keep` set
    /// and sets no bit of `forbid` (`F_SETFL`: keep `O_NONBLOCK`; never
    /// `O_APPEND`, which makes a positional write ignore its offset,
    /// `O_DIRECT`, which puts alignment rules on every later transfer, or
    /// `O_ASYNC`, which has the kernel send `SIGIO`, whose default action
    /// ends the process).
    SetFlags {
        /// Bits the new flags must keep.
        keep: usize,
        /// Bits the new flags must not set.
        forbid: usize,
    },
}

/// One entry in a per-system closed `fcntl(2)` command table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FcntlEntry {
    /// Operating-system command number (`F_*`).
    pub(crate) cmd: i32,
    /// Expected argument shape and minimum pointer byte extent.
    pub(crate) shape: FcntlArgShape,
    /// Whether the command may block (`F_SETLKW`, `F_OFD_SETLKW`,
    /// `F_FULLFSYNC`, ...).
    pub(crate) may_block: bool,
    /// Engine-state guard, if any.
    pub(crate) guard: Option<GuardRule>,
}

/// Classification of a `RawFcntl` command for submission and routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FcntlVerdict {
    /// Command is in charon's closed table (T2) and preserves engine state.
    ///
    /// `may_block == true` requires the P8 pool opt-in and never runs
    /// `Inline`.
    Allowed {
        /// Expected argument shape and minimum pointer byte extent.
        shape: FcntlArgShape,
        /// Whether the command may block.
        may_block: bool,
    },
    /// Command would mutate engine-owned descriptor state (`FD_CLOEXEC`,
    /// clearing `O_NONBLOCK`, setting `O_APPEND`, `O_DIRECT` or `O_ASYNC`,
    /// `F_SETNOSIGPIPE`, duplicating descriptors) or have the kernel send a
    /// signal for the descriptor, and is refused with `InvalidInput`.
    GuardedEngineState,
    /// Command is not in charon's closed table (T3 `charon_hazmat`).
    UnknownCommand,
}

/// Linux `fcntl(2)` command numbers and argument sizes.
///
/// Constants omitted by `libc` on glibc targets (`F_SETSIG`, `F_GETSIG`,
/// `F_SETOWN_EX`, `F_GETOWN_EX`, `F_GETOWNER_UIDS`, `F_GET_RW_HINT`,
/// `F_SET_RW_HINT`, `F_GET_FILE_RW_HINT`, `F_SET_FILE_RW_HINT`) come from
/// `<linux/fcntl.h>` and `<bits/fcntl-linux.h>`.
pub(crate) mod linux {
    /// `F_DUPFD` (`<linux/fcntl.h>`).
    #[cfg(target_os = "linux")]
    pub(crate) const F_DUPFD: i32 = libc::F_DUPFD;
    /// `F_DUPFD`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_DUPFD: i32 = 0;

    /// `F_GETFD`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETFD: i32 = libc::F_GETFD;
    /// `F_GETFD`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETFD: i32 = 1;

    /// `F_SETFD`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETFD: i32 = libc::F_SETFD;
    /// `F_SETFD`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETFD: i32 = 2;

    /// `F_GETFL`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETFL: i32 = libc::F_GETFL;
    /// `F_GETFL`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETFL: i32 = 3;

    /// `F_SETFL`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETFL: i32 = libc::F_SETFL;
    /// `F_SETFL`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETFL: i32 = 4;

    /// `F_GETLK`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETLK: i32 = libc::F_GETLK;
    /// `F_GETLK` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETLK: i32 = 5;

    /// `F_SETLK`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETLK: i32 = libc::F_SETLK;
    /// `F_SETLK` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETLK: i32 = 6;

    /// `F_SETLKW`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETLKW: i32 = libc::F_SETLKW;
    /// `F_SETLKW` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETLKW: i32 = 7;

    /// `F_SETOWN`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETOWN: i32 = libc::F_SETOWN;
    /// `F_SETOWN` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETOWN: i32 = 8;

    /// `F_GETOWN`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETOWN: i32 = libc::F_GETOWN;
    /// `F_GETOWN` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETOWN: i32 = 9;

    /// `F_SETSIG` (`<asm-generic/fcntl.h>`).
    pub(crate) const F_SETSIG: i32 = 10;
    /// `F_GETSIG` (`<asm-generic/fcntl.h>`).
    pub(crate) const F_GETSIG: i32 = 11;
    /// `F_SETOWN_EX` (`<bits/fcntl-linux.h>`).
    pub(crate) const F_SETOWN_EX: i32 = 15;
    /// `F_GETOWN_EX` (`<bits/fcntl-linux.h>`).
    pub(crate) const F_GETOWN_EX: i32 = 16;
    /// `F_GETOWNER_UIDS` (`<asm-generic/fcntl.h>`).
    pub(crate) const F_GETOWNER_UIDS: i32 = 17;

    /// `F_OFD_GETLK`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_OFD_GETLK: i32 = libc::F_OFD_GETLK;
    /// `F_OFD_GETLK`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_OFD_GETLK: i32 = 36;

    /// `F_OFD_SETLK`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_OFD_SETLK: i32 = libc::F_OFD_SETLK;
    /// `F_OFD_SETLK`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_OFD_SETLK: i32 = 37;

    /// `F_OFD_SETLKW`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_OFD_SETLKW: i32 = libc::F_OFD_SETLKW;
    /// `F_OFD_SETLKW`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_OFD_SETLKW: i32 = 38;

    /// `F_SETLEASE`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETLEASE: i32 = libc::F_SETLEASE;
    /// `F_SETLEASE`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETLEASE: i32 = 1024;

    /// `F_GETLEASE`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETLEASE: i32 = libc::F_GETLEASE;
    /// `F_GETLEASE`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETLEASE: i32 = 1025;

    /// `F_NOTIFY`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_NOTIFY: i32 = libc::F_NOTIFY;
    /// `F_NOTIFY`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_NOTIFY: i32 = 1026;

    /// `F_DUPFD_CLOEXEC`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = libc::F_DUPFD_CLOEXEC;
    /// `F_DUPFD_CLOEXEC`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 1030;

    /// `F_SETPIPE_SZ`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_SETPIPE_SZ: i32 = libc::F_SETPIPE_SZ;
    /// `F_SETPIPE_SZ`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_SETPIPE_SZ: i32 = 1031;

    /// `F_GETPIPE_SZ`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GETPIPE_SZ: i32 = libc::F_GETPIPE_SZ;
    /// `F_GETPIPE_SZ`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GETPIPE_SZ: i32 = 1032;

    /// `F_ADD_SEALS`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_ADD_SEALS: i32 = libc::F_ADD_SEALS;
    /// `F_ADD_SEALS`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_ADD_SEALS: i32 = 1033;

    /// `F_GET_SEALS`.
    #[cfg(target_os = "linux")]
    pub(crate) const F_GET_SEALS: i32 = libc::F_GET_SEALS;
    /// `F_GET_SEALS`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const F_GET_SEALS: i32 = 1034;

    /// `F_GET_RW_HINT` (`<linux/fcntl.h>`).
    pub(crate) const F_GET_RW_HINT: i32 = 1035;
    /// `F_SET_RW_HINT` (`<linux/fcntl.h>`).
    pub(crate) const F_SET_RW_HINT: i32 = 1036;
    /// `F_GET_FILE_RW_HINT` (`<linux/fcntl.h>`).
    pub(crate) const F_GET_FILE_RW_HINT: i32 = 1037;
    /// `F_SET_FILE_RW_HINT` (`<linux/fcntl.h>`).
    pub(crate) const F_SET_FILE_RW_HINT: i32 = 1038;

    /// `O_NONBLOCK`.
    #[cfg(target_os = "linux")]
    pub(crate) const O_NONBLOCK: usize = crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned());
    /// `O_NONBLOCK` (`asm-generic/fcntl.h`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const O_NONBLOCK: usize = 2048;
    /// `O_APPEND`.
    #[cfg(target_os = "linux")]
    pub(crate) const O_APPEND: usize = crate::num::usize_from(libc::O_APPEND.cast_unsigned());
    /// `O_APPEND` (`asm-generic/fcntl.h`, x86; `aarch64` differs for `O_DIRECT`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const O_APPEND: usize = 0o2000;
    /// `O_ASYNC`.
    #[cfg(target_os = "linux")]
    pub(crate) const O_ASYNC: usize = crate::num::usize_from(libc::O_ASYNC.cast_unsigned());
    /// `O_ASYNC` (`asm-generic/fcntl.h`, x86; `aarch64` differs for `O_DIRECT`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const O_ASYNC: usize = 0o20000;
    /// `O_DIRECT`.
    #[cfg(target_os = "linux")]
    pub(crate) const O_DIRECT: usize = crate::num::usize_from(libc::O_DIRECT.cast_unsigned());
    /// `O_DIRECT` (`asm-generic/fcntl.h`, x86; `aarch64` differs for `O_DIRECT`).
    #[cfg(not(target_os = "linux"))]
    pub(crate) const O_DIRECT: usize = 0o40000;

    /// Size of `struct flock`.
    #[cfg(target_os = "linux")]
    pub(crate) const FLOCK_SIZE: usize = size_of::<libc::flock>();
    /// Size of 64-bit Linux `struct flock`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const FLOCK_SIZE: usize = 32;

    /// Size of `struct f_owner_ex { enum __pid_type type; pid_t pid; }`.
    pub(crate) const F_OWNER_EX_SIZE: usize = 8;

    /// Size of `uid_t[2]` for `F_GETOWNER_UIDS`.
    #[cfg(target_os = "linux")]
    pub(crate) const UIDS_SIZE: usize = size_of::<[libc::uid_t; 2]>();
    /// Size of `uid_t[2]` for `F_GETOWNER_UIDS`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const UIDS_SIZE: usize = 8;

    /// Size of `u64` write lifetime hints (`F_{GET,SET}_*_RW_HINT`).
    pub(crate) const RW_HINT_SIZE: usize = size_of::<u64>();

    #[cfg(target_os = "linux")]
    const _: () = {
        assert!(libc::O_NONBLOCK > 0);
        assert!(size_of::<[libc::c_int; 2]>() == F_OWNER_EX_SIZE);
    };

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    const _: () = {
        assert!(F_GETLK == 5 && F_SETLK == 6 && F_SETLKW == 7);
        assert!(F_SETOWN == 8 && F_GETOWN == 9);
        assert!(O_NONBLOCK == 2048);
        assert!(FLOCK_SIZE == 32);
        assert!(O_APPEND == 0o2000 && O_ASYNC == 0o20000);
    };
}

/// FreeBSD `fcntl(2)` command numbers and argument sizes.
pub(crate) mod freebsd {
    /// `F_DUPFD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_DUPFD: i32 = libc::F_DUPFD;
    /// `F_DUPFD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_DUPFD: i32 = 0;

    /// `F_GETFD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_GETFD: i32 = libc::F_GETFD;
    /// `F_GETFD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_GETFD: i32 = 1;

    /// `F_SETFD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_SETFD: i32 = libc::F_SETFD;
    /// `F_SETFD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_SETFD: i32 = 2;

    /// `F_GETFL`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_GETFL: i32 = libc::F_GETFL;
    /// `F_GETFL`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_GETFL: i32 = 3;

    /// `F_SETFL`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_SETFL: i32 = libc::F_SETFL;
    /// `F_SETFL`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_SETFL: i32 = 4;

    /// `F_GETOWN`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_GETOWN: i32 = libc::F_GETOWN;
    /// `F_GETOWN`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_GETOWN: i32 = 5;

    /// `F_SETOWN`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_SETOWN: i32 = libc::F_SETOWN;
    /// `F_SETOWN`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_SETOWN: i32 = 6;

    /// `F_DUP2FD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_DUP2FD: i32 = libc::F_DUP2FD;
    /// `F_DUP2FD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_DUP2FD: i32 = 10;

    /// `F_GETLK`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_GETLK: i32 = libc::F_GETLK;
    /// `F_GETLK`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_GETLK: i32 = 11;

    /// `F_SETLK`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_SETLK: i32 = libc::F_SETLK;
    /// `F_SETLK`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_SETLK: i32 = 12;

    /// `F_SETLKW`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_SETLKW: i32 = libc::F_SETLKW;
    /// `F_SETLKW`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_SETLKW: i32 = 13;

    /// `F_READAHEAD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_READAHEAD: i32 = libc::F_READAHEAD;
    /// `F_READAHEAD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_READAHEAD: i32 = 15;

    /// `F_RDAHEAD`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_RDAHEAD: i32 = libc::F_RDAHEAD;
    /// `F_RDAHEAD`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_RDAHEAD: i32 = 16;

    /// `F_DUPFD_CLOEXEC`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = libc::F_DUPFD_CLOEXEC;
    /// `F_DUPFD_CLOEXEC`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 17;

    /// `F_DUP2FD_CLOEXEC`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_DUP2FD_CLOEXEC: i32 = libc::F_DUP2FD_CLOEXEC;
    /// `F_DUP2FD_CLOEXEC`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_DUP2FD_CLOEXEC: i32 = 18;

    /// `F_ADD_SEALS`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_ADD_SEALS: i32 = libc::F_ADD_SEALS;
    /// `F_ADD_SEALS`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_ADD_SEALS: i32 = 19;

    /// `F_GET_SEALS`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const F_GET_SEALS: i32 = libc::F_GET_SEALS;
    /// `F_GET_SEALS`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const F_GET_SEALS: i32 = 20;

    /// `O_NONBLOCK`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const O_NONBLOCK: usize = crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned());
    /// `O_NONBLOCK`.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const O_NONBLOCK: usize = 0x4;
    /// `O_APPEND`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const O_APPEND: usize = crate::num::usize_from(libc::O_APPEND.cast_unsigned());
    /// `O_APPEND` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const O_APPEND: usize = 0x8;
    /// `O_ASYNC`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const O_ASYNC: usize = crate::num::usize_from(libc::O_ASYNC.cast_unsigned());
    /// `O_ASYNC` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const O_ASYNC: usize = 0x40;
    /// `O_DIRECT`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const O_DIRECT: usize = crate::num::usize_from(libc::O_DIRECT.cast_unsigned());
    /// `O_DIRECT` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const O_DIRECT: usize = 0x0001_0000;

    /// Size of `struct flock`.
    #[cfg(target_os = "freebsd")]
    pub(crate) const FLOCK_SIZE: usize = size_of::<libc::flock>();
    /// Size of FreeBSD `struct flock` (`l_start`, `l_len`, `l_pid`,
    /// `l_type`, `l_whence`, `l_sysid`).
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) const FLOCK_SIZE: usize = 32;

    #[cfg(target_os = "freebsd")]
    const _: () = {
        assert!(libc::O_NONBLOCK > 0);
        assert!(O_NONBLOCK == 0x4);
        assert!(FLOCK_SIZE == 32);
    };
}

/// DragonFly BSD `fcntl(2)` command numbers and argument sizes.
pub(crate) mod dragonfly {
    /// `F_DUPFD`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_DUPFD: i32 = libc::F_DUPFD;
    /// `F_DUPFD`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_DUPFD: i32 = 0;

    /// `F_GETFD`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_GETFD: i32 = libc::F_GETFD;
    /// `F_GETFD`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_GETFD: i32 = 1;

    /// `F_SETFD`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_SETFD: i32 = libc::F_SETFD;
    /// `F_SETFD`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_SETFD: i32 = 2;

    /// `F_GETFL`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_GETFL: i32 = libc::F_GETFL;
    /// `F_GETFL`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_GETFL: i32 = 3;

    /// `F_SETFL`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_SETFL: i32 = libc::F_SETFL;
    /// `F_SETFL`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_SETFL: i32 = 4;

    /// `F_GETOWN`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_GETOWN: i32 = libc::F_GETOWN;
    /// `F_GETOWN`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_GETOWN: i32 = 5;

    /// `F_SETOWN`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_SETOWN: i32 = libc::F_SETOWN;
    /// `F_SETOWN`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_SETOWN: i32 = 6;

    /// `F_GETLK`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_GETLK: i32 = libc::F_GETLK;
    /// `F_GETLK`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_GETLK: i32 = 7;

    /// `F_SETLK`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_SETLK: i32 = libc::F_SETLK;
    /// `F_SETLK`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_SETLK: i32 = 8;

    /// `F_SETLKW`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_SETLKW: i32 = libc::F_SETLKW;
    /// `F_SETLKW`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_SETLKW: i32 = 9;

    /// `F_DUP2FD`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_DUP2FD: i32 = libc::F_DUP2FD;
    /// `F_DUP2FD`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_DUP2FD: i32 = 10;

    /// `F_DUPFD_CLOEXEC`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = libc::F_DUPFD_CLOEXEC;
    /// `F_DUPFD_CLOEXEC`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 17;

    /// `F_DUP2FD_CLOEXEC`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_DUP2FD_CLOEXEC: i32 = libc::F_DUP2FD_CLOEXEC;
    /// `F_DUP2FD_CLOEXEC`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_DUP2FD_CLOEXEC: i32 = 18;

    /// `F_GETPATH`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const F_GETPATH: i32 = libc::F_GETPATH;
    /// `F_GETPATH`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const F_GETPATH: i32 = 19;

    /// `O_NONBLOCK`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const O_NONBLOCK: usize = crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned());
    /// `O_NONBLOCK`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const O_NONBLOCK: usize = 0x4;
    /// `O_APPEND`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const O_APPEND: usize = crate::num::usize_from(libc::O_APPEND.cast_unsigned());
    /// `O_APPEND` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const O_APPEND: usize = 0x8;
    /// `O_ASYNC`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const O_ASYNC: usize = crate::num::usize_from(libc::O_ASYNC.cast_unsigned());
    /// `O_ASYNC` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const O_ASYNC: usize = 0x40;
    /// `O_DIRECT`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const O_DIRECT: usize = crate::num::usize_from(libc::O_DIRECT.cast_unsigned());
    /// `O_DIRECT` (`<sys/fcntl.h>`).
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const O_DIRECT: usize = 0x0001_0000;

    /// Size of `struct flock`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const FLOCK_SIZE: usize = size_of::<libc::flock>();
    /// Size of DragonFly `struct flock`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const FLOCK_SIZE: usize = 24;

    /// `MAXPATHLEN` buffer required by `F_GETPATH`.
    #[cfg(target_os = "dragonfly")]
    pub(crate) const MAXPATHLEN: usize = crate::num::usize_from(libc::MAXPATHLEN.cast_unsigned());
    /// `MAXPATHLEN` buffer required by `F_GETPATH`.
    #[cfg(not(target_os = "dragonfly"))]
    pub(crate) const MAXPATHLEN: usize = 1024;

    #[cfg(target_os = "dragonfly")]
    const _: () = {
        assert!(libc::O_NONBLOCK > 0);
        assert!(libc::MAXPATHLEN > 0);
    };
}

/// NetBSD `fcntl(2)` command numbers and argument sizes from
/// `sys/fcntl.h`, checked against `libc` on that target.
pub(crate) mod netbsd {
    /// `F_DUPFD`.
    pub(crate) const F_DUPFD: i32 = 0;
    /// `F_GETFD`.
    pub(crate) const F_GETFD: i32 = 1;
    /// `F_SETFD`.
    pub(crate) const F_SETFD: i32 = 2;
    /// `F_GETFL`.
    pub(crate) const F_GETFL: i32 = 3;
    /// `F_SETFL`.
    pub(crate) const F_SETFL: i32 = 4;
    /// `F_GETOWN`.
    pub(crate) const F_GETOWN: i32 = 5;
    /// `F_SETOWN`.
    pub(crate) const F_SETOWN: i32 = 6;
    /// `F_GETLK`.
    pub(crate) const F_GETLK: i32 = 7;
    /// `F_SETLK`.
    pub(crate) const F_SETLK: i32 = 8;
    /// `F_SETLKW`.
    pub(crate) const F_SETLKW: i32 = 9;
    /// `F_DUPFD_CLOEXEC`.
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 12;
    /// `F_GETNOSIGPIPE`.
    pub(crate) const F_GETNOSIGPIPE: i32 = 13;
    /// `F_SETNOSIGPIPE`.
    pub(crate) const F_SETNOSIGPIPE: i32 = 14;
    /// `F_GETPATH`.
    pub(crate) const F_GETPATH: i32 = 15;
    /// `O_NONBLOCK`.
    pub(crate) const O_NONBLOCK: usize = 0x4;
    /// `O_APPEND`.
    pub(crate) const O_APPEND: usize = 0x8;
    /// `O_ASYNC`.
    pub(crate) const O_ASYNC: usize = 0x40;
    /// `O_DIRECT`.
    pub(crate) const O_DIRECT: usize = 0x0008_0000;
    /// Size of `struct flock`.
    pub(crate) const FLOCK_SIZE: usize = 24;
    /// `MAXPATHLEN` buffer required by `F_GETPATH`.
    pub(crate) const MAXPATHLEN: usize = 1024;

    #[cfg(target_os = "netbsd")]
    const _: () = {
        assert!(F_DUPFD == libc::F_DUPFD);
        assert!(F_GETFD == libc::F_GETFD);
        assert!(F_SETFD == libc::F_SETFD);
        assert!(F_GETFL == libc::F_GETFL);
        assert!(F_SETFL == libc::F_SETFL);
        assert!(F_GETOWN == libc::F_GETOWN);
        assert!(F_SETOWN == libc::F_SETOWN);
        assert!(F_GETLK == libc::F_GETLK);
        assert!(F_SETLK == libc::F_SETLK);
        assert!(F_SETLKW == libc::F_SETLKW);
        assert!(F_DUPFD_CLOEXEC == libc::F_DUPFD_CLOEXEC);
        assert!(F_GETNOSIGPIPE == libc::F_GETNOSIGPIPE);
        assert!(F_SETNOSIGPIPE == libc::F_SETNOSIGPIPE);
        assert!(F_GETPATH == libc::F_GETPATH);
        assert!(O_NONBLOCK == crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned()));
        assert!(O_APPEND == crate::num::usize_from(libc::O_APPEND.cast_unsigned()));
        assert!(O_ASYNC == crate::num::usize_from(libc::O_ASYNC.cast_unsigned()));
        assert!(O_DIRECT == crate::num::usize_from(libc::O_DIRECT.cast_unsigned()));
        assert!(FLOCK_SIZE == size_of::<libc::flock>());
        assert!(MAXPATHLEN == crate::num::usize_from(libc::PATH_MAX.cast_unsigned()));
    };
}

/// OpenBSD `fcntl(2)` command numbers and argument sizes from
/// `sys/fcntl.h`, checked against `libc` on that target.
pub(crate) mod openbsd {
    /// `F_DUPFD`.
    pub(crate) const F_DUPFD: i32 = 0;
    /// `F_GETFD`.
    pub(crate) const F_GETFD: i32 = 1;
    /// `F_SETFD`.
    pub(crate) const F_SETFD: i32 = 2;
    /// `F_GETFL`.
    pub(crate) const F_GETFL: i32 = 3;
    /// `F_SETFL`.
    pub(crate) const F_SETFL: i32 = 4;
    /// `F_GETOWN`.
    pub(crate) const F_GETOWN: i32 = 5;
    /// `F_SETOWN`.
    pub(crate) const F_SETOWN: i32 = 6;
    /// `F_GETLK`.
    pub(crate) const F_GETLK: i32 = 7;
    /// `F_SETLK`.
    pub(crate) const F_SETLK: i32 = 8;
    /// `F_SETLKW`.
    pub(crate) const F_SETLKW: i32 = 9;
    /// `F_DUPFD_CLOEXEC`.
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 10;
    /// `O_NONBLOCK`.
    pub(crate) const O_NONBLOCK: usize = 0x4;
    /// `O_APPEND`.
    pub(crate) const O_APPEND: usize = 0x8;
    /// `O_ASYNC`.
    pub(crate) const O_ASYNC: usize = 0x40;
    /// Size of `struct flock`.
    pub(crate) const FLOCK_SIZE: usize = 24;

    #[cfg(target_os = "openbsd")]
    const _: () = {
        assert!(F_DUPFD == libc::F_DUPFD);
        assert!(F_GETFD == libc::F_GETFD);
        assert!(F_SETFD == libc::F_SETFD);
        assert!(F_GETFL == libc::F_GETFL);
        assert!(F_SETFL == libc::F_SETFL);
        assert!(F_GETOWN == libc::F_GETOWN);
        assert!(F_SETOWN == libc::F_SETOWN);
        assert!(F_GETLK == libc::F_GETLK);
        assert!(F_SETLK == libc::F_SETLK);
        assert!(F_SETLKW == libc::F_SETLKW);
        assert!(F_DUPFD_CLOEXEC == libc::F_DUPFD_CLOEXEC);
        assert!(O_NONBLOCK == crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned()));
        assert!(O_APPEND == crate::num::usize_from(libc::O_APPEND.cast_unsigned()));
        assert!(O_ASYNC == crate::num::usize_from(libc::O_ASYNC.cast_unsigned()));
        assert!(FLOCK_SIZE == size_of::<libc::flock>());
    };
}

/// Apple (`macOS` and siblings) `fcntl(2)` command numbers and argument sizes.
pub(crate) mod apple {
    /// `F_DUPFD`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_DUPFD: i32 = libc::F_DUPFD;
    /// `F_DUPFD`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_DUPFD: i32 = 0;

    /// `F_GETFD`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETFD: i32 = libc::F_GETFD;
    /// `F_GETFD`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETFD: i32 = 1;

    /// `F_SETFD`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETFD: i32 = libc::F_SETFD;
    /// `F_SETFD`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETFD: i32 = 2;

    /// `F_GETFL`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETFL: i32 = libc::F_GETFL;
    /// `F_GETFL`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETFL: i32 = 3;

    /// `F_SETFL`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETFL: i32 = libc::F_SETFL;
    /// `F_SETFL`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETFL: i32 = 4;

    /// `F_GETOWN`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETOWN: i32 = libc::F_GETOWN;
    /// `F_GETOWN`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETOWN: i32 = 5;

    /// `F_SETOWN`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETOWN: i32 = libc::F_SETOWN;
    /// `F_SETOWN`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETOWN: i32 = 6;

    /// `F_GETLK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETLK: i32 = libc::F_GETLK;
    /// `F_GETLK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETLK: i32 = 7;

    /// `F_SETLK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETLK: i32 = libc::F_SETLK;
    /// `F_SETLK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETLK: i32 = 8;

    /// `F_SETLKW`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETLKW: i32 = libc::F_SETLKW;
    /// `F_SETLKW`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETLKW: i32 = 9;

    /// `F_PREALLOCATE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_PREALLOCATE: i32 = libc::F_PREALLOCATE;
    /// `F_PREALLOCATE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_PREALLOCATE: i32 = 42;

    /// `F_RDADVISE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_RDADVISE: i32 = libc::F_RDADVISE;
    /// `F_RDADVISE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_RDADVISE: i32 = 44;

    /// `F_RDAHEAD`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_RDAHEAD: i32 = libc::F_RDAHEAD;
    /// `F_RDAHEAD`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_RDAHEAD: i32 = 45;

    /// `F_NOCACHE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_NOCACHE: i32 = libc::F_NOCACHE;
    /// `F_NOCACHE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_NOCACHE: i32 = 48;

    /// `F_GETPATH`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETPATH: i32 = libc::F_GETPATH;
    /// `F_GETPATH`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETPATH: i32 = 50;

    /// `F_FULLFSYNC`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_FULLFSYNC: i32 = libc::F_FULLFSYNC;
    /// `F_FULLFSYNC`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_FULLFSYNC: i32 = 51;

    /// `F_GLOBAL_NOCACHE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GLOBAL_NOCACHE: i32 = libc::F_GLOBAL_NOCACHE;
    /// `F_GLOBAL_NOCACHE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GLOBAL_NOCACHE: i32 = 55;

    /// `F_NODIRECT`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_NODIRECT: i32 = libc::F_NODIRECT;
    /// `F_NODIRECT`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_NODIRECT: i32 = 62;

    /// `F_DUPFD_CLOEXEC`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = libc::F_DUPFD_CLOEXEC;
    /// `F_DUPFD_CLOEXEC`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_DUPFD_CLOEXEC: i32 = 67;

    /// `F_SETNOSIGPIPE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SETNOSIGPIPE: i32 = libc::F_SETNOSIGPIPE;
    /// `F_SETNOSIGPIPE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SETNOSIGPIPE: i32 = 73;

    /// `F_GETNOSIGPIPE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETNOSIGPIPE: i32 = libc::F_GETNOSIGPIPE;
    /// `F_GETNOSIGPIPE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETNOSIGPIPE: i32 = 74;

    /// `F_BARRIERFSYNC`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_BARRIERFSYNC: i32 = libc::F_BARRIERFSYNC;
    /// `F_BARRIERFSYNC`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_BARRIERFSYNC: i32 = 85;

    /// `F_OFD_SETLK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_OFD_SETLK: i32 = libc::F_OFD_SETLK;
    /// `F_OFD_SETLK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_OFD_SETLK: i32 = 90;

    /// `F_OFD_SETLKW`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_OFD_SETLKW: i32 = libc::F_OFD_SETLKW;
    /// `F_OFD_SETLKW`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_OFD_SETLKW: i32 = 91;

    /// `F_OFD_GETLK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_OFD_GETLK: i32 = libc::F_OFD_GETLK;
    /// `F_OFD_GETLK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_OFD_GETLK: i32 = 92;

    /// `F_PUNCHHOLE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_PUNCHHOLE: i32 = libc::F_PUNCHHOLE;
    /// `F_PUNCHHOLE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_PUNCHHOLE: i32 = 99;

    /// `F_TRIM_ACTIVE_FILE`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_TRIM_ACTIVE_FILE: i32 = libc::F_TRIM_ACTIVE_FILE;
    /// `F_TRIM_ACTIVE_FILE`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_TRIM_ACTIVE_FILE: i32 = 100;

    /// `F_SPECULATIVE_READ`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_SPECULATIVE_READ: i32 = libc::F_SPECULATIVE_READ;
    /// `F_SPECULATIVE_READ`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_SPECULATIVE_READ: i32 = 101;

    /// `F_GETPATH_NOFIRMLINK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const F_GETPATH_NOFIRMLINK: i32 = libc::F_GETPATH_NOFIRMLINK;
    /// `F_GETPATH_NOFIRMLINK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const F_GETPATH_NOFIRMLINK: i32 = 102;

    /// `O_NONBLOCK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const O_NONBLOCK: usize = crate::num::usize_from(libc::O_NONBLOCK.cast_unsigned());
    /// `O_NONBLOCK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const O_NONBLOCK: usize = 0x4;
    /// `O_APPEND`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const O_APPEND: usize = crate::num::usize_from(libc::O_APPEND.cast_unsigned());
    /// `O_APPEND` (`<sys/fcntl.h>`).
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const O_APPEND: usize = 0x8;
    /// `O_ASYNC`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const O_ASYNC: usize = crate::num::usize_from(libc::O_ASYNC.cast_unsigned());
    /// `O_ASYNC` (`<sys/fcntl.h>`).
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const O_ASYNC: usize = 0x40;

    /// Size of `struct flock`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const FLOCK_SIZE: usize = size_of::<libc::flock>();
    /// Size of Apple `struct flock`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const FLOCK_SIZE: usize = 24;

    /// Size of `struct fstore_t`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const FSTORE_SIZE: usize = size_of::<libc::fstore_t>();
    /// Size of Apple `struct fstore_t`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const FSTORE_SIZE: usize = 32;

    /// Size of `struct radvisory`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const RADVISORY_SIZE: usize = size_of::<libc::radvisory>();
    /// Size of Apple `struct radvisory`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const RADVISORY_SIZE: usize = 16;

    /// Size of `struct fpunchhole_t`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const FPUNCHHOLE_SIZE: usize = size_of::<libc::fpunchhole_t>();
    /// Size of Apple `struct fpunchhole_t`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const FPUNCHHOLE_SIZE: usize = 24;

    /// Size of `struct ftrimactivefile_t`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const FTRIMACTIVEFILE_SIZE: usize = size_of::<libc::ftrimactivefile_t>();
    /// Size of Apple `struct ftrimactivefile_t`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const FTRIMACTIVEFILE_SIZE: usize = 16;

    /// Size of `struct fspecread_t`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const FSPECREAD_SIZE: usize = size_of::<libc::fspecread_t>();
    /// Size of Apple `struct fspecread_t`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const FSPECREAD_SIZE: usize = 24;

    /// `MAXPATHLEN` buffer required by `F_GETPATH` and
    /// `F_GETPATH_NOFIRMLINK`.
    #[cfg(target_vendor = "apple")]
    pub(crate) const MAXPATHLEN: usize = crate::num::usize_from(libc::MAXPATHLEN.cast_unsigned());
    /// `MAXPATHLEN` buffer required by `F_GETPATH` and
    /// `F_GETPATH_NOFIRMLINK`.
    #[cfg(not(target_vendor = "apple"))]
    pub(crate) const MAXPATHLEN: usize = 1024;

    #[cfg(target_vendor = "apple")]
    const _: () = {
        assert!(libc::O_NONBLOCK > 0);
        assert!(libc::MAXPATHLEN > 0);
        assert!(O_NONBLOCK == 0x4);
        assert!(FLOCK_SIZE == 24);
        assert!(FSTORE_SIZE == 32);
        assert!(RADVISORY_SIZE == 16);
        assert!(FPUNCHHOLE_SIZE == 24);
        assert!(FTRIMACTIVEFILE_SIZE == 16);
        assert!(FSPECREAD_SIZE == 24);
        assert!(MAXPATHLEN == 1024);
    };
}

const fn allowed(cmd: i32, shape: FcntlArgShape, may_block: bool) -> FcntlEntry {
    FcntlEntry { cmd, shape, may_block, guard: None }
}

const fn guarded(cmd: i32, shape: FcntlArgShape, guard: GuardRule) -> FcntlEntry {
    FcntlEntry { cmd, shape, may_block: false, guard: Some(guard) }
}

/// Closed Linux `fcntl(2)` command table.
pub(crate) const LINUX_COMMANDS: &[FcntlEntry] = &[
    guarded(linux::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_GETFD, FcntlArgShape::Void, false),
    guarded(linux::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        linux::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags {
            keep: linux::O_NONBLOCK,
            forbid: linux::O_APPEND | linux::O_DIRECT | linux::O_ASYNC,
        },
    ),
    allowed(linux::F_GETLK, FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE), false),
    allowed(linux::F_SETLK, FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), false),
    allowed(linux::F_SETLKW, FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), true),
    guarded(linux::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_GETOWN, FcntlArgShape::Void, false),
    guarded(linux::F_SETSIG, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_GETSIG, FcntlArgShape::Void, false),
    guarded(linux::F_SETOWN_EX, FcntlArgShape::ReadPtr(linux::F_OWNER_EX_SIZE), GuardRule::Always),
    allowed(linux::F_GETOWN_EX, FcntlArgShape::WritePtr(linux::F_OWNER_EX_SIZE), false),
    allowed(linux::F_GETOWNER_UIDS, FcntlArgShape::WritePtr(linux::UIDS_SIZE), false),
    allowed(linux::F_OFD_GETLK, FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE), false),
    allowed(linux::F_OFD_SETLK, FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), false),
    allowed(linux::F_OFD_SETLKW, FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), true),
    guarded(linux::F_SETLEASE, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_GETLEASE, FcntlArgShape::Void, false),
    guarded(linux::F_NOTIFY, FcntlArgShape::Int, GuardRule::Always),
    guarded(linux::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    allowed(linux::F_SETPIPE_SZ, FcntlArgShape::Int, false),
    allowed(linux::F_GETPIPE_SZ, FcntlArgShape::Void, false),
    allowed(linux::F_ADD_SEALS, FcntlArgShape::Int, false),
    allowed(linux::F_GET_SEALS, FcntlArgShape::Void, false),
    // `F_GET*_RW_HINT` writes a `u64` out; `F_SET*_RW_HINT` reads a `u64` in.
    allowed(linux::F_GET_RW_HINT, FcntlArgShape::WritePtr(linux::RW_HINT_SIZE), false),
    allowed(linux::F_SET_RW_HINT, FcntlArgShape::ReadPtr(linux::RW_HINT_SIZE), false),
    allowed(linux::F_GET_FILE_RW_HINT, FcntlArgShape::WritePtr(linux::RW_HINT_SIZE), false),
    allowed(linux::F_SET_FILE_RW_HINT, FcntlArgShape::ReadPtr(linux::RW_HINT_SIZE), false),
];

/// Closed FreeBSD `fcntl(2)` command table.
pub(crate) const FREEBSD_COMMANDS: &[FcntlEntry] = &[
    guarded(freebsd::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(freebsd::F_GETFD, FcntlArgShape::Void, false),
    guarded(freebsd::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(freebsd::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        freebsd::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags {
            keep: freebsd::O_NONBLOCK,
            forbid: freebsd::O_APPEND | freebsd::O_DIRECT | freebsd::O_ASYNC,
        },
    ),
    allowed(freebsd::F_GETOWN, FcntlArgShape::Void, false),
    guarded(freebsd::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    guarded(freebsd::F_DUP2FD, FcntlArgShape::Int, GuardRule::Always),
    allowed(freebsd::F_GETLK, FcntlArgShape::ReadWritePtr(freebsd::FLOCK_SIZE), false),
    allowed(freebsd::F_SETLK, FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE), false),
    allowed(freebsd::F_SETLKW, FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE), true),
    allowed(freebsd::F_READAHEAD, FcntlArgShape::Int, false),
    allowed(freebsd::F_RDAHEAD, FcntlArgShape::Int, false),
    guarded(freebsd::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    guarded(freebsd::F_DUP2FD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    allowed(freebsd::F_ADD_SEALS, FcntlArgShape::Int, false),
    allowed(freebsd::F_GET_SEALS, FcntlArgShape::Void, false),
];

/// Closed DragonFly BSD `fcntl(2)` command table.
pub(crate) const DRAGONFLY_COMMANDS: &[FcntlEntry] = &[
    guarded(dragonfly::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(dragonfly::F_GETFD, FcntlArgShape::Void, false),
    guarded(dragonfly::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(dragonfly::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        dragonfly::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags {
            keep: dragonfly::O_NONBLOCK,
            forbid: dragonfly::O_APPEND | dragonfly::O_DIRECT | dragonfly::O_ASYNC,
        },
    ),
    allowed(dragonfly::F_GETOWN, FcntlArgShape::Void, false),
    guarded(dragonfly::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    allowed(dragonfly::F_GETLK, FcntlArgShape::ReadWritePtr(dragonfly::FLOCK_SIZE), false),
    allowed(dragonfly::F_SETLK, FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE), false),
    allowed(dragonfly::F_SETLKW, FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE), true),
    guarded(dragonfly::F_DUP2FD, FcntlArgShape::Int, GuardRule::Always),
    guarded(dragonfly::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    guarded(dragonfly::F_DUP2FD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    allowed(dragonfly::F_GETPATH, FcntlArgShape::WritePtr(dragonfly::MAXPATHLEN), false),
];

/// Closed NetBSD `fcntl(2)` command table. `F_CLOSEM` (closes descriptors
/// the engine may own) and `F_MAXFD` are left out.
pub(crate) const NETBSD_COMMANDS: &[FcntlEntry] = &[
    guarded(netbsd::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(netbsd::F_GETFD, FcntlArgShape::Void, false),
    guarded(netbsd::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(netbsd::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        netbsd::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags {
            keep: netbsd::O_NONBLOCK,
            forbid: netbsd::O_APPEND | netbsd::O_DIRECT | netbsd::O_ASYNC,
        },
    ),
    allowed(netbsd::F_GETOWN, FcntlArgShape::Void, false),
    guarded(netbsd::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    allowed(netbsd::F_GETLK, FcntlArgShape::ReadWritePtr(netbsd::FLOCK_SIZE), false),
    allowed(netbsd::F_SETLK, FcntlArgShape::ReadPtr(netbsd::FLOCK_SIZE), false),
    allowed(netbsd::F_SETLKW, FcntlArgShape::ReadPtr(netbsd::FLOCK_SIZE), true),
    guarded(netbsd::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    allowed(netbsd::F_GETNOSIGPIPE, FcntlArgShape::Void, false),
    guarded(netbsd::F_SETNOSIGPIPE, FcntlArgShape::Int, GuardRule::Always),
    allowed(netbsd::F_GETPATH, FcntlArgShape::WritePtr(netbsd::MAXPATHLEN), false),
];

/// Closed OpenBSD `fcntl(2)` command table.
pub(crate) const OPENBSD_COMMANDS: &[FcntlEntry] = &[
    guarded(openbsd::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(openbsd::F_GETFD, FcntlArgShape::Void, false),
    guarded(openbsd::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(openbsd::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        openbsd::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags {
            keep: openbsd::O_NONBLOCK,
            forbid: openbsd::O_APPEND | openbsd::O_ASYNC,
        },
    ),
    allowed(openbsd::F_GETOWN, FcntlArgShape::Void, false),
    guarded(openbsd::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    allowed(openbsd::F_GETLK, FcntlArgShape::ReadWritePtr(openbsd::FLOCK_SIZE), false),
    allowed(openbsd::F_SETLK, FcntlArgShape::ReadPtr(openbsd::FLOCK_SIZE), false),
    allowed(openbsd::F_SETLKW, FcntlArgShape::ReadPtr(openbsd::FLOCK_SIZE), true),
    guarded(openbsd::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
];

/// Closed Apple (`macOS` and siblings) `fcntl(2)` command table.
pub(crate) const APPLE_COMMANDS: &[FcntlEntry] = &[
    guarded(apple::F_DUPFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(apple::F_GETFD, FcntlArgShape::Void, false),
    guarded(apple::F_SETFD, FcntlArgShape::Int, GuardRule::Always),
    allowed(apple::F_GETFL, FcntlArgShape::Void, false),
    guarded(
        apple::F_SETFL,
        FcntlArgShape::Int,
        GuardRule::SetFlags { keep: apple::O_NONBLOCK, forbid: apple::O_APPEND | apple::O_ASYNC },
    ),
    allowed(apple::F_GETOWN, FcntlArgShape::Void, false),
    guarded(apple::F_SETOWN, FcntlArgShape::Int, GuardRule::Always),
    allowed(apple::F_GETLK, FcntlArgShape::ReadWritePtr(apple::FLOCK_SIZE), false),
    allowed(apple::F_SETLK, FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), false),
    allowed(apple::F_SETLKW, FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), true),
    allowed(apple::F_PREALLOCATE, FcntlArgShape::ReadWritePtr(apple::FSTORE_SIZE), true),
    allowed(apple::F_RDADVISE, FcntlArgShape::ReadPtr(apple::RADVISORY_SIZE), true),
    allowed(apple::F_RDAHEAD, FcntlArgShape::Int, false),
    allowed(apple::F_NOCACHE, FcntlArgShape::Int, false),
    allowed(apple::F_GETPATH, FcntlArgShape::WritePtr(apple::MAXPATHLEN), false),
    allowed(apple::F_FULLFSYNC, FcntlArgShape::Void, true),
    allowed(apple::F_GLOBAL_NOCACHE, FcntlArgShape::Int, false),
    allowed(apple::F_NODIRECT, FcntlArgShape::Int, false),
    guarded(apple::F_DUPFD_CLOEXEC, FcntlArgShape::Int, GuardRule::Always),
    guarded(apple::F_SETNOSIGPIPE, FcntlArgShape::Int, GuardRule::Always),
    allowed(apple::F_GETNOSIGPIPE, FcntlArgShape::Void, false),
    allowed(apple::F_BARRIERFSYNC, FcntlArgShape::Void, true),
    allowed(apple::F_OFD_SETLK, FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), false),
    allowed(apple::F_OFD_SETLKW, FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), true),
    allowed(apple::F_OFD_GETLK, FcntlArgShape::ReadWritePtr(apple::FLOCK_SIZE), false),
    allowed(apple::F_PUNCHHOLE, FcntlArgShape::ReadPtr(apple::FPUNCHHOLE_SIZE), true),
    allowed(apple::F_TRIM_ACTIVE_FILE, FcntlArgShape::ReadPtr(apple::FTRIMACTIVEFILE_SIZE), true),
    allowed(apple::F_SPECULATIVE_READ, FcntlArgShape::ReadPtr(apple::FSPECREAD_SIZE), true),
    allowed(apple::F_GETPATH_NOFIRMLINK, FcntlArgShape::WritePtr(apple::MAXPATHLEN), false),
];

/// Closed command table for `os`.
#[must_use]
pub(crate) const fn entries_for(os: FcntlOs) -> &'static [FcntlEntry] {
    match os {
        FcntlOs::Linux => LINUX_COMMANDS,
        FcntlOs::FreeBsd => FREEBSD_COMMANDS,
        FcntlOs::DragonFly => DRAGONFLY_COMMANDS,
        FcntlOs::NetBsd => NETBSD_COMMANDS,
        FcntlOs::OpenBsd => OPENBSD_COMMANDS,
        FcntlOs::Apple => APPLE_COMMANDS,
        FcntlOs::Other => &[],
    }
}

/// `O_NONBLOCK` flag bit for `os`, or `None` for [`FcntlOs::Other`]; the
/// tables' check of `GuardRule::SetFlags`.
#[cfg(any(test, kani))]
#[must_use]
pub(crate) const fn o_nonblock(os: FcntlOs) -> Option<usize> {
    match os {
        FcntlOs::Linux => Some(linux::O_NONBLOCK),
        FcntlOs::FreeBsd => Some(freebsd::O_NONBLOCK),
        FcntlOs::DragonFly => Some(dragonfly::O_NONBLOCK),
        FcntlOs::NetBsd => Some(netbsd::O_NONBLOCK),
        FcntlOs::OpenBsd => Some(openbsd::O_NONBLOCK),
        FcntlOs::Apple => Some(apple::O_NONBLOCK),
        FcntlOs::Other => None,
    }
}

/// The `F_SETFL` bits `RawFcntl` never sets for `os` (`O_APPEND`,
/// `O_DIRECT` where the system has it, `O_ASYNC`), or `None` for
/// [`FcntlOs::Other`]; the tables' check of `GuardRule::SetFlags`.
#[cfg(any(test, kani))]
#[must_use]
pub(crate) const fn setfl_forbidden(os: FcntlOs) -> Option<usize> {
    match os {
        FcntlOs::Linux => Some(linux::O_APPEND | linux::O_DIRECT | linux::O_ASYNC),
        FcntlOs::FreeBsd => Some(freebsd::O_APPEND | freebsd::O_DIRECT | freebsd::O_ASYNC),
        FcntlOs::DragonFly => Some(dragonfly::O_APPEND | dragonfly::O_DIRECT | dragonfly::O_ASYNC),
        FcntlOs::NetBsd => Some(netbsd::O_APPEND | netbsd::O_DIRECT | netbsd::O_ASYNC),
        FcntlOs::OpenBsd => Some(openbsd::O_APPEND | openbsd::O_ASYNC),
        FcntlOs::Apple => Some(apple::O_APPEND | apple::O_ASYNC),
        FcntlOs::Other => None,
    }
}

/// Looks up `cmd` in the closed table for `os`.
#[must_use]
pub(crate) const fn lookup(os: FcntlOs, cmd: i32) -> Option<FcntlEntry> {
    let mut entries = entries_for(os);
    while let [entry, rest @ ..] = entries {
        if entry.cmd == cmd {
            return Some(*entry);
        }
        entries = rest;
    }
    None
}

/// Classifies `cmd` and `arg` against the closed `fcntl(2)` table for `os`.
#[must_use]
pub(crate) const fn classify(os: FcntlOs, cmd: i32, arg: FcntlArg) -> FcntlVerdict {
    let Some(entry) = lookup(os, cmd) else {
        return FcntlVerdict::UnknownCommand;
    };
    let permitted = match entry.guard {
        None => true,
        Some(GuardRule::Always) => false,
        Some(GuardRule::SetFlags { keep, forbid }) => match arg {
            FcntlArg::Int(flags) => flags & keep == keep && flags & forbid == 0,
            FcntlArg::Void
            | FcntlArg::ReadPtr(_)
            | FcntlArg::WritePtr(_)
            | FcntlArg::ReadWritePtr(_) => false,
        },
    };
    if permitted {
        FcntlVerdict::Allowed { shape: entry.shape, may_block: entry.may_block }
    } else {
        FcntlVerdict::GuardedEngineState
    }
}

/// Whether `arg` has the access direction and minimum byte length required
/// by `shape`.
#[must_use]
pub(crate) const fn arg_satisfies_shape(arg: FcntlArg, shape: FcntlArgShape) -> bool {
    match (arg, shape) {
        (FcntlArg::Void, FcntlArgShape::Void) | (FcntlArg::Int(_), FcntlArgShape::Int) => true,
        (FcntlArg::ReadPtr(len) | FcntlArg::ReadWritePtr(len), FcntlArgShape::ReadPtr(need))
        | (FcntlArg::WritePtr(len) | FcntlArg::ReadWritePtr(len), FcntlArgShape::WritePtr(need))
        | (FcntlArg::ReadWritePtr(len), FcntlArgShape::ReadWritePtr(need)) => len >= need,
        _ => false,
    }
}

/// Whether every entry in `entries` has a distinct `cmd`.
#[must_use]
pub(crate) const fn entries_unique(mut entries: &[FcntlEntry]) -> bool {
    while let [entry, rest @ ..] = entries {
        let mut others = rest;
        while let [other, tail @ ..] = others {
            if entry.cmd == other.cmd {
                return false;
            }
            others = tail;
        }
        entries = rest;
    }
    true
}

const fn pointer_extents_nonzero(mut entries: &[FcntlEntry]) -> bool {
    while let [entry, rest @ ..] = entries {
        let valid = match entry.shape {
            FcntlArgShape::Void | FcntlArgShape::Int => true,
            FcntlArgShape::ReadPtr(n)
            | FcntlArgShape::WritePtr(n)
            | FcntlArgShape::ReadWritePtr(n) => n > 0,
        };
        if !valid {
            return false;
        }
        entries = rest;
    }
    true
}

// Compile-time invariants over every closed per-system table.
const _: () = {
    let mut systems: &[FcntlOs] = &FcntlOs::ALL;
    while let [os, rest @ ..] = systems {
        let entries = entries_for(*os);
        assert!(entries_unique(entries), "duplicate fcntl command in OS table");
        assert!(pointer_extents_nonzero(entries), "pointer shape must require at least 1 byte");
        systems = rest;
    }

    assert!(linux::O_NONBLOCK != 0);
    assert!(freebsd::O_NONBLOCK != 0);
    assert!(dragonfly::O_NONBLOCK != 0);
    assert!(apple::O_NONBLOCK != 0);
};

#[cfg(test)]
#[path = "../../tests/unit/portable/sys/fcntl.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/sys/fcntl.rs"]
mod proofs;
