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
    /// macOS and the other Apple systems.
    Apple,
    /// Any other system: no closed command table is defined.
    Other,
}

impl FcntlOs {
    /// Every [`FcntlOs`] variant.
    pub(crate) const ALL: [Self; 5] =
        [Self::Linux, Self::FreeBsd, Self::DragonFly, Self::Apple, Self::Other];

    /// The system this crate is built for.
    pub(crate) const CURRENT: Self = if cfg!(target_os = "linux") {
        Self::Linux
    } else if cfg!(target_os = "freebsd") {
        Self::FreeBsd
    } else if cfg!(target_os = "dragonfly") {
        Self::DragonFly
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
mod tests {
    use super::*;

    const UNIX_SYSTEMS: [FcntlOs; 4] =
        [FcntlOs::Linux, FcntlOs::FreeBsd, FcntlOs::DragonFly, FcntlOs::Apple];

    #[test]
    fn current_os_matches_target() {
        #[cfg(target_os = "linux")]
        assert_eq!(FcntlOs::CURRENT, FcntlOs::Linux);
        #[cfg(target_os = "freebsd")]
        assert_eq!(FcntlOs::CURRENT, FcntlOs::FreeBsd);
        #[cfg(target_os = "dragonfly")]
        assert_eq!(FcntlOs::CURRENT, FcntlOs::DragonFly);
        #[cfg(target_vendor = "apple")]
        assert_eq!(FcntlOs::CURRENT, FcntlOs::Apple);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_vendor = "apple"
        )))]
        assert_eq!(FcntlOs::CURRENT, FcntlOs::Other);
    }

    #[test]
    fn allowed_nonblocking_commands_classify_with_expected_shapes() {
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETFD, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETFL, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETOWN, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETSIG, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETLEASE, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETPIPE_SZ, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_SETPIPE_SZ, FcntlArg::Int(4096)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_ADD_SEALS, FcntlArg::Int(0xf)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GET_SEALS, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GET_RW_HINT, FcntlArg::WritePtr(8)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::WritePtr(8), may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_SET_RW_HINT, FcntlArg::ReadPtr(8)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(8), may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETLK, FcntlArg::ReadWritePtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE),
                may_block: false,
            }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_SETLK, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: false,
            }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_OFD_GETLK, FcntlArg::ReadWritePtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE),
                may_block: false,
            }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_OFD_SETLK, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: false,
            }
        );
    }

    #[test]
    fn bsd_and_apple_commands_classify_correctly() {
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_RDAHEAD, FcntlArg::Int(1)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_GET_SEALS, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::DragonFly, dragonfly::F_GETPATH, FcntlArg::WritePtr(1024)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::WritePtr(1024), may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_NOCACHE, FcntlArg::Int(1)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_GETNOSIGPIPE, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_OFD_GETLK, FcntlArg::ReadWritePtr(24)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::ReadWritePtr(24), may_block: false }
        );
    }

    #[test]
    fn blocking_commands_require_may_block() {
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_SETLKW, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_OFD_SETLKW, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_SETLKW, FcntlArg::ReadPtr(freebsd::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(
                FcntlOs::DragonFly,
                dragonfly::F_SETLKW,
                FcntlArg::ReadPtr(dragonfly::FLOCK_SIZE)
            ),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_SETLKW, FcntlArg::ReadPtr(apple::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_OFD_SETLKW, FcntlArg::ReadPtr(apple::FLOCK_SIZE)),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_FULLFSYNC, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_BARRIERFSYNC, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
        );
        assert_eq!(
            classify(
                FcntlOs::Apple,
                apple::F_PREALLOCATE,
                FcntlArg::ReadWritePtr(apple::FSTORE_SIZE)
            ),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadWritePtr(apple::FSTORE_SIZE),
                may_block: true,
            }
        );
    }

    fn f_setown(os: FcntlOs) -> i32 {
        match os {
            FcntlOs::Linux => linux::F_SETOWN,
            FcntlOs::FreeBsd => freebsd::F_SETOWN,
            FcntlOs::DragonFly => dragonfly::F_SETOWN,
            FcntlOs::Apple | FcntlOs::Other => apple::F_SETOWN,
        }
    }

    #[test]
    fn engine_owned_state_is_guarded() {
        for os in UNIX_SYSTEMS {
            let nonblock = o_nonblock(os).expect("Unix OS has O_NONBLOCK");
            // `F_SETFD` is unconditionally refused.
            assert_eq!(classify(os, 2, FcntlArg::Void), FcntlVerdict::GuardedEngineState);
            assert_eq!(classify(os, 2, FcntlArg::Int(0)), FcntlVerdict::GuardedEngineState);
            assert_eq!(classify(os, 2, FcntlArg::Int(1)), FcntlVerdict::GuardedEngineState);

            // `F_DUPFD` is unconditionally refused.
            assert_eq!(classify(os, 0, FcntlArg::Int(3)), FcntlVerdict::GuardedEngineState);

            // `F_SETFL` lacking `O_NONBLOCK` or with non-integer args is refused.
            assert_eq!(classify(os, 4, FcntlArg::Void), FcntlVerdict::GuardedEngineState);
            assert_eq!(classify(os, 4, FcntlArg::Int(0)), FcntlVerdict::GuardedEngineState);
            assert_eq!(classify(os, 4, FcntlArg::Int(!nonblock)), FcntlVerdict::GuardedEngineState);
            assert_eq!(classify(os, 4, FcntlArg::ReadPtr(8)), FcntlVerdict::GuardedEngineState);

            // `F_SETFL` keeping `O_NONBLOCK` set is allowed.
            assert_eq!(
                classify(os, 4, FcntlArg::Int(nonblock)),
                FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
            );

            // `F_SETFL` setting `O_APPEND`, `O_DIRECT` or `O_ASYNC` is
            // refused, each bit alone, even with `O_NONBLOCK` kept.
            let forbidden = setfl_forbidden(os).expect("Unix OS has a forbidden mask");
            let mut bits = forbidden;
            while bits != 0 {
                let bit = bits.isolate_lowest_one();
                assert_eq!(
                    classify(os, 4, FcntlArg::Int(nonblock | bit)),
                    FcntlVerdict::GuardedEngineState,
                    "{os:?} F_SETFL with {bit:#x}"
                );
                bits &= !bit;
            }
            assert_eq!(forbidden & nonblock, 0, "{os:?}: O_NONBLOCK is not forbidden");

            // `F_SETOWN` (signals for the descriptor) is refused.
            assert_eq!(
                classify(os, f_setown(os), FcntlArg::Int(1)),
                FcntlVerdict::GuardedEngineState
            );
        }

        for cmd in [linux::F_SETOWN_EX, linux::F_SETSIG, linux::F_NOTIFY, linux::F_SETLEASE] {
            for arg in [FcntlArg::Int(0), FcntlArg::Int(1), FcntlArg::ReadPtr(64)] {
                assert_eq!(classify(FcntlOs::Linux, cmd, arg), FcntlVerdict::GuardedEngineState);
            }
        }
        // Control: the getters beside them stay allowed.
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_GETOWN, FcntlArg::Void),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
        );

        assert_eq!(
            classify(FcntlOs::Linux, linux::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_DUP2FD, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_DUP2FD_CLOEXEC, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::DragonFly, dragonfly::F_DUP2FD, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
            FcntlVerdict::GuardedEngineState
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_SETNOSIGPIPE, FcntlArg::Int(0)),
            FcntlVerdict::GuardedEngineState
        );
    }

    #[test]
    fn unknown_commands_and_other_os_return_unknown() {
        for os in FcntlOs::ALL {
            assert_eq!(classify(os, -1, FcntlArg::Void), FcntlVerdict::UnknownCommand);
            assert_eq!(classify(os, 999_999, FcntlArg::Int(0)), FcntlVerdict::UnknownCommand);
        }
        // Apple commands are unknown on Linux and vice versa.
        assert_eq!(
            classify(FcntlOs::Linux, apple::F_FULLFSYNC, FcntlArg::Void),
            FcntlVerdict::UnknownCommand
        );
        assert_eq!(
            classify(FcntlOs::Apple, linux::F_ADD_SEALS, FcntlArg::Int(1)),
            FcntlVerdict::UnknownCommand
        );
        assert_eq!(classify(FcntlOs::Other, 1, FcntlArg::Void), FcntlVerdict::UnknownCommand);
        assert_eq!(classify(FcntlOs::Other, 2, FcntlArg::Int(0)), FcntlVerdict::UnknownCommand);
        assert_eq!(o_nonblock(FcntlOs::Other), None);
    }

    #[test]
    fn arg_shape_checks_direction_and_extent() {
        assert!(arg_satisfies_shape(FcntlArg::Void, FcntlArgShape::Void));
        assert!(!arg_satisfies_shape(FcntlArg::Int(0), FcntlArgShape::Void));

        assert!(arg_satisfies_shape(FcntlArg::Int(42), FcntlArgShape::Int));
        assert!(!arg_satisfies_shape(FcntlArg::Void, FcntlArgShape::Int));

        assert!(arg_satisfies_shape(FcntlArg::ReadPtr(8), FcntlArgShape::ReadPtr(8)));
        assert!(arg_satisfies_shape(FcntlArg::ReadPtr(16), FcntlArgShape::ReadPtr(8)));
        assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(8), FcntlArgShape::ReadPtr(8)));
        assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(7), FcntlArgShape::ReadPtr(8)));
        assert!(!arg_satisfies_shape(FcntlArg::WritePtr(8), FcntlArgShape::ReadPtr(8)));

        assert!(arg_satisfies_shape(FcntlArg::WritePtr(8), FcntlArgShape::WritePtr(8)));
        assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(16), FcntlArgShape::WritePtr(8)));
        assert!(!arg_satisfies_shape(FcntlArg::WritePtr(7), FcntlArgShape::WritePtr(8)));
        assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(8), FcntlArgShape::WritePtr(8)));

        assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(32), FcntlArgShape::ReadWritePtr(32)));
        assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(64), FcntlArgShape::ReadWritePtr(32)));
        assert!(!arg_satisfies_shape(FcntlArg::ReadWritePtr(31), FcntlArgShape::ReadWritePtr(32)));
        assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(32), FcntlArgShape::ReadWritePtr(32)));
        assert!(!arg_satisfies_shape(FcntlArg::WritePtr(32), FcntlArgShape::ReadWritePtr(32)));
    }

    #[test]
    fn table_entries_are_unique() {
        for os in FcntlOs::ALL {
            assert!(entries_unique(entries_for(os)), "duplicate entries for {os:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_os() -> FcntlOs {
        let index: usize = kani::any();
        kani::assume(index < FcntlOs::ALL.len());
        FcntlOs::ALL[index]
    }

    fn any_arg() -> FcntlArg {
        let kind: u8 = kani::any();
        let val: usize = kani::any();
        match kind % 5 {
            0 => FcntlArg::Void,
            1 => FcntlArg::Int(val),
            2 => FcntlArg::ReadPtr(val),
            3 => FcntlArg::WritePtr(val),
            _ => FcntlArg::ReadWritePtr(val),
        }
    }

    fn f_setfd(os: FcntlOs) -> i32 {
        match os {
            FcntlOs::Linux => linux::F_SETFD,
            FcntlOs::FreeBsd => freebsd::F_SETFD,
            FcntlOs::DragonFly => dragonfly::F_SETFD,
            FcntlOs::Apple => apple::F_SETFD,
            FcntlOs::Other => 2,
        }
    }

    fn f_setfl(os: FcntlOs) -> i32 {
        match os {
            FcntlOs::Linux => linux::F_SETFL,
            FcntlOs::FreeBsd => freebsd::F_SETFL,
            FcntlOs::DragonFly => dragonfly::F_SETFL,
            FcntlOs::Apple => apple::F_SETFL,
            FcntlOs::Other => 4,
        }
    }

    fn f_dupfd(os: FcntlOs) -> i32 {
        match os {
            FcntlOs::Linux => linux::F_DUPFD,
            FcntlOs::FreeBsd => freebsd::F_DUPFD,
            FcntlOs::DragonFly => dragonfly::F_DUPFD,
            FcntlOs::Apple => apple::F_DUPFD,
            FcntlOs::Other => 0,
        }
    }

    fn f_dupfd_cloexec(os: FcntlOs) -> i32 {
        match os {
            FcntlOs::Linux => linux::F_DUPFD_CLOEXEC,
            FcntlOs::FreeBsd => freebsd::F_DUPFD_CLOEXEC,
            FcntlOs::DragonFly => dragonfly::F_DUPFD_CLOEXEC,
            FcntlOs::Apple => apple::F_DUPFD_CLOEXEC,
            FcntlOs::Other => 1030,
        }
    }

    /// For every OS, symbolic command code `cmd: i32` and symbolic integer
    /// argument `int_arg: usize` (plus any other `FcntlArg` shape),
    /// `F_SETFD`, `F_DUPFD`, `F_DUPFD_CLOEXEC` and any `F_SETFL` whose
    /// argument lacks `O_NONBLOCK` never return `FcntlVerdict::Allowed`.
    #[kani::proof]
    #[kani::unwind(32)]
    fn engine_owned_state_is_never_admitted() {
        let os = any_os();
        let cmd: i32 = kani::any();
        let int_arg: usize = kani::any();

        let int_verdict = classify(os, cmd, FcntlArg::Int(int_arg));
        if cmd == f_setfd(os) || cmd == f_dupfd(os) || cmd == f_dupfd_cloexec(os) {
            assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
        }
        if cmd == f_setfl(os)
            && let Some(nonblock) = o_nonblock(os)
            && (int_arg & nonblock) != nonblock
        {
            assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
        }
        if cmd == f_setfl(os)
            && let Some(forbidden) = setfl_forbidden(os)
            && int_arg & forbidden != 0
        {
            assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
        }

        // Also check every non-integer `FcntlArg` variant: `F_SETFD` and
        // `F_SETFL` without an integer argument never admit `Allowed`.
        let arg = any_arg();
        let verdict = classify(os, cmd, arg);
        if let FcntlVerdict::Allowed { .. } = verdict {
            assert!(os != FcntlOs::Other);
            assert!(cmd != f_setfd(os));
            assert!(cmd != f_dupfd(os));
            assert!(cmd != f_dupfd_cloexec(os));
            if cmd == f_setfl(os) {
                let nonblock = o_nonblock(os).unwrap();
                let forbidden = setfl_forbidden(os).unwrap();
                assert!(matches!(
                    arg,
                    FcntlArg::Int(flags) if flags & nonblock == nonblock && flags & forbidden == 0
                ));
            }
            // Commands that make the kernel signal for the descriptor.
            let signals = match os {
                FcntlOs::Linux => {
                    cmd == linux::F_SETOWN
                        || cmd == linux::F_SETOWN_EX
                        || cmd == linux::F_SETSIG
                        || cmd == linux::F_NOTIFY
                        || cmd == linux::F_SETLEASE
                }
                FcntlOs::FreeBsd => cmd == freebsd::F_SETOWN,
                FcntlOs::DragonFly => cmd == dragonfly::F_SETOWN,
                FcntlOs::Apple => cmd == apple::F_SETOWN,
                FcntlOs::Other => false,
            };
            assert!(!signals);
        }
    }

    /// Blocking lock and sync commands (`F_SETLKW`, `F_OFD_SETLKW`, and
    /// Apple disk-sync/allocation controls) always classify as
    /// `Allowed { may_block: true, .. }`, never `may_block: false`.
    #[kani::proof]
    #[kani::unwind(32)]
    fn blocking_commands_never_classify_as_nonblocking() {
        let arg = any_arg();

        assert_eq!(
            classify(FcntlOs::Linux, linux::F_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Linux, linux::F_OFD_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::FreeBsd, freebsd::F_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::DragonFly, dragonfly::F_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_OFD_SETLKW, arg),
            FcntlVerdict::Allowed {
                shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE),
                may_block: true,
            }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_FULLFSYNC, arg),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
        );
        assert_eq!(
            classify(FcntlOs::Apple, apple::F_BARRIERFSYNC, arg),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
        );
    }

    /// No OS command table contains duplicate `cmd` codes.
    #[kani::proof]
    #[kani::unwind(32)]
    fn table_entries_are_unique_per_os() {
        let os = any_os();
        let entries = entries_for(os);
        assert!(entries_unique(entries));

        if !entries.is_empty() {
            let i: usize = kani::any();
            let j: usize = kani::any();
            kani::assume(i < entries.len() && j < entries.len() && i != j);
            assert!(entries[i].cmd != entries[j].cmd);
        }
    }

    /// For every OS, command, argument and vetting, the submit check admits
    /// exactly the calls whose command is in the table, permitted by its
    /// guard, with an argument of the entry's direction and at least its
    /// length, and reports the entry's `may_block`; a command outside the
    /// table only when the caller vouched for it, as able to wait, and
    /// otherwise `Unsupported`; anything else is `InvalidInput`.
    #[kani::proof]
    #[kani::unwind(32)]
    fn admitted_calls_fit_the_table() {
        let os = any_os();
        let cmd: i32 = kani::any();
        let arg = any_arg();
        let vetting = if kani::any() { Vetting::Table } else { Vetting::Hazmat };
        match admit(os, cmd, arg, vetting) {
            Ok(may_block) if lookup(os, cmd).is_none() => {
                assert!(vetting == Vetting::Hazmat && may_block);
            }
            Ok(may_block) => {
                let entry = lookup(os, cmd).unwrap();
                assert!(arg_satisfies_shape(arg, entry.shape));
                assert_eq!(may_block, entry.may_block);
                assert!(matches!(classify(os, cmd, arg), FcntlVerdict::Allowed { .. }));
            }
            Err(ErrorKind::Unsupported) => {
                assert!(lookup(os, cmd).is_none() && vetting == Vetting::Table);
            }
            Err(kind) => {
                assert_eq!(kind, ErrorKind::InvalidInput);
                let entry = lookup(os, cmd).unwrap();
                assert!(
                    !arg_satisfies_shape(arg, entry.shape)
                        || classify(os, cmd, arg) == FcntlVerdict::GuardedEngineState
                );
            }
        }
    }

    /// Pointer and scalar argument checks never accept an extent smaller
    /// than the table requirement or a read-only buffer for a write shape.
    #[kani::proof]
    fn arg_check_enforces_direction_and_length() {
        let arg = any_arg();
        let shape_kind: u8 = kani::any();
        let need: usize = kani::any();
        let shape = match shape_kind % 5 {
            0 => FcntlArgShape::Void,
            1 => FcntlArgShape::Int,
            2 => FcntlArgShape::ReadPtr(need),
            3 => FcntlArgShape::WritePtr(need),
            _ => FcntlArgShape::ReadWritePtr(need),
        };

        let ok = arg_satisfies_shape(arg, shape);
        match shape {
            FcntlArgShape::Void => assert_eq!(ok, matches!(arg, FcntlArg::Void)),
            FcntlArgShape::Int => assert_eq!(ok, matches!(arg, FcntlArg::Int(_))),
            FcntlArgShape::ReadPtr(req) => assert_eq!(
                ok,
                matches!(arg, FcntlArg::ReadPtr(len) | FcntlArg::ReadWritePtr(len) if len >= req)
            ),
            FcntlArgShape::WritePtr(req) => assert_eq!(
                ok,
                matches!(arg, FcntlArg::WritePtr(len) | FcntlArg::ReadWritePtr(len) if len >= req)
            ),
            FcntlArgShape::ReadWritePtr(req) => {
                assert_eq!(ok, matches!(arg, FcntlArg::ReadWritePtr(len) if len >= req));
            }
        }
    }
}
