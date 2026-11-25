//! Raw controls of tier T3 (`docs/quirks.md`): their soundness rests on a
//! claim no type, proof or test in charon can establish, the caller's
//! word about what a command or driver does with its argument. Built only
//! with `--cfg charon_hazmat`, and every entry is `unsafe`. Reported as
//! unverified.
#![allow(unsafe_code, reason = "T3 constructors: the caller vouches for what charon cannot check")]

use core::ffi::c_ulong;

use crate::op::{FcntlCall, IoctlCall, RawArg};
use crate::sys::fcntl::RawIoctlCall;

/// `call`, admitted also when its command is outside charon's table for
/// this system. Such a command is taken to wait: it never runs `Inline`,
/// and the pool runs it only with
/// [`Quirks::RAW_CONTROL_MAY_BLOCK`](crate::quirks::Quirks::RAW_CONTROL_MAY_BLOCK).
/// A command in the table is checked as without this call.
///
/// # Safety
///
/// For a command outside the table, unverified: the command reads and
/// writes only the memory its argument names, as `call`'s constructor
/// described it, keeps no pointer after it returns, and changes no state
/// the engine relies on (`O_NONBLOCK`, close-on-exec, duplicating the
/// descriptor, having the kernel signal the process). The memory stays
/// valid until the operation's terminal completion, as for
/// [`FcntlCall::pointer`].
#[must_use]
pub const unsafe fn unchecked_fcntl(call: FcntlCall) -> FcntlCall {
    call.unchecked()
}

/// One `ioctl(2)` request for
/// [`SyscallOp::RawIoctl`](crate::op::SyscallOp::RawIoctl).
///
/// # Safety
///
/// Unverified: the request reads and writes only the memory `arg` names,
/// keeps no pointer after it returns, and changes no state the engine
/// relies on (`FIONBIO`, `FIOCLEX`, `FIOASYNC`). Memory `arg` names stays
/// valid, and no Rust reference reads what the request writes or writes
/// what it reads, until the operation's terminal completion; the pool
/// runs the request on another thread, later, and cannot stop it once it
/// starts.
#[must_use]
pub const unsafe fn ioctl(request: c_ulong, arg: RawArg) -> IoctlCall {
    IoctlCall(RawIoctlCall { request, arg })
}
