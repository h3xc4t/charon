//! Raw controls of tier T3 (`fcntl(2)` outside the table, `ioctl(2)`,
//! `IORING_OP_URING_CMD`, Windows `DeviceIoControl`) (`docs/quirks.md`): their soundness rests on a
//! claim no type, proof or test in charon can establish, the caller's
//! word about what a command or driver does with its argument. Built only
//! with `--cfg charon_hazmat`, and every entry is `unsafe`. Reported as
//! unverified.
#![allow(unsafe_code, reason = "T3 constructors: the caller vouches for what charon cannot check")]

use crate::op::{FcntlCall, IoctlCall, IoctlRequest, RawArg, UringCmd};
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
pub const unsafe fn ioctl(request: IoctlRequest, arg: RawArg) -> IoctlCall {
    IoctlCall(RawIoctlCall { request, arg })
}

/// A Windows buffered device-control code admitted through T3 hazmat.
#[cfg(windows)]
#[derive(Debug)]
pub struct DeviceControl<'e, 'fd, S: crate::buf::KernelSource> {
    pub(crate) target: crate::op::TargetDescriptor<'e, 'fd>,
    pub(crate) code: u32,
    pub(crate) out: crate::buf::IoBuf<S, crate::state::Unsubmitted>,
}

#[cfg(windows)]
impl<'e, 'fd, S: crate::buf::KernelSource> DeviceControl<'e, 'fd, S> {
    /// Recover the target, code and buffer. Submitting these again requires
    /// a fresh call to [`device_io_control`].
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (crate::op::TargetDescriptor<'e, 'fd>, u32, crate::buf::IoBuf<S, crate::state::Unsubmitted>)
    {
        (self.target, self.code, self.out)
    }
}

/// One Windows [`SyscallOp::DeviceIoControl`](crate::op::SyscallOp::DeviceIoControl)
/// request. Only `FSCTL_GET_COMPRESSION` is accepted for submission.
///
/// # Safety
///
/// The target's driver and filters must implement the documented Windows
/// buffered control and overlapped completion contracts. They may write only
/// the two output bytes and must stop accessing the output and its
/// `OVERLAPPED` by terminal completion. No alias may change completion
/// notification settings or act on the outstanding request. Charon cannot
/// establish these obligations for arbitrary drivers or aliased handles.
#[cfg(windows)]
#[must_use]
pub const unsafe fn device_io_control<'e, 'fd, S: crate::buf::KernelSource>(
    target: crate::op::TargetDescriptor<'e, 'fd>,
    code: u32,
    out: crate::buf::IoBuf<S, crate::state::Unsubmitted>,
) -> crate::op::SyscallOp<'e, 'fd, S> {
    crate::op::SyscallOp::DeviceIoControl(DeviceControl { target, code, out })
}

/// One `IORING_OP_URING_CMD` command for
/// [`SyscallOp::RawUringCmd`](crate::op::SyscallOp::RawUringCmd):
/// `cmd_op` and the 16 command bytes of a submission entry, in the
/// layout the target's driver defines.
///
/// # Safety
///
/// Unverified: the driver reads and writes only memory the command names
/// (the operation's buffer, and whatever `cmd` points to), none after the
/// command completes, and changes no state the engine relies on. Memory
/// `cmd` points to stays valid, and no Rust reference reads what the
/// command writes or writes what it reads, until the operation's terminal
/// completion. The buffer the operation carries the engine keeps until
/// then.
#[must_use]
pub const unsafe fn uring_cmd(cmd_op: u32, cmd: [u8; 16]) -> UringCmd {
    UringCmd { cmd_op, cmd: crate::sys::fcntl::UringPayload::Short(cmd) }
}

/// One 80-byte command for a mixed-width io_uring submission queue.
///
/// Submission returns the operation intact with `Unsupported` if the kernel
/// lacks the mixed-width mode or opcode, or for a directly submitted chain.
///
/// # Safety
///
/// The obligations of [`uring_cmd`] apply to the entire payload.
#[must_use]
pub const unsafe fn uring_cmd128(cmd_op: u32, cmd: [u8; 80]) -> UringCmd {
    UringCmd { cmd_op, cmd: crate::sys::fcntl::UringPayload::Wide(cmd) }
}
