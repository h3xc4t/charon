//! `fcntl(2)`, `ioctl(2)` and commands of io_uring that the caller names by their numbers.
#![expect(unsafe_code, reason = "the caller vouches for what a command does with its memory")]

use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{FcntlAccess, FcntlCall, SyscallOp};
use charon::state::Unsubmitted;

use super::memory::Buffers;
use super::request::{FileRequest, invalid, signed};
use super::{FileId, HostError, Operation, OperationId, Owner, copy, slot};
use crate::ffi::{raw_argument, raw_payload};

/// Memory of the library that a command uses.
type Memory = IoBuf<Heap, Unsubmitted>;

/// The argument of a command.
#[derive(Debug)]
pub enum RawArgument {
    /// None.
    None,
    /// A number.
    Integer(i32),
    /// A pointer to these bytes. The completion gives them back.
    Memory(Memory, FcntlAccess),
}

/// The bytes of a command of io_uring.
#[derive(Debug, Clone, Copy)]
pub enum RawPayload {
    /// Those of `IORING_OP_URING_CMD`.
    Short([u8; 16]),
    /// Those of `IORING_OP_URING_CMD128`.
    Wide([u8; 80]),
}

/// A command and its file. A command that completes gives its result as the number of bytes
/// transferred, whose bits are those of an `i32`.
#[derive(Debug)]
pub struct RawOperation {
    file: FileId,
    command: Command,
}

#[derive(Debug)]
#[cfg_attr(not(charon_hazmat), expect(dead_code, reason = "only hazmat runs all commands"))]
enum Command {
    /// The flag tells whether the caller vouched for commands that charon does not know.
    Fcntl(i32, RawArgument, bool),
    Ioctl(u64, RawArgument),
    Uring(u32, RawPayload, Option<Memory>),
}

impl RawOperation {
    /// An `fcntl(2)` command that charon knows, with a number or nothing.
    #[must_use]
    pub const fn fcntl(file: FileId, command: i32, value: Option<i32>) -> Self {
        let argument = match value {
            Some(value) => RawArgument::Integer(value),
            None => RawArgument::None,
        };
        Self { file, command: Command::Fcntl(command, argument, false) }
    }

    /// Any `fcntl(2)` command. One that charon does not know needs a build with `charon_hazmat`.
    ///
    /// # Safety
    ///
    /// The command uses the memory as the argument tells, and pointers in it are valid until the
    /// completion. One that charon does not know also uses no other memory, keeps no pointer, and
    /// changes nothing that the engine relies on, as `charon::hazmat::unchecked_fcntl` tells.
    #[must_use]
    pub const unsafe fn any_fcntl(file: FileId, command: i32, argument: RawArgument) -> Self {
        Self { file, command: Command::Fcntl(command, argument, true) }
    }

    /// An `ioctl(2)` request, or a control code of Windows. It needs a build with `charon_hazmat`.
    ///
    /// # Safety
    ///
    /// As `charon::hazmat::ioctl` or, on Windows, `charon::hazmat::device_io_control` tells.
    #[must_use]
    pub const unsafe fn ioctl(file: FileId, request: u64, argument: RawArgument) -> Self {
        Self { file, command: Command::Ioctl(request, argument) }
    }

    /// A command of io_uring to a driver. It needs a build with `charon_hazmat`.
    ///
    /// # Safety
    ///
    /// As `charon::hazmat::uring_cmd` tells.
    #[must_use]
    pub const unsafe fn uring(
        file: FileId,
        command: u32,
        payload: RawPayload,
        memory: Option<Memory>,
    ) -> Self {
        Self { file, command: Command::Uring(command, payload, memory) }
    }

    /// Whether the command keeps memory of the library, for which a chain has no place.
    pub(super) const fn has_memory(&self) -> bool {
        matches!(
            self.command,
            Command::Fcntl(_, RawArgument::Memory(..), _)
                | Command::Ioctl(_, RawArgument::Memory(..))
        )
    }
}

impl FileRequest<'_> {
    /// A command for whose effects the caller vouches: `unsafe_fcntl`, `unsafe_ioctl` or
    /// `unsafe_uring_command`. `offset` is its number, `flags` the kind of its argument, `len` the
    /// number that it takes, `data` its memory, and `second` the bytes of a command of io_uring.
    ///
    /// # Safety
    ///
    /// As for the C function of that name.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a request that has no meaning.
    pub unsafe fn vouched(&self, name: &str) -> Result<Operation, HostError> {
        let &Self { offset, len, flags, data, .. } = self;
        let file = FileId(self.file);
        Ok(Operation::Raw(match name {
            "unsafe_fcntl" => {
                let argument = raw_argument(flags, signed(len)?, data)?;
                // SAFETY: the caller vouches for the command.
                unsafe { RawOperation::any_fcntl(file, signed(offset)?, argument) }
            }
            "unsafe_ioctl" => {
                let argument = raw_argument(flags, signed(len)?, data)?;
                // SAFETY: as above.
                unsafe { RawOperation::ioctl(file, offset, argument) }
            }
            "unsafe_uring_command" => {
                let command = u32::try_from(offset).map_err(|_| invalid())?;
                let memory = if data.is_empty() { None } else { Some(copy(data)?) };
                // SAFETY: as above.
                unsafe { RawOperation::uring(file, command, raw_payload(self.second)?, memory) }
            }
            _ => return Err(invalid()),
        }))
    }
}

/// Memory whose address a command has. Dropping it leaks the memory, because the command may still
/// run if the engine ends early. Only the completion releases it.
pub(super) struct Lent(ManuallyDrop<Memory>);

impl Lent {
    const fn new(memory: Memory) -> Self {
        Self(ManuallyDrop::new(memory))
    }

    fn pointer(&mut self) -> NonNull<u8> {
        // The address stays when the buffer moves, because `Heap` holds a raw pointer.
        NonNull::from(self.0.as_mut_slice()).cast()
    }

    /// The memory again, once the command has ended or was refused.
    pub(super) const fn end(self) -> Memory {
        ManuallyDrop::into_inner(self.0)
    }
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    pub(super) fn submit_raw(
        &mut self,
        operation: RawOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let mut lent = None;
        let started = self.raw_op(operation, &mut lent).and_then(|op| self.start(op, tag));
        match started {
            Ok(id) => {
                if let Some(Some(entry)) = self.pending.get_mut(slot(id)) {
                    entry.lent = lent;
                }
                Ok(id)
            }
            Err(error) => {
                // No command runs, so nothing has the address.
                drop(lent.map(Lent::end));
                Err(error)
            }
        }
    }

    /// The operation of the engine, without any effect yet, and the memory whose address it has.
    pub(super) fn raw_op(
        &mut self,
        RawOperation { file, command }: RawOperation,
        lent: &mut Option<Lent>,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        match command {
            Command::Fcntl(number, argument, vouched) => {
                let call = match argument {
                    RawArgument::None => FcntlCall::void(number),
                    RawArgument::Integer(value) => FcntlCall::int(number, value),
                    RawArgument::Memory(memory, access) => {
                        let len = memory.len();
                        let pointer = lent.insert(Lent::new(memory)).pointer();
                        // SAFETY: the memory lives until the completion, and nothing here uses it
                        // before. The caller of `any_fcntl` vouched for the rest.
                        unsafe { FcntlCall::pointer(number, pointer, len, access) }
                    }
                };
                #[cfg(charon_hazmat)]
                let call = if vouched {
                    // SAFETY: the caller of `any_fcntl` vouched for the command.
                    unsafe { charon::hazmat::unchecked_fcntl(call) }
                } else {
                    call
                };
                #[cfg(not(charon_hazmat))]
                let _ = vouched;
                Ok(SyscallOp::RawFcntl { target: self.target(file)?, call })
            }
            #[cfg(all(charon_hazmat, not(windows)))]
            Command::Ioctl(request, argument) => {
                use charon::op::RawArg;

                let argument = match argument {
                    RawArgument::None => RawArg::Void,
                    RawArgument::Integer(value) => RawArg::Int(value),
                    RawArgument::Memory(memory, _) => {
                        RawArg::Ptr(lent.insert(Lent::new(memory)).pointer().cast())
                    }
                };
                let request = request_number(request)?;
                // SAFETY: the memory lives until the completion, and nothing here uses it before.
                // The caller of `ioctl` vouched for the rest.
                let call = unsafe { charon::hazmat::ioctl(request, argument) };
                Ok(SyscallOp::RawIoctl { target: self.target(file)?, call })
            }
            #[cfg(all(charon_hazmat, windows))]
            Command::Ioctl(code, RawArgument::Memory(memory, FcntlAccess::Write)) => {
                let code = u32::try_from(code).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
                let target = self.target(file)?;
                // SAFETY: the caller of `ioctl` vouched for the driver and the handle.
                Ok(unsafe { charon::hazmat::device_io_control(target, code, memory.widen()) })
            }
            #[cfg(charon_hazmat)]
            Command::Uring(number, payload, memory) => {
                let cmd = match payload {
                    // SAFETY: the caller of `uring` vouched for the command.
                    RawPayload::Short(bytes) => unsafe { charon::hazmat::uring_cmd(number, bytes) },
                    // SAFETY: as above.
                    RawPayload::Wide(bytes) => unsafe {
                        charon::hazmat::uring_cmd128(number, bytes)
                    },
                };
                let buf = memory.map(IoBuf::widen);
                Ok(SyscallOp::RawUringCmd { target: self.target(file)?, cmd, buf })
            }
            #[cfg(any(not(charon_hazmat), windows))]
            Command::Ioctl(..) => Err(Error::new(ErrorKind::Unsupported)),
            #[cfg(not(charon_hazmat))]
            Command::Uring(..) => Err(Error::new(ErrorKind::Unsupported)),
        }
    }
}

/// The number in the type of the system.
#[cfg(all(charon_hazmat, not(windows)))]
#[cfg_attr(
    all(
        target_pointer_width = "64",
        not(any(target_env = "musl", target_env = "ohos", target_os = "android"))
    ),
    expect(clippy::useless_conversion, reason = "the type has 32 bits elsewhere")
)]
fn request_number(request: u64) -> Result<charon::op::IoctlRequest, Error> {
    let invalid = |_| Error::new(ErrorKind::InvalidInput);
    #[cfg(any(target_env = "musl", target_env = "ohos", target_os = "android"))]
    return u32::try_from(request).map(u32::cast_signed).map_err(invalid);
    #[cfg(not(any(target_env = "musl", target_env = "ohos", target_os = "android")))]
    return request.try_into().map_err(invalid);
}
