//! Operations on files and sockets given as plain numbers and bytes. The numbers are those of the C API.

use alloc::ffi::CString;
use core::num::{NonZeroU32, NonZeroU64};

use charon::buf::{Heap, IoBuf};
use charon::error::ErrorKind;
use charon::op::{
    Allocation, Disposition, FileAccess, FileAdvice, FileKind, I2cControl, LockMode, LockRange,
    LockWait, SerialControl, Symlinks, SyncRangeFlags, UnlinkKind, XattrFlags,
};
use charon::options::{AccessPattern, CacheMode, OpenResolve, OpenSetup};
use charon::path::KernelPath;
use charon::state::Unsubmitted;
use charon::stream::StreamKind;

use super::{
    AttributeOwner, ChildId, DeviceOperation, FileId, FileOperation, Granule, HostError,
    MemoryOperation, Operation, PathAt, ProcessOperation, RawOperation, ReservationId,
    SocketOperation, command, copy,
};
use crate::fallible;
use crate::ffi::{
    Address, CHARON_ADVICE_DONT_NEED, CHARON_ADVICE_NO_REUSE, CHARON_ADVICE_NORMAL,
    CHARON_ADVICE_RANDOM, CHARON_ADVICE_SEQUENTIAL, CHARON_ADVICE_WILL_NEED,
    CHARON_ALLOCATE_KEEP_SIZE, CHARON_ALLOCATE_PUNCH_HOLE, CHARON_ALLOCATE_RESERVE,
    CHARON_ALLOCATE_ZERO, CHARON_ATTRIBUTE_CREATE, CHARON_ATTRIBUTE_REPLACE, CHARON_ATTRIBUTE_SET,
    CHARON_LOCK_NO_WAIT, CHARON_LOCK_SHARED, CHARON_NAME_MULTICAST_GROUP, CHARON_NO_FOLLOW,
    CHARON_OPEN_BENEATH, CHARON_OPEN_CREATE, CHARON_OPEN_DIRECT, CHARON_OPEN_EXCLUSIVE,
    CHARON_OPEN_IN_ROOT, CHARON_OPEN_NO_MAGIC_LINKS, CHARON_OPEN_NO_SYMLINKS, CHARON_OPEN_RANDOM,
    CHARON_OPEN_READ, CHARON_OPEN_SAME_FILE_SYSTEM, CHARON_OPEN_SEQUENTIAL, CHARON_OPEN_TRUNCATE,
    CHARON_OPEN_WRITE, SetupName, SetupOption, advice as memory_advice, changes, charon_serial,
    direction, granules, i2c_address, inherits, interest, ip, line_events, name_option, new_socket,
    option, packet_info, position, resolve, send_details, send_files, serial_access, serial_queue,
    signal_set, smbus, standard_files, wait_mode,
};

pub(super) fn invalid() -> HostError {
    ErrorKind::InvalidInput.into()
}

/// Text for the system: a path or a name. It is UTF-8 on Windows and any bytes elsewhere, without
/// a zero byte.
pub(crate) fn text(text: &[u8]) -> Result<KernelPath, HostError> {
    if cfg!(windows) && core::str::from_utf8(text).is_err() {
        return Err(invalid());
    }
    // One more for the zero byte that `CString` adds.
    let mut copy = fallible::list(text.len().checked_add(1).ok_or_else(invalid)?)?;
    copy.extend_from_slice(text);
    Ok(CString::new(copy).map_err(|_| invalid())?.into())
}

/// Refuse flags that this library does not know.
fn known(flags: u32, all: u32) -> Result<impl Fn(u32) -> bool, HostError> {
    if flags & !all != 0 {
        return Err(invalid());
    }
    Ok(move |flag| flags & flag != 0)
}

/// Whether to use the target of a symbolic link: 0 or `CHARON_NO_FOLLOW`.
pub(crate) fn symlinks(flags: u32) -> Result<Symlinks, HostError> {
    let has = known(flags, CHARON_NO_FOLLOW)?;
    Ok(if has(CHARON_NO_FOLLOW) { Symlinks::DoNotFollow } else { Symlinks::Follow })
}

/// Length 0 at offset 0 is the whole file.
pub(crate) fn range(offset: u64, len: u64) -> Result<LockRange, HostError> {
    match (offset, NonZeroU64::new(len)) {
        (0, None) => Ok(LockRange::WholeFile),
        (_, None) => Err(invalid()),
        (offset, Some(len)) => Ok(LockRange::Bytes { offset, len }),
    }
}

/// `CHARON_OPEN_*`.
pub(crate) fn opening(flags: u32) -> Result<(FileAccess, Disposition, OpenSetup), HostError> {
    let has = known(flags, (CHARON_OPEN_IN_ROOT << 1) - 1)?;
    let access = match (has(CHARON_OPEN_READ), has(CHARON_OPEN_WRITE)) {
        (true, false) => FileAccess::Read,
        (false, true) => FileAccess::Write,
        (true, true) => FileAccess::ReadWrite,
        (false, false) => return Err(invalid()),
    };
    let modifies = has(CHARON_OPEN_CREATE) || has(CHARON_OPEN_TRUNCATE);
    if modifies && !has(CHARON_OPEN_WRITE) {
        return Err(invalid());
    }
    let choice = (has(CHARON_OPEN_EXCLUSIVE), has(CHARON_OPEN_CREATE), has(CHARON_OPEN_TRUNCATE));
    let disposition = match choice {
        (true, false, _) => return Err(invalid()),
        (true, true, _) => Disposition::CreateNew,
        (false, true, true) => Disposition::CreateOrTruncate,
        (false, true, false) => Disposition::OpenOrCreate,
        (false, false, true) => Disposition::TruncateExisting,
        (false, false, false) => Disposition::OpenExisting,
    };
    let pattern = match (has(CHARON_OPEN_SEQUENTIAL), has(CHARON_OPEN_RANDOM)) {
        (false, false) => AccessPattern::Unspecified,
        (true, false) => AccessPattern::Sequential,
        (false, true) => AccessPattern::Random,
        (true, true) => return Err(invalid()),
    };
    let mut resolve = OpenResolve::empty();
    resolve.set(OpenResolve::NO_XDEV, has(CHARON_OPEN_SAME_FILE_SYSTEM));
    resolve.set(OpenResolve::NO_MAGICLINKS, has(CHARON_OPEN_NO_MAGIC_LINKS));
    resolve.set(OpenResolve::NO_SYMLINKS, has(CHARON_OPEN_NO_SYMLINKS));
    resolve.set(OpenResolve::BENEATH, has(CHARON_OPEN_BENEATH));
    resolve.set(OpenResolve::IN_ROOT, has(CHARON_OPEN_IN_ROOT));
    let cache = if has(CHARON_OPEN_DIRECT) { CacheMode::Direct } else { CacheMode::Cached };
    Ok((access, disposition, OpenSetup { cache, resolve, pattern }))
}

/// `CHARON_SYNC_*`.
pub(crate) fn sync_steps(flags: u32) -> Result<SyncRangeFlags, HostError> {
    SyncRangeFlags::from_bits(flags).ok_or_else(invalid)
}

/// One of `CHARON_ALLOCATE_*`.
pub(crate) fn allocation(mode: u32) -> Result<Allocation, HostError> {
    match mode {
        CHARON_ALLOCATE_RESERVE => Ok(Allocation::Reserve),
        CHARON_ALLOCATE_KEEP_SIZE => Ok(Allocation::ReserveKeepSize),
        CHARON_ALLOCATE_PUNCH_HOLE => Ok(Allocation::PunchHole),
        CHARON_ALLOCATE_ZERO => Ok(Allocation::ZeroRange),
        _ => Err(invalid()),
    }
}

/// One of `CHARON_ADVICE_*`.
pub(crate) fn advice(advice: u32) -> Result<FileAdvice, HostError> {
    match advice {
        CHARON_ADVICE_NORMAL => Ok(FileAdvice::Normal),
        CHARON_ADVICE_RANDOM => Ok(FileAdvice::Random),
        CHARON_ADVICE_SEQUENTIAL => Ok(FileAdvice::Sequential),
        CHARON_ADVICE_WILL_NEED => Ok(FileAdvice::WillNeed),
        CHARON_ADVICE_DONT_NEED => Ok(FileAdvice::DontNeed),
        CHARON_ADVICE_NO_REUSE => Ok(FileAdvice::NoReuse),
        _ => Err(invalid()),
    }
}

/// One of `CHARON_ATTRIBUTE_*`.
pub(crate) fn attribute_mode(mode: u32) -> Result<XattrFlags, HostError> {
    match mode {
        CHARON_ATTRIBUTE_SET => Ok(XattrFlags::ReplaceOrCreate),
        CHARON_ATTRIBUTE_CREATE => Ok(XattrFlags::Create),
        CHARON_ATTRIBUTE_REPLACE => Ok(XattrFlags::Replace),
        _ => Err(invalid()),
    }
}

/// `CHARON_LOCK_*`.
pub(crate) fn lock(flags: u32) -> Result<(LockMode, LockWait), HostError> {
    let has = known(flags, CHARON_LOCK_SHARED | CHARON_LOCK_NO_WAIT)?;
    let mode = if has(CHARON_LOCK_SHARED) { LockMode::Shared } else { LockMode::Exclusive };
    let wait = if has(CHARON_LOCK_NO_WAIT) { LockWait::Fail } else { LockWait::Wait };
    Ok((mode, wait))
}

/// The name of a kind of file, for bindings that use names.
#[must_use]
pub const fn file_kind_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "directory",
        FileKind::Symlink => "symlink",
        FileKind::Fifo => "fifo",
        FileKind::Socket => "socket",
        FileKind::CharDevice => "character device",
        FileKind::BlockDevice => "block device",
        FileKind::Other => "other",
    }
}

/// The arguments of any [`FileOperation`] or [`SocketOperation`], for a binding that has one native function for all.
/// What an operation does not use is ignored.
#[derive(Debug, Default)]
pub struct FileRequest<'a> {
    /// The file or socket, or the open directory where `path` starts, or 0.
    pub file: u64,
    /// The open directory where the second path starts, or 0.
    pub directory: u64,
    /// The path.
    pub path: &'a [u8],
    /// The new path, what a symbolic link says, or the name of an attribute.
    pub second: &'a [u8],
    /// The start of a range, the port of an address, or the family of a new socket.
    pub offset: u64,
    /// A length, the number of an address, the kind of a new socket, a backlog, or the credit of
    /// a stream, or the most files to receive.
    pub len: u64,
    /// The flags or the mode, as the C function takes them, the family of an address, or the byte
    /// to send with files.
    pub flags: u32,
    /// The value of an attribute, what to send, or the bytes of an address.
    pub data: &'a [u8],
    /// The files to send, or the standard input, output and error of a child, where 0 is none.
    pub files: &'a [u64],
    /// The variables of a child, as for the C function. `data` has its arguments, `path` its
    /// program, and `second` its directory.
    pub environment: &'a [u8],
}

impl FileRequest<'_> {
    fn at(&self) -> Result<PathAt, HostError> {
        let directory = (self.file != 0).then_some(FileId(self.file));
        Ok(PathAt::new(directory, text(self.path)?))
    }

    fn to(&self) -> Result<PathAt, HostError> {
        let directory = (self.directory != 0).then_some(FileId(self.directory));
        Ok(PathAt::new(directory, text(self.second)?))
    }

    fn owner(&self) -> Result<AttributeOwner, HostError> {
        Ok(match self.file {
            0 => AttributeOwner::Path(text(self.path)?),
            file => AttributeOwner::File(FileId(file)),
        })
    }

    /// The operation of this name, which is that of the C function without `charon_`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a name, path, number or length that the operation does not have, and
    /// `OutOfMemory`.
    pub fn operation(&self, name: &str) -> Result<Operation, HostError> {
        let &Self { offset, len, flags, .. } = self;
        let file = FileId(self.file);
        Ok(Operation::File(match name {
            "open" => {
                let (access, disposition, setup) = opening(flags)?;
                FileOperation::Open { at: self.at()?, access, disposition, setup }
            }
            "close" => FileOperation::Close(file),
            "stat" => FileOperation::Metadata { at: self.at()?, symlinks: symlinks(flags)? },
            "sync" => FileOperation::Sync { file, data_only: flags != 0 },
            "sync_range" => {
                FileOperation::SyncRange { file, offset, len, flags: sync_steps(flags)? }
            }
            "allocate" => {
                let len = NonZeroU64::new(len).ok_or_else(invalid)?;
                FileOperation::Allocate { file, offset, len, mode: allocation(flags)? }
            }
            "truncate" => FileOperation::Truncate { file, len },
            "advise" => FileOperation::Advise { file, offset, len, advice: advice(flags)? },
            "create_directory" => FileOperation::CreateDirectory(self.at()?),
            "remove_file" => FileOperation::Remove { at: self.at()?, kind: UnlinkKind::File },
            "remove_directory" => {
                FileOperation::Remove { at: self.at()?, kind: UnlinkKind::Directory }
            }
            "rename" => FileOperation::Rename { from: self.at()?, to: self.to()? },
            "symlink" => FileOperation::Symlink { target: text(self.second)?, link: self.at()? },
            "link" => {
                FileOperation::Link { from: self.at()?, to: self.to()?, symlinks: symlinks(flags)? }
            }
            "get_attribute" => FileOperation::GetAttribute {
                owner: self.owner()?,
                name: text(self.second)?,
                len: usize::try_from(len).map_err(|_| invalid())?,
            },
            "set_attribute" => {
                let mut value: IoBuf<Heap, Unsubmitted> = IoBuf::try_heap(self.data.len())?;
                value.fill_from(self.data);
                let (owner, name) = (self.owner()?, text(self.second)?);
                FileOperation::SetAttribute { owner, name, value, flags: attribute_mode(flags)? }
            }
            "lock" => {
                let (mode, wait) = lock(flags)?;
                FileOperation::Lock { file, mode, range: range(offset, len)?, wait }
            }
            "unlock" => FileOperation::Unlock { file, range: range(offset, len)? },
            "pipe" => return Ok(Operation::Pipe),
            "spawn" => {
                let files = self.files.try_into().map_err(|_| invalid())?;
                let (inherit, files) = (inherits(flags)?, standard_files(files));
                let command =
                    command(self.path, self.data, self.environment, self.second, inherit)?;
                return Ok(Operation::Process(ProcessOperation::Spawn { command, files }));
            }
            "wait_child" => {
                let wait = ProcessOperation::Wait(ChildId(self.file), wait_mode(flags)?);
                return Ok(Operation::Process(wait));
            }
            "serial_configure" | "serial_discard" | "serial_exclusive" | "serial_drain"
            | "serial_wait" | "watch" | "fence_wait" | "i2c_functions" | "i2c_select"
            | "i2c_transfer" | "pipe_connect" | "pipe_disconnect" => {
                return self.device(name).map(Operation::Device);
            }
            // `offset` is the command, and `len` the number that it takes if `flags` is 1.
            "fcntl" => {
                let value = match flags {
                    0 => None,
                    1 => Some(signed(len)?),
                    _ => return Err(invalid()),
                };
                let raw = RawOperation::fcntl(FileId(self.file), signed(offset)?, value);
                return Ok(Operation::Raw(raw));
            }
            "commit" | "decommit" | "map" | "unmap" | "advise_memory" | "write_memory"
            | "read_memory" | "read_to_memory" | "write_from_memory" => {
                return self.memory(name).map(Operation::Memory);
            }
            // Each byte of the data is the number of a signal.
            "wait_signal" => {
                let mut numbers = fallible::list(self.data.len())?;
                numbers.extend(self.data.iter().map(|&number| u32::from(number)));
                let wait = ProcessOperation::signal(signal_set(&numbers)?)?;
                return Ok(Operation::Process(wait));
            }
            _ => return self.socket(name).map(Operation::Socket),
        }))
    }

    /// `offset` is the baud rate, whose `data` has the data bits, parity, stop bits and flow control
    /// as a byte each, or the address or command of a device, and `len` the value for it.
    fn device(&self, name: &str) -> Result<DeviceOperation, HostError> {
        let &Self { offset, len, flags, .. } = self;
        let file = FileId(self.file);
        let byte = || u8::try_from(offset).map_err(|_| invalid());
        Ok(match name {
            "serial_configure" => {
                let &[data_bits, parity, stop_bits, flow] = self.data else {
                    return Err(invalid());
                };
                let settings = charon_serial {
                    baud: u32::try_from(offset).map_err(|_| invalid())?,
                    data_bits: data_bits.into(),
                    parity: parity.into(),
                    stop_bits: stop_bits.into(),
                    flow: flow.into(),
                };
                DeviceOperation::Serial(file, SerialControl::Configure(settings.try_into()?))
            }
            "serial_discard" => {
                DeviceOperation::Serial(file, SerialControl::Discard(serial_queue(flags)?))
            }
            "serial_exclusive" => {
                DeviceOperation::Serial(file, SerialControl::Access(serial_access(flags)?))
            }
            "serial_drain" => DeviceOperation::Drain(file),
            "serial_wait" => DeviceOperation::WaitSerial(file, line_events(flags)?),
            "watch" => DeviceOperation::Watch(file, changes(flags)?),
            "fence_wait" => DeviceOperation::Fence(file),
            "pipe_connect" => DeviceOperation::ConnectPipe(file),
            "pipe_disconnect" => DeviceOperation::DisconnectPipe(file),
            "i2c_functions" => DeviceOperation::I2c(file, I2cControl::Functions),
            "i2c_select" => DeviceOperation::I2c(file, I2cControl::Select(i2c_address(byte()?)?)),
            "i2c_transfer" => {
                let value = u16::try_from(len).map_err(|_| invalid())?;
                DeviceOperation::I2c(file, I2cControl::Smbus(smbus(flags, byte()?, value)?))
            }
            _ => return Err(invalid()),
        })
    }

    /// `directory` is the reservation, `flags` the first or only granule, and `len` the number of
    /// granules or bytes, or the advice.
    fn memory(&self, name: &str) -> Result<MemoryOperation, HostError> {
        let &Self { offset, len, flags: granule, data, .. } = self;
        let (file, reservation) = (FileId(self.file), ReservationId(self.directory));
        let small = || u32::try_from(len).map_err(|_| invalid());
        let granules = || granules(self.directory, granule, small()?);
        let part = || {
            let len = usize::try_from(len).map_err(|_| invalid())?;
            Ok::<_, HostError>(Granule { reservation, index: granule, len })
        };
        Ok(match name {
            "commit" => MemoryOperation::Commit(granules()?),
            "decommit" => MemoryOperation::Decommit(granules()?),
            "map" => MemoryOperation::Map(granules()?, file, offset),
            "unmap" => MemoryOperation::Unmap(granules()?),
            "advise_memory" => {
                MemoryOperation::Advise(reservation, granule, memory_advice(small()?)?)
            }
            "write_memory" => MemoryOperation::Write(reservation, granule, copy(data)?),
            "read_memory" => MemoryOperation::Read(part()?),
            "read_to_memory" => {
                MemoryOperation::ReadFile(reservation, granule, file, position(offset))
            }
            "write_from_memory" => MemoryOperation::WriteFile(part()?, file, position(offset)),
            _ => return Err(invalid()),
        })
    }

    fn socket(&self, name: &str) -> Result<SocketOperation, HostError> {
        let &Self { offset, len, flags, data, .. } = self;
        let socket = FileId(self.file);
        let small = |number: u64| u32::try_from(number).map_err(|_| invalid());
        let address = || {
            Address { family: flags, port: small(offset)?, number: small(len)?, bytes: data }.name()
        };
        let stream = |kind| {
            let credit = NonZeroU32::new(small(len)?).ok_or_else(invalid)?;
            Ok::<_, HostError>(SocketOperation::Stream { kind, file: socket, credit })
        };
        Ok(match name {
            "accept_stream" => stream(StreamKind::Accept)?,
            "receive_stream" => stream(StreamKind::Recv)?,
            "read_stream" => stream(StreamKind::Read)?,
            "socket" => new_socket(small(offset)?, small(len)?, flags, socket_options(data))?,
            "bind" => SocketOperation::Bind(socket, address()?),
            "listen" => SocketOperation::Listen(socket, small(len)?),
            "accept" => SocketOperation::Accept(socket),
            "connect" => SocketOperation::Connect(socket, address()?),
            "receive" => {
                SocketOperation::Receive(socket, usize::try_from(len).map_err(|_| invalid())?)
            }
            "send" => SocketOperation::Send(socket, copy(data)?),
            "shutdown" => SocketOperation::Shutdown(socket, direction(flags)?),
            "poll" => SocketOperation::Poll(socket, interest(flags)?),
            "send_zero_copy" => SocketOperation::SendZeroCopy(socket, copy(data)?),
            "send_to" | "send_to_zero_copy" => {
                let to = if flags == 0 { None } else { Some(ip(&address()?)?) };
                let bytes = copy(self.second)?;
                SocketOperation::send_to(self.file, bytes, to, name == "send_to_zero_copy")
            }
            // `path` is the source as text, and `files` has the interface, the size of a segment,
            // the flags and the time.
            "send_message" => {
                let to = if flags == 0 { None } else { Some(ip(&address()?)?) };
                let &[interface, segment, how, time] = self.files else { return Err(invalid()) };
                let source = if self.path.is_empty() {
                    None
                } else {
                    let text = core::str::from_utf8(self.path).map_err(|_| invalid())?;
                    Some(text.parse().map_err(|_| invalid())?)
                };
                let info = packet_info(source, small(interface)?, to)?;
                let details = send_details(time, small(how)?, small(segment)?, info)?;
                SocketOperation::SendMessage { socket, buf: copy(self.second)?, to, details }
            }
            "receive_transmit_report" => SocketOperation::ReceiveTransmitReport(socket),
            "receive_from" => {
                SocketOperation::ReceiveFrom(socket, usize::try_from(len).map_err(|_| invalid())?)
            }
            "send_files" => send_files(self.file, flags, self.files)?,
            "receive_files" => {
                SocketOperation::ReceiveFiles(socket, usize::try_from(len).map_err(|_| invalid())?)
            }
            "set_option" => SocketOperation::SetOption(socket, option(flags, len)?),
            "set_option_name" => SocketOperation::SetOption(socket, name_option(flags, self.path)?),
            "resolve" => resolve(self.path, small(offset)?, flags)?,
            _ => return Err(invalid()),
        })
    }
}

/// The options in the data of a request. Each has its number and the length of its name in four
/// bytes each, its value in eight, all with the low byte first, and then its name. Without a name
/// the length is 0. The name of a multicast group is its address as text.
fn socket_options(mut data: &[u8]) -> impl Iterator<Item = Result<SetupOption<'_>, HostError>> {
    core::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        let mut entry = || {
            let (&number, rest) = data.split_first_chunk()?;
            let (&len, rest) = rest.split_first_chunk()?;
            let (&value, rest) = rest.split_first_chunk()?;
            let len = usize::try_from(u32::from_le_bytes(len)).ok()?;
            let (name, rest) = rest.split_at_checked(len)?;
            data = rest;
            let number = u32::from_le_bytes(number);
            let name = match (len, number) {
                (0, _) => None,
                (_, CHARON_NAME_MULTICAST_GROUP) => {
                    Some(SetupName::Group(core::str::from_utf8(name).ok()?.parse().ok()?))
                }
                _ => Some(SetupName::Bytes(name)),
            };
            Some((number, u64::from_le_bytes(value), name))
        };
        // What is left of a malformed entry would be read again, but its error ends the reading.
        Some(entry().ok_or_else(invalid))
    })
}

/// The bits of an `i32`, which a language without types of numbers passes as a `u64`.
pub(super) fn signed(bits: u64) -> Result<i32, HostError> {
    u32::try_from(bits).map(u32::cast_signed).map_err(|_| invalid())
}
