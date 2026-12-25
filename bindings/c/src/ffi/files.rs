//! The functions for files and paths.

use core::ffi::c_char;
use core::num::NonZeroU64;

use alloc::ffi::CString;
use charon::error::ErrorKind;
use charon::op::{
    Allocation, Disposition, FileAccess, FileAdvice, FileKind, LockMode, LockRange, LockWait,
    Metadata, Symlinks, SyncRangeFlags, UnlinkKind, XattrFlags,
};
use charon::options::{AccessPattern, CacheMode, OpenResolve, OpenSetup};
use charon::path::KernelPath;

use super::{
    CHARON_OPEN_CREATE, CHARON_OPEN_EXCLUSIVE, CHARON_OPEN_READ, CHARON_OPEN_TRUNCATE,
    CHARON_OPEN_WRITE, bytes, charon_completion, charon_engine, charon_error, copy, guarded,
    invalid, path, submit,
};
use crate::fallible;
use crate::host::{AttributeOwner, FileId, FileOperation, HostError, Operation, Output, PathAt};

/// Bypass the page cache. Reads and writes then need aligned memory. For charon_open() only,
/// as are the flags below.
pub const CHARON_OPEN_DIRECT: u32 = 1 << 5;
/// The file will be read from start to end.
pub const CHARON_OPEN_SEQUENTIAL: u32 = 1 << 6;
/// The file will be read in no order.
pub const CHARON_OPEN_RANDOM: u32 = 1 << 7;
/// Fail if the path leaves the file system where it starts.
pub const CHARON_OPEN_SAME_FILE_SYSTEM: u32 = 1 << 8;
/// Fail if the path goes through a link that the system makes up, such as those in /proc.
pub const CHARON_OPEN_NO_MAGIC_LINKS: u32 = 1 << 9;
/// Fail if any part of the path is a symbolic link.
pub const CHARON_OPEN_NO_SYMLINKS: u32 = 1 << 10;
/// Fail if the path leaves the directory where it starts.
pub const CHARON_OPEN_BENEATH: u32 = 1 << 11;
/// Treat the directory where the path starts as the root directory.
pub const CHARON_OPEN_IN_ROOT: u32 = 1 << 12;

/// Use a symbolic link itself, not its target.
pub const CHARON_NO_FOLLOW: u32 = 1;

/// Reserve space, and make the file longer if the range ends after it.
pub const CHARON_ALLOCATE_RESERVE: u32 = 0;
/// Reserve space and keep the file's length.
pub const CHARON_ALLOCATE_KEEP_SIZE: u32 = 1;
/// Release the space of the range, which then reads as zeros.
pub const CHARON_ALLOCATE_PUNCH_HOLE: u32 = 2;
/// Make the range read as zeros.
pub const CHARON_ALLOCATE_ZERO: u32 = 3;

/// No particular use.
pub const CHARON_ADVICE_NORMAL: u32 = 0;
/// Reads in no order.
pub const CHARON_ADVICE_RANDOM: u32 = 1;
/// Reads from start to end.
pub const CHARON_ADVICE_SEQUENTIAL: u32 = 2;
/// Reads soon.
pub const CHARON_ADVICE_WILL_NEED: u32 = 3;
/// No more reads soon.
pub const CHARON_ADVICE_DONT_NEED: u32 = 4;
/// One read only.
pub const CHARON_ADVICE_NO_REUSE: u32 = 5;

/// First wait for writes of the range that already run.
pub const CHARON_SYNC_WAIT_BEFORE: u32 = 1;
/// Start to write the range.
pub const CHARON_SYNC_WRITE: u32 = 2;
/// Wait until the range is written.
pub const CHARON_SYNC_WAIT_AFTER: u32 = 4;

/// Create the attribute or replace its value.
pub const CHARON_ATTRIBUTE_SET: u32 = 0;
/// Fail if the attribute exists.
pub const CHARON_ATTRIBUTE_CREATE: u32 = 1;
/// Fail if the attribute does not exist.
pub const CHARON_ATTRIBUTE_REPLACE: u32 = 2;

/// Others may hold a shared lock too. Without it the lock is exclusive.
pub const CHARON_LOCK_SHARED: u32 = 1;
/// Fail with CHARON_ERROR_WOULD_BLOCK if another holds the lock. Without it, wait.
pub const CHARON_LOCK_NO_WAIT: u32 = 2;

/// `kind` is known.
pub const CHARON_METADATA_KIND: u32 = 1;
/// `permissions` is known.
pub const CHARON_METADATA_PERMISSIONS: u32 = 2;
/// `size` is known.
pub const CHARON_METADATA_SIZE: u32 = 4;
/// `links` is known.
pub const CHARON_METADATA_LINKS: u32 = 8;
/// `inode` is known.
pub const CHARON_METADATA_INODE: u32 = 16;
/// `modified_seconds` and `modified_nanoseconds` are known.
pub const CHARON_METADATA_MODIFIED: u32 = 32;

/// None of the kinds below.
pub const CHARON_KIND_OTHER: u32 = 0;
/// A regular file.
pub const CHARON_KIND_FILE: u32 = 1;
/// A directory.
pub const CHARON_KIND_DIRECTORY: u32 = 2;
/// A symbolic link.
pub const CHARON_KIND_SYMLINK: u32 = 3;
/// A named pipe.
pub const CHARON_KIND_FIFO: u32 = 4;
/// A socket.
pub const CHARON_KIND_SOCKET: u32 = 5;
/// A character device.
pub const CHARON_KIND_CHARACTER_DEVICE: u32 = 6;
/// A block device.
pub const CHARON_KIND_BLOCK_DEVICE: u32 = 7;

/// What the system told about a file. A field that it did not tell is 0 and has no bit in
/// `known`.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct charon_metadata {
    /// CHARON_METADATA_* of each field that is known.
    pub known: u32,
    /// One of CHARON_KIND_*.
    pub kind: u32,
    /// The permission bits, with set-user-ID, set-group-ID and sticky.
    pub permissions: u32,
    /// Number of hard links.
    pub links: u32,
    /// Size in bytes.
    pub size: u64,
    /// The inode's number.
    pub inode: u64,
    /// The last change of the content, in seconds since 1970.
    pub modified_seconds: i64,
    /// Nanoseconds to add to `modified_seconds`.
    pub modified_nanoseconds: u32,
    /// Always 0.
    pub reserved: u32,
}

impl From<&Metadata> for charon_metadata {
    fn from(metadata: &Metadata) -> Self {
        let mut known = 0;
        let mut mark = |is: bool, flag| known |= if is { flag } else { 0 };
        mark(metadata.kind.is_some(), CHARON_METADATA_KIND);
        mark(metadata.permissions.is_some(), CHARON_METADATA_PERMISSIONS);
        mark(metadata.size.is_some(), CHARON_METADATA_SIZE);
        mark(metadata.links.is_some(), CHARON_METADATA_LINKS);
        mark(metadata.inode.is_some(), CHARON_METADATA_INODE);
        mark(metadata.modified.is_some(), CHARON_METADATA_MODIFIED);
        let kind = match metadata.kind {
            None | Some(FileKind::Other) => CHARON_KIND_OTHER,
            Some(FileKind::File) => CHARON_KIND_FILE,
            Some(FileKind::Directory) => CHARON_KIND_DIRECTORY,
            Some(FileKind::Symlink) => CHARON_KIND_SYMLINK,
            Some(FileKind::Fifo) => CHARON_KIND_FIFO,
            Some(FileKind::Socket) => CHARON_KIND_SOCKET,
            Some(FileKind::CharDevice) => CHARON_KIND_CHARACTER_DEVICE,
            Some(FileKind::BlockDevice) => CHARON_KIND_BLOCK_DEVICE,
        };
        Self {
            known,
            kind,
            permissions: metadata.permissions.map_or(0, u32::from),
            links: metadata.links.unwrap_or(0),
            size: metadata.size.unwrap_or(0),
            inode: metadata.inode.unwrap_or(0),
            modified_seconds: metadata.modified.map_or(0, |time| time.seconds),
            modified_nanoseconds: metadata.modified.map_or(0, |time| time.nanoseconds),
            reserved: 0,
        }
    }
}

/// Text for the system: a path or a name, checked by the same rules as every path.
///
/// # Safety
///
/// `text` is null, or `len` bytes there are readable.
unsafe fn text(text: *const c_char, len: usize) -> Result<KernelPath, HostError> {
    // SAFETY: as the caller promises.
    let text = unsafe { bytes(text.cast(), len) }?;
    path(text)?;
    // One more for the zero byte that `CString` adds.
    let mut copy = fallible::list(len.checked_add(1).ok_or_else(invalid)?)?;
    copy.extend_from_slice(text);
    Ok(CString::new(copy).map_err(|_| invalid())?.into())
}

/// # Safety
///
/// As for [`text`].
unsafe fn path_at(
    directory: u64,
    path: *const c_char,
    path_len: usize,
) -> Result<PathAt, HostError> {
    // SAFETY: as the caller promises.
    let path = unsafe { text(path, path_len) }?;
    Ok(PathAt { directory: (directory != 0).then_some(FileId(directory)), path })
}

/// # Safety
///
/// As for [`text`].
unsafe fn owner(
    file: u64,
    path: *const c_char,
    path_len: usize,
) -> Result<AttributeOwner, HostError> {
    match (file, path_len) {
        // SAFETY: as the caller promises.
        (0, _) => Ok(AttributeOwner::Path(unsafe { text(path, path_len) }?)),
        (_, 0) => Ok(AttributeOwner::File(FileId(file))),
        _ => Err(invalid()),
    }
}

/// Refuse flags that this library does not know.
fn known(flags: u32, all: u32) -> Result<impl Fn(u32) -> bool, HostError> {
    if flags & !all != 0 {
        return Err(invalid());
    }
    Ok(move |flag| flags & flag != 0)
}

fn symlinks(flags: u32) -> Result<Symlinks, HostError> {
    let has = known(flags, CHARON_NO_FOLLOW)?;
    Ok(if has(CHARON_NO_FOLLOW) { Symlinks::DoNotFollow } else { Symlinks::Follow })
}

/// Length 0 at offset 0 is the whole file.
fn range(offset: u64, len: u64) -> Result<LockRange, HostError> {
    match (offset, NonZeroU64::new(len)) {
        (0, None) => Ok(LockRange::WholeFile),
        (_, None) => Err(invalid()),
        (offset, Some(len)) => Ok(LockRange::Bytes { offset, len }),
    }
}

fn opening(flags: u32) -> Result<(FileAccess, Disposition, OpenSetup), HostError> {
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

/// Start to open a file. The completion has its number in `value`. A relative path starts at
/// `directory`, an open directory, or at the current directory if that is 0. The path is UTF-8 on
/// Windows and any bytes elsewhere, without a zero byte. `flags` are CHARON_OPEN_*. The file takes
/// its place now, so a full engine refuses with CHARON_ERROR_BUSY and creates nothing.
///
/// An operation that was canceled can still have opened the file. If `value` is not 0, close it.
///
/// # Safety
///
/// As for charon_read(), and `path` is readable for `path_len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_open(
    engine: *const charon_engine,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let at = unsafe { path_at(directory, path, path_len) }?;
        let (access, disposition, setup) = opening(flags)?;
        Ok(Operation::File(FileOperation::Open { at, access, disposition, setup }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to close a file, and learn of errors that the system reports only then. Its number is
/// invalid once this succeeds. CHARON_ERROR_BUSY means that an operation still uses it.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_close(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::File(FileOperation::Close(FileId(file))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to read the metadata of a file. charon_completion_metadata() then gives it. `flags` are
/// 0 or CHARON_NO_FOLLOW. For `directory` and `path` see charon_open().
///
/// # Safety
///
/// As for charon_read(), and `path` is readable for `path_len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_stat(
    engine: *const charon_engine,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let at = unsafe { path_at(directory, path, path_len) }?;
        Ok(Operation::File(FileOperation::Metadata { at, symlinks: symlinks(flags)? }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to write a file through to storage. If `data_only` is not 0, metadata that reading the
/// data does not need may stay behind.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_sync(
    engine: *const charon_engine,
    file: u64,
    data_only: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::File(FileOperation::Sync { file: FileId(file), data_only: data_only != 0 }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to write a range of a file to storage. It covers no metadata, so the data may not
/// survive a power failure: use charon_sync() for that. A `len` of 0 means up to the end. `flags`
/// are CHARON_SYNC_*.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_sync_range(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: u64,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let flags = SyncRangeFlags::from_bits(flags).ok_or_else(invalid)?;
        Ok(Operation::File(FileOperation::SyncRange { file: FileId(file), offset, len, flags }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to change the space of a range of a file. `mode` is one of CHARON_ALLOCATE_*. `len`
/// is not 0.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_allocate(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: u64,
    mode: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let mode = match mode {
            CHARON_ALLOCATE_RESERVE => Allocation::Reserve,
            CHARON_ALLOCATE_KEEP_SIZE => Allocation::ReserveKeepSize,
            CHARON_ALLOCATE_PUNCH_HOLE => Allocation::PunchHole,
            CHARON_ALLOCATE_ZERO => Allocation::ZeroRange,
            _ => return Err(invalid()),
        };
        let len = NonZeroU64::new(len).ok_or_else(invalid)?;
        Ok(Operation::File(FileOperation::Allocate { file: FileId(file), offset, len, mode }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to set the length of a file. What is added reads as zeros.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_truncate(
    engine: *const charon_engine,
    file: u64,
    len: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::File(FileOperation::Truncate { file: FileId(file), len }));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to tell the system how a range of a file will be used. A `len` of 0 means up to the
/// end. `advice` is one of CHARON_ADVICE_*.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_advise(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: u64,
    advice: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let advice = match advice {
            CHARON_ADVICE_NORMAL => FileAdvice::Normal,
            CHARON_ADVICE_RANDOM => FileAdvice::Random,
            CHARON_ADVICE_SEQUENTIAL => FileAdvice::Sequential,
            CHARON_ADVICE_WILL_NEED => FileAdvice::WillNeed,
            CHARON_ADVICE_DONT_NEED => FileAdvice::DontNeed,
            CHARON_ADVICE_NO_REUSE => FileAdvice::NoReuse,
            _ => return Err(invalid()),
        };
        Ok(Operation::File(FileOperation::Advise { file: FileId(file), offset, len, advice }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to create a directory. For `directory` and `path` see charon_open().
///
/// # Safety
///
/// As for charon_read(), and `path` is readable for `path_len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_create_directory(
    engine: *const charon_engine,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let at = unsafe { path_at(directory, path, path_len) }?;
        Ok(Operation::File(FileOperation::CreateDirectory(at)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to remove a file, or a symbolic link itself. For `directory` and `path` see
/// charon_open().
///
/// # Safety
///
/// As for charon_read(), and `path` is readable for `path_len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_remove_file(
    engine: *const charon_engine,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let at = unsafe { path_at(directory, path, path_len) }?;
        Ok(Operation::File(FileOperation::Remove { at, kind: UnlinkKind::File }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to remove an empty directory. For `directory` and `path` see
/// charon_open().
///
/// # Safety
///
/// As for charon_read(), and `path` is readable for `path_len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_remove_directory(
    engine: *const charon_engine,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let at = unsafe { path_at(directory, path, path_len) }?;
        Ok(Operation::File(FileOperation::Remove { at, kind: UnlinkKind::Directory }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to rename a file or directory. It replaces a file that has the new name. Each path has
/// a directory of its own, as for charon_open().
///
/// # Safety
///
/// As for charon_read(), and `from` and `to` are readable for the lengths given.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_rename(
    engine: *const charon_engine,
    from_directory: u64,
    from: *const c_char,
    from_len: usize,
    to_directory: u64,
    to: *const c_char,
    to_len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let from = unsafe { path_at(from_directory, from, from_len) }?;
        // SAFETY: as the caller promises.
        let to = unsafe { path_at(to_directory, to, to_len) }?;
        Ok(Operation::File(FileOperation::Rename { from, to }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to create a symbolic link at `path` that says `target`. For `directory` and `path` see
/// charon_open().
///
/// # Safety
///
/// As for charon_read(), and `target` and `path` are readable for the lengths given.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_symlink(
    engine: *const charon_engine,
    target: *const c_char,
    target_len: usize,
    directory: u64,
    path: *const c_char,
    path_len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let target = unsafe { text(target, target_len) }?;
        // SAFETY: as the caller promises.
        let link = unsafe { path_at(directory, path, path_len) }?;
        Ok(Operation::File(FileOperation::Symlink { target, link }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to give the file `from` the further name `to`. Each path has a directory of its own, as
/// for charon_open(). `flags` are 0 or CHARON_NO_FOLLOW.
///
/// # Safety
///
/// As for charon_read(), and `from` and `to` are readable for the lengths given.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_link(
    engine: *const charon_engine,
    from_directory: u64,
    from: *const c_char,
    from_len: usize,
    to_directory: u64,
    to: *const c_char,
    to_len: usize,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let from = unsafe { path_at(from_directory, from, from_len) }?;
        // SAFETY: as the caller promises.
        let to = unsafe { path_at(to_directory, to, to_len) }?;
        Ok(Operation::File(FileOperation::Link { from, to, symlinks: symlinks(flags)? }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to read an extended attribute of the open file `file`, or of the file at `path` if
/// `file` is 0. A `file` with a path that is not empty is CHARON_ERROR_INVALID_INPUT.
/// The completion has up to `len` bytes of its value.
///
/// # Safety
///
/// As for charon_read(), and `path` and `name` are readable for the lengths given.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_get_attribute(
    engine: *const charon_engine,
    file: u64,
    path: *const c_char,
    path_len: usize,
    name: *const c_char,
    name_len: usize,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let owner = unsafe { owner(file, path, path_len) }?;
        // SAFETY: as the caller promises.
        let name = unsafe { text(name, name_len) }?;
        Ok(Operation::File(FileOperation::GetAttribute { owner, name, len }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to write an extended attribute of the open file `file`, or of the file at `path` if
/// `file` is 0. A `file` with a path that is not empty is CHARON_ERROR_INVALID_INPUT.
/// The value is copied first. `mode` is one of CHARON_ATTRIBUTE_*.
///
/// # Safety
///
/// As for charon_read(), and `path`, `name` and `value` are readable for the lengths given.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_set_attribute(
    engine: *const charon_engine,
    file: u64,
    path: *const c_char,
    path_len: usize,
    name: *const c_char,
    name_len: usize,
    value: *const u8,
    value_len: usize,
    mode: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let owner = unsafe { owner(file, path, path_len) }?;
        // SAFETY: as the caller promises.
        let name = unsafe { text(name, name_len) }?;
        // SAFETY: as the caller promises.
        let value = copy(unsafe { bytes(value, value_len) }?)?;
        let flags = match mode {
            CHARON_ATTRIBUTE_SET => XattrFlags::ReplaceOrCreate,
            CHARON_ATTRIBUTE_CREATE => XattrFlags::Create,
            CHARON_ATTRIBUTE_REPLACE => XattrFlags::Replace,
            _ => return Err(invalid()),
        };
        Ok(Operation::File(FileOperation::SetAttribute { owner, name, value, flags }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to lock a range of a file, or the whole file if `offset` and `len` are 0. `flags` are
/// CHARON_LOCK_*. The lock ends with charon_unlock() or when the file is closed.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_lock(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: u64,
    flags: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let has = known(flags, CHARON_LOCK_SHARED | CHARON_LOCK_NO_WAIT)?;
        let mode = if has(CHARON_LOCK_SHARED) { LockMode::Shared } else { LockMode::Exclusive };
        let wait = if has(CHARON_LOCK_NO_WAIT) { LockWait::Fail } else { LockWait::Wait };
        let range = range(offset, len)?;
        Ok(Operation::File(FileOperation::Lock { file: FileId(file), mode, range, wait }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to release a lock, given as for charon_lock().
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unlock(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    len: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::File(FileOperation::Unlock {
            file: FileId(file),
            range: range(offset, len)?,
        }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write what charon_stat() found to `*metadata`. A completion without metadata is
/// CHARON_ERROR_INVALID_INPUT.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `metadata` is
/// null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_metadata(
    completion: *const charon_completion,
    metadata: *mut charon_metadata,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let completion = unsafe { completion.as_ref() }.ok_or_else(invalid)?;
        // SAFETY: null, or memory that `charon_wait` made and nothing released.
        let Some(Output::Metadata(found)) = unsafe { completion.buffer.as_ref() }.map(|b| &b.0)
        else {
            return Err(ErrorKind::InvalidInput.into());
        };
        if metadata.is_null() {
            return Err(invalid());
        }
        // SAFETY: not null, and writable as the caller promises.
        unsafe { metadata.write(found.into()) };
        Ok(())
    })
}
