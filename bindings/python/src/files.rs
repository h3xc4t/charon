//! The operations on files and paths. The Python package checks the names it passes.

use alloc::ffi::CString;
use core::num::NonZeroU64;
use std::path::PathBuf;

use charon::error::ErrorKind;
use charon::op::{
    Allocation, Disposition, FileAccess, FileAdvice, FileKind, LockMode, LockRange, LockWait,
    Metadata as Found, Symlinks, SyncRangeFlags, UnlinkKind, XattrFlags,
};
use charon::options::{AccessPattern, CacheMode, OpenResolve, OpenSetup};
use charon::path::KernelPath;
use charon_c::host::{AttributeOwner, FileId, FileOperation, HostError, Operation, PathAt};
use pyo3::buffer::PyBuffer;
use pyo3::prelude::*;

use crate::{Engine, copied, failure};

/// An open directory or none, and a path.
type At = (Option<u64>, PathBuf);

/// The metadata of a file. What the system did not tell is `None`.
#[pyclass(frozen, get_all, module = "charon._native")]
pub(crate) struct Metadata {
    kind: Option<&'static str>,
    permissions: Option<u16>,
    size: Option<u64>,
    links: Option<u32>,
    inode: Option<u64>,
    /// Seconds since 1970 and nanoseconds.
    modified: Option<(i64, u32)>,
}

impl From<&Found> for Metadata {
    fn from(found: &Found) -> Self {
        let kind = found.kind.map(|kind| match kind {
            FileKind::File => "file",
            FileKind::Directory => "directory",
            FileKind::Symlink => "symlink",
            FileKind::Fifo => "fifo",
            FileKind::Socket => "socket",
            FileKind::CharDevice => "character device",
            FileKind::BlockDevice => "block device",
            FileKind::Other => "other",
        });
        Self {
            kind,
            permissions: found.permissions,
            size: found.size,
            links: found.links,
            inode: found.inode,
            modified: found.modified.map(|time| (time.seconds, time.nanoseconds)),
        }
    }
}

const fn invalid() -> HostError {
    HostError::Engine(charon::error::Error::new(ErrorKind::InvalidInput))
}

fn text(path: PathBuf) -> Result<KernelPath, HostError> {
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStringExt::into_vec(path.into_os_string());
    #[cfg(windows)]
    let bytes = path.into_os_string().into_string().map_err(|_| invalid())?.into_bytes();
    Ok(CString::new(bytes).map_err(|_| invalid())?.into())
}

fn at((directory, path): At) -> Result<PathAt, HostError> {
    Ok(PathAt { directory: directory.map(FileId), path: text(path)? })
}

const fn symlinks(follow: bool) -> Symlinks {
    if follow { Symlinks::Follow } else { Symlinks::DoNotFollow }
}

const fn range(offset: u64, size: Option<u64>) -> Result<LockRange, HostError> {
    let Some(size) = size else { return Ok(LockRange::WholeFile) };
    let Some(len) = NonZeroU64::new(size) else { return Err(invalid()) };
    Ok(LockRange::Bytes { offset, len })
}

fn owner(file: Option<u64>, path: Option<PathBuf>) -> Result<AttributeOwner, HostError> {
    match (file, path) {
        (Some(file), None) => Ok(AttributeOwner::File(FileId(file))),
        (None, Some(path)) => Ok(AttributeOwner::Path(text(path)?)),
        _ => Err(invalid()),
    }
}

fn opening(modes: &[String]) -> Result<(FileAccess, Disposition, OpenSetup), HostError> {
    const KNOWN: [&str; 13] = [
        "read",
        "write",
        "create",
        "truncate",
        "exclusive",
        "direct",
        "sequential",
        "random",
        "same file system",
        "no magic links",
        "no symlinks",
        "beneath",
        "in root",
    ];
    if modes.iter().any(|mode| !KNOWN.contains(&mode.as_str())) {
        return Err(invalid());
    }
    let has = |name| modes.iter().any(|mode| mode == name);
    let access = match (has("read"), has("write")) {
        (true, false) => FileAccess::Read,
        (false, true) => FileAccess::Write,
        (true, true) => FileAccess::ReadWrite,
        (false, false) => return Err(invalid()),
    };
    let disposition = match (has("exclusive"), has("create"), has("truncate")) {
        (true, false, _) => return Err(invalid()),
        (true, true, _) => Disposition::CreateNew,
        (false, true, true) => Disposition::CreateOrTruncate,
        (false, true, false) => Disposition::OpenOrCreate,
        (false, false, true) => Disposition::TruncateExisting,
        (false, false, false) => Disposition::OpenExisting,
    };
    if disposition != Disposition::OpenExisting && !has("write") {
        return Err(invalid());
    }
    let pattern = match (has("sequential"), has("random")) {
        (false, false) => AccessPattern::Unspecified,
        (true, false) => AccessPattern::Sequential,
        (false, true) => AccessPattern::Random,
        (true, true) => return Err(invalid()),
    };
    let mut resolve = OpenResolve::empty();
    resolve.set(OpenResolve::NO_XDEV, has("same file system"));
    resolve.set(OpenResolve::NO_MAGICLINKS, has("no magic links"));
    resolve.set(OpenResolve::NO_SYMLINKS, has("no symlinks"));
    resolve.set(OpenResolve::BENEATH, has("beneath"));
    resolve.set(OpenResolve::IN_ROOT, has("in root"));
    let cache = if has("direct") { CacheMode::Direct } else { CacheMode::Cached };
    Ok((access, disposition, OpenSetup { cache, resolve, pattern }))
}

impl Engine {
    /// Start an operation and return its number.
    fn begin(
        &self,
        py: Python<'_>,
        tag: u64,
        operation: impl FnOnce() -> Result<FileOperation, HostError> + Send,
    ) -> PyResult<u64> {
        self.ask(py, |host| host.submit(Operation::File(operation()?), tag)).map(|id| id.0)
    }
}

#[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a list by value")]
#[pyfunction]
pub(crate) fn start_open(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    path: At,
    modes: Vec<String>,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        let (access, disposition, setup) = opening(&modes)?;
        Ok(FileOperation::Open { at: at(path)?, access, disposition, setup })
    })
}

#[pyfunction]
pub(crate) fn start_close(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || Ok(FileOperation::Close(FileId(file))))
}

#[pyfunction]
pub(crate) fn metadata(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    path: At,
    follow: bool,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        Ok(FileOperation::Metadata { at: at(path)?, symlinks: symlinks(follow) })
    })
}

#[pyfunction]
pub(crate) fn sync(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    data_only: bool,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || Ok(FileOperation::Sync { file: FileId(file), data_only }))
}

#[pyfunction]
pub(crate) fn sync_range(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    offset: u64,
    size: u64,
    steps: u32,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        let flags = SyncRangeFlags::from_bits(steps).ok_or(invalid())?;
        Ok(FileOperation::SyncRange { file: FileId(file), offset, len: size, flags })
    })
}

#[pyfunction]
pub(crate) fn allocate(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    offset: u64,
    size: u64,
    how: &str,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        let mode = match how {
            "reserve" => Allocation::Reserve,
            "reserve keep size" => Allocation::ReserveKeepSize,
            "punch hole" => Allocation::PunchHole,
            "zero" => Allocation::ZeroRange,
            _ => return Err(invalid()),
        };
        let len = NonZeroU64::new(size).ok_or(invalid())?;
        Ok(FileOperation::Allocate { file: FileId(file), offset, len, mode })
    })
}

#[pyfunction]
pub(crate) fn truncate(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    size: u64,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || Ok(FileOperation::Truncate { file: FileId(file), len: size }))
}

#[pyfunction]
pub(crate) fn advise(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    offset: u64,
    size: u64,
    advice: &str,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        let advice = match advice {
            "normal" => FileAdvice::Normal,
            "random" => FileAdvice::Random,
            "sequential" => FileAdvice::Sequential,
            "will need" => FileAdvice::WillNeed,
            "dont need" => FileAdvice::DontNeed,
            "no reuse" => FileAdvice::NoReuse,
            _ => return Err(invalid()),
        };
        Ok(FileOperation::Advise { file: FileId(file), offset, len: size, advice })
    })
}

#[pyfunction]
pub(crate) fn create_directory(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    path: At,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || Ok(FileOperation::CreateDirectory(at(path)?)))
}

#[pyfunction]
pub(crate) fn remove(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    path: At,
    directory: bool,
    tag: u64,
) -> PyResult<u64> {
    let kind = if directory { UnlinkKind::Directory } else { UnlinkKind::File };
    engine.get().begin(py, tag, || Ok(FileOperation::Remove { at: at(path)?, kind }))
}

#[pyfunction]
pub(crate) fn rename(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    old: At,
    new: At,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || Ok(FileOperation::Rename { from: at(old)?, to: at(new)? }))
}

#[pyfunction]
pub(crate) fn symlink(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    target: PathBuf,
    link: At,
    tag: u64,
) -> PyResult<u64> {
    engine
        .get()
        .begin(py, tag, || Ok(FileOperation::Symlink { target: text(target)?, link: at(link)? }))
}

#[pyfunction]
pub(crate) fn link(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    old: At,
    new: At,
    follow: bool,
    tag: u64,
) -> PyResult<u64> {
    let symlinks = symlinks(follow);
    engine
        .get()
        .begin(py, tag, || Ok(FileOperation::Link { from: at(old)?, to: at(new)?, symlinks }))
}

#[pyfunction]
pub(crate) fn get_attribute(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: Option<u64>,
    path: Option<PathBuf>,
    name: PathBuf,
    size: usize,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        let owner = owner(file, path)?;
        Ok(FileOperation::GetAttribute { owner, name: text(name)?, len: size })
    })
}

#[expect(clippy::too_many_arguments, reason = "the Python package names them")]
#[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a buffer by value")]
#[pyfunction]
pub(crate) fn set_attribute(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: Option<u64>,
    path: Option<PathBuf>,
    name: PathBuf,
    value: PyBuffer<u8>,
    mode: &str,
    tag: u64,
) -> PyResult<u64> {
    let flags = match mode {
        "set" => XattrFlags::ReplaceOrCreate,
        "create" => XattrFlags::Create,
        "replace" => XattrFlags::Replace,
        _ => return Err(failure(py, invalid())),
    };
    let value = copied(py, &value)?;
    engine.get().begin(py, tag, || {
        let owner = owner(file, path)?;
        Ok(FileOperation::SetAttribute { owner, name: text(name)?, value, flags })
    })
}

#[expect(clippy::too_many_arguments, reason = "the Python package names them")]
#[pyfunction]
pub(crate) fn lock(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    offset: u64,
    size: Option<u64>,
    shared: bool,
    wait: bool,
    tag: u64,
) -> PyResult<u64> {
    let mode = if shared { LockMode::Shared } else { LockMode::Exclusive };
    let wait = if wait { LockWait::Wait } else { LockWait::Fail };
    engine.get().begin(py, tag, || {
        Ok(FileOperation::Lock { file: FileId(file), mode, range: range(offset, size)?, wait })
    })
}

#[pyfunction]
pub(crate) fn unlock(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    file: u64,
    offset: u64,
    size: Option<u64>,
    tag: u64,
) -> PyResult<u64> {
    engine.get().begin(py, tag, || {
        Ok(FileOperation::Unlock { file: FileId(file), range: range(offset, size)? })
    })
}
