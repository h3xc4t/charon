//! Operations on files and paths.

use core::num::NonZeroU64;
use std::fs::File;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{
    Allocation, BorrowedDescriptor, DirectoryDescriptor, Disposition, FileAccess, FileAdvice,
    LockMode, LockRange, LockWait, Symlinks, SyncRangeFlags, SyscallOp, TargetDescriptor,
    UnlinkKind, XattrFlags,
};
use charon::options::OpenSetup;
use charon::path::{KernelPath, MetadataBuf};
use charon::resource::Resource;
use charon::state::Unsubmitted;

#[cfg(windows)]
use super::HostError;
use super::memory::{Buffer, Buffers};
use super::{FileId, OperationId, Owner, Pending};

/// A path, and the open directory where it starts if it is relative.
///
/// On Windows a path that starts at an open directory is one name.
#[derive(Debug)]
pub struct PathAt {
    /// `None` for the current directory of the process.
    directory: Option<FileId>,
    path: KernelPath,
    /// The directory of a Windows path without `directory`, which [`anchor`](Self::anchor) opens.
    parent: Option<File>,
}

impl PathAt {
    /// A path that starts at `directory`, or at the current directory of the process.
    #[must_use]
    pub const fn new(directory: Option<FileId>, path: KernelPath) -> Self {
        Self { directory, path, parent: None }
    }

    /// Open the directory of the path and keep only the last name. The engine takes nothing else
    /// on Windows. The calling thread waits for that, and not the engine.
    #[cfg(windows)]
    fn anchor(&mut self) -> Result<(), HostError> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::path::Path;
        /// `FILE_FLAG_BACKUP_SEMANTICS` in `winbase.h`: open a directory.
        const BACKUP: u32 = 0x0200_0000;

        if self.directory.is_some() {
            return Ok(());
        }
        let path = self.path.as_c_str().to_str().map_err(|_| ErrorKind::InvalidInput)?;
        // It turns `.` and `..` into names.
        let path = std::path::absolute(Path::new(path)).map_err(Error::from)?;
        let (Some(name), Some(parent)) = (path.file_name(), path.parent()) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let mut options = std::fs::OpenOptions::new();
        let parent = options.read(true).custom_flags(BACKUP).open(parent).map_err(Error::from)?;
        let name = super::request::text(name.as_encoded_bytes())?;
        self.path = name;
        self.parent = Some(parent);
        Ok(())
    }
}

/// What an extended attribute belongs to.
#[derive(Debug)]
pub enum AttributeOwner {
    /// The file at this path.
    Path(KernelPath),
    /// An open file.
    File(FileId),
}

/// One operation on files or paths. Each runs the operation of [`SyscallOp`] that it names.
#[derive(Debug)]
pub enum FileOperation {
    /// Open a file and register it: `OpenAt`. The output is its number.
    Open {
        /// The file.
        at: PathAt,
        /// Reading, writing or both.
        access: FileAccess,
        /// Whether to create or empty it.
        disposition: Disposition,
        /// Caching, path resolution and access pattern.
        setup: OpenSetup,
    },
    /// Close a file: `Close`. Its number is invalid once this is accepted.
    Close(FileId),
    /// Read a file's metadata: `Statx`.
    Metadata {
        /// The file.
        at: PathAt,
        /// Whether to describe a symbolic link or its target.
        symlinks: Symlinks,
    },
    /// Write a file through to storage: `FsSync`.
    Sync {
        /// The file.
        file: FileId,
        /// Leave out metadata that reading the data does not need.
        data_only: bool,
    },
    /// Write a range of a file to storage: `SyncFileRange`.
    SyncRange {
        /// The file.
        file: FileId,
        /// The start of the range.
        offset: u64,
        /// The length, or 0 for everything after `offset`.
        len: u64,
        /// What to do and to wait for.
        flags: SyncRangeFlags,
    },
    /// Change the space of a file: `Fallocate`.
    Allocate {
        /// The file.
        file: FileId,
        /// The start of the range.
        offset: u64,
        /// Its length.
        len: NonZeroU64,
        /// What to do with the range.
        mode: Allocation,
    },
    /// Set the length of a file: `Truncate`.
    Truncate {
        /// The file.
        file: FileId,
        /// Its new length.
        len: u64,
    },
    /// Tell the system how a range will be used: `FileAdvise`.
    Advise {
        /// The file.
        file: FileId,
        /// The start of the range.
        offset: u64,
        /// The length, or 0 for everything after `offset`.
        len: u64,
        /// The use.
        advice: FileAdvice,
    },
    /// Create a directory: `MkdirAt`.
    CreateDirectory(PathAt),
    /// Remove a file or an empty directory: `UnlinkAt`.
    Remove {
        /// What to remove.
        at: PathAt,
        /// Which of the two it is.
        kind: UnlinkKind,
    },
    /// Rename a file or directory: `RenameAt`.
    Rename {
        /// The old name.
        from: PathAt,
        /// The new name.
        to: PathAt,
    },
    /// Create a symbolic link: `SymlinkAt`.
    Symlink {
        /// What the link says.
        target: KernelPath,
        /// The link.
        link: PathAt,
    },
    /// Give a file another name: `LinkAt`.
    Link {
        /// The file.
        from: PathAt,
        /// The new name.
        to: PathAt,
        /// Whether to link a symbolic link or its target.
        symlinks: Symlinks,
    },
    /// Read an extended attribute: `GetXattr` or `FGetXattr`.
    GetAttribute {
        /// The file.
        owner: AttributeOwner,
        /// The attribute.
        name: KernelPath,
        /// The most bytes to read.
        len: usize,
    },
    /// Write an extended attribute: `SetXattr` or `FSetXattr`.
    SetAttribute {
        /// The file.
        owner: AttributeOwner,
        /// The attribute.
        name: KernelPath,
        /// Its value.
        value: IoBuf<Heap, Unsubmitted>,
        /// Whether it may or must exist.
        flags: XattrFlags,
    },
    /// Lock a file or a range: `LockFile`.
    Lock {
        /// The file.
        file: FileId,
        /// Shared or exclusive.
        mode: LockMode,
        /// What to lock.
        range: LockRange,
        /// Whether to wait for others.
        wait: LockWait,
    },
    /// Release a lock: `UnlockFile`.
    Unlock {
        /// The file.
        file: FileId,
        /// What to release.
        range: LockRange,
    },
}

impl FileOperation {
    /// Take the directories that the host opened for the paths. Only Windows has them.
    pub(super) const fn parents(&mut self) -> [Option<File>; 2] {
        match self {
            Self::Open { at, .. }
            | Self::Metadata { at, .. }
            | Self::CreateDirectory(at)
            | Self::Remove { at, .. }
            | Self::Symlink { link: at, .. } => [at.parent.take(), None],
            Self::Rename { from, to } | Self::Link { from, to, .. } => {
                [from.parent.take(), to.parent.take()]
            }
            Self::Close(_)
            | Self::GetAttribute { .. }
            | Self::SetAttribute { .. }
            | Self::Sync { .. }
            | Self::SyncRange { .. }
            | Self::Allocate { .. }
            | Self::Truncate { .. }
            | Self::Advise { .. }
            | Self::Lock { .. }
            | Self::Unlock { .. } => [None, None],
        }
    }
}

#[cfg(windows)]
impl FileOperation {
    /// [`PathAt::anchor`] for each path.
    pub(super) fn anchor(&mut self) -> Result<(), HostError> {
        match self {
            Self::Open { at, .. }
            | Self::Metadata { at, .. }
            | Self::CreateDirectory(at)
            | Self::Remove { at, .. }
            | Self::Symlink { link: at, .. } => at.anchor(),
            Self::Rename { from, to } | Self::Link { from, to, .. } => {
                from.anchor()?;
                to.anchor()
            }
            Self::Close(_)
            | Self::Sync { .. }
            | Self::SyncRange { .. }
            | Self::Allocate { .. }
            | Self::Truncate { .. }
            | Self::Advise { .. }
            | Self::GetAttribute { .. }
            | Self::SetAttribute { .. }
            | Self::Lock { .. }
            | Self::Unlock { .. } => Ok(()),
        }
    }
}

fn borrowed(file: &File) -> BorrowedDescriptor<'_> {
    #[cfg(not(windows))]
    use std::os::fd::AsFd as _;
    #[cfg(windows)]
    use std::os::windows::io::AsHandle as _;
    core::cfg_select! {
        windows => { file.as_handle() }
        _ => { file.as_fd() }
    }
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    pub(super) fn target(
        &mut self,
        file: FileId,
    ) -> Result<TargetDescriptor<'env, 'static>, Error> {
        Ok(self.file(file)?.id().into())
    }

    fn directory<'fd>(
        &mut self,
        directory: Option<FileId>,
        parent: Option<&'fd File>,
    ) -> Result<Option<DirectoryDescriptor<'env, 'fd>>, Error> {
        let Some(directory) = directory else {
            return Ok(parent.map(|parent| borrowed(parent).into()));
        };
        match self.file(directory)? {
            Resource::Directory(directory) => Ok(Some(directory.into())),
            Resource::Seekable(_)
            | Resource::Sequential(_)
            | Resource::Datagram(_)
            | Resource::Listener(_) => Err(Error::new(ErrorKind::NotADirectory)),
        }
    }

    /// Start an operation on files.
    pub(super) fn submit_file(
        &mut self,
        mut operation: FileOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        // The engine borrows the directories of Windows paths until it has the operation.
        let parents = operation.parents();
        let [first, second] = parents.each_ref().map(Option::as_ref);
        match operation {
            FileOperation::Close(file) => self.close(file, tag),
            FileOperation::Open {
                at: PathAt { directory, path, .. },
                access,
                disposition,
                setup,
            } => {
                let dir = self.directory(directory, first)?;
                let op = SyscallOp::OpenAt { dir, path, access, disposition, setup };
                self.submit_opening(op, tag)
            }
            operation @ (FileOperation::GetAttribute { .. }
            | FileOperation::SetAttribute { .. }
            | FileOperation::Metadata { .. }
            | FileOperation::CreateDirectory(_)
            | FileOperation::Remove { .. }
            | FileOperation::Rename { .. }
            | FileOperation::Symlink { .. }
            | FileOperation::Link { .. }
            | FileOperation::Sync { .. }
            | FileOperation::SyncRange { .. }
            | FileOperation::Allocate { .. }
            | FileOperation::Truncate { .. }
            | FileOperation::Advise { .. }
            | FileOperation::Lock { .. }
            | FileOperation::Unlock { .. }) => {
                let op = self.file_op(operation, [first, second])?;
                self.start(op, tag)
            }
        }
    }

    /// The operation of the engine, without any effect yet. `Unsupported` for one that needs more
    /// than its start: it opens or closes a file.
    pub(super) fn file_op<'fd>(
        &mut self,
        operation: FileOperation,
        [first, second]: [Option<&'fd File>; 2],
    ) -> Result<SyscallOp<'env, 'fd, Buffers<'r>>, Error> {
        Ok(match operation {
            FileOperation::Close(_) | FileOperation::Open { .. } => {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            FileOperation::GetAttribute { owner, name, len } => {
                let buf = IoBuf::try_heap(len)?.widen();
                match owner {
                    AttributeOwner::Path(path) => SyscallOp::GetXattr { path, name, buf },
                    AttributeOwner::File(file) => {
                        SyscallOp::FGetXattr { target: self.target(file)?, name, buf }
                    }
                }
            }
            FileOperation::SetAttribute { owner, name, value, flags } => {
                self.set_attribute(owner, name, value.widen(), flags)?
            }
            FileOperation::Metadata { at: PathAt { directory, path, .. }, symlinks } => {
                let buf = MetadataBuf::try_new()?;
                SyscallOp::Statx { dir: self.directory(directory, first)?, path, symlinks, buf }
            }
            FileOperation::CreateDirectory(PathAt { directory, path, .. }) => {
                SyscallOp::MkdirAt { dir: self.directory(directory, first)?, path }
            }
            FileOperation::Remove { at: PathAt { directory, path, .. }, kind } => {
                SyscallOp::UnlinkAt { dir: self.directory(directory, first)?, path, kind }
            }
            FileOperation::Rename { from, to } => SyscallOp::RenameAt {
                from_dir: self.directory(from.directory, first)?,
                from: from.path,
                to_dir: self.directory(to.directory, second)?,
                to: to.path,
            },
            FileOperation::Symlink { target, link: PathAt { directory, path: link, .. } } => {
                SyscallOp::SymlinkAt { target, dir: self.directory(directory, first)?, link }
            }
            FileOperation::Link { from, to, symlinks } => SyscallOp::LinkAt {
                old_dir: self.directory(from.directory, first)?,
                old_path: from.path,
                new_dir: self.directory(to.directory, second)?,
                new_path: to.path,
                symlinks,
            },
            FileOperation::Sync { file, data_only } => {
                SyscallOp::FsSync { target: self.target(file)?, data_only }
            }
            FileOperation::SyncRange { file, offset, len, flags } => {
                SyscallOp::SyncFileRange { target: self.target(file)?, offset, len, flags }
            }
            FileOperation::Allocate { file, offset, len, mode } => {
                SyscallOp::Fallocate { target: self.target(file)?, offset, len, mode }
            }
            FileOperation::Truncate { file, len } => {
                SyscallOp::Truncate { target: self.target(file)?, len }
            }
            FileOperation::Advise { file, offset, len, advice } => {
                SyscallOp::FileAdvise { target: self.target(file)?, offset, len, advice }
            }
            FileOperation::Lock { file, mode, range, wait } => {
                SyscallOp::LockFile { target: self.target(file)?, mode, range, wait }
            }
            FileOperation::Unlock { file, range } => {
                SyscallOp::UnlockFile { target: self.target(file)?, range }
            }
        })
    }

    fn set_attribute(
        &mut self,
        owner: AttributeOwner,
        name: KernelPath,
        value: Buffer<'r>,
        flags: XattrFlags,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        Ok(match owner {
            AttributeOwner::Path(path) => SyscallOp::SetXattr { path, name, value, flags },
            AttributeOwner::File(file) => {
                SyscallOp::FSetXattr { target: self.target(file)?, name, value, flags }
            }
        })
    }

    /// Start an operation whose completion brings a descriptor. Its place is taken first, so
    /// a full host refuses before the system does anything.
    pub(super) fn submit_opening(
        &mut self,
        op: SyscallOp<'env, '_, Buffers<'r>>,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let place = self.reserve()?;
        match self.engine.submit(op) {
            Ok(ticket) => Ok(self.admitted(tag, Pending::Running(ticket), Some(place))),
            Err(rejected) => {
                self.place(place)?.free();
                Err(rejected.error)
            }
        }
    }

    /// Start to close a file. If the engine refuses, the file keeps its number.
    fn close(&mut self, file: FileId, tag: u64) -> Result<OperationId, Error> {
        let id = self.file(file)?.id();
        if self.streams.holds(file) {
            return Err(Error::new(ErrorKind::Busy));
        }
        let descriptor = self.engine.unregister(id)?;
        let rejected = match self.engine.submit(SyscallOp::Close { descriptor }) {
            Ok(ticket) => {
                self.place(file)?.free();
                return Ok(self.admitted(tag, Pending::Running(ticket), None));
            }
            Err(rejected) => rejected,
        };
        let SyscallOp::Close { descriptor } = rejected.op else { return Err(rejected.error) };
        self.restore(file, descriptor)?;
        Err(rejected.error)
    }
}
