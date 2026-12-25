//! Operations on files and paths.

use core::num::NonZeroU64;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{
    Allocation, DirectoryDescriptor, Disposition, FileAccess, FileAdvice, LockMode, LockRange,
    LockWait, Symlinks, SyncRangeFlags, SyscallOp, TargetDescriptor, UnlinkKind, XattrFlags,
};
use charon::options::OpenSetup;
use charon::path::{KernelPath, MetadataBuf};
use charon::resource::Resource;
use charon::state::Unsubmitted;

use super::{FileId, OperationId, Owner, Pending, PlaceState};

/// A path, and the open directory where it starts if it is relative.
#[derive(Debug)]
pub struct PathAt {
    /// `None` for the current directory of the process.
    pub directory: Option<FileId>,
    /// The path.
    pub path: KernelPath,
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

impl<'env> Owner<'_, 'env> {
    fn target(&mut self, file: FileId) -> Result<TargetDescriptor<'env, 'static>, Error> {
        Ok(self.file(file)?.id().into())
    }

    fn directory(
        &mut self,
        directory: Option<FileId>,
    ) -> Result<Option<DirectoryDescriptor<'env, 'static>>, Error> {
        let Some(directory) = directory else { return Ok(None) };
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
        operation: FileOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let op = match operation {
            FileOperation::Close(file) => return self.close(file, tag),
            FileOperation::Open { at: PathAt { directory, path }, access, disposition, setup } => {
                let dir = self.directory(directory)?;
                let op = SyscallOp::OpenAt { dir, path, access, disposition, setup };
                return self.submit_opening(op, tag);
            }
            FileOperation::GetAttribute { owner, name, len } => {
                let buf = IoBuf::try_heap(len)?;
                match owner {
                    AttributeOwner::Path(path) => SyscallOp::GetXattr { path, name, buf },
                    AttributeOwner::File(file) => {
                        SyscallOp::FGetXattr { target: self.target(file)?, name, buf }
                    }
                }
            }
            FileOperation::SetAttribute { owner, name, value, flags } => match owner {
                AttributeOwner::Path(path) => SyscallOp::SetXattr { path, name, value, flags },
                AttributeOwner::File(file) => {
                    SyscallOp::FSetXattr { target: self.target(file)?, name, value, flags }
                }
            },
            FileOperation::Metadata { at: PathAt { directory, path }, symlinks } => {
                let buf = MetadataBuf::try_new()?;
                SyscallOp::Statx { dir: self.directory(directory)?, path, symlinks, buf }
            }
            FileOperation::CreateDirectory(PathAt { directory, path }) => {
                SyscallOp::MkdirAt { dir: self.directory(directory)?, path }
            }
            FileOperation::Remove { at: PathAt { directory, path }, kind } => {
                SyscallOp::UnlinkAt { dir: self.directory(directory)?, path, kind }
            }
            FileOperation::Rename { from, to } => SyscallOp::RenameAt {
                from_dir: self.directory(from.directory)?,
                from: from.path,
                to_dir: self.directory(to.directory)?,
                to: to.path,
            },
            FileOperation::Symlink { target, link: PathAt { directory, path: link } } => {
                SyscallOp::SymlinkAt { target, dir: self.directory(directory)?, link }
            }
            FileOperation::Link { from, to, symlinks } => SyscallOp::LinkAt {
                old_dir: self.directory(from.directory)?,
                old_path: from.path,
                new_dir: self.directory(to.directory)?,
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
        };
        self.start(op, tag)
    }

    /// Start an operation whose completion brings a descriptor. Its place is taken first, so
    /// a full host refuses before the system does anything.
    fn submit_opening(
        &mut self,
        op: SyscallOp<'env, 'static, Heap>,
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
        let descriptor = self.engine.unregister(id)?;
        let rejected = match self.engine.submit(SyscallOp::Close { descriptor }) {
            Ok(ticket) => {
                self.place(file)?.free();
                return Ok(self.admitted(tag, Pending::Running(ticket), None));
            }
            Err(rejected) => rejected,
        };
        let SyscallOp::Close { descriptor } = rejected.op else { return Err(rejected.error) };
        let again = self.engine.register(descriptor);
        let place = self.place(file)?;
        match again {
            Ok(resource) => place.state = PlaceState::Open(resource),
            Err(_) => place.free(),
        }
        Err(rejected.error)
    }
}
