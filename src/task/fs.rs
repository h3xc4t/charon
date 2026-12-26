//! Files on a [`Handle`].
//!
//! A read or write names its position. [`ByteSource::chunks`] reads a file from
//! start to end. How dropped futures and a full engine behave:
//! [`task::io`](super::io).
//!
//! On Windows the functions that take a path open the directory it is in on the
//! calling thread, which can take long on a network file system, and register
//! it with the engine for as long as the operation runs. They take what
//! [`SyscallOp::OpenAt`] and [`SyscallOp::MkdirAt`] take there, so they follow no
//! symbolic link at the end of the path, except [`metadata`]. A file that `std`
//! opens needs `FILE_FLAG_OVERLAPPED` for [`File::from_std`].

use alloc::ffi::CString;
use std::path::Path;

use super::handle::{Descriptor, Handle};
use super::io::{ByteSink, ByteSource, Failure, Sealed, Transfer, finish, mismatched};
use crate::buf::{Heap, IoBuf};
use crate::error::{Error, ErrorKind};
use crate::op::{
    DirectoryDescriptor, Disposition, Done, FileAccess, Metadata, OwnedDescriptor, Symlinks,
    SyscallOp, TargetDescriptor, UnlinkKind,
};
use crate::options::OpenSetup;
use crate::path::{KernelPath, MetadataBuf};
use crate::resource::{Registered, ResourceKind};
use crate::state::{Completed, Unsubmitted};

/// A regular file or block device. A clone is the same open file.
#[derive(Debug, Clone)]
pub struct File {
    handle: Handle,
    descriptor: Descriptor,
}

impl File {
    /// Hands an open file to the engine.
    ///
    /// # Errors
    ///
    /// Gives the file back with the errors of [`Handle::attach`], or with
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput) if it
    /// has no positions, as a pipe or terminal.
    pub async fn from_std(
        handle: &Handle,
        file: std::fs::File,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let file = OwnedDescriptor::from(file);
        let place = match handle.place() {
            Ok(place) => place,
            Err(error) => return Err((error, file)),
        };
        let descriptor = place.attach(file, Some(ResourceKind::Seekable)).await?;
        Ok(Self { handle: handle.clone(), descriptor })
    }

    /// Reads up to the capacity of `buf` from `position`. No bytes mean the
    /// end of the file.
    pub fn read_at(&self, buf: IoBuf<Heap, Unsubmitted>, position: u64) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::read(self.handle.submit_with(target, buf, move |buf, engine, [target]| {
            engine.queue(SyscallOp::Read { target, buf, offset: Some(position) })
        }))
    }

    /// Writes the filled part of `buf`, or its beginning, at `position`.
    pub fn write_at(&self, buf: IoBuf<Heap, Unsubmitted>, position: u64) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::write(self.handle.submit_with(target, buf, move |buf, engine, [target]| {
            engine.queue(SyscallOp::Write { target, buf, offset: Some(position) })
        }))
    }

    /// Writes all of the filled part of `buf` at `position`.
    ///
    /// # Errors
    ///
    /// Those of [`ByteSink::write_all_to`].
    pub async fn write_all_at(
        &self,
        buf: IoBuf<Heap, Unsubmitted>,
        position: u64,
    ) -> Result<IoBuf<Heap, Completed>, Failure> {
        self.write_all_to(position, buf).await
    }

    /// Waits until the contents and metadata have reached storage.
    ///
    /// # Errors
    ///
    /// The system's error. After one, some data may be stored and some not.
    pub async fn sync_all(&self) -> Result<(), Failure> {
        self.sync(false).await
    }

    /// Waits until the contents have reached storage, with only as much
    /// metadata as it takes to read them.
    ///
    /// # Errors
    ///
    /// Those of [`sync_all`](Self::sync_all).
    pub async fn sync_data(&self) -> Result<(), Failure> {
        self.sync(true).await
    }

    async fn sync(&self, data_only: bool) -> Result<(), Failure> {
        let target = [self.descriptor.clone()];
        finish(self.handle.submit_with(target, (), move |(), engine, [target]| {
            engine.queue(SyscallOp::FsSync { target, data_only })
        }))
        .await
        .map(drop)
    }

    /// Cuts or extends the file to `len` bytes.
    ///
    /// # Errors
    ///
    /// The system's error.
    pub async fn set_len(&self, len: u64) -> Result<(), Failure> {
        let target = [self.descriptor.clone()];
        finish(self.handle.submit_with(target, (), move |(), engine, [target]| {
            engine.queue(SyscallOp::Truncate { target, len })
        }))
        .await
        .map(drop)
    }
}

impl Sealed for File {}

impl ByteSource for File {
    fn read_from(&self, position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.read_at(buf, position)
    }
}

impl ByteSink for File {
    fn write_to(&self, position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.write_at(buf, position)
    }
}

/// How many directories an operation names for each path. An engine on Windows
/// takes one name below an open directory, elsewhere a whole path.
const DIRECTORIES: usize = if cfg!(windows) { 1 } else { 0 };

/// A path as the engine takes it.
struct Location {
    directory: [Descriptor; DIRECTORIES],
    path: KernelPath,
}

impl Location {
    #[cfg(unix)]
    fn new(_: &Handle, path: &Path) -> core::future::Ready<Result<Self, Failure>> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = kernel_path(path.as_os_str().as_bytes());
        core::future::ready(path.map(|path| Self { directory: [], path }))
    }

    /// Opens the directory that `path` is in.
    #[cfg(windows)]
    async fn new(handle: &Handle, path: &Path) -> Result<Self, Failure> {
        use std::os::windows::fs::OpenOptionsExt as _;

        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

        let refused = |error: std::io::Error| Failure::refused(error.into());
        let place = handle.place().map_err(Failure::refused)?;
        // Without `.` and `..`, which are no names.
        let path = std::path::absolute(path).map_err(refused)?;
        // A root is described as the directory itself, by no name.
        let (parent, name) = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => (parent, name),
            _ => (path.as_path(), std::ffi::OsStr::new("")),
        };
        let Some(name) = name.to_str() else {
            return Err(Failure::refused(Error::new(ErrorKind::InvalidInput)));
        };
        let path = kernel_path(name.as_bytes())?;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)
            .map_err(refused)?;
        let attached = place.attach(directory.into(), Some(ResourceKind::Directory)).await;
        let directory = attached.map_err(|(error, _directory)| Failure::refused(error))?;
        Ok(Self { directory: [directory], path })
    }
}

/// The directory of a [`Location`], as an operation names it.
fn directory<'env>(
    target: Option<TargetDescriptor<'env, 'static>>,
) -> Option<DirectoryDescriptor<'env, 'static>> {
    match target? {
        TargetDescriptor::Borrowed(descriptor) => Some(descriptor.into()),
        // `Location::new` had its kind checked.
        TargetDescriptor::Registered(id) => Some(Registered::new(id).into()),
    }
}

fn kernel_path(path: &[u8]) -> Result<KernelPath, Failure> {
    let path = CString::new(crate::fallible::to_vec(path).map_err(Failure::refused)?);
    // It has a NUL inside.
    path.map(KernelPath::from).map_err(|_| Failure::refused(Error::new(ErrorKind::InvalidInput)))
}

impl File {
    /// Opens a file for reading.
    ///
    /// # Errors
    ///
    /// Those of [`open_with`](Self::open_with).
    pub async fn open(handle: &Handle, path: &Path) -> Result<Self, Failure> {
        let setup = OpenSetup::new();
        Self::open_with(handle, path, FileAccess::Read, Disposition::OpenExisting, setup).await
    }

    /// Creates a file, or empties it if it exists, for reading and
    /// writing. On FreeBSD the engine needs
    /// [`Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`](crate::quirks::Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT)
    /// for that.
    ///
    /// # Errors
    ///
    /// Those of [`open_with`](Self::open_with).
    pub async fn create(handle: &Handle, path: &Path) -> Result<Self, Failure> {
        let (access, disposition) = (FileAccess::ReadWrite, Disposition::CreateOrTruncate);
        Self::open_with(handle, path, access, disposition, OpenSetup::new()).await
    }

    /// Opens a file.
    ///
    /// # Errors
    ///
    /// Those of [`SyscallOp::OpenAt`]. [`ErrorKind::InvalidInput`] for a
    /// path with a NUL byte or something without positions, such as a
    /// directory or pipe. [`ErrorKind::Busy`] and
    /// [`ErrorKind::LimitReached`], before anything is created or emptied,
    /// if the engine has no place for the operation or the file.
    pub async fn open_with(
        handle: &Handle,
        path: &Path,
        access: FileAccess,
        disposition: Disposition,
        setup: OpenSetup,
    ) -> Result<Self, Failure> {
        let place = handle.place().map_err(Failure::refused)?;
        let at = Location::new(handle, path).await?;
        let opened = handle.submit_with(at.directory, at.path, move |path, engine, dir| {
            let dir = directory(dir.into_iter().next());
            engine.queue(SyscallOp::OpenAt { dir, path, access, disposition, setup })
        });
        let Done::OpenAt { file: Some(file), .. } = finish(opened).await? else {
            return Err(mismatched());
        };
        let attached = place.attach(file, Some(ResourceKind::Seekable)).await;
        let descriptor = attached.map_err(|(error, _file)| Failure::refused(error))?;
        Ok(Self { handle: handle.clone(), descriptor })
    }
}

/// Describes what is at `path`, or where a symbolic link there leads.
///
/// # Errors
///
/// The system's error.
pub async fn metadata(handle: &Handle, path: &Path) -> Result<Metadata, Failure> {
    let buf = MetadataBuf::try_new().map_err(Failure::refused)?;
    let at = Location::new(handle, path).await?;
    let found = handle.submit_with(at.directory, (at.path, buf), |(path, buf), engine, dir| {
        let dir = directory(dir.into_iter().next());
        engine.queue(SyscallOp::Statx { dir, path, symlinks: Symlinks::Follow, buf })
    });
    let Done::Statx { metadata: Some(metadata), .. } = finish(found).await? else {
        return Err(mismatched());
    };
    Ok(metadata)
}

/// Creates a directory.
///
/// # Errors
///
/// The system's error.
pub async fn create_dir(handle: &Handle, path: &Path) -> Result<(), Failure> {
    let at = Location::new(handle, path).await?;
    let created = handle.submit_with(at.directory, at.path, |path, engine, dir| {
        engine.queue(SyscallOp::MkdirAt { dir: directory(dir.into_iter().next()), path })
    });
    finish(created).await.map(drop)
}

async fn unlink(handle: &Handle, path: &Path, kind: UnlinkKind) -> Result<(), Failure> {
    let at = Location::new(handle, path).await?;
    let removed = handle.submit_with(at.directory, at.path, move |path, engine, dir| {
        engine.queue(SyscallOp::UnlinkAt { dir: directory(dir.into_iter().next()), path, kind })
    });
    finish(removed).await.map(drop)
}

/// Removes a file or symbolic link.
///
/// # Errors
///
/// The system's error.
pub async fn remove_file(handle: &Handle, path: &Path) -> Result<(), Failure> {
    unlink(handle, path, UnlinkKind::File).await
}

/// Removes an empty directory.
///
/// # Errors
///
/// The system's error.
pub async fn remove_dir(handle: &Handle, path: &Path) -> Result<(), Failure> {
    unlink(handle, path, UnlinkKind::Directory).await
}

/// Moves `from` to `to`, replacing a file there.
///
/// # Errors
///
/// The system's error.
pub async fn rename(handle: &Handle, from: &Path, to: &Path) -> Result<(), Failure> {
    let (from, to) = (Location::new(handle, from).await?, Location::new(handle, to).await?);
    let paths = (from.path, to.path);
    #[cfg(unix)]
    let targets = [];
    #[cfg(windows)]
    let targets = {
        let ([from], [to]) = (from.directory, to.directory);
        [from, to]
    };
    let renamed = handle.submit_with(targets, paths, |(from, to), engine, dirs| {
        let mut dirs = dirs.into_iter();
        let (from_dir, to_dir) = (directory(dirs.next()), directory(dirs.next()));
        engine.queue(SyscallOp::RenameAt { from_dir, from, to_dir, to })
    });
    finish(renamed).await.map(drop)
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_fs.rs"]
mod tests;
