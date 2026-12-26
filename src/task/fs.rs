//! Files on a [`Handle`].
//!
//! A read or write names its position. [`ByteSource::chunks`] reads a file from
//! start to end. How dropped futures and a full engine behave:
//! [`task::io`](super::io).
//!
//! The functions that take a path exist on Unix. On Windows open a file with
//! `FILE_FLAG_OVERLAPPED` through `std` and hand it over with
//! [`File::from_std`].

use super::handle::{Descriptor, Handle};
use super::io::{ByteSink, ByteSource, Failure, Sealed, Transfer, finish};
use crate::buf::{Heap, IoBuf};
use crate::error::Error;
use crate::op::{OwnedDescriptor, SyscallOp};
use crate::resource::ResourceKind;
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
            engine.submit(SyscallOp::Read { target, buf, offset: Some(position) })
        }))
    }

    /// Writes the filled part of `buf`, or its beginning, at `position`.
    pub fn write_at(&self, buf: IoBuf<Heap, Unsubmitted>, position: u64) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::write(self.handle.submit_with(target, buf, move |buf, engine, [target]| {
            engine.submit(SyscallOp::Write { target, buf, offset: Some(position) })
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
            engine.submit(SyscallOp::FsSync { target, data_only })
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
            engine.submit(SyscallOp::Truncate { target, len })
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

#[cfg(unix)]
pub use unix::{create_dir, metadata, remove_dir, remove_file, rename};

#[cfg(unix)]
mod unix {
    use alloc::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use super::{Error, Failure, File, Handle, ResourceKind, SyscallOp, finish};
    use crate::error::ErrorKind;
    use crate::op::{Disposition, Done, FileAccess, Metadata, Symlinks, UnlinkKind};
    use crate::options::OpenSetup;
    use crate::path::{KernelPath, MetadataBuf};
    use crate::task::io::mismatched;

    fn kernel_path(path: &Path) -> Result<KernelPath, Failure> {
        let bytes = crate::fallible::to_vec(path.as_os_str().as_bytes());
        let path = CString::new(bytes.map_err(Failure::refused)?);
        // It has a NUL inside.
        path.map(KernelPath::from)
            .map_err(|_| Failure::refused(Error::new(ErrorKind::InvalidInput)))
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
            let path = kernel_path(path)?;
            let place = handle.place().map_err(Failure::refused)?;
            let opened = handle.submit_with([], path, move |path, engine, []| {
                engine.submit(SyscallOp::OpenAt { dir: None, path, access, disposition, setup })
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
        let payload = (kernel_path(path)?, buf);
        let found = handle.submit_with([], payload, |(path, buf), engine, []| {
            engine.submit(SyscallOp::Statx { dir: None, path, symlinks: Symlinks::Follow, buf })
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
        let created = handle.submit_with([], kernel_path(path)?, |path, engine, []| {
            engine.submit(SyscallOp::MkdirAt { dir: None, path })
        });
        finish(created).await.map(drop)
    }

    async fn unlink(handle: &Handle, path: &Path, kind: UnlinkKind) -> Result<(), Failure> {
        let removed = handle.submit_with([], kernel_path(path)?, move |path, engine, []| {
            engine.submit(SyscallOp::UnlinkAt { dir: None, path, kind })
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
        let paths = (kernel_path(from)?, kernel_path(to)?);
        let renamed = handle.submit_with([], paths, |(from, to), engine, []| {
            engine.submit(SyscallOp::RenameAt { from_dir: None, from, to_dir: None, to })
        });
        finish(renamed).await.map(drop)
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_fs.rs"]
mod tests;
