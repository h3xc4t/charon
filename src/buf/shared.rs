//! Shared memory behind a file descriptor.

use core::ptr::{self, NonNull};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

use super::{KernelSource, OpaqueSource};
use crate::error::{Error, ErrorKind};

/// Memory mapped from a shared memory descriptor, which another process can map
/// too. Pass the descriptor as [`AsFd`] gives it, such as in a socket message.
///
/// Rust references need exclusive access, so the bytes have no accessor.
/// `quic::SharedQueue` reaches them with atomics.
#[derive(Debug)]
pub struct SharedMemory {
    address: NonNull<u8>,
    capacity: usize,
    object: OwnedFd,
}

impl SharedMemory {
    /// Create a zeroed, unnamed object of `capacity` bytes and map it.
    ///
    /// Linux and FreeBSD use `memfd_create` and seal the size. Other systems use
    /// `shm_open` and remove the name before this returns.
    ///
    /// # Errors
    /// Refuses empty or oversized ranges. Otherwise the OS error.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        super::checked_size(capacity)?;
        let size = u64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let object = object()?;
        rustix::fs::ftruncate(&object, size)?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            use rustix::fs::{SealFlags, fcntl_add_seals};
            fcntl_add_seals(&object, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)?;
        }
        Self::map(object, capacity).map_err(|(error, _)| error)
    }

    /// Map `capacity` bytes of an object another process created (T2).
    ///
    /// # Safety
    /// No process shrinks the object below `capacity` while the value exists: an
    /// access past its end kills this process with `SIGBUS`. The seals of
    /// [`Self::try_new`] ensure this.
    ///
    /// # Errors
    /// Returns the descriptor with `InvalidInput` if the object is shorter, or with
    /// the OS error.
    pub unsafe fn from_fd(object: OwnedFd, capacity: usize) -> Result<Self, (Error, OwnedFd)> {
        let long = super::checked_size(capacity).and_then(|()| {
            let size = rustix::fs::fstat(&object)?.st_size;
            Ok(usize::try_from(size).is_ok_and(|size| size >= capacity))
        });
        match long {
            Ok(true) => Self::map(object, capacity),
            Ok(false) => Err((Error::new(ErrorKind::InvalidInput), object)),
            Err(error) => Err((error, object)),
        }
    }

    fn map(object: OwnedFd, capacity: usize) -> Result<Self, (Error, OwnedFd)> {
        let access = ProtFlags::READ | ProtFlags::WRITE;
        // SAFETY: a null hint asks for a new range, which replaces no mapping.
        let map = unsafe { mmap(ptr::null_mut(), capacity, access, MapFlags::SHARED, &object, 0) };
        let address = map
            .map_err(Error::from)
            .and_then(|map| NonNull::new(map.cast()).ok_or(Error::new(ErrorKind::Unsupported)));
        match address {
            Ok(address) => Ok(Self { address, capacity, object }),
            Err(error) => Err((error, object)),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn object() -> Result<OwnedFd, Error> {
    use rustix::fs::{MemfdFlags, memfd_create};
    Ok(memfd_create("charon", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?)
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn object() -> Result<OwnedFd, Error> {
    use core::fmt::Write;
    use portable_atomic::{AtomicU32, Ordering};
    use rustix::shm::{Mode, OFlags, open, unlink};

    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Another program can hold a name, by accident or to get in the way.
    for _ in 0..64 {
        let mut name = heapless::String::<31>::new();
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        write!(name, "/charon.{:x}.{count:x}", std::process::id())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL;
        match open(name.as_str(), flags, Mode::RUSR | Mode::WUSR) {
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
            Ok(object) => {
                unlink(name.as_str())?;
                return Ok(object);
            }
        }
    }
    Err(Error::new(ErrorKind::AlreadyExists))
}

impl AsFd for SharedMemory {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.object.as_fd()
    }
}

impl Drop for SharedMemory {
    fn drop(&mut self) {
        // SAFETY: this value owns the mapping, and no reference to it is left.
        let result = unsafe { munmap(self.address.as_ptr().cast(), self.capacity) };
        debug_assert!(result.is_ok(), "an owned mapping unmaps");
    }
}

// SAFETY: the mapping lasts until drop, and its object is at least as long: this
// type sealed or never shrinks its own, and `from_fd` has the caller's promise.
unsafe impl OpaqueSource for SharedMemory {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

// SAFETY: the owned mapping keeps its address across moves, and this type forms no
// reference to its bytes.
unsafe impl KernelSource for SharedMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/unix/buf/shared.rs"]
mod tests;
