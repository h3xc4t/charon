//! System V shared memory, including illumos ISM and DISM.

use core::ptr::{self, NonNull};

use super::{CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource};
use crate::error::{Error, ErrorKind};

/// Attachment mode for a System V memory segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemVKind {
    /// Conventional pageable System V shared memory.
    Normal,
    /// Intimate Shared Memory: shared MMU resources and locked memory.
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    Ism,
    /// Dynamic Intimate Shared Memory: shared MMU resources, pageable unless locked.
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    Dism,
}

impl SystemVKind {
    const fn flags(self) -> libc::c_int {
        match self {
            Self::Normal => 0,
            #[cfg(any(target_os = "illumos", target_os = "solaris"))]
            Self::Ism => libc::SHM_SHARE_MMU,
            #[cfg(any(target_os = "illumos", target_os = "solaris"))]
            Self::Dism => libc::SHM_PAGEABLE,
        }
    }
}

/// A newly allocated System V memory segment attached to this process and
/// marked for removal. Its address remains valid until this owner detaches.
/// CPU access requires a vouch because other processes may attach shared segments.
#[derive(Debug)]
pub struct SystemVMemory {
    address: NonNull<u8>,
    capacity: usize,
    kind: SystemVKind,
}

impl SystemVMemory {
    /// Creates a zero-filled anonymous System V segment with owner-only
    /// permissions, attaches it, then marks it for removal.
    ///
    /// # Errors
    ///
    /// Refuses empty or oversized ranges; returns system errors for missing
    /// facilities, privilege, allocation, attachment or marking for removal.
    pub fn try_new(capacity: usize, kind: SystemVKind) -> Result<Self, Error> {
        if capacity == 0 || isize::try_from(capacity).is_err() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        // SAFETY: IPC_PRIVATE creates a new segment of the requested size.
        let id = unsafe { libc::shmget(libc::IPC_PRIVATE, capacity, libc::IPC_CREAT | 0o600) };
        if id < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the freshly created segment permits owner read/write access;
        // null requests a new OS-chosen mapping.
        let address = unsafe { libc::shmat(id, ptr::null(), kind.flags()) };
        if address == libc::MAP_FAILED {
            let error = std::io::Error::last_os_error().into();
            // SAFETY: removes the newly created segment, which could not be attached.
            unsafe { libc::shmctl(id, libc::IPC_RMID, ptr::null_mut()) };
            return Err(error);
        }
        // SAFETY: the mapped segment is ours and is only being marked for removal after detach.
        let removed = unsafe { libc::shmctl(id, libc::IPC_RMID, ptr::null_mut()) };
        if removed != 0 {
            let error = std::io::Error::last_os_error().into();
            // SAFETY: the fresh unused mapping is still attached at this address.
            unsafe { libc::shmdt(address) };
            // SAFETY: retry removing our segment after detaching it.
            unsafe { libc::shmctl(id, libc::IPC_RMID, ptr::null_mut()) };
            return Err(error);
        }
        let Some(address) = NonNull::new(address.cast()) else {
            // SAFETY: the attached, unused segment was returned at this address.
            unsafe { libc::shmdt(address) };
            return Err(Error::new(ErrorKind::Unsupported));
        };
        Ok(Self { address, capacity, kind })
    }

    /// The attachment mode used for this allocation.
    #[must_use]
    pub const fn kind(&self) -> SystemVKind {
        self.kind
    }

    /// Grants ordinary CPU access (T2).
    ///
    /// # Safety
    ///
    /// No other process or mapping (including a child after fork) may access
    /// this segment until the owned mapping is detached, indefinitely if leaked.
    /// All its bytes must be initialized and ordinary CPU-accessible.
    #[must_use]
    pub const unsafe fn vouch(self) -> SystemVCpuMemory {
        SystemVCpuMemory(self)
    }
}

impl Drop for SystemVMemory {
    fn drop(&mut self) {
        // SAFETY: this is the owned attachment and has no in-flight I/O or references.
        unsafe { libc::shmdt(self.address.as_ptr().cast()) };
    }
}

// SAFETY: the attachment holds the segment and its extent until detach.
unsafe impl OpaqueSource for SystemVMemory {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}
// SAFETY: the owned attachment retains its address. No Rust CPU references
// are formed unless the caller establishes exclusive access separately.
unsafe impl KernelSource for SystemVMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// System V attachment with a T2 vouch for initialized, exclusive CPU memory.
#[derive(Debug)]
pub struct SystemVCpuMemory(SystemVMemory);

// SAFETY: the wrapped mapping and vouch retain an initialized fixed extent.
unsafe impl OpaqueSource for SystemVCpuMemory {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: the attachment retains its address and the vouch establishes CPU access.
unsafe impl KernelSource for SystemVCpuMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the caller's vouch excludes every other accessor.
unsafe impl MemorySource for SystemVCpuMemory {}
// SAFETY: the vouch establishes ordinary CPU reads of initialized bytes.
unsafe impl CpuAccessible for SystemVCpuMemory {}
// SAFETY: the vouch establishes exclusive writable CPU access.
unsafe impl CpuWritable for SystemVCpuMemory {}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/unix/buf_sysv.rs"]
mod tests;
