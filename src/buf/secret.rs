//! Linux non-pinnable secret memory.

use core::ptr::NonNull;
use std::os::fd::FromRawFd;

use rustix::mm::{Advice, MapFlags, ProtFlags};

use super::{
    CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource, PinPolicy,
};
use crate::error::{Error, ErrorKind};
use crate::op::OwnedDescriptor;

/// A private, locked secret-memory mapping. It is not inherited across fork.
/// Linux excludes its pages from `get_user_pages`, so pinning routes refuse it.
/// The descriptor is closed after creation and cannot be shared by this API.
#[derive(Debug)]
pub struct SecretMemory {
    address: NonNull<u8>,
    capacity: usize,
    mapped: usize,
}

impl SecretMemory {
    /// Allocates zero-filled secret memory, subject to the kernel and memlock limit.
    ///
    /// # Errors
    ///
    /// Refuses empty or oversized ranges. Returns the system error if secret
    /// memory is unavailable or allocation, mapping or fork exclusion fails.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let mapped = capacity
            .checked_next_multiple_of(crate::sys::os::page_size())
            .filter(|&size| size != 0 && isize::try_from(size).is_ok())
            .ok_or_else(invalid)?;
        let size = u64::try_from(mapped).map_err(|_| invalid())?;
        // SAFETY: Linux memfd_secret takes one flags argument and returns a fresh fd.
        let raw = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let raw = i32::try_from(raw).map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        // SAFETY: the successful syscall transfers its descriptor to the caller.
        let file = unsafe { OwnedDescriptor::from_raw_fd(raw) };
        rustix::fs::ftruncate(&file, size)?;
        // SAFETY: this new file holds only our zero-filled, fixed-size memory;
        // the kernel chooses a new address range and no other mappings exist.
        let address = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                mapped,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &file,
                0,
            )
        }?;
        let Some(address) = NonNull::new(address.cast()) else {
            // SAFETY: mmap just created this unused mapping.
            unsafe { rustix::mm::munmap(address, mapped) }.ok();
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let memory = Self { address, capacity, mapped };
        // SAFETY: the mapping is exclusively owned and spans whole pages.
        unsafe { rustix::mm::madvise(address.as_ptr().cast(), mapped, Advice::LinuxDontFork) }?;
        Ok(memory)
    }
}

impl Drop for SecretMemory {
    fn drop(&mut self) {
        // SAFETY: the mapping belongs to this value and has no in-flight users.
        unsafe { rustix::mm::munmap(self.address.as_ptr().cast(), self.mapped) }.ok();
    }
}

// SAFETY: the exclusive mapping owns stable zero-filled bytes until drop.
unsafe impl OpaqueSource for SecretMemory {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}
// SAFETY: the exclusive address range is stable; copying calls can access user
// addresses or return EFAULT. The engine is told to refuse pinning routes.
unsafe impl KernelSource for SecretMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
    fn pin_policy(&self) -> PinPolicy {
        PinPolicy::NoPin
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the descriptor is private and closed; no other mapping can access the bytes.
unsafe impl MemorySource for SecretMemory {}
// SAFETY: the mapping is ordinary readable userspace memory.
unsafe impl CpuAccessible for SecretMemory {}
// SAFETY: the mapping is writable and exclusive, including across fork.
unsafe impl CpuWritable for SecretMemory {}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/unit/linux/buf_secret.rs"]
mod tests;
