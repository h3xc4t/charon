//! Owned external memory objects and host-pointer imports without a graphics dependency.

use core::ptr::NonNull;

use super::{
    CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource, PinPolicy,
    Protection,
};
use crate::error::{Error, ErrorKind};

/// An owned opaque device allocation, such as a `VkDeviceMemory` RAII owner.
/// The object need not have an address or an OS descriptor.
#[derive(Debug)]
pub struct DeviceMemory<T> {
    owner: T,
    capacity: usize,
}

impl<T> DeviceMemory<T> {
    /// Adopts an allocation through its owner (T2).
    ///
    /// # Safety
    ///
    /// `owner` must retain the same memory object and the specified byte
    /// extent, including across moves, until the owner is dropped or returned.
    #[must_use]
    pub const unsafe fn from_owner(owner: T, capacity: usize) -> Self {
        Self { owner, capacity }
    }

    /// Returns ownership of the foreign object.
    #[must_use]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

// SAFETY: the T2 constructor obligation establishes fixed, retained device memory.
unsafe impl<T> OpaqueSource for DeviceMemory<T> {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

/// An owned external host pointer, including host memory imported into a
/// Vulkan device. It grants only kernel address I/O until explicitly vouched.
#[derive(Debug)]
pub struct ExternalHostMemory<T> {
    owner: T,
    address: NonNull<u8>,
    capacity: usize,
    initialized: usize,
    protection: Protection,
    pin: PinPolicy,
}

impl<T> ExternalHostMemory<T> {
    /// Adopts a foreign owner and its stable host-address range (T2).
    ///
    /// # Safety
    ///
    /// The owner must retain the entire address range across moves, prevent
    /// remapping or deallocation, and allow the kernel to use it from any
    /// thread. No Rust references to its bytes may exist while it is owned
    /// here. The declared protection and pinning policy must describe the
    /// external allocation; `initialized` identifies initialized leading bytes.
    ///
    /// # Errors
    ///
    /// Returns the owner if size, prefix or address arithmetic is invalid.
    pub unsafe fn from_owner(
        owner: T,
        address: NonNull<u8>,
        capacity: usize,
        initialized: usize,
        protection: Protection,
        pin: PinPolicy,
    ) -> Result<Self, (Error, T)> {
        if initialized > capacity
            || isize::try_from(capacity).is_err()
            || address.as_ptr().addr().checked_add(capacity).is_none()
        {
            return Err((Error::new(ErrorKind::InvalidInput), owner));
        }
        Ok(Self { owner, address, capacity, initialized, protection, pin })
    }

    /// Returns ownership of the foreign object after any I/O has completed.
    #[must_use]
    pub fn into_owner(self) -> T {
        self.owner
    }

    /// Grants ordinary CPU reads (T2).
    ///
    /// # Safety
    ///
    /// The full range must be mapped and support ordinary CPU reads of the
    /// initialized prefix. No external writer may change the range for as long as this owner exists. Wait for
    /// any device work and perform the synchronization required by its API.
    #[must_use]
    pub const unsafe fn vouch_read(self) -> ExternalReadMemory<T> {
        ExternalReadMemory(self)
    }

    /// Grants ordinary CPU reads and writes (T2).
    ///
    /// # Safety
    ///
    /// The prefix must be initialized and the full range mapped for ordinary
    /// CPU reads and writes. Wait for
    /// device work, perform required synchronization and exclude all external
    /// readers and writers until the owner is released, indefinitely if leaked.
    ///
    /// # Errors
    ///
    /// Returns the original mapping if its declared protection is read-only.
    pub unsafe fn vouch_write(self) -> Result<ExternalWriteMemory<T>, (Error, Self)> {
        if self.protection == Protection::ReadOnly {
            return Err((Error::new(ErrorKind::InvalidInput), self));
        }
        Ok(ExternalWriteMemory(self))
    }
}

// SAFETY: the T2 owner obligation retains the exact extent and initialized prefix.
unsafe impl<T> OpaqueSource for ExternalHostMemory<T> {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.initialized
    }
}
// SAFETY: the T2 obligation ensures a stable kernel-accessible address without Rust references.
unsafe impl<T> KernelSource for ExternalHostMemory<T> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
    fn protection(&self) -> Protection {
        self.protection
    }
    fn pin_policy(&self) -> PinPolicy {
        self.pin
    }
}

/// External host range with a T2 CPU-read obligation.
#[derive(Debug)]
pub struct ExternalReadMemory<T>(ExternalHostMemory<T>);
impl<T> ExternalReadMemory<T> {
    /// Relinquishes the CPU-access promise and returns the original mapping.
    #[must_use]
    pub fn into_mapping(self) -> ExternalHostMemory<T> {
        self.0
    }
}
// SAFETY: the underlying owner retains the initialized prefix and extent.
unsafe impl<T> OpaqueSource for ExternalReadMemory<T> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.0.initially_initialized()
    }
}
// SAFETY: the address is stable and the read vouch excludes external writers.
unsafe impl<T> KernelSource for ExternalReadMemory<T> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn protection(&self) -> Protection {
        Protection::ReadOnly
    }
    fn pin_policy(&self) -> PinPolicy {
        self.0.pin_policy()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::Read
    }
}
// SAFETY: the vouch excludes other writers and establishes initialized bytes.
unsafe impl<T> MemorySource for ExternalReadMemory<T> {}
// SAFETY: the vouch establishes ordinary CPU reads of the initialized prefix.
unsafe impl<T> CpuAccessible for ExternalReadMemory<T> {}

/// External host range with a T2 exclusive CPU-read/write obligation.
#[derive(Debug)]
pub struct ExternalWriteMemory<T>(ExternalHostMemory<T>);
impl<T> ExternalWriteMemory<T> {
    /// Relinquishes the CPU-access promise and returns the original mapping.
    #[must_use]
    pub fn into_mapping(self) -> ExternalHostMemory<T> {
        self.0
    }
}
// SAFETY: the underlying owner retains the initialized prefix and extent.
unsafe impl<T> OpaqueSource for ExternalWriteMemory<T> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.0.initially_initialized()
    }
}
// SAFETY: the address remains stable; the write vouch excludes every other accessor.
unsafe impl<T> KernelSource for ExternalWriteMemory<T> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn pin_policy(&self) -> PinPolicy {
        self.0.pin_policy()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the vouch excludes other readers and writers and establishes initialization.
unsafe impl<T> MemorySource for ExternalWriteMemory<T> {}
// SAFETY: the vouch establishes ordinary initialized CPU reads.
unsafe impl<T> CpuAccessible for ExternalWriteMemory<T> {}
// SAFETY: the vouch establishes exclusive writable CPU access.
unsafe impl<T> CpuWritable for ExternalWriteMemory<T> {}

#[cfg(test)]
#[path = "../../tests/unit/portable/buf/external.rs"]
mod tests;
