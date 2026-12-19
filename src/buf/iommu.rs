//! Linux IOMMUFD IOAS mappings of anonymous or descriptor-backed memory.

use alloc::rc::Rc;
use core::ptr::NonNull;
use std::os::fd::{AsFd, AsRawFd};

use rustix::fs::{Mode, OFlags};
use rustix::ioctl::{Opcode, opcode};

use super::{
    CpuAccessible, CpuView, CpuWritable, HandleSource, KernelSource, MemorySource, OpaqueSource,
};
use crate::error::{Error, ErrorKind};
use crate::op::{BorrowedDescriptor, OwnedDescriptor};
use crate::slab::PageSize;

// linux/iommufd.h uses _IO opcodes and an explicit leading structure size.
const DESTROY: Opcode = opcode::none(b';', 0x80);
const ALLOC: Opcode = opcode::none(b';', 0x81);
const MAP: Opcode = opcode::none(b';', 0x85);
const UNMAP: Opcode = opcode::none(b';', 0x86);
const MAP_FILE: Opcode = opcode::none(b';', 0x8f);
const FIXED_IOVA: u32 = 1;
const WRITEABLE: u32 = 2;
const READABLE: u32 = 4;

#[repr(C)]
struct Alloc {
    size: u32,
    flags: u32,
    id: u32,
}
#[repr(C)]
struct Destroy {
    size: u32,
    id: u32,
}
#[repr(C, align(8))]
struct Map {
    size: u32,
    flags: u32,
    id: u32,
    reserved: u32,
    address: u64,
    length: u64,
    iova: u64,
}
#[repr(C, align(8))]
struct MapFile {
    size: u32,
    flags: u32,
    id: u32,
    fd: i32,
    start: u64,
    length: u64,
    iova: u64,
}
#[repr(C, align(8))]
struct Unmap {
    size: u32,
    id: u32,
    iova: u64,
    length: u64,
}
const _: () = assert!(size_of::<Alloc>() == 12 && size_of::<Destroy>() == 8);
const _: () =
    assert!(size_of::<Map>() == 40 && size_of::<MapFile>() == 40 && size_of::<Unmap>() == 24);

/// Device DMA permissions for an IOVA registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IovaAccess {
    /// Device may read the mapped memory.
    Read,
    /// Device may write the mapped memory.
    Write,
    /// Device may read and write the mapped memory.
    ReadWrite,
}

impl IovaAccess {
    const fn flags(self) -> u32 {
        match self {
            Self::Read => READABLE,
            Self::Write => WRITEABLE,
            Self::ReadWrite => READABLE | WRITEABLE,
        }
    }
}

/// IOVA placement requested from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IovaAddress {
    /// Ask the kernel to find a free address.
    Automatic,
    /// Request this unused IOVA; never replace an existing mapping.
    Fixed(u64),
}

impl IovaAddress {
    const fn input(self, access: IovaAccess) -> (u32, u64) {
        match self {
            Self::Automatic => (access.flags(), 0),
            Self::Fixed(iova) => (access.flags() | FIXED_IOVA, iova),
        }
    }
}

#[derive(Debug)]
struct Space {
    file: OwnedDescriptor,
    id: u32,
}

impl Drop for Space {
    fn drop(&mut self) {
        let mut destroy = Destroy { size: 8, id: self.id };
        // SAFETY: this is the documented IOMMU_DESTROY object-ID argument.
        unsafe { control::<DESTROY, _>(&self.file, &mut destroy) }.ok();
    }
}

/// One owned Linux I/O address space. Each mapping retains the IOAS so the
/// registration cannot be destroyed by dropping this handle alone.
#[derive(Debug)]
pub struct IoAddressSpace(Rc<Space>);

impl IoAddressSpace {
    /// Opens `/dev/iommu` atomically close-on-exec and allocates an IOAS.
    ///
    /// # Errors
    ///
    /// Returns unavailable facility, permission or kernel allocation errors.
    pub fn try_new() -> Result<Self, Error> {
        let file = rustix::fs::open("/dev/iommu", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        let mut request = Alloc { size: 12, flags: 0, id: 0 };
        // SAFETY: the argument is iommu_ioas_alloc and file names the IOMMUFD device.
        unsafe { control::<ALLOC, _>(&file, &mut request) }?;
        Ok(Self(Rc::new(Space { file, id: request.id })))
    }

    /// The IOAS identifier in its IOMMUFD namespace, for device binding.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.0.id
    }

    /// The borrowed IOMMUFD descriptor, for device binding. Foreign callers
    /// must keep DMA quiescent before unmapping its registrations.
    #[must_use]
    pub fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.0.file.as_fd()
    }

    /// Allocates whole base pages and registers them at an IOVA. The
    /// returned mapping permits kernel address I/O; direct CPU access is T2.
    ///
    /// # Errors
    ///
    /// Invalid extent or IOVA, allocation or registration error.
    pub fn allocate(
        &self,
        capacity: usize,
        placement: IovaAddress,
        access: IovaAccess,
    ) -> Result<IovaMemory, Error> {
        let length = checked_extent(capacity, 0, placement)?;
        let address = crate::sys::os::map_anonymous(capacity, PageSize::Base)?;
        let (flags, iova) = placement.input(access);
        let user_address = u64::try_from(address.as_ptr().addr())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut request = Map {
            size: 40,
            flags,
            id: self.0.id,
            reserved: 0,
            address: user_address,
            length,
            iova,
        };
        // SAFETY: the fresh anonymous mapping stays owned and the argument is iommu_ioas_map.
        let result = unsafe { control::<MAP, _>(&self.0.file, &mut request) };
        if let Err(error) = result {
            // SAFETY: no registration or other user owns the failed mapping.
            unsafe { crate::sys::os::unmap(address, capacity) }.ok();
            return Err(error);
        }
        Ok(IovaMemory {
            registration: Registration::new(&self.0, request.iova, length),
            address,
            capacity,
        })
    }

    /// Registers an owned memfd or supported DMA-BUF range directly, using
    /// `IOMMU_IOAS_MAP_FILE` where the kernel provides it.
    ///
    /// # Errors
    ///
    /// Returns the original source on unsupported kernel/exporter, invalid
    /// extent, permissions or failure to register.
    pub fn map_file<S: HandleSource>(
        &self,
        source: S,
        placement: IovaAddress,
        access: IovaAccess,
    ) -> Result<IovaFile<S>, (Error, S)> {
        let capacity = source.capacity();
        let length = match checked_extent(capacity, source.offset(), placement) {
            Ok(length) => length,
            Err(error) => return Err((error, source)),
        };
        let (flags, iova) = placement.input(access);
        let mut request = MapFile {
            size: 40,
            flags,
            id: self.0.id,
            fd: source.descriptor().as_raw_fd(),
            start: source.offset(),
            length,
            iova,
        };
        // SAFETY: the source retains its descriptor and extent and this is iommu_ioas_map_file.
        let result = unsafe { control::<MAP_FILE, _>(&self.0.file, &mut request) };
        if let Err(error) = result {
            return Err((error, source));
        }
        Ok(IovaFile {
            registration: Registration::new(&self.0, request.iova, length),
            source: Some(source),
            capacity,
        })
    }
}

#[derive(Debug)]
struct Registration {
    space: Rc<Space>,
    iova: u64,
    length: u64,
    active: bool,
}

impl Registration {
    fn new(space: &Rc<Space>, iova: u64, length: u64) -> Self {
        Self { space: Rc::clone(space), iova, length, active: true }
    }

    fn unmap(&mut self) -> Result<(), Error> {
        if !self.active {
            return Ok(());
        }
        let mut request =
            Unmap { size: 24, id: self.space.id, iova: self.iova, length: self.length };
        // SAFETY: the mapping's original IOVA and length identify this owned registration.
        unsafe { control::<UNMAP, _>(&self.space.file, &mut request) }?;
        if request.length != self.length {
            return Err(Error::new(ErrorKind::Other));
        }
        self.active = false;
        Ok(())
    }
}

/// Registered anonymous memory. The raw address stays mapped until the
/// registration is released; device work must be quiescent before release.
#[derive(Debug)]
pub struct IovaMemory {
    registration: Registration,
    address: NonNull<u8>,
    capacity: usize,
}

impl IovaMemory {
    /// The device address in the associated IOAS.
    #[must_use]
    pub const fn iova(&self) -> u64 {
        self.registration.iova
    }

    /// Releases the registration and allocation, or returns it for retry.
    ///
    /// # Errors
    ///
    /// Returns the system unmap error and the original owner.
    pub fn finish(mut self) -> Result<(), (Error, Self)> {
        self.registration.unmap().map_err(|error| (error, self))
    }

    /// Grants ordinary CPU access (T2).
    ///
    /// # Safety
    ///
    /// Wait for device work and exclude every other reader or writer until
    /// this value is released (indefinitely if leaked). All bytes must be initialized.
    #[must_use]
    pub const unsafe fn vouch(self) -> IovaCpuMemory {
        IovaCpuMemory(self)
    }
}

impl Drop for IovaMemory {
    fn drop(&mut self) {
        if self.registration.unmap().is_ok() {
            // SAFETY: the registration is gone and the owner has no in-flight I/O.
            unsafe { crate::sys::os::unmap(self.address, self.capacity) }.ok();
        }
        // If quiescence cannot be established, leave the anonymous mapping mapped.
    }
}

// SAFETY: the value owns the fixed anonymous mapping and IOVA registration.
unsafe impl OpaqueSource for IovaMemory {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}
// SAFETY: the address range remains stable until the owner releases the registration.
unsafe impl KernelSource for IovaMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// IOVA mapping with a T2 exclusive CPU-access obligation.
#[derive(Debug)]
pub struct IovaCpuMemory(IovaMemory);
impl IovaCpuMemory {
    /// Gives back the registered memory, relinquishing the CPU-access promise.
    #[must_use]
    pub fn into_mapping(self) -> IovaMemory {
        self.0
    }
}
// SAFETY: the wrapped mapping retains the extent and the vouch establishes initialization.
unsafe impl OpaqueSource for IovaCpuMemory {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: the wrapped mapping retains its address; the vouch excludes external accesses.
unsafe impl KernelSource for IovaCpuMemory {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the vouch excludes any other reader or writer.
unsafe impl MemorySource for IovaCpuMemory {}
// SAFETY: the vouch establishes initialized ordinary CPU reads.
unsafe impl CpuAccessible for IovaCpuMemory {}
// SAFETY: the vouch establishes exclusive ordinary CPU writes.
unsafe impl CpuWritable for IovaCpuMemory {}

/// Descriptor-backed registration in the associated IOAS.
#[derive(Debug)]
pub struct IovaFile<S: HandleSource> {
    registration: Registration,
    source: Option<S>,
    capacity: usize,
}

impl<S: HandleSource> IovaFile<S> {
    /// The device address in this IOAS.
    #[must_use]
    pub const fn iova(&self) -> u64 {
        self.registration.iova
    }

    /// Removes the registration and returns the original descriptor backing.
    ///
    /// # Errors
    ///
    /// Returns the live registration if the kernel refuses release.
    pub fn finish(mut self) -> Result<S, (Error, Self)> {
        if let Err(error) = self.registration.unmap() {
            return Err((error, self));
        }
        self.source.take().ok_or((Error::new(ErrorKind::Other), self))
    }
}

impl<S: HandleSource> Drop for IovaFile<S> {
    fn drop(&mut self) {
        if self.registration.unmap().is_err()
            && let Some(source) = self.source.take()
        {
            // Retain the backing when the kernel could not establish unmapping.
            let _retained = core::mem::ManuallyDrop::new(source);
        }
    }
}

// SAFETY: registration owns its descriptor backing and original extent.
unsafe impl<S: HandleSource> OpaqueSource for IovaFile<S> {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

fn checked_extent(capacity: usize, offset: u64, placement: IovaAddress) -> Result<u64, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let page = crate::sys::os::page_size();
    let length = crate::num::aligned_extent(capacity, offset, page).ok_or_else(invalid)?;
    if let IovaAddress::Fixed(iova) = placement {
        crate::num::aligned_extent(capacity, iova, page).ok_or_else(invalid)?;
    }
    Ok(length)
}

/// # Safety
///
/// The const opcode and `T` must match the IOMMUFD UAPI, and `file` must
/// name the IOMMUFD device. The caller satisfies each operation's ownership rules.
unsafe fn control<const OP: Opcode, T>(file: &OwnedDescriptor, value: &mut T) -> Result<(), Error> {
    // SAFETY: the caller establishes the opcode and argument type pairing.
    let request = unsafe { rustix::ioctl::Updater::<OP, T>::new(value) };
    // SAFETY: the caller establishes the device protocol and valid argument.
    match unsafe { rustix::ioctl::ioctl(file, request) } {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::NOTTY) => {
            Err(Error::with_os_code(ErrorKind::Unsupported, libc::ENOTTY))
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/linux/buf_iommu.rs"]
mod tests;
