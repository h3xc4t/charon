//! Windows shareable sections and Address Windowing Extensions.

use core::{ptr, ptr::NonNull};
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Memory::{
    AllocateUserPhysicalPages, CreateFileMappingW, FILE_MAP_LARGE_PAGES, FILE_MAP_WRITE,
    FreeUserPhysicalPages, GetLargePageMinimum, MEM_RELEASE, MEM_RESERVE,
    MEMORY_MAPPED_VIEW_ADDRESS, MapUserPhysicalPages, MapViewOfFile, PAGE_READWRITE, SEC_COMMIT,
    SEC_LARGE_PAGES, UnmapViewOfFile, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::SystemServices::MEM_PHYSICAL;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::{
    CpuAccessible, CpuView, CpuWritable, HandleSource, KernelSource, MemorySource, OpaqueSource,
};
use crate::error::{Error, ErrorKind};
use crate::op::BorrowedDescriptor;
use crate::slab::PageSize;

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/windows/buf_memory.rs"]
mod tests;

/// Shareable pagefile-backed section, optionally backed by large pages.
#[derive(Debug)]
pub struct MemorySection {
    handle: OwnedHandle,
    capacity: usize,
    pages: PageSize,
}

impl MemorySection {
    /// Creates an unnamed, non-inheritable section. Explicit large-page sizes
    /// must match the system's large-page minimum and require the enabled
    /// `SeLockMemoryPrivilege` privilege.
    ///
    /// # Errors
    ///
    /// Refuses empty or misaligned large-page extents, unsupported page sizes,
    /// or returns the OS creation error.
    pub fn try_new(capacity: usize, pages: PageSize) -> Result<Self, Error> {
        checked_size(capacity)?;
        let flags = match pages {
            PageSize::Base => SEC_COMMIT,
            PageSize::Huge | PageSize::Giant => {
                // SAFETY: this API is a pure system query.
                let minimum = unsafe { GetLargePageMinimum() };
                if minimum != pages.bytes() {
                    return Err(Error::new(ErrorKind::Unsupported));
                }
                if !capacity.is_multiple_of(minimum) {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                SEC_COMMIT | SEC_LARGE_PAGES
            }
        };
        let size = u64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let (low, high) = crate::num::split_u64(size);
        // SAFETY: INVALID_HANDLE_VALUE creates a new pagefile-backed section;
        // null security attributes make its handle non-inheritable.
        let raw = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_READWRITE | flags,
                high,
                low,
                ptr::null(),
            )
        };
        if raw.is_null() {
            return Err(win_error());
        }
        // SAFETY: the successful call transfers a new section handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self { handle, capacity, pages })
    }

    /// Adopts a shared section handle from another process (T2).
    ///
    /// # Safety
    ///
    /// `handle` must be a live, owned pagefile-backed section with the given
    /// fixed extent and allocation size class, permitting read/write mapping.
    ///
    /// # Errors
    ///
    /// Returns the original handle if the extent is empty, oversized or a
    /// partial large page.
    pub unsafe fn from_handle(
        handle: OwnedHandle,
        capacity: usize,
        pages: PageSize,
    ) -> Result<Self, (Error, OwnedHandle)> {
        if let Err(error) = checked_size(capacity) {
            return Err((error, handle));
        }
        if pages != PageSize::Base && !capacity.is_multiple_of(pages.bytes()) {
            return Err((Error::new(ErrorKind::InvalidInput), handle));
        }
        Ok(Self { handle, capacity, pages })
    }

    /// Maps the section into a new kernel-address range, without granting
    /// Rust CPU references while the object may be shared.
    ///
    /// # Errors
    ///
    /// Returns the mapping error if the requested view cannot be created.
    pub fn map(&self) -> Result<SectionMapping<'_>, Error> {
        let flags = match self.pages {
            PageSize::Base => FILE_MAP_WRITE,
            PageSize::Huge | PageSize::Giant => FILE_MAP_WRITE | FILE_MAP_LARGE_PAGES,
        };
        // SAFETY: the section is owned and the OS chooses a new address range.
        let view =
            unsafe { MapViewOfFile(self.handle.as_raw_handle(), flags, 0, 0, self.capacity) };
        let address = NonNull::new(view.Value.cast()).ok_or_else(win_error)?;
        Ok(SectionMapping { section: self, address })
    }
}

// SAFETY: the owned section has a fixed extent; the handle keeps it alive.
unsafe impl OpaqueSource for MemorySection {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
    fn contiguous(&self) -> bool {
        self.pages != PageSize::Base && self.capacity <= self.pages.bytes()
    }
}
// SAFETY: the handle and extent stay valid across moves and threads.
unsafe impl HandleSource for MemorySection {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.handle.as_handle()
    }
    fn offset(&self) -> u64 {
        0
    }
}

/// Mapped section; only kernel-address I/O is granted by default.
#[derive(Debug)]
pub struct SectionMapping<'a> {
    section: &'a MemorySection,
    address: NonNull<u8>,
}

impl<'a> SectionMapping<'a> {
    /// Grants ordinary CPU loads and stores (T2).
    ///
    /// # Safety
    ///
    /// All other readers and writers of this section must remain excluded for
    /// the lifetime of the mapping, including if it is leaked. The caller must
    /// wait for any device operations before granting access.
    #[must_use]
    pub const unsafe fn vouch(self) -> SectionCpuMapping<'a> {
        SectionCpuMapping(self)
    }
}

impl Drop for SectionMapping<'_> {
    fn drop(&mut self) {
        // SAFETY: this view has no live references or outstanding kernel transfers.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.address.as_ptr().cast() })
        };
    }
}

// SAFETY: the borrowed section and owned view keep their extent and address.
unsafe impl OpaqueSource for SectionMapping<'_> {
    fn capacity(&self) -> usize {
        self.section.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
    fn contiguous(&self) -> bool {
        self.section.contiguous()
    }
}
// SAFETY: the view is uniquely owned and stable; the kernel can transfer through it.
unsafe impl KernelSource for SectionMapping<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
    fn page_size(&self) -> PageSize {
        self.section.pages
    }
}

/// Section mapping whose caller has vouched for sole CPU access.
#[derive(Debug)]
pub struct SectionCpuMapping<'a>(SectionMapping<'a>);

// SAFETY: the wrapped section has a fixed, initialized extent.
unsafe impl OpaqueSource for SectionCpuMapping<'_> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
    fn contiguous(&self) -> bool {
        self.0.contiguous()
    }
}
// SAFETY: the mapping's address is stable and the vouch excludes external accesses.
unsafe impl KernelSource for SectionCpuMapping<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn page_size(&self) -> PageSize {
        self.0.page_size()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the vouch excludes every other reader or writer of the section.
unsafe impl MemorySource for SectionCpuMapping<'_> {}
// SAFETY: the pagefile-backed section is initialized, ordinary readable memory.
unsafe impl CpuAccessible for SectionCpuMapping<'_> {}
// SAFETY: the writable view is exclusive under the vouch.
unsafe impl CpuWritable for SectionCpuMapping<'_> {}

/// An owned NT device-memory handle, for example a D3D12 shared heap or
/// resource handle. No CPU address or section mapping is implied.
#[derive(Debug)]
pub struct DeviceMemoryHandle {
    handle: OwnedHandle,
    offset: u64,
    capacity: usize,
}

impl DeviceMemoryHandle {
    /// Adopts a device-exported handle and its byte extent (T2).
    ///
    /// # Safety
    ///
    /// The handle must name a live, fixed-size externally allocated memory
    /// object whose range from `offset` through `capacity` remains valid for
    /// as long as this handle is owned. It must support `CloseHandle`.
    ///
    /// # Errors
    ///
    /// Returns the handle if the extent overflows.
    pub unsafe fn from_exported(
        handle: OwnedHandle,
        offset: u64,
        capacity: usize,
    ) -> Result<Self, (Error, OwnedHandle)> {
        if u64::try_from(capacity).ok().and_then(|len| offset.checked_add(len)).is_none() {
            return Err((Error::new(ErrorKind::InvalidInput), handle));
        }
        Ok(Self { handle, offset, capacity })
    }
}

// SAFETY: the T2 obligation establishes a stable, owned device-memory extent.
unsafe impl OpaqueSource for DeviceMemoryHandle {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}
// SAFETY: the owned handle and the caller's obligation retain the object across moves.
unsafe impl HandleSource for DeviceMemoryHandle {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.handle.as_handle()
    }
    fn offset(&self) -> u64 {
        self.offset
    }
}

/// Unmapped AWE physical memory. Pages are nonpageable and may be mapped
/// into a new private address range; physical contiguity is unspecified.
pub struct AwePages {
    pfns: Box<[usize]>,
    count: usize,
    capacity: usize,
    initialized: bool,
}

impl core::fmt::Debug for AwePages {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AwePages").field("capacity", &self.capacity).finish_non_exhaustive()
    }
}

impl AwePages {
    /// Allocates locked physical pages with the caller's `SeLockMemoryPrivilege`.
    /// The first mapping initializes their bytes.
    ///
    /// # Errors
    ///
    /// Refuses invalid sizes; returns the system allocation error or
    /// `OutOfMemory` for a partial allocation, releasing any pages acquired.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        checked_size(capacity)?;
        let page = crate::sys::os::page_size();
        if !capacity.is_multiple_of(page) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let count = capacity.checked_div(page).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut pages = Self {
            pfns: crate::fallible::boxed_slice(count, |_| 0)?,
            count: 0,
            capacity,
            initialized: false,
        };
        let mut allocated = count;
        // SAFETY: the PFN array has room for count entries, and the pseudo-handle
        // denotes our current process.
        let ok = unsafe {
            AllocateUserPhysicalPages(process(), &raw mut allocated, pages.pfns.as_mut_ptr())
        };
        if ok == 0 {
            return Err(win_error());
        }
        // A successful partial allocation owns the returned prefix only.
        pages.count = allocated.min(count);
        if allocated != count {
            return Err(Error::new(ErrorKind::OutOfMemory));
        }
        Ok(pages)
    }

    /// Consumes the physical pages into an exclusively owned mapping. The
    /// first map zero-initializes the pages; remapping keeps their bytes.
    ///
    /// # Errors
    ///
    /// Returns the original pages if reserving or mapping the address fails.
    pub fn map(mut self) -> Result<AweMapping, (Error, Self)> {
        // SAFETY: a new AWE reservation at an OS-chosen address replaces nothing.
        let address = unsafe {
            VirtualAlloc(ptr::null(), self.capacity, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE)
        };
        let Some(address) = NonNull::new(address.cast()) else {
            return Err((win_error(), self));
        };
        let mut view = AweView { address, count: self.count, mapped: false };
        // SAFETY: the reservation spans count pages; we own each PFN exclusively.
        let ok = unsafe {
            MapUserPhysicalPages(address.as_ptr().cast(), self.count, self.pfns.as_ptr())
        };
        if ok == 0 {
            return Err((win_error(), self));
        }
        view.mapped = true;
        if !self.initialized {
            // SAFETY: the successful AWE map makes the full exclusive range writable.
            unsafe { address.as_ptr().write_bytes(0_u8, self.capacity) };
            self.initialized = true;
        }
        Ok(AweMapping { view, pages: self })
    }
}

impl Drop for AwePages {
    fn drop(&mut self) {
        if self.count != 0 {
            // SAFETY: count is the allocated prefix of the PFN array. No mapping
            // reference or kernel operation can outlive the owning value.
            unsafe {
                FreeUserPhysicalPages(process(), &raw mut self.count, self.pfns.as_mut_ptr())
            };
        }
    }
}

// SAFETY: the owned PFN list holds these physical pages until drop.
unsafe impl OpaqueSource for AwePages {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

#[derive(Debug)]
struct AweView {
    address: NonNull<u8>,
    count: usize,
    mapped: bool,
}

impl Drop for AweView {
    fn drop(&mut self) {
        if self.mapped {
            // SAFETY: this exclusively owned view is no longer in use.
            unsafe { MapUserPhysicalPages(self.address.as_ptr().cast(), self.count, ptr::null()) };
        }
        // SAFETY: the full reservation was created by VirtualAlloc and is no longer used.
        unsafe { VirtualFree(self.address.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

/// Exclusive AWE mapping. Its address remains stable until it is consumed.
#[derive(Debug)]
pub struct AweMapping {
    // Release the address before freeing the pages.
    view: AweView,
    pages: AwePages,
}

impl AweMapping {
    /// Removes the virtual mapping and returns the physical pages with their bytes intact.
    ///
    /// # Errors
    ///
    /// If unmapping fails, returns the original mapping for retry.
    pub fn unmap(mut self) -> Result<AwePages, (Error, Self)> {
        // SAFETY: the mapping is exclusively owned by this value and has no in-flight users.
        let ok = unsafe {
            MapUserPhysicalPages(self.view.address.as_ptr().cast(), self.view.count, ptr::null())
        };
        if ok == 0 {
            return Err((win_error(), self));
        }
        self.view.mapped = false;
        Ok(self.pages)
    }
}

// SAFETY: the owned, initialized physical pages and exclusive map have a fixed extent.
unsafe impl OpaqueSource for AweMapping {
    fn capacity(&self) -> usize {
        self.pages.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: the exclusive map remains stable and accessible until the value is consumed.
unsafe impl KernelSource for AweMapping {
    fn as_ptr(&self) -> NonNull<u8> {
        self.view.address
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: Windows excludes simultaneous AWE aliases and the pages are owned and initialized.
unsafe impl MemorySource for AweMapping {}
// SAFETY: AWE pages support ordinary CPU loads.
unsafe impl CpuAccessible for AweMapping {}
// SAFETY: the exclusive AWE mapping is writable.
unsafe impl CpuWritable for AweMapping {}

fn checked_size(capacity: usize) -> Result<(), Error> {
    if capacity == 0 || isize::try_from(capacity).is_err() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

fn process() -> windows_sys::Win32::Foundation::HANDLE {
    // SAFETY: returns the current process's pseudo-handle.
    unsafe { GetCurrentProcess() }
}

fn win_error() -> Error {
    Error::from_win32(crate::sys::os::last_error())
}
