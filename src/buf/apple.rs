//! macOS `IOSurface`, Mach memory entry and Metal buffer ownership.

use alloc::rc::Rc;
use core::ffi::{CStr, c_void};
use core::ptr::{self, NonNull};

use super::{CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource};
use crate::error::{Error, ErrorKind};
use crate::slab::PageSize;

// CoreFoundation CFBase.h, CFNumber.h and CFDictionary.h.
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFNumberCreate(allocator: *const c_void, kind: isize, value: *const c_void) -> *mut c_void;
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        count: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *mut c_void;
    fn CFRelease(object: *const c_void);
    fn CFRetain(object: *const c_void) -> *const c_void;
}
const CF_NUMBER_SINT64: isize = 4;

// IOSurfaceRef.h. Lock options use zero for read/write with synchronization.
#[link(name = "IOSurface", kind = "framework")]
unsafe extern "C" {
    static kIOSurfaceAllocSize: *const c_void;
    fn IOSurfaceCreate(properties: *const c_void) -> *mut c_void;
    fn IOSurfaceGetAllocSize(surface: *const c_void) -> usize;
    fn IOSurfaceGetBaseAddress(surface: *const c_void) -> *mut c_void;
    fn IOSurfaceLock(surface: *const c_void, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceUnlock(surface: *const c_void, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceCreateMachPort(surface: *const c_void) -> u32;
    fn IOSurfaceLookupFromMachPort(port: u32) -> *mut c_void;
}

// mach/vm_map.h and mach/mach_port.h.
unsafe extern "C" {
    fn mach_make_memory_entry_64(
        task: u32,
        size: *mut u64,
        offset: u64,
        permission: i32,
        object: *mut u32,
        parent: u32,
    ) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
}
const MAP_MEM_NAMED_CREATE: i32 = 0x0002_0000;
const VM_RW: i32 = libc::VM_PROT_READ | libc::VM_PROT_WRITE;

#[link(name = "Metal", kind = "framework")]
unsafe extern "C" {
    fn MTLCreateSystemDefaultDevice() -> *mut c_void;
}
#[link(name = "objc")]
unsafe extern "C" {
    fn sel_registerName(name: *const core::ffi::c_char) -> *mut c_void;
    fn objc_msgSend();
    fn objc_release(object: *mut c_void);
}

#[derive(Debug)]
struct CfObject(NonNull<c_void>);
impl Drop for CfObject {
    fn drop(&mut self) {
        // SAFETY: this value owns one CoreFoundation retain.
        unsafe { CFRelease(self.0.as_ptr()) };
    }
}

/// A Mach send right owned in the current task's namespace.
#[derive(Debug)]
pub struct MachSendRight(u32);

impl MachSendRight {
    /// Adopts one owned send-right reference in the current task (T2).
    ///
    /// # Safety
    ///
    /// The caller transfers exactly one live send-right reference that this
    /// value can deallocate. It must not be a borrowed right or receive right.
    ///
    /// # Errors
    ///
    /// Rejects the null and dead Mach port names.
    pub const unsafe fn from_raw(name: u32) -> Result<Self, Error> {
        if name == 0 || name == u32::MAX {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Self(name))
    }

    /// Borrows the port name. The owner retains its send-right reference.
    #[must_use]
    pub const fn as_raw_name(&self) -> u32 {
        self.0
    }

    /// Transfers the owned send-right reference to the caller.
    #[must_use]
    pub fn into_raw(self) -> u32 {
        core::mem::ManuallyDrop::new(self).0
    }
}

impl Drop for MachSendRight {
    fn drop(&mut self) {
        // SAFETY: the name owns one send-right reference in this task.
        unsafe { mach_port_deallocate(task(), self.0) };
    }
}

/// A retained `IOSurface` allocation. Mach ports, rather than Unix file
/// descriptors, carry this memory object between tasks.
#[derive(Debug)]
pub struct IoSurface {
    surface: CfObject,
    capacity: usize,
}

impl IoSurface {
    /// Allocates a dimensionless surface of at least the requested byte size.
    ///
    /// # Errors
    ///
    /// Returns an invalid-size or allocation error.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        checked_size(capacity)?;
        let size = i64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: CFNumberCreate copies the initialized SInt64 input.
        let number =
            unsafe { CFNumberCreate(ptr::null(), CF_NUMBER_SINT64, (&raw const size).cast()) };
        let number = CfObject(NonNull::new(number).ok_or(Error::new(ErrorKind::OutOfMemory))?);
        // SAFETY: the framework owns this immutable global CFString.
        let keys = [unsafe { kIOSurfaceAllocSize }];
        let values = [number.0.as_ptr().cast_const()];
        // SAFETY: both arrays contain one valid object. With null callbacks,
        // their owners remain alive through dictionary use and destruction.
        let dictionary = unsafe {
            CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                ptr::null(),
                ptr::null(),
            )
        };
        let dictionary =
            CfObject(NonNull::new(dictionary).ok_or(Error::new(ErrorKind::OutOfMemory))?);
        // SAFETY: the dictionary contains the required allocation-size property.
        let surface = unsafe { IOSurfaceCreate(dictionary.0.as_ptr()) };
        let surface = CfObject(NonNull::new(surface).ok_or(Error::new(ErrorKind::OutOfMemory))?);
        Self::from_surface(surface)
    }

    /// Imports a surface referenced by a Mach port, retaining the `IOSurface`.
    ///
    /// # Errors
    ///
    /// Refuses a port that does not name a live surface or an invalid extent.
    pub fn from_mach_port(port: &MachSendRight) -> Result<Self, Error> {
        // SAFETY: the borrowed name retains its send right; IOSurface checks its type.
        let raw = unsafe { IOSurfaceLookupFromMachPort(port.as_raw_name()) };
        let surface = CfObject(NonNull::new(raw).ok_or(Error::new(ErrorKind::InvalidInput))?);
        Self::from_surface(surface)
    }

    fn from_surface(surface: CfObject) -> Result<Self, Error> {
        // SAFETY: surface is a retained IOSurface reference.
        let capacity = unsafe { IOSurfaceGetAllocSize(surface.0.as_ptr()) };
        checked_size(capacity)?;
        Ok(Self { surface, capacity })
    }

    /// Obtains an independently owned Mach send right for this surface.
    ///
    /// # Errors
    ///
    /// Returns an error if the framework cannot create a valid port.
    pub fn export_port(&self) -> Result<MachSendRight, Error> {
        // SAFETY: the surface stays retained for the call.
        let name = unsafe { IOSurfaceCreateMachPort(self.surface.0.as_ptr()) };
        // SAFETY: IOSurfaceCreateMachPort transfers one send-right reference on success.
        unsafe { MachSendRight::from_raw(name) }
    }

    /// Starts synchronized read/write access to the surface's address.
    /// This does not exclude other processes or GPU work.
    ///
    /// # Errors
    ///
    /// Returns the lock error or refuses a surface without a CPU address.
    pub fn lock(&self) -> Result<IoSurfaceMapping, Error> {
        // SAFETY: the surface is retained; zero requests synchronized read/write access.
        check_mach(unsafe { IOSurfaceLock(self.surface.0.as_ptr(), 0, ptr::null_mut()) })?;
        // SAFETY: the surface remains locked and retained.
        let address = unsafe { IOSurfaceGetBaseAddress(self.surface.0.as_ptr()) };
        let Some(address) = NonNull::new(address.cast()) else {
            // SAFETY: balances the successful lock when no mapping can be exposed.
            unsafe { IOSurfaceUnlock(self.surface.0.as_ptr(), 0, ptr::null_mut()) };
            return Err(Error::new(ErrorKind::Unsupported));
        };
        // SAFETY: the live surface gains an independent retain for this mapping.
        unsafe { CFRetain(self.surface.0.as_ptr()) };
        Ok(IoSurfaceMapping {
            surface: CfObject(self.surface.0),
            capacity: self.capacity,
            address,
            locked: true,
        })
    }
}

// SAFETY: the retained IOSurface owns its fixed allocation extent.
unsafe impl OpaqueSource for IoSurface {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

/// `IOSurface` address while its synchronization lock is held.
#[derive(Debug)]
pub struct IoSurfaceMapping {
    surface: CfObject,
    capacity: usize,
    address: NonNull<u8>,
    locked: bool,
}

impl IoSurfaceMapping {
    /// Grants ordinary CPU access (T2).
    ///
    /// # Safety
    ///
    /// All bytes must be initialized and support ordinary CPU reads and writes.
    /// Exclude other readers and writers, including device work, until the
    /// mapping is released and the unlock succeeds (indefinitely if leaked).
    #[must_use]
    pub const unsafe fn vouch(self) -> AppleCpuMapping<Self> {
        AppleCpuMapping(self)
    }

    /// Ends the `IOSurface` access bracket, returning the mapping on failure.
    ///
    /// # Errors
    ///
    /// Returns the failed unlock and the still-owned mapping for retry.
    pub fn finish(mut self) -> Result<(), (Error, Self)> {
        // SAFETY: this value owns an outstanding lock of the retained surface.
        let result = unsafe { IOSurfaceUnlock(self.surface.0.as_ptr(), 0, ptr::null_mut()) };
        if let Err(error) = check_mach(result) {
            return Err((error, self));
        }
        self.locked = false;
        Ok(())
    }
}

impl Drop for IoSurfaceMapping {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: no in-flight I/O or Rust references remain; balance our lock.
            unsafe { IOSurfaceUnlock(self.surface.0.as_ptr(), 0, ptr::null_mut()) };
        }
    }
}

// SAFETY: the locked surface retains a fixed allocation extent.
unsafe impl OpaqueSource for IoSurfaceMapping {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: base address is valid throughout the retained surface's lock. No
// Rust reference is made without the separate CPU-access vouch.
unsafe impl KernelSource for IoSurfaceMapping {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// An owned named Mach memory entry with a stable byte extent.
#[derive(Debug)]
pub struct MachMemoryEntry {
    port: MachSendRight,
    capacity: usize,
}

impl MachMemoryEntry {
    /// Creates a zero-filled anonymous named memory entry. The extent must
    /// be a nonempty whole-page range.
    ///
    /// # Errors
    ///
    /// Returns an invalid-size or Mach allocation error.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        checked_pages(capacity)?;
        let requested = u64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut size = requested;
        let mut name = 0;
        // SAFETY: the outputs are writable; NAMED_CREATE with no parent creates a new object.
        let result = unsafe {
            mach_make_memory_entry_64(
                task(),
                &raw mut size,
                0,
                VM_RW | MAP_MEM_NAMED_CREATE,
                &raw mut name,
                0,
            )
        };
        check_mach(result)?;
        // SAFETY: successful named-memory creation transfers the send right.
        let port = unsafe { MachSendRight::from_raw(name) }?;
        if size != requested {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Self { port, capacity })
    }

    /// Adopts a named Mach memory entry from another task (T2).
    ///
    /// # Safety
    ///
    /// The right must name a live memory entry with the given fixed extent,
    /// permitting read/write mapping and retained for its lifetime.
    ///
    /// # Errors
    ///
    /// Returns the right on invalid size.
    pub unsafe fn from_port(
        port: MachSendRight,
        capacity: usize,
    ) -> Result<Self, (Error, MachSendRight)> {
        if let Err(error) = checked_pages(capacity) {
            return Err((error, port));
        }
        Ok(Self { port, capacity })
    }

    /// Borrows the owned send right.
    #[must_use]
    pub const fn port(&self) -> &MachSendRight {
        &self.port
    }

    /// Transfers the memory entry's send right to the caller.
    #[must_use]
    pub fn into_port(self) -> MachSendRight {
        self.port
    }

    /// Maps the entry shared, with no Rust CPU access promise.
    ///
    /// # Errors
    ///
    /// Returns the Mach mapping error.
    #[expect(deprecated, reason = "libc's Mach binding matches mach_vm.h")]
    pub fn map(&self) -> Result<MachMemoryMapping<'_>, Error> {
        let mut address = 0;
        let size = u64::try_from(self.capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let inheritance = u32::try_from(libc::VM_INHERIT_NONE)
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: the right remains live and the kernel chooses a new address range.
        let result = unsafe {
            libc::mach_vm_map(
                task(),
                &raw mut address,
                size,
                0,
                libc::VM_FLAGS_ANYWHERE,
                self.port.as_raw_name(),
                0,
                0,
                VM_RW,
                VM_RW,
                inheritance,
            )
        };
        check_mach(result)?;
        let address = usize::try_from(address).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let address = NonNull::new(ptr::with_exposed_provenance_mut(address))
            .ok_or(Error::new(ErrorKind::Other))?;
        Ok(MachMemoryMapping { entry: self, address })
    }
}

// SAFETY: the send right retains the fixed byte extent of the memory object.
unsafe impl OpaqueSource for MachMemoryEntry {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }
}

/// Mapped named Mach entry, shared with any other holders of the object.
#[derive(Debug)]
pub struct MachMemoryMapping<'a> {
    entry: &'a MachMemoryEntry,
    address: NonNull<u8>,
}

impl MachMemoryMapping<'_> {
    /// Grants ordinary CPU access (T2).
    ///
    /// # Safety
    ///
    /// The entire mapped extent must be initialized, with ordinary CPU loads
    /// and stores. Exclude every other reader or writer until it is unmapped,
    /// including indefinitely if the mapping is leaked.
    #[must_use]
    pub const unsafe fn vouch(self) -> AppleCpuMapping<Self> {
        AppleCpuMapping(self)
    }
}

impl Drop for MachMemoryMapping<'_> {
    fn drop(&mut self) {
        // SAFETY: this exclusive address mapping no longer has kernel or Rust users.
        unsafe { crate::sys::os::unmap(self.address, self.entry.capacity) }.ok();
    }
}

// SAFETY: the view retains the entry and its fixed extent for the lifetime of the mapping.
unsafe impl OpaqueSource for MachMemoryMapping<'_> {
    fn capacity(&self) -> usize {
        self.entry.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: the owned address range remains stable and accessible to the kernel.
unsafe impl KernelSource for MachMemoryMapping<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

#[derive(Debug)]
struct ObjcObject(NonNull<c_void>);
impl Drop for ObjcObject {
    fn drop(&mut self) {
        // SAFETY: this value owns one Objective-C retain.
        unsafe { objc_release(self.0.as_ptr()) };
    }
}

/// Owned Metal buffer object. Private and managed storage remain opaque.
#[derive(Debug)]
pub struct MetalBuffer {
    storage: Rc<MetalStorage>,
}

#[derive(Debug)]
struct MetalStorage {
    // Release the Metal object before the no-copy allocation, if one is owned.
    object: ObjcObject,
    capacity: usize,
    #[cfg_attr(not(test), expect(dead_code, reason = "owns the no-copy allocation until drop"))]
    memory: Option<MetalMemory>,
}

impl MetalBuffer {
    /// Allocates an initialized shared buffer on the default Metal device.
    ///
    /// # Errors
    ///
    /// Returns invalid size, unavailable Metal device or allocation failure.
    pub fn try_shared(capacity: usize) -> Result<Self, Error> {
        checked_size(capacity)?;
        let device = metal_device()?;
        let message: unsafe extern "C" fn() = objc_msgSend;
        // SAFETY: this is MTLDevice's newBufferWithLength:options: method,
        // with NSUInteger length/options and an object return.
        let send: unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize) -> *mut c_void =
            unsafe { core::mem::transmute(message) };
        // SAFETY: device is retained, selector has the signature above, and zero means shared storage.
        let raw = unsafe {
            send(device.0.as_ptr(), selector(c"newBufferWithLength:options:"), capacity, 0)
        };
        let object = ObjcObject(NonNull::new(raw).ok_or(Error::new(ErrorKind::OutOfMemory))?);
        Ok(Self { storage: Rc::new(MetalStorage { object, capacity, memory: None }) })
    }

    /// Adopts a retained `MTLBuffer`, including a buffer created with no-copy
    /// storage, without taking any Rust CPU references (T2).
    ///
    /// # Safety
    ///
    /// `object` must implement the `MTLBuffer` protocol and transfer one
    /// retained reference. Any external no-copy allocation must stay alive
    /// as long as the Metal object or its mappings can access it.
    ///
    /// # Errors
    ///
    /// Returns the retained pointer on an invalid extent.
    pub unsafe fn from_retained(object: NonNull<c_void>) -> Result<Self, (Error, NonNull<c_void>)> {
        let capacity = metal_usize(object, c"length");
        if let Err(error) = checked_size(capacity) {
            return Err((error, object));
        }
        Ok(Self {
            storage: Rc::new(MetalStorage { object: ObjcObject(object), capacity, memory: None }),
        })
    }

    /// Borrows the retained Objective-C object, for foreign Metal APIs.
    #[must_use]
    pub fn as_raw(&self) -> NonNull<c_void> {
        self.storage.object.0
    }

    /// Gets the stable address of shared Metal storage. Private and managed
    /// storage cannot be used through this method.
    ///
    /// # Errors
    ///
    /// Refuses non-shared storage or a missing address.
    pub fn map_shared(&self) -> Result<MetalMapping, Error> {
        if metal_usize(self.storage.object.0, c"storageMode") != 0 {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let message: unsafe extern "C" fn() = objc_msgSend;
        // SAFETY: MTLBuffer contents returns a raw CPU address for shared storage.
        let send: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            unsafe { core::mem::transmute(message) };
        // SAFETY: retained MTLBuffer and its contents selector have this signature.
        let address = unsafe { send(self.storage.object.0.as_ptr(), selector(c"contents")) };
        let address = NonNull::new(address.cast()).ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok(MetalMapping { storage: Rc::clone(&self.storage), address })
    }
}

// SAFETY: the retained buffer owns the fixed Metal allocation for its lifetime.
unsafe impl OpaqueSource for MetalBuffer {
    fn capacity(&self) -> usize {
        self.storage.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.storage.capacity
    }
}

/// Shared Metal buffer storage, retained independently by the mapping.
#[derive(Debug)]
pub struct MetalMapping {
    storage: Rc<MetalStorage>,
    address: NonNull<u8>,
}

impl MetalMapping {
    /// Grants CPU access (T2).
    ///
    /// # Safety
    ///
    /// The entire range must be initialized and ordinary CPU-accessible.
    /// Wait for GPU work and exclude every other reader or writer for the
    /// mapping's lifetime, including indefinitely if leaked.
    #[must_use]
    pub const unsafe fn vouch(self) -> AppleCpuMapping<Self> {
        AppleCpuMapping(self)
    }
}

// SAFETY: the mapping retains the fixed shared Metal buffer allocation.
unsafe impl OpaqueSource for MetalMapping {
    fn capacity(&self) -> usize {
        self.storage.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}
// SAFETY: shared Metal buffer storage has a stable CPU address while retained.
unsafe impl KernelSource for MetalMapping {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// A Metal buffer using an owned anonymous allocation without copying it.
#[derive(Debug)]
pub struct MetalNoCopy {
    buffer: MetalBuffer,
}

impl MetalNoCopy {
    /// Allocates page-aligned shared memory and wraps it without copying.
    ///
    /// # Errors
    ///
    /// Returns invalid-size, OS allocation or Metal creation errors.
    pub fn try_new(capacity: usize) -> Result<Self, Error> {
        checked_pages(capacity)?;
        let address = crate::sys::os::map_anonymous(capacity, PageSize::Base)?;
        let memory = MetalMemory { address, capacity };
        let device = metal_device()?;
        let message: unsafe extern "C" fn() = objc_msgSend;
        // SAFETY: MTLDevice newBufferWithBytesNoCopy:length:options:deallocator:
        // takes a pointer, two NSUInteger values and an optional block.
        let send: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            usize,
            usize,
            *mut c_void,
        ) -> *mut c_void = unsafe { core::mem::transmute(message) };
        // SAFETY: memory spans a new page-aligned VM allocation, and we own it until
        // after releasing the retained Metal object. Null means no deallocator block.
        let object = unsafe {
            send(
                device.0.as_ptr(),
                selector(c"newBufferWithBytesNoCopy:length:options:deallocator:"),
                address.as_ptr().cast(),
                capacity,
                0,
                ptr::null_mut(),
            )
        };
        let object = ObjcObject(NonNull::new(object).ok_or(Error::new(ErrorKind::OutOfMemory))?);
        Ok(Self {
            buffer: MetalBuffer {
                storage: Rc::new(MetalStorage { object, capacity, memory: Some(memory) }),
            },
        })
    }

    /// Borrows the Metal object. Foreign callers must finish GPU work and
    /// release any extra retains before dropping the no-copy owner.
    #[must_use]
    pub const fn buffer(&self) -> &MetalBuffer {
        &self.buffer
    }
}

// SAFETY: the value owns both the retained Metal buffer and its backing memory.
unsafe impl OpaqueSource for MetalNoCopy {
    fn capacity(&self) -> usize {
        self.buffer.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
}

#[derive(Debug)]
struct MetalMemory {
    address: NonNull<u8>,
    capacity: usize,
}
impl Drop for MetalMemory {
    fn drop(&mut self) {
        // SAFETY: the Metal object has been released before its owned mapping.
        unsafe { crate::sys::os::unmap(self.address, self.capacity) }.ok();
    }
}

/// A macOS shared mapping whose caller has vouched for initialized, exclusive CPU access.
#[derive(Debug)]
pub struct AppleCpuMapping<S: KernelSource>(S);

impl<S: KernelSource> AppleCpuMapping<S> {
    /// Relinquishes CPU access and returns the underlying mapping.
    #[must_use]
    pub fn into_mapping(self) -> S {
        self.0
    }
}

// SAFETY: each constructor's vouch establishes initialization across the retained extent.
unsafe impl<S: KernelSource> OpaqueSource for AppleCpuMapping<S> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }
    fn contiguous(&self) -> bool {
        self.0.contiguous()
    }
    fn numa_node(&self) -> Option<u32> {
        self.0.numa_node()
    }
}
// SAFETY: the underlying address stays stable and the vouch establishes exclusive writable CPU access.
unsafe impl<S: KernelSource> KernelSource for AppleCpuMapping<S> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn page_size(&self) -> PageSize {
        self.0.page_size()
    }
    fn pin_policy(&self) -> super::PinPolicy {
        self.0.pin_policy()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: every constructor establishes that no other accessor can reach the bytes.
unsafe impl<S: KernelSource> MemorySource for AppleCpuMapping<S> {}
// SAFETY: the vouch establishes ordinary CPU reads of initialized bytes.
unsafe impl<S: KernelSource> CpuAccessible for AppleCpuMapping<S> {}
// SAFETY: the vouch establishes ordinary exclusive CPU writes.
unsafe impl<S: KernelSource> CpuWritable for AppleCpuMapping<S> {}

fn checked_size(capacity: usize) -> Result<(), Error> {
    if capacity == 0 || isize::try_from(capacity).is_err() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

fn checked_pages(capacity: usize) -> Result<(), Error> {
    checked_size(capacity)?;
    if !capacity.is_multiple_of(crate::sys::os::page_size()) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

#[expect(deprecated, reason = "libc's Mach binding matches mach_init.h")]
fn task() -> u32 {
    // SAFETY: the current task port is initialized by libSystem.
    unsafe { libc::mach_task_self() }
}

const fn check_mach(code: i32) -> Result<(), Error> {
    let kind = match code {
        libc::KERN_SUCCESS => return Ok(()),
        libc::KERN_INVALID_ARGUMENT => ErrorKind::InvalidInput,
        libc::KERN_NOT_SUPPORTED => ErrorKind::Unsupported,
        libc::KERN_NO_SPACE | libc::KERN_RESOURCE_SHORTAGE => ErrorKind::OutOfMemory,
        _ => ErrorKind::Other,
    };
    Err(Error::with_os_code(kind, code))
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/macos/buf_memory.rs"]
mod tests;

fn metal_device() -> Result<ObjcObject, Error> {
    // SAFETY: the API returns a retained object or nil.
    let raw = unsafe { MTLCreateSystemDefaultDevice() };
    Ok(ObjcObject(NonNull::new(raw).ok_or(Error::new(ErrorKind::Unsupported))?))
}

fn selector(name: &CStr) -> *mut c_void {
    // SAFETY: name is NUL-terminated and the Objective-C runtime owns the registered selector.
    unsafe { sel_registerName(name.as_ptr()) }
}

fn metal_usize(object: NonNull<c_void>, name: &CStr) -> usize {
    let message: unsafe extern "C" fn() = objc_msgSend;
    // SAFETY: the only callers pass MTLBuffer selectors returning NSUInteger.
    let send: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
        unsafe { core::mem::transmute(message) };
    // SAFETY: the retained object implements MTLBuffer and the selector has the declared signature.
    unsafe { send(object.as_ptr(), selector(name)) }
}
