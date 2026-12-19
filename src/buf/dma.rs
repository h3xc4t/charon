//! Linux descriptor-backed DMA memory and scoped CPU synchronization.

use core::ptr::NonNull;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};

use rustix::fs::{Mode, OFlags, SealFlags};
use rustix::ioctl::{Opcode, opcode};
use rustix::mm::{MapFlags, ProtFlags};

use super::{
    CpuAccessible, CpuView, CpuWritable, HandleSource, KernelSource, MemfdRange, MemorySource,
    OpaqueSource,
};
use crate::error::{Error, ErrorKind};
use crate::op::{BorrowedDescriptor, OwnedDescriptor};

#[cfg(all(test, not(miri)))]
#[path = "../../tests/unit/linux/buf_dma.rs"]
mod tests;

// linux/dma-heap.h, linux/udmabuf.h and linux/dma-buf.h UAPI structures.
#[repr(C)]
struct HeapAllocation {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}
#[repr(C)]
struct UdmabufCreate {
    memfd: u32,
    flags: u32,
    offset: u64,
    size: u64,
}

const _: () = assert!(size_of::<HeapAllocation>() == 24);
const _: () = assert!(size_of::<UdmabufCreate>() == 24);
const HEAP_ALLOC: Opcode = opcode::read_write::<HeapAllocation>(b'H', 0);
const UDMABUF_CREATE: libc::Ioctl = libc::_IOW::<UdmabufCreate>(0x75, 0x42); // 'u'
const DMA_SYNC: Opcode = opcode::write::<u64>(b'b', 0);
const SYNC_RW: u64 = 3;
const SYNC_END: u64 = 4;

/// A Linux DMA heap with known allocation properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmaHeap {
    /// Cacheable, virtually contiguous system memory.
    System,
    /// Cacheable, physically contiguous memory from the default CMA region.
    Cma,
}

/// An owned Linux DMA-BUF descriptor with a fixed extent.
#[derive(Debug)]
pub struct DmaBuf {
    file: OwnedDescriptor,
    capacity: usize,
    contiguous: bool,
}

impl DmaBuf {
    /// Allocates a DMA-BUF from the selected heap, with atomic close-on-exec.
    ///
    /// # Errors
    ///
    /// Refuses zero sizes and returns kernel errors for unavailable heaps,
    /// permission, exhaustion or invalid allocations.
    pub fn allocate(heap: DmaHeap, capacity: usize) -> Result<Self, Error> {
        let len = checked_size(capacity)?;
        let paths: &[&str] = match heap {
            DmaHeap::System => &["/dev/dma_heap/system"],
            DmaHeap::Cma => &[
                "/dev/dma_heap/default_cma_region",
                "/dev/dma_heap/reserved",
                "/dev/dma_heap/linux,cma",
                "/dev/dma_heap/default-pool",
            ],
        };
        let device = open_heap(paths)?;
        let mut allocation = HeapAllocation {
            len,
            fd: 0,
            fd_flags: (OFlags::RDWR | OFlags::CLOEXEC).bits(),
            heap_flags: 0,
        };
        // SAFETY: HEAP_ALLOC is the read/write ioctl for HeapAllocation on a DMA heap.
        let request = unsafe { rustix::ioctl::Updater::<HEAP_ALLOC, _>::new(&mut allocation) };
        // SAFETY: the request points to the initialized UAPI structure for this heap.
        unsafe { rustix::ioctl::ioctl(&device, request) }?;
        let raw = i32::try_from(allocation.fd).map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        // SAFETY: successful DMA_HEAP_IOCTL_ALLOC transfers a new descriptor in fd.
        let file = unsafe { OwnedDescriptor::from_raw_fd(raw) };
        Ok(Self { file, capacity, contiguous: heap == DmaHeap::Cma })
    }

    /// Exports a page-aligned shrink-sealed memfd range through `/dev/udmabuf`.
    /// The kernel retains the source pages. The exported buffer shares bytes
    /// with the original file.
    ///
    /// # Errors
    ///
    /// Refuses empty or misaligned ranges and write-sealed files, and returns
    /// the device's error if export fails.
    pub fn export(source: &MemfdRange) -> Result<Self, Error> {
        let size = checked_size(source.capacity())?;
        let page = u64::try_from(crate::sys::os::page_size())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let fd = source.descriptor();
        if !source.offset().is_multiple_of(page)
            || !size.is_multiple_of(page)
            || rustix::fs::fcntl_get_seals(fd)?.contains(SealFlags::WRITE)
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let device =
            rustix::fs::open("/dev/udmabuf", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        let input = UdmabufCreate {
            memfd: u32::try_from(fd.as_raw_fd())
                .map_err(|_| Error::new(ErrorKind::BadDescriptor))?,
            flags: 1,
            offset: source.offset(),
            size,
        };
        // SAFETY: UDMABUF_CREATE accepts this UAPI structure on /dev/udmabuf and
        // returns a freshly owned fd on success. Its input has no userspace pointers.
        let raw = unsafe { libc::ioctl(device.as_raw_fd(), UDMABUF_CREATE, &raw const input) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the successful ioctl transfers the returned descriptor to us.
        let file = unsafe { OwnedDescriptor::from_raw_fd(raw) };
        Ok(Self { file, capacity: source.capacity(), contiguous: false })
    }

    /// Adopts a DMA-BUF from another exporter (DRM, V4L2 or an accelerator).
    ///
    /// # Safety
    ///
    /// `file` must be a genuine DMA-BUF descriptor for its lifetime. Supported
    /// operations must follow the DMA-BUF UAPI; an exporter may refuse mapping
    /// or synchronization when it has no CPU-access path.
    ///
    /// # Errors
    ///
    /// Returns the original descriptor if the size query fails or its extent
    /// cannot be represented in a buffer.
    pub unsafe fn from_exported(file: OwnedDescriptor) -> Result<Self, (Error, OwnedDescriptor)> {
        let capacity = rustix::fs::seek(&file, rustix::fs::SeekFrom::End(0))
            .and_then(|size| rustix::fs::seek(&file, rustix::fs::SeekFrom::Start(0)).map(|_| size))
            .map_err(Error::from)
            .and_then(|size| usize::try_from(size).map_err(|_| Error::new(ErrorKind::InvalidInput)))
            .and_then(|capacity| checked_size(capacity).map(|_| capacity));
        match capacity {
            Ok(capacity) => Ok(Self { file, capacity, contiguous: false }),
            Err(error) => Err((error, file)),
        }
    }

    /// True only when the allocator guarantees physical contiguity across this extent.
    #[must_use]
    pub const fn contiguous(&self) -> bool {
        self.contiguous
    }

    /// Maps the range for kernel address I/O and starts its read/write DMA-BUF
    /// synchronization bracket. The caller coordinates device access separately.
    ///
    /// # Errors
    ///
    /// Returns the mapping or synchronization error; a failed START unmaps the range.
    pub fn map(&self) -> Result<DmaMapping<'_>, Error> {
        // SAFETY: the new private address range maps the owned DMA-BUF. No Rust
        // references to its bytes are formed by this mapping.
        let address = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                self.capacity,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &self.file,
                0,
            )
        }?;
        let Some(address) = NonNull::new(address.cast()) else {
            // SAFETY: mmap just returned this mapping, which is not exposed.
            unsafe { rustix::mm::munmap(address, self.capacity) }.ok();
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let mut mapping = DmaMapping { backing: self, address, started: false };
        sync(&self.file, SYNC_RW)?;
        mapping.started = true;
        Ok(mapping)
    }
}

// SAFETY: genuine DMA-BUF descriptors retain their fixed-size backing object.
unsafe impl OpaqueSource for DmaBuf {
    fn capacity(&self) -> usize {
        self.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity
    }

    fn contiguous(&self) -> bool {
        self.contiguous
    }
}
// SAFETY: the owned descriptor refers to the same fixed extent across moves.
unsafe impl HandleSource for DmaBuf {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.file.as_fd()
    }
    fn offset(&self) -> u64 {
        0
    }
}

/// A shared DMA-BUF mapping. It only grants kernel address I/O by default.
#[derive(Debug)]
pub struct DmaMapping<'a> {
    backing: &'a DmaBuf,
    address: NonNull<u8>,
    started: bool,
}

impl<'a> DmaMapping<'a> {
    /// Finishes synchronization before releasing the mapping. On failure the
    /// mapping is returned so END can be retried before submitting device work.
    ///
    /// # Errors
    ///
    /// Returns the synchronization error and the live mapping.
    pub fn finish(mut self) -> Result<(), (Error, Self)> {
        if let Err(error) = sync(&self.backing.file, SYNC_RW | SYNC_END) {
            return Err((error, self));
        }
        self.started = false;
        Ok(())
    }

    /// Grants ordinary CPU loads and stores for this synchronization bracket (T2).
    ///
    /// # Safety
    ///
    /// Every byte must be initialized and support ordinary CPU memory access.
    /// The caller must wait for device work and ensure no other reader or
    /// writer, including another mapping or process, accesses the bytes until
    /// the mapping is released and END succeeds. A leaked mapping extends
    /// that obligation indefinitely.
    #[must_use]
    pub const unsafe fn vouch(self) -> DmaCpuMapping<'a> {
        DmaCpuMapping(self)
    }
}

impl Drop for DmaMapping<'_> {
    fn drop(&mut self) {
        if self.started {
            sync(&self.backing.file, SYNC_RW | SYNC_END).ok();
        }
        // SAFETY: the mapping is uniquely owned and no longer in use by an IoBuf.
        unsafe { rustix::mm::munmap(self.address.as_ptr().cast(), self.backing.capacity) }.ok();
    }
}

// SAFETY: the borrowing mapping keeps the backing alive, with fixed capacity.
unsafe impl OpaqueSource for DmaMapping<'_> {
    fn capacity(&self) -> usize {
        self.backing.capacity
    }
    fn initially_initialized(&self) -> usize {
        self.capacity()
    }

    fn contiguous(&self) -> bool {
        self.backing.contiguous()
    }
}
// SAFETY: the mapping owns its reserved address until drop; it exposes no CPU
// references and permits kernel transfer on any thread.
unsafe impl KernelSource for DmaMapping<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// DMA-BUF mapping with the caller's T2 CPU-access obligation.
#[derive(Debug)]
pub struct DmaCpuMapping<'a>(DmaMapping<'a>);

impl<'a> DmaCpuMapping<'a> {
    /// Relinquishes CPU access and returns the shared mapping for explicit END.
    #[must_use]
    pub fn into_mapping(self) -> DmaMapping<'a> {
        self.0
    }
}

// SAFETY: the wrapped mapping retains the extent and the vouch establishes initialization.
unsafe impl OpaqueSource for DmaCpuMapping<'_> {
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
// SAFETY: the mapping retains its address; the vouch establishes exclusive CPU access.
unsafe impl KernelSource for DmaCpuMapping<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the vouch excludes all concurrent access and establishes initialized bytes.
unsafe impl MemorySource for DmaCpuMapping<'_> {}
// SAFETY: the vouch establishes plain CPU reads.
unsafe impl CpuAccessible for DmaCpuMapping<'_> {}
// SAFETY: the vouch establishes plain CPU writes with exclusive access.
unsafe impl CpuWritable for DmaCpuMapping<'_> {}

fn checked_size(capacity: usize) -> Result<u64, Error> {
    if capacity == 0 || isize::try_from(capacity).is_err() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    u64::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

fn open_heap(paths: &[&str]) -> Result<OwnedDescriptor, Error> {
    for path in paths {
        match rustix::fs::open(*path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => return Ok(fd),
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
    }
    Err(rustix::io::Errno::NOENT.into())
}

fn sync(file: &OwnedDescriptor, flags: u64) -> Result<(), Error> {
    // SAFETY: DMA_SYNC is the setter for a u64 flags value in linux/dma-buf.h.
    let request = unsafe { rustix::ioctl::Setter::<DMA_SYNC, _>::new(flags) };
    // SAFETY: file is an owned DMA-BUF descriptor and flags selects RW START/END.
    unsafe { rustix::ioctl::ioctl(file, request) }?;
    Ok(())
}
