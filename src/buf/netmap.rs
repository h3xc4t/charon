//! FreeBSD netmap ports: extra packet buffers and packet rings. Ring metadata
//! is never exposed as I/O memory.

use core::{cell::RefCell, ffi::CStr, ptr::NonNull};
use std::os::fd::AsFd;

use rustix::fs::{Mode, OFlags};
use rustix::ioctl::{Opcode, opcode};
use rustix::mm::{MapFlags, ProtFlags};

use super::{CpuAccessible, CpuView, CpuWritable, KernelSource, MemorySource, OpaqueSource};
use crate::error::{Error, ErrorKind};
use crate::op::{BorrowedDescriptor, OwnedDescriptor};
use crate::slots::Slots;

// FreeBSD net/netmap.h, NETMAP_API 14 and NIOCCTRL.
#[repr(C)]
struct Header {
    version: u16,
    request: u16,
    reserved: u32,
    name: [u8; 64],
    options: u64,
    body: u64,
}
#[repr(C)]
#[derive(Default)]
struct Register {
    offset: u64,
    memsize: u64,
    tx_slots: u32,
    rx_slots: u32,
    tx_rings: u16,
    rx_rings: u16,
    host_tx_rings: u16,
    host_rx_rings: u16,
    mem_id: u16,
    ring_id: u16,
    mode: u32,
    extra: u32,
    flags: u64,
}
const _: () = assert!(
    size_of::<Header>() == 88
        && size_of::<Register>() == if align_of::<u64>() == 8 { 56 } else { 52 }
);
const NIOCCTRL: Opcode = opcode::read_write::<Header>(b'i', 151);
const NETMAP_API: u16 = 14;
const REQ_REGISTER: u16 = 1;
const REG_ALL_NIC: u32 = 1;
const EXCLUSIVE: u64 = 0x800;
// netmap_if::ni_bufs_head, netmap_if::ring_ofs and the immutable ring prefix.
const EXTRA_HEAD: usize = 32;
const FIRST_RING: usize = 56;
const RING_BUFFER_OFFSET: usize = 0;
const RING_SLOTS: usize = 8;
const RING_BUFFER_SIZE: usize = 12;

/// The rest of `netmap_if`, `netmap_ring` and `netmap_slot`.
#[cfg(feature = "quic")]
mod layout {
    use super::{Opcode, opcode};

    pub(super) const TRANSMIT_RINGS: usize = 24;
    pub(super) const RECEIVE_RINGS: usize = 28;
    pub(super) const HOST_TRANSMIT_RINGS: usize = 36;
    pub(super) const RING_HEAD: usize = 20;
    pub(super) const RING_CURRENT: usize = 24;
    pub(super) const RING_TAIL: usize = 28;
    pub(super) const RING_FIRST_SLOT: usize = 256;
    /// `NS_MOREFRAG`.
    pub(super) const MORE_FRAGMENTS: u16 = 0x20;
    pub(super) const NIOCTXSYNC: Opcode = opcode::none(b'i', 148);
    pub(super) const NIOCRXSYNC: Opcode = opcode::none(b'i', 149);

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub(super) struct Slot {
        pub buffer: u32,
        pub len: u16,
        pub flags: u16,
        pub address: u64,
    }
    const _: () = assert!(size_of::<Slot>() == 16);
}
#[cfg(feature = "quic")]
use layout::{
    HOST_TRANSMIT_RINGS, MORE_FRAGMENTS, NIOCRXSYNC, NIOCTXSYNC, RECEIVE_RINGS, RING_CURRENT,
    RING_FIRST_SLOT, RING_HEAD, RING_TAIL, Slot, TRANSMIT_RINGS,
};

#[derive(Debug)]
struct Mapping {
    base: NonNull<u8>,
    len: usize,
}
impl Mapping {
    fn at<T>(&self, offset: usize) -> Result<NonNull<T>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        if offset.checked_add(size_of::<T>()).is_none_or(|end| end > self.len) {
            return Err(invalid());
        }
        let address = self.base.as_ptr().wrapping_add(offset).cast::<T>();
        if !address.is_aligned() {
            return Err(invalid());
        }
        NonNull::new(address).ok_or_else(invalid)
    }

    fn read<T: Copy>(&self, offset: usize) -> Result<T, Error> {
        let address = self.at::<T>(offset)?;
        // SAFETY: all callers request initialized integer UAPI fields at checked aligned offsets.
        Ok(unsafe { address.as_ptr().read_volatile() })
    }

    fn buffer(&self, base: usize, size: usize, index: u32) -> Result<NonNull<u8>, Error> {
        let offset = crate::num::netmap_buffer_offset(base, size, index, self.len)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        Ok(self.at::<u32>(offset)?.cast())
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this is the owned region, after all extra buffers have been returned.
        unsafe { rustix::mm::munmap(self.base.as_ptr().cast(), self.len) }.ok();
    }
}

#[derive(Debug)]
struct Extra {
    index: u32,
    address: NonNull<u8>,
}

/// A port registered for exclusive use, and the region it shares with the kernel.
#[derive(Debug)]
pub(crate) struct Port {
    file: OwnedDescriptor,
    mapping: Mapping,
    /// Offset of the port's `struct netmap_if`.
    interface: usize,
}

impl AsFd for Port {
    fn as_fd(&self) -> BorrowedDescriptor<'_> {
        self.file.as_fd()
    }
}

impl Port {
    /// Register the named port with `extra` buffers outside its rings.
    pub(crate) fn register(port: &CStr, extra: u32) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let mut name = [0; 64];
        let bytes = port.to_bytes_with_nul();
        name.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
        let mut register =
            Register { mode: REG_ALL_NIC, extra, flags: EXCLUSIVE, ..Register::default() };
        let body = u64::try_from((&raw mut register).addr()).map_err(|_| invalid())?;
        let mut header = Header {
            version: NETMAP_API,
            request: REQ_REGISTER,
            reserved: 0,
            name,
            options: 0,
            body,
        };
        let file = rustix::fs::open("/dev/netmap", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        // SAFETY: this is the netmap API 14 NIOCCTRL register header; body points to Register.
        let request = unsafe { rustix::ioctl::Updater::<NIOCCTRL, _>::new(&mut header) };
        // SAFETY: the header and its writable body live for the ioctl on /dev/netmap.
        unsafe { rustix::ioctl::ioctl(&file, request) }?;
        if register.extra != extra {
            return Err(Error::new(ErrorKind::OutOfMemory));
        }
        if register.tx_rings == 0
            && register.rx_rings == 0
            && register.host_tx_rings == 0
            && register.host_rx_rings == 0
        {
            return Err(invalid());
        }
        let len = usize::try_from(register.memsize).map_err(|_| invalid())?;
        if len == 0 || isize::try_from(len).is_err() {
            return Err(invalid());
        }
        // SAFETY: the registered port owns the shared region and the OS chooses a new address.
        let raw = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &file,
                0,
            )
        }?;
        let Some(base) = NonNull::new(raw.cast()) else {
            // SAFETY: the unused mapping was just returned by mmap.
            unsafe { rustix::mm::munmap(raw, len) }.ok();
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let mapping = Mapping { base, len };
        let interface = usize::try_from(register.offset).map_err(|_| invalid())?;
        Ok(Self { file, mapping, interface })
    }

    /// The transmit and receive rings, without those of the host's stack.
    #[cfg(feature = "quic")]
    pub(crate) fn rings(&self) -> Result<(Vec<Ring>, Vec<Ring>), Error> {
        let count = |field: usize| self.mapping.read::<u32>(self.interface.saturating_add(field));
        let (transmit, receive) = (count(TRANSMIT_RINGS)?, count(RECEIVE_RINGS)?);
        let after = transmit
            .checked_add(count(HOST_TRANSMIT_RINGS)?)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let list = |first: u32, count: u32| {
            let mut rings = crate::fallible::vec(crate::num::usize_from(count))?;
            for at in 0..count {
                rings.push(ring(&self.mapping, self.interface, first.saturating_add(at))?);
            }
            Ok::<_, Error>(rings)
        };
        Ok((list(0, transmit)?, list(after, receive)?))
    }

    /// Hand over queued frames and take back the slots of those sent.
    #[cfg(feature = "quic")]
    pub(crate) fn sync_transmit(&self) -> Result<(), Error> {
        // SAFETY: NIOCTXSYNC takes no argument.
        let request = unsafe { rustix::ioctl::NoArg::<NIOCTXSYNC>::new() };
        // SAFETY: as above, and the port is registered.
        Ok(unsafe { rustix::ioctl::ioctl(&self.file, request) }?)
    }

    /// Return the slots of frames taken and learn of new ones.
    #[cfg(feature = "quic")]
    pub(crate) fn sync_receive(&self) -> Result<(), Error> {
        // SAFETY: NIOCRXSYNC takes no argument.
        let request = unsafe { rustix::ioctl::NoArg::<NIOCRXSYNC>::new() };
        // SAFETY: as above, and the port is registered.
        Ok(unsafe { rustix::ioctl::ioctl(&self.file, request) }?)
    }
}

/// One packet ring. Its slots from `head` up to `tail` are the application's.
#[derive(Debug)]
#[cfg_attr(not(feature = "quic"), expect(dead_code, reason = "only carriers use the rings"))]
pub(crate) struct Ring {
    /// Offset of the port's `struct netmap_ring`.
    offset: usize,
    slots: u32,
    /// Offset of buffer 0.
    buffers: usize,
    /// Bytes in a buffer.
    size: usize,
}

/// A slot the application owns until the next sync, with its buffer.
#[cfg(feature = "quic")]
struct Owned {
    place: NonNull<Slot>,
    slot: Slot,
    buffer: NonNull<u8>,
}

/// Ring `index` of a `struct netmap_if`, counting transmit rings first.
fn ring(mapping: &Mapping, interface: usize, index: u32) -> Result<Ring, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let entry = crate::num::usize_from(index)
        .checked_mul(size_of::<isize>())
        .and_then(|at| at.checked_add(FIRST_RING)?.checked_add(interface))
        .ok_or_else(invalid)?;
    let ring_offset =
        interface.checked_add_signed(mapping.read::<isize>(entry)?).ok_or_else(invalid)?;
    let buffer_offset =
        mapping.read::<i64>(ring_offset.checked_add(RING_BUFFER_OFFSET).ok_or_else(invalid)?)?;
    let buffer_offset = isize::try_from(buffer_offset).map_err(|_| invalid())?;
    let buffers = ring_offset.checked_add_signed(buffer_offset).ok_or_else(invalid)?;
    let size = usize::try_from(
        mapping.read::<u32>(ring_offset.checked_add(RING_BUFFER_SIZE).ok_or_else(invalid)?)?,
    )
    .map_err(|_| invalid())?;
    if size < size_of::<u32>() || !size.is_multiple_of(align_of::<u32>()) {
        return Err(invalid());
    }
    let slots = mapping.read::<u32>(ring_offset.checked_add(RING_SLOTS).ok_or_else(invalid)?)?;
    Ok(Ring { offset: ring_offset, slots, buffers, size })
}

#[cfg(feature = "quic")]
impl Ring {
    /// Bytes in each packet buffer.
    pub(crate) const fn buffer_size(&self) -> usize {
        self.size
    }

    fn field(&self, port: &Port, field: usize) -> Result<u32, Error> {
        port.mapping.read(self.offset.saturating_add(field))
    }

    /// Whether the application has no slot.
    pub(crate) fn is_empty(&self, port: &Port) -> Result<bool, Error> {
        Ok(self.field(port, RING_HEAD)? == self.field(port, RING_TAIL)?)
    }

    /// The application's first slot and its buffer.
    fn first(&self, port: &Port) -> Result<Option<Owned>, Error> {
        if self.is_empty(port)? {
            return Ok(None);
        }
        let head = self.field(port, RING_HEAD)?;
        if head >= self.slots {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let at = crate::num::usize_from(head)
            .checked_mul(size_of::<Slot>())
            .and_then(|at| at.checked_add(self.offset)?.checked_add(RING_FIRST_SLOT))
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let place = port.mapping.at::<Slot>(at)?;
        // SAFETY: the slot lies in the live region and holds only integers.
        let slot = unsafe { place.as_ptr().read_volatile() };
        let buffer = port.mapping.buffer(self.buffers, self.size, slot.buffer)?;
        Ok(Some(Owned { place, slot, buffer }))
    }

    /// Give the application's first slot to the kernel at the next sync.
    fn advance(&self, port: &Port) -> Result<(), Error> {
        let next = self.field(port, RING_HEAD)?.saturating_add(1);
        let next = if next < self.slots { next } else { 0 };
        for field in [RING_CURRENT, RING_HEAD] {
            let field = port.mapping.at::<u32>(self.offset.saturating_add(field))?;
            // SAFETY: only the application writes these fields, and this value
            // borrows the port's only such ring mutably.
            unsafe { field.as_ptr().write_volatile(next) };
        }
        Ok(())
    }

    /// Copy a frame of at most [`Self::buffer_size`] bytes into the ring, or
    /// return false if it is full.
    pub(crate) fn put(&mut self, port: &Port, frame: &[u8]) -> Result<bool, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let len = u16::try_from(frame.len()).map_err(|_| invalid())?;
        if frame.len() > self.size {
            return Err(invalid());
        }
        let Some(Owned { place, slot, buffer }) = self.first(port)? else { return Ok(false) };
        // SAFETY: the application owns the slot's buffer until the next sync. It
        // holds `size` bytes, outside the private frame.
        unsafe { buffer.as_ptr().copy_from_nonoverlapping(frame.as_ptr(), frame.len()) };
        // SAFETY: the application owns the slot, which lies in the live region.
        unsafe { place.as_ptr().write_volatile(Slot { len, flags: 0, ..slot }) };
        self.advance(port)?;
        Ok(true)
    }

    /// Copy the next frame out of the ring and return its length: `WouldBlock`
    /// if the ring is empty. A frame that spans slots or does not fit `out` is
    /// dropped with `InvalidInput`.
    pub(crate) fn take(&mut self, port: &Port, out: &mut [u8]) -> Result<usize, Error> {
        let Some(Owned { slot, buffer, .. }) = self.first(port)? else {
            return Err(Error::new(ErrorKind::WouldBlock));
        };
        let len = usize::from(slot.len);
        let whole = slot.flags & MORE_FRAGMENTS == 0 && len <= self.size;
        let Some(out) = out.get_mut(..len).filter(|_| whole) else {
            self.advance(port)?;
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        // SAFETY: the application owns the slot's buffer until the next sync. It
        // holds at least `len` bytes, outside the private `out`.
        unsafe { buffer.as_ptr().copy_to_nonoverlapping(out.as_mut_ptr(), len) };
        self.advance(port)?;
        Ok(len)
    }
}

/// A netmap port registered exclusively with an owned pool of extra packet
/// buffers. Its allocator metadata remains outside packet memory.
pub struct NetmapPool {
    file: Option<OwnedDescriptor>,
    mapping: Option<Mapping>,
    head: NonNull<u32>,
    buffers: Vec<Extra>,
    slots: RefCell<Slots<()>>,
    size: usize,
}

impl core::fmt::Debug for NetmapPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetmapPool")
            .field("buffers", &self.buffers.len())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl NetmapPool {
    /// Registers the named port in exclusive netmap mode and requests `count`
    /// extra buffers. A VALE port can be used without changing a host NIC.
    ///
    /// # Errors
    ///
    /// Refuses empty requests, invalid names, partial allocation and invalid
    /// kernel layouts; propagates device and mapping errors. On failure the
    /// port is closed and its original extra-buffer list remains intact.
    pub fn try_new(port: &CStr, count: u32) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        if count == 0 {
            return Err(invalid());
        }
        let Port { file, mapping, interface } = Port::register(port, count)?;
        let head_offset = interface.checked_add(EXTRA_HEAD).ok_or_else(invalid)?;
        let head = mapping.at::<u32>(head_offset)?;
        let Ring { buffers: buffer_base, size, .. } = ring(&mapping, interface, 0)?;
        let mut buffers = crate::fallible::vec(usize::try_from(count).map_err(|_| invalid())?)?;
        let mut index = mapping.read::<u32>(head_offset)?;
        for _ in 0..count {
            let address = mapping.buffer(buffer_base, size, index)?;
            buffers.push(Extra { index, address });
            // SAFETY: each validated extra buffer owns an aligned u32 link at its start.
            index = unsafe { address.cast::<u32>().as_ptr().read_volatile() };
        }
        buffers.sort_unstable_by_key(|extra| extra.index);
        if index != 0 || buffers.array_windows().any(|[first, second]| first.index == second.index)
        {
            return Err(invalid());
        }
        let slots = RefCell::new(Slots::new(count)?);
        // SAFETY: this port exclusively owns its extra list. Publish an empty list
        // while the application owns the buffers, and reconstruct it at normal teardown.
        unsafe { head.as_ptr().write_volatile(0) };
        Ok(Self { file: Some(file), mapping: Some(mapping), head, buffers, slots, size })
    }

    /// Borrows the registered port descriptor for readiness integration.
    /// The caller must not change its registration while this pool exists.
    #[must_use]
    pub fn descriptor(&self) -> Option<BorrowedDescriptor<'_>> {
        self.file.as_ref().map(AsFd::as_fd)
    }

    /// Packet-buffer size, in bytes.
    #[must_use]
    pub const fn buffer_size(&self) -> usize {
        self.size
    }

    /// Takes an extra packet buffer until it is dropped, or returns `None`
    /// once the pool is exhausted.
    #[must_use]
    pub fn take(&self) -> Option<NetmapBuffer<'_>> {
        let mut slots = self.slots.try_borrow_mut().ok()?;
        let vacant = slots.vacant()?;
        let (index, generation) = vacant.key();
        let extra = self.buffers.get(usize::try_from(index).ok()?)?;
        vacant.insert(());
        Some(NetmapBuffer { pool: self, address: extra.address, index, generation })
    }
}

impl Drop for NetmapPool {
    fn drop(&mut self) {
        if !self.slots.get_mut().is_empty() {
            // A leaked slice may still be visible to the kernel. Keep both the
            // registration and address space alive, with an empty kernel free list.
            let _file = self.file.take().map(core::mem::ManuallyDrop::new);
            let _mapping = self.mapping.take().map(core::mem::ManuallyDrop::new);
            return;
        }
        let mut next = 0;
        for extra in self.buffers.iter().rev() {
            // SAFETY: all buffers are returned and exclusively owned, with validated alignment.
            unsafe { extra.address.cast::<u32>().as_ptr().write_volatile(next) };
            next = extra.index;
        }
        // SAFETY: the port's extra head lies in the live region and this is its complete list.
        unsafe { self.head.as_ptr().write_volatile(next) };
    }
}

/// One extra packet buffer from a netmap registration. It grants only kernel
/// address I/O until the caller establishes initialization and CPU exclusivity.
#[derive(Debug)]
pub struct NetmapBuffer<'a> {
    pool: &'a NetmapPool,
    address: NonNull<u8>,
    index: u32,
    generation: u16,
}

impl<'a> NetmapBuffer<'a> {
    /// Grants ordinary CPU access (T2) with an initialized prefix.
    ///
    /// # Safety
    ///
    /// No other process, device or mapping may read or write this buffer
    /// while this value is live, including indefinitely if leaked. The
    /// leading `initialized` bytes must be initialized.
    ///
    /// # Errors
    ///
    /// Returns the original buffer if the prefix exceeds capacity.
    pub unsafe fn vouch(self, initialized: usize) -> Result<NetmapCpuBuffer<'a>, (Error, Self)> {
        if initialized > self.capacity() {
            return Err((Error::new(ErrorKind::InvalidInput), self));
        }
        Ok(NetmapCpuBuffer { buffer: self, initialized })
    }
}

impl Drop for NetmapBuffer<'_> {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.pool.slots.try_borrow_mut() {
            slots.remove(self.index, self.generation);
        }
    }
}

// SAFETY: the live slot retains the verified packet buffer within its registered region.
unsafe impl OpaqueSource for NetmapBuffer<'_> {
    fn capacity(&self) -> usize {
        self.pool.size
    }
    fn initially_initialized(&self) -> usize {
        0
    }
}
// SAFETY: the buffer's address is stable and excluded from the kernel's extra free list.
unsafe impl KernelSource for NetmapBuffer<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.address
    }
}

/// Netmap extra buffer with caller-vouched CPU access.
#[derive(Debug)]
pub struct NetmapCpuBuffer<'a> {
    buffer: NetmapBuffer<'a>,
    initialized: usize,
}
// SAFETY: the wrapped buffer retains the extent and the vouch establishes the prefix.
unsafe impl OpaqueSource for NetmapCpuBuffer<'_> {
    fn capacity(&self) -> usize {
        self.buffer.capacity()
    }
    fn initially_initialized(&self) -> usize {
        self.initialized
    }
}
// SAFETY: the wrapped buffer retains its address and vouch establishes CPU access.
unsafe impl KernelSource for NetmapCpuBuffer<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.buffer.as_ptr()
    }
    fn cpu_view(&self) -> CpuView {
        CpuView::ReadWrite
    }
}
// SAFETY: the vouch excludes every other reader or writer of the packet buffer.
unsafe impl MemorySource for NetmapCpuBuffer<'_> {}
// SAFETY: the initialized prefix may be read under the vouch.
unsafe impl CpuAccessible for NetmapCpuBuffer<'_> {}
// SAFETY: the packet memory is ordinary writable memory under the vouch.
unsafe impl CpuWritable for NetmapCpuBuffer<'_> {}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/freebsd/buf_netmap.rs"]
mod tests;
