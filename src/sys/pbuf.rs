//! Provided buffer ring backing slabs and cross-platform stream buffer pools.
//!
//! Multishot receive streams cannot reuse a single caller [`IoBuf`](crate::buf::IoBuf)
//! across concurrent completions: on Linux `io_uring`, [`KernelPbufRing`]
//! registers a page-aligned anonymous `io_uring_buf_ring` (`IORING_REGISTER_PBUF_RING`)
//! backed by a [`BufferSlab`], and every other backend (`epoll`, `kqueue`, IOCP,
//! blocking pool, or older Linux kernels without `PBUF_RING`) stages single-shot
//! receives into a cross-platform [`StreamBufPool`].
//!
//! Neither [`BufferSlab`], [`StreamBufPool`], nor [`KernelPbufRing`] ever forms
//! a Rust `&mut [u8]` slice over buffers shared with the kernel: drivers and
//! the kernel receive raw pointers only, and immutable `&[u8]` slices are handed
//! out exclusively through [`LeasedBuf::as_slice`] while the buffer ID is leased
//! in [`PbufBook`].
#![allow(
    unsafe_code,
    reason = "manages raw page-aligned buffer slabs, io_uring_buf_ring entries, and leased read-only slices"
)]

#[cfg(miri)]
use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::cell::RefCell;
use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use crate::error::{Error, ErrorKind};
#[cfg(not(miri))]
use crate::slab::PageSize;
use crate::stream::PbufBook;
use crate::sys::RawBuf;

/// Raw backing storage for `count` contiguous receive buffers of `buf_size` bytes.
///
/// Uses page-aligned anonymous OS mappings (`mmap` / `VirtualAlloc`) outside
/// Miri and strict-provenance zeroed heap allocation under Miri. Never exposes
/// `&mut [u8]` over memory shared with the kernel.
pub(crate) struct BufferSlab {
    base: NonNull<u8>,
    alloc_bytes: usize,
    #[cfg(miri)]
    align: usize,
    count: u16,
    buf_size: usize,
}

impl BufferSlab {
    /// Alignment used for Miri heap allocations, matching a 4 KiB base page.
    #[cfg(miri)]
    const MIRI_PAGE_ALIGN: usize = 4096;

    /// Allocates zero-initialised storage for `count` buffers of `buf_size` bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `count == 0`, `buf_size == 0`, `buf_size`
    /// exceeds `u32::MAX`, or the total byte size overflows; otherwise the OS
    /// allocation error.
    pub(crate) fn new(count: u16, buf_size: usize) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        if count == 0 || buf_size == 0 || u32::try_from(buf_size).is_err() {
            return Err(invalid());
        }
        let total_bytes = usize::from(count).checked_mul(buf_size).ok_or_else(invalid)?;
        Self::alloc_backing(total_bytes, count, buf_size)
    }

    #[cfg(not(miri))]
    fn alloc_backing(total_bytes: usize, count: u16, buf_size: usize) -> Result<Self, Error> {
        let page = crate::sys::os::page_size().max(1);
        let alloc_bytes = total_bytes
            .checked_next_multiple_of(page)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        let base = crate::sys::os::map_anonymous(alloc_bytes, PageSize::Base)?;
        Ok(Self { base, alloc_bytes, count, buf_size })
    }

    #[cfg(miri)]
    fn alloc_backing(total_bytes: usize, count: u16, buf_size: usize) -> Result<Self, Error> {
        let align = Self::MIRI_PAGE_ALIGN;
        let layout = Layout::from_size_align(total_bytes, align)
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `total_bytes > 0` and `align` is a non-zero power of two.
        let ptr = unsafe { alloc_zeroed(layout) };
        let base = NonNull::new(ptr).ok_or_else(|| Error::new(ErrorKind::OutOfMemory))?;
        Ok(Self { base, alloc_bytes: total_bytes, align, count, buf_size })
    }

    /// Number of buffers in the slab.
    #[must_use]
    pub(crate) const fn count(&self) -> u16 {
        self.count
    }

    /// Capacity in bytes of each individual buffer.
    #[must_use]
    pub(crate) const fn buf_size(&self) -> usize {
        self.buf_size
    }

    /// Total byte span of the `count * buf_size` buffer region.
    #[cfg_attr(not(test), expect(dead_code, reason = "wired into Engine and tests"))]
    #[must_use]
    pub(crate) fn total_bytes(&self) -> usize {
        // Guaranteed not to overflow by `Self::new`.
        self.buf_size.saturating_mul(usize::from(self.count))
    }

    /// Raw pointer to the start of buffer `buf_id`, or `None` if out of range.
    #[must_use]
    pub(crate) fn buf_ptr(&self, buf_id: u16) -> Option<NonNull<u8>> {
        if buf_id >= self.count {
            return None;
        }
        let offset = usize::from(buf_id).checked_mul(self.buf_size)?;
        // SAFETY: `buf_id < self.count`, so `offset` stays within the single
        // contiguous allocation of `count * buf_size <= alloc_bytes` bytes.
        let ptr = unsafe { self.base.byte_add(offset) };
        Some(ptr)
    }

    /// Raw buffer descriptor `(ptr, buf_size)` for buffer `buf_id`, without
    /// forming a Rust slice.
    #[must_use]
    pub(crate) fn raw_buf(&self, buf_id: u16) -> Option<RawBuf> {
        Some(RawBuf::new(self.buf_ptr(buf_id)?, self.buf_size))
    }
}

impl Drop for BufferSlab {
    fn drop(&mut self) {
        #[cfg(not(miri))]
        {
            // SAFETY: `self.base` came from `map_anonymous(self.alloc_bytes, PageSize::Base)`,
            // is unmapped only here, and callers retain ownership (or leak) while
            // any kernel or user lease still references it.
            unsafe { crate::sys::os::unmap(self.base, self.alloc_bytes) }.ok();
        }
        #[cfg(miri)]
        {
            if let Ok(layout) = Layout::from_size_align(self.alloc_bytes, self.align) {
                // SAFETY: `self.base` came from `alloc_zeroed(layout)` and is freed only here.
                unsafe { dealloc(self.base.as_ptr(), layout) };
            }
        }
    }
}

impl fmt::Debug for BufferSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferSlab")
            .field("count", &self.count)
            .field("buf_size", &self.buf_size)
            .finish_non_exhaustive()
    }
}

/// Which backing structure owns a [`LeasedBuf`] and receives `buf_id` on drop.
enum LeaseOwner<'b> {
    /// An empty message, received into no buffer: nothing to give back.
    Nothing,
    Pool(&'b StreamBufPool),
    #[cfg(target_os = "linux")]
    Ring(&'b KernelPbufRing),
}

/// Internal leased view of one completed stream receive buffer.
///
/// Dropping this value automatically releases `buf_id` back into the owning
/// [`StreamBufPool`] or [`KernelPbufRing`].
pub(crate) struct LeasedBuf<'b> {
    ptr: NonNull<u8>,
    len: usize,
    buf_id: u16,
    owner: LeaseOwner<'b>,
}

/// Read-only graph input checked out of an engine's stream storage. The
/// graph returns it to the same engine once all submitted consumers end.
#[derive(Debug)]
pub(crate) struct GraphLease {
    pub(crate) raw: RawBuf,
    owner: GraphLeaseOwner,
}

#[derive(Debug)]
enum GraphLeaseOwner {
    Empty,
    Pool(u16),
    #[cfg(target_os = "linux")]
    Ring(u16),
}

impl GraphLease {
    pub(crate) fn release(self, pool: Option<&StreamBufPool>, primary: &super::Primary<'_>) {
        #[cfg(not(target_os = "linux"))]
        let _ = primary;
        match self.owner {
            GraphLeaseOwner::Empty => {}
            GraphLeaseOwner::Pool(id) => {
                if let Some(pool) = pool {
                    pool.recycle_from_drop(id);
                }
            }
            #[cfg(target_os = "linux")]
            GraphLeaseOwner::Ring(id) => {
                if let Some(ring) = primary.pbuf_ring() {
                    ring.recycle_shared(id).ok();
                }
            }
        }
    }
}

impl<'b> LeasedBuf<'b> {
    /// A zero-length view holding no buffer, for an empty message whose
    /// receive left no buffer selected (a datagram on `io_uring`) or gave
    /// its staged one back.
    pub(crate) const fn empty() -> Self {
        Self { ptr: NonNull::dangling(), len: 0, buf_id: 0, owner: LeaseOwner::Nothing }
    }

    const fn from_pool(ptr: NonNull<u8>, len: usize, buf_id: u16, pool: &'b StreamBufPool) -> Self {
        Self { ptr, len, buf_id, owner: LeaseOwner::Pool(pool) }
    }

    #[cfg(target_os = "linux")]
    const fn from_ring(
        ptr: NonNull<u8>,
        len: usize,
        buf_id: u16,
        ring: &'b KernelPbufRing,
    ) -> Self {
        Self { ptr, len, buf_id, owner: LeaseOwner::Ring(ring) }
    }

    /// Transfers the recycle obligation to a graph in this engine.
    pub(crate) fn into_graph(mut self) -> GraphLease {
        let owner = match core::mem::replace(&mut self.owner, LeaseOwner::Nothing) {
            LeaseOwner::Nothing => GraphLeaseOwner::Empty,
            LeaseOwner::Pool(_) => GraphLeaseOwner::Pool(self.buf_id),
            #[cfg(target_os = "linux")]
            LeaseOwner::Ring(_) => GraphLeaseOwner::Ring(self.buf_id),
        };
        GraphLease { raw: RawBuf::new(self.ptr, self.len), owner }
    }

    /// Read-only view of the `len` received bytes.
    #[must_use]
    pub(crate) const fn as_slice(&self) -> &[u8] {
        // SAFETY: either `self.len` is 0 and `self.ptr` is non-null and
        // aligned for `u8` (`empty`), or `self.ptr` points into the owning
        // `BufferSlab`'s zero-initialised allocation for at least
        // `buf_size >= self.len` bytes and `buf_id` is leased for the full
        // lifetime of `self`, so neither the kernel nor any software driver
        // writes to it until `Drop` releases it back.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Number of valid bytes in this buffer.
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Buffer identifier within the owning ring or pool, or `None` for an
    /// empty message that holds no buffer.
    #[must_use]
    pub(crate) const fn buf_id(&self) -> Option<u16> {
        match self.owner {
            LeaseOwner::Nothing => None,
            LeaseOwner::Pool(_) => Some(self.buf_id),
            #[cfg(target_os = "linux")]
            LeaseOwner::Ring(_) => Some(self.buf_id),
        }
    }
}

impl Drop for LeasedBuf<'_> {
    fn drop(&mut self) {
        match self.owner {
            LeaseOwner::Nothing => {}
            LeaseOwner::Pool(pool) => pool.recycle_from_drop(self.buf_id),
            #[cfg(target_os = "linux")]
            LeaseOwner::Ring(ring) => {
                ring.recycle_shared(self.buf_id).ok();
            }
        }
    }
}

impl fmt::Debug for LeasedBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasedBuf")
            .field("buf_id", &self.buf_id)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Cross-platform preallocated buffer pool for multishot receive streams and
/// software fallbacks (`epoll`, `kqueue`, IOCP, blocking pool, or Linux kernels
/// without `PBUF_RING`).
pub(crate) struct StreamBufPool {
    slab: ManuallyDrop<BufferSlab>,
    book: RefCell<PbufBook>,
}

impl StreamBufPool {
    /// Creates a pool of `count` zero-initialised buffers of `buf_size` bytes.
    ///
    /// `count` must be a power of two in `1..=32768`, and `buf_size` must be
    /// non-zero and fit `u32`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for invalid dimensions or the OS allocation
    /// error.
    pub(crate) fn new(count: u16, buf_size: usize) -> Result<Self, Error> {
        let book = PbufBook::new(count)?;
        let slab = BufferSlab::new(count, buf_size)?;
        Ok(Self { slab: ManuallyDrop::new(slab), book: RefCell::new(book) })
    }

    /// Total buffer count (`1..=32768`, power of two).
    #[cfg_attr(not(test), expect(dead_code, reason = "queried by tests"))]
    #[must_use]
    pub(crate) fn capacity(&self) -> u16 {
        self.slab.count()
    }

    /// Byte capacity of each buffer in the pool.
    #[cfg_attr(not(test), expect(dead_code, reason = "queried by tests"))]
    #[must_use]
    pub(crate) fn buf_size(&self) -> usize {
        self.slab.buf_size()
    }

    /// Number of currently leased (staged or user-held) buffers.
    #[must_use]
    pub(crate) fn leased_count(&self) -> u16 {
        self.book.try_borrow().map_or(self.slab.count(), |book| book.leased_count())
    }

    /// Number of unleased buffers available for staging.
    #[must_use]
    pub(crate) fn available_count(&self) -> u16 {
        self.book.try_borrow().map_or_default(|book| book.available_count())
    }

    /// Whether `buf_id` is currently leased.
    #[cfg_attr(not(test), expect(dead_code, reason = "queried by tests"))]
    #[must_use]
    pub(crate) fn is_leased(&self, buf_id: u16) -> bool {
        self.book.try_borrow().is_ok_and(|book| book.is_leased(buf_id))
    }

    /// Reserves an unleased buffer for an in-flight software receive, returning
    /// `(buf_id, RawBuf)` without creating a Rust `&mut [u8]` slice.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] if all buffers are currently leased or the pool book
    /// is borrowed.
    pub(crate) fn stage_recv(&self) -> Result<(u16, RawBuf), Error> {
        let mut book = self.book.try_borrow_mut().map_err(|_| Error::new(ErrorKind::Busy))?;
        let buf_id = book.acquire_next().ok_or_else(|| Error::new(ErrorKind::Busy))?;
        let Some(raw) = self.slab.raw_buf(buf_id) else {
            book.release(buf_id).ok();
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        Ok((buf_id, raw))
    }

    /// Upgrades a previously [`stage_recv`](Self::stage_recv) buffer into a
    /// [`LeasedBuf`] carrying `bytes_read` valid bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `buf_id` is not leased or `bytes_read`
    /// exceeds `buf_size`.
    ///
    /// # Safety
    ///
    /// The kernel or worker must have finished writing `bytes_read` bytes into
    /// `buf_id` and must hold no pointer to it until the returned [`LeasedBuf`]
    /// is dropped.
    pub(crate) unsafe fn commit_staged(
        &self,
        buf_id: u16,
        bytes_read: usize,
    ) -> Result<LeasedBuf<'_>, Error> {
        (bytes_read <= self.slab.buf_size()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let book = self.book.try_borrow().map_err(|_| Error::new(ErrorKind::Busy))?;
        book.is_leased(buf_id).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let ptr = self.slab.buf_ptr(buf_id).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        Ok(LeasedBuf::from_pool(ptr, bytes_read, buf_id, self))
    }

    /// Returns a buffer reserved by [`stage_recv`](Self::stage_recv) when the
    /// receive failed, was cancelled, or ended with EOF before yielding bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `buf_id` is out of range or not leased.
    pub(crate) fn abort_staged(&self, buf_id: u16) -> Result<(), Error> {
        let mut book = self.book.try_borrow_mut().map_err(|_| Error::new(ErrorKind::Busy))?;
        book.release(buf_id)?;
        Ok(())
    }

    /// Acquires `buf_id` directly and returns a [`LeasedBuf`] of `len` bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `len > buf_size`, `buf_id` is out of
    /// range, or `buf_id` is already leased.
    ///
    /// # Safety
    ///
    /// No kernel or worker operation may concurrently access `buf_id`, and its
    /// first `len` bytes must contain the completed read payload.
    #[cfg_attr(not(test), expect(dead_code, reason = "wired into Engine in Track 4c integration"))]
    pub(crate) unsafe fn checkout(&self, buf_id: u16, len: usize) -> Result<LeasedBuf<'_>, Error> {
        (len <= self.slab.buf_size()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let ptr = self.slab.buf_ptr(buf_id).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        let mut book = self.book.try_borrow_mut().map_err(|_| Error::new(ErrorKind::Busy))?;
        book.acquire(buf_id)?;
        Ok(LeasedBuf::from_pool(ptr, len, buf_id, self))
    }

    /// Copies `bytes` into an already-staged buffer and commits it as a
    /// [`LeasedBuf`] for safe unit tests outside `unsafe`-enabled modules.
    #[cfg(test)]
    pub(crate) fn commit_test_bytes(
        &self,
        buf_id: u16,
        bytes: &[u8],
    ) -> Result<LeasedBuf<'_>, Error> {
        (bytes.len() <= self.slab.buf_size()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let ptr = self.slab.buf_ptr(buf_id).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `buf_id` is staged and exclusively held for this test write.
        unsafe { ptr.as_ptr().copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        // SAFETY: write completed above; no kernel/worker touches `buf_id`.
        unsafe { self.commit_staged(buf_id, bytes.len()) }
    }

    fn recycle_from_drop(&self, buf_id: u16) {
        if let Ok(mut book) = self.book.try_borrow_mut() {
            // Best effort on drop: a mismatched ID leaves the book unchanged.
            book.release(buf_id).ok();
        }
    }
}

impl Drop for StreamBufPool {
    fn drop(&mut self) {
        if self.book.get_mut().leased_count() == 0 {
            // SAFETY: all leases were returned (`leased_count() == 0`), so no
            // kernel operation or `StreamBuf` references `self.slab`, and it
            // is dropped only here.
            unsafe { ManuallyDrop::drop(&mut self.slab) };
        }
        // If any lease was leaked via `ManuallyDrop`, keep `self.slab` mapped
        // rather than freeing memory a kernel or leaked handle may reach.
    }
}

impl fmt::Debug for StreamBufPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamBufPool")
            .field("capacity", &self.slab.count())
            .field("buf_size", &self.slab.buf_size())
            .field("leased", &self.leased_count())
            .finish_non_exhaustive()
    }
}

/// Linux `io_uring` provided buffer ring (`IORING_REGISTER_PBUF_RING`).
#[cfg(target_os = "linux")]
mod linux {
    use core::fmt;
    use core::mem::ManuallyDrop;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU16, Ordering};
    use std::os::fd::BorrowedFd;

    use rustix::io_uring::{
        IORING_CQE_BUFFER_SHIFT, IoringCqeFlags, IoringRegisterOp, buf_ring_tail_struct,
        io_uring_buf, io_uring_buf_reg, io_uring_buf_ring, io_uring_ptr, io_uring_register,
    };

    use super::{BufferSlab, LeasedBuf};
    use crate::error::{Error, ErrorKind};
    use crate::slab::PageSize;
    use crate::stream::{PbufBook, PbufError};

    /// Byte offset of `buf_ring_tail_struct::tail` inside `io_uring_buf_ring`
    /// (and `io_uring_buf::resv` at slot 0).
    const RING_TAIL_OFFSET: usize = core::mem::offset_of!(buf_ring_tail_struct, tail);

    // Kernel ABI layout checks: `tail` sits at bytes 14..16 of slot 0, sharing
    // offset with `io_uring_buf::resv` and disjoint from `addr`, `len`, `bid`.
    const _: () = {
        assert!(size_of::<io_uring_buf>() == 16);
        assert!(align_of::<io_uring_buf>() == 8);
        assert!(size_of::<io_uring_buf_ring>() == 16);
        assert!(core::mem::offset_of!(io_uring_buf, addr) == 0);
        assert!(core::mem::offset_of!(io_uring_buf, len) == 8);
        assert!(core::mem::offset_of!(io_uring_buf, bid) == 12);
        assert!(core::mem::offset_of!(io_uring_buf, resv) == 14);
        assert!(RING_TAIL_OFFSET == 14);
        assert!(align_of::<AtomicU16>() == 2);
    };

    /// Extracts the kernel-selected buffer ID from CQE `flags` when
    /// `IORING_CQE_F_BUFFER` is set.
    #[must_use]
    pub(crate) fn cqe_buffer_id(flags: IoringCqeFlags) -> Option<u16> {
        if !flags.contains(IoringCqeFlags::BUFFER) {
            return None;
        }
        let shifted = flags.bits().checked_shr(IORING_CQE_BUFFER_SHIFT)?;
        u16::try_from(shifted).ok()
    }

    /// Writes `addr`, `len`, and `bid` into `io_uring_buf` slot `slot` via raw
    /// pointer fields without constructing `&mut io_uring_buf` or overwriting
    /// `resv` (which aliases `tail` when `slot == 0`).
    ///
    /// # Safety
    ///
    /// `ring_base` must point to a valid, page-aligned `io_uring_buf_ring`
    /// allocation containing more than `slot` `io_uring_buf` entries, and the
    /// kernel must not concurrently own `slot` (it lies at `tail..` beyond
    /// the published `tail`).
    unsafe fn write_buf_entry(
        ring_base: NonNull<u8>,
        slot: u16,
        addr: NonNull<u8>,
        len: u32,
        bid: u16,
    ) {
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "ring_base is page-aligned (>= 4096) and io_uring_buf is 8-byte aligned"
        )]
        let entry = ring_base.as_ptr().cast::<io_uring_buf>().wrapping_add(usize::from(slot));
        let addr_ptr = entry
            .wrapping_byte_add(core::mem::offset_of!(io_uring_buf, addr))
            .cast::<io_uring_ptr>();
        let len_ptr =
            entry.wrapping_byte_add(core::mem::offset_of!(io_uring_buf, len)).cast::<u32>();
        let bid_ptr =
            entry.wrapping_byte_add(core::mem::offset_of!(io_uring_buf, bid)).cast::<u16>();
        // SAFETY: caller guarantees `slot` is inside the mapped ring and owned
        // by user space (`addr` field is 8-byte aligned within `io_uring_buf`).
        unsafe { addr_ptr.write(io_uring_ptr::new(addr.as_ptr().cast())) };
        // SAFETY: as above; `len` field at offset 8.
        unsafe { len_ptr.write(len) };
        // SAFETY: as above; `bid` field at offset 12, never touching `resv`.
        unsafe { bid_ptr.write(bid) };
    }

    /// Publishes `new_tail` to the kernel via `Ordering::Release`, pairing with
    /// the kernel's `smp_load_acquire` on `br->tail`.
    ///
    /// # Safety
    ///
    /// `ring_base` must point to a valid, page-aligned `io_uring_buf_ring`
    /// mapping of at least 16 bytes, and only this thread writes `br->tail`.
    unsafe fn store_ring_tail(ring_base: NonNull<u8>, new_tail: u16) {
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "ring_base is page-aligned and offset 14 is 2-byte aligned for AtomicU16"
        )]
        let tail_ptr = ring_base.as_ptr().wrapping_byte_add(RING_TAIL_OFFSET).cast::<AtomicU16>();
        // SAFETY: offset 14 from a page-aligned base lies inside the mapping
        // and is accessed atomically by user space and the kernel.
        let tail = unsafe { &*tail_ptr };
        // Release pairs with the kernel's `smp_load_acquire(&br->tail)`.
        tail.store(new_tail, Ordering::Release);
    }

    fn populate_initial_ring(
        ring_base: NonNull<u8>,
        slab: &BufferSlab,
        entry_bytes: u32,
        initial_tail: u16,
    ) {
        for bid in 0..slab.count() {
            let Some(addr) = slab.buf_ptr(bid) else {
                continue;
            };
            // SAFETY: `bid < slab.count()` matches `ring_entries` and the
            // ring is not registered with the kernel yet.
            unsafe { write_buf_entry(ring_base, bid, addr, entry_bytes, bid) };
        }
        // SAFETY: ring is allocated for `count >= 1` entries (`>= 4096` bytes)
        // and only this thread publishes the initial `tail`.
        unsafe { store_ring_tail(ring_base, initial_tail) };
    }

    /// A registered `io_uring` provided buffer ring (`IORING_REGISTER_PBUF_RING`).
    ///
    /// Allocates a page-aligned anonymous `mmap` ring plus a contiguous
    /// [`BufferSlab`], populates all initial buffers, and registers them under
    /// `bgid` with `flags = 0` (supported on Linux 5.19+).
    ///
    /// Dropping a [`KernelPbufRing`] before [`unregister`](Self::unregister)
    /// succeeds intentionally leaks the ring mapping and buffer slab rather than
    /// unmapping memory the kernel may still reference.
    pub(crate) struct KernelPbufRing {
        ring_base: NonNull<u8>,
        ring_bytes: usize,
        bgid: u16,
        slab: ManuallyDrop<BufferSlab>,
        book: core::cell::RefCell<PbufBook>,
        /// Set to `true` only after `IORING_UNREGISTER_PBUF_RING` succeeds.
        disarmed: bool,
    }

    impl KernelPbufRing {
        /// Allocates and registers a provided buffer ring under `bgid` with
        /// `count` buffers of `buf_size` bytes on `ring_fd`.
        ///
        /// # Errors
        ///
        /// * [`ErrorKind::InvalidInput`] if `count` is not a power of two in
        ///   `1..=32768`, `buf_size == 0`, or `buf_size > u32::MAX`.
        /// * Kernel errors from `mmap` or `io_uring_register(RegisterPbufRing)`
        ///   (`EINVAL`/`ENOSYS`/`ENODEV` on unsupported kernels, `EEXIST` if
        ///   `bgid` is already registered). If registration fails, all
        ///   allocations are cleanly released before returning `Err`.
        pub(crate) fn register(
            ring_fd: BorrowedFd<'_>,
            bgid: u16,
            count: u16,
            buf_size: usize,
        ) -> Result<Self, Error> {
            let book = PbufBook::new(count)?;
            let slab = BufferSlab::new(count, buf_size)?;
            let entry_bytes =
                u32::try_from(buf_size).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let (ring_base, ring_bytes) = Self::alloc_ring_mapping(count)?;

            populate_initial_ring(ring_base, &slab, entry_bytes, book.ring_tail());

            let mut reg = io_uring_buf_reg::default();
            reg.ring_addr = io_uring_ptr::new(ring_base.as_ptr().cast());
            reg.ring_entries = u32::from(count);
            reg.bgid = bgid;
            reg.flags = 0;

            // SAFETY: `ring_base` is page-aligned and covers `count` entries,
            // `reg` matches `struct io_uring_buf_reg` and outlives the call.
            let registered = unsafe {
                io_uring_register(
                    ring_fd,
                    IoringRegisterOp::RegisterPbufRing,
                    (&raw const reg).cast(),
                    1,
                )
            };
            if let Err(errno) = registered {
                // SAFETY: registration failed, so the kernel kept no reference
                // to `ring_base`; unmapping cleans up before returning.
                unsafe { crate::sys::unix::unmap(ring_base, ring_bytes) }.ok();
                return Err(errno.into());
            }

            Ok(Self {
                ring_base,
                ring_bytes,
                bgid,
                slab: ManuallyDrop::new(slab),
                book: core::cell::RefCell::new(book),
                disarmed: false,
            })
        }

        fn alloc_ring_mapping(count: u16) -> Result<(NonNull<u8>, usize), Error> {
            let page = crate::sys::unix::page_size().max(1);
            let raw_bytes = usize::from(count)
                .checked_mul(size_of::<io_uring_buf>())
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            let ring_bytes = raw_bytes
                .checked_next_multiple_of(page)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            let ring_base = crate::sys::unix::map_anonymous(ring_bytes, PageSize::Base)?;
            Ok((ring_base, ring_bytes))
        }

        /// Buffer group ID registered with `io_uring`.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) const fn bgid(&self) -> u16 {
            self.bgid
        }

        /// Number of buffer slots in the ring.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn capacity(&self) -> u16 {
            self.slab.count()
        }

        /// Capacity in bytes of each individual buffer.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn buf_size(&self) -> usize {
            self.slab.buf_size()
        }

        /// Number of buffers currently leased out to [`StreamBuf`](crate::stream::StreamBuf).
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn leased_count(&self) -> u16 {
            self.book.try_borrow().map_or(self.slab.count(), |book| book.leased_count())
        }

        /// Number of buffers currently available to the kernel.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn available_count(&self) -> u16 {
            self.book.try_borrow().map_or_default(|book| book.available_count())
        }

        /// Current monotonic `u16` ring tail.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn ring_tail(&self) -> u16 {
            self.book.try_borrow().map_or_default(|book| book.ring_tail())
        }

        /// Whether `buf_id` is currently leased.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) fn is_leased(&self, buf_id: u16) -> bool {
            self.book.try_borrow().is_ok_and(|book| book.is_leased(buf_id))
        }

        /// Whether `IORING_UNREGISTER_PBUF_RING` has already disarmed the ring.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        #[must_use]
        pub(crate) const fn is_disarmed(&self) -> bool {
            self.disarmed
        }

        /// Checks out `buf_id` after the kernel reported it in a CQE with
        /// `len` received bytes, returning a [`LeasedBuf`] that recycles it on
        /// drop.
        ///
        /// # Errors
        ///
        /// [`ErrorKind::InvalidInput`] if `len > buf_size`, `buf_id` is out of
        /// range, or `buf_id` is already leased.
        ///
        /// # Safety
        ///
        /// The kernel must have consumed `buf_id` from the ring and completed
        /// writing `len` bytes into it, and must not write to `buf_id` again
        /// until the returned [`LeasedBuf`] is dropped.
        pub(crate) unsafe fn checkout(
            &self,
            buf_id: u16,
            len: usize,
        ) -> Result<LeasedBuf<'_>, Error> {
            (len <= self.slab.buf_size()).ok_or(Error::new(ErrorKind::InvalidInput))?;
            let ptr =
                self.slab.buf_ptr(buf_id).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            let mut book = self.book.try_borrow_mut().map_err(|_| Error::new(ErrorKind::Busy))?;
            book.acquire(buf_id)?;
            Ok(LeasedBuf::from_ring(ptr, len, buf_id, self))
        }

        /// Marks `buf_id` as acquired without wrapping it in a [`LeasedBuf`].
        #[cfg(all(test, not(miri)))]
        pub(crate) fn acquire_raw(&mut self, buf_id: u16) -> Result<(), PbufError> {
            self.book.get_mut().acquire(buf_id)
        }

        /// Pointer to buffer `buf_id` for leak verification tests.
        #[cfg(all(test, not(miri)))]
        pub(super) fn test_buf_ptr(&self, buf_id: u16) -> Option<NonNull<u8>> {
            self.slab.buf_ptr(buf_id)
        }

        /// Recycles `buf_id` back into the ring at `(tail & mask)` and
        /// publishes the incremented `tail` with `Ordering::Release`.
        ///
        /// # Errors
        ///
        /// [`PbufError::OutOfRange`] or [`PbufError::NotLeased`] if `buf_id`
        /// is not currently leased.
        #[cfg_attr(
            any(not(test), miri),
            expect(dead_code, reason = "wired into uring::Driver in Track 4c integration")
        )]
        pub(crate) fn recycle(&mut self, buf_id: u16) -> Result<(), PbufError> {
            Self::recycle_inner(self.book.get_mut(), self.ring_base, &self.slab, buf_id)
        }

        /// Recycles `buf_id` through shared access when a [`LeasedBuf`] drops.
        pub(super) fn recycle_shared(&self, buf_id: u16) -> Result<(), PbufError> {
            let Ok(mut book) = self.book.try_borrow_mut() else {
                return Err(PbufError::NotLeased);
            };
            Self::recycle_inner(&mut book, self.ring_base, &self.slab, buf_id)
        }

        fn recycle_inner(
            book: &mut PbufBook,
            ring_base: NonNull<u8>,
            slab: &BufferSlab,
            buf_id: u16,
        ) -> Result<(), PbufError> {
            let Some(addr) = slab.buf_ptr(buf_id) else {
                return Err(PbufError::OutOfRange);
            };
            let len = u32::try_from(slab.buf_size()).map_err(|_| PbufError::OutOfRange)?;
            let (slot, new_tail) = book.release_slot(buf_id)?;
            // SAFETY: `slot < count`, `buf_id` was leased (not visible to the
            // kernel), and `slot` sits ahead of the kernel's `head`.
            unsafe { write_buf_entry(ring_base, slot, addr, len, buf_id) };
            // SAFETY: `ring_base` stays mapped for the life of `self`, and
            // `Release` publishes the entry written above to the kernel.
            unsafe { store_ring_tail(ring_base, new_tail) };
            Ok(())
        }

        /// Unregisters this buffer ring from `ring_fd`.
        ///
        /// Once `IORING_UNREGISTER_PBUF_RING` succeeds, [`Drop`] safely unmaps
        /// the ring and frees the backing buffers (provided no leaked lease
        /// remains). If `unregister` fails or is never called, [`Drop`] leaks
        /// both allocations rather than unmapping memory the kernel may still
        /// touch.
        ///
        /// # Errors
        ///
        /// The kernel error from `io_uring_register(UnregisterPbufRing)`.
        pub(crate) fn unregister(&mut self, ring_fd: BorrowedFd<'_>) -> Result<(), Error> {
            if self.disarmed {
                return Ok(());
            }
            let mut reg = io_uring_buf_reg::default();
            reg.bgid = self.bgid;
            // SAFETY: `reg` identifies `self.bgid` and outlives the call.
            unsafe {
                io_uring_register(
                    ring_fd,
                    IoringRegisterOp::UnregisterPbufRing,
                    (&raw const reg).cast(),
                    1,
                )
            }?;
            self.disarmed = true;
            Ok(())
        }
    }

    impl Drop for KernelPbufRing {
        fn drop(&mut self) {
            if !self.disarmed || self.book.get_mut().leased_count() != 0 {
                // Intentionally leak both the ring mapping and `self.slab`
                // whenever `UnregisterPbufRing` has not succeeded (or a lease
                // was forgotten), preserving memory safety while `ring_fd` may
                // still reference the pages.
                return;
            }
            // SAFETY: `unregister` succeeded (`disarmed == true`) and zero
            // leases remain, so neither the kernel nor user code touches these
            // pages again.
            unsafe { crate::sys::unix::unmap(self.ring_base, self.ring_bytes) }.ok();
            // SAFETY: as above; `self.slab` is dropped only here.
            unsafe { ManuallyDrop::drop(&mut self.slab) };
        }
    }

    impl fmt::Debug for KernelPbufRing {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("KernelPbufRing")
                .field("bgid", &self.bgid)
                .field("capacity", &self.slab.count())
                .field("buf_size", &self.slab.buf_size())
                .field("disarmed", &self.disarmed)
                .finish_non_exhaustive()
        }
    }

    #[cfg(test)]
    pub(crate) mod test_helpers {
        use super::*;

        /// Exposes `write_buf_entry` and `store_ring_tail` for pure layout tests.
        ///
        /// # Safety
        ///
        /// `ring_base` must point to an aligned, mapped `io_uring_buf_ring`
        /// holding more than `slot` entries, exclusively owned by the test.
        pub(crate) unsafe fn write_slot_and_tail(
            ring_base: NonNull<u8>,
            slot: u16,
            addr: NonNull<u8>,
            len: u32,
            bid: u16,
            tail: u16,
        ) {
            // SAFETY: forwarded to caller's test contract.
            unsafe { write_buf_entry(ring_base, slot, addr, len, bid) };
            // SAFETY: forwarded to caller's test contract.
            unsafe { store_ring_tail(ring_base, tail) };
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::KernelPbufRing;
#[cfg(target_os = "linux")]
pub(crate) use linux::cqe_buffer_id;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::StreamBuf;

    #[test]
    fn buffer_slab_validates_inputs_and_computes_disjoint_ptrs() {
        assert_eq!(BufferSlab::new(0, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(BufferSlab::new(4, 0).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(BufferSlab::new(2, usize::MAX).unwrap_err().kind(), ErrorKind::InvalidInput);

        let slab = BufferSlab::new(4, 128).expect("valid slab");
        assert_eq!(slab.count(), 4);
        assert_eq!(slab.buf_size(), 128);
        assert_eq!(slab.total_bytes(), 512);
        assert!(slab.buf_ptr(4).is_none());
        assert!(slab.raw_buf(4).is_none());

        let mut addrs = [0_usize; 4];
        for (i, slot) in addrs.iter_mut().enumerate() {
            let id = u16::try_from(i).expect("0..4");
            let ptr = slab.buf_ptr(id).expect("in range");
            *slot = ptr.as_ptr().addr();
            // Zero-initialised on allocation.
            // SAFETY: `ptr` points to 128 zeroed bytes inside `slab`.
            assert_eq!(unsafe { ptr.as_ptr().read() }, 0);
        }
        assert!(addrs.array_windows().all(|&[low, high]| high - low == 128));
    }

    #[test]
    fn stream_buf_pool_stages_commits_aborts_and_recycles_on_drop() {
        let pool = StreamBufPool::new(4, 64).expect("pool");
        assert_eq!(pool.capacity(), 4);
        assert_eq!(pool.buf_size(), 64);
        assert_eq!(pool.leased_count(), 0);
        assert_eq!(pool.available_count(), 4);

        // Stage two buffers concurrently.
        let (id0, raw0) = pool.stage_recv().expect("stage 0");
        let (id1, _raw1) = pool.stage_recv().expect("stage 1");
        assert_ne!(id0, id1);
        assert_eq!(pool.leased_count(), 2);
        assert_eq!(pool.available_count(), 2);
        assert!(pool.is_leased(id0));
        assert!(pool.is_leased(id1));

        // Simulate kernel writing into `raw0` via raw pointer without `&mut [u8]`.
        let payload = b"multishot-frame";
        // SAFETY: `raw0` points to a 64-byte leased buffer not read elsewhere.
        unsafe { raw0.ptr.as_ptr().copy_from_nonoverlapping(payload.as_ptr(), payload.len()) };

        // Oversized commit fails without releasing the staged buffer.
        assert_eq!(
            // SAFETY: test checks validation before reading.
            unsafe { pool.commit_staged(id0, 65) }.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(pool.is_leased(id0));

        // Commit `id0` as a `StreamBuf` and abort `id1`.
        // SAFETY: simulated write completed above.
        let leased0 = unsafe { pool.commit_staged(id0, payload.len()) }.expect("commit 0");
        let stream_buf = StreamBuf::from_leased(leased0);
        assert_eq!(stream_buf.buf_id(), Some(id0));
        assert_eq!(stream_buf.len(), payload.len());
        assert!(!stream_buf.is_empty());
        assert_eq!(stream_buf.as_slice(), payload);

        pool.abort_staged(id1).expect("abort 1");
        assert!(!pool.is_leased(id1));
        assert_eq!(pool.leased_count(), 1);

        // Stage the remaining three buffers; 4th staging succeeds, 5th hits `Busy`.
        let (a, _) = pool.stage_recv().expect("a");
        let (b, _) = pool.stage_recv().expect("b");
        let (c, _) = pool.stage_recv().expect("c");
        assert_eq!(pool.stage_recv().unwrap_err().kind(), ErrorKind::Busy);

        // Dropping `stream_buf` automatically returns `id0` to the pool.
        drop(stream_buf);
        assert!(!pool.is_leased(id0));
        assert_eq!(pool.available_count(), 1);
        let (reacquired, _) = pool.stage_recv().expect("reacquired");
        assert_eq!(reacquired, id0);

        pool.abort_staged(a).expect("abort a");
        pool.abort_staged(b).expect("abort b");
        pool.abort_staged(c).expect("abort c");
        pool.abort_staged(reacquired).expect("abort reacquired");
        assert_eq!(pool.leased_count(), 0);
        assert_eq!(pool.available_count(), 4);

        // Also cover direct `checkout` path.
        // SAFETY: exclusive test access to unleased buffer 3.
        let direct = StreamBuf::from_leased(unsafe { pool.checkout(3, 0) }.expect("checkout 3"));
        assert!(pool.is_leased(3));
        assert!(direct.is_empty());
        drop(direct);
        assert!(!pool.is_leased(3));
    }

    #[test]
    fn stream_buf_pool_rejects_invalid_capacity() {
        assert_eq!(StreamBufPool::new(0, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(StreamBufPool::new(3, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(StreamBufPool::new(4, 0).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn empty_message_holds_no_buffer_and_drops_without_touching_a_pool() {
        let pool = StreamBufPool::new(4, 64).expect("pool");
        let empty = StreamBuf::from_leased(LeasedBuf::empty());
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.as_slice(), b"");
        assert_eq!(empty.buf_id(), None);
        drop(empty);
        // Negative control: the pool's books are untouched.
        assert_eq!(pool.available_count(), 4);
        assert_eq!(pool.leased_count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cqe_buffer_id_and_ring_slot_layout_preserve_tail_at_slot_zero() {
        use rustix::io_uring::{IORING_CQE_BUFFER_SHIFT, IoringCqeFlags, io_uring_buf};

        assert_eq!(cqe_buffer_id(IoringCqeFlags::empty()), None);
        assert_eq!(cqe_buffer_id(IoringCqeFlags::MORE), None);
        let raw_flags = IoringCqeFlags::BUFFER.bits() | (0x1234_u32 << IORING_CQE_BUFFER_SHIFT);
        assert_eq!(cqe_buffer_id(IoringCqeFlags::from_bits_retain(raw_flags)), Some(0x1234));

        // Verify under Miri that writing slot 0 + tail does not clobber tail and
        // respects strict provenance and alignment.
        let backing = BufferSlab::new(4, size_of::<io_uring_buf>()).expect("ring backing");
        let ring_base = backing.buf_ptr(0).expect("base");
        let target = BufferSlab::new(1, 64).expect("target");
        let buf_ptr = target.buf_ptr(0).expect("buf ptr");

        // SAFETY: `backing` is `4 * 16 = 64` zeroed bytes aligned to 4096 under
        // Miri / base page outside Miri, and owned exclusively here.
        unsafe { linux::test_helpers::write_slot_and_tail(ring_base, 0, buf_ptr, 64, 7, 1) };
        // Then overwrite slot 0 again (as on wraparound) with `tail = 5`.
        // SAFETY: as above.
        unsafe { linux::test_helpers::write_slot_and_tail(ring_base, 0, buf_ptr, 64, 9, 5) };

        #[expect(
            clippy::cast_ptr_alignment,
            reason = "backing is page-aligned (4096) for io_uring_buf (align 8)"
        )]
        // SAFETY: reading fields we just wrote in `backing`.
        let entry0 = unsafe { ring_base.as_ptr().cast::<io_uring_buf>().read() };
        assert_eq!(entry0.addr.ptr, buf_ptr.as_ptr().cast());
        assert_eq!(entry0.len, 64);
        assert_eq!(entry0.bid, 9);
        assert_eq!(entry0.resv, 5, "slot 0 resv holds tail == 5 intact");
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    #[expect(clippy::disallowed_types, reason = "kernel io_uring ring head/tail atomics in tests")]
    mod linux_ring_tests {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
        use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};

        use rustix::io_uring::{
            IoringCqeFlags, IoringEnterFlags, IoringOp, IoringRecvFlags, IoringSqeFlags,
            io_uring_cqe, io_uring_enter, io_uring_params, io_uring_sqe, io_uring_user_data,
        };
        use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
        use rustix::net::{AddressFamily, SocketFlags, SocketType, send, socketpair};

        use super::*;

        struct TestUring {
            fd: OwnedFd,
            sq_map: *mut c_void,
            sq_len: usize,
            cq_map: *mut c_void,
            cq_len: usize,
            entries_map: *mut c_void,
            entries_len: usize,
            sq_mask: u32,
            sq_tail: *const AtomicU32,
            sq_array: *mut u32,
            cq_mask: u32,
            cq_head: *const AtomicU32,
            cq_tail: *const AtomicU32,
            cqes: *const io_uring_cqe,
            cq_head_val: u32,
        }

        impl TestUring {
            fn setup() -> Option<Self> {
                let mut params = io_uring_params::default();
                // SAFETY: `params` is a default parameter struct for a probe ring.
                let fd = unsafe { rustix::io_uring::io_uring_setup(8, &mut params) }.ok()?;
                let sq_len = usize::try_from(params.sq_off.array)
                    .expect("sq_off")
                    .checked_add(
                        usize::try_from(params.sq_entries)
                            .expect("sq_entries")
                            .checked_mul(4)
                            .expect("sq_bytes"),
                    )
                    .expect("sq_len");
                let cq_len = usize::try_from(params.cq_off.cqes)
                    .expect("cq_off")
                    .checked_add(
                        usize::try_from(params.cq_entries)
                            .expect("cq_entries")
                            .checked_mul(size_of::<io_uring_cqe>())
                            .expect("cq_bytes"),
                    )
                    .expect("cq_len");
                let entries_len = usize::try_from(params.sq_entries)
                    .expect("sq_entries")
                    .checked_mul(size_of::<io_uring_sqe>())
                    .expect("entries_len");
                let sq_map = Self::map_ring(&fd, sq_len, rustix::io_uring::IORING_OFF_SQ_RING);
                let cq_map = Self::map_ring(&fd, cq_len, rustix::io_uring::IORING_OFF_CQ_RING);
                let entries_map =
                    Self::map_ring(&fd, entries_len, rustix::io_uring::IORING_OFF_SQES);

                // SAFETY: kernel-provided SQ ring mask offset inside `sq_map`.
                let sq_mask = unsafe {
                    sq_map
                        .wrapping_byte_add(usize::try_from(params.sq_off.ring_mask).expect("mask"))
                        .cast::<u32>()
                        .read()
                };
                // SAFETY: kernel-provided CQ ring mask offset inside `cq_map`.
                let cq_mask = unsafe {
                    cq_map
                        .wrapping_byte_add(usize::try_from(params.cq_off.ring_mask).expect("cmask"))
                        .cast::<u32>()
                        .read()
                };
                let sq_tail = sq_map
                    .wrapping_byte_add(usize::try_from(params.sq_off.tail).expect("tail"))
                    .cast::<AtomicU32>();
                let sq_array = sq_map
                    .wrapping_byte_add(usize::try_from(params.sq_off.array).expect("arr"))
                    .cast::<u32>();
                let cq_head = cq_map
                    .wrapping_byte_add(usize::try_from(params.cq_off.head).expect("chead"))
                    .cast::<AtomicU32>();
                let cq_tail = cq_map
                    .wrapping_byte_add(usize::try_from(params.cq_off.tail).expect("ctail"))
                    .cast::<AtomicU32>();
                let cqes = cq_map
                    .wrapping_byte_add(usize::try_from(params.cq_off.cqes).expect("cqes"))
                    .cast::<io_uring_cqe>();

                Some(Self {
                    fd,
                    sq_map,
                    sq_len,
                    cq_map,
                    cq_len,
                    entries_map,
                    entries_len,
                    sq_mask,
                    sq_tail,
                    sq_array,
                    cq_mask,
                    cq_head,
                    cq_tail,
                    cqes,
                    cq_head_val: 0,
                })
            }

            fn map_ring(fd: &OwnedFd, len: usize, offset: u64) -> *mut c_void {
                // SAFETY: fresh shared mapping of a kernel io_uring offset.
                unsafe {
                    mmap(
                        core::ptr::null_mut(),
                        len,
                        ProtFlags::READ | ProtFlags::WRITE,
                        MapFlags::SHARED | MapFlags::POPULATE,
                        fd,
                        offset,
                    )
                }
                .expect("ring mmap")
            }

            fn submit_sqe(&self, sqe: io_uring_sqe) {
                // SAFETY: `sq_tail` points into the live SQ ring mapping.
                let tail_ref = unsafe { &*self.sq_tail };
                let tail = tail_ref.load(AtomicOrdering::Relaxed);
                let idx = usize::try_from(tail & self.sq_mask).expect("idx");
                // SAFETY: `idx` is masked to `sq_entries` in `entries_map`.
                unsafe { self.entries_map.cast::<io_uring_sqe>().wrapping_add(idx).write(sqe) };
                // SAFETY: `idx` is masked to `sq_entries` in `sq_array`.
                unsafe {
                    self.sq_array.wrapping_add(idx).write(u32::try_from(idx).expect("u32"));
                }
                tail_ref.store(tail.wrapping_add(1), AtomicOrdering::Release);
                // SAFETY: submits the prepared SQE on `self.fd`.
                unsafe { io_uring_enter(&self.fd, 1, 0, IoringEnterFlags::empty()) }
                    .expect("submit");
            }

            fn wait_cqe(&mut self) -> io_uring_cqe {
                // SAFETY: waits for one CQE to become visible on `self.fd`.
                unsafe { io_uring_enter(&self.fd, 0, 1, IoringEnterFlags::GETEVENTS) }
                    .expect("wait cqe");
                // SAFETY: `cq_tail` points into the live CQ ring mapping.
                let tail = unsafe { &*self.cq_tail }.load(AtomicOrdering::Acquire);
                assert_ne!(self.cq_head_val, tail);
                let idx = usize::try_from(self.cq_head_val & self.cq_mask).expect("cidx");
                // SAFETY: kernel published `self.cq_head_val` before advancing `cq_tail`.
                let cqe = unsafe { self.cqes.wrapping_add(idx).read() };
                self.cq_head_val = self.cq_head_val.wrapping_add(1);
                // SAFETY: `cq_head` points into the live CQ ring mapping.
                unsafe { &*self.cq_head }.store(self.cq_head_val, AtomicOrdering::Release);
                cqe
            }
        }

        impl Drop for TestUring {
            fn drop(&mut self) {
                // SAFETY: `sq_map` came from `mmap` with `sq_len`.
                unsafe { munmap(self.sq_map, self.sq_len) }.ok();
                // SAFETY: `cq_map` came from `mmap` with `cq_len`.
                unsafe { munmap(self.cq_map, self.cq_len) }.ok();
                // SAFETY: `entries_map` came from `mmap` with `entries_len`.
                unsafe { munmap(self.entries_map, self.entries_len) }.ok();
            }
        }

        #[test]
        fn kernel_pbuf_ring_registers_receives_multishot_recycles_and_unregisters() {
            let Some(mut ring) = TestUring::setup() else {
                return;
            };
            let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 1, 4, 256) {
                Ok(pbuf) => pbuf,
                Err(err)
                    if err.kind() == ErrorKind::InvalidInput
                        || err.kind() == ErrorKind::Unsupported =>
                {
                    return;
                }
                Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
            };
            assert_eq!(pbuf.bgid(), 1);
            assert_eq!(pbuf.capacity(), 4);
            assert_eq!(pbuf.buf_size(), 256);
            assert_eq!(pbuf.ring_tail(), 4);
            assert_eq!(pbuf.available_count(), 4);
            assert!(!pbuf.is_disarmed());

            let (tx, rx) =
                socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)
                    .expect("socketpair");

            let mut sqe = io_uring_sqe { opcode: IoringOp::Recv, ..Default::default() };
            sqe.fd = rx.as_raw_fd();
            sqe.flags = IoringSqeFlags::BUFFER_SELECT;
            sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
            sqe.buf.buf_group = 1;
            sqe.user_data = io_uring_user_data::from_u64(0xCAFE);
            ring.submit_sqe(sqe);

            // Send 6 small chunks across the 4-entry ring, dropping each `StreamBuf`
            // immediately so recycling keeps the ring replenished past capacity=4.
            for step in 0_u8..6 {
                let msg = [b'a' + step; 5];
                assert_eq!(send(&tx, &msg, rustix::net::SendFlags::empty()).expect("send"), 5);
                let cqe = ring.wait_cqe();
                assert_eq!(cqe.user_data.u64_(), 0xCAFE);
                assert_eq!(cqe.res, 5);
                assert!(cqe.flags.contains(IoringCqeFlags::MORE));
                let bid = cqe_buffer_id(cqe.flags).expect("kernel selected buffer");
                // SAFETY: kernel completed writing 5 bytes into `bid`.
                let leased = unsafe { pbuf.checkout(bid, 5) }.expect("checkout");
                let buf = StreamBuf::from_leased(leased);
                assert_eq!(buf.as_slice(), &msg);
                assert_eq!(pbuf.leased_count(), 1);
                let tail_before = pbuf.ring_tail();
                drop(buf);
                assert_eq!(pbuf.leased_count(), 0);
                assert_eq!(pbuf.ring_tail(), tail_before.wrapping_add(1));
            }

            drop(tx);
            let eof = ring.wait_cqe();
            assert_eq!(eof.res, 0);
            assert!(!eof.flags.contains(IoringCqeFlags::MORE));
            assert_eq!(cqe_buffer_id(eof.flags), None);

            pbuf.unregister(ring.fd.as_fd()).expect("unregister");
            assert!(pbuf.is_disarmed());
        }

        #[test]
        fn kernel_pbuf_ring_exhaustion_yields_enobufs_and_drop_replenishes_for_rearm() {
            let Some(mut ring) = TestUring::setup() else {
                return;
            };
            let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 2, 2, 64) {
                Ok(pbuf) => pbuf,
                Err(err)
                    if err.kind() == ErrorKind::InvalidInput
                        || err.kind() == ErrorKind::Unsupported =>
                {
                    return;
                }
                Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
            };

            let (tx, rx) =
                socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)
                    .expect("socketpair");

            let arm_multishot = |ring: &TestUring, user_data: u64| {
                let mut sqe = io_uring_sqe { opcode: IoringOp::Recv, ..Default::default() };
                sqe.fd = rx.as_raw_fd();
                sqe.flags = IoringSqeFlags::BUFFER_SELECT;
                sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
                sqe.buf.buf_group = 2;
                sqe.user_data = io_uring_user_data::from_u64(user_data);
                ring.submit_sqe(sqe);
            };
            arm_multishot(&ring, 1);

            // Hold both buffers simultaneously so the 2-entry ring becomes exhausted.
            assert_eq!(send(&tx, b"one", rustix::net::SendFlags::empty()).expect("send 1"), 3);
            let cqe1 = ring.wait_cqe();
            assert_eq!(cqe1.res, 3);
            let bid1 = cqe_buffer_id(cqe1.flags).expect("bid1");
            // SAFETY: kernel completed writing 3 bytes into `bid1`.
            let buf1 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid1, 3) }.expect("chk1"));

            assert_eq!(send(&tx, b"two", rustix::net::SendFlags::empty()).expect("send 2"), 3);
            let cqe2 = ring.wait_cqe();
            assert_eq!(cqe2.res, 3);
            let bid2 = cqe_buffer_id(cqe2.flags).expect("bid2");
            // SAFETY: kernel completed writing 3 bytes into `bid2`.
            let buf2 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid2, 3) }.expect("chk2"));
            assert_eq!(pbuf.available_count(), 0);

            // A 3rd send while all buffers are leased triggers `-ENOBUFS` with `!F_MORE`.
            assert_eq!(send(&tx, b"tri", rustix::net::SendFlags::empty()).expect("send 3"), 3);
            if cqe2.flags.contains(IoringCqeFlags::MORE) {
                let enobufs = ring.wait_cqe();
                assert_eq!(enobufs.res, -libc::ENOBUFS);
                assert!(!enobufs.flags.contains(IoringCqeFlags::MORE));
                assert_eq!(cqe_buffer_id(enobufs.flags), None);
            }

            // Dropping both `StreamBuf`s replenishes the ring so re-arming receives `"tri"`.
            assert_eq!(buf1.as_slice(), b"one");
            assert_eq!(buf2.as_slice(), b"two");
            drop((buf1, buf2));
            assert_eq!(pbuf.available_count(), 2);

            arm_multishot(&ring, 2);
            let cqe3 = ring.wait_cqe();
            assert_eq!(cqe3.user_data.u64_(), 2);
            assert_eq!(cqe3.res, 3);
            let bid3 = cqe_buffer_id(cqe3.flags).expect("bid3");
            // SAFETY: kernel completed writing 3 bytes into `bid3`.
            let buf3 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid3, 3) }.expect("chk3"));
            assert_eq!(buf3.as_slice(), b"tri");
            drop(buf3);

            pbuf.unregister(ring.fd.as_fd()).expect("unregister");
        }

        #[test]
        fn kernel_pbuf_ring_handles_errors_and_leaks_safely_if_unregister_fails() {
            let Some(ring) = TestUring::setup() else {
                return;
            };

            let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 3, 4, 128) {
                Ok(pbuf) => pbuf,
                Err(err)
                    if err.kind() == ErrorKind::InvalidInput
                        || err.kind() == ErrorKind::Unsupported =>
                {
                    return;
                }
                Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
            };
            let dup = KernelPbufRing::register(ring.fd.as_fd(), 3, 4, 128).unwrap_err();
            assert_eq!(dup.kind(), ErrorKind::AlreadyExists);

            // Unregistering against a non-io_uring fd fails and leaves `disarmed == false`.
            let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
            assert!(pbuf.unregister(pipe_r.as_fd()).is_err());
            assert!(!pbuf.is_disarmed());

            // Verify manual `acquire_raw` + `recycle` works cleanly too.
            pbuf.acquire_raw(2).expect("acquire");
            assert!(pbuf.is_leased(2));
            pbuf.recycle(2).expect("recycle");
            assert!(!pbuf.is_leased(2));
            assert_eq!(pbuf.ring_tail(), 5);

            // Dropping while `!disarmed` intentionally keeps memory mapped rather
            // than unmapping pages the kernel still references.
            let probe_ptr = pbuf.test_buf_ptr(0).expect("buf 0");
            drop(pbuf);
            // SAFETY: `KernelPbufRing::drop` kept the backing slab mapped when `!disarmed`.
            assert_eq!(unsafe { probe_ptr.as_ptr().read() }, 0);
        }
    }
}
