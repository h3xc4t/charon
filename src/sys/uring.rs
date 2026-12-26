//! Linux `io_uring` driver.
//!
//! Every `start` enters the kernel once, so the kernel holds its own
//! reference to the target file before `start` returns; a borrowed
//! descriptor may be closed afterwards (pinned by the
//! `target_may_be_closed_once_submitted` engine test).
//!
//! `stage` writes an entry without entering the kernel; the next `flush`,
//! `start`, `cancel` or `poll` hands every staged entry over. Linked chains
//! (`start_chain`) enter at once, but the kernel resolves a linked entry's
//! file only when the entry is issued, after its predecessor finished. Both
//! therefore need targets that outlive the call; the engine admits only
//! `'static` borrows and registered files to them.
//!
//! One rearmed `IORING_OP_POLL_ADD` watches the eventfd directly or the
//! secondary epoll descriptor that watches it. The engine resets the
//! eventfd and drains epoll after collecting the ring. The poll references
//! no user memory.
#![allow(unsafe_code, reason = "io_uring ring mappings and system calls")]

use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

use super::unix::message::{self, ring as udp};

use rustix::event::{PollFd, PollFlags, Timespec, epoll, poll};
use rustix::io::Errno;
use rustix::io_uring::{
    IoringAcceptFlags, IoringAsyncCancelFlags, IoringCqeFlags, IoringEnterFlags,
    IoringFeatureFlags, IoringFsyncFlags, IoringOp, IoringOpFlags, IoringRecvFlags,
    IoringRegisterOp, IoringRsrcFlags, IoringSetupFlags, IoringSqFlags, IoringSqeFlags,
    io_uring_cqe, io_uring_enter, io_uring_enter_arg, io_uring_files_update,
    io_uring_getevents_arg, io_uring_params, io_uring_ptr, io_uring_register,
    io_uring_rsrc_register, io_uring_rsrc_update2, io_uring_setup, io_uring_sqe,
    io_uring_user_data, iovec,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
use rustix::net::addr::{SocketAddrArg as _, SocketAddrStorage};

use super::unix::rights::{self, linux as rights_linux};
use crate::net::{SocketAddress, SocketName, VsockAddress};

use super::pbuf::{self, KernelPbufRing};
use super::{
    Attachment, Driver as DriverTrait, Event, HeldDescriptor, RawBuf, RawPath, Request, Start,
    Target, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::Error;
use crate::num::usize_from;
use crate::op::{MAX_IOV, PollInterest, SyscallOpKind, UnlinkKind};
use crate::slab::Pinning;
use crate::slots::BySlot;

/// The ring's head, tail and flags: shared with the kernel, which reads and
/// writes them with native atomic instructions, so they stay `core`'s
/// atomics whatever backend `portable_atomic` was given (AGENTS.md §11).
#[expect(clippy::disallowed_types, reason = "the kernel is the other party")]
type AtomicU32 = core::sync::atomic::AtomicU32;

/// Offsets of the three ring mappings, from `<linux/io_uring.h>`.
const OFF_SQ_RING: u64 = rustix::io_uring::IORING_OFF_SQ_RING;
const OFF_CQ_RING: u64 = rustix::io_uring::IORING_OFF_CQ_RING;
const OFF_SQES: u64 = rustix::io_uring::IORING_OFF_SQES;

/// Directories or a Unix handle transport named by number. The kernel
/// looks a number up only when it issues the entry, which may be in a
/// worker thread after `submit` returned, so the driver holds a reference
/// of its own until the completion: the engine's for a registered
/// directory, a duplicate for a borrowed one.
type Dirs = [Option<HeldDescriptor>; 2];

/// A signal wait in flight: what its entry reads, and whether it was
/// cancelled.
#[derive(Debug, Clone, Copy)]
struct SignalRead {
    fd: RawFd,
    out: RawBuf,
    canceled: bool,
}

/// A VM-socket connect in flight. The driver holds its descriptor in `dirs`.
#[derive(Debug, Clone, Copy)]
struct VsockConnect {
    address: VsockAddress,
    /// Whether the entry in flight is the poll that follows `EALREADY`.
    polling: bool,
    canceled: bool,
}

/// An entry and the descriptors it owns until completion.
struct Prepared {
    sqe: io_uring_sqe,
    /// Raw SQE opcode byte for Linux 6.15+ opcodes absent from `IoringOp`
    /// (`OP_READV_FIXED`, `OP_WRITEV_FIXED`, `OP_PIPE`), written directly to mmap'd ring
    /// memory without forming an invalid `IoringOp` enum value.
    raw_opcode: Option<u8>,
    extra: Option<[u8; 64]>,
    dirs: Dirs,
    #[cfg(test)]
    fixed_vectored: bool,
}

/// `IORING_OP_READV_FIXED` (Linux 6.15); `rustix::io_uring::IoringOp` omits
/// opcodes above 57 (`Listen`).
const OP_READV_FIXED: u8 = 60;
/// `IORING_OP_WRITEV_FIXED` (Linux 6.15).
const OP_WRITEV_FIXED: u8 = 61;
/// `IORING_OP_PIPE` (Linux 6.16).
const OP_PIPE: u8 = 62;

/// `FUTEX2_SIZE_U32 | FUTEX2_PRIVATE` from Linux `<linux/futex.h>`.
const FUTEX2_U32_PRIVATE: i32 = 0x02 | 0x80;

/// Mixed-width SQE constants from Linux's `include/uapi/linux/io_uring.h`.
const SQE_MIXED: IoringSetupFlags = IoringSetupFlags::from_bits_retain(1 << 19);
const OP_URING_CMD128: u8 = 64;

/// Buffer group identifier used for the driver's single multishot provided
/// buffer ring.
const STREAM_BGID: u16 = 0;

const _: () = assert!(core::mem::offset_of!(io_uring_sqe, opcode) == 0);
const _: () = assert!(size_of::<io_uring_sqe>() == 64);
const _: () = assert!(core::mem::offset_of!(io_uring_sqe, addr3_or_cmd) == 48);

impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Prepared").field("dirs", &self.dirs).finish_non_exhaustive()
    }
}

/// `struct __kernel_timespec`.
#[derive(Debug, Default)]
#[repr(C)]
struct KernelTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// A shared mapping of ring memory, unmapped on drop.
#[derive(Debug)]
struct Mapping {
    base: NonNull<c_void>,
    len: usize,
}

impl Mapping {
    fn new(fd: &OwnedFd, len: usize, offset: u64) -> Result<Self, Errno> {
        // SAFETY: a fresh mapping at a kernel-chosen address aliases nothing.
        let base = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                fd,
                offset,
            )
        }?;
        NonNull::new(base).map(|base| Self { base, len }).ok_or(Errno::NOMEM)
    }

    /// Pointer to a `T` located `offset` bytes into the mapping. Computing
    /// it is safe; dereferencing it relies on the kernel-provided offset
    /// lying inside the mapping.
    fn at<T>(&self, offset: u32) -> *mut T {
        let offset = usize_from(offset);
        debug_assert!(offset.checked_add(size_of::<T>()).is_some_and(|end| end <= self.len));
        self.base.as_ptr().wrapping_byte_add(offset).cast()
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base..base + len` is the mapping created in `new`, and no
        // reference into it outlives the `Ring` that owns this value.
        let unmapped = unsafe { munmap(self.base.as_ptr(), self.len) };
        // Failing to unmap leaks address space, nothing worse.
        unmapped.ok();
    }
}

/// The raw rings. Single-threaded: this value is the only user-space reader
/// and writer of the mapped memory.
#[derive(Debug)]
struct Ring {
    fd: OwnedFd,
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_flags: *const AtomicU32,
    sq_array: *mut u32,
    sq_mask: u32,
    sq_entries: u32,
    cq_entries: u32,
    /// Whether `io_uring_enter` takes a timeout (`IORING_FEAT_EXT_ARG`,
    /// Linux 5.11).
    ext_arg: bool,
    mixed_sqe: bool,
    sqes: *mut io_uring_sqe,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cqes: *const io_uring_cqe,
    cq_mask: u32,
    // Keep the mappings alive for the pointers above.
    _sq_map: Mapping,
    _cq_map: Mapping,
    _sqe_map: Mapping,
}

impl Ring {
    fn new(entries: u32, extra_flags: IoringSetupFlags) -> Result<Self, Errno> {
        let mut params = io_uring_params::default();
        // A completion queue four times the submission queue, so that
        // `capacity` (three entries per operation) does not fall below it,
        // up to the kernel's limit. No `CLAMP`: an oversized ring fails
        // instead of quietly shrinking (the engine rejects one first).
        params.flags = IoringSetupFlags::CQSIZE | extra_flags;
        params.cq_entries = entries.saturating_mul(4).min(MAX_CQ_ENTRIES);
        // SAFETY: `params` is a valid parameter block asking only for the
        // queue sizes, so the call has no effect beyond creating the ring.
        let fd = unsafe { io_uring_setup(entries, &mut params) }?;

        let sq_len = region::<u32>(params.sq_off.array, params.sq_entries)?;
        let cq_len = region::<io_uring_cqe>(params.cq_off.cqes, params.cq_entries)?;
        let entries_len = region::<io_uring_sqe>(0, params.sq_entries)?;

        let sq_map = Mapping::new(&fd, sq_len, OFF_SQ_RING)?;
        let cq_map = Mapping::new(&fd, cq_len, OFF_CQ_RING)?;
        let entries_map = Mapping::new(&fd, entries_len, OFF_SQES)?;

        // SAFETY: a plain `u32` the kernel initialised inside the mapping.
        let sq_mask = unsafe { sq_map.at::<u32>(params.sq_off.ring_mask).read() };
        // SAFETY: as above.
        let cq_mask = unsafe { cq_map.at::<u32>(params.cq_off.ring_mask).read() };

        Ok(Self {
            sq_head: sq_map.at(params.sq_off.head),
            sq_tail: sq_map.at(params.sq_off.tail),
            sq_flags: sq_map.at(params.sq_off.flags),
            sq_array: sq_map.at(params.sq_off.array),
            sq_mask,
            sq_entries: params.sq_entries,
            cq_entries: params.cq_entries,
            ext_arg: params.features.contains(IoringFeatureFlags::EXT_ARG),
            mixed_sqe: params.flags.contains(SQE_MIXED)
                && params.features.contains(IoringFeatureFlags::CQE_SKIP),
            sqes: entries_map.at(0),
            cq_head: cq_map.at(params.cq_off.head),
            cq_tail: cq_map.at(params.cq_off.tail),
            cqes: cq_map.at(params.cq_off.cqes),
            cq_mask,
            fd,
            _sq_map: sq_map,
            _cq_map: cq_map,
            _sqe_map: entries_map,
        })
    }

    /// Asks the kernel which opcodes this ring accepts.
    fn supported_opcodes(&self) -> Result<[bool; 256], Errno> {
        // Own layout instead of rustix's `io_uring_probe`: that one types the
        // opcode as a Rust enum, and a newer kernel reports opcodes the enum
        // has no variant for.
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct ProbeOp {
            op: u8,
            resv: u8,
            flags: u16,
            resv2: u32,
        }
        #[repr(C)]
        struct Probe {
            last_op: u8,
            ops_len: u8,
            resv: u16,
            resv2: [u32; 3],
            ops: [ProbeOp; 256],
        }

        let mut probe = Probe {
            last_op: 0,
            ops_len: 0,
            resv: 0,
            resv2: [0; 3],
            ops: [ProbeOp { op: 0, resv: 0, flags: 0, resv2: 0 }; 256],
        };
        // SAFETY: `probe` matches `struct io_uring_probe` followed by 256
        // `io_uring_probe_op`s, is zeroed as the kernel requires, and
        // outlives the call.
        unsafe {
            io_uring_register(
                &self.fd,
                IoringRegisterOp::RegisterProbe,
                (&raw mut probe).cast(),
                256,
            )
        }?;

        let mut supported = [false; 256];
        let reported = probe.ops.get(..usize::from(probe.ops_len)).unwrap_or(&[]);
        for op in reported {
            if let Some(entry) = supported.get_mut(usize::from(op.op)) {
                *entry = op.flags & IoringOpFlags::SUPPORTED.bits() != 0;
            }
        }
        Ok(supported)
    }

    /// Registers an empty fixed-file table with `count` entries
    /// (`IORING_REGISTER_FILES2` with `IORING_RSRC_REGISTER_SPARSE`).
    fn register_sparse_files(&self, count: u32) -> Result<(), Errno> {
        let mut table = io_uring_rsrc_register::default();
        table.nr = count;
        table.flags = IoringRsrcFlags::REGISTER_SPARSE;
        let size = u32::try_from(size_of::<io_uring_rsrc_register>()).map_err(|_| Errno::INVAL)?;
        // SAFETY: `table` is a valid `struct io_uring_rsrc_register` that
        // outlives the call; a sparse table has no data or tag arrays to
        // read.
        unsafe {
            io_uring_register(
                &self.fd,
                IoringRegisterOp::RegisterFiles2,
                (&raw const table).cast(),
                size,
            )
        }?;
        Ok(())
    }

    /// Registers an empty buffer table with `count` entries
    /// (`IORING_REGISTER_BUFFERS2` with `IORING_RSRC_REGISTER_SPARSE`).
    fn register_sparse_buffers(&self, count: u32) -> Result<(), Errno> {
        let mut table = io_uring_rsrc_register::default();
        table.nr = count;
        table.flags = IoringRsrcFlags::REGISTER_SPARSE;
        let size = u32::try_from(size_of::<io_uring_rsrc_register>()).map_err(|_| Errno::INVAL)?;
        // SAFETY: as in `register_sparse_files`.
        unsafe {
            io_uring_register(
                &self.fd,
                IoringRegisterOp::RegisterBuffers2,
                (&raw const table).cast(),
                size,
            )
        }?;
        Ok(())
    }

    /// Pins `len` bytes at `base` as buffer `index`
    /// (`IORING_REGISTER_BUFFERS_UPDATE`, which takes the struct's size as
    /// its argument count and the number of buffers in `nr`).
    fn update_buffer(&self, index: u16, base: NonNull<u8>, len: usize) -> Result<(), Errno> {
        let buffers = [iovec { iov_base: base.as_ptr().cast(), iov_len: len }];
        let mut update = io_uring_rsrc_update2::default();
        update.offset = u32::from(index);
        update.data = io_uring_ptr::new(buffers.as_ptr().cast_mut().cast());
        update.nr = 1;
        let size = u32::try_from(size_of::<io_uring_rsrc_update2>()).map_err(|_| Errno::INVAL)?;
        // SAFETY: `update` points at one `iovec` in `buffers`; both outlive
        // the call. The kernel pins the pages the iovec names and touches
        // them only for fixed operations this driver issues into them.
        let updated = unsafe {
            io_uring_register(
                &self.fd,
                IoringRegisterOp::RegisterBuffersUpdate,
                (&raw const update).cast(),
                size,
            )
        }?;
        if updated == 1 { Ok(()) } else { Err(Errno::IO) }
    }

    /// Puts `fd` at `index` of the fixed-file table; -1 empties the entry.
    /// The kernel takes its own reference to the file, and operations
    /// already using the old entry keep theirs until they complete.
    fn update_file(&self, index: i32, fd: RawFd) -> Result<(), Errno> {
        let fds = [fd];
        let mut update = io_uring_files_update::default();
        update.offset = u32::try_from(index).map_err(|_| Errno::INVAL)?;
        update.fds = io_uring_ptr::new(fds.as_ptr().cast_mut().cast());
        // SAFETY: `update` points at one descriptor number in `fds`; both
        // outlive the call, and the kernel only reads them.
        let updated = unsafe {
            io_uring_register(
                &self.fd,
                IoringRegisterOp::RegisterFilesUpdate,
                (&raw const update).cast(),
                1,
            )
        }?;
        if updated == 1 { Ok(()) } else { Err(Errno::IO) }
    }

    const fn sq_head(&self) -> &AtomicU32 {
        // SAFETY: a live, aligned `u32` in the SQ mapping, which lives as
        // long as `self`; the kernel only accesses it atomically.
        unsafe { &*self.sq_head }
    }

    const fn sq_tail(&self) -> &AtomicU32 {
        // SAFETY: as in `sq_head`.
        unsafe { &*self.sq_tail }
    }

    const fn sq_flags(&self) -> &AtomicU32 {
        // SAFETY: as in `sq_head`.
        unsafe { &*self.sq_flags }
    }

    const fn cq_head(&self) -> &AtomicU32 {
        // SAFETY: as in `sq_head`, for the CQ mapping.
        unsafe { &*self.cq_head }
    }

    const fn cq_tail(&self) -> &AtomicU32 {
        // SAFETY: as in `cq_head`.
        unsafe { &*self.cq_tail }
    }

    fn is_cq_empty(&self) -> bool {
        // Acquire pairs with the kernel's release of new completions.
        self.cq_head().load(Ordering::Relaxed) == self.cq_tail().load(Ordering::Acquire)
    }

    fn enter(&self, to_submit: u32, min_complete: u32) -> Result<u32, Errno> {
        let flags = if min_complete > 0 || self.cq_overflowed() {
            IoringEnterFlags::GETEVENTS
        } else {
            IoringEnterFlags::empty()
        };
        loop {
            // SAFETY: the ring fd is valid, and every queued SQE points at
            // memory that its caller keeps alive (see `Engine::submit`).
            match unsafe { io_uring_enter(&self.fd, to_submit, min_complete, flags) } {
                Err(Errno::INTR) => {}
                other => return other,
            }
        }
    }

    /// Waits for one completion, `timeout` at the longest. Needs `ext_arg`.
    fn enter_for(&self, to_submit: u32, timeout: Duration) -> Result<(), Errno> {
        let timespec = KernelTimespec {
            tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(timeout.subsec_nanos()),
        };
        let arg = io_uring_getevents_arg {
            ts: io_uring_ptr::new(ptr::from_ref(&timespec).cast_mut().cast()),
            ..io_uring_getevents_arg::default()
        };
        let flags = IoringEnterFlags::GETEVENTS | IoringEnterFlags::EXT_ARG;
        // SAFETY: the ring fd is valid, every queued SQE points at memory
        // its caller keeps alive (see `Engine::submit`), and the kernel
        // reads `arg` and `timespec` only during the call; no signal mask.
        match unsafe { io_uring_enter_arg(&self.fd, to_submit, 1, flags, Some(&arg)) } {
            // Timed out or interrupted: the caller checks its deadline.
            Ok(_) | Err(Errno::TIME | Errno::INTR) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn cq_overflowed(&self) -> bool {
        let flags = self.sq_flags().load(Ordering::Relaxed);
        flags & IoringSqFlags::CQ_OVERFLOW.bits() != 0
    }

    /// Entries written to the ring that the kernel has not consumed yet.
    fn pending(&self) -> u32 {
        // Acquire pairs with the kernel's release when it consumes entries.
        self.sq_tail().load(Ordering::Relaxed).wrapping_sub(self.sq_head().load(Ordering::Acquire))
    }

    /// Room for `count` more entries, handing staged ones to the kernel
    /// first if that makes room.
    fn make_room(&self, count: u32) -> bool {
        let free = |ring: &Self| ring.sq_entries.saturating_sub(ring.pending());
        if free(self) < count && self.pending() > 0 {
            // A failure leaves the entries staged; the check below decides.
            self.enter(self.pending(), 0).ok();
        }
        free(self) >= count
    }

    /// Writes `sqe` into the ring without entering the kernel. The next
    /// entry ([`submit_pending`](Self::submit_pending), `push`, or a poll)
    /// hands it over.
    ///
    /// Like `stage`, overwriting byte 0 (`opcode`) in the shared ring slot
    /// when `raw_opcode` is `Some` so newer kernel opcodes never inhabit
    /// `IoringOp` in Rust.
    ///
    /// # Safety
    ///
    /// Memory the SQE points at must stay valid until the operation's CQE
    /// has been popped.
    unsafe fn stage_raw(
        &mut self,
        sqe: io_uring_sqe,
        raw_opcode: Option<u8>,
        extra: Option<[u8; 64]>,
    ) -> Result<(u32, u32), Errno> {
        let start = self.sq_tail().load(Ordering::Relaxed);
        let width: u32 = if extra.is_some() { 2 } else { 1 };
        let pad = width == 2 && start & self.sq_mask == self.sq_mask;
        self.make_room(width.saturating_add(u32::from(pad))).ok_or(Errno::BUSY)?;
        if pad {
            let nop = io_uring_sqe {
                opcode: IoringOp::Nop,
                flags: IoringSqeFlags::CQE_SKIP_SUCCESS,
                // A failed NOP can still produce a CQE.
                user_data: io_uring_user_data::from_u64(
                    CompletionCookie::internal(PADDING).raw_value(),
                ),
                ..io_uring_sqe::default()
            };
            // SAFETY: the reserved slot is free, and the NOP holds no pointers.
            unsafe { self.write_entry(start, nop, None) };
        }
        let command = start.wrapping_add(u32::from(pad));
        // SAFETY: the command slots are reserved and the caller keeps SQE pointers live.
        unsafe { self.write_entry(command, sqe, raw_opcode) };
        if let Some(extra) = extra {
            let index = command.wrapping_add(1) & self.sq_mask;
            let slot = usize_from(index);
            let entry = self.sqes.wrapping_add(slot).cast::<[u8; 64]>();
            // SAFETY: the second contiguous slot is reserved and the tail has not published it.
            unsafe { entry.write(extra) };
            // SAFETY: the matching SQ array position is in range and still unpublished.
            unsafe { self.sq_array.wrapping_add(slot).write(index) };
        }
        // Release publishes the whole command and any padding to the kernel.
        self.sq_tail().store(command.wrapping_add(width), Ordering::Release);
        Ok((command, width))
    }

    /// Writes an unpublished SQE into a reserved submission slot.
    ///
    /// # Safety
    ///
    /// The slot must be free, and any pointers must meet the contract of
    /// [`Self::stage_raw`].
    const unsafe fn write_entry(&self, position: u32, sqe: io_uring_sqe, raw_opcode: Option<u8>) {
        let index = position & self.sq_mask;
        let slot = usize_from(index);
        let entry = self.sqes.wrapping_add(slot);
        // SAFETY: the masked index is in range and the caller reserved this slot.
        unsafe { entry.write(sqe) };
        if let Some(opcode) = raw_opcode {
            // SAFETY: the opcode lives at byte zero, which Rust will not read as an enum.
            unsafe { entry.cast::<u8>().write(opcode) };
        }
        // SAFETY: the matching index array entry is still unpublished.
        unsafe { self.sq_array.wrapping_add(slot).write(index) };
    }

    /// Hands every staged entry to the kernel.
    ///
    /// `Ok` means nothing is staged any more: `Engine::unregister` relies
    /// on it before closing a descriptor a staged entry names. If the
    /// kernel consumes only part of the entries (it ran short of memory),
    /// the rest stay staged and this reports `EBUSY`.
    fn submit_pending(&self) -> Result<(), Errno> {
        let pending = self.pending();
        if pending > 0 {
            self.enter(pending, 0)?;
        }
        match self.pending() {
            0 => Ok(()),
            _ => Err(Errno::BUSY),
        }
    }

    /// Takes back the entries from `start` on, which the kernel has not
    /// consumed.
    fn unstage(&self, start: u32) {
        self.sq_tail().store(start, Ordering::Release);
    }

    /// Whether the kernel has consumed the entry at `start`.
    fn consumed(&self, start: u32, staged: u32) -> bool {
        let past = self.sq_head().load(Ordering::Acquire).wrapping_sub(start);
        (1..=staged).contains(&past)
    }

    /// Queues `sqe` and hands it, with everything staged before it, to the
    /// kernel before returning.
    ///
    /// On `Err` the kernel has not consumed the entry and holds none of the
    /// pointers in it.
    ///
    /// # Safety
    ///
    /// Memory the SQE points at must stay valid until the operation's CQE
    /// has been popped (or, on `Err`, until this call returns).
    unsafe fn push(&mut self, sqe: io_uring_sqe) -> Result<(), Errno> {
        // SAFETY: forwarded from the caller; no raw opcode override.
        unsafe { self.push_raw(sqe, None, None) }
    }

    /// Like `push`, supporting a raw byte `opcode` override.
    ///
    /// # Safety
    ///
    /// Same as `push`.
    unsafe fn push_raw(
        &mut self,
        sqe: io_uring_sqe,
        raw_opcode: Option<u8>,
        extra: Option<[u8; 64]>,
    ) -> Result<(), Errno> {
        let start = self.sq_tail().load(Ordering::Relaxed);
        // SAFETY: forwarded from the caller.
        let (command, width) = unsafe { self.stage_raw(sqe, raw_opcode, extra) }?;
        let entered = self.enter(self.pending(), 0);
        if !self.consumed(command, width) {
            // The kernel may have consumed just the padding. Withdraw only
            // the suffix it did not see, so the caller can reclaim its pointers.
            let rollback =
                if command != start && self.consumed(start, 1) { command } else { start };
            self.unstage(rollback);
            return Err(entered.err().unwrap_or(Errno::AGAIN));
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<(u64, i32, IoringCqeFlags)> {
        let at = self.cq_head().load(Ordering::Relaxed);
        // Acquire pairs with the kernel's release of the entry.
        if at == self.cq_tail().load(Ordering::Acquire) {
            return None;
        }
        let entry = self.cqes.wrapping_add(usize_from(at & self.cq_mask));
        // SAFETY: the kernel published this entry by advancing the tail and
        // will not rewrite it until the head moves past it.
        let cqe = unsafe { entry.read() };
        // Release hands the entry back to the kernel.
        self.cq_head().store(at.wrapping_add(1), Ordering::Release);
        Some((cqe.user_data.u64_(), cqe.res, cqe.flags))
    }
}

/// Tags of the driver's own operations.
const CANCEL: u8 = 0;
const WAKE: u8 = 1;
const PADDING: u8 = 2;
const INOTIFY: u8 = 3;

/// Most buffers the kernel lets one ring register (`IORING_MAX_REG_BUFFERS`).
const MAX_BUFFERS: u32 = 1 << 14;

/// Most bytes the kernel pins as one buffer.
const MAX_BUFFER_BYTES: usize = 1 << 30;

/// The first of `ranges` that holds all of `[start, start + len)`; none if
/// the transfer wraps the address space.
fn first_holding(ranges: &[(usize, usize)], start: usize, len: u32) -> Option<usize> {
    let end = start.checked_add(usize_from(len))?;
    ranges.iter().position(|&(low, high)| low <= start && end <= high)
}

/// Whether any byte of `[start, start + len)` lies in one of `ranges`.
fn overlaps_any(ranges: &[(usize, usize)], start: usize, len: u32) -> bool {
    let end = start.saturating_add(usize_from(len));
    ranges.iter().any(|&(low, high)| start < high && low < end)
}

/// Slabs pinned in the ring's buffer table.
#[derive(Debug)]
struct FixedBuffers {
    /// Entries in the table.
    size: u32,
    /// `[start, end)` of each pinned slab; the position is the index.
    ranges: Vec<(usize, usize)>,
}

impl FixedBuffers {
    /// The buffer that holds all of `[start, start + len)`, if any.
    fn containing(&self, start: usize, len: u32) -> Option<u16> {
        u16::try_from(first_holding(&self.ranges, start, len)?).ok()
    }

    /// Whether any byte of `[start, start + len)` is pinned.
    fn overlaps(&self, start: usize, len: u32) -> bool {
        overlaps_any(&self.ranges, start, len)
    }
}

/// `POLLIN`.
const POLLIN: u32 = 0x1;

/// `POLLOUT`.
const POLLOUT: u32 = 0x4;

/// A member of a linked chain in flight.
#[derive(Debug, Clone, Copy)]
struct Link {
    next: Option<CompletionCookie>,
    /// The one before it has not ended, so the kernel does not find this one to cancel it.
    waits: bool,
    canceled: bool,
}

/// The io_uring driver.
#[derive(Debug)]
pub(crate) struct Driver<'env> {
    ring: Ring,
    opcodes: [bool; 256],
    eventfd: BorrowedFd<'env>,
    wake_epoll: Option<OwnedFd>,
    /// Whether the eventfd poll is pending in the kernel.
    wake_armed: bool,
    inotify: Option<super::inotify::Inotify>,
    inotify_armed: bool,
    capacity: usize,
    ready: VecDeque<Event>,
    /// One timeout per engine slot. The kernel reads it while preparing
    /// the entry, which for a staged entry happens at a later kernel entry,
    /// so it cannot live on the stack. Only shared references are taken;
    /// the kernel writes nothing back.
    timespecs: Box<[UnsafeCell<KernelTimespec>]>,
    /// One `open_how` per engine slot for `IORING_OP_OPENAT2`.
    open_hows: Box<[UnsafeCell<super::unix::OpenHow>]>,
    /// One `siginfo_t` per slot for `IORING_OP_WAITID`.
    siginfos: Box<[UnsafeCell<libc::siginfo_t>]>,
    /// One descriptor pair per slot, which `IORING_OP_PIPE` fills.
    pipe_fds: Box<[UnsafeCell<[RawFd; 2]>]>,
    /// Where the pair of each `Pipe` in flight goes once it is owned.
    pipes: BySlot<super::RawPipeOut>,
    /// Heap-pinned futex words held alive across in-flight `FutexWait` / `FutexWake`.
    futexes: BySlot<alloc::sync::Arc<crate::process_ops::KernelAtomicU32>>,
    /// One native address per slot. Connect and sends read it. Message
    /// receives write it and leave it live through the terminal CQE.
    addresses: Box<[UnsafeCell<MaybeUninit<SocketAddrStorage>>]>,
    /// One `iovec` array per engine slot for vectored I/O, kept alive for the
    /// lifetime of staged/linked/in-flight SQEs.
    iovecs: Box<[UnsafeCell<[iovec; MAX_IOV]>]>,
    /// Stable message headers and metadata indexed by engine slot.
    messages: Box<[udp::Slot]>,
    /// Marker, ancillary storage and header for each slot.
    rights: Box<[rights_linux::Slot]>,
    /// Per-slot kTLS `msghdr`, `iovec` and control record buffers.
    tls_slots: Box<[super::unix::tls::ring::Slot]>,
    /// In-flight kTLS receive slots whose `TLS_GET_RECORD_TYPE` cmsg must be
    /// decoded on completion.
    tls_rx: BySlot<()>,
    /// Descriptors held for in-flight path and message operations.
    dirs: BySlot<Dirs>,
    /// Zero-copy sends whose result has arrived but whose release
    /// notification has not: the kernel may still read the buffer.
    sent: BySlot<i32>,
    /// Entries in `sent`.
    unreleased: u32,
    /// Signal waits in flight, to submit again when the kernel gives up
    /// on one (`terminal`).
    waits: BySlot<SignalRead>,
    /// The members of linked chains in flight (`Link`).
    links: BySlot<Link>,
    /// VM-socket connects in flight (`vsock_connected`).
    connects: BySlot<VsockConnect>,
    /// Entries in the sparse fixed-file table, or `None` if the kernel has
    /// none (before Linux 5.19, or refused): registered files then go by
    /// descriptor number.
    fixed_files: Option<u32>,
    /// Pinned memory ranges `[start, end)` by buffer index, if the kernel
    /// has a sparse buffer table and the fixed opcodes; `None` otherwise.
    fixed_buffers: Option<FixedBuffers>,
    /// Provided buffer ring for `IORING_OP_RECV` multishot streams, if enabled
    /// and supported by the kernel.
    pbuf_ring: Option<KernelPbufRing>,
    /// Fixed reads and writes issued, to show the lowering happens.
    #[cfg(test)]
    pub(crate) fixed_transfers: core::cell::Cell<u32>,
    /// Fixed vectored reads and writes (`READV_FIXED` / `WRITEV_FIXED`)
    /// issued, to show the lowering happens only when eligible.
    #[cfg(test)]
    pub(crate) fixed_vectored_transfers: core::cell::Cell<u32>,
    /// Zero-copy send results held back for their release notification.
    #[cfg(test)]
    pub(crate) held_back: u32,
    #[cfg(test)]
    pub(crate) declined: coverage::KindSet,
    /// Signal waits submitted again after `EAGAIN`.
    #[cfg(test)]
    pub(crate) retried: u32,
    /// Multi-entry `IOSQE_IO_LINK` chains accepted by `start_chain`.
    #[cfg(test)]
    pub(crate) linked_chains: u64,
}

impl<'env> Driver<'env> {
    /// Sets up a ring with `entries` submission entries, probes its
    /// opcodes, and reserves a fixed-file table for `files` registered
    /// descriptors (as many as the engine's file table holds).
    pub(crate) fn new(
        entries: u32,
        files: u32,
        buffers: u32,
        stream_buffers: u16,
        stream_buffer_size: usize,
        eventfd: BorrowedFd<'env>,
    ) -> Result<Self, Error> {
        let entries = entries.max(4);
        let ring = if cfg!(charon_hazmat) {
            Ring::new(entries, SQE_MIXED)
                .or_else(|_| Ring::new(entries, IoringSetupFlags::empty()))?
        } else {
            Ring::new(entries, IoringSetupFlags::empty())?
        };
        let opcodes = ring.supported_opcodes()?;
        let files = files.max(1);
        // Without a table the descriptor itself serves, so a refusal only
        // costs the per-operation file lookup; it is not an error.
        let fixed_files = ring.register_sparse_files(files).ok().map(|()| files);

        let capacity = capacity_for(ring.cq_entries);
        let mut driver = Self {
            ring,
            opcodes,
            eventfd,
            wake_epoll: None,
            wake_armed: false,
            inotify: None,
            inotify_armed: false,
            capacity: usize_from(capacity),
            ready: crate::fallible::deque(usize_from(capacity))?,
            timespecs: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                UnsafeCell::default()
            })?,
            open_hows: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                UnsafeCell::default()
            })?,
            siginfos: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
                UnsafeCell::new(unsafe { core::mem::zeroed() })
            })?,
            pipe_fds: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                UnsafeCell::new([-1; 2])
            })?,
            pipes: BySlot::new(usize_from(capacity))?,
            futexes: BySlot::new(usize_from(capacity))?,
            addresses: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                UnsafeCell::new(MaybeUninit::uninit())
            })?,
            iovecs: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                UnsafeCell::new(
                    [const { iovec { iov_base: ptr::null_mut(), iov_len: 0 } }; MAX_IOV],
                )
            })?,
            messages: crate::fallible::boxed_slice(usize_from(capacity), |_| udp::Slot::new())?,
            rights: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                rights_linux::Slot::new()
            })?,
            tls_slots: crate::fallible::boxed_slice(usize_from(capacity), |_| {
                super::unix::tls::ring::Slot::new()
            })?,
            tls_rx: BySlot::new(usize_from(capacity))?,
            dirs: BySlot::new(usize_from(capacity))?,
            sent: BySlot::new(usize_from(capacity))?,
            unreleased: 0,
            waits: BySlot::new(usize_from(capacity))?,
            links: BySlot::new(usize_from(capacity))?,
            connects: BySlot::new(usize_from(capacity))?,
            fixed_files,
            fixed_buffers: None,
            pbuf_ring: None,
            #[cfg(test)]
            fixed_transfers: core::cell::Cell::new(0),
            #[cfg(test)]
            fixed_vectored_transfers: core::cell::Cell::new(0),
            #[cfg(test)]
            held_back: 0,
            #[cfg(test)]
            declined: coverage::KindSet::EMPTY,
            #[cfg(test)]
            retried: 0,
            #[cfg(test)]
            linked_chains: 0,
        };
        if !driver.opcode_supported(IoringOp::PollAdd)
            || !driver.opcode_supported(IoringOp::AsyncCancel)
        {
            return Err(Errno::NOSYS.into());
        }
        // Like files: without a buffer table, slabs stay unpinned ordinary
        // memory, which is not an error.
        let buffers = buffers.min(MAX_BUFFERS);
        if buffers > 0
            && driver.opcode_supported(IoringOp::ReadFixed)
            && driver.opcode_supported(IoringOp::WriteFixed)
            && driver.ring.register_sparse_buffers(buffers).is_ok()
        {
            driver.fixed_buffers = Some(FixedBuffers {
                size: buffers,
                ranges: crate::fallible::vec(usize_from(buffers))?,
            });
        }
        if stream_buffers > 0 && driver.opcode_supported(IoringOp::Recv) {
            driver.pbuf_ring = KernelPbufRing::register(
                driver.ring.fd.as_fd(),
                STREAM_BGID,
                stream_buffers,
                stream_buffer_size,
            )
            .ok();
        }
        Ok(driver)
    }

    pub(crate) const fn cq_entries(&self) -> u32 {
        self.ring.cq_entries
    }

    pub(crate) const fn pbuf_bgid(&self) -> Option<u16> {
        if self.pbuf_ring.is_some() { Some(STREAM_BGID) } else { None }
    }

    pub(crate) const fn pbuf_ring(&self) -> Option<&KernelPbufRing> {
        self.pbuf_ring.as_ref()
    }

    /// Operations that may be in flight at once (see [`capacity_for`]).
    pub(crate) const fn capacity(&self) -> u32 {
        capacity_for(self.ring.cq_entries)
    }

    /// Maximum entries a single linked chain may submit at once (`sq_entries`).
    pub(crate) const fn max_chain_len(&self) -> usize {
        usize_from(self.ring.sq_entries)
    }

    pub(crate) const fn eventfd(&self) -> BorrowedFd<'env> {
        self.eventfd
    }

    pub(crate) fn watch_epoll(&mut self, fd: OwnedFd) {
        debug_assert!(!self.wake_armed);
        self.wake_epoll = Some(fd);
    }

    pub(crate) fn arm_wake(&mut self) {
        if self.wake_armed {
            return;
        }
        let mut sqe = io_uring_sqe {
            opcode: IoringOp::PollAdd,
            fd: self.wake_epoll.as_ref().map_or(self.eventfd, OwnedFd::as_fd).as_raw_fd(),
            ..Default::default()
        };
        sqe.op_flags.poll32_events = POLLIN;
        sqe.user_data = io_uring_user_data::from_u64(CompletionCookie::internal(WAKE).raw_value());
        // SAFETY: the SQE contains no pointers.
        self.wake_armed = unsafe { self.ring.push(sqe) }.is_ok();
    }

    fn arm_inotify(&mut self) {
        if self.inotify_armed {
            return;
        }
        let Some(ref inotify) = self.inotify else {
            return;
        };
        if inotify.is_empty() {
            return;
        }
        let mut sqe = io_uring_sqe {
            opcode: IoringOp::PollAdd,
            fd: inotify.fd().as_raw_fd(),
            ..Default::default()
        };
        sqe.op_flags.poll32_events = POLLIN;
        sqe.user_data =
            io_uring_user_data::from_u64(CompletionCookie::internal(INOTIFY).raw_value());
        // SAFETY: the SQE contains no pointers.
        self.inotify_armed = unsafe { self.ring.push(sqe) }.is_ok();
    }

    /// Empties the eventfd so the next poll waits for a new wakeup.
    fn drain_wake(&self) {
        let mut count = [0_u8; 8];
        while rustix::io::read(self.eventfd, &mut count).is_ok() {}
    }

    #[expect(
        clippy::as_conversions,
        reason = "rustix's `IoringOp` is a fieldless `repr(u8)` enum with no conversion"
    )]
    fn opcode_supported(&self, op: IoringOp) -> bool {
        self.opcodes.get(usize::from(op as u8)).copied().unwrap_or(false)
    }

    /// Whether an 80-byte command can be submitted without widening short commands.
    pub(crate) fn wide_commands(&self) -> bool {
        self.ring.mixed_sqe
            && self.opcodes.get(usize::from(OP_URING_CMD128)).copied().unwrap_or(false)
    }

    /// Builds the entry for `request`, or says why there is none.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request kind: the exhaustive match is the dispatch table (AGENTS.md §7)"
    )]
    fn prepare(&self, cookie: CompletionCookie, request: &Request<'_>) -> Result<Prepared, Start> {
        #[cfg(test)]
        (!self.declined.contains(request.kind())).ok_or(Start::Declined)?;
        self.supports(request.kind()).ok_or(Start::Declined)?;
        let mut sqe = io_uring_sqe::default();
        let mut dirs: Dirs = [None, None];
        let mut raw_opcode = None;
        let mut extra = None;
        #[cfg(test)]
        let mut fixed_vectored = false;
        match *request {
            Request::Read { target, buf, offset } => {
                sqe.opcode = self.lower(&mut sqe, buf, IoringOp::Read, IoringOp::ReadFixed);
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::Write { target, buf, offset } => {
                sqe.opcode = self.lower(&mut sqe, buf, IoringOp::Write, IoringOp::WriteFixed);
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::ReadDirect { target, buf, offset } => {
                sqe.opcode = self.lower(&mut sqe, buf, IoringOp::Read, IoringOp::ReadFixed);
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, Some(offset));
            }
            Request::WriteDirect { target, buf, offset } => {
                sqe.opcode = self.lower(&mut sqe, buf, IoringOp::Write, IoringOp::WriteFixed);
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, Some(offset));
            }
            Request::Readv { target, ref bufs, offset } => {
                let (raw, is_fixed) =
                    self.prepare_vectored(&mut sqe, cookie, target, bufs, offset, true)?;
                raw_opcode = raw;
                #[cfg(test)]
                {
                    fixed_vectored = is_fixed;
                }
                #[cfg(not(test))]
                let _ = is_fixed;
            }
            Request::Writev { target, ref bufs, offset } => {
                let (raw, is_fixed) =
                    self.prepare_vectored(&mut sqe, cookie, target, bufs, offset, false)?;
                raw_opcode = raw;
                #[cfg(test)]
                {
                    fixed_vectored = is_fixed;
                }
                #[cfg(not(test))]
                let _ = is_fixed;
            }
            Request::ReadvDirect { target, ref bufs, offset } => {
                let (raw, is_fixed) =
                    self.prepare_vectored(&mut sqe, cookie, target, bufs, Some(offset), true)?;
                raw_opcode = raw;
                #[cfg(test)]
                {
                    fixed_vectored = is_fixed;
                }
                #[cfg(not(test))]
                let _ = is_fixed;
            }
            Request::WritevDirect { target, ref bufs, offset } => {
                let (raw, is_fixed) =
                    self.prepare_vectored(&mut sqe, cookie, target, bufs, Some(offset), false)?;
                raw_opcode = raw;
                #[cfg(test)]
                {
                    fixed_vectored = is_fixed;
                }
                #[cfg(not(test))]
                let _ = is_fixed;
            }
            Request::Recv { target, buf } => {
                sqe.opcode = IoringOp::Recv;
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, Some(0));
            }
            Request::Send { target, buf } | Request::SendZeroCopy { target, buf } => {
                // A zero-copy send's result is held back in `poll` until
                // the kernel's release notification.
                let zero_copy = matches!(request, Request::SendZeroCopy { .. });
                sqe.opcode = if zero_copy { IoringOp::SendZc } else { IoringOp::Send };
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, Some(0));
                // A vanished peer is an `EPIPE` result, never a signal.
                sqe.op_flags.send_flags = rustix::net::SendFlags::NOSIGNAL;
            }
            Request::SendMsg { target, ref message } => {
                dirs = [
                    Some(self.prepare_message(
                        &mut sqe,
                        cookie,
                        target,
                        udp::Message::Send(message),
                    )?),
                    None,
                ];
            }
            Request::SendMsgZeroCopy { target, ref message } => {
                dirs = [
                    Some(self.prepare_message(
                        &mut sqe,
                        cookie,
                        target,
                        udp::Message::SendZeroCopy(message),
                    )?),
                    None,
                ];
            }
            Request::RecvMsg { target, ref message } => {
                dirs = [
                    Some(self.prepare_message(
                        &mut sqe,
                        cookie,
                        target,
                        udp::Message::Receive(message),
                    )?),
                    None,
                ];
            }
            Request::TlsSend { target, buf, content_type } => {
                dirs = [
                    Some(self.prepare_tls_send(&mut sqe, cookie, target, buf, content_type)?),
                    None,
                ];
            }
            Request::TlsRecv { target, buf } => {
                dirs = [Some(self.prepare_tls_recv(&mut sqe, cookie, target, buf)?), None];
            }
            Request::SendHandles { target, ref rights } => {
                dirs = [
                    Some(self.prepare_rights(
                        &mut sqe,
                        cookie,
                        target,
                        rights_linux::Operation::Send(rights),
                    )?),
                    None,
                ];
            }
            Request::RecvHandles { target, buf } => {
                dirs = [
                    Some(self.prepare_rights(
                        &mut sqe,
                        cookie,
                        target,
                        rights_linux::Operation::Receive(buf),
                    )?),
                    None,
                ];
            }
            // `Inline` creates a socket with a setup, before anything sees it.
            Request::Socket { setup: Some(_), .. } => return Err(Start::Declined),
            Request::Socket { domain, kind, setup: None } => {
                let (family, kind, proto) = match super::unix::socket_parts(domain, kind) {
                    Ok(parts) => parts,
                    Err(error) => return Err(Start::Rejected(error)),
                };
                sqe.opcode = IoringOp::Socket;
                sqe.fd = i32::from(family.as_raw());
                // The type carries the creation flags, as for `socket(2)`.
                sqe.off_or_addr2.off =
                    u64::from(kind.as_raw() | super::unix::socket_flags().bits());
                sqe.len.len = proto;
            }
            Request::Accept { target } => {
                sqe.opcode = IoringOp::Accept;
                set_target(&mut sqe, target);
                // No peer address is asked for (`addr` and `addr2` stay 0).
                sqe.op_flags.accept_flags = super::unix::socket_flags();
            }
            Request::AcceptMultishot { target } => {
                sqe.opcode = IoringOp::Accept;
                set_target(&mut sqe, target);
                sqe.ioprio.accept_flags = IoringAcceptFlags::MULTISHOT;
                sqe.op_flags.accept_flags = super::unix::socket_flags();
            }
            Request::RecvMultishot { target, bgid } => {
                sqe.opcode = IoringOp::Recv;
                set_target(&mut sqe, target);
                sqe.flags |= IoringSqeFlags::BUFFER_SELECT;
                sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
                sqe.buf.buf_group = bgid;
            }
            Request::ReadMultishot { target, bgid } => {
                sqe.opcode = IoringOp::ReadMultishot;
                set_target(&mut sqe, target);
                sqe.flags |= IoringSqeFlags::BUFFER_SELECT;
                sqe.buf.buf_group = bgid;
            }
            Request::Connect { target, address } => {
                if matches!(address, SocketAddress::Vsock(_)) {
                    // `vsock_connected` may need the socket again.
                    dirs[0] = Some(target.persist().map_err(Start::Rejected)?);
                }
                let (name, len) = self.write_address(cookie, address)?;
                sqe.opcode = IoringOp::Connect;
                set_target(&mut sqe, target);
                sqe.addr_or_splice_off_in.addr = name;
                sqe.off_or_addr2.off = u64::from(len);
            }
            // The driver takes what `Inline` would, which cannot wait, so
            // entering the kernel does not block on it either.
            Request::Bind { target, address } => {
                super::unix::bounded_socket_call(request, target).ok_or(Start::Declined)?;
                let (name, len) = self.write_address(cookie, address)?;
                sqe.opcode = IoringOp::Bind;
                set_target(&mut sqe, target);
                sqe.addr_or_splice_off_in.addr = name;
                sqe.off_or_addr2.off = u64::from(len);
            }
            Request::Listen { target, backlog } => {
                super::unix::bounded_socket_call(request, target).ok_or(Start::Declined)?;
                sqe.opcode = IoringOp::Listen;
                set_target(&mut sqe, target);
                // The kernel reads an `int`, and lowers it to its limit.
                sqe.len.len = backlog.min(i32::MAX.cast_unsigned());
            }
            Request::Pipe { setup, .. } => {
                let Some(cell) = self.pipe_fds.get(usize_from(cookie.slot().value())) else {
                    return Err(Start::Rejected(Errno::BUSY.into()));
                };
                // The kernel refuses an entry that names a descriptor.
                sqe.fd = 0;
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(cell.get().cast());
                // `pipe_flags`, which rustix's union does not name.
                sqe.op_flags.open_flags = if setup.inherit {
                    rustix::fs::OFlags::empty()
                } else {
                    rustix::fs::OFlags::CLOEXEC
                };
                raw_opcode = Some(OP_PIPE);
            }
            Request::Shutdown { target, how } => {
                sqe.opcode = IoringOp::Shutdown;
                set_target(&mut sqe, target);
                // `SHUT_RD`, `SHUT_WR`, `SHUT_RDWR` (include/linux/net.h).
                sqe.len.len = match how {
                    std::net::Shutdown::Read => 0,
                    std::net::Shutdown::Write => 1,
                    std::net::Shutdown::Both => 2,
                };
            }
            Request::OpenAt { dir, path, access, disposition, setup }
                if !setup.resolve.is_empty() =>
            {
                if !self.opcode_supported(IoringOp::Openat2) {
                    return Err(Start::Declined);
                }
                let Some(cell) = self.open_hows.get(usize_from(cookie.slot().value())) else {
                    return Err(Start::Declined);
                };
                // SAFETY: slot is exclusive to this in-flight operation.
                unsafe {
                    cell.get().write(super::unix::open_how(access, disposition, setup));
                }
                sqe.opcode = IoringOp::Openat2;
                let mut d: Dirs = [None, None];
                sqe.fd = dirfd(hold(&mut d[0], dir)?);
                set_path(&mut sqe, path);
                sqe.len.len = u32::try_from(size_of::<super::unix::OpenHow>())
                    .map_err(|_| Start::Declined)?;
                sqe.off_or_addr2.addr2 = io_uring_ptr::new(cell.get().cast());
                dirs = d;
            }
            Request::OpenAt { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. } => {
                dirs = set_path_op(&mut sqe, request)?;
            }
            Request::Truncate { target, len } => {
                sqe.opcode = IoringOp::Ftruncate;
                set_target(&mut sqe, target);
                sqe.off_or_addr2.off = len;
            }
            Request::FileAdvise { target, offset, len, advice } => {
                let Ok(len32) = u32::try_from(len) else {
                    return Err(Start::Declined);
                };
                sqe.opcode = IoringOp::Fadvise;
                set_target(&mut sqe, target);
                sqe.off_or_addr2.off = offset;
                sqe.len.len = len32;
                sqe.op_flags.fadvise_advice = match advice {
                    crate::op::FileAdvice::Normal => rustix::fs::Advice::Normal,
                    crate::op::FileAdvice::Random => rustix::fs::Advice::Random,
                    crate::op::FileAdvice::Sequential => rustix::fs::Advice::Sequential,
                    crate::op::FileAdvice::WillNeed => rustix::fs::Advice::WillNeed,
                    crate::op::FileAdvice::DontNeed => rustix::fs::Advice::DontNeed,
                    crate::op::FileAdvice::NoReuse => rustix::fs::Advice::NoReuse,
                };
            }
            Request::SyncFileRange { target, offset, len, flags } => {
                let Ok(len32) = u32::try_from(len) else {
                    return Err(Start::Declined);
                };
                sqe.opcode = IoringOp::SyncFileRange;
                set_target(&mut sqe, target);
                sqe.off_or_addr2.off = offset;
                sqe.len.len = len32;
                sqe.op_flags.sync_range_flags = flags.bits();
            }
            Request::FGetXattr { target, name, buf } => {
                sqe.opcode = IoringOp::Fgetxattr;
                set_target(&mut sqe, target);
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(name.as_ptr().cast_mut().cast());
                sqe.off_or_addr2.addr2 = io_uring_ptr::new(buf.ptr.as_ptr().cast());
                sqe.len.len = buf.len;
            }
            Request::FSetXattr { target, name, value, flags } => {
                sqe.opcode = IoringOp::Fsetxattr;
                set_target(&mut sqe, target);
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(name.as_ptr().cast_mut().cast());
                sqe.off_or_addr2.addr2 = io_uring_ptr::new(value.ptr.as_ptr().cast());
                sqe.len.len = value.len;
                sqe.op_flags.xattr_flags = match flags {
                    crate::op::XattrFlags::ReplaceOrCreate => rustix::fs::XattrFlags::empty(),
                    crate::op::XattrFlags::Create => rustix::fs::XattrFlags::CREATE,
                    crate::op::XattrFlags::Replace => rustix::fs::XattrFlags::REPLACE,
                };
            }
            Request::Close { descriptor } => {
                // By number: the engine owns the descriptor, never as a
                // fixed file.
                sqe.opcode = IoringOp::Close;
                sqe.fd = descriptor;
            }
            Request::FsSync { target, data_only } => {
                sqe.opcode = IoringOp::Fsync;
                set_target(&mut sqe, target);
                sqe.op_flags.fsync_flags =
                    if data_only { IoringFsyncFlags::DATASYNC } else { IoringFsyncFlags::empty() };
            }
            Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. } => {
                dirs = set_kernel_copy(&mut sqe, request)?;
            }
            Request::MemAdvise { buf, advice } => set_advice(&mut sqe, buf, advice),
            Request::SignalWait { target, out, .. } => set_signal_read(&mut sqe, target, out),
            Request::RawUringCmd { target, cmd_op, cmd, buf } => {
                use crate::sys::fcntl::UringPayload;

                let first = match cmd {
                    UringPayload::Short(bytes) => bytes,
                    UringPayload::Wide(bytes) => {
                        self.wide_commands().ok_or(Start::Declined)?;
                        let (first, tail) = bytes
                            .split_first_chunk::<16>()
                            .ok_or(Start::Rejected(Errno::INVAL.into()))?;
                        raw_opcode = Some(OP_URING_CMD128);
                        let tail =
                            tail.as_array::<64>().ok_or(Start::Rejected(Errno::INVAL.into()))?;
                        extra = Some(*tail);
                        *first
                    }
                };
                set_uring_cmd(&mut sqe, target, cmd_op, first, buf);
            }
            // No opcode: the resolver runs in user space; none maps.
            // `fcntl(2)` has no opcode.
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Err(Start::Declined),
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Err(Start::Declined),
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Err(Start::Declined),
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Err(Start::Declined),
            Request::WaitChild { pidfd, mode, .. } => {
                let Some(cell) = self.siginfos.get(usize_from(cookie.slot().value())) else {
                    return Err(Start::Rejected(Errno::BUSY.into()));
                };
                // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
                let zero: libc::siginfo_t = unsafe { core::mem::zeroed() };
                // SAFETY: slot is exclusive to this in-flight `WaitChild`.
                unsafe { cell.get().write(zero) };
                let held_fd = pidfd.try_clone_to_owned().map_err(|e| Start::Rejected(e.into()))?;
                let raw_fd = held_fd.as_raw_fd();
                dirs[0] = Some(HeldDescriptor::Owned {
                    descriptor: crate::op::OwnedDescriptor::from(held_fd),
                    _registration: None,
                });
                let mut options = libc::WEXITED;
                if matches!(mode, crate::process::WaitMode::Observe) {
                    options |= libc::WNOWAIT;
                }
                sqe.opcode = IoringOp::Waitid;
                sqe.fd = raw_fd;
                sqe.len.len = libc::P_PIDFD;
                sqe.splice_fd_in_or_file_index_or_addr_len.file_index =
                    u32::try_from(options).map_err(|_| Start::Rejected(Errno::INVAL.into()))?;
                sqe.off_or_addr2.addr2 = io_uring_ptr::new(cell.get().cast());
            }
            Request::PollReady { target, interest } => {
                sqe.opcode = IoringOp::PollAdd;
                if let Some(watcher) =
                    priority_watcher(target, interest).map_err(Start::Rejected)?
                {
                    sqe.fd = watcher.as_raw_fd();
                    sqe.op_flags.poll32_events = PollInterest::IN.bits();
                    let watcher =
                        HeldDescriptor::Owned { descriptor: watcher, _registration: None };
                    dirs = [Some(watcher), None];
                } else {
                    set_target(&mut sqe, target);
                    sqe.op_flags.poll32_events = interest.bits();
                }
            }
            // `terminal` asks the descriptor it holds for the result.
            Request::FenceWait { target } => {
                sqe.opcode = IoringOp::PollAdd;
                set_target(&mut sqe, target);
                sqe.op_flags.poll32_events = PollInterest::IN.bits();
                dirs = [Some(target.persist().map_err(Start::Rejected)?), None];
            }
            Request::FutexWait { word, expected } => {
                sqe.opcode = IoringOp::FutexWait;
                sqe.fd = FUTEX2_U32_PRIVATE;
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(word.as_ptr().cast_mut().cast());
                sqe.off_or_addr2.off = u64::from(expected);
                sqe.addr3_or_cmd.addr3.addr3 = u64::from(u32::MAX);
            }
            Request::FutexWake { word, max_waiters } => {
                sqe.opcode = IoringOp::FutexWake;
                sqe.fd = FUTEX2_U32_PRIVATE;
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(word.as_ptr().cast_mut().cast());
                sqe.off_or_addr2.off = u64::from(max_waiters);
                sqe.addr3_or_cmd.addr3.addr3 = u64::from(u32::MAX);
            }
            Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::I2cControl { .. }
            | Request::Spawn { .. }
            | Request::ResolveDns { .. }
            | Request::WatchVnode { .. }
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::MemCopy { .. }
            | Request::SetOption { .. } => {
                return Err(Start::Declined);
            }
            Request::Timeout { duration } => {
                self.set_timeout(&mut sqe, cookie, duration)?;
                sqe.opcode = IoringOp::Timeout;
            }
            // Bounds the entry before it in the chain, which `submit_chain`
            // checks is there.
            Request::LinkTimeout { duration } => {
                self.set_timeout(&mut sqe, cookie, duration)?;
                sqe.opcode = IoringOp::LinkTimeout;
            }
        }
        sqe.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        Ok(Prepared {
            sqe,
            raw_opcode,
            extra,
            dirs,
            #[cfg(test)]
            fixed_vectored,
        })
    }

    fn prepare_tls_send(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        target: Target<'_>,
        buf: RawBuf,
        content_type: crate::net::TlsContentType,
    ) -> Result<HeldDescriptor, Start> {
        let descriptor = target.persist().map_err(Start::Rejected)?;
        let index = usize_from(cookie.slot().value());
        let slot = self.tls_slots.get(index).ok_or(Start::Rejected(Errno::BUSY.into()))?;
        // SAFETY: slot is reserved and `buf` outlives the terminal CQE.
        let header = unsafe { slot.stage_send(buf, content_type) }
            .map_err(|errno| Start::Rejected(errno.into()))?;
        sqe.opcode = IoringOp::Sendmsg;
        sqe.fd = descriptor.borrow().as_raw_fd();
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(header.as_ptr().cast());
        sqe.len.len = 1;
        sqe.op_flags.send_flags = rustix::net::SendFlags::NOSIGNAL;
        Ok(descriptor)
    }

    fn prepare_tls_recv(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        target: Target<'_>,
        buf: RawBuf,
    ) -> Result<HeldDescriptor, Start> {
        let descriptor = target.persist().map_err(Start::Rejected)?;
        let index = usize_from(cookie.slot().value());
        let slot = self.tls_slots.get(index).ok_or(Start::Rejected(Errno::BUSY.into()))?;
        // SAFETY: slot is reserved and `buf` outlives the terminal CQE.
        let header =
            unsafe { slot.stage_receive(buf) }.map_err(|errno| Start::Rejected(errno.into()))?;
        sqe.opcode = IoringOp::Recvmsg;
        sqe.fd = descriptor.borrow().as_raw_fd();
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(header.as_ptr().cast());
        sqe.len.len = 1;
        Ok(descriptor)
    }

    fn prepare_message(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        target: Target<'_>,
        input: udp::Message<'_>,
    ) -> Result<HeldDescriptor, Start> {
        let descriptor = target.persist().map_err(Start::Rejected)?;
        let fd = descriptor.borrow();
        let buffers = match input {
            udp::Message::Send(send) | udp::Message::SendZeroCopy(send) => {
                target
                    .udp_domain()
                    .and_then(|domain| message::check(fd, domain, send))
                    .map_err(Start::Rejected)?;
                sqe.opcode = if matches!(input, udp::Message::SendZeroCopy(_)) {
                    IoringOp::SendmsgZc
                } else {
                    IoringOp::Sendmsg
                };
                sqe.op_flags.send_flags = rustix::net::SendFlags::NOSIGNAL;
                send.bufs.as_ref()
            }
            udp::Message::Receive(recv) => {
                target.udp_domain().map_err(Start::Rejected)?;
                sqe.opcode = IoringOp::Recvmsg;
                if recv.control == crate::net::ReceiveControl::TransmitTimestamps {
                    // The kernel then waits for `POLLERR`, not `POLLIN`.
                    sqe.op_flags.recv_flags = rustix::net::RecvFlags::ERRQUEUE;
                }
                Some(&recv.bufs)
            }
        };
        let (vectors, count) = if let Some(buffers) = buffers {
            let (address, count) = self.write_iovecs(cookie, buffers)?;
            (address.as_ptr().cast(), count)
        } else {
            (ptr::null_mut(), 0)
        };
        let index = usize_from(cookie.slot().value());
        let (slot, name) = self
            .messages
            .get(index)
            .zip(self.addresses.get(index))
            .ok_or(Start::Rejected(Errno::BUSY.into()))?;
        // SAFETY: prepare runs with the engine's reserved slot. It can be
        // repeated only before the entry is handed to the kernel.
        let address = unsafe { slot.stage(input, name.get().cast(), vectors, count) }
            .map_err(|errno| Start::Rejected(errno.into()))?;
        sqe.fd = fd.as_raw_fd();
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(address.as_ptr().cast());
        sqe.len.len = 1;
        Ok(descriptor)
    }

    fn prepare_rights(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        target: Target<'_>,
        operation: rights_linux::Operation<'_>,
    ) -> Result<HeldDescriptor, Start> {
        let descriptor = target.persist().map_err(Start::Rejected)?;
        let socket = descriptor.borrow();
        rights::check(socket).map_err(Start::Rejected)?;
        let slot = self
            .rights
            .get(usize_from(cookie.slot().value()))
            .ok_or(Start::Rejected(Errno::BUSY.into()))?;
        // SAFETY: the engine reserved this slot and retains the output and
        // all source descriptors until the terminal CQE.
        let header = unsafe { slot.stage(cookie, operation) }
            .map_err(|errno| Start::Rejected(errno.into()))?;
        match operation {
            rights_linux::Operation::Send(_) => {
                sqe.opcode = IoringOp::Sendmsg;
                sqe.op_flags.send_flags = rustix::net::SendFlags::NOSIGNAL;
            }
            rights_linux::Operation::Receive(_) => {
                sqe.opcode = IoringOp::Recvmsg;
                sqe.op_flags.recv_flags = rustix::net::RecvFlags::CMSG_CLOEXEC;
            }
        }
        sqe.fd = socket.as_raw_fd();
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(header.cast());
        sqe.len.len = 1;
        Ok(descriptor)
    }

    /// Writes `address` into the slot of `cookie`, and names it there.
    fn write_address(
        &self,
        cookie: CompletionCookie,
        address: SocketAddress<'_>,
    ) -> Result<(io_uring_ptr, u32), Start> {
        let Some(cell) = self.addresses.get(usize_from(cookie.slot().value())) else {
            return Err(Start::Rejected(Errno::BUSY.into()));
        };
        let len = match address {
            // SAFETY: as for the timespec: the slot is this
            // operation's, and the previous occupant's entry was
            // prepared (the kernel copied its address) before it
            // completed. `write_sockaddr` writes at most the
            // storage's size.
            SocketAddress::Ip(ip) => unsafe { ip.write_sockaddr(cell.get().cast()) },
            SocketAddress::Unix(unix) => {
                let unix = unix.to_rustix().map_err(|e| Start::Rejected(e.into()))?;
                // SAFETY: as above.
                unsafe { unix.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::Vsock(vsock) => {
                // SAFETY: as above.
                unsafe { vsock.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::Netlink(nl) => {
                // SAFETY: as above.
                unsafe { nl.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::Packet(packet) => {
                // SAFETY: as above.
                unsafe { packet.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::System(address) => {
                // SAFETY: as above.
                unsafe { address.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::Can(can) => {
                // SAFETY: as above.
                unsafe { can.write_sockaddr(cell.get().cast()) }
            }
            SocketAddress::Bluetooth(bluetooth) => {
                // SAFETY: as above.
                unsafe { bluetooth.write_sockaddr(cell.get().cast()) }
            }
        };
        Ok((io_uring_ptr::new(cell.get().cast()), len))
    }

    fn prepare_vectored(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        target: Target<'_>,
        bufs: &super::RawBufs,
        offset: Option<u64>,
        read: bool,
    ) -> Result<(Option<u8>, bool), Start> {
        let (addr, nr_vecs) = self.write_iovecs(cookie, bufs)?;
        sqe.opcode = if read { IoringOp::Readv } else { IoringOp::Writev };
        set_target(sqe, target);
        set_transfer(sqe, addr, nr_vecs, offset);
        let fixed_raw = if read { OP_READV_FIXED } else { OP_WRITEV_FIXED };
        Ok(self.lower_vectored(sqe, bufs, fixed_raw))
    }

    fn write_iovecs(
        &self,
        cookie: CompletionCookie,
        bufs: &super::RawBufs,
    ) -> Result<(NonNull<u8>, u32), Start> {
        let Some(slot) = self.iovecs.get(usize_from(cookie.slot().value())) else {
            return Err(Start::Rejected(Errno::BUSY.into()));
        };
        let len = u32::try_from(bufs.count()).map_err(|_| Start::Rejected(Errno::INVAL.into()))?;
        let mut array = [const { iovec { iov_base: ptr::null_mut(), iov_len: 0 } }; MAX_IOV];
        for (dst, raw) in array.iter_mut().zip(bufs.iter()) {
            dst.iov_base = raw.ptr.as_ptr().cast();
            dst.iov_len = usize_from(raw.len);
        }
        // SAFETY: the slot is free when preparing (or rewritten identically on
        // the commit pass of `start_chain`), and no reader sees it until after
        // completion finishes and the slot is freed.
        unsafe { slot.get().write(array) };
        let Some(addr) = NonNull::new(slot.get().cast::<u8>()) else {
            return Err(Start::Rejected(Errno::INVAL.into()));
        };
        Ok((addr, len))
    }

    fn lower_vectored(
        &self,
        sqe: &mut io_uring_sqe,
        bufs: &super::RawBufs,
        fixed_opcode: u8,
    ) -> (Option<u8>, bool) {
        if !self.opcodes.get(usize::from(fixed_opcode)).copied().unwrap_or(false) {
            return (None, false);
        }
        let Some(fixed) = self.fixed_buffers.as_ref() else {
            return (None, false);
        };
        let mut common = None;
        for buf in bufs.iter() {
            if !buf.may_pin() {
                return (None, false);
            }
            let Some(index) = fixed.containing(buf.ptr.as_ptr().addr(), buf.len) else {
                return (None, false);
            };
            match common {
                Some(prev) if prev != index => return (None, false),
                Some(_) => {}
                None => common = Some(index),
            }
        }
        let Some(index) = common else {
            return (None, false);
        };
        sqe.buf.buf_index = index;
        (Some(fixed_opcode), true)
    }

    /// Fills a timeout's or a link timeout's entry, keeping its duration in
    /// the slot's timespec, where the kernel reads it; the caller sets the
    /// opcode.
    fn set_timeout(
        &self,
        sqe: &mut io_uring_sqe,
        cookie: CompletionCookie,
        duration: Duration,
    ) -> Result<(), Start> {
        let Some(cell) = self.timespecs.get(usize_from(cookie.slot().value())) else {
            return Err(Start::Rejected(Errno::BUSY.into()));
        };
        let timespec = KernelTimespec {
            tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(duration.subsec_nanos()),
        };
        // SAFETY: the slot belongs to this operation, and the kernel reads
        // the previous occupant's value only while preparing its entry,
        // which has happened: that operation completed.
        unsafe { cell.get().write(timespec) };
        sqe.fd = -1;
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(cell.get().cast());
        sqe.len.len = 1;
        Ok(())
    }

    /// Holds `dirs` until `cookie` completes.
    fn keep(&mut self, cookie: CompletionCookie, dirs: Dirs) -> Result<(), Start> {
        if dirs.iter().all(Option::is_none) {
            return Ok(());
        }
        // The engine never reuses a live slot, so this only fails on a bug
        // elsewhere; refusing then is still sound.
        self.dirs.insert(cookie, dirs).map_err(|_| Start::Rejected(Errno::BUSY.into()))
    }

    /// Remembers a signal wait, VM-socket connect, kTLS receive, futex
    /// word or pipe until `cookie` completes.
    fn track(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Result<(), Start> {
        if let Request::SignalWait { target, out, .. } = *request {
            let read = SignalRead { fd: target.descriptor.as_raw_fd(), out, canceled: false };
            // As for `keep`: only a bug elsewhere makes this fail.
            return self
                .waits
                .insert(cookie, read)
                .map_err(|_| Start::Rejected(Errno::BUSY.into()));
        }
        if let Request::Connect { address: SocketAddress::Vsock(address), .. } = *request {
            let connect = VsockConnect { address, polling: false, canceled: false };
            return self
                .connects
                .insert(cookie, connect)
                .map_err(|_| Start::Rejected(Errno::BUSY.into()));
        }
        if matches!(*request, Request::TlsRecv { .. }) {
            return self
                .tls_rx
                .insert(cookie, ())
                .map_err(|()| Start::Rejected(Errno::BUSY.into()));
        }
        if let Request::FutexWait { word, .. } | Request::FutexWake { word, .. } = *request {
            return self
                .futexes
                .insert(cookie, word.share())
                .map_err(|_| Start::Rejected(Errno::BUSY.into()));
        }
        if let Request::Pipe { out, .. } = *request {
            return self.pipes.insert(cookie, out).map_err(|_| Start::Rejected(Errno::BUSY.into()));
        }
        Ok(())
    }

    /// The result to report for `cookie`'s completion entry `res`, or
    /// `None` if the operation goes on: a signal wait the kernel gave up on
    /// with `EAGAIN` is submitted again, unless it was cancelled meanwhile.
    fn signal_retry(&mut self, cookie: CompletionCookie, res: i32) -> Option<Result<u32, Error>> {
        let Some(read) = self.waits.remove(cookie) else {
            return Some(result_of(cookie, res));
        };
        if res.checked_neg() != Some(Errno::AGAIN.raw_os_error()) {
            return Some(result_of(cookie, res));
        }
        if read.canceled {
            // The cancel request found nothing to cancel: the wait had
            // ended. It took no signal, so it ends as cancelled.
            return Some(Err(Errno::CANCELED.into()));
        }
        let mut sqe = io_uring_sqe { opcode: IoringOp::Read, fd: read.fd, ..Default::default() };
        set_transfer(&mut sqe, read.out.ptr, read.out.len, None);
        sqe.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        if self.waits.insert(cookie, read).is_err() {
            return Some(Err(Errno::BUSY.into()));
        }
        #[cfg(test)]
        {
            self.retried = self.retried.saturating_add(1);
        }
        // SAFETY: the descriptor and the record belong to the operation's
        // slot (its `SignalBuf`) until its CQE is reported.
        match unsafe { self.ring.push(sqe) } {
            Ok(()) => None,
            Err(errno) => {
                self.waits.remove(cookie);
                Some(Err(errno.into()))
            }
        }
    }

    /// Like `signal_retry` for a VM-socket connect. The kernel may reissue
    /// one before the peer has answered and report `EALREADY` although the
    /// connection goes on (`docs/quirks.md`). The driver then polls until
    /// the socket has an error or a peer. A poll can end early for the same
    /// reason and is then repeated, but only while the socket is not ready:
    /// on a ready one every poll would end at once.
    fn vsock_connected(
        &mut self,
        cookie: CompletionCookie,
        connect: VsockConnect,
        res: i32,
    ) -> Option<Result<u32, Error>> {
        let already = Errno::ALREADY;
        let goes_on = connect.polling || res.checked_neg() == Some(already.raw_os_error());
        if !goes_on || (connect.polling && res < 0) {
            return Some(result_of(cookie, res));
        }
        let Some([Some(socket), _]) = self.dirs.get(cookie) else {
            return Some(Err(already.into()));
        };
        let socket = socket.borrow();
        if connect.polling {
            let mut ready = [PollFd::new(&socket, PollFlags::OUT)];
            let early = poll(&mut ready, Some(&Timespec::default())) == Ok(0);
            let peer = super::unix::finish_connect(socket)
                .map_err(|errno| if errno == Errno::AGAIN { Errno::NOTCONN } else { errno })
                .map_err(Error::from)
                .and_then(|_| super::unix::socket_name(socket, super::NameSide::Peer));
            match peer {
                Err(error) if early && error.os_code() == Errno::NOTCONN.raw_os_error() => {}
                Err(error) => return Some(Err(error)),
                Ok(SocketName::Vsock(peer)) if peer == connect.address => return Some(Ok(0)),
                // Another connect of the caller's own was in progress.
                Ok(_) => return Some(Err(already.into())),
            }
        }
        if connect.canceled {
            // The cancel request found nothing to cancel between entries.
            return Some(Err(Errno::CANCELED.into()));
        }
        let mut sqe = io_uring_sqe {
            opcode: IoringOp::PollAdd,
            fd: socket.as_raw_fd(),
            ..Default::default()
        };
        sqe.op_flags.poll32_events = POLLOUT;
        sqe.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        if self.connects.insert(cookie, VsockConnect { polling: true, ..connect }).is_err() {
            return Some(Err(already.into()));
        }
        // SAFETY: the SQE contains no pointers.
        if unsafe { self.ring.push(sqe) }.is_err() {
            self.connects.remove(cookie);
            return Some(Err(already.into()));
        }
        None
    }

    /// Puts a newly registered descriptor in the fixed-file table at the
    /// engine's `slot` for it, if there is a table.
    pub(crate) fn attach(
        &self,
        slot: u32,
        descriptor: BorrowedFd<'_>,
    ) -> Result<Attachment, Error> {
        let Some(size) = self.fixed_files else {
            return Ok(Attachment::Plain);
        };
        // The table has an entry for every slot of the engine's.
        let index = i32::try_from(slot)
            .ok()
            .filter(|_| slot < size)
            .ok_or(Error::new(crate::error::ErrorKind::Busy))?;
        self.ring.update_file(index, descriptor.as_raw_fd())?;
        Ok(Attachment::Fixed(index))
    }

    /// Pins the slab at `[base, base + len)` in the buffer table, if there
    /// is one. Pinning the same range again changes nothing.
    pub(crate) fn pin(&mut self, base: NonNull<u8>, len: usize) -> Result<Pinning, Error> {
        let Some(fixed) = &mut self.fixed_buffers else {
            return Ok(Pinning::Unpinned);
        };
        let start = base.as_ptr().addr();
        let end = start.checked_add(len).ok_or(Errno::INVAL)?;
        if fixed.ranges.contains(&(start, end)) {
            return Ok(Pinning::Pinned);
        }
        (len <= MAX_BUFFER_BYTES).ok_or(Errno::INVAL)?;
        let full = u32::try_from(fixed.ranges.len()).map_or(true, |used| used >= fixed.size);
        let index = u16::try_from(fixed.ranges.len()).ok().filter(|_| !full);
        let index = index.ok_or(Error::new(crate::error::ErrorKind::Busy))?;
        self.ring.update_buffer(index, base, len)?;
        fixed.ranges.push((start, end));
        Ok(Pinning::Pinned)
    }

    /// Empties a fixed-file entry before its descriptor is given back.
    pub(crate) fn detach(&self, index: i32) -> Result<(), Error> {
        Ok(self.ring.update_file(index, -1)?)
    }

    /// Whether any byte of `buf` lies in a pinned slab.
    pub(crate) fn pins(&self, buf: RawBuf) -> bool {
        self.fixed_buffers
            .as_ref()
            .is_some_and(|fixed| fixed.overlaps(buf.ptr.as_ptr().addr(), buf.len))
    }

    /// `fixed`, with the buffer index set, if all of `buf` lies in a pinned
    /// slab; `plain` otherwise. The index comes from the range that holds
    /// the buffer, so the kernel is never handed a buffer that is not it.
    fn lower(
        &self,
        sqe: &mut io_uring_sqe,
        buf: RawBuf,
        plain: IoringOp,
        fixed: IoringOp,
    ) -> IoringOp {
        if !buf.may_pin() {
            return plain;
        }
        let index = self
            .fixed_buffers
            .as_ref()
            .and_then(|fixed| fixed.containing(buf.ptr.as_ptr().addr(), buf.len));
        let Some(index) = index else {
            return plain;
        };
        sqe.buf.buf_index = index;
        #[cfg(test)]
        self.fixed_transfers.set(self.fixed_transfers.get().saturating_add(1));
        fixed
    }

    /// Like `start`, but leaves the entry in the ring for the next kernel
    /// entry.
    pub(crate) fn stage(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let prepared = match self.prepare(cookie, request) {
            Ok(prepared) => prepared,
            Err(start) => return start,
        };
        if let Err(start) = self.keep(cookie, prepared.dirs) {
            return start;
        }
        if let Err(start) = self.track(cookie, request) {
            self.dirs.remove(cookie);
            return start;
        }
        // SAFETY: as in `start`; the engine only stages operations whose
        // targets outlive the staging (`'static` borrows or registered).
        match unsafe { self.ring.stage_raw(prepared.sqe, prepared.raw_opcode, prepared.extra) } {
            Ok(_) => {
                #[cfg(test)]
                if prepared.fixed_vectored {
                    let next = self.fixed_vectored_transfers.get().saturating_add(1);
                    self.fixed_vectored_transfers.set(next);
                }
                Start::Accepted
            }
            Err(errno) => {
                self.dirs.remove(cookie);
                self.waits.remove(cookie);
                self.connects.remove(cookie);
                self.tls_rx.remove(cookie);
                self.futexes.remove(cookie);
                self.pipes.remove(cookie);
                Start::Rejected(errno.into())
            }
        }
    }

    /// Hands every staged entry to the kernel.
    pub(crate) fn flush(&self) -> Result<(), Error> {
        Ok(self.ring.submit_pending()?)
    }

    fn stage_chain_entry(
        &mut self,
        cookie: CompletionCookie,
        request: &Request<'_>,
        link: IoringSqeFlags,
    ) -> Result<bool, Start> {
        let mut prepared = self.prepare(cookie, request)?;
        self.keep(cookie, prepared.dirs)?;
        prepared.sqe.flags |= link;
        let is_fixed = core::cfg_select! {
            test => { prepared.fixed_vectored }
            _ => { false }
        };
        // SAFETY: as in `stage`. Room was made above.
        unsafe { self.ring.stage_raw(prepared.sqe, prepared.raw_opcode, prepared.extra) }
            .map_err(|errno| Start::Rejected(errno.into()))?;
        Ok(is_fixed)
    }

    /// Starts `chain` as one linked sequence (`IOSQE_IO_LINK`): each entry
    /// starts once the previous one succeeded in full, and a failure or a
    /// short read or write cancels the rest (a short receive does not). All of it is accepted, or nothing.
    ///
    /// If the kernel consumes only part of the chain (it ran out of memory
    /// half-way), the rest stays staged and is submitted later without the
    /// link to its predecessor; each operation still completes once.
    pub(crate) fn start_chain<'r>(
        &mut self,
        chain: impl ExactSizeIterator<Item = (CompletionCookie, &'r Request<'r>)> + Clone,
    ) -> Start {
        let count = u32::try_from(chain.len()).unwrap_or(u32::MAX);
        if count == 0 {
            return Start::Accepted;
        }
        // Validate every entry before staging any, so a decline leaves the
        // ring untouched. Preparing twice only rewrites reserved slots.
        // A kernel link after a zero-copy message would run before its release.
        #[cfg(test)]
        let fixed_before = self.fixed_transfers.get();
        let last = chain.len().saturating_sub(1);
        for (position, (cookie, request)) in chain.clone().enumerate() {
            // Nor can one wait for the poll that may follow a VM-socket connect.
            let status = if matches!(
                request,
                Request::TlsSend { .. }
                    | Request::TlsRecv { .. }
                    | Request::Connect { address: SocketAddress::Vsock(_), .. }
                    // `track` keeps a pipe's output, and chains skip it.
                    | Request::Pipe { .. }
            ) || (position < last
                && matches!(request, Request::SendMsgZeroCopy { .. }))
            {
                Start::Declined
            } else {
                match self.prepare(cookie, request) {
                    Ok(prepared) if prepared.extra.is_none() => continue,
                    Ok(_) => Start::Declined,
                    Err(start) => start,
                }
            };
            #[cfg(test)]
            self.fixed_transfers.set(fixed_before);
            return status;
        }
        #[cfg(test)]
        self.fixed_transfers.set(fixed_before);
        if !self.ring.make_room(count) {
            return Start::Rejected(Errno::BUSY.into());
        }
        let start = self.ring.sq_tail().load(Ordering::Relaxed);
        #[cfg(test)]
        let mut vectored_fixed = 0_u32;
        for (position, (cookie, request)) in chain.clone().enumerate() {
            let link =
                if position < last { IoringSqeFlags::IO_LINK } else { IoringSqeFlags::empty() };
            let staged = self.stage_chain_entry(cookie, request, link);
            let Ok(is_fixed) = staged else {
                #[cfg(test)]
                self.fixed_transfers.set(fixed_before);
                self.withdraw(start, chain);
                return Start::Rejected(Errno::BUSY.into());
            };
            #[cfg(test)]
            {
                vectored_fixed = vectored_fixed.saturating_add(u32::from(is_fixed));
            }
            #[cfg(not(test))]
            let _ = is_fixed;
        }
        let entered = self.ring.enter(self.ring.pending(), 0);
        if !self.ring.consumed(start, count) {
            #[cfg(test)]
            self.fixed_transfers.set(fixed_before);
            self.withdraw(start, chain);
            return Start::Rejected(entered.err().unwrap_or(Errno::AGAIN).into());
        }
        #[cfg(test)]
        {
            if vectored_fixed > 0 {
                let next = self.fixed_vectored_transfers.get().saturating_add(vectored_fixed);
                self.fixed_vectored_transfers.set(next);
            }
            if count >= 2 {
                self.linked_chains = self.linked_chains.saturating_add(1);
            }
        }
        if count >= 2 {
            let next = chain.clone().skip(1).map(|(cookie, _)| Some(cookie)).chain([None]);
            for (position, ((cookie, _), next)) in chain.zip(next).enumerate() {
                let link = Link { next, waits: position > 0, canceled: false };
                self.links.insert(cookie, link).ok();
            }
        }
        Start::Accepted
    }

    /// Asks the kernel to cancel an operation. The answer names its slot and generation.
    fn push_cancel(&mut self, cookie: CompletionCookie) {
        let mut sqe = io_uring_sqe { opcode: IoringOp::AsyncCancel, fd: -1, ..Default::default() };
        sqe.addr_or_splice_off_in.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        sqe.op_flags.cancel_flags = IoringAsyncCancelFlags::empty();
        let answer = CompletionCookie::internal(CANCEL)
            .with_slot(cookie.slot())
            .with_generation(cookie.generation());
        sqe.user_data = io_uring_user_data::from_u64(answer.raw_value());
        // SAFETY: the SQE contains no pointers.
        let queued = unsafe { self.ring.push(sqe) };
        // If it cannot be queued the operation runs to its natural end.
        queued.ok();
    }

    /// A member of a chain ended, so the kernel starts or cancels the next one. If that was
    /// canceled before, the kernel could not find it then.
    fn link_ended(&mut self, cookie: CompletionCookie) {
        let Some(next) = self.links.remove(cookie).and_then(|link| link.next) else { return };
        let Some(link) = self.links.get_mut(next) else { return };
        link.waits = false;
        if link.canceled {
            self.push_cancel(next);
        }
    }

    /// The kernel can report the end of an operation before it starts the next one of the chain,
    /// and then does not find that one yet. Ask again until it does, or until that one ended.
    fn cancel_answered(&mut self, answer: CompletionCookie, res: i32) {
        if res.checked_neg() != Some(Errno::NOENT.raw_os_error()) {
            return;
        }
        let target = self.links.at(answer.slot_index(), answer.generation());
        if let Some((cookie, Link { waits: false, canceled: true, .. })) = target {
            self.push_cancel(cookie);
        }
    }

    /// Takes back a chain the kernel did not consume: its entries from
    /// `start` on, and the descriptors held for them.
    fn withdraw<'r>(
        &mut self,
        start: u32,
        chain: impl Iterator<Item = (CompletionCookie, &'r Request<'r>)>,
    ) {
        self.ring.unstage(start);
        for (cookie, _) in chain {
            self.dirs.remove(cookie);
        }
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        if let Some(ref mut pbuf_ring) = self.pbuf_ring {
            // Best-effort unregister; on failure `KernelPbufRing::drop` leaks
            // the mappings so the kernel cannot UAF them.
            pbuf_ring.unregister(self.ring.fd.as_fd()).ok();
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::LinuxIoUring
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        // A zero-copy send also needs a timed wait (`EXT_ARG`), so that
        // `Quirks::LEAK_UNRELEASED_ZERO_COPY` can bound teardown; every
        // kernel with `SEND_ZC` has it, and one without is refused here.
        if matches!(kind, SyscallOpKind::SendZeroCopy | SyscallOpKind::SendMsgZeroCopy)
            && !self.ring.ext_arg
        {
            return false;
        }
        if matches!(kind, SyscallOpKind::RecvMultishot | SyscallOpKind::ReadMultishot)
            && self.pbuf_ring.is_none()
        {
            return false;
        }
        if matches!(kind, SyscallOpKind::Pipe) {
            return self.opcodes.get(usize::from(OP_PIPE)).copied().unwrap_or(false);
        }
        opcode(kind).is_some_and(|op| self.opcode_supported(op))
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        #[cfg(test)]
        if self.declined.contains(request.kind()) {
            return Start::Declined;
        }
        if let Request::WatchVnode { target, events } = *request {
            let inotify = match self.inotify {
                Some(ref mut inotify) => inotify,
                None => match super::inotify::Inotify::new(self.capacity) {
                    Ok(created) => self.inotify.insert(created),
                    Err(err) => return Start::Rejected(err),
                },
            };
            let result = inotify.start(cookie, target, events);
            if matches!(result, Start::Accepted) {
                self.arm_inotify();
            }
            return result;
        }
        let prepared = match self.prepare(cookie, request) {
            Ok(prepared) => prepared,
            Err(start) => return start,
        };
        if let Err(start) = self.keep(cookie, prepared.dirs) {
            return start;
        }
        if let Err(start) = self.track(cookie, request) {
            self.dirs.remove(cookie);
            return start;
        }
        // SAFETY: buffers, paths, iovecs and the timespec the SQE points at
        // belong to the operation's engine slot until its CQE is reported.
        match unsafe { self.ring.push_raw(prepared.sqe, prepared.raw_opcode, prepared.extra) } {
            Ok(()) => {
                #[cfg(test)]
                if prepared.fixed_vectored {
                    let next = self.fixed_vectored_transfers.get().saturating_add(1);
                    self.fixed_vectored_transfers.set(next);
                }
                Start::Accepted
            }
            Err(errno) => {
                self.dirs.remove(cookie);
                self.waits.remove(cookie);
                self.connects.remove(cookie);
                self.tls_rx.remove(cookie);
                self.futexes.remove(cookie);
                self.pipes.remove(cookie);
                Start::Rejected(errno.into())
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(event) = self.inotify.as_mut().and_then(|i| i.cancel(cookie)) {
            self.ready.push_back(event);
            return;
        }
        // A signal wait that ended with `EAGAIN` before the cancel request
        // arrives must not be submitted again.
        if let Some(mut read) = self.waits.remove(cookie) {
            read.canceled = true;
            self.waits.insert(cookie, read).ok();
        }
        if let Some(connect) = self.connects.get_mut(cookie) {
            connect.canceled = true;
        }
        if let Some(link) = self.links.get_mut(cookie) {
            link.canceled = true;
        }
        self.push_cancel(cookie);
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        // Staged entries stay staged: the wait submits them.
        self.collect(out);
        Ok(())
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.arm_wake();
        self.arm_inotify();
        // Staged entries go to the kernel with this entry at the latest.
        let pending = self.ring.pending();
        if wait == Wait::Yes && out.is_empty() && self.ring.is_cq_empty() {
            self.ring.enter(pending, 1)?;
        } else if pending > 0 || self.ring.cq_overflowed() {
            // Completions the kernel had to hold back are only moved into
            // the ring on entry.
            self.ring.enter(pending, 0)?;
        }
        self.collect(out);
        Ok(())
    }
}

impl Driver<'_> {
    pub(crate) fn readiness_fd(&self) -> Result<OwnedFd, Error> {
        Ok(self.ring.fd.try_clone()?)
    }

    /// Operations whose result has arrived but whose buffer the kernel
    /// still reads: zero-copy sends waiting for their notification.
    pub(crate) const fn unreleased(&self) -> u32 {
        self.unreleased
    }

    /// Like `poll` with `Wait::Yes`, but returns after `timeout` at the
    /// latest. Without `EXT_ARG` it waits as `poll` does; `supports` then
    /// refuses zero-copy sends, the only operations bounded this way, so
    /// nothing is ever held back on such a ring.
    pub(crate) fn poll_for(
        &mut self,
        out: &mut VecDeque<Event>,
        timeout: Duration,
    ) -> Result<(), Error> {
        if !self.ring.ext_arg {
            return self.poll(out, Wait::Yes);
        }
        out.append(&mut self.ready);
        self.arm_wake();
        self.arm_inotify();
        let pending = self.ring.pending();
        if out.is_empty() && self.ring.is_cq_empty() {
            self.ring.enter_for(pending, timeout)?;
        } else if pending > 0 || self.ring.cq_overflowed() {
            self.ring.enter(pending, 0)?;
        }
        self.collect(out);
        Ok(())
    }

    /// Moves every completion entry into `out` and re-arms the wakeup.
    fn collect(&mut self, out: &mut VecDeque<Event>) {
        while let Some((user_data, res, flags)) = self.ring.pop() {
            self.on_cqe(out, user_data, res, flags);
        }
        self.arm_wake();
    }

    fn on_cqe(
        &mut self,
        out: &mut VecDeque<Event>,
        user_data: u64,
        res: i32,
        flags: IoringCqeFlags,
    ) {
        let cookie = CompletionCookie::new_with_raw_value(user_data);
        if !cookie.is_internal() {
            if !flags.contains(IoringCqeFlags::MORE) {
                self.link_ended(cookie);
            }
            out.extend(self.terminal(cookie, res, flags));
        } else if cookie.kind_index() == CANCEL {
            self.cancel_answered(cookie, res);
        } else if cookie.kind_index() == INOTIFY {
            self.inotify_armed = false;
            if let Some(inotify) = &mut self.inotify {
                inotify.drain(out);
            }
            self.arm_inotify();
        } else if cookie.kind_index() == WAKE {
            self.wake_armed = false;
            self.drain_wake();
        }
    }

    /// The event for an operation's completion entry, if it is the last
    /// one. A zero-copy send posts its result flagged `F_MORE` and, once
    /// the kernel no longer reads the buffer, a notification flagged
    /// `F_NOTIF`: the result is kept until then, so the engine hands the
    /// buffer back only after the last access.
    fn terminal(
        &mut self,
        cookie: CompletionCookie,
        res: i32,
        flags: IoringCqeFlags,
    ) -> Option<Event> {
        if matches!(
            cookie.kind(),
            Some(
                SyscallOpKind::AcceptMultishot
                    | SyscallOpKind::RecvMultishot
                    | SyscallOpKind::ReadMultishot
            )
        ) {
            let more = flags.contains(IoringCqeFlags::MORE);
            let buf_id = pbuf::cqe_buffer_id(flags);
            if !more {
                self.dirs.remove(cookie);
            }
            return Some(Event::stream(cookie, result_of(cookie, res), more, buf_id));
        }
        if flags.contains(IoringCqeFlags::MORE) {
            // The slot holds nothing else while the send is in flight;
            // should it, the first result is kept and still nothing is
            // reported before the notification.
            if self.sent.insert(cookie, res).is_ok() {
                self.unreleased = self.unreleased.saturating_add(1);
            }
            #[cfg(test)]
            {
                self.held_back = self.held_back.saturating_add(1);
            }
            return None;
        }
        let res = if flags.contains(IoringCqeFlags::NOTIF) {
            // A notification carries no result of its own.
            if let Some(sent) = self.sent.remove(cookie) {
                self.unreleased = self.unreleased.saturating_sub(1);
                sent
            } else {
                res
            }
        } else {
            res
        };
        // A signalfd read is polled again on every signal sent to the
        // process, wanted or not, and the kernel gives up after 128 tries
        // (`APOLL_MAX_RETRY`) with `EAGAIN`; the wait goes on.
        let result = match self.connects.remove(cookie) {
            Some(connect) => self.vsock_connected(cookie, connect, res)?,
            None => self.signal_retry(cookie, res)?,
        };
        // The matching held descriptor also guards against stale cookies.
        let held = self.dirs.remove(cookie);
        self.futexes.remove(cookie);
        let index = usize_from(cookie.slot().value());
        if let Some(out) = self.pipes.remove(cookie)
            && result.is_ok()
            && let Some(cell) = self.pipe_fds.get(index)
        {
            // SAFETY: the terminal CQE of `IORING_OP_PIPE` published the pair.
            let [read, write] = unsafe { cell.get().read() };
            // SAFETY: the kernel installed `read` for this operation alone.
            let read = unsafe { OwnedFd::from_raw_fd(read) };
            // SAFETY: the kernel installed `write` for this operation alone.
            let write = unsafe { OwnedFd::from_raw_fd(write) };
            // SAFETY: `out` is this operation's until the event below. A
            // cancelled one is stored too: the engine closes what it drops.
            unsafe { out.write((read, write)) };
        }
        if cookie.kind() == Some(SyscallOpKind::PollReady)
            && result.is_ok()
            && let Some(watcher) = held.as_ref().and_then(|[watcher, _]| watcher.as_ref())
        {
            return Some(Event::new(cookie, priority_seen(watcher.borrow())));
        }
        if cookie.kind() == Some(SyscallOpKind::FenceWait)
            && result.is_ok()
            && let Some(fence) = held.as_ref().and_then(|[fence, _]| fence.as_ref())
        {
            let ready =
                super::unix::attempt_ready(&super::Attempt::FenceWait, fence.borrow(), None);
            return Some(Event::readiness(cookie, ready.map_err(Error::from)));
        }
        if cookie.kind() == Some(SyscallOpKind::WaitChild)
            && held.is_some()
            && result.is_ok()
            && let Some(cell) = self.siginfos.get(index)
        {
            // SAFETY: terminal CQE for `IORING_OP_WAITID` published `siginfo_t`.
            let info = unsafe { *cell.get() };
            // SAFETY: `si_status()` reads the completed child status field.
            let si_status = unsafe { info.si_status() };
            let status = crate::process::ExitStatus::from_siginfo(info.si_code, si_status);
            return Some(Event::new(cookie, Ok(status.encode())));
        }
        if self.tls_rx.remove(cookie).is_some()
            && let (Some(_descriptor), Ok(n)) = (held.as_ref(), result)
            && let Some(slot) = self.tls_slots.get(index)
        {
            // SAFETY: terminal CQE published the completed kTLS header/control buffer.
            let ready = unsafe { slot.receive_result(n) }.map_err(Error::from);
            return Some(Event::readiness(cookie, ready));
        }
        if cookie.kind() == Some(SyscallOpKind::RecvMsg)
            && let (Some(_descriptor), Ok(n)) = (held.as_ref(), result)
            && let Some((slot, name)) = self.messages.get(index).zip(self.addresses.get(index))
        {
            // SAFETY: a terminal CQE for a live receive publishes the slot.
            let ready = unsafe { slot.receive_result(name.get().cast(), n) };
            return Some(Event::readiness(cookie, Ok(ready)));
        }
        if cookie.kind() == Some(SyscallOpKind::RecvHandles)
            && held.is_some()
            && let Some(slot) = self.rights.get(index)
        {
            // SAFETY: the terminal CQE ends kernel access and the engine
            // owns the output through the event below.
            unsafe { slot.finish(cookie, result.ok()) };
        }
        Some(Event::new(cookie, result))
    }
}

// One iovec layout serves both vectored I/O and native message headers.
const _: () = {
    assert!(size_of::<SocketAddrStorage>() == size_of::<libc::sockaddr_storage>());
    assert!(align_of::<SocketAddrStorage>() == align_of::<libc::sockaddr_storage>());
    assert!(size_of::<iovec>() == size_of::<libc::iovec>());
    assert!(align_of::<iovec>() == align_of::<libc::iovec>());
    assert!(core::mem::offset_of!(iovec, iov_base) == core::mem::offset_of!(libc::iovec, iov_base));
    assert!(core::mem::offset_of!(iovec, iov_len) == core::mem::offset_of!(libc::iovec, iov_len));
};

/// An epoll instance that polls readable once `target` is ready for
/// `interest`. io_uring drops `EPOLLPRI` from the events it compares a
/// wakeup with (`IO_ASYNC_POLL_COMMON`, `io_uring/poll.c`), so its own poll
/// for priority data sleeps through the data's arrival (`docs/quirks.md`).
/// `None` if `interest` has no priority data, or if the target is a device
/// without poll support, which is readable and writable at once.
///
/// # Errors
///
/// [`InvalidInput`](crate::error::ErrorKind::InvalidInput) for priority data
/// alone from such a device, which never has any.
fn priority_watcher(target: Target<'_>, interest: PollInterest) -> Result<Option<OwnedFd>, Error> {
    if !interest.contains(PollInterest::PRI) {
        return Ok(None);
    }
    let watcher = epoll::create(epoll::CreateFlags::CLOEXEC)?;
    let events = epoll::EventFlags::from_bits_truncate(interest.bits());
    match epoll::add(&watcher, target.descriptor, epoll::EventData::new_u64(0), events) {
        Ok(()) => Ok(Some(watcher)),
        Err(Errno::PERM) if interest == PollInterest::PRI => Err(Errno::INVAL.into()),
        Err(Errno::PERM) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

/// What the target of a [`priority_watcher`] that polled readable is ready
/// for, as [`PollEvents`](crate::op::PollEvents) bits.
///
/// # Errors
///
/// [`WouldBlock`](crate::error::ErrorKind::WouldBlock) if another thread used the readiness up.
fn priority_seen(watcher: BorrowedFd<'_>) -> Result<u32, Error> {
    let mut buffer = [const { MaybeUninit::<epoll::Event>::uninit() }; 1];
    let now = Timespec { tv_sec: 0, tv_nsec: 0 };
    let (events, _) = epoll::wait(watcher, &mut buffer, Some(&now))?;
    let event = events.first().ok_or(Error::new(crate::error::ErrorKind::WouldBlock))?;
    // The kernel gives `EPOLL*` the values of `POLL*`.
    let flags = event.flags;
    Ok(crate::op::PollEvents::from_bits_truncate(flags.bits()).bits())
}

/// The largest completion queue the kernel creates (`IORING_MAX_CQ_ENTRIES`).
const MAX_CQ_ENTRIES: u32 = 65536;

/// Operations that may be in flight at once on a completion queue of
/// `cq_entries`. Each produces at most three entries: its own, a zero-copy
/// send's release notification, and one for a cancel request; two entries
/// are kept for the wakeup poll. Capping in-flight operations this way
/// means the kernel never has to hold a completion back.
const fn capacity_for(cq_entries: u32) -> u32 {
    let capacity = cq_entries.saturating_sub(2) / 3;
    if capacity == 0 { 1 } else { capacity }
}

/// A completion entry's `res` as a result: bytes transferred, or the
/// negated `errno`.
fn result_of(cookie: CompletionCookie, res: i32) -> Result<u32, Error> {
    if let Ok(transferred) = u32::try_from(res) {
        return Ok(transferred);
    }
    let errno = Errno::from_raw_os_error(res.checked_neg().unwrap_or(i32::MAX));
    // A timeout, or a link timeout, that ran its full course reports
    // `ETIME`. A link timeout never fires on an operation that is running
    // in a worker (`bounds`), so its `EALREADY` cannot reach here.
    if errno == Errno::TIME
        && let Some(SyscallOpKind::Timeout | SyscallOpKind::LinkTimeout) = cookie.kind()
    {
        return Ok(0);
    }
    Err(errno.into())
}

/// The bytes needed for `count` entries of `T` starting `offset` bytes into
/// a ring mapping, from kernel-reported values.
fn region<T>(offset: u32, count: u32) -> Result<usize, Errno> {
    usize_from(count)
        .checked_mul(size_of::<T>())
        .and_then(|bytes| bytes.checked_add(usize_from(offset)))
        .ok_or(Errno::OVERFLOW)
}

// The kinds with an opcode are the ones `docs/coverage.md` shows as native,
// but for `Transfer`, which is lowered to one of them before the driver.
#[expect(
    clippy::indexing_slicing,
    reason = "const evaluation: an out-of-bounds index is a build error"
)]
const _: () = {
    let native = coverage::lowered(Backend::LinuxIoUring, Os::Linux);
    let mut i = 0;
    while i < SyscallOpKind::COUNT {
        let kind = SyscallOpKind::ALL[i];
        // `IoringOp` has no name for `OP_PIPE`.
        let listed = opcode(kind).is_some() || matches!(kind, SyscallOpKind::Pipe);
        assert!(listed == native.contains(kind), "opcode and coverage disagree");
        i += 1;
    }
};

/// Whether a link timeout right after `request` can end it at the
/// deadline. The kernel arms a link timeout only once the operation's
/// first attempt returns (`__io_issue_sqe`). An opcode the kernel always
/// sends to a worker (`REQ_F_FORCE_ASYNC` in its `prep`) makes that first
/// attempt in the worker, where it blocks until done, so its deadline is
/// armed after the operation ended and never fires. Splice and tee wait
/// on a pipe for ever (`a_link_timeout_cannot_bound_a_worker`); the rest
/// of the forced list is read from the kernel source (`io_uring/fs.c`,
/// `sync.c`, `statx.c`, `advise.c`, `net.c`, `openclose.c`), not pinned.
pub(crate) const fn bounds(request: &Request<'_>) -> bool {
    match request {
        // Polled or retried from a worker after `EAGAIN`: armed at once.
        Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::Read { .. }
        | Request::Write { .. }
        | Request::ReadDirect { .. }
        | Request::WriteDirect { .. }
        | Request::Readv { .. }
        | Request::Writev { .. }
        | Request::ReadvDirect { .. }
        | Request::WritevDirect { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::TlsSend { .. }
        | Request::TlsRecv { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::Close { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::I2cControl { .. }
        | Request::Timeout { .. } => true,
        // `io_openat_force_async`: creating or truncating forces a worker.
        Request::OpenAt { disposition, .. } => !disposition.modifies(),
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => false,
        #[cfg(feature = "compression")]
        Request::Compression(_) => false,
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => false,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => false,
        Request::Shutdown { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::Truncate { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::FileAdvise { .. }
        | Request::SyncFileRange { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::FGetXattr { .. }
        | Request::FSetXattr { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. }
        | Request::FsSync { .. }
        | Request::RawFcntl { .. }
        | Request::RawIoctl { .. }
        | Request::RawUringCmd { .. }
        | Request::Fallocate { .. }
        | Request::Splice { .. }
        | Request::Tee { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. } | Request::MemMap { .. }
        // Not io_uring work, or nothing to bound.
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::LinkTimeout { .. }
        // Never linked: `submit_chain` refuses it, since `terminal` may
        // submit it again, or because a multishot stream stays armed.
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::ResolveDns { .. }
        | Request::WatchVnode { .. } => false,
    }
}

/// The `io_uring` opcode that implements `kind`, for the kinds this driver
/// submits. Listed exhaustively, so a new operation kind must decide here.
const fn opcode(kind: SyscallOpKind) -> Option<IoringOp> {
    use SyscallOpKind as K;
    match kind {
        // A signal wait reads its signalfd.
        K::Read | K::ReadDirect | K::SignalWait => Some(IoringOp::Read),
        K::Write | K::WriteDirect => Some(IoringOp::Write),
        K::Readv | K::ReadvDirect => Some(IoringOp::Readv),
        K::Writev | K::WritevDirect => Some(IoringOp::Writev),
        K::FsSync => Some(IoringOp::Fsync),
        K::RawUringCmd => Some(IoringOp::UringCmd),
        K::Recv | K::RecvMultishot => Some(IoringOp::Recv),
        K::ReadMultishot => Some(IoringOp::ReadMultishot),
        K::Send => Some(IoringOp::Send),
        K::SendMsg | K::SendHandles => Some(IoringOp::Sendmsg),
        K::RecvMsg | K::RecvHandles => Some(IoringOp::Recvmsg),
        K::SendZeroCopy => Some(IoringOp::SendZc),
        K::SendMsgZeroCopy => Some(IoringOp::SendmsgZc),
        K::Socket => Some(IoringOp::Socket),
        K::Accept | K::AcceptMultishot => Some(IoringOp::Accept),
        K::Connect => Some(IoringOp::Connect),
        K::Bind => Some(IoringOp::Bind),
        K::Listen => Some(IoringOp::Listen),
        K::Shutdown => Some(IoringOp::Shutdown),
        K::OpenAt => Some(IoringOp::Openat),
        K::Close => Some(IoringOp::Close),
        K::Statx => Some(IoringOp::Statx),
        K::MkdirAt => Some(IoringOp::Mkdirat),
        K::Truncate => Some(IoringOp::Ftruncate),
        K::SymlinkAt => Some(IoringOp::Symlinkat),
        K::LinkAt => Some(IoringOp::Linkat),
        K::FileAdvise => Some(IoringOp::Fadvise),
        K::SyncFileRange => Some(IoringOp::SyncFileRange),
        K::GetXattr => Some(IoringOp::Getxattr),
        K::SetXattr => Some(IoringOp::Setxattr),
        K::FGetXattr => Some(IoringOp::Fgetxattr),
        K::FSetXattr => Some(IoringOp::Fsetxattr),
        K::UnlinkAt => Some(IoringOp::Unlinkat),
        K::RenameAt => Some(IoringOp::Renameat),
        K::Fallocate => Some(IoringOp::Fallocate),
        K::Splice => Some(IoringOp::Splice),
        K::Tee => Some(IoringOp::Tee),
        K::Timeout => Some(IoringOp::Timeout),
        K::LinkTimeout => Some(IoringOp::LinkTimeout),
        K::MemAdvise => Some(IoringOp::Madvise),
        K::WatchVnode | K::PollReady | K::FenceWait => Some(IoringOp::PollAdd),
        K::WaitChild => Some(IoringOp::Waitid),
        K::FutexWait => Some(IoringOp::FutexWait),
        K::FutexWake => Some(IoringOp::FutexWake),
        // `OP_PIPE`, which `supports` probes.
        K::Pipe
        | K::RecvZeroCopy
        | K::Spawn
        | K::ResolveDns
        // No opcode for changing protection; the pool does it.
        | K::VmCommit
        | K::VmDecommit
        // No opcode for mapping; the pool maps.
        | K::MemMap
        | K::MemUnmap
        // No opcode; the pool copies.
        | K::CopyFileRange
        // No opcode; `Inline` or the pool calls `fcntl(2)`.
        | K::RawFcntl
        | K::RawIoctl
        // A CPU copy, compression, checksum or software crypto: `Inline`, `CpuBound` or the pool.
        | K::MemCopy
        | K::AeadEncrypt
        | K::AeadDecrypt
        | K::Hash
        | K::Compress
        | K::Decompress
        | K::Checksum
        | K::Mac
        | K::Kdf
        | K::Sign
        | K::Verify
        | K::KeyExchange
        | K::AsymmetricSeal
        | K::AsymmetricOpen
        | K::Offload
        // Lowered at submit to one of the kinds above.
        | K::Transfer
        | K::PipeConnect
        | K::PipeDisconnect
        | K::LockFile
        | K::UnlockFile
        | K::SerialControl
        | K::SerialDrain
        | K::SerialWait
        | K::I2cControl
        | K::SetOption => None,
    }
}

/// The number an entry names a directory by: never a fixed-file index,
/// which the kernel refuses for path operations (`EBADF`).
fn dirfd(dir: Option<&HeldDescriptor>) -> RawFd {
    dir.map_or(rustix::fs::CWD, HeldDescriptor::borrow).as_raw_fd()
}

/// Fills a signal wait's entry: a read of one record from the signalfd, by
/// number (the engine owns it, never as a fixed file).
fn set_signal_read(sqe: &mut io_uring_sqe, target: Target<'_>, out: RawBuf) {
    sqe.opcode = IoringOp::Read;
    sqe.fd = target.descriptor.as_raw_fd();
    set_transfer(sqe, out.ptr, out.len, None);
}

/// Fills the entry for a path operation, and returns the directories it
/// names.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per path/xattr request kind: exhaustive match (AGENTS.md §3)"
)]
fn set_path_op(sqe: &mut io_uring_sqe, request: &Request<'_>) -> Result<Dirs, Start> {
    let mut dirs: Dirs = [None, None];
    let [first, second] = &mut dirs;
    match *request {
        Request::OpenAt { dir, path, access, disposition, setup } => {
            sqe.opcode = IoringOp::Openat;
            sqe.fd = dirfd(hold(first, dir)?);
            set_path(sqe, path);
            sqe.len.len = super::unix::open_mode().bits();
            sqe.op_flags.open_flags = super::unix::open_flags(access, disposition, setup);
        }
        Request::Statx { dir, path, symlinks, out } => {
            sqe.opcode = IoringOp::Statx;
            sqe.fd = dirfd(hold(first, dir)?);
            set_path(sqe, path);
            sqe.len.len = rustix::fs::StatxFlags::BASIC_STATS.bits();
            sqe.op_flags.statx_flags = super::unix::statx_flags(symlinks);
            // The kernel writes the result here, in the operation's buffer.
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(out.as_ptr().cast());
        }
        Request::MkdirAt { dir, path } => {
            sqe.opcode = IoringOp::Mkdirat;
            sqe.fd = dirfd(hold(first, dir)?);
            set_path(sqe, path);
            // The mode; the umask still applies.
            sqe.len.len = 0o777;
        }
        Request::UnlinkAt { dir, path, kind } => {
            sqe.opcode = IoringOp::Unlinkat;
            sqe.fd = dirfd(hold(first, dir)?);
            set_path(sqe, path);
            sqe.op_flags.unlink_flags = match kind {
                UnlinkKind::File => rustix::fs::AtFlags::empty(),
                UnlinkKind::Directory => rustix::fs::AtFlags::REMOVEDIR,
            };
        }
        Request::RenameAt { from_dir, from, to_dir, to } => {
            sqe.opcode = IoringOp::Renameat;
            sqe.fd = dirfd(hold(first, from_dir)?);
            set_path(sqe, from);
            // The new directory goes in `len`, read back as an `int`.
            sqe.len.len = dirfd(hold(second, to_dir)?).cast_unsigned();
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(to.as_ptr().cast_mut().cast());
            // `rename_flags` stays empty: replace, as `rename(2)` does.
        }
        Request::SymlinkAt { target, dir, link } => {
            sqe.opcode = IoringOp::Symlinkat;
            sqe.fd = dirfd(hold(first, dir)?);
            set_path(sqe, target);
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(link.as_ptr().cast_mut().cast());
        }
        Request::LinkAt { old_dir, old_path, new_dir, new_path, symlinks } => {
            sqe.opcode = IoringOp::Linkat;
            sqe.fd = dirfd(hold(first, old_dir)?);
            set_path(sqe, old_path);
            sqe.len.len = dirfd(hold(second, new_dir)?).cast_unsigned();
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(new_path.as_ptr().cast_mut().cast());
            sqe.op_flags.hardlink_flags = match symlinks {
                crate::op::Symlinks::Follow => rustix::fs::AtFlags::SYMLINK_FOLLOW,
                crate::op::Symlinks::DoNotFollow => rustix::fs::AtFlags::empty(),
            };
        }
        Request::GetXattr { path, name, buf } => {
            sqe.opcode = IoringOp::Getxattr;
            sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(name.as_ptr().cast_mut().cast());
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(buf.ptr.as_ptr().cast());
            sqe.addr3_or_cmd.addr3.addr3 =
                u64::try_from(path.as_ptr().addr()).map_err(|_| Start::Declined)?;
            sqe.len.len = buf.len;
        }
        Request::SetXattr { path, name, value, flags } => {
            sqe.opcode = IoringOp::Setxattr;
            sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(name.as_ptr().cast_mut().cast());
            sqe.off_or_addr2.addr2 = io_uring_ptr::new(value.ptr.as_ptr().cast());
            sqe.addr3_or_cmd.addr3.addr3 =
                u64::try_from(path.as_ptr().addr()).map_err(|_| Start::Declined)?;
            sqe.len.len = value.len;
            sqe.op_flags.xattr_flags = match flags {
                crate::op::XattrFlags::ReplaceOrCreate => rustix::fs::XattrFlags::empty(),
                crate::op::XattrFlags::Create => rustix::fs::XattrFlags::CREATE,
                crate::op::XattrFlags::Replace => rustix::fs::XattrFlags::REPLACE,
            };
        }
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => return Err(Start::Declined),
        #[cfg(feature = "compression")]
        Request::Compression(_) => return Err(Start::Declined),
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => return Err(Start::Declined),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => return Err(Start::Declined),
        Request::Read { .. }
        | Request::Write { .. }
        | Request::ReadDirect { .. }
        | Request::WriteDirect { .. }
        | Request::Readv { .. }
        | Request::Writev { .. }
        | Request::ReadvDirect { .. }
        | Request::WritevDirect { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::TlsSend { .. }
        | Request::TlsRecv { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::Shutdown { .. }
        | Request::Close { .. }
        | Request::FsSync { .. }
        | Request::Truncate { .. }
        | Request::FileAdvise { .. }
        | Request::SyncFileRange { .. }
        | Request::FGetXattr { .. }
        | Request::FSetXattr { .. }
        | Request::RawFcntl { .. }
        | Request::RawIoctl { .. }
        | Request::RawUringCmd { .. }
        | Request::Fallocate { .. }
        | Request::Splice { .. }
        | Request::Tee { .. }
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::I2cControl { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::WatchVnode { .. } => return Err(Start::Declined),
    }
    Ok(dirs)
}

const fn set_path(sqe: &mut io_uring_sqe, path: RawPath) {
    sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(path.as_ptr().cast_mut().cast());
}

/// Fills the entry for an operation that allocates or moves file data
/// inside the kernel, and returns the descriptor it holds for it.
#[expect(clippy::too_many_lines, reason = "exhaustive match over Request variants")]
fn set_kernel_copy(sqe: &mut io_uring_sqe, request: &Request<'_>) -> Result<Dirs, Start> {
    let mut dirs: Dirs = [None, None];
    match *request {
        Request::Fallocate { target, offset, len, mode } => {
            // `io_fallocate_prep`: the length travels in `addr` (the
            // union's plain 64-bit view of it), the mode in `len`.
            sqe.opcode = IoringOp::Fallocate;
            set_target(sqe, target);
            sqe.off_or_addr2.off = offset;
            sqe.addr_or_splice_off_in.splice_off_in = len.get();
            sqe.len.len = super::unix::allocation_flags(mode).bits();
        }
        Request::Splice { from, from_offset, to, to_offset, len } => {
            sqe.opcode = IoringOp::Splice;
            set_target(sqe, to);
            // -1: a pipe, or the file position (`io_splice_prep`).
            sqe.off_or_addr2.off = to_offset.unwrap_or(u64::MAX);
            sqe.addr_or_splice_off_in.splice_off_in = from_offset.unwrap_or(u64::MAX);
            sqe.splice_fd_in_or_file_index_or_addr_len.splice_fd_in =
                splice_input(&mut dirs, from)?;
            sqe.len.len = len;
        }
        Request::Tee { from, to, len } => {
            // `io_tee_prep` refuses any offset.
            sqe.opcode = IoringOp::Tee;
            set_target(sqe, to);
            sqe.splice_fd_in_or_file_index_or_addr_len.splice_fd_in =
                splice_input(&mut dirs, from)?;
            sqe.len.len = len;
        }
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => return Err(Start::Declined),
        #[cfg(feature = "compression")]
        Request::Compression(_) => return Err(Start::Declined),
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => return Err(Start::Declined),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => return Err(Start::Declined),
        Request::Read { .. }
        | Request::Write { .. }
        | Request::ReadDirect { .. }
        | Request::WriteDirect { .. }
        | Request::Readv { .. }
        | Request::Writev { .. }
        | Request::ReadvDirect { .. }
        | Request::WritevDirect { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::TlsSend { .. }
        | Request::TlsRecv { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::Shutdown { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::Truncate { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::FileAdvise { .. }
        | Request::SyncFileRange { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::FGetXattr { .. }
        | Request::FSetXattr { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. }
        | Request::FsSync { .. }
        | Request::RawFcntl { .. }
        | Request::RawIoctl { .. }
        | Request::RawUringCmd { .. }
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::I2cControl { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::WatchVnode { .. } => return Err(Start::Declined),
    }
    Ok(dirs)
}

/// Fills a `madvise` entry (`io_madvise_prep`): the range in `addr` and
/// `len`, the advice in the `fadvise_advice` field. rustix types that
/// field as `posix_fadvise` advice, so the `MADV_*` value goes through its
/// plain 32-bit view. Never a fixed buffer: `buf_index` must stay zero.
const fn set_advice(sqe: &mut io_uring_sqe, buf: RawBuf, advice: crate::op::Advice) {
    sqe.opcode = IoringOp::Madvise;
    sqe.fd = -1;
    sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(buf.ptr.as_ptr().cast());
    sqe.len.len = buf.len;
    sqe.op_flags.poll32_events = crate::num::madvise_code(super::unix::advice(advice));
}

/// The number a splice or tee reads from. The kernel looks the input up
/// only when the operation runs, after `submit` has returned, so the entry
/// names a reference held until its completion; never a fixed-file index
/// (`SPLICE_F_FD_IN_FIXED` is looked up just as late).
fn splice_input(held: &mut Dirs, from: Target<'_>) -> Result<RawFd, Start> {
    let [first, _] = held;
    let input = hold(first, Some(from))?;
    Ok(input.map_or(-1, |input| input.borrow().as_raw_fd()))
}

/// Stores in `held` the reference that keeps `dir` open for the entry.
fn hold<'h>(
    held: &'h mut Option<HeldDescriptor>,
    dir: Option<Target<'_>>,
) -> Result<Option<&'h HeldDescriptor>, Start> {
    let Some(dir) = dir else {
        return Ok(None);
    };
    let descriptor = dir.persist().map_err(Start::Rejected)?;
    Ok(Some(held.insert(descriptor)))
}

fn set_target(sqe: &mut io_uring_sqe, target: Target<'_>) {
    if let Some(registered) = target.registered
        && let Attachment::Fixed(index) = registered.attachment
    {
        // The kernel skips the descriptor-table lookup and its reference
        // count; the table holds the file.
        sqe.fd = index;
        sqe.flags |= IoringSqeFlags::FIXED_FILE;
    } else {
        sqe.fd = target.descriptor.as_raw_fd();
    }
}

/// Fills an `IORING_OP_URING_CMD` entry: the command number, its 16 bytes
/// (`addr3` and the pad after it, as the kernel's `cmd` area), and the
/// buffer, if any, in `addr` and `len`.
fn set_uring_cmd(
    sqe: &mut io_uring_sqe,
    target: Target<'_>,
    cmd_op: u32,
    cmd: [u8; 16],
    buf: Option<RawBuf>,
) {
    sqe.opcode = IoringOp::UringCmd;
    set_target(sqe, target);
    sqe.off_or_addr2.cmd_op.cmd_op = cmd_op;
    if let Some(buf) = buf {
        sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(buf.ptr.as_ptr().cast());
        sqe.len.len = buf.len;
    }
    let [a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7] = cmd;
    let mut area = rustix::io_uring::addr3_struct::default();
    area.addr3 = u64::from_ne_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    area.__pad2 = [u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7])];
    sqe.addr3_or_cmd.addr3 = area;
}

fn set_transfer(sqe: &mut io_uring_sqe, address: NonNull<u8>, len: u32, offset: Option<u64>) {
    sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(address.as_ptr().cast());
    sqe.len.len = len;
    // An offset of -1 means "use and advance the file position".
    sqe.off_or_addr2.off = offset.unwrap_or(u64::MAX);
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/unit/linux/sys/uring.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../../tests/kani/linux/sys/uring.rs"]
mod proofs;

#[cfg(all(test, not(miri)))]
#[path = "../../tests/support/linux/uring.rs"]
mod test_support;
