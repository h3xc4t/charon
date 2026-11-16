//! Linux `io_uring` driver.
//!
//! Every `start` enters the kernel once, so the kernel holds its own
//! reference to the target file before `start` returns; a borrowed
//! descriptor may be closed afterwards (pinned by the
//! `target_may_be_closed_once_submitted` engine test). Batching several
//! operations into one kernel entry would need targets the kernel can hold
//! without that borrow.
//!
//! Wakeups from blocking-pool workers arrive through an eventfd that is
//! watched by a single-shot `IORING_OP_POLL_ADD`, re-armed after each
//! wakeup. The poll references no user memory, so tearing down the ring
//! with it pending is harmless.
#![allow(unsafe_code, reason = "io_uring ring mappings and system calls")]

use alloc::collections::VecDeque;
use core::ffi::c_void;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::io_uring::{
    IoringAsyncCancelFlags, IoringEnterFlags, IoringFsyncFlags, IoringOp, IoringOpFlags,
    IoringRegisterOp, IoringSqFlags, io_uring_cqe, io_uring_enter, io_uring_params, io_uring_ptr,
    io_uring_register, io_uring_setup, io_uring_sqe, io_uring_user_data,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

use super::{Driver as DriverTrait, Event, Request, Start, Target, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::Error;
use crate::num::usize_from;
use crate::op::SyscallOpKind;

/// Offsets of the three ring mappings, from `<linux/io_uring.h>`.
const OFF_SQ_RING: u64 = rustix::io_uring::IORING_OFF_SQ_RING;
const OFF_CQ_RING: u64 = rustix::io_uring::IORING_OFF_CQ_RING;
const OFF_SQES: u64 = rustix::io_uring::IORING_OFF_SQES;

/// `struct __kernel_timespec`.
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
    fn new(entries: u32) -> Result<Self, Errno> {
        let mut params = io_uring_params::default();
        // SAFETY: `params` is a valid, zeroed parameter block; no flags are
        // set, so the call has no effect beyond creating the ring.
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

    fn cq_overflowed(&self) -> bool {
        let flags = self.sq_flags().load(Ordering::Relaxed);
        flags & IoringSqFlags::CQ_OVERFLOW.bits() != 0
    }

    /// Queues `sqe` and hands it to the kernel before returning.
    ///
    /// On `Err` the kernel has not consumed the entry and holds none of the
    /// pointers in it.
    ///
    /// # Safety
    ///
    /// Memory the SQE points at must stay valid until the operation's CQE
    /// has been popped (or, on `Err`, until this call returns).
    unsafe fn push(&mut self, sqe: io_uring_sqe) -> Result<(), Errno> {
        let start = self.sq_tail().load(Ordering::Relaxed);
        // Acquire pairs with the kernel's release when it consumes entries.
        if start.wrapping_sub(self.sq_head().load(Ordering::Acquire)) >= self.sq_entries {
            return Err(Errno::BUSY);
        }

        let index = start & self.sq_mask;
        let slot = usize_from(index);
        // SAFETY: `index` is below the entry count of the SQE array, and the
        // kernel does not read the slot before the tail moves past it.
        unsafe { self.sqes.wrapping_add(slot).write(sqe) };
        // SAFETY: as above, for the index array.
        unsafe { self.sq_array.wrapping_add(slot).write(index) };
        // Release publishes the entry to the kernel.
        self.sq_tail().store(start.wrapping_add(1), Ordering::Release);

        let entered = self.enter(1, 0);
        if self.sq_head().load(Ordering::Acquire) == start {
            // Not consumed: take the entry back so it is never submitted
            // behind the caller's back.
            self.sq_tail().store(start, Ordering::Release);
            return Err(entered.err().unwrap_or(Errno::AGAIN));
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<(u64, i32)> {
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
        Some((cqe.user_data.u64_(), cqe.res))
    }
}

/// Tags of the driver's own operations.
const CANCEL: u8 = 0;
const WAKE: u8 = 1;

/// `POLLIN`.
const POLLIN: u32 = 0x1;

/// The io_uring driver.
#[derive(Debug)]
pub(crate) struct Driver<'env> {
    ring: Ring,
    opcodes: [bool; 256],
    eventfd: BorrowedFd<'env>,
    /// Whether the eventfd poll is pending in the kernel.
    wake_armed: bool,
    #[cfg(test)]
    pub(crate) declined: Option<SyscallOpKind>,
}

impl<'env> Driver<'env> {
    /// Sets up a ring with `entries` submission entries and probes its
    /// opcodes.
    pub(crate) fn new(entries: u32, eventfd: BorrowedFd<'env>) -> Result<Self, Error> {
        let ring = Ring::new(entries.max(4))?;
        let opcodes = ring.supported_opcodes()?;
        let mut driver = Self {
            ring,
            opcodes,
            eventfd,
            wake_armed: false,
            #[cfg(test)]
            declined: None,
        };
        if !driver.opcode_supported(IoringOp::PollAdd)
            || !driver.opcode_supported(IoringOp::AsyncCancel)
        {
            return Err(Errno::NOSYS.into());
        }
        driver.arm_wake();
        Ok(driver)
    }

    /// Operations that may be in flight at once. Each produces one
    /// completion entry, plus one if it is cancelled; two entries are kept
    /// for the wakeup poll. Capping in-flight operations this way means the
    /// kernel never has to hold a completion back.
    pub(crate) fn capacity(&self) -> u32 {
        (self.ring.cq_entries.saturating_sub(2) >> 1_u32).max(1)
    }

    fn arm_wake(&mut self) {
        if self.wake_armed {
            return;
        }
        let mut sqe = io_uring_sqe {
            opcode: IoringOp::PollAdd,
            fd: self.eventfd.as_raw_fd(),
            ..Default::default()
        };
        sqe.op_flags.poll32_events = POLLIN;
        sqe.user_data = io_uring_user_data::from_u64(CompletionCookie::internal(WAKE).raw_value());
        // SAFETY: the SQE contains no pointers.
        self.wake_armed = unsafe { self.ring.push(sqe) }.is_ok();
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
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::LinuxIoUring
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        opcode(kind).is_some_and(|op| self.opcode_supported(op))
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        #[cfg(test)]
        if self.declined == Some(request.kind()) {
            return Start::Declined;
        }
        if !self.supports(request.kind()) {
            return Start::Declined;
        }

        let mut sqe = io_uring_sqe::default();
        // Read by the kernel while the SQE is prepared, i.e. inside `push`.
        let mut timespec = KernelTimespec { tv_sec: 0, tv_nsec: 0 };
        match *request {
            Request::Read { target, buf, offset } => {
                sqe.opcode = IoringOp::Read;
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::Write { target, buf, offset } => {
                sqe.opcode = IoringOp::Write;
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::FsSync { target, data_only } => {
                sqe.opcode = IoringOp::Fsync;
                set_target(&mut sqe, target);
                sqe.op_flags.fsync_flags =
                    if data_only { IoringFsyncFlags::DATASYNC } else { IoringFsyncFlags::empty() };
            }
            Request::Timeout { duration } => {
                timespec.tv_sec = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
                timespec.tv_nsec = i64::from(duration.subsec_nanos());
                sqe.opcode = IoringOp::Timeout;
                sqe.fd = -1;
                sqe.addr_or_splice_off_in.addr = io_uring_ptr::new((&raw mut timespec).cast());
                sqe.len.len = 1;
            }
        }
        sqe.user_data = io_uring_user_data::from_u64(cookie.raw_value());

        // SAFETY: buffers the SQE points at are owned by the engine's slot
        // until this operation's CQE is reported; `timespec` lives until
        // `push` returns, which is after the kernel copied it.
        match unsafe { self.ring.push(sqe) } {
            Ok(()) => Start::Accepted,
            Err(errno) => Start::Rejected(errno.into()),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let mut sqe = io_uring_sqe { opcode: IoringOp::AsyncCancel, fd: -1, ..Default::default() };
        sqe.addr_or_splice_off_in.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        sqe.op_flags.cancel_flags = IoringAsyncCancelFlags::empty();
        sqe.user_data =
            io_uring_user_data::from_u64(CompletionCookie::internal(CANCEL).raw_value());
        // SAFETY: the SQE contains no pointers.
        let queued = unsafe { self.ring.push(sqe) };
        // If it cannot be queued the operation runs to its natural end.
        queued.ok();
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        self.arm_wake();
        if wait == Wait::Yes && self.ring.is_cq_empty() {
            self.ring.enter(0, 1)?;
        } else if self.ring.cq_overflowed() {
            // Completions the kernel had to hold back are only moved into
            // the ring on entry.
            self.ring.enter(0, 0)?;
        }
        while let Some((user_data, res)) = self.ring.pop() {
            let cookie = CompletionCookie::new_with_raw_value(user_data);
            if !cookie.is_internal() {
                out.push_back(Event { cookie, result: result_of(cookie, res) });
            } else if cookie.kind_index() == WAKE {
                self.wake_armed = false;
                self.drain_wake();
            }
        }
        self.arm_wake();
        Ok(())
    }
}

/// A completion entry's `res` as a result: bytes transferred, or the
/// negated `errno`.
fn result_of(cookie: CompletionCookie, res: i32) -> Result<u32, Error> {
    if let Ok(transferred) = u32::try_from(res) {
        return Ok(transferred);
    }
    let errno = Errno::from_raw_os_error(res.checked_neg().unwrap_or(i32::MAX));
    // A timeout that ran its full course reports ETIME.
    if cookie.kind() == Some(SyscallOpKind::Timeout) && errno == Errno::TIME {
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

/// The `io_uring` opcode that implements `kind`, for the kinds this driver
/// submits. Listed exhaustively, so a new operation kind must decide here.
const fn opcode(kind: SyscallOpKind) -> Option<IoringOp> {
    use SyscallOpKind as K;
    match kind {
        K::Read => Some(IoringOp::Read),
        K::Write => Some(IoringOp::Write),
        K::FsSync => Some(IoringOp::Fsync),
        K::Timeout => Some(IoringOp::Timeout),
        K::AsyncCancel => Some(IoringOp::AsyncCancel),
        K::ReadFixed
        | K::WriteFixed
        | K::ReadDirect
        | K::WriteDirect
        | K::Fallocate
        | K::OpenAt
        | K::Close
        | K::Statx
        | K::UnlinkAt
        | K::RenameAt
        | K::MkdirAt
        | K::WatchVnode
        | K::Socket
        | K::Accept
        | K::Connect
        | K::Send
        | K::Recv
        | K::SendZeroCopy
        | K::RecvZeroCopy
        | K::Shutdown
        | K::Splice
        | K::Tee
        | K::MsgRing
        | K::LinkTimeout
        | K::SignalWait
        | K::FutexWait
        | K::FutexWake
        | K::ResolveDns => None,
    }
}

fn set_target(sqe: &mut io_uring_sqe, target: Target<'_>) {
    // A registered target is the engine's own descriptor; the kernel's
    // fixed-file table is not used yet.
    sqe.fd = target.descriptor.as_raw_fd();
}

fn set_transfer(sqe: &mut io_uring_sqe, address: NonNull<u8>, len: u32, offset: Option<u64>) {
    sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(address.as_ptr().cast());
    sqe.len.len = len;
    // An offset of -1 means "use and advance the file position".
    sqe.off_or_addr2.off = offset.unwrap_or(u64::MAX);
}
