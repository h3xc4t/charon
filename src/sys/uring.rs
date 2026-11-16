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

use core::ffi::c_void;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use std::collections::VecDeque;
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
        NonNull::new(base)
            .map(|base| Self { base, len })
            .ok_or(Errno::NOMEM)
    }

    /// Pointer to a `T` located `offset` bytes into the mapping.
    fn at<T>(&self, offset: u32) -> *mut T {
        debug_assert!(offset as usize + size_of::<T>() <= self.len);
        // SAFETY: the kernel-provided offset lies inside the mapping.
        unsafe { self.base.as_ptr().byte_add(offset as usize).cast() }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base..base + len` is the mapping created in `new`, and no
        // reference into it outlives the `Ring` that owns this value.
        let _ = unsafe { munmap(self.base.as_ptr(), self.len) };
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

        let sq_len = params.sq_off.array as usize + params.sq_entries as usize * size_of::<u32>();
        let cq_len =
            params.cq_off.cqes as usize + params.cq_entries as usize * size_of::<io_uring_cqe>();
        let entries_len = params.sq_entries as usize * size_of::<io_uring_sqe>();

        let sq_map = Mapping::new(&fd, sq_len, OFF_SQ_RING)?;
        let cq_map = Mapping::new(&fd, cq_len, OFF_CQ_RING)?;
        let entries_map = Mapping::new(&fd, entries_len, OFF_SQES)?;

        // SAFETY: both masks are plain `u32`s the kernel initialised inside
        // the mappings.
        let (sq_mask, cq_mask) = unsafe {
            (
                sq_map.at::<u32>(params.sq_off.ring_mask).read(),
                cq_map.at::<u32>(params.cq_off.ring_mask).read(),
            )
        };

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
            ops: [ProbeOp {
                op: 0,
                resv: 0,
                flags: 0,
                resv2: 0,
            }; 256],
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
        for op in &probe.ops[..usize::from(probe.ops_len)] {
            supported[usize::from(op.op)] = op.flags & IoringOpFlags::SUPPORTED.bits() != 0;
        }
        Ok(supported)
    }

    fn is_cq_empty(&self) -> bool {
        // SAFETY: head and tail point at live `u32`s in the CQ mapping.
        let (head, tail) = unsafe { (&*self.cq_head, &*self.cq_tail) };
        head.load(Ordering::Relaxed) == tail.load(Ordering::Acquire)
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
        // SAFETY: `sq_flags` points at a live `u32` in the SQ mapping.
        let flags = unsafe { &*self.sq_flags }.load(Ordering::Relaxed);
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
        // SAFETY: head and tail point at live `u32`s in the SQ mapping.
        let (head, tail) = unsafe { (&*self.sq_head, &*self.sq_tail) };
        let start = tail.load(Ordering::Relaxed);
        if start.wrapping_sub(head.load(Ordering::Acquire)) >= self.sq_entries {
            return Err(Errno::BUSY);
        }

        let index = start & self.sq_mask;
        // SAFETY: `index` is below the entry count of both arrays, and the
        // kernel does not read the slot before the tail moves past it.
        unsafe {
            self.sqes.add(index as usize).write(sqe);
            self.sq_array.add(index as usize).write(index);
        }
        tail.store(start.wrapping_add(1), Ordering::Release);

        let entered = self.enter(1, 0);
        if head.load(Ordering::Acquire) == start {
            // Not consumed: take the entry back so it is never submitted
            // behind the caller's back.
            tail.store(start, Ordering::Release);
            return Err(entered.err().unwrap_or(Errno::AGAIN));
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<(u64, i32)> {
        // SAFETY: head and tail point at live `u32`s in the CQ mapping.
        let (head, tail) = unsafe { (&*self.cq_head, &*self.cq_tail) };
        let at = head.load(Ordering::Relaxed);
        if at == tail.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: the kernel published this entry by advancing the tail and
        // will not rewrite it until the head moves past it.
        let entry = unsafe {
            let cqe = self.cqes.add((at & self.cq_mask) as usize);
            ((*cqe).user_data.u64_(), (*cqe).res)
        };
        head.store(at.wrapping_add(1), Ordering::Release);
        Some(entry)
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
        if !opcodes[IoringOp::PollAdd as usize] || !opcodes[IoringOp::AsyncCancel as usize] {
            return Err(Errno::NOSYS.into());
        }
        let mut driver = Self {
            ring,
            opcodes,
            eventfd,
            wake_armed: false,
            #[cfg(test)]
            declined: None,
        };
        driver.arm_wake();
        Ok(driver)
    }

    /// Operations that may be in flight at once. Each produces one
    /// completion entry, plus one if it is cancelled; two entries are kept
    /// for the wakeup poll. Capping in-flight operations this way means the
    /// kernel never has to hold a completion back.
    pub(crate) fn capacity(&self) -> u32 {
        (self.ring.cq_entries.saturating_sub(2) / 2).max(1)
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

    fn opcode_supported(&self, op: IoringOp) -> bool {
        self.opcodes[op as usize]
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
        let mut timespec = KernelTimespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match *request {
            Request::Read {
                target,
                buf,
                offset,
            } => {
                sqe.opcode = IoringOp::Read;
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::Write {
                target,
                buf,
                offset,
            } => {
                sqe.opcode = IoringOp::Write;
                set_target(&mut sqe, target);
                set_transfer(&mut sqe, buf.ptr, buf.len, offset);
            }
            Request::FsSync { target, data_only } => {
                sqe.opcode = IoringOp::Fsync;
                set_target(&mut sqe, target);
                sqe.op_flags.fsync_flags = if data_only {
                    IoringFsyncFlags::DATASYNC
                } else {
                    IoringFsyncFlags::empty()
                };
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
        let mut sqe = io_uring_sqe {
            opcode: IoringOp::AsyncCancel,
            fd: -1,
            ..Default::default()
        };
        sqe.addr_or_splice_off_in.user_data = io_uring_user_data::from_u64(cookie.raw_value());
        sqe.op_flags.cancel_flags = IoringAsyncCancelFlags::empty();
        sqe.user_data =
            io_uring_user_data::from_u64(CompletionCookie::internal(CANCEL).raw_value());
        // SAFETY: the SQE contains no pointers. If it cannot be queued the
        // operation simply runs to its natural end.
        let _ = unsafe { self.ring.push(sqe) };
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
            if cookie.is_internal() {
                if cookie.kind_index() == WAKE {
                    self.wake_armed = false;
                    self.drain_wake();
                }
                continue;
            }
            let result = match u32::try_from(res) {
                Ok(transferred) => Ok(transferred),
                // A timeout that ran its full course reports ETIME.
                Err(_)
                    if cookie.kind() == Some(SyscallOpKind::Timeout)
                        && res == -Errno::TIME.raw_os_error() =>
                {
                    Ok(0)
                }
                Err(_) => Err(Errno::from_raw_os_error(-res).into()),
            };
            out.push_back(Event { cookie, result });
        }
        self.arm_wake();
        Ok(())
    }
}

/// The `io_uring` opcode that implements `kind`, for the kinds this driver
/// submits.
const fn opcode(kind: SyscallOpKind) -> Option<IoringOp> {
    match kind {
        SyscallOpKind::Read => Some(IoringOp::Read),
        SyscallOpKind::Write => Some(IoringOp::Write),
        SyscallOpKind::FsSync => Some(IoringOp::Fsync),
        SyscallOpKind::Timeout => Some(IoringOp::Timeout),
        SyscallOpKind::AsyncCancel => Some(IoringOp::AsyncCancel),
        _ => None,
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
