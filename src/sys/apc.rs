//! Windows alertable I/O (`ReadFileEx`, `WriteFileEx`): transfers on
//! overlapped handles that no completion port holds, which the port driver
//! declines.
//!
//! A completion routine is an asynchronous procedure call (APC): Windows
//! runs it on the thread that started the transfer, and only while that
//! thread waits alertably. The primary's blocking wait is alertable while
//! this driver is active, and [`Driver::poll`] adds a zero-length alertable
//! sleep for polls that do not block. Such a wait also runs APCs the
//! application queued to the engine's thread, so the driver starts only
//! behind [`Quirks::ALERTABLE_WAITS`](crate::quirks::Quirks::ALERTABLE_WAITS).
//!
//! A routine can run inside any alertable wait on this thread, also one the
//! application makes while the engine is idle. It therefore touches no
//! driver state: it fills in its slot's [`Record`] and links that record to
//! the finished list, both reached only through raw pointers.

use alloc::collections::VecDeque;
use core::ptr;
use std::os::windows::io::AsRawHandle as _;

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::{ReadFileEx, WriteFileEx};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Threading::SleepEx;

use super::iocp::RawArray;
use super::windows::{check, eof_as_zero, is_disk, is_synchronous, last_error, split_offset};
use super::{
    Attachment, Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Target, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::KindSet;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::SyscallOpKind;
use crate::slots::BySlot;

/// One transfer's `OVERLAPPED` and what its routine reports. Windows hands
/// the routine only the `OVERLAPPED`, so that comes first.
#[repr(C)]
struct Record {
    overlapped: OVERLAPPED,
    /// The driver's finished list.
    finished: *mut Finished,
    /// The next record on that list.
    next: *mut Self,
    cookie: u64,
    code: u32,
    transferred: u32,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            overlapped: OVERLAPPED::default(),
            finished: ptr::null_mut(),
            next: ptr::null_mut(),
            cookie: 0,
            code: ERROR_SUCCESS,
            transferred: 0,
        }
    }
}

/// The records whose routines have run, newest first.
struct Finished(*mut Record);

impl Default for Finished {
    fn default() -> Self {
        Self(ptr::null_mut())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Write,
}

#[derive(Debug)]
struct Pending {
    held: HeldDescriptor,
    op: Op,
}

pub(crate) struct Driver {
    /// One record per engine slot. Leaked with `finished` if a routine has
    /// yet to run when the driver drops.
    records: RawArray<Record>,
    finished: RawArray<Finished>,
    pending: BySlot<Pending>,
    in_flight: usize,
    /// Transfers that failed at once: no routine runs for them.
    ready: VecDeque<Event>,
    /// Off while a readiness adapter waits for the engine: its helper
    /// thread waits on the port, and an APC wakes only this thread.
    accepting: bool,
}

impl core::fmt::Debug for Driver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Driver").field("in_flight", &self.in_flight).finish_non_exhaustive()
    }
}

/// The completion routine of every transfer.
///
/// # Safety
///
/// Windows calls it with the `OVERLAPPED` of a [`Record`] that
/// [`Driver::issue`] filled in and that stays allocated until it has run.
unsafe extern "system" fn finished(code: u32, transferred: u32, overlapped: *mut OVERLAPPED) {
    let record = overlapped.cast::<Record>();
    // SAFETY: per the contract `record` is live, and only this thread
    // reaches it. The kernel is done with its `OVERLAPPED`.
    unsafe { (*record).code = code };
    // SAFETY: as above.
    unsafe { (*record).transferred = transferred };
    // SAFETY: as above; `issue` set the list, which lives as long.
    let list = unsafe { (*record).finished };
    // SAFETY: the list is live and only this thread reaches it.
    let next = unsafe { (*list).0 };
    // SAFETY: as for the other fields.
    unsafe { (*record).next = next };
    // SAFETY: as for the read.
    unsafe { (*list).0 = record };
}

impl Driver {
    pub(crate) fn new(capacity: usize) -> Result<Self, Error> {
        Ok(Self {
            records: RawArray::new(capacity)?,
            finished: RawArray::new(1)?,
            pending: BySlot::new(capacity)?,
            in_flight: 0,
            ready: crate::fallible::deque(capacity)?,
            accepting: true,
        })
    }

    /// Whether a poll could find something: nothing posts to the port for
    /// this driver.
    pub(crate) fn needs_poll(&self) -> bool {
        self.in_flight > 0 || !self.ready.is_empty()
    }

    /// Stops taking transfers while a readiness adapter waits elsewhere.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] with transfers in flight: their routines could
    /// not wake the adapter.
    pub(crate) fn suspend(&mut self) -> Result<(), Error> {
        if self.needs_poll() {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.accepting = false;
        Ok(())
    }

    pub(crate) const fn resume(&mut self) {
        self.accepting = true;
    }

    fn issue(
        &mut self,
        cookie: CompletionCookie,
        target: Target<'_>,
        buf: RawBuf,
        offset: Option<u64>,
        op: Op,
    ) -> Start {
        let unassociated =
            target.registered.is_none_or(|file| file.attachment == Attachment::Plain);
        if !self.accepting
            || !unassociated
            || is_synchronous(target.descriptor.as_raw_handle()) != Some(false)
            // An overlapped file has no current position.
            || (offset.is_none() && is_disk(target.descriptor).unwrap_or(true))
        {
            return Start::Declined;
        }
        let (Some(record), Some(list)) =
            (self.records.get(usize_from(cookie.slot().value())), self.finished.get(0))
        else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let held = match target.persist() {
            Ok(held) => held,
            // A socket, which only registration can keep open.
            Err(error) if error.kind() == ErrorKind::Unsupported => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        };
        let handle = held.borrow().as_raw_handle();
        let mut overlapped = OVERLAPPED::default();
        let (low, high) = split_offset(offset.unwrap_or(0));
        overlapped.Anonymous.Anonymous.Offset = low;
        overlapped.Anonymous.Anonymous.OffsetHigh = high;
        let filled =
            Record { overlapped, finished: list, cookie: cookie.raw_value(), ..Record::default() };
        // SAFETY: the slot is free, so no routine or kernel write can reach
        // its record, which lies inside the array.
        unsafe { record.write(filled) };
        if self.pending.insert(cookie, Pending { held, op }).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let entry = record.cast::<OVERLAPPED>();
        let started = match op {
            // SAFETY: the engine keeps the buffer, and this driver the handle
            // and the record, until the routine has run.
            Op::Read => unsafe {
                ReadFileEx(handle, buf.ptr.as_ptr(), buf.len, entry, Some(finished))
            },
            // SAFETY: as for reads, with an initialized source buffer.
            Op::Write => unsafe {
                WriteFileEx(handle, buf.ptr.as_ptr(), buf.len, entry, Some(finished))
            },
        };
        if started != 0 {
            self.in_flight = self.in_flight.saturating_add(1);
            return Start::Accepted;
        }
        // Nothing started, and no routine will run.
        let code = last_error();
        self.pending.remove(cookie);
        if code == ERROR_INVALID_PARAMETER {
            // The application bound the handle to a port of its own.
            return Start::Declined;
        }
        self.ready.push_back(Event::new(cookie, result(op, code, 0)));
        Start::Accepted
    }
}

fn result(op: Op, code: u32, transferred: u32) -> Result<u32, Error> {
    match (code, op) {
        (ERROR_SUCCESS, _) => Ok(transferred),
        (code, Op::Read) => eof_as_zero(code),
        (code, Op::Write) => Err(Error::from_win32(code)),
    }
}

impl DriverTrait for Driver {
    fn backend(&self) -> Backend {
        Backend::WinApc
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        KINDS.contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        match *request {
            Request::Read { target, buf, offset } => {
                self.issue(cookie, target, buf, offset, Op::Read)
            }
            Request::ReadDirect { target, buf, offset } => {
                self.issue(cookie, target, buf, Some(offset), Op::Read)
            }
            Request::Write { target, buf, offset } => {
                self.issue(cookie, target, buf, offset, Op::Write)
            }
            Request::WriteDirect { target, buf, offset } => {
                self.issue(cookie, target, buf, Some(offset), Op::Write)
            }
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => Start::Declined,
            Request::FsSync { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::SendHandles { .. }
            | Request::RecvHandles { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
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
            | Request::PollReady { .. }
            | Request::FenceWait { .. }
            | Request::WatchVnode { .. }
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
            | Request::ResolveDns { .. } => Start::Declined,
            #[cfg(charon_hazmat)]
            Request::DeviceIoControl { .. } => Start::Declined,
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let (Some(pending), Some(record)) =
            (self.pending.get(cookie), self.records.get(usize_from(cookie.slot().value())))
        else {
            return;
        };
        // SAFETY: the handle is open, and the record belongs to this
        // transfer until its routine has run and `poll` has taken it.
        let canceled = unsafe {
            CancelIoEx(pending.held.borrow().as_raw_handle(), record.cast_const().cast())
        };
        // Not found means the transfer has ended; its routine reports it.
        check(canceled).ok();
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        if self.in_flight > 0 {
            // SAFETY: runs the routines already queued to this thread, which
            // reach only records and the list.
            unsafe { SleepEx(0, 1) };
        }
        out.extend(self.ready.drain(..));
        let Some(list) = self.finished.get(0) else { return Ok(()) };
        // SAFETY: the list is live, and routines run only in alertable waits
        // on this thread.
        let mut next = unsafe { ptr::replace(list, Finished::default()) }.0;
        let first = out.len();
        while !next.is_null() {
            // SAFETY: a record on the list is live, and its routine has run.
            let record = unsafe { next.read() };
            next = record.next;
            let cookie = CompletionCookie::new_with_raw_value(record.cookie);
            let Some(pending) = self.pending.remove(cookie) else { continue };
            self.in_flight = self.in_flight.saturating_sub(1);
            out.push_back(Event::new(cookie, result(pending.op, record.code, record.transferred)));
        }
        // The list holds the newest first.
        if let Some(added) = out.make_contiguous().get_mut(first..) {
            added.reverse();
        }
        Ok(())
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if self.in_flight > 0 {
            // Engine teardown drains every transfer first. If it could not,
            // the kernel may still use a buffer, handle or record, and a
            // routine may still run: leak them.
            self.pending.leak();
            return;
        }
        // SAFETY: every routine has run, so nothing points into the arrays.
        unsafe { self.records.free() };
        // SAFETY: as above.
        unsafe { self.finished.free() };
    }
}

/// The kinds this driver takes.
const KINDS: KindSet = KindSet::of(&[
    SyscallOpKind::Read,
    SyscallOpKind::Write,
    SyscallOpKind::ReadDirect,
    SyscallOpKind::WriteDirect,
]);
