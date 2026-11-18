//! Windows I/O completion port driver.
//!
//! A completion port only receives packets for handles associated with it,
//! and that association is permanent. So the driver only serves handles the
//! engine owns: those registered with
//! [`Engine::register`](crate::engine::Engine::register) that were opened
//! for overlapped I/O. Handles opened for synchronous I/O would block in
//! `ReadFile`, so they are registered without association, and unregistered
//! handles are declined; the blocking pool takes the disk ones.
//!
//! The driver allocates one `OVERLAPPED` per engine slot when it is created.
//! An operation uses its slot's entry, so a packet's `OVERLAPPED` pointer
//! leads straight to the slot; packets whose `OVERLAPPED` lies outside the
//! array (an application still using a handle after unregistering it) are
//! ignored.
//!
//! Timers are a queue of deadlines driving the wait timeout; wakeups are
//! posted packets. Neither uses a handle.
//!
//! Signal waits are console control events (`sys::console`): the process's
//! console handler records the event as pending and posts a packet to the
//! port of every engine with a wait in flight; the driver then lets each
//! wait take a pending signal of its set, on its own thread, and writes
//! the wait's record there.
//!
//! Type-checked for Windows; not executed by the test suite, which runs on
//! Linux.
#![allow(unsafe_code, reason = "completion-port system calls and the OVERLAPPED array")]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, INVALID_HANDLE_VALUE, RtlNtStatusToDosError, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED, OVERLAPPED_ENTRY,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Threading::INFINITE;

use super::console;
use super::windows::{check, eof_as_zero, last_error, split_offset};
use super::{Attachment, Driver as DriverTrait, Event, Moved, RawBuf, Request, Start, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{SignalInfo, SignalSet, SyscallOpKind};
use crate::quirks::Quirks;
use crate::slots::BySlot;
use crate::timers::Timers;

/// Completion key of packets for operations on associated handles.
const IO_KEY: usize = 1;
/// Completion key of wakeup packets.
const WAKE_KEY: usize = 2;
/// Completion key of the console handler's wakeups (`sys::console`). The
/// driver needs no packet to find a signal (it checks the pending set on
/// every poll while it has waits); the packet only ends a blocking wait.
pub(crate) const SIGNAL_KEY: usize = 3;

/// Most packets taken from the port per wait: the length of the array on
/// `poll`'s stack the system fills, so no buffer is allocated or kept.
const ENTRIES: u32 = 64;

/// Creates the completion port.
pub(crate) fn notifier() -> Result<OwnedHandle, Error> {
    // SAFETY: creating a new port; no handle is associated.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
    if port.is_null() {
        return Err(Error::from_win32(last_error()));
    }
    // SAFETY: a new handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(port) })
}

/// Posts a wakeup packet. Safe to call from any thread.
pub(crate) fn notify(port: &OwnedHandle) {
    // SAFETY: the port is valid; the packet carries no OVERLAPPED.
    let posted =
        unsafe { PostQueuedCompletionStatus(port.as_raw_handle(), 0, WAKE_KEY, ptr::null()) };
    // A failed post means the port itself is broken, and the waiting
    // thread's own call reports that.
    check(posted).ok();
}

/// One `OVERLAPPED` per engine slot, allocated once.
///
/// The kernel writes into an entry while its operation is in flight, so the
/// array is never reached through a Rust reference, only through raw
/// pointers into the allocation.
#[derive(Debug)]
struct OverlappedArray {
    base: NonNull<OVERLAPPED>,
    len: usize,
}

impl OverlappedArray {
    fn new(len: usize) -> Self {
        let boxed: Box<[OVERLAPPED]> = (0..len).map(|_| OVERLAPPED::default()).collect();
        let raw: *mut [OVERLAPPED] = Box::into_raw(boxed);
        // `Box::into_raw` never returns null.
        let base = NonNull::new(raw.cast::<OVERLAPPED>()).unwrap_or(NonNull::dangling());
        Self { base, len }
    }

    /// The entry for slot `index`.
    fn get(&self, index: usize) -> Option<*mut OVERLAPPED> {
        (index < self.len).then(|| self.base.as_ptr().wrapping_add(index))
    }

    /// The slot whose entry `entry` points at, if it points into the array.
    fn index_of(&self, entry: *mut OVERLAPPED) -> Option<usize> {
        crate::num::element_index(
            self.base.as_ptr().addr(),
            entry.addr(),
            size_of::<OVERLAPPED>(),
            self.len,
        )
    }

    /// Frees the array.
    ///
    /// # Safety
    ///
    /// No operation may be in flight: the kernel must hold no pointer into
    /// the array.
    unsafe fn free(&mut self) {
        let raw = ptr::slice_from_raw_parts_mut(self.base.as_ptr(), self.len);
        // SAFETY: `raw` is the allocation from `new`, freed only here, and
        // the caller guarantees the kernel no longer uses it.
        drop(unsafe { Box::from_raw(raw) });
        self.len = 0;
    }
}

/// A signal wait: the signals it takes, and the room for the record of the
/// one it takes, which the engine keeps until the terminal event.
#[derive(Debug)]
struct Waiter {
    signals: SignalSet,
    out: RawBuf,
}

/// Writes the record of `info` to `out` and returns its length.
fn write_record(out: RawBuf, info: SignalInfo) -> u32 {
    // SAFETY: `out` is a `SignalBuf`'s record, allocated for one
    // `console::Record` (`SignalInfo`) and so aligned for it, which the
    // engine keeps alive and nothing else touches while the wait is in
    // flight.
    unsafe { out.ptr.cast::<console::Record>().write(info) };
    u32::try_from(console::RECORD_LEN).unwrap_or(0)
}

/// The completion-port driver.
pub(crate) struct Driver<'env> {
    port: BorrowedHandle<'env>,
    overlapped: OverlappedArray,
    /// Handles kept open for operations in flight, by engine slot.
    pending: BySlot<Arc<OwnedHandle>>,
    timers: Timers,
    /// Signal waits, by engine slot.
    waiters: BySlot<Waiter>,
    /// How many there are; while any is, the console handler wakes
    /// `port` (`console::listen`).
    waits: usize,
    /// From [`Config::quirks`](crate::engine::Config::quirks).
    quirks: Quirks,
    /// The console handler's state, in the engine's control block.
    console: &'env console::Block,
    /// Results known without a packet (immediate failures, cancellations).
    ready: VecDeque<Event>,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("iocp::Driver")
            .field("port", &self.port)
            .field("pending", &self.pending)
            .field("waiters", &self.waiters)
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(
        port: BorrowedHandle<'env>,
        capacity: usize,
        quirks: Quirks,
        console: &'env console::Block,
    ) -> Self {
        Self {
            port,
            overlapped: OverlappedArray::new(capacity),
            pending: BySlot::new(capacity),
            timers: Timers::new(capacity),
            waiters: BySlot::new(capacity),
            waits: 0,
            quirks,
            console,
            ready: VecDeque::with_capacity(capacity),
        }
    }

    /// Associates a registered handle with the port if it was opened for
    /// overlapped I/O. Returns whether it was associated.
    pub(crate) fn associate(&mut self, handle: &OwnedHandle) -> Result<bool, Error> {
        let raw = handle.as_raw_handle();
        // Only a handle known to be overlapped; one whose mode cannot be
        // read is not associated either.
        if super::windows::is_synchronous(raw) != Some(false) {
            return Ok(false);
        }
        // SAFETY: both handles are valid; associating does not transfer
        // ownership.
        let port = unsafe { CreateIoCompletionPort(raw, self.port.as_raw_handle(), IO_KEY, 0) };
        if port.is_null() {
            return Err(Error::from_win32(last_error()));
        }
        Ok(true)
    }

    fn start_timer(&mut self, cookie: CompletionCookie, duration: core::time::Duration) -> Start {
        if self.timers.add(cookie, duration) {
            Start::Accepted
        } else {
            Start::Rejected(Error::new(ErrorKind::Busy))
        }
    }

    /// Starts a signal wait, if `Config::quirks` has the opt-ins its set
    /// needs (Q3, Q4): has the console handler wake this port (and act on
    /// the ending events, under Q3), then takes a signal already
    /// pending, which no packet would report.
    fn start_signal_wait(
        &mut self,
        cookie: CompletionCookie,
        signals: SignalSet,
        out: RawBuf,
    ) -> Start {
        // Q3 and Q4: the opt-ins the set needs, all of them.
        if !self.quirks.contains(console::required(signals)) {
            return Start::Declined;
        }
        let ending = console::ending(signals);
        if self.waiters.insert(cookie, Waiter { signals, out }).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if self.waits == 0
            && let Err(error) = self.console.listen(console::port(self.port))
        {
            self.waiters.remove(cookie);
            return Start::Rejected(error);
        }
        self.waits = self.waits.saturating_add(1);
        if ending {
            self.console.arm(signals);
        }
        if let Some(event) = self.take(cookie) {
            self.ready.push_back(event);
        }
        Start::Accepted
    }

    /// Ends a wait's hold on the console handler, for its `signals`.
    fn release(&mut self, signals: SignalSet) {
        if console::ending(signals) {
            self.console.disarm(signals);
        }
        self.waits = self.waits.saturating_sub(1);
        if self.waits == 0 {
            self.console.unlisten(console::port(self.port));
        }
    }

    /// Ends the wait `cookie` with a pending signal of its set, if there
    /// is one.
    fn take(&mut self, cookie: CompletionCookie) -> Option<Event> {
        let waiter = self.waiters.get(cookie)?;
        let signal = self.console.take(waiter.signals)?;
        let len = write_record(waiter.out, SignalInfo { signal, origin: None });
        let waiter = self.waiters.remove(cookie)?;
        self.release(waiter.signals);
        Some(Event::new(cookie, Ok(len)))
    }

    /// Lets every signal wait take a pending signal of its set.
    fn on_signals(&mut self, out: &mut VecDeque<Event>) {
        for index in 0..self.waiters.capacity() {
            if self.waits == 0 {
                return;
            }
            let Some((cookie, _)) = self.waiters.get_slot(index) else {
                continue;
            };
            if let Some(event) = self.take(cookie) {
                out.push_back(event);
            }
        }
    }

    /// The `poll` timeout in milliseconds.
    fn timeout(&mut self, wait: Wait, idle: bool) -> u32 {
        if wait == Wait::No || !idle {
            return 0;
        }
        self.timers.next_timeout().map_or(INFINITE, |timeout| {
            // Round up so a timer is never reported early.
            let millis = timeout.as_nanos().div_ceil(1_000_000);
            u32::try_from(millis).unwrap_or(INFINITE).min(INFINITE.saturating_sub(1))
        })
    }

    /// Turns one dequeued packet into an event, if it is one of ours.
    fn on_packet(&mut self, entry: OVERLAPPED_ENTRY, out: &mut VecDeque<Event>) {
        if entry.lpCompletionKey != IO_KEY {
            return;
        }
        let Some(index) = self.overlapped.index_of(entry.lpOverlapped) else {
            return;
        };
        let Some((cookie, _handle)) = self.pending.remove_slot(index) else {
            return;
        };
        // SAFETY: the packet ends the operation, so the kernel has finished
        // writing the entry, which lies inside the array.
        let internal = unsafe { (*entry.lpOverlapped).Internal };
        // The NTSTATUS sits in the low 32 bits of `Internal`.
        let status = u32::try_from(internal & 0xFFFF_FFFF).unwrap_or(u32::MAX).cast_signed();
        let result = if status >= 0 {
            Ok(entry.dwNumberOfBytesTransferred)
        } else {
            // SAFETY: a pure status conversion.
            eof_as_zero(unsafe { RtlNtStatusToDosError(status) })
        };
        // An aborted or failed transfer still reports what it moved.
        let moved =
            NonZeroU32::new(entry.dwNumberOfBytesTransferred).map_or(Moved::Nothing, Moved::Bytes);
        out.push_back(Event { cookie, result, moved });
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        // Signal waits still in flight hold nothing of the kernel's; only
        // the handler's hold on the port, which must end before it closes.
        for index in 0..self.waiters.capacity() {
            if let Some((_, waiter)) = self.waiters.remove_slot(index) {
                self.release(waiter.signals);
            }
        }
        // With an operation still in flight the kernel may yet write into
        // the array: leak it rather than free it.
        if (0..self.overlapped.len).all(|index| self.pending.get_slot(index).is_none()) {
            // SAFETY: no operation is in flight.
            unsafe { self.overlapped.free() };
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::WinIocp
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(Backend::WinIocp, Os::Windows).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf, offset, read) = match *request {
            Request::Read { target, buf, offset } => (target, buf, offset, true),
            Request::Write { target, buf, offset } => (target, buf, offset, false),
            // A registered socket handle reads and writes like a pipe, and
            // Windows raises no signal for a vanished peer.
            Request::Recv { target, buf } => (target, buf, None, true),
            Request::Send { target, buf } => (target, buf, None, false),
            Request::Timeout { duration } => return self.start_timer(cookie, duration),
            // AcceptEx and ConnectEx are not wired up yet; socket
            // creation, shutdown and path operations would need the pool.
            Request::FsSync { .. }
            | Request::SendZeroCopy { .. }
            | Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemAdvise { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            // Only io_uring links operations; lookups go to the pool.
            | Request::LinkTimeout { .. }
            | Request::ResolveDns { .. } => return Start::Declined,
            Request::SignalWait { signals, out } => {
                return self.start_signal_wait(cookie, signals, out);
            }
        };
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        // An overlapped handle has no file position; refuse rather than
        // pick an offset for the caller.
        if offset.is_none() && super::windows::is_disk(target.descriptor).unwrap_or(true) {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        }
        let Some(entry) = self.overlapped.get(usize_from(cookie.slot().value())) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self.pending.insert(cookie, Arc::clone(&registered.descriptor)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }

        let mut overlapped = OVERLAPPED::default();
        let (low, high) = split_offset(offset.unwrap_or(0));
        overlapped.Anonymous.Anonymous.Offset = low;
        overlapped.Anonymous.Anonymous.OffsetHigh = high;
        // SAFETY: the slot's entry is not in use (its slot had no pending
        // operation) and lies inside the array.
        unsafe { entry.write(overlapped) };

        let handle = target.descriptor.as_raw_handle();
        let ok = if read {
            // SAFETY: the handle is valid, the buffer is in flight until the
            // packet arrives, and the entry stays allocated until then.
            unsafe { ReadFile(handle, buf.ptr.as_ptr(), buf.len, ptr::null_mut(), entry) }
        } else {
            // SAFETY: as for `ReadFile`.
            unsafe { WriteFile(handle, buf.ptr.as_ptr(), buf.len, ptr::null_mut(), entry) }
        };
        if ok == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                // Failed at once: no packet will be queued.
                self.pending.remove(cookie);
                self.ready.push_back(Event::new(cookie, eof_as_zero(code)));
            }
        }
        // Success or pending: a packet will be queued either way, since
        // completion-on-success skipping is not enabled.
        Start::Accepted
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(handle) = self.pending.get(cookie) {
            let Some(entry) = self.overlapped.get(usize_from(cookie.slot().value())) else {
                return;
            };
            // SAFETY: the handle is open and the entry is in use by this
            // operation until its packet is processed.
            let canceled = unsafe { CancelIoEx(handle.as_raw_handle(), entry) };
            // Not found means the operation is already completing; its
            // packet arrives either way.
            check(canceled).ok();
        } else if self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some(waiter) = self.waiters.remove(cookie) {
            self.release(waiter.signals);
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        self.timers.expire(out);
        let timeout = self.timeout(wait, out.is_empty());

        let mut removed = 0_u32;
        // On the stack, so the handlers can borrow the driver mutably.
        let mut entries = [OVERLAPPED_ENTRY::default(); usize_from(ENTRIES)];
        // SAFETY: `entries` has room for `ENTRIES` entries.
        let ok = unsafe {
            GetQueuedCompletionStatusEx(
                self.port.as_raw_handle(),
                entries.as_mut_ptr(),
                ENTRIES,
                &raw mut removed,
                timeout,
                0,
            )
        };
        if ok == 0 {
            let code = last_error();
            if code != WAIT_TIMEOUT {
                return Err(Error::from_win32(code));
            }
            removed = 0;
        }
        for &entry in entries.iter().take(usize_from(removed)) {
            self.on_packet(entry, out);
        }
        // The handler's packets only end the wait above: a signal that came
        // is in the pending set, checked whether or not a packet was seen.
        if self.waits > 0 {
            self.on_signals(out);
        }
        self.timers.expire(out);
        Ok(())
    }
}
