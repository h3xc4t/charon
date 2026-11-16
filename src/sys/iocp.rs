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
//! Each operation's `OVERLAPPED` lives in its own heap allocation, so its
//! address is stable until the completion packet arrives. Packets whose
//! `OVERLAPPED` this driver did not issue (an application still using a
//! handle after unregistering it) are ignored.
//!
//! Timers are a queue of deadlines driving the wait timeout; wakeups are
//! posted packets. Neither uses a handle.
//!
//! Type-checked for Windows; not executed by the test suite, which runs on
//! Linux.

use core::ptr;
use std::collections::{HashMap, VecDeque};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::sync::Arc;

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_MODE_INFORMATION, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
    FileModeInformation, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, GetLastError, INVALID_HANDLE_VALUE, RtlNtStatusToDosError, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, IO_STATUS_BLOCK, OVERLAPPED,
    OVERLAPPED_ENTRY, PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Threading::INFINITE;

use super::{Driver as DriverTrait, Event, Request, Start, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::SyscallOpKind;
use crate::timers::Timers;

/// Completion key of packets for operations on associated handles.
const IO_KEY: usize = 1;
/// Completion key of wakeup packets.
const WAKE_KEY: usize = 2;

/// Most packets taken from the port per wait.
const ENTRIES: u32 = 64;

/// Creates the completion port.
pub(crate) fn notifier() -> Result<OwnedHandle, Error> {
    // SAFETY: creating a new port; no handle is associated.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
    if port.is_null() {
        return Err(Error::last_win32());
    }
    // SAFETY: a new handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(port) })
}

/// Posts a wakeup packet. Safe to call from any thread.
pub(crate) fn notify(port: &OwnedHandle) {
    // SAFETY: the port is valid; the packet carries no OVERLAPPED.
    let _ = unsafe { PostQueuedCompletionStatus(port.as_raw_handle(), 0, WAKE_KEY, ptr::null()) };
}

/// One operation's kernel-visible state. `overlapped` comes first so a
/// packet's `OVERLAPPED` pointer is also a pointer to the whole value.
#[repr(C)]
struct Op {
    overlapped: OVERLAPPED,
    cookie: CompletionCookie,
    /// Keeps the handle open while the kernel uses it.
    handle: Arc<OwnedHandle>,
}

/// The completion-port driver.
pub(crate) struct Driver<'env> {
    port: BorrowedHandle<'env>,
    /// Address of each live `Op`, with its cookie.
    ops: HashMap<usize, CompletionCookie>,
    /// Raw cookie to `Op`, for cancellation.
    by_cookie: HashMap<u64, *mut Op>,
    timers: Timers,
    /// Results known without a packet (immediate failures, cancellations).
    ready: VecDeque<Event>,
    entries: Vec<OVERLAPPED_ENTRY>,
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("iocp::Driver")
            .field("port", &self.port)
            .field("ops", &self.ops.len())
            .finish_non_exhaustive()
    }
}

impl<'env> Driver<'env> {
    pub(crate) fn new(port: BorrowedHandle<'env>) -> Self {
        Self {
            port,
            ops: HashMap::new(),
            by_cookie: HashMap::new(),
            timers: Timers::default(),
            ready: VecDeque::new(),
            entries: Vec::with_capacity(ENTRIES as usize),
        }
    }

    /// Associates a registered handle with the port if it was opened for
    /// overlapped I/O. Returns whether it was associated.
    pub(crate) fn associate(&mut self, handle: &Arc<OwnedHandle>) -> Result<bool, Error> {
        let raw = handle.as_raw_handle();
        if is_synchronous(raw) {
            return Ok(false);
        }
        // SAFETY: both handles are valid; associating does not transfer
        // ownership.
        let port = unsafe { CreateIoCompletionPort(raw, self.port.as_raw_handle(), IO_KEY, 0) };
        if port.is_null() {
            return Err(Error::last_win32());
        }
        Ok(true)
    }
}

/// Whether a handle was opened for synchronous I/O. A handle whose mode
/// cannot be read is treated as synchronous, so it is never associated.
fn is_synchronous(handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    let mut status = IO_STATUS_BLOCK::default();
    let mut info = FILE_MODE_INFORMATION::default();
    // SAFETY: both out-parameters are valid for writes of their size.
    let result = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut status,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_MODE_INFORMATION>()).unwrap_or(u32::MAX),
            FileModeInformation,
        )
    };
    result < 0 || info.Mode & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::WinIocp
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        matches!(
            kind,
            SyscallOpKind::Read
                | SyscallOpKind::Write
                | SyscallOpKind::Timeout
                | SyscallOpKind::AsyncCancel
        )
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf, offset, read) = match *request {
            Request::Read {
                target,
                buf,
                offset,
            } => (target, buf, offset, true),
            Request::Write {
                target,
                buf,
                offset,
            } => (target, buf, offset, false),
            Request::Timeout { duration } => {
                self.timers.add(cookie, duration);
                return Start::Accepted;
            }
            Request::FsSync { .. } => return Start::Declined,
        };
        let Some(registered) = target.registered.filter(|registered| registered.associated) else {
            return Start::Declined;
        };
        // An overlapped handle has no file position; refuse rather than
        // pick an offset for the caller.
        if offset.is_none() && super::windows::is_disk(target.descriptor).unwrap_or(true) {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        }

        let mut overlapped = OVERLAPPED::default();
        if let Some(offset) = offset {
            // Splitting the offset into its two halves.
            overlapped.Anonymous.Anonymous.Offset = (offset & 0xFFFF_FFFF) as u32;
            overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        }
        let op = Box::into_raw(Box::new(Op {
            overlapped,
            cookie,
            handle: Arc::clone(&registered.descriptor),
        }));
        let handle = target.descriptor.as_raw_handle();
        // SAFETY: the handle is valid, the buffer is in flight until the
        // packet arrives, and `op` stays allocated until then.
        let ok = unsafe {
            let overlapped = &raw mut (*op).overlapped;
            if read {
                ReadFile(
                    handle,
                    buf.ptr.as_ptr(),
                    buf.len,
                    ptr::null_mut(),
                    overlapped,
                )
            } else {
                WriteFile(
                    handle,
                    buf.ptr.as_ptr(),
                    buf.len,
                    ptr::null_mut(),
                    overlapped,
                )
            }
        };
        if ok == 0 {
            // SAFETY: reads thread-local state only.
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                // Failed at once: no packet will be queued.
                // SAFETY: `op` came from `Box::into_raw` above and the
                // kernel does not hold it.
                drop(unsafe { Box::from_raw(op) });
                self.ready.push_back(Event {
                    cookie,
                    result: super::windows::eof_as_zero(code),
                });
                return Start::Accepted;
            }
        }
        // Success or pending: a packet will be queued either way, since
        // completion-on-success skipping is not enabled.
        self.ops.insert(op as usize, cookie);
        self.by_cookie.insert(cookie.raw_value(), op);
        Start::Accepted
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(&op) = self.by_cookie.get(&cookie.raw_value()) {
            // SAFETY: `op` is live until its packet is processed; the
            // result is ignored because the packet arrives either way.
            let _ =
                unsafe { CancelIoEx((*op).handle.as_raw_handle(), &raw const (*op).overlapped) };
        } else if self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.extend(self.ready.drain(..));
        self.timers.expire(out);
        let timeout = if wait == Wait::Yes && out.is_empty() {
            self.timers.next_timeout().map_or(INFINITE, |timeout| {
                // Round up so a timer is never reported early.
                let millis = timeout.as_nanos().div_ceil(1_000_000);
                u32::try_from(millis)
                    .unwrap_or(INFINITE - 1)
                    .min(INFINITE - 1)
            })
        } else {
            0
        };

        self.entries.clear();
        self.entries
            .resize_with(ENTRIES as usize, OVERLAPPED_ENTRY::default);
        let mut removed = 0_u32;
        // SAFETY: `entries` has room for `ENTRIES` entries.
        let ok = unsafe {
            GetQueuedCompletionStatusEx(
                self.port.as_raw_handle(),
                self.entries.as_mut_ptr(),
                ENTRIES,
                &raw mut removed,
                timeout,
                0,
            )
        };
        if ok == 0 {
            // SAFETY: reads thread-local state only.
            let code = unsafe { GetLastError() };
            if code != WAIT_TIMEOUT {
                return Err(Error::from_win32(code));
            }
            removed = 0;
        }

        for index in 0..removed as usize {
            let entry = self.entries[index];
            if entry.lpCompletionKey != IO_KEY {
                continue;
            }
            let Some(cookie) = self.ops.remove(&(entry.lpOverlapped as usize)) else {
                continue;
            };
            self.by_cookie.remove(&cookie.raw_value());
            // SAFETY: the packet is the operation's last use of `op`, which
            // came from `Box::into_raw` in `start`.
            let op = unsafe { Box::from_raw(entry.lpOverlapped.cast::<Op>()) };
            // The NTSTATUS sits in the low 32 bits of `Internal`.
            let status = u32::try_from(op.overlapped.Internal & 0xFFFF_FFFF)
                .unwrap_or(u32::MAX)
                .cast_signed();
            let result = if status >= 0 {
                Ok(entry.dwNumberOfBytesTransferred)
            } else {
                // SAFETY: a pure status conversion.
                super::windows::eof_as_zero(unsafe { RtlNtStatusToDosError(status) })
            };
            out.push_back(Event { cookie, result });
        }
        self.timers.expire(out);
        Ok(())
    }
}
