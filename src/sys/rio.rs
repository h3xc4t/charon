//! Windows Registered I/O (RIO) for `Send` and `Recv` on TCP sockets and
//! `SendMsg` / `RecvMsg` (plus connected `Send` / `Recv`) on UDP sockets
//! registered with [`Engine::register_for_rio`](crate::Engine::register_for_rio).
//!
//! A socket created with `WSA_FLAG_REGISTERED_IO` refuses ordinary
//! overlapped and blocking transfers (`WSAENOTSOCK`), so the engine routes
//! every transfer on it here and refuses what RIO cannot serve. Buffers must
//! lie in a slab registered with
//! [`Engine::register_slab`](crate::Engine::register_slab), which this driver
//! also registers with `RIORegisterBuffer`.
//!
//! The completion queue posts to the engine's completion port with the
//! ordinary wake key and a driver-owned `OVERLAPPED`; the IOCP primary
//! ignores such packets, and the engine drains this driver in `poll` on
//! every turn. RIO cannot cancel a single request: the engine closes the
//! socket instead (see `Engine::request_cancel`), and this driver only marks
//! the request so its aborted completion reports [`ErrorKind::Canceled`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsRawHandle as _, OwnedHandle};

use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IPPROTO_TCP, MSG_CTRUNC, MSG_TRUNC, RIO_BUF, RIO_BUFFERID,
    RIO_CORRUPT_CQ, RIO_CQ, RIO_EXTENSION_FUNCTION_TABLE, RIO_IOCP_COMPLETION, RIO_MAX_CQ_SIZE,
    RIO_NOTIFICATION_COMPLETION, RIO_NOTIFICATION_COMPLETION_0, RIO_NOTIFICATION_COMPLETION_0_1,
    RIO_RQ, RIORESULT, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER, SOCK_STREAM, SOCKADDR_INET,
    SOCKET, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSA_FLAG_REGISTERED_IO, WSAEALREADY,
    WSAEMSGSIZE, WSAENOBUFS, WSAGetLastError, WSAID_MULTIPLE_RIO, WSAIoctl, WSASocketW,
    closesocket,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use super::windows::message::{self, RioControl};
use super::{
    Attachment, Driver as DriverTrait, Event, RawBuf, RecvMsg, Request, SendMsg, Start, Target,
    Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::net::{ReceiveControl, ReceivedControl, ReceivedMessage};
use crate::op::{OwnedDescriptor, SyscallOpKind};
use crate::resource::ResourceKind;
use crate::slots::BySlot;

/// `RIO_INVALID_BUFFERID` from `mswsockdef.h`; `windows-sys` omits it.
const INVALID_BUFFERID: RIO_BUFFERID = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Send,
    Recv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferKind {
    Stream,
    SendMsg,
    RecvMsg { wants_control: bool },
}

/// A slab registered with `RIORegisterBuffer`, and what is outstanding on it.
#[derive(Debug)]
struct Buffer {
    base: usize,
    len: usize,
    id: RIO_BUFFERID,
    sends: u32,
    recvs: u32,
}

impl Buffer {
    /// Whether an operation of `op` may start on this registration now. A
    /// send reserves the whole registration; a receive waits only for sends.
    const fn admits(&self, op: Op) -> bool {
        match op {
            Op::Send => self.sends == 0 && self.recvs == 0,
            Op::Recv => self.sends == 0,
        }
    }

    const fn count(&mut self, op: Op) -> &mut u32 {
        match op {
            Op::Send => &mut self.sends,
            Op::Recv => &mut self.recvs,
        }
    }
}

/// Per-slot registered metadata for `RIOSendEx` (separate registration from
/// receives so concurrent sends and receives never share a `RIO_BUFFERID`).
#[repr(C)]
#[derive(Default)]
struct SendMeta {
    control: RioControl,
    address: SOCKADDR_INET,
}

/// Per-slot registered metadata for `RIOReceiveEx`.
#[repr(C)]
#[derive(Default)]
struct RecvMeta {
    control: RioControl,
    address: SOCKADDR_INET,
    flags: u32,
}

/// Driver-owned per-slot array registered once with `RIORegisterBuffer`.
/// Kept as a raw pointer so no `Box` asserts uniqueness while the kernel
/// reads or writes an active slot.
struct RegisteredMeta<T> {
    ptr: NonNull<T>,
    len: usize,
    id: RIO_BUFFERID,
}

impl<T: Default> RegisteredMeta<T> {
    fn new(
        capacity: usize,
        register: unsafe extern "system" fn(*const u8, u32) -> RIO_BUFFERID,
    ) -> Result<Self, Error> {
        let byte_len = capacity
            .checked_mul(size_of::<T>())
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut items = crate::fallible::vec(capacity)?;
        for _ in 0..capacity {
            items.push(T::default());
        }
        let raw = Box::into_raw(items.into_boxed_slice()).cast::<T>();
        let Some(ptr) = NonNull::new(raw) else {
            return Err(Error::new(ErrorKind::Other));
        };
        // SAFETY: `ptr` owns `capacity` initialized `T` values (`byte_len`
        // bytes) and stays allocated until `destroy` deregisters `id`.
        let id = unsafe { register(ptr.as_ptr().cast(), byte_len) };
        if id == INVALID_BUFFERID {
            let error = last_wsa_error();
            // SAFETY: registration failed, so nothing else holds `ptr`.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr.as_ptr(), capacity)) });
            return Err(error);
        }
        Ok(Self { ptr, len: capacity, id })
    }

    fn slot_ptr(&self, slot: usize) -> Option<*mut T> {
        (slot < self.len).then(|| self.ptr.as_ptr().wrapping_add(slot))
    }

    fn field_buf(&self, slot: usize, field_offset: usize, field_len: u32) -> Option<RIO_BUF> {
        if slot >= self.len {
            return None;
        }
        let offset = slot
            .checked_mul(size_of::<T>())?
            .checked_add(field_offset)
            .and_then(|off| u32::try_from(off).ok())?;
        Some(RIO_BUF { BufferId: self.id, Offset: offset, Length: field_len })
    }

    /// # Safety
    ///
    /// No in-flight RIO request references this buffer registration.
    unsafe fn destroy(self, deregister: Option<unsafe extern "system" fn(RIO_BUFFERID)>) {
        if let Some(deregister) = deregister {
            // SAFETY: caller guarantees no in-flight request uses `self.id`.
            unsafe { deregister(self.id) };
        }
        // SAFETY: allocated by `Box::into_raw(vec.into_boxed_slice())` with
        // length `self.len`, and deregistered above.
        drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len)) });
    }
}

#[derive(Debug)]
struct Pending {
    buffer: Option<usize>,
    op: Op,
    kind: TransferKind,
    len: u32,
    canceling: bool,
}

/// What a completion reports for one stream transfer or datagram send.
/// `status` is a Winsock error code, zero on success.
pub(crate) fn completion_result(
    status: i32,
    bytes: u32,
    len: u32,
    canceling: bool,
) -> Result<u32, Error> {
    if status != 0 {
        if canceling {
            return Err(Error::with_os_code(ErrorKind::Canceled, status));
        }
        return Err(Error::from_win32(status.cast_unsigned()));
    }
    if bytes > len {
        return Err(Error::new(ErrorKind::Other));
    }
    Ok(bytes)
}

/// Decodes one `RIOReceiveEx` completion from its status, byte count, and
/// slot-owned metadata (after the kernel has released the slot).
fn recv_msg_completion(
    status: i32,
    bytes: u32,
    len: u32,
    canceling: bool,
    meta: &RecvMeta,
    wants_control: bool,
) -> (Result<u32, Error>, Option<ReceivedMessage>) {
    let payload_truncated = meta.flags & MSG_TRUNC != 0;
    let control_truncated = meta.flags & MSG_CTRUNC != 0;
    if status != 0 {
        if canceling {
            return (Err(Error::with_os_code(ErrorKind::Canceled, status)), None);
        }
        let more_data = i32::try_from(ERROR_MORE_DATA).unwrap_or(i32::MAX);
        if !((status == WSAEMSGSIZE || status == more_data)
            && (payload_truncated || control_truncated))
        {
            return (Err(Error::from_win32(status.cast_unsigned())), None);
        }
    }
    let (decoded, segments, values) = meta.control.decode_received(control_truncated);
    let control = if wants_control { decoded } else { ReceivedControl::NotRequested };
    let message = ReceivedMessage {
        source: message::source_inet(meta.address),
        payload_truncated,
        control,
        segments,
        timestamp: values.timestamp,
        hop_limit: values.hop_limit,
        traffic_class: values.traffic_class,
        transmit: values.transmit,
    };
    (Ok(bytes.min(len)), Some(message))
}

/// Registered secondary driver. The IOCP primary owns the wait; the
/// completion queue posts its notification to the primary's port.
pub(crate) struct Driver<'env> {
    table: RIO_EXTENSION_FUNCTION_TABLE,
    cq: RIO_CQ,
    queue_depth: u32,
    /// The completion queue's notification `OVERLAPPED`, freed after the
    /// queue closes. A packet still queued on the port may carry its
    /// address; the primary ignores wake-key packets without reading it.
    overlapped: NonNull<OVERLAPPED>,
    send_meta: Option<RegisteredMeta<SendMeta>>,
    recv_meta: Option<RegisteredMeta<RecvMeta>>,
    _port: &'env OwnedHandle,
    armed: bool,
    buffers: Vec<Buffer>,
    pending: BySlot<Pending>,
    in_flight: usize,
    /// Diagnostic counters for secondary-wake isolation tests.
    #[cfg(all(test, not(miri)))]
    poll_calls: u32,
    #[cfg(all(test, not(miri)))]
    empty_polls: u32,
    #[cfg(all(test, not(miri)))]
    notify_calls: u32,
    #[cfg(all(test, not(miri)))]
    notify_already: u32,
}

impl<'env> Driver<'env> {
    /// Loads the RIO functions and creates a completion queue posting to
    /// `port`, or returns why the system cannot.
    pub(crate) fn new(
        capacity: usize,
        buffers: u32,
        queue_depth: u32,
        port: &'env OwnedHandle,
        winsock: &crate::sys::lookup::Winsock,
    ) -> Result<Self, Error> {
        if capacity == 0 || queue_depth == 0 {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        winsock.start()?;
        let table = load_table()?;
        let size =
            u32::try_from(capacity).unwrap_or(u32::MAX).saturating_mul(2).min(RIO_MAX_CQ_SIZE);
        let (Some(create), Some(_), Some(_), Some(_), Some(_), Some(_), Some(_), Some(register)) = (
            table.RIOCreateCompletionQueue,
            table.RIOCloseCompletionQueue,
            table.RIOCreateRequestQueue,
            table.RIOSend,
            table.RIOReceive,
            table.RIONotify,
            table.RIODequeueCompletion,
            table.RIORegisterBuffer,
        ) else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        if table.RIODeregisterBuffer.is_none() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        // Allocate before the queue exists, so a refusal leaks nothing.
        let buffer_list = crate::fallible::vec(crate::num::usize_from(buffers))?;
        let pending = BySlot::new(capacity)?;
        let send_meta = RegisteredMeta::<SendMeta>::new(capacity, register)?;
        let recv_meta = match RegisteredMeta::<RecvMeta>::new(capacity, register) {
            Ok(meta) => meta,
            Err(error) => {
                // SAFETY: `send_meta` was never passed to any RIO request.
                unsafe { send_meta.destroy(table.RIODeregisterBuffer) };
                return Err(error);
            }
        };
        // A raw allocation: the kernel holds this address, so no `Box`
        // may assert uniqueness over it while the queue lives.
        let Some(overlapped) = crate::fallible::boxed(OVERLAPPED::default())
            .ok()
            .and_then(|boxed| NonNull::new(Box::into_raw(boxed)))
        else {
            // SAFETY: neither metadata registration was ever used.
            unsafe { send_meta.destroy(table.RIODeregisterBuffer) };
            // SAFETY: neither metadata registration was ever used.
            unsafe { recv_meta.destroy(table.RIODeregisterBuffer) };
            return Err(Error::new(ErrorKind::OutOfMemory));
        };
        let notification = RIO_NOTIFICATION_COMPLETION {
            Type: RIO_IOCP_COMPLETION,
            Anonymous: RIO_NOTIFICATION_COMPLETION_0 {
                Iocp: RIO_NOTIFICATION_COMPLETION_0_1 {
                    IocpHandle: port.as_raw_handle(),
                    CompletionKey: ptr::without_provenance_mut(super::iocp::RIO_KEY),
                    Overlapped: overlapped.as_ptr().cast(),
                },
            },
        };
        // SAFETY: `notification` names a live port and an `OVERLAPPED` that
        // stays allocated until the queue closes.
        let cq = unsafe { create(size, &raw const notification) };
        if cq == 0 {
            let error = last_wsa_error();
            // SAFETY: no queue was created, so nothing else holds it.
            drop(unsafe { Box::from_raw(overlapped.as_ptr()) });
            // SAFETY: no queue was created, so no request uses `send_meta`.
            unsafe { send_meta.destroy(table.RIODeregisterBuffer) };
            // SAFETY: no queue was created, so no request uses `recv_meta`.
            unsafe { recv_meta.destroy(table.RIODeregisterBuffer) };
            return Err(error);
        }
        Ok(Self {
            table,
            cq,
            queue_depth,
            overlapped,
            send_meta: Some(send_meta),
            recv_meta: Some(recv_meta),
            _port: port,
            armed: false,
            buffers: buffer_list,
            pending,
            in_flight: 0,
            #[cfg(all(test, not(miri)))]
            poll_calls: 0,
            #[cfg(all(test, not(miri)))]
            empty_polls: 0,
            #[cfg(all(test, not(miri)))]
            notify_calls: 0,
            #[cfg(all(test, not(miri)))]
            notify_already: 0,
        })
    }

    /// The expected resource kind if `descriptor` is an IPv4 or IPv6 TCP
    /// stream or UDP datagram socket RIO may serve.
    pub(crate) fn eligible(descriptor: &OwnedDescriptor) -> Option<ResourceKind> {
        let handle = descriptor.as_handle();
        if super::windows::ip_tcp_stream(handle) {
            Some(ResourceKind::Sequential)
        } else if message::udp_domain(handle).is_some() {
            Some(ResourceKind::Datagram)
        } else {
            None
        }
    }

    /// Creates the socket's request queue: the last step of registration,
    /// since it cannot be undone. `WSAENOBUFS` (no room left in the
    /// completion queue) is [`ErrorKind::Busy`]; `WSAEOPNOTSUPP` (a socket
    /// without `WSA_FLAG_REGISTERED_IO`) is [`ErrorKind::Unsupported`].
    pub(crate) fn attach(&self, descriptor: &OwnedDescriptor) -> Result<Attachment, Error> {
        let Some(create) = self.table.RIOCreateRequestQueue else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let socket: SOCKET = descriptor.as_handle().as_raw_handle().addr();
        // SAFETY: `socket` is the live socket `descriptor` owns; the queue
        // posts to this driver's completion queue, which outlives it.
        let rq = unsafe {
            create(socket, self.queue_depth, 1, self.queue_depth, 1, self.cq, self.cq, ptr::null())
        };
        if rq == 0 {
            // SAFETY: reads this thread's last Winsock error.
            let code = unsafe { WSAGetLastError() };
            return Err(match code {
                WSAENOBUFS => Error::with_os_code(ErrorKind::Busy, code),
                windows_sys::Win32::Networking::WinSock::WSAEOPNOTSUPP => {
                    Error::with_os_code(ErrorKind::Unsupported, code)
                }
                _ => Error::from_win32(code.cast_unsigned()),
            });
        }
        Ok(Attachment::Rio(rq))
    }

    /// Validates that `[base, base + len)` can be registered without touching
    /// Winsock.
    pub(crate) fn check_register_buffer(&self, base: NonNull<u8>, len: usize) -> Result<(), Error> {
        let base_addr = base.as_ptr().addr();
        if self.buffers.iter().any(|buffer| buffer.base == base_addr && buffer.len == len) {
            return Ok(());
        }
        if self.buffers.len() == self.buffers.capacity() {
            return Err(Error::new(ErrorKind::Busy));
        }
        if u32::try_from(len).is_err() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if self.table.RIORegisterBuffer.is_none() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        Ok(())
    }

    /// Registers a slab with `RIORegisterBuffer`. Registering the same
    /// range again changes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] when the table is full
    /// ([`Config::registered_buffers`](crate::Config::registered_buffers)),
    /// [`ErrorKind::InvalidInput`] for a slab over `u32::MAX` bytes, or the
    /// system's error.
    pub(crate) fn register_buffer(&mut self, base: NonNull<u8>, len: usize) -> Result<(), Error> {
        let base_addr = base.as_ptr().addr();
        if self.buffers.iter().any(|buffer| buffer.base == base_addr && buffer.len == len) {
            return Ok(());
        }
        if self.buffers.len() == self.buffers.capacity() {
            return Err(Error::new(ErrorKind::Busy));
        }
        let Ok(length) = u32::try_from(len) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        let Some(register) = self.table.RIORegisterBuffer else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        // SAFETY: the slab is borrowed for the engine's lifetime, which
        // outlives this registration: `Drop` deregisters it.
        let id = unsafe { register(base.as_ptr().cast_const(), length) };
        if id == INVALID_BUFFERID {
            return Err(last_wsa_error());
        }
        self.buffers.push(Buffer { base: base_addr, len, id, sends: 0, recvs: 0 });
        Ok(())
    }

    /// The registration holding all of `buf`, and the offset of `buf` in it.
    fn locate(&self, buf: RawBuf) -> Option<(usize, u32)> {
        if !buf.may_pin() {
            return None;
        }
        let start = buf.ptr.as_ptr().addr();
        let end = start.checked_add(crate::num::usize_from(buf.len))?;
        self.buffers.iter().enumerate().find_map(|(index, buffer)| {
            let offset = start.checked_sub(buffer.base)?;
            (end <= buffer.base.checked_add(buffer.len)?)
                .then(|| u32::try_from(offset).ok())
                .flatten()
                .map(|offset| (index, offset))
        })
    }

    /// Resolves `buf` to a registered `RIO_BUF` and its registration index,
    /// enforcing registration-wide exclusion during sends.
    fn resolve_registered(&self, buf: RawBuf, op: Op) -> Result<(usize, RIO_BUF), Error> {
        let Some((index, offset)) = self.locate(buf) else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let Some(buffer) = self.buffers.get(index) else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        if !buffer.admits(op) {
            return Err(Error::new(ErrorKind::Busy));
        }
        Ok((index, RIO_BUF { BufferId: buffer.id, Offset: offset, Length: buf.len }))
    }

    fn finish_post(
        &mut self,
        cookie: CompletionCookie,
        posted: i32,
        buffer: Option<usize>,
        op: Op,
        in_flight: usize,
    ) -> Start {
        if posted == 0 {
            self.pending.remove(cookie);
            // SAFETY: reads this thread's last Winsock error.
            let code = unsafe { WSAGetLastError() };
            return Start::Rejected(if code == WSAENOBUFS {
                Error::with_os_code(ErrorKind::Busy, code)
            } else {
                Error::from_win32(code.cast_unsigned())
            });
        }
        if let Some(index) = buffer
            && let Some(entry) = self.buffers.get_mut(index)
        {
            let count = entry.count(op);
            *count = count.saturating_add(1);
        }
        self.in_flight = in_flight;
        self.arm();
        Start::Accepted
    }

    fn submit(&mut self, cookie: CompletionCookie, rq: RIO_RQ, buf: RawBuf, op: Op) -> Start {
        let (index, rio_buf) = match self.resolve_registered(buf, op) {
            Ok(resolved) => resolved,
            Err(error) => return Start::Rejected(error),
        };
        let Some(in_flight) = self.in_flight.checked_add(1) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let pending = Pending {
            buffer: Some(index),
            op,
            kind: TransferKind::Stream,
            len: buf.len,
            canceling: false,
        };
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Ok(context) = usize::try_from(cookie.raw_value()) else {
            self.pending.remove(cookie);
            return Start::Declined;
        };
        let context = ptr::without_provenance::<c_void>(context);
        let call = match op {
            Op::Send => self.table.RIOSend,
            Op::Recv => self.table.RIOReceive,
        };
        let Some(call) = call else {
            self.pending.remove(cookie);
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        // SAFETY: `rq` is the live request queue of the registered socket,
        // and the buffer lies in a registered slab the engine slot holds
        // until this request's completion is dequeued.
        let posted = unsafe { call(rq, &raw const rio_buf, 1, 0, context) };
        self.finish_post(cookie, posted, Some(index), op, in_flight)
    }

    fn submit_send_msg(
        &mut self,
        cookie: CompletionCookie,
        target: Target<'_>,
        rq: RIO_RQ,
        msg: &SendMsg,
    ) -> Start {
        let Some(domain) = message::udp_domain(target.descriptor) else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        if let Err(error) = message::Operation::Send(msg).check(target.descriptor, domain) {
            return Start::Rejected(error);
        }
        let Some(send_ex) = self.table.RIOSendEx else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        let slot = crate::num::usize_from(cookie.slot().value());
        let Some(send_meta) = self.send_meta.as_ref() else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        let (payload_reg, data_buf, len) = match msg.bufs.as_ref() {
            None => match send_meta.field_buf(slot, 0, 0) {
                Some(empty) => (None, empty, 0),
                None => return Start::Rejected(Error::new(ErrorKind::Busy)),
            },
            Some(bufs) if bufs.count() == 1 => {
                let Some(buf) = bufs.iter().next() else {
                    return Start::Rejected(Error::new(ErrorKind::Unsupported));
                };
                match self.resolve_registered(*buf, Op::Send) {
                    Ok((index, rio_buf)) => (Some(index), rio_buf, buf.len),
                    Err(error) => return Start::Rejected(error),
                }
            }
            Some(_) => return Start::Rejected(Error::new(ErrorKind::Unsupported)),
        };
        let Some(in_flight) = self.in_flight.checked_add(1) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let Some(meta_ptr) = send_meta.slot_ptr(slot) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        // SAFETY: `slot` is idle and uniquely owned by this submission until
        // `RIOSendEx` is called below.
        let meta = unsafe { &mut *meta_ptr };
        *meta = SendMeta::default();
        let remote_buf = msg.destination.and_then(|address| {
            meta.address = super::windows::sockaddr(address).0;
            let addr_len = u32::try_from(size_of::<SOCKADDR_INET>()).ok()?;
            send_meta.field_buf(slot, offset_of!(SendMeta, address), addr_len)
        });
        let Some(ctrl_len) = meta.control.encode_send(msg) else {
            return Start::Rejected(Error::new(ErrorKind::Other));
        };
        let ctrl_buf = if ctrl_len > 0 {
            let Ok(ctrl_len) = u32::try_from(ctrl_len) else {
                return Start::Rejected(Error::new(ErrorKind::InvalidInput));
            };
            send_meta.field_buf(slot, offset_of!(SendMeta, control), ctrl_len)
        } else {
            None
        };
        let pending = Pending {
            buffer: payload_reg,
            op: Op::Send,
            kind: TransferKind::SendMsg,
            len,
            canceling: false,
        };
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Ok(context) = usize::try_from(cookie.raw_value()) else {
            self.pending.remove(cookie);
            return Start::Declined;
        };
        let context = ptr::without_provenance::<c_void>(context);
        let remote_ptr = remote_buf.as_ref().map_or(ptr::null(), ptr::from_ref);
        let ctrl_ptr = ctrl_buf.as_ref().map_or(ptr::null(), ptr::from_ref);
        // SAFETY: `rq` is the live request queue of the registered socket,
        // and all `RIO_BUF` descriptors point into registered memory retained
        // until completion is dequeued.
        let posted = unsafe {
            send_ex(
                rq,
                &raw const data_buf,
                1,
                ptr::null(),
                remote_ptr,
                ctrl_ptr,
                ptr::null(),
                0,
                context,
            )
        };
        self.finish_post(cookie, posted, payload_reg, Op::Send, in_flight)
    }

    fn submit_recv_msg(
        &mut self,
        cookie: CompletionCookie,
        target: Target<'_>,
        rq: RIO_RQ,
        msg: &RecvMsg,
    ) -> Start {
        if message::udp_domain(target.descriptor).is_none()
            || msg.bufs.count() != 1
            || msg.control == ReceiveControl::TransmitTimestamps
        {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let Some(recv_ex) = self.table.RIOReceiveEx else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        let Some(buf) = msg.bufs.iter().next() else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        let (index, data_buf) = match self.resolve_registered(*buf, Op::Recv) {
            Ok(resolved) => resolved,
            Err(error) => return Start::Rejected(error),
        };
        let Some(in_flight) = self.in_flight.checked_add(1) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let slot = crate::num::usize_from(cookie.slot().value());
        let Some(recv_meta) = self.recv_meta.as_ref() else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        let (Some(meta_ptr), Some(remote_buf), Some(ctrl_buf), Some(flags_buf)) = (
            recv_meta.slot_ptr(slot),
            recv_meta.field_buf(
                slot,
                offset_of!(RecvMeta, address),
                u32::try_from(size_of::<SOCKADDR_INET>()).unwrap_or(u32::MAX),
            ),
            recv_meta.field_buf(
                slot,
                offset_of!(RecvMeta, control),
                u32::try_from(message::RIO_CONTROL_SPACE).unwrap_or(u32::MAX),
            ),
            recv_meta.field_buf(
                slot,
                offset_of!(RecvMeta, flags),
                u32::try_from(size_of::<u32>()).unwrap_or(u32::MAX),
            ),
        ) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        // SAFETY: `slot` is idle and uniquely owned until `RIOReceiveEx`.
        unsafe { *meta_ptr = RecvMeta::default() };
        let pending = Pending {
            buffer: Some(index),
            op: Op::Recv,
            kind: TransferKind::RecvMsg {
                wants_control: msg.control == ReceiveControl::PacketInfo,
            },
            len: buf.len,
            canceling: false,
        };
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Ok(context) = usize::try_from(cookie.raw_value()) else {
            self.pending.remove(cookie);
            return Start::Declined;
        };
        let context = ptr::without_provenance::<c_void>(context);
        // SAFETY: `rq` is the live request queue of the registered socket,
        // and all `RIO_BUF` descriptors point into registered memory retained
        // until completion is dequeued.
        let posted = unsafe {
            recv_ex(
                rq,
                &raw const data_buf,
                1,
                ptr::null(),
                &raw const remote_buf,
                &raw const ctrl_buf,
                &raw const flags_buf,
                0,
                context,
            )
        };
        self.finish_post(cookie, posted, Some(index), Op::Recv, in_flight)
    }

    /// Asks for a notification packet when the completion queue is not
    /// empty, unless one is armed already or nothing is in flight.
    fn arm(&mut self) {
        if self.armed || self.in_flight == 0 {
            return;
        }
        let Some(notify) = self.table.RIONotify else {
            return;
        };
        // SAFETY: the completion queue is live.
        let code = unsafe { notify(self.cq) };
        #[cfg(all(test, not(miri)))]
        {
            self.notify_calls = self.notify_calls.saturating_add(1);
            if code == WSAEALREADY {
                self.notify_already = self.notify_already.saturating_add(1);
            }
        }
        // `WSAEALREADY`: a notification is armed already.
        self.armed = code == 0 || code == WSAEALREADY;
    }

    /// Whether RIO has in-flight work without an armed `RIONotify` (for
    /// example after a transient `RIONotify` failure).
    pub(crate) const fn needs_poll(&self) -> bool {
        !self.armed && self.in_flight > 0
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) const fn wake_stats(&self) -> (u32, u32, u32, u32) {
        (self.poll_calls, self.empty_polls, self.notify_calls, self.notify_already)
    }

    fn complete(&mut self, result: &RIORESULT) -> Option<Event> {
        let cookie = CompletionCookie::new_with_raw_value(result.RequestContext);
        let pending = self.pending.remove(cookie)?;
        self.in_flight = self.in_flight.checked_sub(1)?;
        if let Some(index) = pending.buffer
            && let Some(buffer) = self.buffers.get_mut(index)
        {
            let count = buffer.count(pending.op);
            *count = count.saturating_sub(1);
        }
        match pending.kind {
            TransferKind::Stream | TransferKind::SendMsg => {
                let outcome = completion_result(
                    result.Status,
                    result.BytesTransferred,
                    pending.len,
                    pending.canceling,
                );
                Some(Event::new(cookie, outcome))
            }
            TransferKind::RecvMsg { wants_control } => {
                let slot = crate::num::usize_from(cookie.slot().value());
                let meta_ptr = self.recv_meta.as_ref()?.slot_ptr(slot)?;
                // SAFETY: the kernel completed this request and released
                // `slot`'s metadata before dequeueing `result`.
                let meta = unsafe { &*meta_ptr };
                let (outcome, received) = recv_msg_completion(
                    result.Status,
                    result.BytesTransferred,
                    pending.len,
                    pending.canceling,
                    meta,
                    wants_control,
                );
                Some(Event { message: received, ..Event::new(cookie, outcome) })
            }
        }
    }

    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let Some(dequeue) = self.table.RIODequeueCompletion else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let mut results = [RIORESULT::default(); 16];
        loop {
            let room = u32::try_from(results.len()).unwrap_or(u32::MAX);
            // SAFETY: the completion queue is live and `results` holds
            // `room` writable entries.
            let count = unsafe { dequeue(self.cq, results.as_mut_ptr(), room) };
            if count == RIO_CORRUPT_CQ {
                return Err(Error::new(ErrorKind::Other));
            }
            if count == 0 {
                return Ok(());
            }
            let taken = results.get(..crate::num::usize_from(count)).unwrap_or_default();
            out.extend(taken.iter().filter_map(|result| self.complete(result)));
        }
    }
}

impl core::fmt::Debug for Driver<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The function table has no `Debug`.
        f.debug_struct("Driver")
            .field("cq", &self.cq)
            .field("queue_depth", &self.queue_depth)
            .field("armed", &self.armed)
            .field("buffers", &self.buffers)
            .field("pending", &self.pending)
            .field("in_flight", &self.in_flight)
            .finish_non_exhaustive()
    }
}

/// Reads the RIO function table through a temporary flagged socket.
fn load_table() -> Result<RIO_EXTENSION_FUNCTION_TABLE, Error> {
    // SAFETY: Winsock is started; a new socket this function closes.
    let socket = unsafe {
        WSASocketW(
            i32::from(AF_INET),
            SOCK_STREAM,
            IPPROTO_TCP,
            ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(last_wsa_error());
    }
    let mut table = RIO_EXTENSION_FUNCTION_TABLE {
        cbSize: u32::try_from(size_of::<RIO_EXTENSION_FUNCTION_TABLE>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    let id = WSAID_MULTIPLE_RIO;
    let mut bytes = 0;
    // SAFETY: `id` and `table` are live for the call, sized as passed.
    let code = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
            (&raw const id).cast(),
            u32::try_from(size_of::<windows_sys::core::GUID>()).unwrap_or(u32::MAX),
            (&raw mut table).cast(),
            table.cbSize,
            &raw mut bytes,
            ptr::null_mut(),
            None,
        )
    };
    let loaded = if code == 0 { Ok(table) } else { Err(last_wsa_error()) };
    // SAFETY: the socket was created above and is not used again.
    unsafe { closesocket(socket) };
    loaded
}

fn last_wsa_error() -> Error {
    // SAFETY: reads this thread's last Winsock error.
    let code = unsafe { WSAGetLastError() };
    Error::from_win32(code.cast_unsigned())
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::WinRio
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(Backend::WinRio, Os::Windows).contains(kind)
    }

    #[expect(clippy::too_many_lines, reason = "one arm per request kind")]
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        match *request {
            Request::Send { target, buf } => {
                match target.registered.map(|registered| registered.attachment) {
                    Some(Attachment::Rio(rq)) => self.submit(cookie, rq, buf, Op::Send),
                    _ => Start::Declined,
                }
            }
            Request::Recv { target, buf } => {
                match target.registered.map(|registered| registered.attachment) {
                    Some(Attachment::Rio(rq)) => self.submit(cookie, rq, buf, Op::Recv),
                    _ => Start::Declined,
                }
            }
            Request::SendMsg { target, ref message } => {
                match target.registered.map(|registered| registered.attachment) {
                    Some(Attachment::Rio(rq)) => self.submit_send_msg(cookie, target, rq, message),
                    _ => Start::Declined,
                }
            }
            Request::RecvMsg { target, ref message } => {
                match target.registered.map(|registered| registered.attachment) {
                    Some(Attachment::Rio(rq)) => self.submit_recv_msg(cookie, target, rq, message),
                    _ => Start::Declined,
                }
            }
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => Start::Declined,
            Request::Read { .. }
            | Request::Write { .. }
            | Request::ReadDirect { .. }
            | Request::WriteDirect { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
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
            | Request::FsSync { .. }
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
        if let Some(pending) = self.pending.get_mut(cookie) {
            pending.canceling = true;
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        #[cfg(all(test, not(miri)))]
        let before = out.len();
        #[cfg(all(test, not(miri)))]
        {
            self.poll_calls = self.poll_calls.saturating_add(1);
        }
        // `RIO_KEY` fired (consuming the one-shot `RIONotify`) or `needs_poll`
        // requested a retry: drain first, then arm again if anything remains.
        self.armed = false;
        let drained = self.drain(out);
        #[cfg(all(test, not(miri)))]
        if out.len() == before {
            self.empty_polls = self.empty_polls.saturating_add(1);
        }
        self.arm();
        drained
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        if self.in_flight > 0 {
            // Engine teardown closes every RIO socket and drains first. If
            // it could not, the kernel may still write through a buffer:
            // leak the queue, metadata buffers and slab registrations.
            self.pending.leak();
            return;
        }
        if let Some(deregister) = self.table.RIODeregisterBuffer {
            for buffer in &self.buffers {
                // SAFETY: no request names the buffer any more.
                unsafe { deregister(buffer.id) };
            }
        }
        if let Some(send_meta) = self.send_meta.take() {
            // SAFETY: nothing is in flight.
            unsafe { send_meta.destroy(self.table.RIODeregisterBuffer) };
        }
        if let Some(recv_meta) = self.recv_meta.take() {
            // SAFETY: nothing is in flight.
            unsafe { recv_meta.destroy(self.table.RIODeregisterBuffer) };
        }
        if let Some(close) = self.table.RIOCloseCompletionQueue {
            // SAFETY: nothing is in flight; sockets registered here closed
            // with the engine's file table, which drops first.
            unsafe { close(self.cq) };
        }
        // SAFETY: allocated by `Box::into_raw` in `new`; the queue that
        // named it is closed and posts nothing more.
        drop(unsafe { Box::from_raw(self.overlapped.as_ptr()) });
    }
}

#[cfg(test)]
#[path = "../../tests/unit/windows/sys/rio.rs"]
mod tests;
