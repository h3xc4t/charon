//! Windows I/O completion port driver.
//!
//! A completion port only receives packets for handles associated with it,
//! and the association lasts until it is removed, which unregistering
//! does. So the driver only serves handles the engine owns: those registered with
//! [`Engine::register`](crate::engine::Engine::register) that were opened
//! for overlapped I/O. Handles opened for synchronous I/O would block in
//! `ReadFile`, so they are registered without association, and unregistered
//! handles are declined; the blocking pool takes the disk ones.
//!
//! The driver allocates one `OVERLAPPED` per engine slot when it is created.
//! An operation uses its slot's entry, so a packet's `OVERLAPPED` pointer
//! leads straight to the slot; packets whose `OVERLAPPED` lies outside the
//! array are ignored: unregistering removes the association, so none
//! should come.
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
//! Name lookups are `GetAddrInfoExW`'s own asynchronous lookups: Windows
//! ends one by calling a routine on a thread of its own, which posts a
//! packet here (`Lookup`, `resolved`).
//!
//! Native Windows tests exercise the completion port and its resource lifetimes.
#![allow(
    unsafe_code,
    reason = "completion-port system calls, the OVERLAPPED array and name lookups' records"
)]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::cell::Cell;
#[cfg(charon_hazmat)]
use core::mem::ManuallyDrop;
use core::mem::offset_of;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};

use std::os::windows::io::{
    AsHandle as _, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle,
};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, INVALID_HANDLE_VALUE,
    RtlNtStatusToDosError, WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOEXW, FreeAddrInfoExW, GetAddrInfoExW, NS_ALL, SOCK_STREAM, TIMEVAL, WSA_IO_PENDING,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SEGMENT_ELEMENT, ReadFile, WriteFile};
#[cfg(charon_hazmat)]
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED, OVERLAPPED_ENTRY,
    PostQueuedCompletionStatus,
};
#[cfg(charon_hazmat)]
use windows_sys::Win32::System::Ioctl::FSCTL_GET_COMPRESSION;
use windows_sys::Win32::System::Threading::INFINITE;

use super::windows::{
    AddressRoom, MAX_SCATTER_PAGES, check, eof_as_zero, fill_scatter_segments,
    issue_scatter_gather, last_error, split_offset,
};
use super::windows::{handles, message};
use super::{
    Attachment, Direction, Driver as DriverTrait, Event, Moved, RawBuf, RawBufs, Request, Start,
    Wait,
};
use super::{console, lookup};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{IpFamily, OwnedDescriptor, SignalInfo, SignalSet, SyscallOpKind};
use crate::path::{Addrs, RawAddrs, RawPath};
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
/// Completion key of the packets a name lookup's routine posts
/// ([`resolved`]).
const RESOLVE_KEY: usize = 4;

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

/// One `T` per engine slot, allocated once: an `OVERLAPPED`, or a name
/// lookup's [`Lookup`].
///
/// The system writes into an entry while its operation is in flight, so the
/// array is never reached through a Rust reference, only through raw
/// pointers into the allocation.
#[derive(Debug)]
struct RawArray<T> {
    base: NonNull<T>,
    len: usize,
}

impl<T: Default> RawArray<T> {
    fn new(len: usize) -> Self {
        let boxed: Box<[T]> = (0..len).map(|_| T::default()).collect();
        let raw: *mut [T] = Box::into_raw(boxed);
        // `Box::into_raw` never returns null.
        let base = NonNull::new(raw.cast::<T>()).unwrap_or(NonNull::dangling());
        Self { base, len }
    }
}

impl<T> RawArray<T> {
    /// The entry for slot `index`.
    fn get(&self, index: usize) -> Option<*mut T> {
        (index < self.len).then(|| self.base.as_ptr().wrapping_add(index))
    }

    /// The slot whose entry `entry` points at, if it points into the array.
    fn index_of(&self, entry: *mut T) -> Option<usize> {
        crate::num::element_index(self.base.as_ptr().addr(), entry.addr(), size_of::<T>(), self.len)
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

/// A name lookup's record, one per slot: everything `GetAddrInfoExW` and
/// its completion routine reach while the lookup is in flight. Windows
/// cannot complete a lookup through a port, only by an event or a routine
/// (its documentation); the routine, [`resolved`], posts the lookup's
/// packet here. It has no context argument, so it finds the record from the
/// `OVERLAPPED` it is given, which comes first.
///
/// Reached only through raw pointers to its fields ([`field`]): Windows and
/// the routine write them on other threads while the lookup is in flight.
#[repr(C)]
struct Lookup {
    overlapped: OVERLAPPED,
    /// From `Arc::into_raw`: the routine's own reference to the port, so a
    /// routine that runs after the engine is gone (a teardown that leaked)
    /// posts to an open port. Taken back by the routine, or by the driver
    /// for a lookup that ended at once (no routine).
    port: *const OwnedHandle,
    /// Where Windows puts the list of results.
    result: *mut ADDRINFOEXW,
    /// Bounds the provider wait when cancellation only discards the result.
    timeout: TIMEVAL,
    /// The hints and the host, kept until the lookup ends: the
    /// documentation does not say Windows copies them.
    hints: ADDRINFOEXW,
    host: [u16; lookup::HOST_UNITS],
}

impl Default for Lookup {
    fn default() -> Self {
        Self {
            overlapped: OVERLAPPED::default(),
            port: ptr::null(),
            result: ptr::null_mut(),
            timeout: TIMEVAL { tv_sec: 30, tv_usec: 0 },
            hints: ADDRINFOEXW::default(),
            host: [0; lookup::HOST_UNITS],
        }
    }
}

/// A raw pointer to the field of `record` at `offset` (`offset_of!`).
/// Computing it reads nothing; the caller states why using it is sound.
const fn field<T>(record: *mut Lookup, offset: usize) -> *mut T {
    record.wrapping_byte_add(offset).cast::<T>()
}

/// Called by Winsock on a thread of its own when a lookup that pended ends
/// (completed, failed or cancelled): posts the lookup's packet to the port,
/// with Winsock's error as the byte count. Touches the record only before
/// the post, after which the driver may reuse it, and cannot unwind.
unsafe extern "system" fn resolved(error: u32, _bytes: u32, overlapped: *const OVERLAPPED) {
    let record = overlapped.cast_mut().cast::<Lookup>();
    // SAFETY: written by `start_lookup` before the lookup began, and not
    // written again until the packet below is taken.
    let port = unsafe { field::<*const OwnedHandle>(record, offset_of!(Lookup, port)).read() };
    // SAFETY: from `Arc::into_raw` in `start_lookup`, taken back only here
    // for a lookup that pended.
    let port = unsafe { Arc::from_raw(port) };
    // SAFETY: `port` keeps the port open; the packet's `OVERLAPPED` is the
    // record's, which the driver maps back to the slot.
    let posted =
        unsafe { PostQueuedCompletionStatus(port.as_raw_handle(), error, RESOLVE_KEY, overlapped) };
    // Only a broken port refuses a packet, and the engine's own wait then
    // fails too; should it not, this lookup never completes. Nothing more
    // can be done from this thread.
    check(posted).ok();
}

/// A list `GetAddrInfoExW` returned, freed once, by `drop`.
struct List(NonNull<ADDRINFOEXW>);

impl List {
    fn iter(&self) -> impl Iterator<Item = &ADDRINFOEXW> {
        // SAFETY: the head is a live entry of the list, which lives as long
        // as `self`.
        let head = unsafe { self.0.as_ref() };
        core::iter::successors(Some(head), |entry| {
            // SAFETY: `ai_next` is null or the next live entry of the list.
            unsafe { entry.ai_next.as_ref() }
        })
    }
}

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: the list came from `GetAddrInfoExW` and is freed only here.
        unsafe { FreeAddrInfoExW(self.0.as_ptr()) };
    }
}

/// The address of one entry, with `port`, if it is IPv4 or IPv6.
fn address(entry: &ADDRINFOEXW, port: u16) -> Option<SocketAddr> {
    let addr = NonNull::new(entry.ai_addr)?;
    // SAFETY: Windows wrote `ai_addrlen` bytes of socket address there,
    // which live as long as the list `entry` belongs to.
    let raw = unsafe { core::slice::from_raw_parts(addr.as_ptr().cast::<u8>(), entry.ai_addrlen) };
    lookup::address(entry.ai_family, raw, port)
}

/// A lookup in flight, by engine slot: where its addresses go, and the
/// port number they get. Only the engine thread can mark it discarded.
#[derive(Debug)]
struct Resolving {
    out: RawAddrs,
    port: u16,
    discard: Cell<bool>,
}

struct SegmentList([FILE_SEGMENT_ELEMENT; MAX_SCATTER_PAGES + 1]);

impl Default for SegmentList {
    fn default() -> Self {
        Self([FILE_SEGMENT_ELEMENT { Alignment: 0 }; MAX_SCATTER_PAGES + 1])
    }
}

/// What an `AcceptEx` or `ConnectEx` in flight needs when its packet
/// comes.
#[derive(Debug)]
enum SocketCall {
    /// The socket the connection is accepted into, closed unless the
    /// accept succeeds.
    Accept(std::os::windows::io::OwnedSocket),
    /// A connect, whose socket `pending` holds.
    Connect,
}

#[repr(C, align(4))]
struct HandleRoom(handles::Wire);

impl Default for HandleRoom {
    fn default() -> Self {
        Self([0; handles::WIRE_BYTES])
    }
}

#[derive(Clone, Copy)]
enum HandleInput<'a> {
    Send(handles::SendInput<'a>),
    Receive(crate::net::RawHandleBuf, bool),
}

enum HandleFlow {
    Send(OwnedHandle),
    Receive(crate::net::RawHandleBuf),
}

struct HandleFlight {
    flow: HandleFlow,
    bytes: usize,
    shape: Option<handles::Shape>,
    accept_sockets: bool,
    canceling: Cell<bool>,
}

impl HandleFlight {
    fn limit(&self) -> usize {
        self.shape.map_or(handles::HEADER, handles::Shape::len)
    }

    /// The kernel is quiescent for this slot.
    fn failure(self, cookie: CompletionCookie, error: Error, wire: &handles::Wire) -> Event {
        let moved = match self.flow {
            HandleFlow::Send(process) if self.bytes == 0 => {
                // SAFETY: no frame bytes reached the peer. It cannot observe
                // or adopt the retained duplicate values.
                self.shape.map_or(Moved::Unknown, |shape| {
                    // SAFETY: the peer has received no bytes and the
                    // process and full staged frame remain live.
                    unsafe {
                        handles::rollback(
                            process.as_handle(),
                            shape,
                            wire,
                            usize::from(shape.count()),
                        )
                    }
                })
            }
            HandleFlow::Receive(_) if self.bytes == 0 => Moved::Nothing,
            HandleFlow::Send(_) | HandleFlow::Receive(_) => Moved::Unknown,
        };
        Event { moved, ..Event::new(cookie, Err(error)) }
    }

    fn finish(self, cookie: CompletionCookie, wire: &handles::Wire) -> Event {
        let HandleFlow::Receive(buf) = self.flow else {
            return Event::new(cookie, Ok(1));
        };
        // SAFETY: submitting this receive requires the caller's T2 vouch
        // for the selected transport and ownership of the encoded values.
        let Some(shape) = self.shape else {
            return Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            };
        };
        // SAFETY: the frame is complete and the operation contains the T2
        // vouch for this exact transport.
        match unsafe { handles::adopt(shape, wire) } {
            Ok(receipt) => {
                // SAFETY: the engine holds the output until this event.
                unsafe { buf.publish(receipt) };
                Event::new(cookie, Ok(1))
            }
            Err(error) => Event { moved: Moved::Unknown, ..Event::new(cookie, Err(error)) },
        }
    }

    fn eof(self, cookie: CompletionCookie, wire: &handles::Wire) -> Event {
        if let HandleFlow::Receive(buf) = self.flow
            && self.bytes == 0
        {
            // SAFETY: the engine holds the output until this event.
            unsafe { buf.publish(crate::net::HandleReceipt::NoMarker) };
            return Event::new(cookie, Ok(0));
        }
        self.failure(cookie, Error::new(ErrorKind::BrokenPipe), wire)
    }
}

/// The completion-port driver.
pub(crate) struct Driver<'env> {
    port: BorrowedHandle<'env>,
    overlapped: RawArray<OVERLAPPED>,
    segments: RawArray<SegmentList>,
    /// Socket addresses `AcceptEx` writes and `ConnectEx` reads, by slot.
    addresses: RawArray<AddressRoom>,
    /// Winsock datagram metadata retained by slot through completion.
    messages: RawArray<message::Room>,
    handle_rooms: RawArray<HandleRoom>,
    handle_flights: BySlot<HandleFlight>,
    /// Accepts and connects in flight, by slot.
    socket_calls: BySlot<SocketCall>,
    /// Handles kept open for operations in flight, by engine slot.
    pending: BySlot<Arc<OwnedDescriptor>>,
    /// A valid event for buffered control requests. Only the port is waited on.
    #[cfg(charon_hazmat)]
    control_event: Option<ManuallyDrop<OwnedHandle>>,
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
    /// Name lookups in flight, by engine slot.
    resolving: BySlot<Resolving>,
    /// Their records, one per slot, allocated with the driver (a record
    /// holds a host of 256 units).
    lookups: RawArray<Lookup>,
    /// The port's duplicate the lookups' routines post to (`Lookup::port`),
    /// made on the first lookup.
    routine_port: Option<Arc<OwnedHandle>>,
    /// Winsock's start-up, in the engine's control block.
    winsock: &'env lookup::Winsock,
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

enum TransferKind<'a> {
    Single(RawBuf),
    Vectored(&'a RawBufs),
}

impl<'env> Driver<'env> {
    fn start_transfer(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        payload: TransferKind<'_>,
        offset: Option<u64>,
        read: bool,
    ) -> Start {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        if offset.is_none() && super::windows::is_disk(target.descriptor).unwrap_or(true) {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        }
        let slot_index = usize_from(cookie.slot().value());
        let Some(entry) = self.overlapped.get(slot_index) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let seg_ptr = match payload {
            TransferKind::Single(_) => None,
            TransferKind::Vectored(bufs) => {
                let Some(seg_slot) = self.segments.get(slot_index) else {
                    return Start::Rejected(Error::new(ErrorKind::Busy));
                };
                // SAFETY: the slot's segment array is not in use while free.
                let segs = unsafe { &mut (*seg_slot).0 };
                if let Err(error) = fill_scatter_segments(bufs, segs) {
                    return Start::Rejected(error);
                }
                Some((segs.as_ptr(), bufs.total_bytes()))
            }
        };
        if self.pending.insert(cookie, Arc::clone(&registered.descriptor)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let mut overlapped = OVERLAPPED::default();
        let (low, high) = split_offset(offset.unwrap_or(0));
        overlapped.Anonymous.Anonymous.Offset = low;
        overlapped.Anonymous.Anonymous.OffsetHigh = high;
        // SAFETY: the slot's entry is not in use and lies inside the array.
        unsafe { entry.write(overlapped) };
        let handle = target.descriptor.as_raw_handle();
        let ok = match (payload, seg_ptr, read) {
            (TransferKind::Single(buf), _, true) => {
                // SAFETY: handle and buffer stay live until packet arrival.
                unsafe { ReadFile(handle, buf.ptr.as_ptr(), buf.len, ptr::null_mut(), entry) }
            }
            (TransferKind::Single(buf), _, false) => {
                // SAFETY: as above.
                unsafe { WriteFile(handle, buf.ptr.as_ptr(), buf.len, ptr::null_mut(), entry) }
            }
            (TransferKind::Vectored(_), Some((segs, total)), true) => {
                // SAFETY: `segs` and `entry` stay pinned in the slot arrays until completion.
                unsafe { issue_scatter_gather(handle, segs, total, Direction::Read, entry) }
            }
            (TransferKind::Vectored(_), Some((segs, total)), false) => {
                // SAFETY: as above.
                unsafe { issue_scatter_gather(handle, segs, total, Direction::Write, entry) }
            }
            (TransferKind::Vectored(_), None, _) => {
                return Start::Rejected(Error::new(ErrorKind::Busy));
            }
        };
        if ok == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                self.pending.remove(cookie);
                self.ready.push_back(Event::new(cookie, eof_as_zero(code)));
            }
        }
        Start::Accepted
    }

    #[cfg(charon_hazmat)]
    fn start_device_control(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        out: RawBuf,
    ) -> Start {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        let handle = target.descriptor.as_raw_handle();
        if !super::windows::is_disk(target.descriptor).unwrap_or(false)
            || !super::windows::posts_control_completion(handle)
        {
            return Start::Declined;
        }
        self.issue_control(cookie, &registered.descriptor, |entry| {
            // SAFETY: the engine retains two writable output bytes until
            // completion. issue_control retains the handle, event and entry.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_GET_COMPRESSION,
                    ptr::null(),
                    0,
                    out.ptr.as_ptr().cast(),
                    out.len,
                    ptr::null_mut(),
                    entry,
                )
            };
            check(ok)
        })
    }

    #[cfg(charon_hazmat)]
    fn issue_control(
        &mut self,
        cookie: CompletionCookie,
        descriptor: &Arc<OwnedDescriptor>,
        issue: impl FnOnce(*mut OVERLAPPED) -> Result<(), u32>,
    ) -> Start {
        let Some(event) = self.control_event.as_ref() else {
            return Start::Declined;
        };
        let Some(entry) = self.overlapped.get(usize_from(cookie.slot().value())) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self.pending.insert(cookie, Arc::clone(descriptor)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }

        // SAFETY: the reserved slot's OVERLAPPED is idle and in the array.
        unsafe {
            entry.write(OVERLAPPED { hEvent: event.as_raw_handle(), ..OVERLAPPED::default() });
        }
        if let Err(code) = issue(entry)
            && code != ERROR_IO_PENDING
        {
            self.pending.remove(cookie);
            self.ready.push_back(Event::new(cookie, Err(Error::from_win32(code))));
        }
        Start::Accepted
    }

    pub(crate) fn new(
        port: BorrowedHandle<'env>,
        capacity: usize,
        quirks: Quirks,
        console: &'env console::Block,
        winsock: &'env lookup::Winsock,
    ) -> Self {
        Self {
            port,
            overlapped: RawArray::new(capacity),
            segments: RawArray::new(capacity),
            addresses: RawArray::new(capacity),
            messages: RawArray::new(capacity),
            handle_rooms: RawArray::new(capacity),
            handle_flights: BySlot::new(capacity),
            socket_calls: BySlot::new(capacity),
            pending: BySlot::new(capacity),
            #[cfg(charon_hazmat)]
            control_event: super::windows::new_event().map(ManuallyDrop::new),
            timers: Timers::new(capacity),
            waiters: BySlot::new(capacity),
            waits: 0,
            quirks,
            console,
            resolving: BySlot::new(capacity),
            lookups: RawArray::new(capacity),
            routine_port: None,
            winsock,
            ready: VecDeque::with_capacity(capacity),
        }
    }

    /// Associates a registered handle with the port if it was opened for
    /// overlapped I/O. Returns whether it was associated.
    pub(crate) fn associate(&self, descriptor: &OwnedDescriptor) -> Result<bool, Error> {
        if !Self::needs_association(descriptor) {
            return Ok(false);
        }
        self.associate_overlapped(descriptor)?;
        Ok(true)
    }

    /// Keeps synchronous or unclassified handles on their ordinary routes.
    fn needs_association(descriptor: &OwnedDescriptor) -> bool {
        super::windows::is_synchronous(descriptor.as_handle().as_raw_handle()) == Some(false)
    }

    /// Associates the handles that need it after checking both. If the
    /// second of two associations fails, the first is dissociated.
    ///
    /// # Errors
    ///
    /// The failed association's error. If dissociating the first also
    /// fails, that handle stays associated with this port: a later IOCP
    /// association anywhere fails, and other primaries suppress port
    /// packets for it.
    pub(crate) fn associate_pair(
        &self,
        descriptors: [&OwnedDescriptor; 2],
    ) -> Result<[Attachment; 2], Error> {
        use Attachment::{Associated, Plain};
        match descriptors.map(Self::needs_association) {
            [false, false] => Ok([Plain, Plain]),
            [true, false] => {
                self.associate_overlapped(descriptors[0])?;
                Ok([Associated, Plain])
            }
            [false, true] => {
                self.associate_overlapped(descriptors[1])?;
                Ok([Plain, Associated])
            }
            [true, true] => {
                self.associate_overlapped(descriptors[0])?;
                if let Err(error) = self.associate_overlapped(descriptors[1]) {
                    // A failed undo leaves the documented association.
                    super::windows::dissociate(descriptors[0].as_handle()).ok();
                    return Err(error);
                }
                Ok([Associated, Associated])
            }
        }
    }

    fn associate_overlapped(&self, descriptor: &OwnedDescriptor) -> Result<(), Error> {
        let raw = descriptor.as_handle().as_raw_handle();
        // SAFETY: both handles are valid; associating does not transfer ownership.
        let port = unsafe { CreateIoCompletionPort(raw, self.port.as_raw_handle(), IO_KEY, 0) };
        if port.is_null() {
            return Err(Error::from_win32(last_error()));
        }
        Ok(())
    }

    /// The registered, associated IP stream socket `target` names, with
    /// its domain, and the slot's `OVERLAPPED` and address room; `Err`
    /// is the start to return.
    fn socket_target<'t>(
        &self,
        cookie: CompletionCookie,
        target: super::Target<'t>,
    ) -> Result<
        (&'t Arc<OwnedDescriptor>, crate::op::SocketDomain, *mut OVERLAPPED, *mut AddressRoom),
        Start,
    > {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Err(Start::Declined);
        };
        let Some(domain) = super::windows::ip_stream_domain(target.descriptor) else {
            return Err(Start::Declined);
        };
        let index = usize_from(cookie.slot().value());
        let (Some(entry), Some(room)) = (self.overlapped.get(index), self.addresses.get(index))
        else {
            return Err(Start::Rejected(Error::new(ErrorKind::Busy)));
        };
        Ok((&registered.descriptor, domain, entry, room))
    }

    /// Reserves the slot for an accept or connect: `false` if it is taken.
    fn reserve_socket_call(
        &mut self,
        cookie: CompletionCookie,
        descriptor: &Arc<OwnedDescriptor>,
        call: SocketCall,
    ) -> bool {
        if self.pending.insert(cookie, Arc::clone(descriptor)).is_err() {
            return false;
        }
        if self.socket_calls.insert(cookie, call).is_err() {
            self.pending.remove(cookie);
            return false;
        }
        true
    }

    /// Ends an accept or connect that failed without a packet: closes
    /// what it holds and reports `error`.
    fn fail_socket_call(&mut self, cookie: CompletionCookie, error: Error) {
        self.pending.remove(cookie);
        self.socket_calls.remove(cookie);
        self.ready.push_back(Event::new(cookie, Err(error)));
    }

    /// `AcceptEx` on a registered listener, into a socket of its domain
    /// created here; the packet reports it ([`Self::on_socket_call`]).
    fn start_accept(&mut self, cookie: CompletionCookie, target: super::Target<'_>) -> Start {
        let (listener, domain, entry, room) = match self.socket_target(cookie, target) {
            Ok(found) => found,
            Err(start) => return start,
        };
        let socket = match super::windows::new_socket(domain, crate::op::SocketType::Stream) {
            Some(Ok(socket)) => socket,
            Some(Err(error)) => return Start::Rejected(error),
            None => return Start::Declined,
        };
        let raw = std::os::windows::io::AsRawSocket::as_raw_socket(&socket);
        if !self.reserve_socket_call(cookie, listener, SocketCall::Accept(socket)) {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        // SAFETY: `socket_calls` keeps the socket open until the packet.
        let accepted = unsafe { std::os::windows::io::BorrowedSocket::borrow_raw(raw) };
        // SAFETY: the slot's entry is not in use and lies inside the array.
        unsafe { entry.write(OVERLAPPED::default()) };
        // SAFETY: the room and entry are the slot's, untouched until the
        // packet; `pending` and `socket_calls` keep both sockets open.
        let started =
            unsafe { super::windows::accept_ex(target.descriptor, accepted, room, entry) };
        if let Err(error) = started {
            self.fail_socket_call(cookie, error);
        }
        Start::Accepted
    }

    /// `ConnectEx` of a registered socket. One never bound is first bound
    /// to its domain's wildcard address, as `connect` does; that bind is
    /// part of the connect's effect, so its failure is the connect's.
    fn start_connect(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        address: SocketAddr,
    ) -> Start {
        let (socket, domain, entry, room) = match self.socket_target(cookie, target) {
            Ok(found) => found,
            Err(start) => return start,
        };
        if !self.reserve_socket_call(cookie, socket, SocketCall::Connect) {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if !super::windows::is_bound(target.descriptor) {
            let wildcard = match domain {
                crate::op::SocketDomain::Ipv4 => SocketAddr::from(([0; 4], 0)),
                crate::op::SocketDomain::Ipv6 => SocketAddr::from(([0_u16; 8], 0)),
            };
            if let Err(error) = super::windows::bind(target.descriptor, wildcard) {
                self.fail_socket_call(cookie, error);
                return Start::Accepted;
            }
        }
        // SAFETY: the slot's entry is not in use and lies inside the array.
        unsafe { entry.write(OVERLAPPED::default()) };
        // SAFETY: the room and entry are the slot's, untouched until the
        // packet; `pending` keeps the socket open.
        let started =
            unsafe { super::windows::connect_ex(target.descriptor, address, room, entry) };
        if let Err(error) = started {
            self.fail_socket_call(cookie, error);
        }
        Start::Accepted
    }

    fn start_message(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        operation: message::Operation<'_>,
    ) -> Start {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        let Some(domain) = message::udp_domain(target.descriptor) else {
            return Start::Declined;
        };
        if let Err(error) = operation.check(domain) {
            return Start::Rejected(error);
        }
        let index = usize_from(cookie.slot().value());
        let (Some(entry), Some(room)) = (self.overlapped.get(index), self.messages.get(index))
        else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self.pending.insert(cookie, Arc::clone(&registered.descriptor)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        // SAFETY: the reserved slot is idle and the entry is in bounds.
        unsafe { entry.write(OVERLAPPED::default()) };
        // SAFETY: the slot's room, entry and payload remain valid through
        // completion, and pending retains the associated socket.
        let started = unsafe { operation.issue(target.descriptor, room, entry) };
        if let Err(error) = started {
            self.pending.remove(cookie);
            self.ready.push_back(Event::new(cookie, Err(error)));
        }
        Start::Accepted
    }

    fn start_handles(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        input: HandleInput<'_>,
    ) -> Start {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        let socket_route = match input {
            HandleInput::Send(send) => send.shape().contains_sockets(),
            HandleInput::Receive(_, sockets) => sockets,
        };
        if socket_route && !self.quirks.contains(Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK) {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let pid = match input {
            HandleInput::Send(send) => send.check_peer(target.descriptor),
            HandleInput::Receive(..) => handles::peer_pid(target.descriptor),
        };
        let pid = match pid {
            Ok(pid) => pid,
            Err(error) => return Start::Rejected(error),
        };
        let index = usize_from(cookie.slot().value());
        let Some(room) = self.handle_rooms.get(index) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self.overlapped.get(index).is_none()
            || self.pending.get_slot(index).is_some()
            || self.handle_flights.get_slot(index).is_some()
        {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let (flow, shape) = match input {
            HandleInput::Send(send) => {
                // SAFETY: this idle room is live and exclusively reserved.
                let wire = unsafe { &mut (*room).0 };
                // SAFETY: the caller retains the sources, the PID was
                // checked, and this idle room is four-byte aligned.
                match unsafe { send.stage(pid, wire) } {
                    Ok(process) => (HandleFlow::Send(process), Some(send.shape())),
                    Err((error, moved)) => {
                        self.ready.push_back(Event { moved, ..Event::new(cookie, Err(error)) });
                        return Start::Accepted;
                    }
                }
            }
            HandleInput::Receive(buf, _) => (HandleFlow::Receive(buf), None),
        };
        let flight = HandleFlight {
            flow,
            bytes: 0,
            shape,
            accept_sockets: socket_route,
            canceling: Cell::new(false),
        };
        if let Some(event) =
            self.issue_handle_frame(cookie, Arc::clone(&registered.descriptor), flight, room)
        {
            self.ready.push_back(event);
        }
        Start::Accepted
    }

    /// Issues the rest of the frame, leaving exactly one active entry or
    /// returning the terminal error from a synchronous failure.
    fn issue_handle_frame(
        &mut self,
        cookie: CompletionCookie,
        handle: Arc<OwnedDescriptor>,
        flight: HandleFlight,
        room: *mut HandleRoom,
    ) -> Option<Event> {
        let index = usize_from(cookie.slot().value());
        let position = flight.bytes;
        let remaining = flight.limit().saturating_sub(position);
        let read = matches!(flight.flow, HandleFlow::Receive(_));
        let busy = Error::new(ErrorKind::Busy);
        // SAFETY: the caller reserved the room and the previous kernel access
        // has ended, if any. No reference to it survives the issue.
        let fail =
            |flight: HandleFlight, error| flight.failure(cookie, error, unsafe { &(*room).0 });
        let Some(entry) = self.overlapped.get(index) else {
            return Some(fail(flight, busy));
        };
        let handle_value = handle.as_handle().as_raw_handle();
        if self.pending.insert(cookie, handle).is_err() {
            return Some(fail(flight, busy));
        }
        if let Err(flight) = self.handle_flights.insert(cookie, flight) {
            self.pending.remove(cookie);
            return Some(fail(flight, busy));
        }
        // SAFETY: the reserved overlap has no kernel writer from a prior issue.
        unsafe { entry.write(OVERLAPPED::default()) };
        let data = room.cast::<u8>().wrapping_add(position);
        let len = u32::try_from(remaining).unwrap_or(u32::MAX);
        let ok = if read {
            // SAFETY: the slot owns the buffer and entry and retains the
            // transport handle through this packet.
            unsafe { ReadFile(handle_value, data, len, ptr::null_mut(), entry) }
        } else {
            // SAFETY: as above, with a fully initialized source frame.
            unsafe { WriteFile(handle_value, data, len, ptr::null_mut(), entry) }
        };
        let Err(code) = check(ok) else { return None };
        if code == ERROR_IO_PENDING {
            return None;
        }
        self.pending.remove(cookie);
        let flight = self.handle_flights.remove(cookie)?;
        if read && matches!(code, ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) {
            // SAFETY: the failed synchronous read left no kernel access.
            return Some(flight.eof(cookie, unsafe { &(*room).0 }));
        }
        Some(fail(flight, Error::from_win32(code)))
    }

    fn handle_frame_packet(
        &mut self,
        cookie: CompletionCookie,
        handle: Arc<OwnedDescriptor>,
        mut flight: HandleFlight,
        status: i32,
        transferred: u32,
    ) -> Option<Event> {
        let index = usize_from(cookie.slot().value());
        let room = self.handle_rooms.get(index)?;
        // SAFETY: this packet ends all kernel access for the current step.
        let wire = unsafe { &(*room).0 };
        let Some(bytes) =
            flight.bytes.checked_add(usize_from(transferred)).filter(|n| *n <= flight.limit())
        else {
            return Some(Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            });
        };
        flight.bytes = bytes;
        if status < 0 {
            // SAFETY: a pure status conversion.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Some(if matches!(code, ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) {
                flight.eof(cookie, wire)
            } else {
                flight.failure(cookie, Error::from_win32(code), wire)
            });
        }
        if flight.shape.is_none() && bytes == handles::HEADER {
            let Some(shape) = handles::Shape::parse(wire) else {
                return Some(flight.failure(cookie, Error::new(ErrorKind::InvalidInput), wire));
            };
            if shape.contains_sockets() && !flight.accept_sockets {
                return Some(flight.failure(cookie, Error::new(ErrorKind::Unsupported), wire));
            }
            flight.shape = Some(shape);
        }
        if bytes == flight.limit() {
            return Some(flight.finish(cookie, wire));
        }
        if transferred == 0 {
            return Some(flight.eof(cookie, wire));
        }
        if flight.canceling.get() {
            return Some(flight.failure(cookie, Error::new(ErrorKind::Canceled), wire));
        }
        self.issue_handle_frame(cookie, handle, flight, room)
    }

    /// The result of an accept's or connect's packet: the accepted
    /// socket's value, handed to the engine, or 0 for a connect, once
    /// the socket has its context. Any failure closes an accepted socket.
    fn on_socket_call(
        call: SocketCall,
        descriptor: &OwnedDescriptor,
        status: i32,
    ) -> Result<u32, Error> {
        if status < 0 {
            // SAFETY: a pure status conversion.
            return Err(Error::from_win32(unsafe { RtlNtStatusToDosError(status) }));
        }
        match call {
            SocketCall::Accept(socket) => {
                let accepted = super::windows::socket_as_handle(
                    std::os::windows::io::AsSocket::as_socket(&socket),
                );
                super::windows::update_context(accepted, Some(descriptor.as_handle()))?;
                super::windows::release(socket)
            }
            SocketCall::Connect => {
                super::windows::update_context(descriptor.as_handle(), None).map(|()| 0)
            }
        }
    }

    /// `shutdown` on a registered IP stream socket, which never waits.
    fn shutdown(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        how: std::net::Shutdown,
    ) -> Start {
        if target.registered.is_none() || !super::windows::ip_stream(target.descriptor) {
            return Start::Declined;
        }
        let result = super::windows::shutdown(target.descriptor, how).map(|()| 0);
        self.ready.push_back(Event::new(cookie, result));
        Start::Accepted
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

    /// Starts a name lookup through `GetAddrInfoExW`. One that ends at
    /// once is reported through `ready`, as no routine runs for it.
    fn start_lookup(
        &mut self,
        cookie: CompletionCookie,
        host: RawPath,
        port: u16,
        family: Option<IpFamily>,
        out: RawAddrs,
    ) -> Start {
        // SAFETY: the engine keeps the host alive and unchanged while the
        // operation it is starting is in flight.
        let host = unsafe { host.as_c_str() };
        let host = match lookup::wide_host(host) {
            Ok(host) => host,
            Err(error) => return Start::Rejected(error),
        };
        if let Err(error) = self.winsock.start() {
            return Start::Rejected(error);
        }
        let routine_port = match self.routine_port() {
            Ok(port) => port,
            Err(error) => return Start::Rejected(error),
        };
        let index = usize_from(cookie.slot().value());
        let Some(record) = self.lookups.get(index) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self
            .resolving
            .insert(cookie, Resolving { out, port, discard: Cell::new(false) })
            .is_err()
        {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }

        let mut lookup = Lookup::default();
        lookup.hints.ai_family = match family {
            None => 0,
            Some(IpFamily::Ipv4) => lookup::AF_INET,
            Some(IpFamily::Ipv6) => lookup::AF_INET6,
        };
        // One socket type, so each address comes back once rather than once
        // per type, as on Unix (`sys::resolve`).
        lookup.hints.ai_socktype = SOCK_STREAM;
        for (to, from) in lookup.host.iter_mut().zip(&host) {
            *to = *from;
        }
        let routine_port = Arc::into_raw(routine_port);
        lookup.port = routine_port;
        // SAFETY: the slot's record is not in use (its slot had no lookup
        // in flight) and lies inside the array.
        unsafe { record.write(lookup) };

        // SAFETY: every pointer is into the record, which stays allocated
        // and untouched by the driver until the lookup's packet is taken
        // (or, leaked, for good); the host is NUL-terminated.
        let code = unsafe {
            GetAddrInfoExW(
                field::<u16>(record, offset_of!(Lookup, host)),
                ptr::null(),
                NS_ALL,
                ptr::null(),
                field::<ADDRINFOEXW>(record, offset_of!(Lookup, hints)),
                field::<*mut ADDRINFOEXW>(record, offset_of!(Lookup, result)),
                field::<TIMEVAL>(record, offset_of!(Lookup, timeout)),
                record.cast::<OVERLAPPED>(),
                Some(resolved),
                ptr::null_mut(),
            )
        };
        if code == WSA_IO_PENDING {
            return Start::Accepted;
        }
        // Ended at once: no routine runs (the documentation's example ends
        // such a lookup by hand), so take back its port and report here.
        // SAFETY: from `Arc::into_raw` above; no routine will take it.
        drop(unsafe { Arc::from_raw(routine_port) });
        if let Some(event) = self.finish_lookup(index, code.cast_unsigned()) {
            self.ready.push_back(event);
        }
        Start::Accepted
    }

    /// The port's duplicate for the lookups' routines, made once.
    fn routine_port(&mut self) -> Result<Arc<OwnedHandle>, Error> {
        if let Some(port) = &self.routine_port {
            return Ok(Arc::clone(port));
        }
        let port = Arc::new(self.port.try_clone_to_owned()?);
        self.routine_port = Some(Arc::clone(&port));
        Ok(port)
    }

    /// Ends the lookup in slot `index` with Winsock's `error` (0 for
    /// success): stores its addresses and frees Windows' list.
    fn finish_lookup(&mut self, index: usize, error: u32) -> Option<Event> {
        let record = self.lookups.get(index)?;
        let (cookie, Resolving { out, port, discard }) = self.resolving.remove_slot(index)?;
        // SAFETY: the lookup has ended, so Windows and the routine are done
        // with the record; Windows set the field or left it null.
        let list = unsafe { field::<*mut ADDRINFOEXW>(record, offset_of!(Lookup, result)).read() };
        // Freed whatever the outcome (the routine's documentation).
        let list = NonNull::new(list).map(List);
        if discard.get() {
            return Some(Event::canceled(cookie));
        }
        if error != 0 {
            let error = Error::from_win32(error);
            // No cancellation handle is kept, so a provider cancellation of a
            // lookup the engine did not cancel is its own 30-second wait.
            let error = if error.kind() == ErrorKind::Canceled {
                Error::with_os_code(ErrorKind::TimedOut, error.os_code())
            } else {
                error
            };
            return Some(Event::new(cookie, Err(error)));
        }
        // A success with no list is no address, as on Unix.
        let Some(list) = list else {
            return Some(Event::new(cookie, Err(Error::new(ErrorKind::NotFound))));
        };
        let addrs = Addrs::collect(list.iter().filter_map(|entry| address(entry, port)));
        let found = u32::try_from(addrs.found()).unwrap_or(u32::MAX);
        // SAFETY: the engine keeps the buffer, untouched, until this event
        // has been reported.
        unsafe { out.write(addrs) };
        Some(Event::new(cookie, Ok(found)))
    }

    /// Turns one dequeued packet into an event, if it is one of ours.
    fn on_packet(&mut self, entry: OVERLAPPED_ENTRY, out: &mut VecDeque<Event>) {
        if entry.lpCompletionKey == RESOLVE_KEY {
            // The routine passes Winsock's error as the byte count.
            let index = self.lookups.index_of(entry.lpOverlapped.cast::<Lookup>());
            if let Some(event) =
                index.and_then(|index| self.finish_lookup(index, entry.dwNumberOfBytesTransferred))
            {
                out.push_back(event);
            }
            return;
        }
        if entry.lpCompletionKey != IO_KEY {
            return;
        }
        let Some(index) = self.overlapped.index_of(entry.lpOverlapped) else {
            return;
        };
        let Some((cookie, handle)) = self.pending.remove_slot(index) else {
            return;
        };
        // SAFETY: the packet ends the operation, so the kernel has finished
        // writing the entry, which lies inside the array.
        let internal = unsafe { (*entry.lpOverlapped).Internal };
        // The NTSTATUS sits in the low 32 bits of `Internal`.
        let status = u32::try_from(internal & 0xFFFF_FFFF).unwrap_or(u32::MAX).cast_signed();
        if let Some((_, call)) = self.socket_calls.remove_slot(index) {
            out.push_back(Event::new(cookie, Self::on_socket_call(call, &handle, status)));
            return;
        }
        if let Some((_, flight)) = self.handle_flights.remove_slot(index) {
            out.extend(self.handle_frame_packet(
                cookie,
                handle,
                flight,
                status,
                entry.dwNumberOfBytesTransferred,
            ));
            return;
        }
        if cookie.kind() == Some(SyscallOpKind::RecvMsg)
            && let Some(room) = self.messages.get(index)
        {
            let error = (status < 0).then(|| {
                // SAFETY: a pure status conversion.
                unsafe { RtlNtStatusToDosError(status) }
            });
            // SAFETY: this terminal packet returns ownership of the room.
            let room = unsafe { &*room };
            let transferred = entry.dwNumberOfBytesTransferred;
            let event = match room.received(transferred, error) {
                Ok((bytes, message)) => {
                    Event { message: Some(message), ..Event::new(cookie, Ok(bytes)) }
                }
                Err(error) => {
                    let moved = NonZeroU32::new(transferred).map_or(Moved::Nothing, Moved::Bytes);
                    Event { moved, ..Event::new(cookie, Err(error)) }
                }
            };
            out.push_back(event);
            return;
        }
        #[cfg(charon_hazmat)]
        if cookie.kind() == Some(SyscallOpKind::RawIoctl) {
            let bytes = entry.dwNumberOfBytesTransferred;
            let result = if status < 0 {
                // SAFETY: a pure status conversion.
                Err(Error::from_win32(unsafe { RtlNtStatusToDosError(status) }))
            } else if bytes == super::windows::COMPRESSION_SIZE {
                Ok(bytes)
            } else {
                Err(Error::new(ErrorKind::Other))
            };
            out.push_back(Event::new(cookie, result));
            return;
        }
        let result = if status >= 0 {
            Ok(entry.dwNumberOfBytesTransferred)
        } else {
            // SAFETY: a pure status conversion.
            eof_as_zero(unsafe { RtlNtStatusToDosError(status) })
        };
        // An aborted or failed transfer still reports what it moved.
        let moved =
            NonZeroU32::new(entry.dwNumberOfBytesTransferred).map_or(Moved::Nothing, Moved::Bytes);
        out.push_back(Event { moved, ..Event::new(cookie, result) });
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
            // SAFETY: as above; only accepts and connects use it.
            unsafe { self.addresses.free() };
            // SAFETY: no datagram operation is in flight.
            unsafe { self.messages.free() };
            // SAFETY: no handle message is in flight.
            unsafe { self.handle_rooms.free() };
            #[cfg(charon_hazmat)]
            if let Some(event) = self.control_event.take() {
                drop(ManuallyDrop::into_inner(event));
            }
        }
        // Likewise for the lookups' records, which their routines may yet
        // reach; each routine holds its own reference to the port.
        if (0..self.lookups.len).all(|index| self.resolving.get_slot(index).is_none()) {
            // SAFETY: no lookup is in flight.
            unsafe { self.lookups.free() };
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::WinIocp
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        #[cfg(charon_hazmat)]
        if kind == SyscallOpKind::RawIoctl {
            return self.control_event.is_some();
        }
        coverage::native(Backend::WinIocp, Os::Windows).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        match *request {
            Request::SendHandles { target, message } => {
                self.start_handles(cookie, target, HandleInput::Send(message))
            }
            Request::RecvHandles { target, buf, accept_sockets } => {
                self.start_handles(cookie, target, HandleInput::Receive(buf, accept_sockets))
            }
            Request::Read { target, buf, offset } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), offset, true)
            }
            Request::Write { target, buf, offset } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), offset, false)
            }
            Request::ReadDirect { target, buf, offset } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), Some(offset), true)
            }
            Request::WriteDirect { target, buf, offset } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), Some(offset), false)
            }
            Request::ReadvDirect { target, ref bufs, offset } => {
                self.start_transfer(cookie, target, TransferKind::Vectored(bufs), Some(offset), true)
            }
            Request::WritevDirect { target, ref bufs, offset } => self.start_transfer(
                cookie,
                target,
                TransferKind::Vectored(bufs),
                Some(offset),
                false,
            ),
            // A registered socket handle reads and writes like a pipe, and
            // Windows raises no signal for a vanished peer.
            Request::Recv { target, buf } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), None, true)
            }
            Request::Send { target, buf } => {
                self.start_transfer(cookie, target, TransferKind::Single(buf), None, false)
            }
            #[cfg(charon_hazmat)]
            Request::DeviceIoControl { target, out } => self.start_device_control(cookie, target, out),
            Request::SendMsg { target, ref message } => self.start_message(cookie, target, message::Operation::Send(message)),
            Request::RecvMsg { target, ref message } => {
                self.start_message(cookie, target, message::Operation::Receive(message))
            }
            Request::Timeout { duration } => self.start_timer(cookie, duration),
            Request::Shutdown { target, how } => self.shutdown(cookie, target, how),
            Request::Accept { target } => self.start_accept(cookie, target),
            Request::Connect { target, address: crate::net::SocketAddress::Ip(address) } => {
                self.start_connect(cookie, target, address)
            }
            // Socket creation and path operations would need the pool;
            // a Unix-domain connect has no route here.
            Request::FsSync { .. }
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. }
            | Request::RawUringCmd { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemCopy { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. } | Request::MemMap { .. }
            | Request::Socket { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::Connect { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::WatchVnode { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            // Only io_uring links operations; cached vectored I/O is Unix-only.
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::LinkTimeout { .. } => Start::Declined,
            Request::ResolveDns { host, port, family, out } => {
                self.start_lookup(cookie, host, port, family, out)
            }
            Request::SignalWait { signals, out } => self.start_signal_wait(cookie, signals, out),
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(flight) = self.handle_flights.get(cookie) {
            flight.canceling.set(true);
        }
        if let Some(handle) = self.pending.get(cookie) {
            let Some(entry) = self.overlapped.get(usize_from(cookie.slot().value())) else {
                return;
            };
            // SAFETY: the handle is open and the entry is in use by this
            // operation until its packet is processed.
            let canceled = unsafe { CancelIoEx(handle.as_handle().as_raw_handle(), entry) };
            // Not found means the operation is already completing; its
            // packet arrives either way.
            check(canceled).ok();
        } else if self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some(waiter) = self.waiters.remove(cookie) {
            self.release(waiter.signals);
            self.ready.push_back(Event::canceled(cookie));
        } else if let Some(lookup) = self.resolving.get(cookie) {
            // Winsock's handle lifetime ends at callback entry, which
            // can race cancellation. Keep the record and discard on reap.
            lookup.discard.set(true);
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
            (code == WAIT_TIMEOUT).ok_or_else(|| Error::from_win32(code))?;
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

#[cfg(all(test, not(miri)))]
mod tests {
    #![expect(clippy::expect_used, clippy::excessive_nesting, reason = "native IOCP test fixture")]

    use alloc::ffi::CString;
    use arbitrary_int::u24;

    use super::*;

    use crate::backend::BackendMask;
    use crate::buf::Heap;
    use crate::engine::{Config, Engine};
    use crate::op::{CancelEffect, Done, IpFamily, SyscallOp, TerminalOutcome};
    use crate::path::AddrBuf;
    use crate::process::ProcessControlBlock;

    #[cfg(charon_hazmat)]
    fn control_pipe() -> (Arc<OwnedDescriptor>, std::fs::File) {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_INBOUND};
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS,
        };

        let path = format!(r"\\.\pipe\charon-control-{}", std::process::id());
        let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
        // SAFETY: the path is terminated, and default security is requested.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                FILE_FLAG_OVERLAPPED | PIPE_ACCESS_INBOUND,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                4096,
                0,
                ptr::null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: CreateNamedPipeW returned an owned server handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let client = std::fs::OpenOptions::new().write(true).open(path).expect("connect pipe");
        let event = super::super::windows::new_event().expect("connect event");
        let mut entry = OVERLAPPED { hEvent: event.as_raw_handle(), ..OVERLAPPED::default() };
        // SAFETY: the client opened this server instance, so it is already
        // connected. The call reports ERROR_PIPE_CONNECTED without pending.
        let connected = unsafe { ConnectNamedPipe(raw, &raw mut entry) };
        assert_eq!(check(connected), Err(windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED));
        (Arc::new(OwnedDescriptor::Handle(handle)), client)
    }

    #[cfg(charon_hazmat)]
    #[test]
    fn buffered_control_pending_slot_survives_cancel_and_completion_races() {
        use std::io::Write as _;
        use std::os::windows::io::AsHandle as _;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};

        let (handle, mut writer) = control_pipe();
        let port = notifier().expect("completion port");
        let pcb = ProcessControlBlock::new();
        let mut driver =
            Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock());
        assert!(driver.associate(&handle).expect("associate overlapped pipe"));
        let mut bytes = RawArray::<[u8; 2]>::new(1);
        let out = bytes.get(0).expect("two output bytes");
        let raw = handle.as_handle().as_raw_handle();
        let mut events = VecDeque::new();
        let event = driver.control_event.as_ref().expect("control event").as_raw_handle();
        let mut observed = Ok(());

        for generation in 0..2 {
            // SAFETY: the driver keeps this event alive between operations.
            assert_ne!(unsafe { ResetEvent(event) }, 0);
            let cookie =
                CompletionCookie::for_slot(SyscallOpKind::RawIoctl, u24::new(0), generation);
            // The fixed compression query is usually immediate. An empty
            // connected pipe forces the same IOCP submit path to pend.
            let start = driver.issue_control(cookie, &handle, |entry| {
                // SAFETY: the fixture keeps its stable two-byte allocation
                // until completion and issue_control keeps the entry.
                observed = check(unsafe { ReadFile(raw, out.cast(), 2, ptr::null_mut(), entry) });
                observed
            });
            assert!(matches!(start, Start::Accepted));
            assert_eq!(observed, Err(ERROR_IO_PENDING));
            assert_eq!(Arc::strong_count(&handle), 2);
            driver.poll(&mut events, Wait::No).expect("pending poll");
            assert!(events.is_empty());

            if generation == 1 {
                writer.write_all(&[7, 9]).expect("release reader");
                // SAFETY: the driver's event is valid and only this fixture waits on it.
                assert_eq!(unsafe { WaitForSingleObject(event, 5_000) }, WAIT_OBJECT_0);
            }
            driver.cancel(cookie);
            driver.poll(&mut events, Wait::Yes).expect("terminal poll");
            let terminal = events.pop_front().expect("one terminal packet");
            assert_eq!(terminal.cookie, cookie);
            if generation == 0 {
                let error = terminal.result.expect_err("cancel before releasing the reader");
                assert_eq!(error.kind(), ErrorKind::Canceled);
                assert_eq!(
                    error.os_code(),
                    windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED.cast_signed()
                );
                assert!(matches!(terminal.moved, Moved::Nothing));
            } else {
                assert_eq!(terminal.result, Ok(2));
                // SAFETY: the successful packet confirms both bytes are initialized.
                assert_eq!(unsafe { out.read() }, [7, 9]);
            }
            assert_eq!(Arc::strong_count(&handle), 1);
            driver.poll(&mut events, Wait::No).expect("poll after completion");
            assert!(events.is_empty());
        }
        // SAFETY: both fixture requests have reached terminal completion.
        unsafe { bytes.free() };
    }

    fn lookup<'e>(host: &str) -> SyscallOp<'e, 'static, Heap> {
        SyscallOp::ResolveDns {
            host: CString::new(host).expect("host").into(),
            port: 443,
            family: Some(IpFamily::Ipv4),
            buf: AddrBuf::new(),
        }
    }

    /// Store a real Winsock result and hold its callback until the test releases it.
    fn pending_lookup(
        driver: &mut Driver<'_>,
        cookie: CompletionCookie,
        out: &AddrBuf,
        host: &str,
    ) -> *const OVERLAPPED {
        let host = CString::new(host).expect("numeric host");
        let host = lookup::wide_host(&host).expect("UTF-16 host");
        let mut lookup = Lookup::default();
        lookup.hints.ai_family = lookup::AF_INET;
        lookup.hints.ai_socktype = SOCK_STREAM;
        // SAFETY: a synchronous numeric lookup. The terminated host, hints and
        // output are valid through the call. Winsock owns the returned list.
        let result = unsafe {
            GetAddrInfoExW(
                host.as_ptr(),
                ptr::null(),
                NS_ALL,
                ptr::null(),
                &raw const lookup.hints,
                &raw mut lookup.result,
                ptr::null(),
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            )
        };
        assert_eq!(result, 0);
        assert!(!lookup.result.is_null());
        assert!(
            driver
                .resolving
                .insert(cookie, Resolving { out: out.raw(), port: 443, discard: Cell::new(false) },)
                .is_ok()
        );
        lookup.port = Arc::into_raw(driver.routine_port().expect("lookup port"));
        let record = driver.lookups.get(usize_from(cookie.slot().value())).expect("lookup slot");
        // SAFETY: the slot has no lookup in flight, so no provider is accessing it.
        unsafe { record.write(lookup) };
        record.cast::<OVERLAPPED>()
    }

    #[test]
    fn pending_lookup_cancellation_discards_only_its_own_result() {
        use std::os::windows::io::AsHandle as _;

        let pcb = ProcessControlBlock::new();
        pcb.winsock().start().expect("Winsock");
        let port = notifier().expect("completion port");
        let first = AddrBuf::new();
        let second = AddrBuf::new();
        let mut driver =
            Driver::new(port.as_handle(), 2, Quirks::empty(), pcb.console(), pcb.winsock());
        let first_cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
        let second_cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(1), 0);
        let first_callback = pending_lookup(&mut driver, first_cookie, &first, "127.0.0.1");
        let second_callback = pending_lookup(&mut driver, second_cookie, &second, "127.0.0.2");

        driver.cancel(first_cookie);
        let mut events = VecDeque::new();
        driver.poll(&mut events, Wait::No).expect("poll before callback");
        assert!(events.is_empty());
        // SAFETY: both records are initialized and have yet to run their callback.
        unsafe { resolved(0, 0, first_callback) };
        // SAFETY: as above, for the other slot.
        unsafe { resolved(0, 0, second_callback) };
        driver.poll(&mut events, Wait::No).expect("poll after callbacks");
        let canceled = events.pop_front().expect("canceled completion");
        assert_eq!(canceled.cookie, first_cookie);
        assert_eq!(canceled.result.expect_err("canceled").kind(), ErrorKind::Canceled);
        assert_eq!(canceled.moved, Moved::Nothing);
        core::assert_matches!(first.addresses(), []);
        let completed = events.pop_front().expect("successful completion");
        assert_eq!(completed.cookie, second_cookie);
        core::assert_matches!(completed.result, Ok(count) if count > 0);
        assert_eq!(second.addresses().first(), Some(&SocketAddr::from(([127, 0, 0, 2], 443))));
        driver.poll(&mut events, Wait::No).expect("poll after reap");
        assert!(events.is_empty());
    }

    /// A callback already queued when cancellation arrives is still
    /// discarded, and the slot's next lookup completes with its own result.
    #[test]
    fn queued_callback_is_discarded_and_its_slot_reused() {
        use std::os::windows::io::AsHandle as _;

        let pcb = ProcessControlBlock::new();
        pcb.winsock().start().expect("Winsock");
        let port = notifier().expect("completion port");
        let out = AddrBuf::new();
        let mut driver =
            Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock());
        let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
        let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
        // SAFETY: the record is initialized and has yet to run its callback.
        unsafe { resolved(0, 0, callback) };
        driver.cancel(cookie);
        let mut events = VecDeque::new();
        driver.poll(&mut events, Wait::No).expect("poll");
        let canceled = events.pop_front().expect("canceled completion");
        assert_eq!(canceled.cookie, cookie);
        assert_eq!(canceled.result.expect_err("canceled").kind(), ErrorKind::Canceled);
        assert_eq!(canceled.moved, Moved::Nothing);
        core::assert_matches!(out.addresses(), []);
        assert!(events.is_empty());

        let reused = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 1);
        let callback = pending_lookup(&mut driver, reused, &out, "127.0.0.2");
        // SAFETY: as above, for the slot's next lookup.
        unsafe { resolved(0, 0, callback) };
        driver.poll(&mut events, Wait::No).expect("poll reused slot");
        let completed = events.pop_front().expect("successful completion");
        assert_eq!(completed.cookie, reused);
        core::assert_matches!(completed.result, Ok(count) if count > 0);
        assert_eq!(out.addresses().first(), Some(&SocketAddr::from(([127, 0, 0, 2], 443))));
        assert!(events.is_empty());
    }

    /// A provider abort the engine did not request is the lookup's own
    /// timeout: it fails as `TimedOut` with Winsock's code and no addresses.
    #[test]
    fn provider_abort_fails_as_a_timeout() {
        use std::os::windows::io::AsHandle as _;
        use windows_sys::Win32::Networking::WinSock::WSA_E_CANCELLED;

        let pcb = ProcessControlBlock::new();
        pcb.winsock().start().expect("Winsock");
        let port = notifier().expect("completion port");
        let out = AddrBuf::new();
        let mut driver =
            Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock());
        let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
        let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
        // SAFETY: the record is initialized and has yet to run its callback.
        unsafe { resolved(WSA_E_CANCELLED.cast_unsigned(), 0, callback) };
        let mut events = VecDeque::new();
        driver.poll(&mut events, Wait::No).expect("poll");
        let failed = events.pop_front().expect("failed completion");
        assert_eq!(failed.cookie, cookie);
        let error = failed.result.expect_err("timed out");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.os_code(), WSA_E_CANCELLED);
        core::assert_matches!(out.addresses(), []);
        assert!(events.is_empty());
    }

    /// Teardown with a lookup pending keeps its record and the routine's
    /// port, so a callback after the driver is gone still posts its packet.
    #[test]
    fn teardown_leaves_a_pending_lookup_its_record_and_port() {
        use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

        let pcb = ProcessControlBlock::new();
        pcb.winsock().start().expect("Winsock");
        let port = notifier().expect("completion port");
        let out = AddrBuf::new();
        let mut driver =
            Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock());
        let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
        let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
        drop(driver);
        // SAFETY: the driver leaked the record because its lookup was in
        // flight; the callback has yet to run.
        unsafe { resolved(0, 0, callback) };
        let mut entries = [OVERLAPPED_ENTRY::default()];
        let mut removed = 0;
        // SAFETY: the port is open and the array holds one entry.
        let ok = unsafe {
            GetQueuedCompletionStatusEx(
                port.as_raw_handle(),
                entries.as_mut_ptr(),
                1,
                &raw mut removed,
                0,
                0,
            )
        };
        assert_ne!(ok, 0, "the routine posted its packet");
        assert_eq!(removed, 1);
        let [entry] = entries;
        assert_eq!(entry.lpCompletionKey, RESOLVE_KEY);
        assert_eq!(entry.lpOverlapped.cast_const(), callback);
    }

    #[test]
    fn canceled_lookup_cannot_discard_another_slots_result() {
        let pcb = ProcessControlBlock::new();
        let config = Config::default().with_backends(BackendMask::WIN_IOCP).with_capacity(2);
        Engine::<Heap>::scope(&pcb, &config, |engine| {
            for _ in 0..16 {
                let first = engine.submit(lookup("localhost")).expect("first lookup");
                let second = engine.submit(lookup("127.0.0.2")).expect("second lookup");
                let first_cookie = first.cookie();
                let second_cookie = second.cookie();
                let _canceling = engine.cancel(first);
                let mut seen = [false; 2];
                for _ in 0..2 {
                    let done = engine.wait().expect("wait").expect("lookup completion");
                    let Done::ResolveDns { buf, .. } = done.done else {
                        core::assert_matches!(done.done, Done::ResolveDns { .. });
                        return;
                    };
                    if done.cookie == first_cookie {
                        let [first_seen, _] = &mut seen;
                        assert!(!*first_seen);
                        *first_seen = true;
                        assert!(match done.outcome {
                            TerminalOutcome::Canceled(CancelEffect::NoEffect) => buf.addresses().is_empty(),
                            TerminalOutcome::Completed(count) => count > 0,
                            TerminalOutcome::Canceled(_) | TerminalOutcome::Failed { .. } => false
                        }, "{:?}", done.outcome);
                    } else {
                        let [_, second_seen] = &mut seen;
                        assert!(!*second_seen);
                        *second_seen = true;
                        assert_eq!(done.cookie, second_cookie);
                        core::assert_matches!(done.outcome, TerminalOutcome::Completed(count) if count > 0);
                        assert!(buf.addresses().iter().all(|addr| addr.ip() == core::net::Ipv4Addr::new(127, 0, 0, 2)));
                    }
                }
                assert_eq!(seen, [true; 2]);
                assert!(engine.wait().expect("wait").is_none());
            }
            let _drained_on_drop = engine.submit(lookup("localhost")).expect("lookup for teardown");
        }).expect("IOCP engine");
    }
}
