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
use core::time::Duration;

use std::os::windows::io::{
    AsHandle as _, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle,
};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, INVALID_HANDLE_VALUE,
    RtlNtStatusToDosError, STATUS_CANCELLED, WAIT_IO_COMPLETION, WAIT_TIMEOUT,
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

use super::windows::readiness::{Notice, Notifications, notice};
use super::windows::{
    AddressRoom, MAX_SCATTER_PAGES, check, eof_as_zero, fill_scatter_segments,
    issue_scatter_gather, last_error, split_offset,
};
use super::windows::{handles, message};
use super::{
    Attachment, Direction, Driver as DriverTrait, Event, HeldDescriptor, Moved, RawBuf, RawBufs,
    Request, Start, Wait,
};
use super::{console, lookup};
use crate::backend::{Backend, BackendMask};
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{
    IpFamily, OwnedDescriptor, PollEvents, PollInterest, SignalInfo, SignalSet, SyscallOpKind,
};
use crate::path::{Addrs, RawAddrs, RawPath};
use crate::quirks::Quirks;
use crate::slots::BySlot;
use crate::timers::Timers;

/// Completion key of packets for operations on associated handles.
const IO_KEY: usize = 1;
/// Completion key of wakeup packets.
pub(crate) const WAKE_KEY: usize = 2;
/// Completion key of the console handler's wakeups (`sys::console`). The
/// driver needs no packet to find a signal (it checks the pending set on
/// every poll while it has waits); the packet only ends a blocking wait.
pub(crate) const SIGNAL_KEY: usize = 3;
/// Completion key of the packets a name lookup's routine posts
/// ([`resolved`]).
const RESOLVE_KEY: usize = 4;
/// Completion key of the packets a child-process wait callback posts.
const CHILD_WAIT_KEY: usize = 5;
/// Completion key of Windows IoRing completion-event wakeups.
pub(crate) const IORING_KEY: usize = 6;
/// Completion key of Windows RIO completion-queue notifications.
pub(crate) const RIO_KEY: usize = 7;

/// The keys from here on are readiness waits', one per engine slot.
const READINESS_KEYS: usize = 1 << 8;

/// Most packets taken from the port per wait: the length of the array on
/// `poll`'s stack the system fills, so no buffer is allocated or kept.
const ENTRIES: u32 = 64;

/// A readiness wait whose registration still names its slot.
#[derive(Debug)]
struct ReadinessWait {
    /// The registered socket, open until the registration is gone.
    socket: HeldDescriptor,
    interest: PollInterest,
    stage: Stage,
}

/// How far a readiness wait is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Waiting,
    /// The socket was ready; the registration is being removed.
    Seen(PollEvents),
    /// Cancelled; the registration is being removed.
    Canceled,
}

impl Stage {
    const fn event(self, cookie: CompletionCookie) -> Event {
        match self {
            Self::Seen(events) => Event::new(cookie, Ok(events.bits())),
            Self::Canceled => Event::canceled(cookie),
            // Only this driver removes a registration.
            Self::Waiting => Event::new(cookie, Err(Error::new(ErrorKind::Other))),
        }
    }
}

/// The key of the packets for the readiness wait in the slot of `cookie`.
const fn readiness_key(cookie: CompletionCookie) -> usize {
    READINESS_KEYS.saturating_add(usize_from(cookie.slot().value()))
}

/// Creates the completion port.
pub(crate) fn notifier() -> Result<OwnedHandle, Error> {
    // The owner's previous polls may still count against port concurrency
    // while a readiness waiter dequeues on another thread.
    // SAFETY: creating a new port; no handle is associated yet.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 2) };
    if port.is_null() {
        return Err(Error::from_win32(last_error()));
    }
    // SAFETY: a new handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(port) })
}

/// Posts a wakeup packet with the given completion key. Safe to call from any thread.
pub(crate) fn notify_with_key(port: &OwnedHandle, key: usize) {
    // SAFETY: the port is valid; the packet carries no OVERLAPPED.
    let posted = unsafe { PostQueuedCompletionStatus(port.as_raw_handle(), 0, key, ptr::null()) };
    // A failed post means the port itself is broken, and the waiting
    // thread's own call reports that.
    check(posted).ok();
}

/// Posts a wakeup packet. Safe to call from any thread.
pub(crate) fn notify(port: &OwnedHandle) {
    notify_with_key(port, WAKE_KEY);
}

/// A dequeued packet. Only the owner turns the address into a validated
/// slot; the readiness waiter never accesses the target.
#[derive(Debug)]
pub(crate) struct PortPacket {
    key: usize,
    address: usize,
    transferred: u32,
}

impl From<OVERLAPPED_ENTRY> for PortPacket {
    fn from(entry: OVERLAPPED_ENTRY) -> Self {
        Self {
            key: entry.lpCompletionKey,
            address: entry.lpOverlapped.addr(),
            transferred: entry.dwNumberOfBytesTransferred,
        }
    }
}

fn timeout_millis(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |timeout| {
        // Round up so a timer is never reported early.
        let millis = timeout.as_nanos().div_ceil(1_000_000);
        u32::try_from(millis).unwrap_or(INFINITE).min(INFINITE.saturating_sub(1))
    })
}

/// Whether a wait runs the APCs queued to the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alertable {
    No,
    Yes,
}

/// Takes the packets that arrived. None after `timeout`, or, in an alertable
/// wait, once APCs have run.
fn dequeue(
    port: BorrowedHandle<'_>,
    entries: &mut [OVERLAPPED_ENTRY],
    timeout: u32,
    alertable: Alertable,
) -> Result<usize, Error> {
    let count = u32::try_from(entries.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut removed = 0_u32;
    // SAFETY: `entries` has room for `count` entries, and `removed` is writable.
    let ok = unsafe {
        GetQueuedCompletionStatusEx(
            port.as_raw_handle(),
            entries.as_mut_ptr(),
            count,
            &raw mut removed,
            timeout,
            i32::from(alertable == Alertable::Yes),
        )
    };
    if ok == 0 {
        let code = last_error();
        matches!(code, WAIT_TIMEOUT | WAIT_IO_COMPLETION).ok_or_else(|| Error::from_win32(code))?;
        return Ok(0);
    }
    Ok(usize_from(removed))
}

pub(crate) fn wait_packet(
    port: &OwnedHandle,
    timeout: Option<Duration>,
) -> Result<Option<PortPacket>, Error> {
    let mut entry = OVERLAPPED_ENTRY::default();
    let removed = dequeue(
        port.as_handle(),
        core::slice::from_mut(&mut entry),
        timeout_millis(timeout),
        Alertable::No,
    )?;
    Ok((removed != 0).then(|| PortPacket::from(entry)))
}

/// One `T` per engine slot, allocated once: an `OVERLAPPED`, or a name
/// lookup's [`Lookup`].
///
/// The system writes into an entry while its operation is in flight, so the
/// array is never reached through a Rust reference, only through raw
/// pointers into the allocation.
#[derive(Debug)]
pub(super) struct RawArray<T> {
    base: NonNull<T>,
    len: usize,
}

impl<T: Default> RawArray<T> {
    pub(super) fn new(len: usize) -> Result<Self, Error> {
        let boxed: Box<[T]> = crate::fallible::boxed_slice(len, |_| T::default())?;
        let raw: *mut [T] = Box::into_raw(boxed);
        // `Box::into_raw` never returns null.
        let base = NonNull::new(raw.cast::<T>()).unwrap_or(NonNull::dangling());
        Ok(Self { base, len })
    }
}

impl<T> RawArray<T> {
    /// The entry for slot `index`.
    pub(super) fn get(&self, index: usize) -> Option<*mut T> {
        (index < self.len).then(|| self.base.as_ptr().wrapping_add(index))
    }

    /// The slot whose entry `entry` points at, if it points into the array.
    fn index_of(&self, address: usize) -> Option<usize> {
        crate::num::element_index(self.base.as_ptr().addr(), address, size_of::<T>(), self.len)
    }

    /// Frees the array.
    ///
    /// # Safety
    ///
    /// No operation may be in flight: the kernel must hold no pointer into
    /// the array.
    pub(super) unsafe fn free(&mut self) {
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
const fn write_record(out: RawBuf, info: SignalInfo) -> u32 {
    // SAFETY: `out` is a `SignalBuf`'s record, allocated for one
    // `console::Record` (`SignalInfo`) and so aligned for it, which the
    // engine keeps alive and nothing else touches while the wait is in
    // flight.
    unsafe { out.ptr.cast::<console::Record>().write(info) };
    const { crate::num::const_u32(console::RECORD_LEN) }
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
    lookup::address(entry.ai_family, raw, Some(port))
}

/// The addresses of `host`, each with `port`, through `GetAddrInfoExW`
/// without an `OVERLAPPED`: the calling thread waits for the lookup,
/// without bound. For the blocking pool's workers behind
/// `Quirks::DNS_MAY_BLOCK` (Q5); the engine starts Winsock first.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for a host Windows cannot take; the
/// resolver's error; [`ErrorKind::NotFound`] for a success with no list.
pub(crate) fn resolve_blocking(
    host: &core::ffi::CStr,
    port: u16,
    family: Option<IpFamily>,
) -> Result<Addrs, Error> {
    let host = lookup::wide_host(host)?;
    let hints = ADDRINFOEXW {
        ai_family: match family {
            None => 0,
            Some(IpFamily::Ipv4) => lookup::AF_INET,
            Some(IpFamily::Ipv6) => lookup::AF_INET6,
        },
        // One socket type, as for the asynchronous lookup.
        ai_socktype: SOCK_STREAM,
        ..ADDRINFOEXW::default()
    };
    let mut list = ptr::null_mut();
    // SAFETY: the host is NUL-terminated and, like the hints and the
    // result pointer, outlives the call; with no `OVERLAPPED`, timeout or
    // routine the call returns only once the lookup has ended.
    let code = unsafe {
        GetAddrInfoExW(
            host.as_ptr(),
            ptr::null(),
            NS_ALL,
            ptr::null(),
            &raw const hints,
            &raw mut list,
            ptr::null(),
            ptr::null(),
            None,
            ptr::null_mut(),
        )
    };
    // Freed whatever the outcome, as for the asynchronous lookup.
    let list = NonNull::new(list).map(List);
    if code != 0 {
        return Err(Error::from_win32(code.cast_unsigned()));
    }
    let list = list.ok_or(Error::new(ErrorKind::NotFound))?;
    Ok(Addrs::collect(list.iter().filter_map(|entry| address(entry, port))))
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
    /// What `WaitCommEvent` saw, by slot.
    serial_events: RawArray<u32>,
    handle_rooms: RawArray<HandleRoom>,
    handle_flights: BySlot<HandleFlight>,
    /// Accepts and connects in flight, by slot.
    socket_calls: BySlot<SocketCall>,
    /// Handles kept open for operations in flight, by engine slot.
    pending: BySlot<Arc<OwnedDescriptor>>,
    /// Receives cancelled to start again (`catch_close`), with the buffer of
    /// each that is not a handle message.
    again: BySlot<Option<RawBuf>>,
    /// Receives whose peer was not gone yet at the last look
    /// (`catch_close`).
    looks: BySlot<Look>,
    /// When to look at each of them again.
    next_looks: Timers,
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
    /// Active directory watches (`ReadDirectoryChangesW`), by engine slot.
    watches: BySlot<WatchSlot>,
    /// Active child-process waits (`RegisterWaitForSingleObject`), by engine slot.
    child_waits: BySlot<ChildWait>,
    /// Socket readiness waits, by engine slot, until their registrations are
    /// removed.
    readiness: BySlot<ReadinessWait>,
    /// `None` where the system posts no socket readiness.
    notifications: Option<Notifications>,
    /// Results known without a packet (immediate failures, cancellations).
    ready: VecDeque<Event>,
    /// Secondary backends whose dedicated IOCP wake keys arrived since the
    /// last secondary poll, coalesced across batches and parked-waiter packets.
    secondary_wakes: BackendMask,
    /// Whether blocking waits run APCs, for the `WinApc` secondary.
    alertable: Alertable,
}

struct ChildWaitCtx {
    port: Arc<OwnedHandle>,
    cookie: CompletionCookie,
}

struct ChildWait {
    wait_handle: windows_sys::Win32::Foundation::HANDLE,
    proc_handle: windows_sys::Win32::Foundation::HANDLE,
    ctx: *mut ChildWaitCtx,
}

impl Drop for ChildWait {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Threading::UnregisterWaitEx;

        // SAFETY: `wait_handle` came from `RegisterWaitForSingleObject`;
        // `INVALID_HANDLE_VALUE` waits for any running callback to finish.
        unsafe { UnregisterWaitEx(self.wait_handle, INVALID_HANDLE_VALUE) };
        // SAFETY: no callback can run after `UnregisterWaitEx` returns.
        drop(unsafe { Box::from_raw(self.ctx) });
    }
}

unsafe extern "system" fn child_wait_callback(context: *mut core::ffi::c_void, _timed_out: u8) {
    // SAFETY: `context` is a live `ChildWaitCtx` kept alive until
    // `UnregisterWaitEx` completes on the engine thread.
    let ctx = unsafe { &*context.cast::<ChildWaitCtx>() };
    let slot = ctx.cookie.slot().value();
    // SAFETY: `ctx.port` keeps the completion port open.
    unsafe {
        PostQueuedCompletionStatus(
            ctx.port.as_raw_handle(),
            slot,
            CHILD_WAIT_KEY,
            ptr::without_provenance(usize::from(ctx.cookie.generation())),
        );
    }
}

struct WatchSlot {
    events: crate::op::VnodeEvents,
    // 4-byte aligned buffer kept alive until `ReadDirectoryChangesW` completes.
    _buf: Box<[u32; 1024]>,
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

/// The delay before the second look at a receive (`Driver::catch_close`),
/// doubled each time.
const FIRST_LOOK: Duration = Duration::from_millis(1);
/// The longest delay between two looks.
const LAST_LOOK: Duration = Duration::from_secs(1);

/// A receive to look at again (`Driver::catch_close`).
#[derive(Clone, Copy)]
struct Look {
    /// Its buffer, unless it is a handle message.
    buf: Option<RawBuf>,
    /// The delay after this look.
    next: Duration,
}

#[derive(Clone, Copy)]
enum TransferKind<'a> {
    Single(RawBuf),
    Vectored(&'a RawBufs),
}

impl<'env> Driver<'env> {
    /// Starts a directory watch on an IOCP-associated directory handle via
    /// `ReadDirectoryChangesW`. Only `WRITE`, `ATTRIB` and `REVOKE` agree with
    /// directory-change semantics; other events or non-directory handles are
    /// refused before arming.
    fn start_watch(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        events: crate::op::VnodeEvents,
    ) -> Start {
        use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, GetLastError};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_BASIC_INFO, FILE_NOTIFY_CHANGE_ATTRIBUTES,
            FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE,
            FileBasicInfo, GetFileInformationByHandleEx, ReadDirectoryChangesW,
        };

        use crate::op::VnodeEvents;

        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        };
        if !events
            .difference(VnodeEvents::WRITE | VnodeEvents::ATTRIB | VnodeEvents::REVOKE)
            .is_empty()
        {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let handle = target.descriptor.as_raw_handle();
        // A change reported at once would bring no packet, and its records
        // are decoded only when one arrives.
        if super::windows::skips_port_on_success(handle) != Some(false) {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let mut basic = FILE_BASIC_INFO::default();
        let basic_len = crate::num::size_u32::<FILE_BASIC_INFO>();
        // SAFETY: `handle` is borrowed live and `basic` is writable for `basic_len` bytes.
        let got_info = unsafe {
            GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut basic).cast(), basic_len)
        };
        if got_info == 0 || basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        }
        let mut filter = 0u32;
        if events.contains(VnodeEvents::WRITE) {
            filter |= FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE;
        }
        if events.contains(VnodeEvents::ATTRIB) {
            filter |= FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SECURITY;
        }
        if filter == 0 {
            filter = FILE_NOTIFY_CHANGE_ATTRIBUTES;
        }
        let slot_index = usize_from(cookie.slot().value());
        let Some(entry) = self.overlapped.get(slot_index) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let mut buf: Box<[u32; 1024]> = match crate::fallible::boxed_array(|_| 0) {
            Ok(buf) => buf,
            Err(error) => return Start::Rejected(error),
        };
        let buf_ptr = buf.as_mut_ptr().cast();
        let buf_len = u32::try_from(size_of::<[u32; 1024]>()).unwrap_or(4096);
        if self.watches.insert(cookie, WatchSlot { events, _buf: buf }).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if self.pending.insert(cookie, Arc::clone(&registered.descriptor)).is_err() {
            let _ = self.watches.remove(cookie);
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        // SAFETY: the slot's entry is not in use and lies inside the array.
        unsafe { entry.write(OVERLAPPED::default()) };
        // SAFETY: `handle` is associated with `self.port`, `buf_ptr` lives in
        // `self.watches` until the completion packet arrives, and `entry` lives
        // in `self.overlapped`.
        let ok = unsafe {
            ReadDirectoryChangesW(handle, buf_ptr, buf_len, 0, filter, ptr::null_mut(), entry, None)
        };
        if ok != 0 {
            return Start::Accepted;
        }
        // SAFETY: reading the thread's last Win32 error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_IO_PENDING {
            return Start::Accepted;
        }
        let _ = self.pending.remove(cookie);
        let _ = self.watches.remove(cookie);
        Start::Rejected(Error::from_win32(code))
    }

    fn on_watch(
        cookie: CompletionCookie,
        watch: &WatchSlot,
        status: i32,
        transferred: u32,
    ) -> Event {
        use crate::op::VnodeEvents;

        if status == STATUS_CANCELLED {
            return Event::canceled(cookie);
        }
        if status < 0 {
            // SAFETY: pure translation of a returned NT status.
            return Event::new(
                cookie,
                Err(Error::from_win32(unsafe { RtlNtStatusToDosError(status) })),
            );
        }
        if transferred == 0 {
            return Event::new(cookie, Ok(VnodeEvents::REVOKE.bits()));
        }
        let seen = watch.events.intersection(VnodeEvents::WRITE | VnodeEvents::ATTRIB);
        let bits = if seen.is_empty() { VnodeEvents::REVOKE.bits() } else { seen.bits() };
        Event::new(cookie, Ok(bits))
    }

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
            } else if let TransferKind::Single(buf) = payload
                && read
                && registered.unix_stream
            {
                self.catch_close(cookie, Some(buf));
            }
        } else if super::windows::skips_port_on_success(handle) == Some(true) {
            // No packet follows a transfer that finished at once here.
            // SAFETY: the call has finished, so the kernel no longer writes
            // the slot's entry, which lies inside the array.
            let moved = unsafe { (*entry).InternalHigh };
            self.pending.remove(cookie);
            let moved = u32::try_from(moved).unwrap_or(u32::MAX);
            self.ready.push_back(Event::new(cookie, Ok(moved)));
        }
        Start::Accepted
    }

    /// Watches the pending receive of `cookie` on a Unix-domain stream for a
    /// peer that is gone, then cancels it; its packet starts it again.
    /// Windows can lose a close that races the start of a receive, which then
    /// waits for ever, while a new receive ends at once. The socket can show
    /// such a close only after the receive waits, so this looks now and, with
    /// growing delays, until the receive ends. One that did see the close
    /// finishes despite the cancel or ends the same way the second time.
    fn catch_close(&mut self, cookie: CompletionCookie, buf: Option<RawBuf>) {
        self.look(cookie, Look { buf, next: FIRST_LOOK });
    }

    /// Looks again at every receive that is due.
    fn look_again(&mut self) {
        let now = std::time::Instant::now();
        while let Some(cookie) = self.next_looks.due(now) {
            if let Some(look) = self.looks.remove(cookie) {
                self.look(cookie, look);
            }
        }
    }

    fn stop_looks(&mut self, cookie: CompletionCookie) {
        if self.looks.remove(cookie).is_some() {
            self.next_looks.cancel(cookie);
        }
    }

    fn look(&mut self, cookie: CompletionCookie, look: Look) {
        let (Some(handle), Some(entry)) =
            (self.pending.get(cookie), self.overlapped.get(usize_from(cookie.slot().value())))
        else {
            return;
        };
        let handle = handle.as_handle();
        if !super::windows::hung_up(handle) {
            let next = look.next.saturating_mul(2).min(LAST_LOOK);
            if self.looks.insert(cookie, Look { next, ..look }).is_ok() {
                self.next_looks.add(cookie, look.next);
            }
            return;
        }
        if self.again.insert(cookie, look.buf).is_err() {
            return;
        }
        // SAFETY: the handle is open and the entry is in use by this
        // operation until its packet is processed.
        let canceled = unsafe { CancelIoEx(handle.as_raw_handle(), entry) };
        // Not found means the receive is already completing.
        check(canceled).ok();
    }

    /// Issues the receive into `buf` that `catch_close` cancelled once more:
    /// an event if it finished without a packet.
    fn receive_again(
        &mut self,
        cookie: CompletionCookie,
        handle: Arc<OwnedDescriptor>,
        buf: RawBuf,
    ) -> Option<Event> {
        let raw = handle.as_handle().as_raw_handle();
        let entry = self.overlapped.get(usize_from(cookie.slot().value()))?;
        if self.pending.insert(cookie, handle).is_err() {
            return Some(Event::new(cookie, Err(Error::new(ErrorKind::Busy))));
        }
        // SAFETY: the packet of the first receive freed the slot's entry.
        unsafe { entry.write(OVERLAPPED::default()) };
        // SAFETY: handle and buffer stay live until packet arrival.
        let ok = unsafe { ReadFile(raw, buf.ptr.as_ptr(), buf.len, ptr::null_mut(), entry) };
        let result = match check(ok) {
            Err(ERROR_IO_PENDING) => {
                self.catch_close(cookie, Some(buf));
                return None;
            }
            Err(code) => eof_as_zero(code),
            // No packet follows a receive that finished at once here.
            Ok(()) if super::windows::skips_port_on_success(raw) == Some(true) => {
                // SAFETY: the call has finished, so the kernel no longer
                // writes the entry.
                Ok(u32::try_from(unsafe { (*entry).InternalHigh }).unwrap_or(u32::MAX))
            }
            Ok(()) => return None,
        };
        self.pending.remove(cookie);
        Some(Event::new(cookie, result))
    }

    /// Issues one overlapped call on the slot's `OVERLAPPED`, holding the
    /// registered handle until the packet arrives. `immediate` names the
    /// one failure code that means the call finished at once without a
    /// packet (as success); any other synchronous failure queues no packet
    /// and completes here.
    fn issue_overlapped(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        offset: u64,
        immediate: Option<u32>,
        issue: impl FnOnce(
            windows_sys::Win32::Foundation::HANDLE,
            *mut OVERLAPPED,
        ) -> windows_sys::core::BOOL,
    ) -> Start {
        let Some(registered) =
            target.registered.filter(|registered| registered.attachment == Attachment::Associated)
        else {
            return Start::Declined;
        };
        let Some(entry) = self.overlapped.get(usize_from(cookie.slot().value())) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        if self.pending.insert(cookie, Arc::clone(&registered.descriptor)).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let mut overlapped = OVERLAPPED::default();
        let (low, high) = split_offset(offset);
        overlapped.Anonymous.Anonymous.Offset = low;
        overlapped.Anonymous.Anonymous.OffsetHigh = high;
        // SAFETY: the reserved slot's OVERLAPPED is idle and in the array.
        unsafe { entry.write(overlapped) };
        let handle = target.descriptor.as_raw_handle();
        let result = match check(issue(handle, entry)) {
            Err(code) if code == ERROR_IO_PENDING => return Start::Accepted,
            Err(code) if Some(code) == immediate => Ok(0),
            Err(code) => Err(Error::from_win32(code)),
            // A handle that skips the port on success gets no packet. If the
            // query fails, wait for one: completing now would let a late
            // packet end whatever reuses the slot.
            Ok(()) if super::windows::skips_port_on_success(handle) == Some(true) => Ok(0),
            Ok(()) => return Start::Accepted,
        };
        self.pending.remove(cookie);
        self.ready.push_back(Event::new(cookie, result));
        Start::Accepted
    }

    /// `LockFileEx` on a registered file. The packet arrives when the lock
    /// is granted, or when a waiting lock is cancelled (`CancelIoEx`) with
    /// no lock taken.
    fn start_lock(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        mode: crate::op::LockMode,
        range: crate::op::LockRange,
        wait: crate::op::LockWait,
    ) -> Start {
        use windows_sys::Win32::Storage::FileSystem::{
            LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        };
        let mut flags = 0;
        if matches!(mode, crate::op::LockMode::Exclusive) {
            flags |= LOCKFILE_EXCLUSIVE_LOCK;
        }
        if matches!(wait, crate::op::LockWait::Fail) {
            flags |= LOCKFILE_FAIL_IMMEDIATELY;
        }
        let (offset, len) = super::windows::lock_span(range);
        let (len_low, len_high) = split_offset(len);
        self.issue_overlapped(cookie, target, offset, None, |handle, entry| {
            // SAFETY: the handle and the slot's OVERLAPPED stay live until
            // the packet arrives or this call fails without one.
            unsafe { LockFileEx(handle, flags, 0, len_low, len_high, entry) }
        })
    }

    /// `WaitCommEvent` on a registered communication port. Cancelling it (`CancelIoEx`)
    /// loses no event.
    fn start_serial_wait(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        events: crate::op::SerialEvents,
    ) -> Start {
        // The events are read when the packet arrives, so there must be one.
        if super::windows::skips_port_on_success(target.descriptor.as_raw_handle()) != Some(false) {
            return Start::Declined;
        }
        let Some(seen) = self.serial_events.get(usize_from(cookie.slot().value())) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        self.issue_overlapped(cookie, target, 0, None, |handle, entry| {
            // SAFETY: as for `LockFileEx`, and the slot's events stay live with it.
            unsafe { super::windows::serial::wait_event(handle, events, seen, entry) }
        })
    }

    /// `ConnectNamedPipe` on a registered server end. A client that opened
    /// the pipe first makes the call fail with `ERROR_PIPE_CONNECTED` and
    /// no packet: that is this operation's success.
    fn start_pipe_connect(&mut self, cookie: CompletionCookie, target: super::Target<'_>) -> Start {
        use windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED;
        use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
        self.issue_overlapped(cookie, target, 0, Some(ERROR_PIPE_CONNECTED), |handle, entry| {
            // SAFETY: as for `LockFileEx`.
            unsafe { ConnectNamedPipe(handle, entry) }
        })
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
    ) -> Result<Self, Error> {
        Ok(Self {
            port,
            overlapped: RawArray::new(capacity)?,
            segments: RawArray::new(capacity)?,
            addresses: RawArray::new(capacity)?,
            messages: RawArray::new(capacity)?,
            serial_events: RawArray::new(capacity)?,
            handle_rooms: RawArray::new(capacity)?,
            handle_flights: BySlot::new(capacity)?,
            socket_calls: BySlot::new(capacity)?,
            pending: BySlot::new(capacity)?,
            again: BySlot::new(capacity)?,
            looks: BySlot::new(capacity)?,
            next_looks: Timers::new(capacity)?,
            #[cfg(charon_hazmat)]
            control_event: super::windows::new_event().map(ManuallyDrop::new),
            timers: Timers::new(capacity)?,
            waiters: BySlot::new(capacity)?,
            waits: 0,
            quirks,
            console,
            resolving: BySlot::new(capacity)?,
            lookups: RawArray::new(capacity)?,
            routine_port: None,
            winsock,
            watches: BySlot::new(capacity)?,
            child_waits: BySlot::new(capacity)?,
            readiness: BySlot::new(capacity)?,
            notifications: Notifications::get(),
            ready: crate::fallible::deque(capacity)?,
            secondary_wakes: BackendMask::empty(),
            alertable: Alertable::No,
        })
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

    /// The registered, associated IP stream socket `target` names (RIO
    /// sockets included), with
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
        // A RIO socket keeps its port association for `ConnectEx`.
        let Some(registered) = target.registered.filter(|registered| {
            matches!(registered.attachment, Attachment::Associated | Attachment::Rio(_))
        }) else {
            return Err(Start::Declined);
        };
        let Some(domain) = super::windows::stream_domain(target.descriptor) else {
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
        // A RIO socket never listens; only its `ConnectEx` runs here.
        if target
            .registered
            .is_some_and(|registered| matches!(registered.attachment, Attachment::Rio(_)))
        {
            return Start::Declined;
        }
        let (listener, domain, entry, room) = match self.socket_target(cookie, target) {
            Ok(found) => found,
            Err(start) => return start,
        };
        if matches!(domain, crate::op::SocketDomain::Bluetooth(_) | crate::op::SocketDomain::HyperV)
        {
            match super::windows::has_accept_ex(target.descriptor) {
                Ok(true) => {}
                Ok(false) => return Start::Declined,
                Err(error) => return Start::Rejected(error),
            }
        }
        let socket =
            if matches!(domain, crate::op::SocketDomain::Ipv4 | crate::op::SocketDomain::Ipv6)
                && super::windows::is_rio_flagged_listener(target.descriptor)
            {
                super::windows::new_rio_socket(domain, crate::op::SocketType::Stream)
            } else {
                super::windows::new_socket(domain, crate::op::SocketType::Stream)
            };
        let socket = match socket {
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
        let wildcard = match domain {
            crate::op::SocketDomain::Ipv4 => SocketAddr::from(([0; 4], 0)),
            crate::op::SocketDomain::Ipv6 => SocketAddr::from(([0_u16; 8], 0)),
            crate::op::SocketDomain::Unix
            | crate::op::SocketDomain::Bluetooth(_)
            | crate::op::SocketDomain::HyperV => {
                return Start::Rejected(Error::new(ErrorKind::InvalidInput));
            }
        };
        if !self.reserve_socket_call(cookie, socket, SocketCall::Connect) {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if !super::windows::is_bound(target.descriptor)
            && let Err(error) = super::windows::bind(target.descriptor, wildcard)
        {
            self.fail_socket_call(cookie, error);
            return Start::Accepted;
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

    fn start_connect_bluetooth(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        address: crate::net::BluetoothAddress,
    ) -> Start {
        use crate::net::{BluetoothAddress, BluetoothDeviceAddress, BluetoothProtocol};
        let Some(wildcard) = BluetoothAddress::rfcomm(BluetoothDeviceAddress::ANY, 0) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        self.start_connect_probed(
            cookie,
            target,
            |domain| {
                domain == crate::op::SocketDomain::Bluetooth(BluetoothProtocol::Rfcomm)
                    && address.is_connectable()
            },
            |socket| super::windows::bind_bluetooth(socket, wildcard),
            |socket, room, entry| {
                // SAFETY: the room, entry and socket remain live until the packet.
                unsafe { super::windows::connect_ex_bluetooth(socket, address, room, entry) }
            },
        )
    }

    fn start_connect_hyperv(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        address: crate::net::HyperVAddress,
    ) -> Start {
        use crate::net::{HyperVAddress, HyperVId};
        // `HV_GUID_ZERO` for both leaves the local name to the provider.
        let wildcard = HyperVAddress::new(HyperVId::ANY, HyperVId::ANY);
        self.start_connect_probed(
            cookie,
            target,
            |domain| domain == crate::op::SocketDomain::HyperV,
            |socket| super::windows::bind_hyperv(socket, wildcard),
            |socket, room, entry| {
                // SAFETY: the room, entry and socket remain live until the packet.
                unsafe { super::windows::connect_ex_hyperv(socket, address, room, entry) }
            },
        )
    }

    /// [`start_connect`](Self::start_connect) for a family whose provider
    /// may lack `ConnectEx`. `accepts` refuses an unsuitable socket or
    /// address before any effect. `connect` gets the slot's room and entry, which
    /// stay untouched and live, as the socket does, until the packet.
    fn start_connect_probed(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        accepts: impl FnOnce(crate::op::SocketDomain) -> bool,
        bind: impl FnOnce(BorrowedHandle<'_>) -> Result<(), Error>,
        connect: impl FnOnce(BorrowedHandle<'_>, *mut AddressRoom, *mut OVERLAPPED) -> Result<(), Error>,
    ) -> Start {
        let (socket, domain, entry, room) = match self.socket_target(cookie, target) {
            Ok(found) => found,
            Err(start) => return start,
        };
        if !accepts(domain) {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        }
        match super::windows::has_connect_ex(target.descriptor) {
            Ok(true) => {}
            Ok(false) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
        if !self.reserve_socket_call(cookie, socket, SocketCall::Connect) {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        if !super::windows::is_bound(target.descriptor)
            && let Err(error) = bind(target.descriptor)
        {
            self.fail_socket_call(cookie, error);
            return Start::Accepted;
        }
        // SAFETY: the slot's entry is not in use and lies inside the array.
        unsafe { entry.write(OVERLAPPED::default()) };
        if let Err(error) = connect(target.descriptor, room, entry) {
            self.fail_socket_call(cookie, error);
        }
        Start::Accepted
    }

    /// A blocking Unix-domain connect, during `submit`: the engine admits
    /// a path connect only under
    /// [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`](crate::quirks::Quirks::UNIX_PATH_CONNECT_MAY_BLOCK),
    /// and Windows has no abstract names.
    fn connect_unix(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        address: &crate::net::UnixAddress,
    ) -> Start {
        if target
            .registered
            .is_none_or(|registered| registered.attachment != Attachment::Associated)
            || super::windows::stream_domain(target.descriptor)
                != Some(crate::op::SocketDomain::Unix)
        {
            return Start::Declined;
        }
        if address.is_abstract() {
            return Start::Rejected(Error::new(ErrorKind::Unsupported));
        }
        let result = super::windows::connect_unix(target.descriptor, address);
        self.ready.push_back(Event::new(cookie, result.map(|()| 0)));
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
        if let Err(error) = operation.check(target.descriptor, domain) {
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
        let unix_stream = super::windows::unix_stream(handle.as_handle());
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
            if read && unix_stream {
                self.catch_close(cookie, None);
            }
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

    /// `shutdown` on a registered stream socket, which never waits.
    fn shutdown(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        how: std::net::Shutdown,
    ) -> Start {
        if target.registered.is_none() || super::windows::stream_domain(target.descriptor).is_none()
        {
            return Start::Declined;
        }
        let result = super::windows::shutdown(target.descriptor, how).map(|()| 0);
        self.ready.push_back(Event::new(cookie, result));
        Start::Accepted
    }

    fn start_timer(&mut self, cookie: CompletionCookie, duration: Duration) -> Start {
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

    pub(crate) fn readiness_port(&self) -> Result<OwnedHandle, Error> {
        Ok(self.port.try_clone_to_owned()?)
    }

    pub(crate) fn readiness_timeout(&mut self) -> Option<Duration> {
        let (timer, look) = (self.timers.next_timeout(), self.next_looks.next_timeout());
        timer.into_iter().chain(look).min()
    }

    /// The `poll` timeout in milliseconds.
    fn timeout(&mut self, wait: Wait, idle: bool) -> u32 {
        if wait == Wait::No || !idle {
            return 0;
        }
        timeout_millis(self.readiness_timeout())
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

    fn start_wait_child(&mut self, cookie: CompletionCookie, handle: BorrowedHandle<'_>) -> Start {
        use windows_sys::Win32::System::Threading::{
            INFINITE, RegisterWaitForSingleObject, WT_EXECUTEONLYONCE,
        };

        let port = match self.routine_port() {
            Ok(port) => port,
            Err(error) => return Start::Rejected(error),
        };
        let ctx = match crate::fallible::boxed(ChildWaitCtx { port, cookie }) {
            Ok(ctx) => Box::into_raw(ctx),
            Err(error) => return Start::Rejected(error),
        };
        let mut wait_handle: windows_sys::Win32::Foundation::HANDLE = ptr::null_mut();
        // SAFETY: `handle` is owned by `ChildHandle` for the flight; `ctx`
        // stays live until `ChildWait::drop` unregisters the wait.
        let ok = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait_handle,
                handle.as_raw_handle(),
                Some(child_wait_callback),
                ctx.cast(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if check(ok).is_err() {
            let err = Error::from_win32(last_error());
            // SAFETY: registration failed so no callback was scheduled.
            drop(unsafe { Box::from_raw(ctx) });
            return Start::Rejected(err);
        }
        let wait = ChildWait { wait_handle, proc_handle: handle.as_raw_handle(), ctx };
        if self.child_waits.insert(cookie, wait).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        Start::Accepted
    }

    fn finish_child_wait(&mut self, slot: u32, generation: u16, out: &mut VecDeque<Event>) {
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;

        let Some(slot_u24) = arbitrary_int::u24::try_new(slot).ok() else {
            return;
        };
        let cookie = CompletionCookie::for_slot(SyscallOpKind::WaitChild, slot_u24, generation);
        let Some(wait) = self.child_waits.remove(cookie) else {
            return;
        };
        let mut code = 0_u32;
        // SAFETY: `proc_handle` is still live in `ChildHandle` until we report completion.
        let result = match check(unsafe { GetExitCodeProcess(wait.proc_handle, &raw mut code) }) {
            Ok(()) => Ok(crate::process::ExitStatus::Exited(code.cast_signed()).encode()),
            Err(err) => Err(Error::from_win32(err)),
        };
        drop(wait);
        out.push_back(Event::new(cookie, result));
    }

    /// Waits for a registered socket to become ready. Another descriptor, and
    /// priority data, have no notification.
    fn start_readiness(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        interest: PollInterest,
    ) -> Start {
        let Some(notifications) = self.notifications else { return Start::Declined };
        if interest.contains(PollInterest::PRI) || !super::windows::is_socket(target.descriptor) {
            return Start::Declined;
        }
        let socket = match target.persist() {
            Ok(socket) => socket,
            // Only registration can keep a socket open.
            Err(error) if error.kind() == ErrorKind::Unsupported => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        };
        // A second registration would replace the first without a word, and
        // handles duplicated from one another share theirs.
        let watched = |wait: &ReadinessWait| {
            super::windows::same_object(wait.socket.borrow(), socket.borrow())
        };
        let slots = 0..self.readiness.capacity();
        if slots.filter_map(|i| self.readiness.get_slot(i)).any(|(_, wait)| watched(wait)) {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let wait = ReadinessWait { socket, interest, stage: Stage::Waiting };
        if self.readiness.insert(cookie, wait).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Some(wait) = self.readiness.get(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Other));
        };
        let (port, key) = (self.port.as_handle(), readiness_key(cookie));
        if let Err(error) = notifications.register(port, wait.socket.borrow(), key, interest) {
            self.readiness.remove(cookie);
            return Start::Rejected(error);
        }
        Start::Accepted
    }

    /// Ends a wait as `stage`, once the packet of its removal has come: until
    /// then another could name its slot.
    fn end_readiness(&mut self, cookie: CompletionCookie, stage: Stage) {
        let (Some(wait), Some(notifications)) =
            (self.readiness.get_mut(cookie), self.notifications)
        else {
            return;
        };
        if wait.stage != Stage::Waiting {
            return;
        }
        wait.stage = stage;
        let socket = wait.socket.borrow();
        if notifications.remove(self.port.as_handle(), socket, readiness_key(cookie)).is_err() {
            // No packet will come.
            self.readiness.remove(cookie);
            self.ready.push_back(stage.event(cookie));
        }
    }

    /// Advances the readiness wait whose key `packet` carries, if any.
    fn readiness_packet(&mut self, packet: &PortPacket, out: &mut VecDeque<Event>) {
        let slot = packet.key.checked_sub(READINESS_KEYS);
        let Some((cookie, wait)) = slot.and_then(|slot| self.readiness.get_slot(slot)) else {
            return;
        };
        match notice(packet.transferred, wait.interest) {
            Notice::Ready(events) => {
                self.end_readiness(cookie, Stage::Seen(events));
                out.append(&mut self.ready);
            }
            Notice::Removed => {
                let stage = wait.stage;
                self.readiness.remove(cookie);
                out.push_back(stage.event(cookie));
            }
        }
    }

    /// Makes blocking waits alertable, for the `WinApc` secondary.
    pub(crate) const fn wait_alertably(&mut self) {
        self.alertable = Alertable::Yes;
    }

    /// Returns and clears the mask of secondary backends whose dedicated wake
    /// keys arrived since the last drain.
    pub(crate) const fn take_secondary_wakes(&mut self) -> BackendMask {
        let wakes = self.secondary_wakes;
        self.secondary_wakes = BackendMask::empty();
        wakes
    }

    /// The event of a received datagram's packet.
    fn on_message(
        cookie: CompletionCookie,
        room: &message::Room,
        status: i32,
        transferred: u32,
    ) -> Event {
        let error = (status < 0).then(|| {
            // SAFETY: a pure status conversion.
            unsafe { RtlNtStatusToDosError(status) }
        });
        match room.received(transferred, error) {
            Ok((bytes, message)) => {
                Event { message: Some(message), ..Event::new(cookie, Ok(bytes)) }
            }
            Err(error) => {
                let moved = NonZeroU32::new(transferred).map_or(Moved::Nothing, Moved::Bytes);
                Event { moved, ..Event::new(cookie, Err(error)) }
            }
        }
    }

    /// The number that a packet's operation ends with, which is not always the packet's
    /// `bytes`.
    fn outcome_of(&self, cookie: CompletionCookie, status: i32, bytes: u32) -> u32 {
        match cookie.kind() {
            Some(SyscallOpKind::SerialWait) if status >= 0 => {
                let seen = self.serial_events.get(usize_from(cookie.slot().value()));
                // SAFETY: this terminal packet returns ownership of the slot's events.
                seen.map_or(0, |seen| unsafe { seen.read() })
            }
            // LockFileEx, ConnectNamedPipe and WaitCommEvent transfer no payload. Their
            // packet byte count can be arbitrary, including on cancellation.
            Some(
                SyscallOpKind::LockFile | SyscallOpKind::PipeConnect | SyscallOpKind::SerialWait,
            ) => 0,
            _ => bytes,
        }
    }

    /// Turns one dequeued packet into an event, if it is one of ours.
    pub(crate) fn receive_packet(&mut self, packet: &PortPacket, out: &mut VecDeque<Event>) {
        if packet.key == IORING_KEY {
            self.secondary_wakes |= BackendMask::WIN_IORING;
            return;
        }
        if packet.key == RIO_KEY {
            self.secondary_wakes |= BackendMask::WIN_RIO;
            return;
        }
        if packet.key == CHILD_WAIT_KEY {
            let generation = u16::try_from(packet.address).unwrap_or(0);
            self.finish_child_wait(packet.transferred, generation, out);
            return;
        }
        if packet.key == RESOLVE_KEY {
            // The routine passes Winsock's error as the byte count.
            let index = self.lookups.index_of(packet.address);
            if let Some(event) =
                index.and_then(|index| self.finish_lookup(index, packet.transferred))
            {
                out.push_back(event);
            }
            return;
        }
        if packet.key != IO_KEY {
            self.readiness_packet(packet, out);
            return;
        }
        let Some((index, overlapped)) = self
            .overlapped
            .index_of(packet.address)
            .and_then(|index| self.overlapped.get(index).map(|entry| (index, entry)))
        else {
            return;
        };
        let Some((cookie, handle)) = self.pending.remove_slot(index) else {
            return;
        };
        // SAFETY: the packet ends the operation, so the kernel has finished
        // writing the entry, which lies inside the array.
        let internal = unsafe { (*overlapped).Internal };
        // The NTSTATUS sits in the low 32 bits of `Internal`.
        let status = u32::try_from(internal & 0xFFFF_FFFF).unwrap_or(u32::MAX).cast_signed();
        self.stop_looks(cookie);
        let again = self.again.remove_slot(index).filter(|_| status == STATUS_CANCELLED);
        if let Some((_, Some(buf))) = again {
            out.extend(self.receive_again(cookie, handle, buf));
            return;
        }
        if let Some((_, call)) = self.socket_calls.remove_slot(index) {
            out.push_back(Event::new(cookie, Self::on_socket_call(call, &handle, status)));
            return;
        }
        if let Some((_, watch)) = self.watches.remove_slot(index) {
            out.push_back(Self::on_watch(cookie, &watch, status, packet.transferred));
            return;
        }
        if let Some((_, flight)) = self.handle_flights.remove_slot(index) {
            if again.is_some()
                && let Some(room) = self.handle_rooms.get(index)
            {
                out.extend(self.issue_handle_frame(cookie, handle, flight, room));
                return;
            }
            out.extend(self.handle_frame_packet(
                cookie,
                handle,
                flight,
                status,
                packet.transferred,
            ));
            return;
        }
        if cookie.kind() == Some(SyscallOpKind::RecvMsg)
            && let Some(room) = self.messages.get(index)
        {
            // SAFETY: this terminal packet returns ownership of the room.
            let room = unsafe { &*room };
            out.push_back(Self::on_message(cookie, room, status, packet.transferred));
            return;
        }
        #[cfg(charon_hazmat)]
        if cookie.kind() == Some(SyscallOpKind::RawIoctl) {
            let bytes = packet.transferred;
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
        let transferred = self.outcome_of(cookie, status, packet.transferred);
        let result = if status >= 0 {
            Ok(transferred)
        } else {
            // SAFETY: a pure status conversion.
            eof_as_zero(unsafe { RtlNtStatusToDosError(status) })
        };
        // An aborted or failed transfer still reports what it moved.
        let moved = NonZeroU32::new(transferred).map_or(Moved::Nothing, Moved::Bytes);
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
        if matches!(
            kind,
            SyscallOpKind::AcceptMultishot
                | SyscallOpKind::RecvMultishot
                | SyscallOpKind::ReadMultishot
        ) {
            return false;
        }
        #[cfg(charon_hazmat)]
        if kind == SyscallOpKind::RawIoctl {
            return self.control_event.is_some();
        }
        if kind == SyscallOpKind::PollReady {
            return self.notifications.is_some();
        }
        coverage::native(Backend::WinIocp, Os::Windows).contains(kind)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
    )]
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
            Request::PollReady { target, interest } => {
                self.start_readiness(cookie, target, interest)
            }
            Request::Shutdown { target, how } => self.shutdown(cookie, target, how),
            Request::Accept { target } => self.start_accept(cookie, target),
            Request::Connect { target, address: crate::net::SocketAddress::Ip(address) } => {
                self.start_connect(cookie, target, address)
            }
            Request::Connect { target, address: crate::net::SocketAddress::Unix(address) } => {
                self.connect_unix(cookie, target, address)
            }
            Request::Connect { target, address: crate::net::SocketAddress::Bluetooth(address) } => {
                self.start_connect_bluetooth(cookie, target, address)
            }
            Request::Connect { target, address: crate::net::SocketAddress::HyperV(address) } => {
                self.start_connect_hyperv(cookie, target, address)
            }
            Request::WatchVnode { target, events } => self.start_watch(cookie, target, events),
            Request::WaitChild { handle, .. } => self.start_wait_child(cookie, handle),
            Request::LockFile { target, mode, range, wait } => {
                self.start_lock(cookie, target, mode, range, wait)
            }
            Request::PipeConnect { target } => self.start_pipe_connect(cookie, target),
            Request::SerialWait { target, events } => self.start_serial_wait(cookie, target, events),
            // Neither call waits or queues a packet: run them here, as
            // `shutdown`, for an engine without `Inline`.
            Request::UnlockFile { target, range } if target.registered.is_some() => {
                let result = super::windows::unlock_file(target.descriptor, range);
                self.ready.push_back(Event::new(cookie, result));
                Start::Accepted
            }
            Request::PipeDisconnect { target } if target.registered.is_some() => {
                let result = super::windows::disconnect_pipe(target.descriptor);
                self.ready.push_back(Event::new(cookie, result));
                Start::Accepted
            }
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => Start::Declined,
            // Socket creation and path operations would need the pool;
            // a Unix-domain connect has no route here.
            Request::Pipe { .. }
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. }
            | Request::PipeDisconnect { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::SerialDrain { .. }
            | Request::I2cControl { .. }
            | Request::FsSync { .. }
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
            | Request::ReadMultishot { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::SetOption { .. }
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
            // Only io_uring links operations; cached vectored I/O is Unix-only.
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::FenceWait { .. }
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
        // The packet of a receive that was to start again now ends it.
        self.again.remove(cookie);
        self.stop_looks(cookie);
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
        } else if let Some(wait) = self.child_waits.remove(cookie) {
            drop(wait);
            self.ready.push_back(Event::canceled(cookie));
        } else if self.readiness.get(cookie).is_some() {
            self.end_readiness(cookie, Stage::Canceled);
        } else if let Some(lookup) = self.resolving.get(cookie) {
            // Winsock's handle lifetime ends at callback entry, which
            // can race cancellation. Keep the record and discard on reap.
            lookup.discard.set(true);
        }
    }

    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        self.look_again();
        Ok(())
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        self.look_again();
        let timeout = self.timeout(wait, out.is_empty());

        // On the stack, so the handlers can borrow the driver mutably.
        let mut entries = [OVERLAPPED_ENTRY::default(); usize_from(ENTRIES)];
        let removed = dequeue(self.port, &mut entries, timeout, self.alertable)?;
        for &entry in entries.iter().take(removed) {
            self.receive_packet(&PortPacket::from(entry), out);
        }
        // The handler's packets only end the wait above: a signal that came
        // is in the pending set, checked whether or not a packet was seen.
        if self.waits > 0 {
            self.on_signals(out);
        }
        self.timers.expire(out);
        self.look_again();
        Ok(())
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/kernel/windows/sys/iocp.rs"]
mod tests;
