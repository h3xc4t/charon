//! The part of `libibverbs` that reliable messages need, loaded at run time.

use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::mem::offset_of;
use core::ptr::{NonNull, null_mut};
use std::os::fd::BorrowedFd;
use std::sync::OnceLock;

use super::{RdmaAddress, RdmaConfig, invalid};
use crate::error::{Error, ErrorKind};

pub(super) type Gid = [u8; 16];

/// `enum ibv_access_flags`.
const ACCESS_LOCAL_WRITE: c_int = 1;
pub(super) const ACCESS_REMOTE_WRITE: u8 = 2;
pub(super) const ACCESS_REMOTE_READ: u8 = 4;
const PORT_ACTIVE: u32 = 4;
/// `enum ibv_qp_type`.
const RELIABLE: u32 = 2;
const DATAGRAM: u32 = 4;
/// `enum ibv_wr_opcode`.
const WRITE: u32 = 0;
const SEND: u32 = 2;
const READ: u32 = 4;
const SIGNALED: c_uint = 2;
/// `IBV_WC_GRH`.
const HAS_HEADER: c_uint = 1;
/// `enum ibv_qp_state`.
const INIT: u32 = 1;
const READY_TO_RECEIVE: u32 = 2;
const READY_TO_SEND: u32 = 3;
/// `enum ibv_wc_status`.
/// The peer's queue pair does not take this operation, or no message this long. `connect`
/// limits the length, so it means a right that the peer did not give.
const REMOTE_INVALID_REQUEST: u32 = 9;
const REMOTE_ACCESS: u32 = 10;
const RETRY_EXCEEDED: u32 = 12;
const RECEIVER_NOT_READY: u32 = 13;

/// `enum ibv_qp_attr_mask`: what each step to a connection sets.
const INIT_MASK: c_int = 1 | 8 | 16 | 32;
/// The steps of a queue pair for datagrams, which has no peer.
const DATAGRAM_INIT_MASK: c_int = 1 | 16 | 32 | 64;
const DATAGRAM_RECEIVE_MASK: c_int = 1;
const DATAGRAM_SEND_MASK: c_int = 1 | 1 << 16;
const RECEIVE_MASK: c_int = 1 | 128 | 256 | 4096 | 1 << 15 | 1 << 17 | 1 << 20;
/// Added to [`RECEIVE_MASK`] to let the peer reach memory.
const ACCESS_MASK: c_int = 8;
const SEND_MASK: c_int = 1 | 512 | 1024 | 2048 | 8192 | 1 << 16;

/// The parts of `struct ibv_context_ops` that the header's inline functions call.
#[repr(C)]
struct Operations {
    before_poll: [usize; 11],
    poll: Option<unsafe extern "C" fn(*mut Completions, c_int, *mut Completion) -> c_int>,
    arm: Option<unsafe extern "C" fn(*mut Completions, c_int) -> c_int>,
    before_send: [usize; 12],
    send: Option<unsafe extern "C" fn(*mut Pair, *mut SendRequest, *mut *mut SendRequest) -> c_int>,
    receive: Option<
        unsafe extern "C" fn(*mut Pair, *mut ReceiveRequest, *mut *mut ReceiveRequest) -> c_int,
    >,
}
#[repr(C)]
struct Context {
    device: *mut c_void,
    operations: Operations,
}
/// The start of `struct ibv_cq`.
#[repr(C)]
struct Completions {
    context: *mut Context,
}
/// The start of `struct ibv_qp`.
#[repr(C)]
struct Pair {
    context: *mut Context,
    pointers: [usize; 5],
    handle: u32,
    number: u32,
}
/// The start of `struct ibv_mr`.
#[repr(C)]
struct Region {
    pointers: [usize; 4],
    handle: u32,
    local_key: u32,
    remote_key: u32,
}
/// The start of `struct ibv_comp_channel`.
#[repr(C)]
struct Channel {
    context: *mut Context,
    fd: c_int,
}
#[repr(C)]
#[derive(Default)]
struct Completion {
    id: u64,
    status: u32,
    opcode: u32,
    vendor_error: u32,
    len: u32,
    immediate: u32,
    pair: u32,
    /// The sender's queue pair, for datagrams only.
    source: u32,
    flags: c_uint,
    key_index: u16,
    /// The sender's local identifier, for datagrams only.
    lid: u16,
    rest: [u8; 4],
}
#[repr(C)]
struct Segment {
    address: u64,
    len: u32,
    key: u32,
}
#[repr(C)]
struct ReceiveRequest {
    id: u64,
    next: *mut Self,
    segments: *mut Segment,
    count: c_int,
}
#[repr(C)]
struct SendRequest {
    id: u64,
    next: *mut Self,
    segments: *mut Segment,
    count: c_int,
    opcode: u32,
    flags: c_uint,
    immediate: u32,
    /// The peer's memory, for one-sided operations. For datagrams, the address handle and
    /// the peer's queue pair.
    remote_address: u64,
    remote_key: u32,
    /// The peer's key, for datagrams only.
    datagram_key: u32,
    /// Only for other operations.
    rest: [u32; 18],
}
#[repr(C)]
struct PairRequest {
    context: *mut c_void,
    send: *mut Completions,
    receive: *mut Completions,
    shared: *mut c_void,
    max_send: u32,
    max_receive: u32,
    max_send_segments: u32,
    max_receive_segments: u32,
    max_inline: u32,
    kind: u32,
    signal_all: c_int,
}
/// `struct ibv_ah_attr`.
#[repr(C)]
#[derive(Default)]
struct Path {
    gid: [u64; 2],
    flow: u32,
    gid_index: u8,
    hops: u8,
    class: u8,
    lid: u16,
    service: u8,
    source_bits: u8,
    rate: u8,
    global: u8,
    port: u8,
}
/// `struct ibv_qp_attr`.
#[repr(C)]
#[derive(Default)]
struct PairAttributes {
    state: u32,
    current: u32,
    mtu: u32,
    migration: u32,
    key: u32,
    receive_sequence: u32,
    send_sequence: u32,
    peer: u32,
    access: c_uint,
    capacity: [u32; 5],
    path: Path,
    other_path: Path,
    key_index: u16,
    other_key_index: u16,
    notify: u8,
    draining: u8,
    max_reads: u8,
    max_peer_reads: u8,
    not_ready_timer: u8,
    port: u8,
    timeout: u8,
    retries: u8,
    not_ready_retries: u8,
    other_port: u8,
    other_timeout: u8,
    rate: u32,
}
/// `struct ibv_port_attr`, with room for later versions.
#[repr(C)]
#[derive(Default)]
struct PortAttributes {
    state: u32,
    max_mtu: u32,
    mtu: u32,
    gids: c_int,
    flags: u32,
    max_message: u32,
    counters: [u32; 2],
    keys: u16,
    lid: u16,
    rest: [u32; 23],
}

const _: () = {
    assert!(offset_of!(Context, operations) == 8);
    assert!(offset_of!(Operations, poll) == 88 && offset_of!(Operations, arm) == 96);
    assert!(offset_of!(Operations, send) == 200 && offset_of!(Operations, receive) == 208);
    assert!(offset_of!(Pair, number) == 52 && offset_of!(Region, local_key) == 36);
    assert!(offset_of!(Region, remote_key) == 40);
    assert!(offset_of!(Channel, fd) == 8);
    assert!(size_of::<Completion>() == 48 && offset_of!(Completion, len) == 20);
    assert!(offset_of!(Completion, source) == 32 && offset_of!(Completion, lid) == 42);
    assert!(size_of::<Segment>() == 16 && size_of::<ReceiveRequest>() == 32);
    assert!(size_of::<SendRequest>() == 128 && offset_of!(SendRequest, flags) == 32);
    assert!(offset_of!(SendRequest, remote_address) == 40);
    assert!(offset_of!(SendRequest, remote_key) == 48);
    assert!(offset_of!(SendRequest, datagram_key) == 52);
    assert!(offset_of!(PairAttributes, max_reads) == 126);
    assert!(size_of::<PairRequest>() == 64 && offset_of!(PairRequest, kind) == 52);
    assert!(size_of::<Path>() == 32 && offset_of!(Path, lid) == 24);
    assert!(offset_of!(Path, gid_index) == 20 && offset_of!(Path, port) == 30);
    assert!(size_of::<PairAttributes>() == 144 && offset_of!(PairAttributes, path) == 56);
    assert!(offset_of!(PairAttributes, key) == 16);
    assert!(offset_of!(PairAttributes, key_index) == 120);
    assert!(offset_of!(PairAttributes, not_ready_retries) == 132);
    assert!(offset_of!(PortAttributes, max_message) == 20);
    assert!(offset_of!(PortAttributes, lid) == 34 && size_of::<PortAttributes>() >= 56);
};

macro_rules! library {
    ($($name:ident: $symbol:literal, fn($($argument:ty),*) $(-> $result:ty)?;)*) => {
        /// The library's functions.
        #[derive(Debug)]
        pub(super) struct Verbs {
            $($name: unsafe extern "C" fn($($argument),*) $(-> $result)?,)*
        }

        impl Verbs {
            fn find() -> Option<Self> {
                // SAFETY: the name ends in NUL. The library's initializers are its own,
                // and it stays loaded.
                let library = unsafe {
                    libc::dlopen(c"libibverbs.so.1".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
                };
                if library.is_null() {
                    return None;
                }
                Some(Self {
                    $($name: {
                        // SAFETY: the library is loaded and the name ends in NUL.
                        let symbol = unsafe { libc::dlsym(library, $symbol.as_ptr()) };
                        if symbol.is_null() {
                            return None;
                        }
                        // SAFETY: the symbol is the function of this name, whose
                        // signature `infiniband/verbs.h` declares so.
                        unsafe {
                            core::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn($($argument),*) $(-> $result)?,
                            >(symbol)
                        }
                    },)*
                })
            }
        }
    };
}

library! {
    device_list: c"ibv_get_device_list", fn(*mut c_int) -> *mut *mut c_void;
    free_device_list: c"ibv_free_device_list", fn(*mut *mut c_void);
    device_name: c"ibv_get_device_name", fn(*mut c_void) -> *const c_char;
    open_device: c"ibv_open_device", fn(*mut c_void) -> *mut Context;
    close_device: c"ibv_close_device", fn(*mut Context) -> c_int;
    query_port: c"ibv_query_port", fn(*mut Context, u8, *mut PortAttributes) -> c_int;
    query_gid: c"ibv_query_gid", fn(*mut Context, u8, c_int, *mut Gid) -> c_int;
    create_domain: c"ibv_alloc_pd", fn(*mut Context) -> *mut c_void;
    destroy_domain: c"ibv_dealloc_pd", fn(*mut c_void) -> c_int;
    register: c"ibv_reg_mr", fn(*mut c_void, *mut c_void, usize, c_int) -> *mut Region;
    deregister: c"ibv_dereg_mr", fn(*mut Region) -> c_int;
    create_channel: c"ibv_create_comp_channel", fn(*mut Context) -> *mut Channel;
    destroy_channel: c"ibv_destroy_comp_channel", fn(*mut Channel) -> c_int;
    create_completions: c"ibv_create_cq",
        fn(*mut Context, c_int, *mut c_void, *mut Channel, c_int) -> *mut Completions;
    destroy_completions: c"ibv_destroy_cq", fn(*mut Completions) -> c_int;
    take_event: c"ibv_get_cq_event",
        fn(*mut Channel, *mut *mut Completions, *mut *mut c_void) -> c_int;
    acknowledge: c"ibv_ack_cq_events", fn(*mut Completions, c_uint);
    create_pair: c"ibv_create_qp", fn(*mut c_void, *mut PairRequest) -> *mut Pair;
    destroy_pair: c"ibv_destroy_qp", fn(*mut Pair) -> c_int;
    create_handle: c"ibv_create_ah", fn(*mut c_void, *mut Path) -> *mut c_void;
    destroy_handle: c"ibv_destroy_ah", fn(*mut c_void) -> c_int;
    modify_pair: c"ibv_modify_qp", fn(*mut Pair, *mut PairAttributes, c_int) -> c_int;
}

impl Verbs {
    /// The library, which is loaded once per process and never unloaded.
    pub(super) fn load() -> Result<&'static Self, Error> {
        static LIBRARY: OnceLock<Option<Verbs>> = OnceLock::new();
        LIBRARY.get_or_init(Self::find).as_ref().ok_or(Error::new(ErrorKind::Unsupported))
    }
}

/// The first sequence number of a connection. Any will do. A random one keeps late
/// packets of an earlier connection out.
pub(super) fn sequence() -> u32 {
    use core::hash::{BuildHasher as _, Hasher as _};
    let random = std::hash::RandomState::new().build_hasher().finish();
    let [first, second, third, ..] = random.to_ne_bytes();
    u32::from_be_bytes([0, first, second, third])
}

fn last_error() -> Error {
    std::io::Error::last_os_error().into()
}

/// The library returns an `errno` value from some calls.
fn returned(code: c_int) -> Result<(), Error> {
    if code == 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(code.abs()).into()) }
}

/// What a port reports.
pub(super) struct Port {
    pub gid: Gid,
    pub lid: u16,
    pub mtu: u8,
}

/// A finished message.
pub(super) struct Done {
    pub index: u32,
    pub len: u32,
    /// The sender's queue pair and local identifier, for datagrams only.
    pub source: (u32, u16),
    /// Whether the network header before a datagram was written.
    pub has_header: bool,
}

/// What a queue pair is for.
#[derive(Debug, Clone, Copy)]
pub(super) enum Service {
    Connection,
    /// Datagrams from every sender that knows this key.
    Datagrams(u32),
}

/// What the device does with a message of this end.
#[derive(Debug, Clone, Copy)]
pub(super) enum Action {
    Send,
    /// Write it to the peer's memory at this address, with this key.
    Write(u64, u32),
    /// Read it from the peer's memory.
    Read(u64, u32),
    /// Send it to the queue pair behind this address handle.
    Datagram {
        slot: usize,
        queue: u32,
        key: u32,
    },
}

/// One queue pair with everything it needs. Every pointer is null or live.
#[derive(Debug)]
pub(super) struct Raw {
    library: &'static Verbs,
    context: *mut Context,
    domain: *mut c_void,
    region: *mut Region,
    /// Memory that the peer reaches.
    window: *mut Region,
    channel: *mut Channel,
    sent: *mut Completions,
    received: *mut Completions,
    pair: *mut Pair,
    /// Address handles of datagram peers. Null ones are free slots.
    handles: Vec<*mut c_void>,
}

impl Drop for Raw {
    fn drop(&mut self) {
        /// Destroy `object` unless it never existed. False if it still exists.
        fn gone<T>(object: *mut T, destroy: unsafe extern "C" fn(*mut T) -> c_int) -> bool {
            // SAFETY: the object is live, nothing else uses it, and what depends on it
            // is gone already.
            object.is_null() || unsafe { destroy(object) } == 0
        }
        let library = self.library;
        // Once the pair is gone the device no longer touches the memory. If an object
        // stays, so must all it depends on. The kernel pins the memory's pages, so
        // unmapping them is safe in any case.
        let _all_gone = gone(self.pair, library.destroy_pair)
            && self.handles.iter().all(|handle| gone(*handle, library.destroy_handle))
            && gone(self.sent, library.destroy_completions)
            && gone(self.received, library.destroy_completions)
            && gone(self.channel, library.destroy_channel)
            && gone(self.window, library.deregister)
            && gone(self.region, library.deregister)
            && gone(self.domain, library.destroy_domain)
            && gone(self.context, library.close_device);
    }
}

fn made<T>(object: *mut T) -> Result<*mut T, Error> {
    if object.is_null() { Err(last_error()) } else { Ok(object) }
}

fn open_device(library: &Verbs, name: &CStr) -> Result<*mut Context, Error> {
    let mut count = 0;
    // SAFETY: `count` is writable.
    let list = made(unsafe { (library.device_list)(&raw mut count) })?;
    let mut result = Err(Error::new(ErrorKind::NotFound));
    for index in 0..usize::try_from(count).map_err(|_| invalid())? {
        // SAFETY: the list has `count` entries.
        let entry = unsafe { list.add(index) };
        // SAFETY: as above.
        let device = unsafe { *entry };
        // SAFETY: the device is live until the list is freed, and its name ends in NUL.
        let found = unsafe { (library.device_name)(device) };
        // SAFETY: as above.
        let found = unsafe { CStr::from_ptr(found) };
        if found == name {
            // SAFETY: the device is live. The context keeps it alive from here on.
            result = made(unsafe { (library.open_device)(device) });
            break;
        }
    }
    // SAFETY: the list came from the library and is not used again.
    unsafe { (library.free_device_list)(list) };
    result
}

impl Raw {
    pub(super) fn open(
        library: &'static Verbs,
        device: &CStr,
        config: RdmaConfig,
        service: Service,
        (memory, len): (NonNull<u8>, usize),
    ) -> Result<(Self, Port), Error> {
        let mut raw = Self {
            library,
            context: open_device(library, device)?,
            domain: null_mut(),
            region: null_mut(),
            window: null_mut(),
            channel: null_mut(),
            sent: null_mut(),
            received: null_mut(),
            pair: null_mut(),
            handles: Vec::new(),
        };
        let mut port = PortAttributes::default();
        // SAFETY: the context is live, and `port` has room for what the library writes.
        returned(unsafe { (library.query_port)(raw.context, config.port, &raw mut port) })?;
        if port.state != PORT_ACTIVE {
            return Err(Error::new(ErrorKind::NotConnected));
        }
        if config.message_size.get() > port.max_message {
            return Err(invalid());
        }
        let mut gid = Gid::default();
        let index = config.gid_index.into();
        // SAFETY: the context is live and `gid` has the 16 bytes the library writes.
        if unsafe { (library.query_gid)(raw.context, config.port, index, &raw mut gid) } != 0 {
            return Err(last_error());
        }
        let count = config.messages.get();
        let entries = c_int::try_from(count).map_err(|_| invalid())?;
        // SAFETY: the context is live.
        raw.domain = made(unsafe { (library.create_domain)(raw.context) })?;
        // The peer gets no access here: only messages this end offers are written to.
        // SAFETY: the domain is live, and the memory stays mapped as long as `raw`.
        raw.region = made(unsafe {
            (library.register)(raw.domain, memory.as_ptr().cast(), len, ACCESS_LOCAL_WRITE)
        })?;
        // SAFETY: the context is live.
        raw.channel = made(unsafe { (library.create_channel)(raw.context) })?;
        rustix::io::ioctl_fionbio(raw.channel(), true)?;
        let create = library.create_completions;
        // SAFETY: the context is live. A queue without a channel sends no events.
        raw.sent = made(unsafe { create(raw.context, entries, null_mut(), null_mut(), 0) })?;
        // SAFETY: the context and the channel are live.
        raw.received = made(unsafe { create(raw.context, entries, null_mut(), raw.channel, 0) })?;
        let mut request = PairRequest {
            context: null_mut(),
            send: raw.sent,
            receive: raw.received,
            shared: null_mut(),
            max_send: count,
            max_receive: count,
            max_send_segments: 1,
            max_receive_segments: 1,
            max_inline: 0,
            kind: match service {
                Service::Connection => RELIABLE,
                Service::Datagrams(_) => DATAGRAM,
            },
            signal_all: 0,
        };
        // SAFETY: the domain and both queues are live, and `request` is writable.
        raw.pair = made(unsafe { (library.create_pair)(raw.domain, &raw mut request) })?;
        let mut attributes =
            PairAttributes { state: INIT, port: config.port, ..PairAttributes::default() };
        match service {
            Service::Connection => raw.modify(&mut attributes, INIT_MASK)?,
            Service::Datagrams(key) => {
                attributes.key = key;
                raw.modify(&mut attributes, DATAGRAM_INIT_MASK)?;
                attributes.state = READY_TO_RECEIVE;
                raw.modify(&mut attributes, DATAGRAM_RECEIVE_MASK)?;
                attributes.state = READY_TO_SEND;
                raw.modify(&mut attributes, DATAGRAM_SEND_MASK)?;
            }
        }
        let mtu = u8::try_from(port.mtu).map_err(|_| invalid())?;
        Ok((raw, Port { gid, lid: port.lid, mtu }))
    }

    fn modify(&self, attributes: &mut PairAttributes, mask: c_int) -> Result<(), Error> {
        // SAFETY: the pair is live and the attributes that `mask` names are set.
        returned(unsafe { (self.library.modify_pair)(self.pair, attributes, mask) })
    }

    /// Let the peer reach `memory`, which must stay mapped as long as `self`. Returns the
    /// address and the key that the peer needs.
    pub(super) fn share(
        &mut self,
        (memory, len): (NonNull<u8>, usize),
        access: u8,
    ) -> Result<(u64, u32), Error> {
        if !self.window.is_null() {
            return Err(invalid());
        }
        let address = memory.as_ptr();
        let flags = ACCESS_LOCAL_WRITE | c_int::from(access);
        // SAFETY: the domain is live, and the memory stays mapped as long as `self`.
        self.window =
            made(unsafe { (self.library.register)(self.domain, address.cast(), len, flags) })?;
        // SAFETY: the region is live.
        let key = unsafe { (*self.window).remote_key };
        Ok((u64::try_from(address.expose_provenance()).map_err(|_| invalid())?, key))
    }

    /// `access` is what the peer may do with the memory of [`Self::share`].
    pub(super) fn connect(
        &self,
        config: RdmaConfig,
        access: u8,
        own: RdmaAddress,
        peer: RdmaAddress,
    ) -> Result<(), Error> {
        let mut receive = PairAttributes {
            state: READY_TO_RECEIVE,
            mtu: own.mtu.min(peer.mtu).into(),
            receive_sequence: peer.sequence,
            peer: peer.queue,
            access: access.into(),
            max_peer_reads: 1,
            // 0.64 ms between tries while this end has no free message.
            not_ready_timer: 12,
            path: Path {
                gid: zerocopy::transmute!(peer.gid),
                gid_index: config.gid_index,
                hops: 64,
                lid: peer.lid,
                global: 1,
                port: config.port,
                ..Path::default()
            },
            ..PairAttributes::default()
        };
        self.modify(&mut receive, RECEIVE_MASK | ACCESS_MASK)?;
        let mut send = PairAttributes {
            state: READY_TO_SEND,
            send_sequence: own.sequence,
            max_reads: 1,
            // 67 ms per try at least.
            timeout: 14,
            // Seven means forever: for the first by Linux's software device, for the
            // second by the specification.
            retries: 6,
            not_ready_retries: 6,
            ..PairAttributes::default()
        };
        self.modify(&mut send, SEND_MASK)
    }

    /// Resolve the way to a datagram peer. Returns the slot of its handle.
    pub(super) fn add_handle(
        &mut self,
        (port, gid_index): (u8, u8),
        (gid, lid): (Gid, u16),
    ) -> Result<usize, Error> {
        let free = self.handles.iter().position(|handle| handle.is_null());
        let slot = if let Some(slot) = free {
            slot
        } else {
            self.handles.try_reserve(1)?;
            self.handles.push(null_mut());
            self.handles.len().strict_sub(1)
        };
        let mut path = Path {
            gid: zerocopy::transmute!(gid),
            gid_index,
            hops: 64,
            lid,
            // A peer on the same InfiniBand subnet can do without a global identifier.
            global: (gid != Gid::default()).into(),
            port,
            ..Path::default()
        };
        // SAFETY: the domain is live, and the library only reads `path`.
        let handle = made(unsafe { (self.library.create_handle)(self.domain, &raw mut path) })?;
        *self.handles.get_mut(slot).ok_or_else(invalid)? = handle;
        Ok(slot)
    }

    /// Destroy the handle in `slot`. The device must be done with every datagram to it.
    pub(super) fn remove_handle(&mut self, slot: usize) -> Result<(), Error> {
        let handle = self.handles.get_mut(slot).filter(|handle| !handle.is_null());
        let handle = handle.ok_or_else(invalid)?;
        // SAFETY: the handle is live, and the caller has no send under way that uses it.
        returned(unsafe { (self.library.destroy_handle)(*handle) })?;
        *handle = null_mut();
        Ok(())
    }

    pub(super) fn number(&self) -> u32 {
        // SAFETY: the pair is live, and its number does not change.
        unsafe { (*self.pair).number }
    }

    pub(super) fn channel(&self) -> BorrowedFd<'_> {
        // SAFETY: the channel is live as long as `self`.
        let fd = unsafe { (*self.channel).fd };
        // SAFETY: the channel owns the open descriptor.
        unsafe { BorrowedFd::borrow_raw(fd) }
    }

    fn operations(&self) -> &Operations {
        // SAFETY: the context is live as long as `self`. The library sets its operations
        // before it returns the context.
        unsafe { &(*self.context).operations }
    }

    fn segment(&self, address: NonNull<u8>, len: u32) -> Result<Segment, Error> {
        let address = u64::try_from(address.as_ptr().expose_provenance()).map_err(|_| invalid())?;
        // SAFETY: the region is live as long as `self`.
        let key = unsafe { (*self.region).local_key };
        Ok(Segment { address, len, key })
    }

    /// Offer a message to receive into. It belongs to the device until it is done.
    pub(super) fn post_receive(
        &self,
        index: u32,
        address: NonNull<u8>,
        len: u32,
    ) -> Result<(), Error> {
        let mut segment = self.segment(address, len)?;
        let segments = &raw mut segment;
        let mut request = ReceiveRequest { id: index.into(), next: null_mut(), segments, count: 1 };
        let post = self.operations().receive.ok_or_else(invalid)?;
        let mut bad = null_mut();
        // SAFETY: the pair is live. The device copies the request, and checks the
        // segment against the region.
        returned(unsafe { post(self.pair, &raw mut request, &raw mut bad) })
    }

    /// Use a message. It belongs to the device until `id` is done.
    pub(super) fn post_send(
        &self,
        id: u32,
        action: Action,
        address: NonNull<u8>,
        len: u32,
    ) -> Result<(), Error> {
        let mut segment = self.segment(address, len)?;
        let (opcode, remote_address, remote_key, datagram_key) = match action {
            Action::Send => (SEND, 0, 0, 0),
            Action::Write(address, key) => (WRITE, address, key, 0),
            Action::Read(address, key) => (READ, address, key, 0),
            Action::Datagram { slot, queue, key } => {
                let handle = self.handles.get(slot).filter(|handle| !handle.is_null());
                let handle = handle.ok_or_else(invalid)?.expose_provenance();
                (SEND, u64::try_from(handle).map_err(|_| invalid())?, queue, key)
            }
        };
        let mut request = SendRequest {
            id: id.into(),
            next: null_mut(),
            segments: &raw mut segment,
            count: 1,
            opcode,
            flags: SIGNALED,
            immediate: 0,
            remote_address,
            remote_key,
            datagram_key,
            rest: [0; 18],
        };
        let post = self.operations().send.ok_or_else(invalid)?;
        let mut bad = null_mut();
        // SAFETY: as for `post_receive`.
        returned(unsafe { post(self.pair, &raw mut request, &raw mut bad) })
    }

    pub(super) fn poll_send(&self) -> Result<Option<Done>, Error> {
        self.poll(self.sent)
    }

    pub(super) fn poll_receive(&self) -> Result<Option<Done>, Error> {
        self.poll(self.received)
    }

    fn poll(&self, queue: *mut Completions) -> Result<Option<Done>, Error> {
        let mut done = Completion::default();
        let poll = self.operations().poll.ok_or_else(invalid)?;
        // SAFETY: the queue is live and `done` has room for one completion.
        match unsafe { poll(queue, 1, &raw mut done) } {
            0 => return Ok(None),
            1 => {}
            _ => return Err(Error::new(ErrorKind::BrokenPipe)),
        }
        let kind = match done.status {
            0 => {
                let index = u32::try_from(done.id).map_err(|_| invalid())?;
                return Ok(Some(Done {
                    index,
                    len: done.len,
                    source: (done.source, done.lid),
                    has_header: done.flags & HAS_HEADER != 0,
                }));
            }
            REMOTE_INVALID_REQUEST | REMOTE_ACCESS => ErrorKind::PermissionDenied,
            RETRY_EXCEEDED => ErrorKind::TimedOut,
            RECEIVER_NOT_READY => ErrorKind::Busy,
            _ => ErrorKind::BrokenPipe,
        };
        Err(Error::new(kind))
    }

    pub(super) fn arm(&self) -> Result<(), Error> {
        let arm = self.operations().arm.ok_or_else(invalid)?;
        // SAFETY: the queue is live.
        returned(unsafe { arm(self.received, 0) })
    }

    /// Take one event without waiting. False if there is none.
    pub(super) fn take_event(&self) -> Result<bool, Error> {
        let (mut queue, mut context) = (null_mut(), null_mut());
        // SAFETY: the channel is live and nonblocking, and both results are writable.
        let result =
            unsafe { (self.library.take_event)(self.channel, &raw mut queue, &raw mut context) };
        if result == 0 {
            return Ok(true);
        }
        let error = last_error();
        if error.kind() == ErrorKind::WouldBlock { Ok(false) } else { Err(error) }
    }

    /// Acknowledge one event. Destroying the queue waits for that.
    pub(super) fn acknowledge(&self) {
        // SAFETY: the queue is live and had an event taken.
        unsafe { (self.library.acknowledge)(self.received, 1) };
    }
}
