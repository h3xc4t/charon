//! Backend drivers and the contract between them and the engine.
//!
//! The engine owns every in-flight buffer and decides which backend runs an
//! operation. A driver sees only a [`Request`]: raw parts of memory the
//! engine keeps alive until the driver reports the operation's terminal
//! [`Event`].
//!
//! The primary owns the engine thread's wait (io_uring or epoll on Linux,
//! kqueue on macOS and FreeBSD, event ports on illumos, the event scheme on
//! Redox, an I/O completion port on Windows). Other
//! drivers attach a kernel wakeup to it or use a scoped wait bridge. Pool
//! workers wake the primary through its [`Notifier`].
#![allow(unsafe_code, reason = "raw views of in-flight memory for drivers")]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use core::time::Duration;

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::{
    BorrowedDescriptor, Disposition, FileAccess, OwnedDescriptor, PollInterest, SocketDomain,
    SocketType, Symlinks, SyscallOpKind, UnlinkKind,
};
use crate::process::ProcessControlBlock;
use crate::resource::ResourceKind;

/// Which end of a socket a name query reads: `getsockname` or
/// `getpeername`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameSide {
    Local,
    Peer,
}

/// A descriptor's number, owned elsewhere.
#[cfg(unix)]
pub(crate) type RawDescriptor = std::os::fd::RawFd;
/// A handle's value, owned elsewhere.
#[cfg(windows)]
pub(crate) type RawDescriptor = std::os::windows::io::RawHandle;
pub(crate) use crate::path::{RawMetadata, RawPath};

#[cfg(windows)]
pub(crate) mod apc;
#[cfg(any(windows, test, kani, loom))]
pub(crate) mod console;
#[cfg(any(windows, target_os = "linux", target_os = "macos", bsd_dstaddr, event_ports))]
mod control;
#[cfg(event_ports)]
mod devpoll;
#[cfg(target_os = "linux")]
pub(crate) mod epoll;
#[cfg(event_ports)]
pub(crate) mod event_ports;
pub(crate) mod fcntl;
#[cfg(any(windows, kani))]
mod handle_wire;
#[cfg(target_os = "linux")]
pub(crate) mod inotify;
#[cfg(windows)]
pub(crate) mod iocp;
#[cfg(windows)]
pub(crate) mod ioring;
#[cfg(kqueue)]
pub(crate) mod kqueue;
#[cfg(target_os = "linux")]
pub(crate) mod libaio;
#[cfg(any(windows, test))]
pub(crate) mod lookup;
#[cfg(any(target_os = "linux", test, kani))]
pub(crate) mod maps;
#[cfg(any(target_os = "linux", kqueue, event_ports, test, kani))]
pub(crate) mod modes;
pub(crate) mod pbuf;
#[cfg(any(target_os = "linux", kqueue, event_ports))]
mod pending;
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) mod poll;
#[cfg(posix_aio)]
pub(crate) mod posix_aio;
#[cfg(target_os = "redox")]
pub(crate) mod redox_event;
#[cfg(any(target_os = "linux", kqueue))]
pub(crate) mod resolve;
#[cfg(windows)]
pub(crate) mod rio;
pub(crate) mod secondary;
#[cfg(any(target_os = "linux", kqueue))]
pub(crate) mod signal;
#[cfg(unix)]
pub(crate) mod unix;
#[cfg(target_os = "linux")]
pub(crate) mod uring;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(unix)]
pub(crate) use unix as os;
#[cfg(windows)]
pub(crate) use windows as os;

/// Console control events stand for signals on Windows, with the same
/// record shape as on kqueue.
#[cfg(windows)]
pub(crate) use console as signal;

/// Granules of a [`Reservation`](crate::vm::Reservation) a commit or
/// decommit changes: an address range of any length, not a buffer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawRange {
    pub(crate) ptr: NonNull<u8>,
    pub(crate) len: usize,
    /// The reservation's own name, for its mapping.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "only Linux names mappings"))]
    pub(crate) tag: Tag,
}

/// What one reservation's mapping is named: its base
/// address, which no other reservation has while it lives. A range
/// mapped with the name is the reservation's own, so a failed change
/// that left it can be told from one that unmapped it, and from a
/// mapping someone else made in the hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tag(usize);

impl Tag {
    /// The tag of the reservation that starts at `base`.
    pub(crate) fn of(base: NonNull<u8>) -> Self {
        Self(base.addr().get())
    }

    /// The name, as `prctl(PR_SET_VMA_ANON_NAME)` takes it: `charon:`
    /// and the base in 16 hexadecimal digits, then a nul (24 bytes of
    /// the kernel's 80). `/proc/self/maps` shows it as
    /// `[anon:charon:…]`.
    #[cfg_attr(
        not(any(target_os = "linux", test, kani)),
        expect(dead_code, reason = "only Linux names mappings")
    )]
    pub(crate) fn name(self) -> [u8; Self::NAME_LEN] {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut name = [0_u8; Self::NAME_LEN];
        let (prefix, rest) = name.split_at_mut(Self::PREFIX.len());
        prefix.copy_from_slice(Self::PREFIX);
        let value = u64::try_from(self.0).unwrap_or(u64::MAX);
        let mut shift = 64_u32;
        for digit in rest.iter_mut().take(16) {
            shift = shift.saturating_sub(4);
            let nibble = value.checked_shr(shift).unwrap_or(0) & 0xf;
            let index = usize::try_from(nibble).unwrap_or(0);
            *digit = DIGITS.get(index).copied().unwrap_or(b'0');
        }
        name
    }

    const PREFIX: &[u8; 7] = b"charon:";
    /// Prefix, 16 digits, nul.
    pub(crate) const NAME_LEN: usize = 24;
}

/// Memory an operation reads from or writes into. Owned by the engine's
/// slot table for as long as the operation is in flight.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawBuf {
    pub(crate) ptr: NonNull<u8>,
    /// Never more than `u32::MAX`, the most one request can transfer.
    pub(crate) len: u32,
    pin: crate::buf::PinPolicy,
}

impl RawBuf {
    pub(crate) fn new(ptr: NonNull<u8>, len: usize) -> Self {
        Self {
            ptr,
            len: u32::try_from(len).unwrap_or(u32::MAX),
            pin: crate::buf::PinPolicy::MayPin,
        }
    }

    pub(crate) const fn with_pin_policy(mut self, pin: crate::buf::PinPolicy) -> Self {
        self.pin = pin;
        self
    }

    pub(crate) fn capped(self, limit: u32) -> Self {
        Self { len: self.len.min(limit), ..self }
    }

    #[cfg_attr(
        not(any(target_os = "linux", windows, test, kani)),
        expect(dead_code, reason = "only these backends use registered buffers")
    )]
    pub(crate) const fn may_pin(self) -> bool {
        matches!(self.pin, crate::buf::PinPolicy::MayPin)
    }

    /// Sub-slice starting `offset` bytes in for `len` bytes, or `None` if
    /// `offset + len` exceeds `self.len`.
    pub(crate) fn subrange(self, offset: u32, len: u32) -> Option<Self> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `offset + len <= self.len`, so `offset` stays within the
        // allocation `self.ptr` points into (or one byte past the end when
        // `len == 0` and `offset == self.len`).
        let ptr = unsafe { self.ptr.byte_add(crate::num::usize_from(offset)) };
        Some(Self { ptr, len, ..self })
    }

    /// At most `limit` bytes from the front: the whole buffer for `None`.
    #[cfg(unix)]
    pub(crate) fn prefix(self, limit: Option<usize>) -> Self {
        let len = limit.and_then(|limit| u32::try_from(limit).ok()).unwrap_or(u32::MAX);
        self.capped(len)
    }
}

/// Fixed-capacity array of [`RawBuf`] segments for a vectored transfer.
///
/// Carried inline (`Copy`) so readiness attempts and pool jobs keep their
/// segment descriptors without borrowing temporary slices. Reading segment
/// metadata never constructs Rust byte slices into [`KernelSource`] memory.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawBufs {
    bufs: [RawBuf; crate::op::MAX_IOV],
    len: u8,
    total: u32,
}

impl RawBufs {
    /// Builds a validated vectored buffer list. `len` must be in
    /// `1..=MAX_IOV`, and `total` must equal the sum of the first `len`
    /// segment lengths.
    pub(crate) const fn new(bufs: [RawBuf; crate::op::MAX_IOV], len: u8, total: u32) -> Self {
        Self { bufs, len, total }
    }

    /// The list with `buf` alone.
    #[cfg(target_os = "redox")]
    pub(crate) const fn one(buf: RawBuf) -> Self {
        Self { bufs: [buf; crate::op::MAX_IOV], len: 1, total: buf.len }
    }

    /// The active segment count (`1..=MAX_IOV`).
    pub(crate) const fn count(&self) -> usize {
        crate::num::usize_from(crate::num::u32_from_u8(self.len))
    }

    /// Iterates over the active [`RawBuf`] segments.
    pub(crate) fn iter(&self) -> core::iter::Take<core::slice::Iter<'_, RawBuf>> {
        self.bufs.iter().take(self.count())
    }

    /// Total byte count across all active segments.
    pub(crate) const fn total_bytes(&self) -> u32 {
        self.total
    }
}

/// Which way a transfer moves data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(unix, windows)),
    expect(dead_code, reason = "Unix and Win32 scatter/gather name a direction")
)]
pub(crate) enum Direction {
    Read,
    Write,
}

/// A byte transfer a readiness driver waits to perform, without its
/// descriptor and buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) enum Transfer {
    Read { offset: Option<u64> },
    Write { offset: Option<u64> },
    Recv,
    Send,
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
impl Transfer {
    /// The readiness the transfer waits for.
    pub(crate) const fn direction(self) -> Direction {
        match self {
            Self::Read { .. } | Self::Recv => Direction::Read,
            Self::Write { .. } | Self::Send => Direction::Write,
        }
    }

    /// The request again, for a target and buffer.
    pub(crate) const fn request(self, target: Target<'_>, buf: RawBuf) -> Request<'_> {
        match self {
            Self::Read { offset } => Request::Read { target, buf, offset },
            Self::Write { offset } => Request::Write { target, buf, offset },
            Self::Recv => Request::Recv { target, buf },
            Self::Send => Request::Send { target, buf },
        }
    }
}

/// What a readiness driver does once a descriptor is ready.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", bsd_dstaddr, event_ports)),
    expect(
        clippy::large_enum_variant,
        reason = "Copy readiness attempt kept inline without per-op heap allocation (AGENTS.md §0)"
    )
)]
pub(crate) enum Attempt {
    /// Move bytes.
    Transfer(Transfer, RawBuf),
    /// Move bytes across multiple buffers (`readv`/`writev`).
    Vectored { direction: Direction, bufs: RawBufs, offset: Option<u64> },
    /// Send a UDP datagram without blocking.
    #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
    SendMsg(SendMsg),
    /// Receive one UDP datagram without blocking.
    #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
    RecvMsg(RecvMsg),
    /// Send owned descriptors over a Unix socket.
    #[cfg(any(
        target_os = "linux",
        all(kqueue, not(target_vendor = "apple")),
        darwin_msg_nosignal,
        event_ports
    ))]
    SendHandles(unix::rights::Send),
    /// Receive owned descriptors over a Unix socket.
    #[cfg(any(
        target_os = "linux",
        all(kqueue, not(target_vendor = "apple")),
        darwin_msg_nosignal,
        event_ports
    ))]
    RecvHandles(crate::net::RawHandleBuf),
    /// Send one TLS record payload over a kTLS TX socket with `TLS_SET_RECORD_TYPE`.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    TlsSend { buf: RawBuf, content_type: crate::net::TlsContentType },
    /// Receive one TLS record payload over a kTLS RX socket with record-type control data.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    TlsRecv { buf: RawBuf },
    /// Report the conditions `poll(2)` sees.
    PollReady(PollInterest),
    /// Collect the result of the work behind a `sync_file`.
    #[cfg(target_os = "linux")]
    FenceWait,
    /// Accept one connection.
    Accept,
    /// Collect the result of a connect the driver started (`SO_ERROR`).
    Connect,
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
impl Attempt {
    /// The readiness the attempt waits for: a connection to accept and a
    /// signalled fence are readable, a finished connect writable.
    pub(crate) const fn interest(self) -> PollInterest {
        let direction = match self {
            Self::PollReady(interest) => return interest,
            #[cfg(target_os = "linux")]
            Self::FenceWait => Direction::Read,
            Self::Transfer(transfer, _) => transfer.direction(),
            Self::Vectored { direction, .. } => direction,
            #[cfg(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            ))]
            Self::SendHandles(_) => Direction::Write,
            #[cfg(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            ))]
            Self::RecvHandles(_) => Direction::Read,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsSend { .. } => Direction::Write,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsRecv { .. } => Direction::Read,
            Self::Accept => Direction::Read,
            Self::Connect => Direction::Write,
            #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
            Self::SendMsg(_) => Direction::Write,
            #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
            Self::RecvMsg(_) => Direction::Read,
        };
        match direction {
            Direction::Read => PollInterest::IN,
            Direction::Write => PollInterest::OUT,
        }
    }
}

/// The bounded data and metadata for a datagram send.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(
        target_os = "linux",
        bsd_dstaddr,
        darwin_msg_nosignal,
        event_ports,
        target_os = "redox",
        windows
    )),
    expect(dead_code, reason = "other drivers decline SendMsg")
)]
pub(crate) struct SendMsg {
    pub(crate) bufs: Option<RawBufs>,
    pub(crate) destination: Option<core::net::SocketAddr>,
    pub(crate) packet_info: Option<crate::net::SendPacketInfo>,
    pub(crate) segmentation: crate::net::SendSegmentation,
    pub(crate) transmit_time: Option<Duration>,
}

/// The buffers and control selection for a datagram receive.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RecvMsg {
    pub(crate) bufs: RawBufs,
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "macos",
            bsd_dstaddr,
            event_ports,
            target_os = "redox",
            windows
        )),
        expect(dead_code, reason = "this target has no native receive-message route")
    )]
    pub(crate) control: crate::net::ReceiveControl,
}

/// A descriptor registered with the engine.
#[derive(Debug)]
pub(crate) struct RegisteredFile {
    /// Its place in the engine's table.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(dead_code, reason = "no readiness driver on this target")
    )]
    pub(crate) index: u32,
    pub(crate) descriptor: Arc<OwnedDescriptor>,
    /// How the primary driver holds it.
    pub(crate) attachment: Attachment,
    /// A device the `Inline` backend may run transfers on, classified once
    /// at registration so submission needs no probe.
    pub(crate) inline: bool,
    /// Whether `Inline` may try a lock on it or control it: an overlapped
    /// handle to a file on a local disk or to a character device. Found at
    /// registration, before any transfer through a synchronous handle could
    /// hold up the probe.
    #[cfg(windows)]
    pub(crate) calls_inline: bool,
    /// Whether it is a Unix-domain stream, whose close a receive can miss
    /// (`iocp::Driver::catch_close`).
    #[cfg(windows)]
    pub(crate) unix_stream: bool,
    /// What registration changed in the descriptor's mode, undone when the
    /// engine lets go of it.
    pub(crate) mode: ModeChange,
    /// What carries its bytes, found at registration: what a
    /// [`Transfer`](crate::op::SyscallOp::Transfer) lowers to.
    pub(crate) medium: Medium,
    /// The domain of a UDP socket, which stays the same.
    #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports, windows))]
    pub(crate) udp: Option<SocketDomain>,
    /// Direct I/O alignment constraints if the descriptor is in direct mode,
    /// probed at registration.
    pub(crate) direct: Option<crate::direct::DirectAlign>,
    /// How many operations in flight name it, counted once per operand:
    /// `Engine::detach` refuses while any does, on every primary.
    /// Bounded by the slot table, two per slot.
    pub(crate) flights: u32,
    /// Direction-specific kernel TLS state probed on Linux/FreeBSD at
    /// registration and updated by `Engine::enable_ktls`.
    pub(crate) tls: crate::graph::KernelTls,
    /// Per-descriptor secondary backend registration and capability-loss mask.
    pub(crate) secondary: secondary::RegistrationNamespace,
    /// Its part in a reuseport shard's published connection count.
    #[cfg(target_os = "linux")]
    pub(crate) load: Load,
}

/// A registration's part in a reuseport shard's published connection
/// count.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) enum Load {
    /// Not counted.
    None,
    /// A listener publishing how many registered connections name it.
    Listener(PublishedLoad),
    /// A connection counted by the listener registered at this index and
    /// generation.
    Connection { index: u32, generation: u16 },
}

/// A listener's connection count and the mapped slot it is published in.
/// Dropping it publishes 0 before the slot is unmapped.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct PublishedLoad {
    slot: crate::options::linux::CounterSlot,
    /// Registered connections naming the listener, bounded by the
    /// registration table.
    pub(crate) count: u32,
}

#[cfg(target_os = "linux")]
impl PublishedLoad {
    /// Publishes 0 in `slot`.
    pub(crate) fn new(slot: crate::options::linux::CounterSlot) -> Self {
        slot.store(0);
        Self { slot, count: 0 }
    }

    /// Records and publishes `count`.
    pub(crate) fn publish(&mut self, count: u32) {
        self.count = count;
        self.slot.store(count);
    }
}

#[cfg(target_os = "linux")]
impl Drop for PublishedLoad {
    fn drop(&mut self) {
        self.slot.store(0);
    }
}

/// What carries a registered descriptor's bytes, as far as the route of a
/// [`Transfer`](crate::op::SyscallOp::Transfer) depends on it: a socket sends and receives, a pipe splices, anything else reads
/// and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Medium {
    /// A socket: `Send` and `Recv`, never `SIGPIPE`.
    Socket,
    /// A pipe or FIFO: one end of a splice.
    Pipe,
    /// A file, a character device, or a descriptor with no type (an
    /// eventfd). On Windows, everything but a socket: nothing there
    /// splices.
    Other,
}

/// What registration changed in a descriptor's mode, to undo when the
/// engine lets go of it. The mode belongs to the open file
/// description, which duplicates share, in this engine and others; the
/// [`ProcessControlBlock`] counts the registrations that need it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ModeChange {
    /// Nothing: the primary works with the mode found.
    Kept,
    /// A socket non-blocking by charon's doing, which a readiness driver
    /// needs for `accept` and `connect` (`unix::ready_check`), counted
    /// under its key until this registration lets go. An accept or
    /// connect in flight counts too (`unix::Hold`).
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    Nonblocking(modes::SocketKey),
}

impl ModeChange {
    /// Takes two possible readiness claims with up to two kernel changes.
    /// On error, the returned modes are the claims that still stand.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(clippy::missing_const_for_fn, reason = "only readiness drivers change the mode")
    )]
    pub(crate) fn for_socket_pair(
        descriptors: [&OwnedDescriptor; 2],
        pcb: &ProcessControlBlock,
    ) -> Result<[Self; 2], (Error, [Self; 2])> {
        core::cfg_select! {
            any(target_os = "linux", kqueue, event_ports) => {
                os::nonblocking_socket_pair(descriptors.map(std::os::fd::AsFd::as_fd), pcb.modes())
            }
            _ => {
                let _ = (descriptors, pcb);
                Err((Error::new(ErrorKind::Unsupported), [Self::Kept; 2]))
            }
        }
    }

    /// Lets go of the change: restores the mode registration found,
    /// unless another registration of the socket still needs it.
    ///
    /// # Errors
    ///
    /// If `fcntl` refuses; the registration then still counts.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(
            unused_variables,
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            reason = "only readiness drivers change the mode"
        )
    )]
    pub(crate) fn undo(
        self,
        descriptor: &OwnedDescriptor,
        pcb: &ProcessControlBlock,
    ) -> Result<(), Error> {
        match self {
            Self::Kept => Ok(()),
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Self::Nonblocking(key) => {
                os::restore_blocking(std::os::fd::AsFd::as_fd(descriptor), key, pcb.modes())
            }
        }
    }
}

/// How the primary driver holds a registered descriptor, decided once at
/// registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Attachment {
    /// The driver uses the descriptor itself.
    Plain,
    /// Associated with this engine's completion port. Permanent: the
    /// association outlives the registration.
    #[cfg(windows)]
    Associated,
    /// Associated with this engine's completion port, which serves only
    /// its `Connect` and `Shutdown`, and with this RIO request queue, which
    /// serves its `Send` and `Recv`. The queue lives as long as the socket,
    /// so the engine closes the socket rather than give it back.
    #[cfg(windows)]
    Rio(windows_sys::Win32::Networking::WinSock::RIO_RQ),
    /// At this index of the io_uring fixed-file table, which holds its own
    /// reference to the file. Never negative: it goes in the entry's `fd`.
    #[cfg(target_os = "linux")]
    Fixed(i32),
}

impl RegisteredFile {
    /// Whether `descriptor` is a device the `Inline` backend may run
    /// transfers on. A failed probe proves nothing, so it says no.
    pub(crate) fn classify(descriptor: &OwnedDescriptor) -> bool {
        let borrowed = core::cfg_select! {
            unix => { std::os::fd::AsFd::as_fd(descriptor) }
            windows => { descriptor.as_handle() }
        };
        os::is_inline_device(borrowed).unwrap_or(false)
    }
}

/// The descriptor an operation acts on, resolved by the engine.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Target<'a> {
    pub(crate) descriptor: BorrowedDescriptor<'a>,
    pub(crate) registered: Option<&'a RegisteredFile>,
}

impl Target<'_> {
    /// The domain of an IPv4 or IPv6 UDP socket, known since the registration
    /// or asked for.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] for another socket, or the system's error.
    #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports, windows))]
    pub(crate) fn udp_domain(&self) -> Result<SocketDomain, Error> {
        match self.registered {
            Some(registered) => registered.udp.ok_or(Error::new(ErrorKind::Unsupported)),
            None => os::udp_domain(self.descriptor),
        }
    }

    /// A reference to the descriptor that stays valid however long the
    /// operation runs: the engine's own for registered targets, a duplicate
    /// otherwise.
    pub(crate) fn persist(&self) -> Result<HeldDescriptor, Error> {
        match self.registered {
            Some(registered) => Ok(HeldDescriptor::Shared(Arc::clone(&registered.descriptor))),
            None => self.duplicate(),
        }
    }

    /// A duplicate of the descriptor for this operation alone. Readiness
    /// pollers need one per operation even for registered targets, since
    /// they key registrations by descriptor number. A registered target's
    /// registration is held too, so it cannot be unregistered meanwhile.
    ///
    /// On Windows only an unregistered target gets here, and a socket is
    /// [`ErrorKind::Unsupported`]: `DuplicateHandle` on a socket bypasses
    /// its provider, so Windows sockets are registered instead.
    pub(crate) fn duplicate(&self) -> Result<HeldDescriptor, Error> {
        Ok(HeldDescriptor::Owned {
            descriptor: core::cfg_select! {
                unix => { self.descriptor.try_clone_to_owned()? }
                windows => {{
                    if os::is_socket(self.descriptor) {
                        return Err(Error::new(ErrorKind::Unsupported));
                    }
                    OwnedDescriptor::Handle(self.descriptor.try_clone_to_owned()?)
                }}
            },
            _registration: self.registered.map(|registered| Arc::clone(&registered.descriptor)),
        })
    }
}

/// A descriptor a driver keeps while an operation is in flight.
#[derive(Debug)]
pub(crate) enum HeldDescriptor {
    /// The engine's registered descriptor.
    Shared(Arc<OwnedDescriptor>),
    /// A duplicate, plus the registration it came from, if any.
    Owned {
        descriptor: OwnedDescriptor,
        /// Held only to keep the registration from being taken back.
        _registration: Option<Arc<OwnedDescriptor>>,
    },
}

impl HeldDescriptor {
    pub(crate) fn borrow(&self) -> BorrowedDescriptor<'_> {
        #[cfg(unix)]
        use std::os::fd::AsFd as _;

        match self {
            #[cfg(unix)]
            Self::Shared(shared) => shared.as_fd(),
            #[cfg(unix)]
            Self::Owned { descriptor, .. } => descriptor.as_fd(),
            #[cfg(windows)]
            Self::Shared(shared) => shared.as_handle(),
            #[cfg(windows)]
            Self::Owned { descriptor, .. } => descriptor.as_handle(),
        }
    }
}

/// Most OS memory pages one Windows `ReadFileScatter` / `WriteFileGather`
/// segment list covers (plus one null terminator entry).
pub(crate) const MAX_SCATTER_PAGES: usize = 128;

/// The pages a scatter/gather list covers once a member at `addr` of `len`
/// bytes joins a list already covering `pages_so_far`, or `None` if the
/// member is not whole pages at a page boundary or the list would pass
/// [`MAX_SCATTER_PAGES`].
///
/// The one rule for Windows' page lists: `fill_scatter_segments` builds
/// them by it and graph fusion only merges members that keep it, so a
/// fused `ReadvDirect`/`WritevDirect` is never refused where its scalar
/// members would run. Pure, so it is tested and proven on every target.
pub(crate) const fn scatter_extend(
    page: usize,
    pages_so_far: usize,
    addr: usize,
    len: usize,
) -> Option<usize> {
    let (Some(0), Some(0), Some(pages)) =
        (addr.checked_rem(page), len.checked_rem(page), len.checked_div(page))
    else {
        return None;
    };
    match pages_so_far.checked_add(pages) {
        Some(total) if total <= MAX_SCATTER_PAGES => Some(total),
        Some(_) | None => None,
    }
}

/// What a receive that returns zero bytes means on a descriptor.
///
/// Asked once, when a receive stream starts ([`os::zero_read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ZeroRead {
    /// The peer is done: a byte stream at its end, a pipe, or a
    /// `SOCK_SEQPACKET` socket, where an empty record and a closed peer
    /// both read as zero bytes and only the second may be assumed
    /// without looping forever.
    EndOfStream,
    /// An empty message (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_RDM`); more may
    /// follow.
    EmptyMessage,
}

/// Raw output slot where a `Pipe` operation writes its two owned endpoints.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawPipeOut {
    ptr: *mut Option<(OwnedDescriptor, OwnedDescriptor)>,
}

// SAFETY: The slot belongs exclusively to one in-flight `Pipe` operation until
// its terminal event arrives.
#[allow(unsafe_code, reason = "raw output pointer for exclusive in-flight Pipe slot")]
unsafe impl Send for RawPipeOut {}

impl RawPipeOut {
    pub(crate) const fn new(ptr: *mut Option<(OwnedDescriptor, OwnedDescriptor)>) -> Self {
        Self { ptr }
    }

    pub(crate) const fn dangling() -> Self {
        Self { ptr: core::ptr::null_mut() }
    }

    /// Writes the created `(read, write)` endpoints into the engine's slot.
    ///
    /// # Safety
    ///
    /// The slot must still be live and exclusively owned by this in-flight
    /// operation.
    #[allow(unsafe_code, reason = "write created pipe endpoints into engine-owned slot")]
    pub(crate) const unsafe fn write(self, pair: (OwnedDescriptor, OwnedDescriptor)) {
        // SAFETY: caller guarantees exclusive access to the live slot.
        unsafe { self.ptr.write(Some(pair)) };
    }
}

/// An operation as a driver sees it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Request<'a> {
    Read {
        target: Target<'a>,
        buf: RawBuf,
        offset: Option<u64>,
    },
    Write {
        target: Target<'a>,
        buf: RawBuf,
        offset: Option<u64>,
    },
    ReadDirect {
        target: Target<'a>,
        buf: RawBuf,
        offset: u64,
    },
    WriteDirect {
        target: Target<'a>,
        buf: RawBuf,
        offset: u64,
    },
    Readv {
        target: Target<'a>,
        bufs: RawBufs,
        offset: Option<u64>,
    },
    Writev {
        target: Target<'a>,
        bufs: RawBufs,
        offset: Option<u64>,
    },
    ReadvDirect {
        target: Target<'a>,
        bufs: RawBufs,
        offset: u64,
    },
    WritevDirect {
        target: Target<'a>,
        bufs: RawBufs,
        offset: u64,
    },
    Recv {
        target: Target<'a>,
        buf: RawBuf,
    },
    Send {
        target: Target<'a>,
        buf: RawBuf,
    },
    SendMsg {
        target: Target<'a>,
        message: SendMsg,
    },
    RecvMsg {
        target: Target<'a>,
        message: RecvMsg,
    },
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[cfg_attr(
        not(feature = "crypto"),
        expect(dead_code, reason = "constructed by the crypto feature's kTLS route")
    )]
    TlsSend {
        target: Target<'a>,
        buf: RawBuf,
        content_type: crate::net::TlsContentType,
    },
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[cfg_attr(
        not(feature = "crypto"),
        expect(dead_code, reason = "constructed by the crypto feature's kTLS route")
    )]
    TlsRecv {
        target: Target<'a>,
        buf: RawBuf,
    },
    #[cfg(feature = "crypto")]
    Crypto(crate::cpu::CryptoRequest<'a>),
    #[cfg(feature = "compression")]
    Compression(crate::cpu::CompressionRequest),
    #[cfg(feature = "checksum")]
    Checksum(crate::cpu::ChecksumRequest),
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    Transform(crate::cpu::TransformRequest<'a>),
    #[cfg(any(unix, windows))]
    SendHandles {
        target: Target<'a>,
        #[cfg(unix)]
        #[cfg_attr(
            not(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            )),
            expect(dead_code, reason = "this target has no handle send route")
        )]
        rights: unix::rights::Send,
        #[cfg(windows)]
        message: windows::handles::SendInput<'a>,
    },
    #[cfg(any(unix, windows))]
    RecvHandles {
        target: Target<'a>,
        #[cfg_attr(
            not(any(
                windows,
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            )),
            expect(dead_code, reason = "this target has no rights receive route")
        )]
        buf: crate::net::RawHandleBuf,
        #[cfg(windows)]
        accept_sockets: bool,
    },
    SendZeroCopy {
        target: Target<'a>,
        buf: RawBuf,
    },
    SendMsgZeroCopy {
        target: Target<'a>,
        message: SendMsg,
    },
    Socket {
        domain: SocketDomain,
        kind: SocketType,
        /// Run by `Inline` alone, which sets the socket up before anything
        /// else sees it; every other backend declines a setup.
        setup: Option<&'a crate::options::SocketSetup<'a>>,
    },
    Accept {
        target: Target<'a>,
    },
    AcceptMultishot {
        target: Target<'a>,
    },
    RecvMultishot {
        target: Target<'a>,
        #[cfg_attr(
            not(target_os = "linux"),
            expect(dead_code, reason = "only io_uring uses bgid")
        )]
        bgid: u16,
    },
    ReadMultishot {
        target: Target<'a>,
        #[cfg_attr(
            not(target_os = "linux"),
            expect(dead_code, reason = "only io_uring uses bgid")
        )]
        bgid: u16,
    },
    Connect {
        target: Target<'a>,
        address: crate::net::SocketAddress<'a>,
    },
    Bind {
        target: Target<'a>,
        address: crate::net::SocketAddress<'a>,
    },
    Listen {
        target: Target<'a>,
        backlog: u32,
    },
    SetOption {
        target: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "SetOption is refused on this target")
        )]
        option: crate::options::SocketOption,
    },
    Shutdown {
        target: Target<'a>,
        how: std::net::Shutdown,
    },
    /// `ConnectNamedPipe` on a registered server end.
    PipeConnect {
        target: Target<'a>,
    },
    /// `DisconnectNamedPipe` on a server end.
    PipeDisconnect {
        target: Target<'a>,
    },
    LockFile {
        target: Target<'a>,
        mode: crate::op::LockMode,
        range: crate::op::LockRange,
        wait: crate::op::LockWait,
    },
    UnlockFile {
        target: Target<'a>,
        range: crate::op::LockRange,
    },
    SerialControl {
        target: Target<'a>,
        control: crate::op::SerialControl,
    },
    I2cControl {
        target: Target<'a>,
        control: crate::op::I2cControl,
    },
    WatchVnode {
        target: Target<'a>,
        #[cfg_attr(
            not(any(kqueue, event_ports, target_os = "linux", windows)),
            expect(dead_code, reason = "no vnode watch on this target")
        )]
        events: crate::op::VnodeEvents,
    },
    PollReady {
        target: Target<'a>,
        interest: PollInterest,
    },
    FenceWait {
        target: Target<'a>,
    },
    SerialDrain {
        target: Target<'a>,
    },
    SerialWait {
        target: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", windows)),
            expect(dead_code, reason = "no other system waits for line events")
        )]
        events: crate::op::SerialEvents,
    },
    OpenAt {
        dir: Option<Target<'a>>,
        path: RawPath,
        access: FileAccess,
        disposition: Disposition,
        setup: crate::options::OpenSetup,
    },
    /// The descriptor's number: the engine owns the descriptor until the
    /// operation's terminal event.
    Close {
        descriptor: RawDescriptor,
    },
    Statx {
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows)),
            expect(dead_code, reason = "no metadata route on this target")
        )]
        dir: Option<Target<'a>>,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows)),
            expect(dead_code, reason = "no metadata route on this target")
        )]
        path: RawPath,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows)),
            expect(dead_code, reason = "no metadata route on this target")
        )]
        symlinks: Symlinks,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows)),
            expect(dead_code, reason = "no metadata route on this target")
        )]
        out: RawMetadata,
    },
    MkdirAt {
        dir: Option<Target<'a>>,
        path: RawPath,
    },
    UnlinkAt {
        dir: Option<Target<'a>>,
        path: RawPath,
        kind: UnlinkKind,
    },
    RenameAt {
        from_dir: Option<Target<'a>>,
        from: RawPath,
        to_dir: Option<Target<'a>>,
        to: RawPath,
    },
    Truncate {
        target: Target<'a>,
        len: u64,
    },
    SymlinkAt {
        target: RawPath,
        dir: Option<Target<'a>>,
        link: RawPath,
    },
    LinkAt {
        old_dir: Option<Target<'a>>,
        old_path: RawPath,
        new_dir: Option<Target<'a>>,
        new_path: RawPath,
        symlinks: Symlinks,
    },
    FileAdvise {
        target: Target<'a>,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "no range advice here")
        )]
        offset: u64,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "no range advice here")
        )]
        len: u64,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "no range advice here")
        )]
        advice: crate::op::FileAdvice,
    },
    SyncFileRange {
        target: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "netbsd", windows)),
            expect(dead_code, reason = "no range writeback here")
        )]
        offset: u64,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "netbsd", windows)),
            expect(dead_code, reason = "no range writeback here")
        )]
        len: u64,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "netbsd", windows)),
            expect(dead_code, reason = "no range writeback here")
        )]
        flags: crate::op::SyncRangeFlags,
    },
    GetXattr {
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        path: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        name: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        buf: RawBuf,
    },
    SetXattr {
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        path: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        name: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        value: RawBuf,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        flags: crate::op::XattrFlags,
    },
    FGetXattr {
        target: Target<'a>,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        name: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        buf: RawBuf,
    },
    FSetXattr {
        target: Target<'a>,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        name: RawPath,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        value: RawBuf,
        #[cfg_attr(not(xattr), expect(dead_code, reason = "no extended attributes here"))]
        flags: crate::op::XattrFlags,
    },
    FsSync {
        target: Target<'a>,
        data_only: bool,
    },
    /// A command `fcntl::admit` accepted at submit; `may_block` is the
    /// table's word on whether it can wait.
    RawFcntl {
        target: Target<'a>,
        call: fcntl::RawCall,
        may_block: bool,
    },
    /// A request `charon::hazmat::ioctl`'s caller vouched for.
    RawIoctl {
        target: Target<'a>,
        call: fcntl::RawIoctlCall,
    },
    #[cfg(all(windows, charon_hazmat))]
    DeviceIoControl {
        target: Target<'a>,
        out: RawBuf,
    },
    /// An `IORING_OP_URING_CMD` command `charon::hazmat::uring_cmd`'s
    /// caller vouched for, with the operation's buffer, if any.
    RawUringCmd {
        target: Target<'a>,
        #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "io_uring only"))]
        cmd_op: u32,
        #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "io_uring only"))]
        cmd: fcntl::UringPayload,
        #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "io_uring only"))]
        buf: Option<RawBuf>,
    },
    Fallocate {
        target: Target<'a>,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "only Linux, Apple, FreeBSD and Windows backends run it")
        )]
        offset: u64,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "only Linux, Apple, FreeBSD and Windows backends run it")
        )]
        len: core::num::NonZeroU64,
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )),
            expect(dead_code, reason = "only Linux, Apple, FreeBSD and Windows backends run it")
        )]
        mode: crate::op::Allocation,
    },
    Splice {
        from: Target<'a>,
        #[cfg_attr(
            not(target_os = "linux"),
            expect(dead_code, reason = "only Linux backends run it")
        )]
        from_offset: Option<u64>,
        to: Target<'a>,
        #[cfg_attr(
            not(target_os = "linux"),
            expect(dead_code, reason = "only Linux backends run it")
        )]
        to_offset: Option<u64>,
        /// Read by every engine: a graph node that moved less ends its
        /// dependents.
        len: u32,
    },
    Tee {
        from: Target<'a>,
        to: Target<'a>,
        /// Read by every engine, as `Splice`'s.
        len: u32,
    },
    CopyFileRange {
        from: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "freebsd")),
            expect(dead_code, reason = "only Linux and FreeBSD run it")
        )]
        from_offset: Option<u64>,
        to: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "freebsd")),
            expect(dead_code, reason = "only Linux and FreeBSD run it")
        )]
        to_offset: Option<u64>,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "freebsd")),
            expect(dead_code, reason = "only Linux and FreeBSD run it")
        )]
        len: u32,
    },
    /// A copy by the CPU between two buffers the engine holds, checked
    /// when it was described.
    MemCopy {
        copy: crate::cpu::MemCopy,
    },
    MemAdvise {
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no memory advice route here")
        )]
        buf: RawBuf,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no memory advice route here")
        )]
        advice: crate::op::Advice,
    },
    /// Granules of a reservation to commit, decommit or unmap, changing,
    /// so nothing else refers to them; the reservation outlives the
    /// engine. A map comes as [`MemMap`](Self::MemMap), which names its
    /// file.
    Vm {
        range: RawRange,
        change: crate::vm::Change,
    },
    /// Reserved granules of a reservation to map `target` into, from
    /// `offset` (page-aligned, the range below `i64::MAX`), changing as
    /// for [`Vm`](Self::Vm), as `view` says (read-only only for a
    /// `memfd` checked sealed and long enough, or a regular file checked
    /// long enough on the caller's word; populated for user code).
    MemMap {
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no file mapping route here")
        )]
        target: Target<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no file mapping route here")
        )]
        offset: u64,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no file mapping route here")
        )]
        range: RawRange,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(dead_code, reason = "no file mapping route here")
        )]
        view: crate::vm::View,
    },
    Timeout {
        duration: Duration,
    },
    LinkTimeout {
        #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "only io_uring runs it"))]
        duration: Duration,
    },
    /// A wait for one of `signals`, writing its record to `out`, room the
    /// engine owns (in the operation's [`SignalBuf`](crate::path::SignalBuf))
    /// until the terminal event. On Linux a read of one record from the
    /// buffer's signalfd, `target`; the kqueue and IOCP drivers take the
    /// signal themselves and write a [`SignalInfo`](crate::op::SignalInfo).
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows)),
        expect(dead_code, reason = "no `SignalBuf` exists on this system")
    )]
    SignalWait {
        #[cfg_attr(
            target_os = "linux",
            expect(dead_code, reason = "the signalfd's own set holds them")
        )]
        signals: crate::op::SignalSet,
        #[cfg(target_os = "linux")]
        target: Target<'a>,
        out: RawBuf,
    },
    /// A lookup of `host`, writing to `out`, room the engine owns (in the
    /// operation's [`AddrBuf`](crate::path::AddrBuf)) until the terminal
    /// event. The Unix pool and IOCP run it.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows)),
        expect(dead_code, reason = "only the Unix pool and IOCP resolve names")
    )]
    ResolveDns {
        host: RawPath,
        port: u16,
        family: Option<crate::op::IpFamily>,
        out: crate::path::RawAddrs,
    },
    /// Create a pipe writing `(read, write)` into `out`.
    Pipe {
        setup: crate::process::PipeSetup,
        out: RawPipeOut,
    },
    /// Wait for a child process to exit (observing or reaping).
    Spawn {
        #[cfg_attr(target_os = "redox", expect(dead_code, reason = "no spawn route"))]
        command: crate::spawn::RawCommand,
    },
    WaitChild {
        #[cfg_attr(
            not(any(kqueue, event_ports)),
            expect(dead_code, reason = "only kqueue and event ports wait by PID")
        )]
        pid: u32,
        #[cfg(target_os = "linux")]
        pidfd: std::os::fd::BorrowedFd<'a>,
        #[cfg(windows)]
        handle: std::os::windows::io::BorrowedHandle<'a>,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports)),
            expect(
                dead_code,
                reason = "Windows handles WaitMode in the engine; other targets lack a wait route"
            )
        )]
        mode: crate::process::WaitMode,
    },
    /// Wait on a heap-pinned futex word while it equals `expected`.
    FutexWait {
        word: &'a crate::process::FutexWord,
        expected: u32,
    },
    /// Wake up to `max_waiters` waiters sleeping on `word`.
    FutexWake {
        word: &'a crate::process::FutexWord,
        max_waiters: u32,
    },
}

impl<'a> Request<'a> {
    /// What a readiness driver waits to do for it, if anything. A
    /// `Connect` is started by the driver; the attempt collects its result.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(dead_code, reason = "no readiness driver on this target")
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request kind: exhaustive match (AGENTS.md §3)"
    )]
    pub(crate) const fn readiness(&self) -> Option<(Target<'a>, Attempt)> {
        let (target, attempt) = match *self {
            Self::Read { target, buf, offset } => {
                (target, Attempt::Transfer(Transfer::Read { offset }, buf))
            }
            Self::Write { target, buf, offset } => {
                (target, Attempt::Transfer(Transfer::Write { offset }, buf))
            }
            Self::Readv { target, bufs, offset } => {
                (target, Attempt::Vectored { direction: Direction::Read, bufs, offset })
            }
            Self::Writev { target, bufs, offset } => {
                (target, Attempt::Vectored { direction: Direction::Write, bufs, offset })
            }
            Self::Recv { target, buf } => (target, Attempt::Transfer(Transfer::Recv, buf)),
            Self::Send { target, buf } => (target, Attempt::Transfer(Transfer::Send, buf)),
            #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
            Self::SendMsg { target, message } => (target, Attempt::SendMsg(message)),
            #[cfg(not(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports)))]
            Self::SendMsg { .. } => return None,
            #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
            Self::RecvMsg { target, message } => (target, Attempt::RecvMsg(message)),
            #[cfg(not(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports)))]
            Self::RecvMsg { .. } => return None,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsSend { target, buf, content_type } => {
                (target, Attempt::TlsSend { buf, content_type })
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsRecv { target, buf } => (target, Attempt::TlsRecv { buf }),
            #[cfg(feature = "crypto")]
            Self::Crypto(_) => return None,
            #[cfg(feature = "compression")]
            Self::Compression(_) => return None,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => return None,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform(_) => return None,
            #[cfg(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            ))]
            Self::SendHandles { target, rights } => (target, Attempt::SendHandles(rights)),
            #[cfg(all(
                unix,
                not(any(
                    target_os = "linux",
                    all(kqueue, not(target_vendor = "apple")),
                    darwin_msg_nosignal,
                    event_ports
                ))
            ))]
            Self::SendHandles { .. } => return None,
            #[cfg(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal,
                event_ports
            ))]
            Self::RecvHandles { target, buf } => (target, Attempt::RecvHandles(buf)),
            #[cfg(all(
                unix,
                not(any(
                    target_os = "linux",
                    all(kqueue, not(target_vendor = "apple")),
                    darwin_msg_nosignal,
                    event_ports
                ))
            ))]
            Self::RecvHandles { .. } => return None,
            #[cfg(windows)]
            Self::SendHandles { .. } | Self::RecvHandles { .. } => return None,
            Self::Accept { target } => (target, Attempt::Accept),
            Self::PollReady { target, interest } => (target, Attempt::PollReady(interest)),
            #[cfg(target_os = "linux")]
            Self::FenceWait { target } => (target, Attempt::FenceWait),
            #[cfg(not(target_os = "linux"))]
            Self::FenceWait { .. } => return None,
            // A read like any other, of the signalfd.
            #[cfg(target_os = "linux")]
            Self::SignalWait { target, out, .. } => {
                (target, Attempt::Transfer(Transfer::Read { offset: None }, out))
            }
            // The kqueue and IOCP drivers wait for signals themselves.
            #[cfg(not(target_os = "linux"))]
            Self::SignalWait { .. } => return None,
            Self::Connect { target, .. } => (target, Attempt::Connect),
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl { .. } => return None,
            Self::Socket { .. }
            | Self::ReadDirect { .. }
            | Self::WriteDirect { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Bind { .. }
            | Self::Listen { .. }
            | Self::SetOption { .. }
            | Self::Shutdown { .. }
            | Self::PipeConnect { .. }
            | Self::PipeDisconnect { .. }
            | Self::LockFile { .. }
            | Self::SerialDrain { .. }
            | Self::SerialWait { .. }
            | Self::UnlockFile { .. }
            | Self::SerialControl { .. }
            | Self::I2cControl { .. }
            | Self::WatchVnode { .. }
            | Self::OpenAt { .. }
            | Self::Close { .. }
            | Self::Statx { .. }
            | Self::MkdirAt { .. }
            | Self::Truncate { .. }
            | Self::SymlinkAt { .. }
            | Self::LinkAt { .. }
            | Self::FileAdvise { .. }
            | Self::SyncFileRange { .. }
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::UnlinkAt { .. }
            | Self::RenameAt { .. }
            | Self::SendZeroCopy { .. }
            | Self::SendMsgZeroCopy { .. }
            | Self::FsSync { .. }
            | Self::RawFcntl { .. }
            | Self::RawIoctl { .. }
            | Self::RawUringCmd { .. }
            | Self::Fallocate { .. }
            | Self::Splice { .. }
            | Self::Tee { .. }
            | Self::CopyFileRange { .. }
            | Self::MemCopy { .. }
            | Self::MemAdvise { .. }
            | Self::Vm { .. }
            | Self::MemMap { .. }
            | Self::Timeout { .. }
            | Self::LinkTimeout { .. }
            | Self::AcceptMultishot { .. }
            | Self::RecvMultishot { .. }
            | Self::ReadMultishot { .. }
            | Self::ResolveDns { .. }
            | Self::Pipe { .. }
            | Self::WaitChild { .. }
            | Self::Spawn { .. }
            | Self::FutexWait { .. }
            | Self::FutexWake { .. } => return None,
        };
        Some((target, attempt))
    }

    /// The kind the operation is routed as: for a `Transfer`, the one it
    /// lowered to.
    pub(crate) const fn kind(&self) -> SyscallOpKind {
        match self {
            Self::Read { .. } => SyscallOpKind::Read,
            Self::Write { .. } => SyscallOpKind::Write,
            Self::ReadDirect { .. } => SyscallOpKind::ReadDirect,
            Self::WriteDirect { .. } => SyscallOpKind::WriteDirect,
            Self::Readv { .. } => SyscallOpKind::Readv,
            Self::Writev { .. } => SyscallOpKind::Writev,
            Self::ReadvDirect { .. } => SyscallOpKind::ReadvDirect,
            Self::WritevDirect { .. } => SyscallOpKind::WritevDirect,
            Self::Recv { .. } => SyscallOpKind::Recv,
            Self::RecvMsg { .. } => SyscallOpKind::RecvMsg,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsSend { .. } => SyscallOpKind::SendMsg,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::TlsRecv { .. } => SyscallOpKind::RecvMsg,
            #[cfg(feature = "crypto")]
            Self::Crypto(crypto) => crypto.kind(),
            #[cfg(feature = "compression")]
            Self::Compression(comp) => comp.kind(),
            #[cfg(feature = "checksum")]
            Self::Checksum(csum) => csum.kind(),
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform(tr) => tr.kind(),
            Self::Send { .. } => SyscallOpKind::Send,
            Self::SendMsg { .. } => SyscallOpKind::SendMsg,
            Self::SendZeroCopy { .. } => SyscallOpKind::SendZeroCopy,
            Self::SendMsgZeroCopy { .. } => SyscallOpKind::SendMsgZeroCopy,
            #[cfg(any(unix, windows))]
            Self::SendHandles { .. } => SyscallOpKind::SendHandles,
            #[cfg(any(unix, windows))]
            Self::RecvHandles { .. } => SyscallOpKind::RecvHandles,
            Self::Socket { .. } => SyscallOpKind::Socket,
            Self::Accept { .. } => SyscallOpKind::Accept,
            Self::AcceptMultishot { .. } => SyscallOpKind::AcceptMultishot,
            Self::RecvMultishot { .. } => SyscallOpKind::RecvMultishot,
            Self::ReadMultishot { .. } => SyscallOpKind::ReadMultishot,
            Self::Connect { .. } => SyscallOpKind::Connect,
            Self::Bind { .. } => SyscallOpKind::Bind,
            Self::Listen { .. } => SyscallOpKind::Listen,
            Self::SetOption { .. } => SyscallOpKind::SetOption,
            Self::Shutdown { .. } => SyscallOpKind::Shutdown,
            Self::PipeConnect { .. } => SyscallOpKind::PipeConnect,
            Self::PipeDisconnect { .. } => SyscallOpKind::PipeDisconnect,
            Self::LockFile { .. } => SyscallOpKind::LockFile,
            Self::UnlockFile { .. } => SyscallOpKind::UnlockFile,
            Self::SerialControl { .. } => SyscallOpKind::SerialControl,
            Self::I2cControl { .. } => SyscallOpKind::I2cControl,
            Self::WatchVnode { .. } => SyscallOpKind::WatchVnode,
            Self::PollReady { .. } => SyscallOpKind::PollReady,
            Self::FenceWait { .. } => SyscallOpKind::FenceWait,
            Self::SerialDrain { .. } => SyscallOpKind::SerialDrain,
            Self::SerialWait { .. } => SyscallOpKind::SerialWait,
            Self::OpenAt { .. } => SyscallOpKind::OpenAt,
            Self::Close { .. } => SyscallOpKind::Close,
            Self::Statx { .. } => SyscallOpKind::Statx,
            Self::MkdirAt { .. } => SyscallOpKind::MkdirAt,
            Self::Truncate { .. } => SyscallOpKind::Truncate,
            Self::SymlinkAt { .. } => SyscallOpKind::SymlinkAt,
            Self::LinkAt { .. } => SyscallOpKind::LinkAt,
            Self::FileAdvise { .. } => SyscallOpKind::FileAdvise,
            Self::SyncFileRange { .. } => SyscallOpKind::SyncFileRange,
            Self::GetXattr { .. } => SyscallOpKind::GetXattr,
            Self::SetXattr { .. } => SyscallOpKind::SetXattr,
            Self::FGetXattr { .. } => SyscallOpKind::FGetXattr,
            Self::FSetXattr { .. } => SyscallOpKind::FSetXattr,
            Self::UnlinkAt { .. } => SyscallOpKind::UnlinkAt,
            Self::RenameAt { .. } => SyscallOpKind::RenameAt,
            Self::FsSync { .. } => SyscallOpKind::FsSync,
            Self::RawFcntl { .. } => SyscallOpKind::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl { .. } => SyscallOpKind::RawIoctl,
            Self::RawIoctl { .. } => SyscallOpKind::RawIoctl,
            Self::RawUringCmd { .. } => SyscallOpKind::RawUringCmd,
            Self::Fallocate { .. } => SyscallOpKind::Fallocate,
            Self::Splice { .. } => SyscallOpKind::Splice,
            Self::Tee { .. } => SyscallOpKind::Tee,
            Self::CopyFileRange { .. } => SyscallOpKind::CopyFileRange,
            Self::MemCopy { .. } => SyscallOpKind::MemCopy,
            Self::MemAdvise { .. } => SyscallOpKind::MemAdvise,
            Self::Vm { change: crate::vm::Change::Commit, .. } => SyscallOpKind::VmCommit,
            Self::Vm { change: crate::vm::Change::Decommit, .. } => SyscallOpKind::VmDecommit,
            Self::Vm { change: crate::vm::Change::Map, .. } | Self::MemMap { .. } => {
                SyscallOpKind::MemMap
            }
            Self::Vm { change: crate::vm::Change::Unmap, .. } => SyscallOpKind::MemUnmap,
            Self::Timeout { .. } => SyscallOpKind::Timeout,
            Self::LinkTimeout { .. } => SyscallOpKind::LinkTimeout,
            Self::SignalWait { .. } => SyscallOpKind::SignalWait,
            Self::ResolveDns { .. } => SyscallOpKind::ResolveDns,
            Self::Pipe { .. } => SyscallOpKind::Pipe,
            Self::WaitChild { .. } => SyscallOpKind::WaitChild,
            Self::Spawn { .. } => SyscallOpKind::Spawn,
            Self::FutexWait { .. } => SyscallOpKind::FutexWait,
            Self::FutexWake { .. } => SyscallOpKind::FutexWake,
        }
    }
}

/// A driver's answer to [`Driver::start`].
#[derive(Debug)]
pub(crate) enum Start {
    /// The operation is in flight; exactly one [`Event`] will follow.
    Accepted,
    /// Not for this driver (wrong kind of descriptor, unsupported opcode).
    /// Nothing happened; the next backend may be tried.
    Declined,
    /// This driver should run it but cannot right now. Nothing happened.
    Rejected(Error),
}

/// What an operation did before a cancel or a failure ended it, as far as
/// the driver can tell. The engine turns it into a
/// [`CancelEffect`](crate::op::CancelEffect) or
/// [`FailureEffect`](crate::op::FailureEffect).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Moved {
    /// Nothing, as far as the operating system's contract says: a failed
    /// `read` or `write` moved no byte, and a cancel reported by the kernel
    /// came before any transfer. The operation kind may still make the
    /// failure or cancel uncertain (a failed `fsync`, a cancelled or
    /// failed `connect`).
    Nothing,
    /// This many bytes moved before the end (an aborted overlapped
    /// transfer).
    #[cfg_attr(
        not(any(windows, test)),
        expect(dead_code, reason = "only completion ports report bytes with an error")
    )]
    Bytes(NonZeroU32),
    /// Unknown, for example after the work panicked.
    Unknown,
}

/// The result (terminal or intermediate multishot) of one operation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Event {
    pub(crate) cookie: CompletionCookie,
    pub(crate) result: Result<u32, Error>,
    /// Meaningful only when `result` is an error.
    pub(crate) moved: Moved,
    /// Whether this event belongs to a live multishot stream that stays armed.
    pub(crate) more: bool,
    /// Selected buffer identifier from `IORING_CQE_F_BUFFER`, when present.
    pub(crate) buf_id: Option<u16>,
    /// Metadata present only for a successful message receive.
    pub(crate) message: Option<crate::net::ReceivedMessage>,
    /// Decoded TLS 1.3 content type for kTLS RX and software TLS record open.
    #[cfg_attr(
        not(feature = "crypto"),
        expect(dead_code, reason = "read by the crypto feature's TLS record route")
    )]
    pub(crate) tls_record_type: Option<crate::net::TlsContentType>,
    /// Computed digest for a completed `Hash` operation.
    #[cfg(feature = "crypto")]
    pub(crate) digest: Option<crate::crypto::Digest>,
    /// Computed checksum for a completed `Checksum` operation.
    #[cfg(feature = "checksum")]
    pub(crate) checksum: Option<crate::checksum::Checksum>,
}

impl Event {
    /// A result whose error, if any, moved nothing.
    pub(crate) const fn new(cookie: CompletionCookie, result: Result<u32, Error>) -> Self {
        Self {
            cookie,
            result,
            moved: Moved::Nothing,
            more: false,
            buf_id: None,
            message: None,
            tls_record_type: None,
            #[cfg(feature = "crypto")]
            digest: None,
            #[cfg(feature = "checksum")]
            checksum: None,
        }
    }

    pub(crate) const fn canceled(cookie: CompletionCookie) -> Self {
        Self::new(cookie, Err(Error::new(ErrorKind::Canceled)))
    }

    /// A multishot stream completion (`more` indicates whether `F_MORE` kept
    /// the operation armed).
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only io_uring emits native stream events")
    )]
    pub(crate) const fn stream(
        cookie: CompletionCookie,
        result: Result<u32, Error>,
        more: bool,
        buf_id: Option<u16>,
    ) -> Self {
        Self {
            cookie,
            result,
            moved: Moved::Nothing,
            more,
            buf_id,
            message: None,
            tls_record_type: None,
            #[cfg(feature = "crypto")]
            digest: None,
            #[cfg(feature = "checksum")]
            checksum: None,
        }
    }

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::missing_const_for_fn, reason = "reading a fence's kind is not const")
    )]
    pub(crate) fn readiness(cookie: CompletionCookie, result: Result<Ready, Error>) -> Self {
        match result {
            #[cfg(target_os = "linux")]
            Ok(ready) if matches!(cookie.kind(), Some(SyscallOpKind::FenceWait)) => {
                Self::new(cookie, fence_result(ready.bytes))
            }
            Ok(ready) => Self {
                message: ready.message,
                tls_record_type: ready.tls_record_type,
                ..Self::new(cookie, Ok(ready.bytes))
            },
            Err(error) => Self::new(cookie, Err(error)),
        }
    }
}

/// The result of a fence whose work ended with the errno `code`, or zero if
/// it succeeded. A driver may use `ECANCELED` for work a reset dropped, which
/// must not read as a cancelled operation: the graph would then not count it
/// as a failure.
#[cfg(target_os = "linux")]
const fn fence_result(code: u32) -> Result<u32, Error> {
    if code == 0 {
        return Ok(0);
    }
    Err(Error::with_os_code(ErrorKind::FenceFailed, code.cast_signed()))
}

/// A successful readiness attempt.
#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
pub(crate) struct Ready {
    pub(crate) bytes: u32,
    pub(crate) message: Option<crate::net::ReceivedMessage>,
    #[cfg_attr(target_os = "redox", expect(dead_code, reason = "Redox has no kernel TLS"))]
    pub(crate) tls_record_type: Option<crate::net::TlsContentType>,
}

#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
impl From<u32> for Ready {
    fn from(bytes: u32) -> Self {
        Self { bytes, message: None, tls_record_type: None }
    }
}

/// Whether [`Driver::poll`] may block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// Return at once.
    No,
    /// Block until an event arrives or the notifier is triggered.
    Yes,
}

/// What every driver implements.
pub(crate) trait Driver {
    /// The backend this driver implements.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
        expect(dead_code, reason = "no driver is built for this target")
    )]
    fn backend(&self) -> Backend;

    /// Whether this driver can run `kind` at all in this process.
    fn supports(&self, kind: SyscallOpKind) -> bool;

    /// Tries to start `request`. On [`Start::Accepted`] the driver reports
    /// exactly one [`Event`] for `cookie` later; otherwise nothing happened.
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start;

    /// Asks the driver to stop the operation. Its terminal [`Event`] still
    /// follows, carrying either `Canceled` or the real result.
    fn cancel(&mut self, cookie: CompletionCookie);

    /// Moves terminal events into `out`.
    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error>;

    /// Moves the terminal events known without a system call into `out`.
    /// Before a wait, which asks the kernel anyway, that is enough.
    fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        self.poll(out, Wait::No)
    }
}

/// Wakes a primary driver from another thread.
#[derive(Debug)]
pub(crate) enum Notifier {
    /// No primary driver; the engine waits on the pool's channel instead.
    None,
    /// A non-blocking eventfd, watched by io_uring or epoll.
    #[cfg(target_os = "linux")]
    EventFd(OwnedDescriptor),
    /// The kqueue itself, with an `EVFILT_USER` registration.
    #[cfg(kqueue)]
    Kqueue(OwnedDescriptor),
    /// The event port itself, woken with `port_send`.
    #[cfg(event_ports)]
    EventPort(OwnedDescriptor),
    #[cfg(target_os = "redox")]
    Redox(redox_event::Wake),
    /// The completion port itself.
    #[cfg(windows)]
    Port(std::os::windows::io::OwnedHandle),
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
    expect(
        clippy::missing_const_for_fn,
        clippy::unnecessary_wraps,
        reason = "keeps the driver signatures where no primary is built"
    )
)]
impl Notifier {
    /// A second handle to the same notifier, owned, so it can outlive the
    /// engine's scope (a [`Remote`](crate::engine::Remote) inside a
    /// `'static` waker). Notifying through it after the scope ended reaches
    /// a kernel object nobody waits on, which is harmless.
    ///
    /// # Errors
    ///
    /// If the descriptor cannot be duplicated.
    pub(crate) fn try_clone(&self) -> Result<Self, Error> {
        Ok(match self {
            Self::None => Self::None,
            #[cfg(target_os = "linux")]
            Self::EventFd(fd) => Self::EventFd(fd.try_clone()?),
            #[cfg(kqueue)]
            Self::Kqueue(kq) => Self::Kqueue(kq.try_clone()?),
            #[cfg(event_ports)]
            Self::EventPort(port) => Self::EventPort(port.try_clone()?),
            #[cfg(target_os = "redox")]
            Self::Redox(wake) => Self::Redox(wake.try_clone()?),
            #[cfg(windows)]
            Self::Port(port) => Self::Port(port.try_clone()?),
        })
    }

    /// Wakes the primary driver. Errors are ignored: a lost wakeup can only
    /// come from a broken notifier, and the waiter's own syscall will then
    /// fail too.
    pub(crate) fn notify(&self) {
        match self {
            Self::None => {}
            #[cfg(target_os = "linux")]
            Self::EventFd(fd) => {
                rustix::io::write(fd, &1_u64.to_ne_bytes()).ok();
            }
            #[cfg(kqueue)]
            Self::Kqueue(kq) => kqueue::notify(kq),
            #[cfg(event_ports)]
            Self::EventPort(port) => event_ports::notify(port),
            #[cfg(target_os = "redox")]
            Self::Redox(wake) => wake.notify(),
            #[cfg(windows)]
            Self::Port(port) => iocp::notify(port),
        }
    }
}

/// The driver that owns the engine's wait.
#[derive(Debug)]
#[cfg_attr(
    any(target_os = "linux", windows),
    expect(
        clippy::large_enum_variant,
        reason = "one per engine, never stored in bulk; boxing would add an indirection to every poll"
    )
)]
pub(crate) enum Primary<'env> {
    /// Only the blocking pool is active.
    None,
    #[cfg(target_os = "linux")]
    Uring(uring::Driver<'env>),
    #[cfg(target_os = "linux")]
    Epoll(epoll::Driver<'env>),
    #[cfg(kqueue)]
    Kqueue(kqueue::Driver<'env>),
    #[cfg(event_ports)]
    EventPorts(event_ports::Driver<'env>),
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    Poll(poll::Driver<'env>),
    #[cfg(target_os = "redox")]
    Redox(redox_event::Driver<'env>),
    #[cfg(windows)]
    Iocp(iocp::Driver<'env>),
    #[doc(hidden)]
    _Phantom(core::marker::PhantomData<&'env ()>, core::convert::Infallible),
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
    expect(
        clippy::missing_const_for_fn,
        clippy::unnecessary_wraps,
        reason = "keeps the driver signatures where no primary is built"
    )
)]
impl Primary<'_> {
    pub(crate) fn wait_source(
        &self,
        wake: &crossbeam_channel::Receiver<()>,
    ) -> Result<crate::task::readiness::WaitSource, Error> {
        use crate::task::readiness::WaitSource;
        Ok(match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => WaitSource::Fd(driver.readiness_fd()?),
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => WaitSource::Fd(driver.readiness_fd()?),
            #[cfg(kqueue)]
            Self::Kqueue(driver) => WaitSource::Fd(driver.readiness_fd()?),
            #[cfg(event_ports)]
            Self::EventPorts(driver) => WaitSource::Fd(driver.readiness_fd()?),
            // `poll` has no descriptor that stands for all it waits on.
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Self::Poll(_) => return Err(Error::new(ErrorKind::Unsupported)),
            #[cfg(target_os = "redox")]
            Self::Redox(driver) => WaitSource::Fd(driver.readiness_fd()?),
            #[cfg(windows)]
            Self::Iocp(driver) => WaitSource::Port(driver.readiness_port()?),
            _ => WaitSource::Pool(wake.clone()),
        })
    }

    pub(crate) fn readiness_timeout(&mut self) -> Option<Duration> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.readiness_timeout(),
            #[cfg(kqueue)]
            Self::Kqueue(driver) => driver.readiness_timeout(),
            #[cfg(event_ports)]
            Self::EventPorts(driver) => driver.readiness_timeout(),
            #[cfg(target_os = "redox")]
            Self::Redox(driver) => driver.readiness_timeout(),
            #[cfg(windows)]
            Self::Iocp(driver) => driver.readiness_timeout(),
            _ => None,
        }
    }

    #[cfg(windows)]
    pub(crate) fn receive_packet(&mut self, packet: &iocp::PortPacket, out: &mut VecDeque<Event>) {
        if let Self::Iocp(driver) = self {
            driver.receive_packet(packet, out);
        }
    }

    #[cfg(windows)]
    pub(crate) const fn wait_alertably(&mut self) {
        if let Self::Iocp(driver) = self {
            driver.wait_alertably();
        }
    }

    #[cfg(windows)]
    pub(crate) const fn take_secondary_wakes(&mut self) -> crate::backend::BackendMask {
        if let Self::Iocp(driver) = self {
            driver.take_secondary_wakes()
        } else {
            crate::backend::BackendMask::empty()
        }
    }

    /// Whether the POSIX AIO driver may have events. A kqueue primary
    /// watches its queue and knows; others do not.
    #[cfg(posix_aio)]
    pub(crate) const fn take_aio_ready(&mut self) -> bool {
        if let Self::Kqueue(driver) = self { driver.take_aio_ready() } else { true }
    }
}

/// Takes what made the platform's notifier readable, so that it polls idle
/// until the next trigger.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
fn drain_notifier(notifier: std::os::fd::BorrowedFd<'_>) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        // The non-blocking eventfd: one read takes every trigger.
        match rustix::io::read(notifier, &mut [0_u8; 8]) {
            Ok(_) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(()),
            Err(errno) => Err(errno.into()),
        }
    }
    #[cfg(kqueue)]
    return kqueue::drain(notifier);
    #[cfg(event_ports)]
    return event_ports::drain(notifier);
}

/// Calls `$body` with the driver inside a [`Primary`], or evaluates `$none`.
macro_rules! with_primary {
    ($primary:expr, $driver:ident => $body:expr, None => $none:expr) => {
        match $primary {
            Primary::None => $none,
            #[cfg(target_os = "linux")]
            Primary::Uring($driver) => $body,
            #[cfg(target_os = "linux")]
            Primary::Epoll($driver) => $body,
            #[cfg(kqueue)]
            Primary::Kqueue($driver) => $body,
            #[cfg(event_ports)]
            Primary::EventPorts($driver) => $body,
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Primary::Poll($driver) => $body,
            #[cfg(target_os = "redox")]
            Primary::Redox($driver) => $body,
            #[cfg(windows)]
            Primary::Iocp($driver) => $body,
            Primary::_Phantom(_, never) => match *never {},
        }
    };
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
    expect(
        clippy::missing_const_for_fn,
        clippy::unnecessary_wraps,
        reason = "keeps the driver signatures where no primary is built"
    )
)]
impl<'env> Primary<'env> {
    /// Creates the platform's notifier for the allowed primaries.
    ///
    /// # Errors
    ///
    /// If the operating system refuses to create it.
    pub(crate) fn notifier(allowed: crate::backend::BackendMask) -> Result<Notifier, Error> {
        use crate::backend::BackendMask;

        if (allowed & BackendMask::IMPLEMENTED & BackendMask::PRIMARY).is_empty() {
            return Ok(Notifier::None);
        }
        #[cfg(target_os = "linux")]
        return {
            use rustix::event::{EventfdFlags, eventfd};
            let fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
            Ok(Notifier::EventFd(fd))
        };
        #[cfg(kqueue)]
        return kqueue::notifier().map(Notifier::Kqueue);
        #[cfg(event_ports)]
        return event_ports::notifier().map(Notifier::EventPort);
        #[cfg(target_os = "redox")]
        return redox_event::Wake::new().map(Notifier::Redox);
        #[cfg(windows)]
        return iocp::notifier().map(Notifier::Port);
        #[cfg(not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")))]
        Ok(Notifier::None)
    }

    /// Opens the first allowed primary driver that works in this process.
    ///
    /// A driver that fails its probe (io_uring disabled by sysctl or
    /// seccomp, say) is skipped; [`Primary::None`] results if none works.
    /// Drivers keep per-operation state for `capacity` slots, the most the
    /// engine can use.
    #[cfg_attr(
        not(any(kqueue, event_ports, windows, target_os = "redox")),
        expect(
            clippy::unnecessary_wraps,
            reason = "only the kqueue, event-port and IOCP drivers allocate here"
        )
    )]
    pub(crate) fn open(
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(unused_variables, reason = "every driver but the pool reads it")
        )]
        config: &crate::engine::Config,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
            expect(unused_variables, reason = "only the native drivers size per-slot state")
        )]
        capacity: usize,
        notifier: &'env Notifier,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows)),
            expect(unused_variables, reason = "only IOCP and the readiness drivers serve it")
        )]
        pcb: &'env ProcessControlBlock,
    ) -> Result<Self, Error> {
        Ok(match notifier {
            Notifier::None => Self::None,
            #[cfg(target_os = "linux")]
            Notifier::EventFd(eventfd) => {
                use std::os::fd::AsFd as _;
                Self::open_linux(config, capacity, eventfd.as_fd(), pcb.modes())
            }
            // A kernel AIO secondary alone also creates the kqueue.
            #[cfg(kqueue)]
            Notifier::Kqueue(kq)
                if !config.backends.intersects(
                    crate::backend::BackendMask::DARWIN_KQUEUE
                        | crate::backend::BackendMask::BSD_KQUEUE,
                ) =>
            {
                use std::os::fd::AsFd as _;
                Self::open_poll(config, capacity, kq.as_fd(), pcb)?
            }
            #[cfg(kqueue)]
            Notifier::Kqueue(kq) => {
                use std::os::fd::AsFd as _;
                Self::Kqueue(kqueue::Driver::new(
                    kq.as_fd(),
                    capacity,
                    config.registered_files,
                    config.quirks,
                    pcb.modes(),
                )?)
            }
            #[cfg(event_ports)]
            Notifier::EventPort(port)
                if !config.backends.contains(crate::backend::BackendMask::SOLARIS_EVENT_PORTS) =>
            {
                use std::os::fd::AsFd as _;
                Self::open_poll(config, capacity, port.as_fd(), pcb)?
            }
            #[cfg(event_ports)]
            Notifier::EventPort(port) => {
                use std::os::fd::AsFd as _;
                Self::EventPorts(event_ports::Driver::new(
                    port.as_fd(),
                    capacity,
                    config.registered_files,
                    pcb.modes(),
                    config.quirks,
                )?)
            }
            #[cfg(target_os = "redox")]
            Notifier::Redox(wake) => match redox_event::Driver::new(wake, capacity) {
                Ok(driver) => Self::Redox(driver),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound | ErrorKind::Unsupported | ErrorKind::PermissionDenied
                    ) =>
                {
                    Self::None
                }
                Err(error) => return Err(error),
            },
            // An IoRing or RIO secondary alone also creates the port; both
            // need the IOCP primary.
            #[cfg(windows)]
            Notifier::Port(_)
                if !config.backends.contains(crate::backend::BackendMask::WIN_IOCP) =>
            {
                Self::None
            }
            #[cfg(windows)]
            Notifier::Port(port) => {
                use std::os::windows::io::AsHandle as _;
                Self::Iocp(iocp::Driver::new(
                    port.as_handle(),
                    capacity,
                    config.quirks,
                    pcb.console(),
                    pcb.winsock(),
                )?)
            }
        })
    }

    /// io_uring if allowed and working, else epoll if allowed and working.
    #[cfg(target_os = "linux")]
    fn open_linux(
        config: &crate::engine::Config,
        capacity: usize,
        eventfd: std::os::fd::BorrowedFd<'env>,
        modes: &'env modes::Lock,
    ) -> Self {
        use crate::backend::BackendMask;
        if config.backends.contains(BackendMask::LINUX_IO_URING)
            && let Ok(driver) = uring::Driver::new(
                config.ring_entries.min(crate::engine::MAX_RING_ENTRIES),
                config.registered_files,
                config.registered_buffers,
                config.stream_buffers,
                config.stream_buffer_size,
                eventfd,
            )
        {
            return Self::Uring(driver);
        }
        if config.backends.contains(BackendMask::LINUX_EPOLL)
            && let Ok(driver) =
                epoll::Driver::new(eventfd, capacity, config.registered_files, modes)
        {
            return Self::Epoll(driver);
        }
        if config.backends.contains(BackendMask::POSIX_POLL)
            && let Ok(driver) = poll::Driver::new(eventfd, capacity, config.registered_files, modes)
        {
            return Self::Poll(driver);
        }
        Self::None
    }

    /// Opens `poll`, or `/dev/poll` on illumos and Solaris, where the system's
    /// own primary is not allowed.
    #[cfg(any(kqueue, event_ports))]
    fn open_poll(
        config: &crate::engine::Config,
        capacity: usize,
        notifier: std::os::fd::BorrowedFd<'env>,
        pcb: &'env ProcessControlBlock,
    ) -> Result<Self, Error> {
        #[cfg(event_ports)]
        if config.backends.contains(crate::backend::BackendMask::SOLARIS_DEVPOLL)
            && let Ok(driver) =
                poll::Driver::with_devpoll(notifier, capacity, config.registered_files, pcb.modes())
        {
            return Ok(Self::Poll(driver));
        }
        if !config.backends.contains(crate::backend::BackendMask::POSIX_POLL) {
            return Ok(Self::None);
        }
        poll::Driver::new(notifier, capacity, config.registered_files, pcb.modes()).map(Self::Poll)
    }

    /// Registers epoll's readiness fd with io_uring before the first ring
    /// entry. Its eventfd and timerfd participate in the same readiness poll.
    #[cfg(target_os = "linux")]
    pub(crate) fn configure_linux_wake(
        &mut self,
        config: &crate::engine::Config,
        capacity: usize,
        pcb: &'env ProcessControlBlock,
    ) -> Option<epoll::Driver<'env>> {
        let Self::Uring(ring) = self else {
            return None;
        };
        let epoll = (|| {
            if !config.backends.contains(crate::backend::BackendMask::LINUX_EPOLL) {
                return None;
            }
            let capacity = capacity.min(crate::num::usize_from(ring.capacity()));
            let driver =
                epoll::Driver::new_secondary(ring.eventfd(), capacity, pcb.modes()).ok()?;
            ring.watch_epoll(driver.readiness_fd().ok()?);
            Some(driver)
        })();
        ring.arm_wake();
        epoll
    }

    /// Operations whose result has arrived but whose memory the kernel
    /// still reads (zero-copy sends waiting for their notification).
    pub(crate) const fn unreleased(&self) -> u32 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.unreleased(),
            _ => 0,
        }
    }

    /// Waits like `poll(.., Wait::Yes)`, but at most `timeout` where the
    /// driver can bound the wait (io_uring); elsewhere `unreleased` is zero
    /// and the engine does not ask.
    pub(crate) fn poll_for(
        &mut self,
        out: &mut VecDeque<Event>,
        #[cfg_attr(
            not(target_os = "linux"),
            expect(unused_variables, reason = "only io_uring bounds a wait")
        )]
        timeout: Duration,
    ) -> Result<(), Error> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.poll_for(out, timeout),
            _ => self.poll(out, Wait::Yes),
        }
    }

    /// Most operations this driver can have in flight at once, if bounded.
    pub(crate) const fn capacity(&self) -> Option<u32> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => Some(driver.capacity()),
            _ => None,
        }
    }

    pub(crate) fn backend(&self) -> Option<Backend> {
        with_primary!(self, driver => Some(driver.backend()), None => None)
    }

    /// Buffer group ID of the registered `io_uring` provided buffer ring, if active.
    pub(crate) const fn pbuf_bgid(&self) -> Option<u16> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.pbuf_bgid(),
            _ => None,
        }
    }

    /// Completion-queue entry count of the primary driver, if bounded (`io_uring`).
    pub(crate) const fn cq_entries(&self) -> Option<u32> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => Some(driver.cq_entries()),
            Self::_Phantom(_, p) => match *p {},
            _ => None,
        }
    }

    /// The `io_uring` provided buffer ring, when configured and supported.
    #[cfg(target_os = "linux")]
    pub(crate) const fn pbuf_ring(&self) -> Option<&pbuf::KernelPbufRing> {
        match self {
            Self::Uring(driver) => driver.pbuf_ring(),
            Self::Epoll(_) | Self::Poll(_) | Self::None => None,
            Self::_Phantom(_, p) => match *p {},
        }
    }

    pub(crate) fn supports(
        &self,
        #[cfg_attr(
            not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
            expect(unused_variables, reason = "no primary is built for this target")
        )]
        kind: SyscallOpKind,
    ) -> bool {
        with_primary!(self, driver => driver.supports(kind), None => false)
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
        expect(unused_variables, reason = "no primary is built for this target")
    )]
    pub(crate) fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        with_primary!(self, driver => driver.start(cookie, request), None => Start::Declined)
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
        expect(unused_variables, reason = "no primary is built for this target")
    )]
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) {
        with_primary!(self, driver => driver.cancel(cookie), None => ());
    }

    /// Starts `request` but may leave it for the next kernel entry. Only
    /// io_uring batches; other drivers start it at once.
    pub(crate) fn stage(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.stage(cookie, request),
            other => other.start(cookie, request),
        }
    }

    /// Hands everything staged to the kernel.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            reason = "only io_uring stages"
        )
    )]
    pub(crate) fn flush(&self) -> Result<(), Error> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.flush(),
            _ => Ok(()),
        }
    }

    /// Whether this primary can link operations in the kernel.
    pub(crate) const fn links(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(_) => true,
            _ => false,
        }
    }

    /// Largest linked sequence this primary accepts at once (`0` if unlinked).
    pub(crate) const fn max_chain_len(&self) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.max_chain_len(),
            _ => 0,
        }
    }

    /// Whether a link timeout right after `request` can end it at the
    /// deadline. Only io_uring links operations.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(unused_variables, reason = "only io_uring reads the request")
    )]
    pub(crate) const fn bounds(&self, request: &Request<'_>) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(_) => uring::bounds(request),
            _ => false,
        }
    }

    /// Starts `chain` as one linked sequence, all or nothing. Only
    /// io_uring links operations in the kernel; every other driver
    /// declines.
    pub(crate) fn start_chain<'r>(
        &mut self,
        chain: impl ExactSizeIterator<Item = (CompletionCookie, &'r Request<'r>)> + Clone,
    ) -> Start {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.start_chain(chain),
            _ => {
                drop(chain);
                Start::Declined
            }
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
        expect(unused_variables, reason = "no primary is built for this target")
    )]
    pub(crate) fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        with_primary!(self, driver => driver.poll(out, wait), None => Ok(()))
    }

    /// See [`Driver::poll_known`].
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox")),
        expect(unused_variables, reason = "no primary is built for this target")
    )]
    pub(crate) fn poll_known(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        with_primary!(self, driver => driver.poll_known(out), None => Ok(()))
    }

    /// IOCP admits at most one association per pair. Other primaries can
    /// install a pair as ordinary descriptors after any readiness changes.
    #[cfg_attr(
        not(windows),
        expect(
            clippy::missing_const_for_fn,
            clippy::unnecessary_wraps,
            reason = "only completion ports associate a handle in pair adoption"
        )
    )]
    pub(crate) fn associate_pair(
        &self,
        descriptors: [&OwnedDescriptor; 2],
    ) -> Result<Option<[Attachment; 2]>, Error> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => driver.associate_pair(descriptors).map(Some),
            _ => {
                let _ = descriptors;
                Ok(None)
            }
        }
    }

    /// Whether registering this kind on this primary may change its mode.
    pub(crate) const fn may_adopt_mode(&self, kind: ResourceKind) -> bool {
        let socket_kind = match kind {
            ResourceKind::Seekable | ResourceKind::Directory => false,
            ResourceKind::Sequential | ResourceKind::Datagram | ResourceKind::Listener => true,
        };
        match self {
            #[cfg(target_os = "linux")]
            Self::Epoll(_) => socket_kind,
            #[cfg(kqueue)]
            Self::Kqueue(_) => socket_kind,
            #[cfg(event_ports)]
            Self::EventPorts(_) => socket_kind,
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Self::Poll(_) => socket_kind,
            _ => {
                let _ = socket_kind;
                false
            }
        }
    }

    /// Sets the mode this primary needs on a descriptor of `kind`, and
    /// says what it changed: readiness drivers need sockets non-blocking
    /// for `accept` and `connect`; io_uring and completion ports work in
    /// either mode, and transfers on pipes and terminals never wait on
    /// a readiness driver (`RWF_NOWAIT`, kqueue's reported amount, or
    /// event ports taking only descriptors already non-blocking), so
    /// those are left alone.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            clippy::unused_self,
            reason = "only readiness drivers change the mode"
        )
    )]
    pub(crate) fn adopt_mode(
        &self,
        descriptor: &OwnedDescriptor,
        kind: ResourceKind,
        pcb: &ProcessControlBlock,
    ) -> Result<ModeChange, Error> {
        #[cfg(any(target_os = "linux", kqueue, event_ports))]
        if self.may_adopt_mode(kind) {
            return os::nonblocking_socket(std::os::fd::AsFd::as_fd(descriptor), pcb.modes());
        }
        let _: (&OwnedDescriptor, ResourceKind, &ProcessControlBlock) = (descriptor, kind, pcb);
        Ok(ModeChange::Kept)
    }

    /// Prepares a descriptor for registration in the engine's file table
    /// at `slot`: a completion port associates it (Windows), io_uring puts
    /// it in its fixed-file table.
    ///
    /// # Errors
    ///
    /// If the kernel refuses; the descriptor is then not registered.
    #[cfg_attr(
        not(any(windows, target_os = "linux")),
        expect(
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            reason = "only completion ports and io_uring keep registrations"
        )
    )]
    pub(crate) fn register(
        &mut self,
        slot: u32,
        descriptor: &OwnedDescriptor,
    ) -> Result<Attachment, Error> {
        match self {
            #[cfg(windows)]
            Self::Iocp(driver) => Ok(if driver.associate(descriptor)? {
                Attachment::Associated
            } else {
                Attachment::Plain
            }),
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => {
                use std::os::fd::AsFd as _;
                driver.attach(slot, descriptor.as_fd())
            }
            _ => {
                let _: (u32, &OwnedDescriptor) = (slot, descriptor);
                Ok(Attachment::Plain)
            }
        }
    }

    /// Pins a slab's memory in the kernel, where the primary supports it.
    ///
    /// # Errors
    ///
    /// If the kernel refuses, or its buffer table is full.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            reason = "only io_uring pins buffers"
        )
    )]
    pub(crate) fn pin(
        &mut self,
        base: NonNull<u8>,
        len: usize,
    ) -> Result<crate::slab::Pinning, Error> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(driver) => driver.pin(base, len),
            _ => {
                let _: (NonNull<u8>, usize) = (base, len);
                Ok(crate::slab::Pinning::Unpinned)
            }
        }
    }

    /// Whether any byte of `buf` lies in a slab [`pin`](Self::pin) pinned.
    #[cfg(target_os = "linux")]
    pub(crate) fn pins(&self, buf: RawBuf) -> bool {
        match self {
            Self::Uring(driver) => driver.pins(buf),
            Self::None | Self::Epoll(_) | Self::Poll(_) | Self::_Phantom(..) => false,
        }
    }

    /// Lets go of what an operation left behind on the registered
    /// `descriptor`, which leaves the engine and on which none waits.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "only epoll and kqueue watch on")
    )]
    pub(crate) fn forget(&mut self, index: u32, descriptor: &OwnedDescriptor) {
        match self {
            #[cfg(target_os = "linux")]
            Self::Epoll(driver) => driver.forget(index, std::os::fd::AsFd::as_fd(descriptor)),
            #[cfg(kqueue)]
            Self::Kqueue(driver) => driver.forget(index, std::os::fd::AsFd::as_fd(descriptor)),
            _ => _ = (index, descriptor),
        }
    }

    /// Undoes what [`register`](Self::register) did, before the engine
    /// gives the descriptor back.
    ///
    /// # Errors
    ///
    /// If the kernel refuses; the descriptor then stays registered.
    #[cfg_attr(
        not(any(target_os = "linux", windows)),
        expect(
            clippy::unnecessary_wraps,
            clippy::missing_const_for_fn,
            reason = "only io_uring's fixed-file table and completion ports are undone"
        )
    )]
    pub(crate) fn unregister(
        &mut self,
        attachment: Attachment,
        descriptor: &OwnedDescriptor,
    ) -> Result<(), Error> {
        match (self, attachment) {
            #[cfg(target_os = "linux")]
            (Self::Uring(driver), Attachment::Fixed(slot)) => driver.detach(slot),
            // So that the handle can be registered again, here or with
            // another engine.
            #[cfg(windows)]
            (Self::Iocp(_), Attachment::Associated) => os::dissociate(descriptor.as_handle()),
            _ => {
                let _: &OwnedDescriptor = descriptor;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/sys.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/sys.rs"]
mod proofs;
