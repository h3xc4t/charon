//! Typed Linux `AF_NETLINK` and BSD, Apple and System V `AF_ROUTE`
//! socket protocols, addresses and bounded record/reply framing (`AGENTS.md` §10).

use crate::error::{Error, ErrorKind};

/// Typed Linux Netlink protocol families (`AF_NETLINK`, `<linux/netlink.h>`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum NetlinkProtocol {
    /// Routing/interface link control (`NETLINK_ROUTE`, 0).
    Route = 0,
    /// User-mode socket messages (`NETLINK_USERSOCK`, 2).
    Usersock = 2,
    /// Socket diagnostics (`NETLINK_SOCK_DIAG`, 4).
    SockDiag = 4,
    /// Netfilter logging (`NETLINK_NFLOG`, 5).
    Nflog = 5,
    /// `IPsec` policy/association (`NETLINK_XFRM`, 6).
    Xfrm = 6,
    /// `SELinux` notifications (`NETLINK_SELINUX`, 7).
    Selinux = 7,
    /// Open-iSCSI transport (`NETLINK_ISCSI`, 8).
    Iscsi = 8,
    /// Kernel auditing (`NETLINK_AUDIT`, 9).
    Audit = 9,
    /// FIB lookup (`NETLINK_FIB_LOOKUP`, 10).
    FibLookup = 10,
    /// Kernel connector (`NETLINK_CONNECTOR`, 11).
    Connector = 11,
    /// Netfilter subsystem (`NETLINK_NETFILTER`, 12).
    Netfilter = 12,
    /// Kernel uevent hotplug (`NETLINK_KOBJECT_UEVENT`, 15).
    KobjectUevent = 15,
    /// Generic netlink (`NETLINK_GENERIC`, 16).
    Generic = 16,
    /// Kernel crypto configuration (`NETLINK_CRYPTO`, 21).
    Crypto = 21,
}

#[cfg(target_os = "linux")]
impl NetlinkProtocol {
    /// Raw protocol number passed to `socket(AF_NETLINK, ...)`.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Route => 0,
            Self::Usersock => 2,
            Self::SockDiag => 4,
            Self::Nflog => 5,
            Self::Xfrm => 6,
            Self::Selinux => 7,
            Self::Iscsi => 8,
            Self::Audit => 9,
            Self::FibLookup => 10,
            Self::Connector => 11,
            Self::Netfilter => 12,
            Self::KobjectUevent => 15,
            Self::Generic => 16,
            Self::Crypto => 21,
        }
    }
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(NetlinkProtocol::Route.as_raw() == crate::num::u32_from_u8(0));
    assert!(libc::NETLINK_ROUTE == 0);
    assert!(libc::NETLINK_GENERIC == 16);
};

/// A Netlink socket address (`sockaddr_nl`): unicast `port_id` and multicast
/// `groups` mask.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NetlinkAddress {
    port_id: u32,
    groups: u32,
}

#[cfg(target_os = "linux")]
impl NetlinkAddress {
    /// Unicast kernel endpoint (`nl_pid == 0`), or ask the kernel to assign
    /// a unique port id when binding.
    pub const KERNEL: u32 = 0;

    /// Builds a Netlink address from a unicast `port_id` (`nl_pid`) and a
    /// 32-bit multicast group bitmask (`nl_groups`).
    #[must_use]
    pub const fn new(port_id: u32, groups: u32) -> Self {
        Self { port_id, groups }
    }

    /// The kernel unicast address with no multicast subscriptions.
    #[must_use]
    pub const fn kernel() -> Self {
        Self { port_id: Self::KERNEL, groups: 0 }
    }

    /// The unicast Netlink port id (`nl_pid`).
    #[must_use]
    pub const fn port_id(self) -> u32 {
        self.port_id
    }

    /// The 32-bit multicast group mask (`nl_groups`).
    #[must_use]
    pub const fn groups(self) -> u32 {
        self.groups
    }
}

#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "implements rustix's unsafe SocketAddrArg trait for sockaddr_nl")]
// SAFETY: `with_sockaddr` passes a pointer to an initialized
// `libc::sockaddr_nl` on the stack together with its exact byte length.
unsafe impl rustix::net::addr::SocketAddrArg for NetlinkAddress {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(
            *const rustix::net::addr::SocketAddrOpaque,
            rustix::net::addr::SocketAddrLen,
        ) -> R,
    ) -> R {
        #[repr(C)]
        struct RawSockaddrNl {
            family: libc::sa_family_t,
            pad: u16,
            pid: u32,
            groups: u32,
        }
        const _: () = {
            assert!(size_of::<RawSockaddrNl>() == size_of::<libc::sockaddr_nl>());
            assert!(size_of::<RawSockaddrNl>() == 12);
        };
        let raw = RawSockaddrNl {
            family: crate::num::netlink_family(),
            pad: 0,
            pid: self.port_id,
            groups: self.groups,
        };
        let ptr: *const RawSockaddrNl = &raw const raw;
        f(ptr.cast(), 12)
    }
}

#[cfg(target_os = "linux")]
bitflags::bitflags! {
    /// Netlink message header flags (`nlmsg_flags`, `<linux/netlink.h>`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct NetlinkFlags: u16 {
        /// Request message (`NLM_F_REQUEST`).
        const REQUEST = 0x01;
        /// Part of a multipart message terminated by `NLMSG_DONE` (`NLM_F_MULTI`).
        const MULTI = 0x02;
        /// Ask for an acknowledgement (`NLM_F_ACK`).
        const ACK = 0x04;
        /// Echo this request (`NLM_F_ECHO`).
        const ECHO = 0x08;
        /// Kernel dump state changed concurrently (`NLM_F_DUMP_INTR`).
        const DUMP_INTR = 0x10;
        /// Kernel honored the requested filter (`NLM_F_DUMP_FILTERED`).
        const DUMP_FILTERED = 0x20;
        /// Return the complete table (`NLM_F_ROOT`).
        const ROOT = 0x100;
        /// Return all matching entries (`NLM_F_MATCH`).
        const MATCH = 0x200;
        /// Combined root+match dump request (`NLM_F_DUMP`).
        const DUMP = 0x300;
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct NetlinkWire {
    len: u32,
    kind: u16,
    flags: u16,
    seq: u32,
    port_id: u32,
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<NetlinkWire>() == size_of::<libc::nlmsghdr>());
    assert!(size_of::<NetlinkWire>() == NetlinkHeader::HEADER_LEN);
};

/// Decoded 16-byte Linux Netlink message header (`nlmsghdr`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetlinkHeader {
    /// Total record length in bytes including the 16-byte header (`nlmsg_len`).
    pub len: u32,
    /// Message type (`nlmsg_type`).
    pub kind: u16,
    /// Message flags (`nlmsg_flags`).
    pub flags: NetlinkFlags,
    /// Sequence number (`nlmsg_seq`, 0 for asynchronous notifications).
    pub seq: u32,
    /// Sender/target port id (`nlmsg_pid`).
    pub port_id: u32,
}

#[cfg(target_os = "linux")]
impl NetlinkHeader {
    /// Byte length of the fixed `nlmsghdr` prefix.
    pub const HEADER_LEN: usize = 16;
    /// No-op padding record (`NLMSG_NOOP`).
    pub const NOOP: u16 = 1;
    /// Error or ACK record (`NLMSG_ERROR`).
    pub const ERROR: u16 = 2;
    /// End of a multipart dump (`NLMSG_DONE`).
    pub const DONE: u16 = 3;
    /// Kernel ring overrun notice (`NLMSG_OVERRUN`).
    pub const OVERRUN: u16 = 4;

    /// Constructs a `NetlinkHeader`.
    #[must_use]
    pub const fn new(len: u32, kind: u16, flags: NetlinkFlags, seq: u32, port_id: u32) -> Self {
        Self { len, kind, flags, seq, port_id }
    }

    /// Rounds `len` up to the 4-byte Netlink `NLMSG_ALIGN` boundary without
    /// wrapping.
    #[must_use]
    pub const fn align_len(len: usize) -> Option<usize> {
        let Some(added) = len.checked_add(3) else {
            return None;
        };
        Some(added & !3)
    }

    /// Encodes the 16-byte `nlmsghdr` into native-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; Self::HEADER_LEN] {
        bytemuck::must_cast(NetlinkWire {
            len: self.len,
            kind: self.kind,
            flags: self.flags.bits(),
            seq: self.seq,
            port_id: self.port_id,
        })
    }

    /// Decodes a 16-byte `nlmsghdr` from integer bytes without assuming alignment.
    ///
    /// # Errors
    ///
    /// [`NetlinkFrameError::TruncatedHeader`] if `bytes` is shorter than 16 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetlinkFrameError> {
        let head =
            crate::abi::prefix::<NetlinkWire>(bytes).ok_or(NetlinkFrameError::TruncatedHeader)?;
        Ok(Self {
            len: head.len,
            kind: head.kind,
            flags: NetlinkFlags::from_bits_retain(head.flags),
            seq: head.seq,
            port_id: head.port_id,
        })
    }
}

/// Errors encountered while framing or validating raw Netlink records.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetlinkFrameError {
    /// Fewer than 16 bytes remained for `nlmsghdr`.
    TruncatedHeader,
    /// `nlmsg_len` was smaller than the 16-byte header.
    LengthTooSmall {
        /// Declared `nlmsg_len`.
        declared: u32,
    },
    /// `nlmsg_len` exceeded the bytes remaining in the receive buffer.
    LengthExceedsBuffer {
        /// Declared `nlmsg_len`.
        declared: u32,
        /// Remaining bytes in the buffer.
        available: usize,
    },
    /// Aligning `nlmsg_len` to 4 bytes would overflow `usize`.
    LengthOverflow,
    /// An `NLMSG_ERROR` record was short or exceeded Linux's errno range.
    MalformedErrorPayload,
}

#[cfg(target_os = "linux")]
impl From<NetlinkFrameError> for Error {
    fn from(_: NetlinkFrameError) -> Self {
        Self::new(ErrorKind::InvalidInput)
    }
}

/// One validated Netlink record inside a received datagram.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetlinkRecord<'a> {
    /// Decoded 16-byte `nlmsghdr`.
    pub header: NetlinkHeader,
    /// Payload bytes after the 16-byte header (`header.len - 16` bytes).
    pub payload: &'a [u8],
}

#[cfg(target_os = "linux")]
impl NetlinkRecord<'_> {
    /// Decodes an `NLMSG_ERROR` payload (`nlmsgerr`): `Ok(None)` for a zero-errno
    /// ACK, or `Ok(Some(positive_errno))` for a kernel failure.
    ///
    /// # Errors
    ///
    /// [`NetlinkFrameError::MalformedErrorPayload`] if `payload` is shorter
    /// than `libc::nlmsgerr` or the errno magnitude exceeds 4095.
    pub fn error_code(&self) -> Result<Option<i32>, NetlinkFrameError> {
        const _: () = assert!(size_of::<libc::nlmsgerr>() == 20);
        if self.payload.len() < size_of::<libc::nlmsgerr>() {
            return Err(NetlinkFrameError::MalformedErrorPayload);
        }
        let code_bytes =
            self.payload.first_chunk::<4>().ok_or(NetlinkFrameError::MalformedErrorPayload)?;
        let raw = i32::from_ne_bytes(*code_bytes);
        // Linux include/linux/err.h MAX_ERRNO bounds rustix's encoded errno.
        match raw {
            0 => Ok(None),
            -4095..=4095 => Ok(Some(raw.abs())),
            _ => Err(NetlinkFrameError::MalformedErrorPayload),
        }
    }
}

/// Bounded iterator yielding [`NetlinkRecord`]s from a received datagram.
///
/// Validates header lengths and 4-byte `NLMSG_ALIGN` boundaries on each record
/// and stops cleanly (yielding `None` thereafter) after any framing error.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct NetlinkRecords<'a> {
    rest: &'a [u8],
    failed: bool,
}

#[cfg(target_os = "linux")]
impl<'a> NetlinkRecords<'a> {
    /// Starts iterating over Netlink records in `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes, failed: false }
    }
}

#[cfg(target_os = "linux")]
impl<'a> Iterator for NetlinkRecords<'a> {
    type Item = Result<NetlinkRecord<'a>, NetlinkFrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        let header = match NetlinkHeader::decode(self.rest) {
            Ok(header) => header,
            Err(err) => {
                self.failed = true;
                return Some(Err(err));
            }
        };
        let len = crate::num::usize_from(header.len);
        if len < NetlinkHeader::HEADER_LEN {
            self.failed = true;
            return Some(Err(NetlinkFrameError::LengthTooSmall { declared: header.len }));
        }
        if len > self.rest.len() {
            self.failed = true;
            return Some(Err(NetlinkFrameError::LengthExceedsBuffer {
                declared: header.len,
                available: self.rest.len(),
            }));
        }
        let Some(aligned) = NetlinkHeader::align_len(len) else {
            self.failed = true;
            return Some(Err(NetlinkFrameError::LengthOverflow));
        };
        let Some(payload) = self.rest.get(NetlinkHeader::HEADER_LEN..len) else {
            self.failed = true;
            return Some(Err(NetlinkFrameError::LengthExceedsBuffer {
                declared: header.len,
                available: self.rest.len(),
            }));
        };
        self.rest = self.rest.get(aligned..).unwrap_or_default();
        Some(Ok(NetlinkRecord { header, payload }))
    }
}

#[cfg(target_os = "linux")]
impl core::iter::FusedIterator for NetlinkRecords<'_> {}

/// Classification of one [`NetlinkRecord`] by [`NetlinkReplyTracker`].
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkDisposition {
    /// A solicited response carrying payload data.
    Solicited {
        /// Whether `NLM_F_MULTI` is set.
        multipart: bool,
        /// Whether `NLM_F_DUMP_INTR` was set on this record or an earlier one.
        interrupted: bool,
    },
    /// A solicited zero-errno `NLMSG_ERROR` acknowledgement.
    SolicitedAck,
    /// A solicited `NLMSG_DONE` ending a multipart stream.
    SolicitedDone {
        /// Whether `NLM_F_DUMP_INTR` was set during the dump.
        interrupted: bool,
    },
    /// A solicited non-zero `NLMSG_ERROR` carrying the normalized OS error.
    SolicitedError(Error),
    /// An unsolicited kernel multicast/event notification (`seq == 0` or unmatched).
    Notification,
    /// Padding no-op record (`NLMSG_NOOP`).
    Noop,
    /// Kernel notification that messages were lost (`NLMSG_OVERRUN`).
    Overrun,
}

/// Bounded tracker distinguishing solicited Netlink replies (single-message,
/// ACK/error, and multipart `NLM_F_MULTI`..`NLMSG_DONE`) from unsolicited
/// notifications, tracking `NLM_F_DUMP_INTR` and truncation.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetlinkReplyTracker {
    local_port_id: u32,
    seq: u32,
    max_records: u32,
    seen_records: u32,
    state: u8,
}

#[cfg(target_os = "linux")]
impl NetlinkReplyTracker {
    const MULTIPART: u8 = 1;
    const INTERRUPTED: u8 = 2;
    const TRUNCATED: u8 = 4;
    const DONE: u8 = 8;

    /// Tracks replies matching `(local_port_id, seq)` with a hard record cap of
    /// `max_records`. Passing `local_port_id == 0` skips port matching when the
    /// local port id is unknown; `seq == 0` treats every record as a notification.
    #[must_use]
    pub const fn new(local_port_id: u32, seq: u32, max_records: u32) -> Self {
        Self { local_port_id, seq, max_records, seen_records: 0, state: 0 }
    }

    /// Classifies `record` and advances multipart/completion state.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitReached`] once `max_records` is exceeded.
    /// - [`ErrorKind::InvalidInput`] on a malformed `NLMSG_ERROR` payload.
    pub fn observe(&mut self, record: &NetlinkRecord<'_>) -> Result<NetlinkDisposition, Error> {
        if self.seen_records >= self.max_records {
            return Err(Error::new(ErrorKind::LimitReached));
        }
        self.seen_records =
            self.seen_records.checked_add(1).ok_or_else(|| Error::new(ErrorKind::LimitReached))?;

        match record.header.kind {
            NetlinkHeader::NOOP => return Ok(NetlinkDisposition::Noop),
            NetlinkHeader::OVERRUN => {
                self.state |= Self::TRUNCATED;
                return Ok(NetlinkDisposition::Overrun);
            }
            _ => {}
        }

        let solicited = self.seq != 0
            && record.header.seq == self.seq
            && (self.local_port_id == 0
                || record.header.port_id == self.local_port_id
                || record.header.port_id == 0);
        if !solicited {
            return Ok(NetlinkDisposition::Notification);
        }

        if record.header.flags.contains(NetlinkFlags::DUMP_INTR) {
            self.state |= Self::INTERRUPTED;
        }
        let multi = record.header.flags.contains(NetlinkFlags::MULTI);
        if multi {
            self.state |= Self::MULTIPART;
        }

        match record.header.kind {
            NetlinkHeader::DONE => {
                self.state |= Self::DONE;
                Ok(NetlinkDisposition::SolicitedDone { interrupted: self.is_interrupted() })
            }
            NetlinkHeader::ERROR => match record.error_code()? {
                None => {
                    self.state |= Self::DONE;
                    Ok(NetlinkDisposition::SolicitedAck)
                }
                Some(errno) => {
                    self.state |= Self::DONE;
                    let error = rustix::io::Errno::from_raw_os_error(errno).into();
                    Ok(NetlinkDisposition::SolicitedError(error))
                }
            },
            _ => {
                if !multi && !self.is_multipart() {
                    self.state |= Self::DONE;
                }
                Ok(NetlinkDisposition::Solicited {
                    multipart: multi,
                    interrupted: self.is_interrupted(),
                })
            }
        }
    }

    /// Marks the receive stream as truncated (for example when `Recv` filled the
    /// whole buffer or kernel flags reported truncation).
    pub const fn mark_truncated(&mut self) {
        self.state |= Self::TRUNCATED;
    }

    /// Whether the solicited reply or multipart dump has completed.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.state & Self::DONE != 0
    }

    /// Whether any solicited record carried `NLM_F_MULTI`.
    #[must_use]
    pub const fn is_multipart(&self) -> bool {
        self.state & Self::MULTIPART != 0
    }

    /// Whether any solicited record carried `NLM_F_DUMP_INTR`.
    #[must_use]
    pub const fn is_interrupted(&self) -> bool {
        self.state & Self::INTERRUPTED != 0
    }

    /// Whether truncation or `NLMSG_OVERRUN` was observed.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.state & Self::TRUNCATED != 0
    }

    /// Number of records observed so far.
    #[must_use]
    pub const fn seen_records(&self) -> u32 {
        self.seen_records
    }
}

/// Typed BSD, Apple and System V routing socket protocol filter (`AF_ROUTE`).
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RouteProtocol {
    /// Receive messages for all address families (protocol 0).
    All,
    /// Filter messages to IPv4 routes (`AF_INET`).
    Ipv4,
    /// Filter messages to IPv6 routes (`AF_INET6`).
    Ipv6,
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl RouteProtocol {
    /// Raw protocol value passed to `socket(AF_ROUTE, SOCK_RAW, protocol)`.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        let (v4, v6) = crate::num::inet_families_u32();
        match self {
            Self::All => 0,
            Self::Ipv4 => v4,
            Self::Ipv6 => v6,
        }
    }
}

/// Common 4-byte prefix shared by every `AF_ROUTE` record (`rt_msghdr`,
/// `if_msghdr`, `ifa_msghdr`).
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteHeader {
    /// Total message length in bytes (`rtm_msglen` / `ifm_msglen`).
    pub msglen: u16,
    /// Routing message ABI version (`RTM_VERSION`).
    pub version: u8,
    /// Routing message kind (`RTM_GET`, `RTM_ADD`, `RTM_IFINFO`, ...).
    pub kind: u8,
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl RouteHeader {
    /// Minimum prefix length of every routing message in bytes.
    pub const PREFIX_LEN: usize = 4;
    /// Target kernel's `RTM_VERSION`.
    pub const VERSION: u8 = crate::num::rtm_version();

    /// Decodes the 4-byte common prefix of a routing record.
    ///
    /// # Errors
    ///
    /// [`RouteFrameError::TruncatedHeader`] if `bytes` has fewer than 4 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, RouteFrameError> {
        let head = bytes.first_chunk::<4>().ok_or(RouteFrameError::TruncatedHeader)?;
        let RoutePrefix { msglen, version, kind } = bytemuck::must_cast(*head);
        Ok(Self { msglen, version, kind })
    }
}

/// The native layout of [`RouteHeader`].
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct RoutePrefix {
    msglen: u16,
    version: u8,
    kind: u8,
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<RoutePrefix>() == RouteHeader::PREFIX_LEN);
    assert!(offset_of!(RoutePrefix, version) == offset_of!(libc::rt_msghdr, rtm_version));
    assert!(offset_of!(RoutePrefix, kind) == offset_of!(libc::rt_msghdr, rtm_type));
};

/// Decoded routing message header (`rt_msghdr` prefix fields).
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteMessageHeader {
    /// Total message length in bytes.
    pub msglen: u16,
    /// Routing ABI version (`RTM_VERSION`).
    pub version: u8,
    /// Message kind (`RTM_GET`, ...).
    pub kind: u8,
    /// Sender process id (`rtm_pid`).
    pub pid: i32,
    /// Sequence number (`rtm_seq`).
    pub seq: i32,
    /// Error code (`rtm_errno`; 0 on success).
    pub errno: i32,
    /// Route flags (`rtm_flags`).
    pub flags: i32,
    /// Bitmask of trailing socket address fields (`rtm_addrs`).
    pub addrs: i32,
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl RouteMessageHeader {
    /// Minimum byte length required to decode `RouteMessageHeader`.
    pub const MIN_LEN: usize = core::cfg_select! {
        any(target_os = "macos", target_os = "freebsd") => size_of::<libc::rt_msghdr>(),
        target_os = "openbsd" => 36,
        _ => 28,
    };
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(libc::rt_msghdr, rtm_flags) == 8);
    assert!(offset_of!(libc::rt_msghdr, rtm_addrs) == 12);
    assert!(offset_of!(libc::rt_msghdr, rtm_pid) == 16);
    assert!(offset_of!(libc::rt_msghdr, rtm_seq) == 20);
    assert!(offset_of!(libc::rt_msghdr, rtm_errno) == 24);
};

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
fn i32_at(bytes: &[u8], offset: usize) -> Option<i32> {
    let chunk = bytes.get(offset..)?.first_chunk::<4>()?;
    Some(i32::from_ne_bytes(*chunk))
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
const fn is_rt_msg_kind(kind: u8) -> bool {
    const fn to_u8(val: i32) -> u8 {
        assert!(val >= 0 && val <= 255);
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "asserted")]
        #[allow(clippy::as_conversions, reason = "const validation of libc RTM_* tag")]
        {
            val as u8
        }
    }
    matches!(
        kind,
        k if k == to_u8(libc::RTM_ADD)
            || k == to_u8(libc::RTM_DELETE)
            || k == to_u8(libc::RTM_CHANGE)
            || k == to_u8(libc::RTM_GET)
            || k == to_u8(libc::RTM_LOSING)
            || k == to_u8(libc::RTM_REDIRECT)
            || k == to_u8(libc::RTM_MISS)
            || k == to_u8(libc::RTM_LOCK)
    )
}

/// Errors encountered while framing or validating raw `AF_ROUTE` records.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteFrameError {
    /// Fewer than 4 bytes remained for the common prefix.
    TruncatedHeader,
    /// `rtm_msglen` was smaller than the 4-byte common prefix.
    LengthTooSmall {
        /// Declared `rtm_msglen`.
        declared: u16,
    },
    /// `rtm_msglen` exceeded the bytes remaining in the receive buffer.
    LengthExceedsBuffer {
        /// Declared `rtm_msglen`.
        declared: u16,
        /// Remaining bytes in the buffer.
        available: usize,
    },
    /// Record carried an unexpected `rtm_version`.
    UnsupportedVersion {
        /// Observed `rtm_version`.
        version: u8,
    },
    /// Record claimed a route-message kind whose payload was shorter than
    /// `libc::rt_msghdr`.
    TruncatedMessage {
        /// Declared `rtm_msglen`.
        declared: u16,
        /// Minimum `size_of::<libc::rt_msghdr>()` required.
        min_header: usize,
    },
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl From<RouteFrameError> for Error {
    fn from(_: RouteFrameError) -> Self {
        Self::new(ErrorKind::InvalidInput)
    }
}

/// One validated `AF_ROUTE` record inside a received buffer.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteRecord<'a> {
    /// Common 4-byte routing header.
    pub header: RouteHeader,
    /// Full message bytes (`header.msglen` bytes).
    pub raw: &'a [u8],
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl RouteRecord<'_> {
    /// Whether `header.kind` uses the `rt_msghdr` layout (`RTM_ADD`..=`RTM_LOCK`).
    #[must_use]
    pub const fn has_route_header(&self) -> bool {
        is_rt_msg_kind(self.header.kind)
    }

    /// Decodes the `rt_msghdr` prefix fields from integer bytes if this
    /// record is a route message (`has_route_header()`) with at least
    /// [`RouteMessageHeader::MIN_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`RouteFrameError::TruncatedMessage`] if the message does not carry a
    /// full route message header.
    pub fn route_message(&self) -> Result<RouteMessageHeader, RouteFrameError> {
        let min_header = RouteMessageHeader::MIN_LEN;
        if !self.has_route_header() || self.raw.len() < min_header {
            return Err(RouteFrameError::TruncatedMessage {
                declared: self.header.msglen,
                min_header,
            });
        }
        let truncated =
            || RouteFrameError::TruncatedMessage { declared: self.header.msglen, min_header };
        let (flags_off, addrs_off, pid_off, seq_off, errno_off) = core::cfg_select! {
            target_os = "openbsd" => (16_usize, 12_usize, 24_usize, 28_usize, 32_usize),
            _ => (8_usize, 12_usize, 16_usize, 20_usize, 24_usize),
        };
        Ok(RouteMessageHeader {
            msglen: self.header.msglen,
            version: self.header.version,
            kind: self.header.kind,
            pid: i32_at(self.raw, pid_off).ok_or_else(truncated)?,
            seq: i32_at(self.raw, seq_off).ok_or_else(truncated)?,
            errno: i32_at(self.raw, errno_off).ok_or_else(truncated)?,
            flags: i32_at(self.raw, flags_off).ok_or_else(truncated)?,
            addrs: i32_at(self.raw, addrs_off).ok_or_else(truncated)?,
        })
    }
}

/// Bounded iterator yielding [`RouteRecord`]s from a received `AF_ROUTE` buffer.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone)]
pub struct RouteRecords<'a> {
    rest: &'a [u8],
    failed: bool,
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl<'a> RouteRecords<'a> {
    /// Starts iterating over routing records in `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes, failed: false }
    }
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl<'a> Iterator for RouteRecords<'a> {
    type Item = Result<RouteRecord<'a>, RouteFrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        let header = match RouteHeader::decode(self.rest) {
            Ok(header) => header,
            Err(err) => {
                self.failed = true;
                return Some(Err(err));
            }
        };
        if header.version != RouteHeader::VERSION {
            self.failed = true;
            return Some(Err(RouteFrameError::UnsupportedVersion { version: header.version }));
        }
        let len = usize::from(header.msglen);
        if len < RouteHeader::PREFIX_LEN {
            self.failed = true;
            return Some(Err(RouteFrameError::LengthTooSmall { declared: header.msglen }));
        }
        if len > self.rest.len() {
            self.failed = true;
            return Some(Err(RouteFrameError::LengthExceedsBuffer {
                declared: header.msglen,
                available: self.rest.len(),
            }));
        }
        let Some((raw, tail)) = self.rest.split_at_checked(len) else {
            self.failed = true;
            return Some(Err(RouteFrameError::LengthExceedsBuffer {
                declared: header.msglen,
                available: self.rest.len(),
            }));
        };
        self.rest = tail;
        Some(Ok(RouteRecord { header, raw }))
    }
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl core::iter::FusedIterator for RouteRecords<'_> {}

/// Classification of one [`RouteRecord`] by [`RouteReplyTracker`].
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDisposition {
    /// A solicited `rt_msghdr` reply matching `(pid, seq)`.
    Solicited {
        /// Normalized OS error if `rtm_errno != 0`, else `None`.
        error: Option<Error>,
    },
    /// An unsolicited kernel routing or interface notification.
    Notification,
}

/// Bounded tracker distinguishing solicited `AF_ROUTE` replies matching
/// `(pid, seq)` from concurrent kernel routing/interface notifications.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteReplyTracker {
    pid: i32,
    seq: i32,
    max_records: u32,
    seen_records: u32,
    truncated: bool,
    done: bool,
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
impl RouteReplyTracker {
    /// Tracks replies matching `(pid, seq)` with a hard record cap of
    /// `max_records`.
    #[must_use]
    pub const fn new(pid: i32, seq: i32, max_records: u32) -> Self {
        Self { pid, seq, max_records, seen_records: 0, truncated: false, done: false }
    }

    /// Classifies `record` and updates completion state.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitReached`] once `max_records` is exceeded.
    /// - [`ErrorKind::InvalidInput`] if an `rt_msghdr` message is truncated.
    pub fn observe(&mut self, record: &RouteRecord<'_>) -> Result<RouteDisposition, Error> {
        if self.seen_records >= self.max_records {
            return Err(Error::new(ErrorKind::LimitReached));
        }
        self.seen_records =
            self.seen_records.checked_add(1).ok_or_else(|| Error::new(ErrorKind::LimitReached))?;

        if !record.has_route_header() {
            return Ok(RouteDisposition::Notification);
        }
        let msg = record.route_message()?;
        if msg.pid != self.pid || msg.seq != self.seq {
            return Ok(RouteDisposition::Notification);
        }
        self.done = true;
        let error = if msg.errno == 0 {
            None
        } else {
            Some(rustix::io::Errno::from_raw_os_error(msg.errno).into())
        };
        Ok(RouteDisposition::Solicited { error })
    }

    /// Marks the receive stream as truncated.
    pub const fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    /// Whether the solicited reply arrived.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Whether truncation was observed.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Number of records observed so far.
    #[must_use]
    pub const fn seen_records(&self) -> u32 {
        self.seen_records
    }
}

#[cfg(test)]
#[path = "../../tests/unit/unix/net_route.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/unix/route.rs"]
mod proofs;
