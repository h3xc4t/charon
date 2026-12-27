//! Typed socket setup in three tiers.
//!
//! Charon applies typed setup to sockets it creates (`SocketSetup`), accepts
//! (`AcceptSetup`), and connects (`ConnectSetup`); options on descriptors owned
//! by the caller remain the caller's responsibility.
//!
//! Options sit in one of three tiers determined by where the result exists:
//!
//! 1. **Tier 1 (`common`):** options whose result exists on both Unix and
//!    Windows, named by result and routed per system (`Unsupported` where a
//!    system has no route, such as [`ReuseMode::SharedPort`] on Apple or as a
//!    per-socket option on Windows).
//! 2. **Tier 2 (`unix`, `windows`):** family-specific options gated by
//!    `#[cfg(unix)]` or `#[cfg(windows)]`.
//! 3. **Tier 3 (`linux`, `freebsd`, `dragonfly`, `apple`):** single-system
//!    options gated by `#[cfg(target_os = ...)]` / `#[cfg(target_vendor = "apple")]`.
//!
//! Naming a family or system tier on a target where it does not exist fails to
//! compile:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/options/overview.md")]
//!
//! Engine-owned options (`O_NONBLOCK`, `FD_CLOEXEC`, `SO_ZEROCOPY`, `TCP_ULP`,
//! `SO_NOSIGPIPE`, `SO_UPDATE_ACCEPT_CONTEXT`, `SO_UPDATE_CONNECT_CONTEXT`)
//! belong to no tier.
#![allow(
    unsafe_code,
    reason = "setsockopt, WSAIoctl, bpf(BPF_MAP_UPDATE_ELEM) and mmap of the reuseport load counter (AGENTS §9)"
)]

use core::marker::PhantomData;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::num::{NonZeroU16, NonZeroU32};
use core::time::Duration;

use bitflags::bitflags;

use crate::error::{Error, ErrorKind};
use crate::op::BorrowedDescriptor;

/// Page-cache policy requested when opening a file via
/// [`SyscallOp::OpenAt`](crate::op::SyscallOp::OpenAt).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CacheMode {
    /// Normal kernel page-cache-backed I/O.
    #[default]
    Cached,
    /// Unbuffered direct I/O (`O_DIRECT` on Linux/FreeBSD/DragonFly,
    /// `F_NOCACHE` on Apple, `FILE_FLAG_NO_BUFFERING` on Windows).
    Direct,
}

bitflags! {
    /// Path resolution restrictions for [`SyscallOp::OpenAt`](crate::op::SyscallOp::OpenAt)
    /// (Linux `openat2(2)` `RESOLVE_*` flags).
    ///
    /// Apple systems have `BENEATH` (`O_RESOLVE_BENEATH`) and `NO_SYMLINKS`
    /// (`O_NOFOLLOW_ANY`), and FreeBSD has `BENEATH`. A flag that the system lacks is
    /// `Unsupported`. A path that leaves `dir` fails with `EXDEV` on Linux, with `EACCES` on
    /// macOS 15 and with `ENOTCAPABLE` on later macOS and on FreeBSD.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct OpenResolve: u64 {
        /// Refuse mount-point crossings (`RESOLVE_NO_XDEV`).
        const NO_XDEV = 0x01;
        /// Refuse magic links such as `/proc/<pid>/fd/*` (`RESOLVE_NO_MAGICLINKS`).
        const NO_MAGICLINKS = 0x02;
        /// Refuse all symlink traversal during resolution (`RESOLVE_NO_SYMLINKS`).
        const NO_SYMLINKS = 0x04;
        /// Confine resolution strictly beneath `dir` (`RESOLVE_BENEATH`).
        const BENEATH = 0x08;
        /// Treat `dir` as the root directory (`RESOLVE_IN_ROOT`).
        const IN_ROOT = 0x10;
    }
}

impl OpenResolve {
    /// What this system's open call can restrict.
    pub(crate) const SUPPORTED: Self = core::cfg_select! {
        target_os = "linux" => Self::all(),
        target_vendor = "apple" => Self::BENEATH.union(Self::NO_SYMLINKS),
        target_os = "freebsd" => Self::BENEATH,
        _ => Self::empty(),
    };
}

/// The order in which a file will be read, told to Windows when it opens the file. The
/// system sizes its read-ahead by it; it changes no result.
///
/// Elsewhere the order is not part of the open: a value other than [`Self::Unspecified`]
/// is rejected with [`ErrorKind::Unsupported`]. Use
/// [`SyscallOp::FileAdvise`](crate::op::SyscallOp::FileAdvise) there.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessPattern {
    /// Nothing is known.
    #[default]
    Unspecified,
    /// From start to end (`FILE_SEQUENTIAL_ONLY`).
    Sequential,
    /// In no order (`FILE_RANDOM_ACCESS`).
    Random,
}

/// Typed options applied when opening a file via
/// [`SyscallOp::OpenAt`](crate::op::SyscallOp::OpenAt).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenSetup {
    /// Page-cache policy for the opened file descriptor.
    pub cache: CacheMode,
    /// Path resolution restrictions. Those that the system lacks are rejected with
    /// [`ErrorKind::Unsupported`].
    pub resolve: OpenResolve,
    /// The order in which the file will be read.
    pub pattern: AccessPattern,
}

impl OpenSetup {
    /// Default options: normal page-cache I/O ([`CacheMode::Cached`]) and no
    /// extra path resolution restrictions.
    #[must_use]
    pub const fn new() -> Self {
        Self::cached()
    }

    /// Normal page-cache-backed open ([`CacheMode::Cached`]).
    #[must_use]
    pub const fn cached() -> Self {
        Self {
            cache: CacheMode::Cached,
            resolve: OpenResolve::empty(),
            pattern: AccessPattern::Unspecified,
        }
    }

    /// Direct, unbuffered open ([`CacheMode::Direct`]).
    #[must_use]
    pub const fn direct() -> Self {
        Self { cache: CacheMode::Direct, ..Self::cached() }
    }

    /// Adds path resolution restrictions (`openat2(2)` on Linux).
    #[must_use]
    pub const fn with_resolve(mut self, resolve: OpenResolve) -> Self {
        self.resolve = resolve;
        self
    }

    /// Tells the order in which the file will be read (Windows).
    #[must_use]
    pub const fn with_pattern(mut self, pattern: AccessPattern) -> Self {
        self.pattern = pattern;
        self
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/options/open_setup.rs"]
mod open_setup_tests;

/// Address and port reuse intent for a socket before `bind`.
///
/// Replaces raw `SO_REUSEADDR` / `SO_REUSEPORT` booleans so platforms with
/// different security or load-spreading semantics map safely by intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReuseMode {
    /// Allow restarting and rebinding a local address safely while previous
    /// connections remain in `TIME_WAIT`.
    ///
    /// Maps to `SO_REUSEADDR` on Unix and `SO_EXCLUSIVEADDRUSE` on Windows
    /// (preventing port hijacking by other processes).
    RestartSafe,
    /// Allow multiple listening sockets to share a port and have the kernel
    /// distribute incoming connections or datagrams across them.
    ///
    /// Maps to `SO_REUSEPORT` on Linux and `DragonFly` and `SO_REUSEPORT_LB` on
    /// `FreeBSD`. Returns [`ErrorKind::Unsupported`] on Apple (macOS
    /// `SO_REUSEPORT` does not spread connections) and on Windows in
    /// `apply_socket` (where port sharing uses a single shared `AcceptEx`
    /// listener rather than a per-socket option).
    SharedPort,
}

/// Socket close lingering behaviour (`SO_LINGER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Linger {
    /// Disable lingering (`l_onoff = 0`): `close` returns immediately and the
    /// stack finishes draining in the background.
    Disabled,
    /// Linger up to the given duration (`l_onoff = 1`, `l_linger = secs`,
    /// rounded up to whole seconds). `Duration::ZERO` requests an immediate
    /// abortive reset (`RST`) on close.
    Timeout(Duration),
}

/// TCP keep-alive probe timing (`SO_KEEPALIVE` plus `TCP_KEEP*` timers).
///
/// Providing `Some(KeepAlive { .. })` enables `SO_KEEPALIVE` automatically.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeepAlive {
    /// Idle time before sending the first keep-alive probe (`TCP_KEEPIDLE`, or
    /// `TCP_KEEPALIVE` on Apple).
    pub idle: Option<Duration>,
    /// Interval between consecutive keep-alive probes (`TCP_KEEPINTVL`).
    pub interval: Option<Duration>,
    /// Number of unacknowledged probes before dropping the connection
    /// (`TCP_KEEPCNT`).
    pub count: Option<NonZeroU32>,
}

/// Multicast group membership to join (`IP_ADD_MEMBERSHIP` /
/// `IPV6_ADD_MEMBERSHIP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MulticastMembership {
    /// Join an IPv4 multicast `group` on the local `interface` address.
    V4 {
        /// Multicast group address.
        group: Ipv4Addr,
        /// Local interface IPv4 address (`0.0.0.0` lets the kernel pick).
        interface: Ipv4Addr,
    },
    /// Join an IPv6 multicast `group` on the given `interface_index`.
    V6 {
        /// Multicast group address.
        group: Ipv6Addr,
        /// Network interface index (`0` lets the kernel pick).
        interface_index: u32,
    },
}

bitflags! {
    /// Tier 1 boolean flags applied when creating or preparing a socket.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SocketFlags: u32 {
        /// Disable Nagle's algorithm (`TCP_NODELAY`).
        const NODELAY = 1 << 0;
        /// Enable TCP keep-alive probes (`SO_KEEPALIVE`).
        const KEEPALIVE = 1 << 1;
        /// Permit sending broadcast datagrams (`SO_BROADCAST`).
        const BROADCAST = 1 << 2;
        /// Enable TCP Fast Open (`TCP_FASTOPEN`).
        const TCP_FASTOPEN = 1 << 3;
        /// Enable UDP receive coalescing (`UDP_GRO` on Linux,
        /// `UDP_RECV_MAX_COALESCED_SIZE` on Windows; `Unsupported` on BSD/Apple).
        const UDP_GRO = 1 << 4;
        /// Report each received datagram's IPv4 TTL or IPv6 hop limit in
        /// [`ReceivedMessage::hop_limit`](crate::net::ReceivedMessage::hop_limit)
        /// (`IP_RECVTTL` / `IPV6_RECVHOPLIMIT`; Winsock `IP_HOPLIMIT` /
        /// `IPV6_HOPLIMIT`).
        const RECV_HOP_LIMIT = 1 << 5;
        /// Report each received datagram's IPv4 TOS byte or IPv6 traffic
        /// class in
        /// [`ReceivedMessage::traffic_class`](crate::net::ReceivedMessage::traffic_class)
        /// (`IP_RECVTOS` / `IPV6_RECVTCLASS`). IPv4 is `Unsupported` on
        /// NetBSD, OpenBSD and `DragonFly`, which report no TOS.
        const RECV_TRAFFIC_CLASS = 1 << 6;
        /// Report each received datagram's software receive time in
        /// [`ReceivedMessage::timestamp`](crate::net::ReceivedMessage::timestamp)
        /// (`SO_TIMESTAMPNS` on Linux, `SO_TIMESTAMP` on BSD/Apple;
        /// `Unsupported` on Windows).
        const RX_TIMESTAMP = 1 << 7;
    }
}

bitflags! {
    /// Tier 1 boolean flags applied to an accepted connection socket.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct AcceptFlags: u32 {
        /// Disable Nagle's algorithm (`TCP_NODELAY`).
        const NODELAY = 1 << 0;
        /// Enable TCP keep-alive probes (`SO_KEEPALIVE`).
        const KEEPALIVE = 1 << 1;
    }
}

bitflags! {
    /// Tier 1 boolean flags applied to a connecting socket.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ConnectFlags: u32 {
        /// Disable Nagle's algorithm (`TCP_NODELAY`).
        const NODELAY = 1 << 0;
        /// Enable TCP keep-alive probes (`SO_KEEPALIVE`).
        const KEEPALIVE = 1 << 1;
        /// Enable TCP Fast Open on connect (`TCP_FASTOPEN_CONNECT` on Linux,
        /// `TCP_FASTOPEN` on `FreeBSD`/Apple/Windows).
        const TCP_FASTOPEN = 1 << 2;
        /// Enable UDP receive coalescing (`UDP_GRO` on Linux,
        /// `UDP_RECV_MAX_COALESCED_SIZE` on Windows).
        const UDP_GRO = 1 << 3;
    }
}

/// Tier 1 (cross-platform) options for [`SocketSetup`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommonSocketSetup {
    /// On/off socket flags.
    pub flags: SocketFlags,
    /// Address/port reuse intent before `bind`.
    pub reuse: Option<ReuseMode>,
    /// Explicit `IPV6_V6ONLY` setting (`Some(true)` restricts to IPv6,
    /// `Some(false)` requests dual-stack, `None` keeps the system default).
    pub ipv6_v6only: Option<bool>,
    /// Kernel receive buffer size hint (`SO_RCVBUF`).
    pub recv_buffer: Option<NonZeroU32>,
    /// Kernel send buffer size hint (`SO_SNDBUF`).
    pub send_buffer: Option<NonZeroU32>,
    /// Close linger policy (`SO_LINGER`).
    pub linger: Option<Linger>,
    /// Keep-alive timing (`SO_KEEPALIVE` + `TCP_KEEP*`).
    pub keepalive: Option<KeepAlive>,
    /// IPv4 unicast TTL (`IP_TTL`).
    pub ttl: Option<u8>,
    /// IPv6 unicast hop limit (`IPV6_UNICAST_HOPS`).
    pub hop_limit: Option<u8>,
    /// IPv4 type-of-service / DSCP byte (`IP_TOS`).
    pub tos: Option<u8>,
    /// IPv6 traffic class (`IPV6_TCLASS`).
    pub traffic_class: Option<u8>,
    /// Whether outgoing IPv4 multicast packets loop back locally
    /// (`IP_MULTICAST_LOOP`).
    pub multicast_loop_v4: Option<bool>,
    /// Whether outgoing IPv6 multicast packets loop back locally
    /// (`IPV6_MULTICAST_LOOP`).
    pub multicast_loop_v6: Option<bool>,
    /// IPv4 multicast TTL (`IP_MULTICAST_TTL`).
    pub multicast_ttl_v4: Option<u8>,
    /// IPv6 multicast hop limit (`IPV6_MULTICAST_HOPS`).
    pub multicast_hops_v6: Option<u8>,
    /// Outgoing interface address for IPv4 multicast (`IP_MULTICAST_IF`).
    pub multicast_if_v4: Option<Ipv4Addr>,
    /// Outgoing interface index for IPv6 multicast (`IPV6_MULTICAST_IF`).
    pub multicast_if_v6: Option<u32>,
    /// Multicast group membership to join (`IP_ADD_MEMBERSHIP` /
    /// `IPV6_ADD_MEMBERSHIP`).
    pub multicast_join: Option<MulticastMembership>,
    /// UDP segmentation offload payload size (`UDP_SEGMENT` on Linux,
    /// `UDP_SEND_MSG_SIZE` on Windows).
    pub udp_gso_size: Option<NonZeroU16>,
}

impl CommonSocketSetup {
    /// An empty setup leaving all options at system defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flags: SocketFlags::empty(),
            reuse: None,
            ipv6_v6only: None,
            recv_buffer: None,
            send_buffer: None,
            linger: None,
            keepalive: None,
            ttl: None,
            hop_limit: None,
            tos: None,
            traffic_class: None,
            multicast_loop_v4: None,
            multicast_loop_v6: None,
            multicast_ttl_v4: None,
            multicast_hops_v6: None,
            multicast_if_v4: None,
            multicast_if_v6: None,
            multicast_join: None,
            udp_gso_size: None,
        }
    }
}

/// Tier 1 (cross-platform) options for [`AcceptSetup`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommonAcceptSetup {
    /// On/off socket flags.
    pub flags: AcceptFlags,
    /// Kernel receive buffer size hint (`SO_RCVBUF`).
    pub recv_buffer: Option<NonZeroU32>,
    /// Kernel send buffer size hint (`SO_SNDBUF`).
    pub send_buffer: Option<NonZeroU32>,
    /// Close linger policy (`SO_LINGER`).
    pub linger: Option<Linger>,
    /// Keep-alive timing (`SO_KEEPALIVE` + `TCP_KEEP*`).
    pub keepalive: Option<KeepAlive>,
    /// IPv4 unicast TTL (`IP_TTL`).
    pub ttl: Option<u8>,
    /// IPv6 unicast hop limit (`IPV6_UNICAST_HOPS`).
    pub hop_limit: Option<u8>,
    /// IPv4 type-of-service / DSCP byte (`IP_TOS`).
    pub tos: Option<u8>,
    /// IPv6 traffic class (`IPV6_TCLASS`).
    pub traffic_class: Option<u8>,
}

impl CommonAcceptSetup {
    /// An empty setup leaving all options at inherited/system defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flags: AcceptFlags::empty(),
            recv_buffer: None,
            send_buffer: None,
            linger: None,
            keepalive: None,
            ttl: None,
            hop_limit: None,
            tos: None,
            traffic_class: None,
        }
    }
}

/// Tier 1 (cross-platform) options for [`ConnectSetup`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommonConnectSetup {
    /// On/off socket flags.
    pub flags: ConnectFlags,
    /// Kernel receive buffer size hint (`SO_RCVBUF`).
    pub recv_buffer: Option<NonZeroU32>,
    /// Kernel send buffer size hint (`SO_SNDBUF`).
    pub send_buffer: Option<NonZeroU32>,
    /// Close linger policy (`SO_LINGER`).
    pub linger: Option<Linger>,
    /// Keep-alive timing (`SO_KEEPALIVE` + `TCP_KEEP*`).
    pub keepalive: Option<KeepAlive>,
    /// IPv4 unicast TTL (`IP_TTL`).
    pub ttl: Option<u8>,
    /// IPv6 unicast hop limit (`IPV6_UNICAST_HOPS`).
    pub hop_limit: Option<u8>,
    /// IPv4 type-of-service / DSCP byte (`IP_TOS`).
    pub tos: Option<u8>,
    /// IPv6 traffic class (`IPV6_TCLASS`).
    pub traffic_class: Option<u8>,
    /// UDP segmentation offload payload size (`UDP_SEGMENT` on Linux,
    /// `UDP_SEND_MSG_SIZE` on Windows).
    pub udp_gso_size: Option<NonZeroU16>,
}

impl CommonConnectSetup {
    /// An empty setup leaving all options at system defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flags: ConnectFlags::empty(),
            recv_buffer: None,
            send_buffer: None,
            linger: None,
            keepalive: None,
            ttl: None,
            hop_limit: None,
            tos: None,
            traffic_class: None,
            udp_gso_size: None,
        }
    }
}

/// Three-tier setup applied to a newly created socket before `bind` or
/// `listen`.
///
/// Construct via [`Default::default`] or [`SocketSetup::new`] and mutate the
/// tiers needed; family and system fields exist only on their matching targets.
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), derive(PartialEq, Eq))]
pub struct SocketSetup<'a> {
    /// Tier 1 options present on every target.
    pub common: CommonSocketSetup,
    /// Tier 2 Unix options.
    #[cfg(unix)]
    pub unix: unix::UnixSocketSetup,
    /// Tier 2 Windows options.
    #[cfg(windows)]
    pub windows: windows::WindowsSocketSetup,
    /// Tier 3 Linux options.
    #[cfg(target_os = "linux")]
    pub linux: linux::LinuxSocketSetup<'a>,
    /// Tier 3 `FreeBSD` options.
    #[cfg(target_os = "freebsd")]
    pub freebsd: freebsd::FreeBsdSocketSetup,
    /// Tier 3 `DragonFly` options.
    #[cfg(target_os = "dragonfly")]
    pub dragonfly: dragonfly::DragonFlySocketSetup,
    /// Tier 3 Apple options.
    #[cfg(target_vendor = "apple")]
    pub apple: apple::AppleSocketSetup,
    _lifetime: PhantomData<&'a ()>,
}

impl SocketSetup<'_> {
    /// An empty setup leaving every option untouched.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: CommonSocketSetup::new(),
            #[cfg(unix)]
            unix: unix::UnixSocketSetup::new(),
            #[cfg(windows)]
            windows: windows::WindowsSocketSetup::new(),
            #[cfg(target_os = "linux")]
            linux: linux::LinuxSocketSetup::new(),
            #[cfg(target_os = "freebsd")]
            freebsd: freebsd::FreeBsdSocketSetup::new(),
            #[cfg(target_os = "dragonfly")]
            dragonfly: dragonfly::DragonFlySocketSetup::new(),
            #[cfg(target_vendor = "apple")]
            apple: apple::AppleSocketSetup::new(),
            _lifetime: PhantomData,
        }
    }
}

/// Three-tier setup applied to an accepted connection socket before its
/// completion reports it.
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AcceptSetup {
    /// Tier 1 options present on every target.
    pub common: CommonAcceptSetup,
    /// Tier 2 Unix options.
    #[cfg(unix)]
    pub unix: unix::UnixAcceptSetup,
    /// Tier 2 Windows options.
    #[cfg(windows)]
    pub windows: windows::WindowsAcceptSetup,
    /// Tier 3 Linux options.
    #[cfg(target_os = "linux")]
    pub linux: linux::LinuxAcceptSetup,
    /// Tier 3 `FreeBSD` options.
    #[cfg(target_os = "freebsd")]
    pub freebsd: freebsd::FreeBsdAcceptSetup,
    /// Tier 3 `DragonFly` options.
    #[cfg(target_os = "dragonfly")]
    pub dragonfly: dragonfly::DragonFlyAcceptSetup,
    /// Tier 3 Apple options.
    #[cfg(target_vendor = "apple")]
    pub apple: apple::AppleAcceptSetup,
}

impl AcceptSetup {
    /// An empty setup leaving every option untouched.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: CommonAcceptSetup::new(),
            #[cfg(unix)]
            unix: unix::UnixAcceptSetup::new(),
            #[cfg(windows)]
            windows: windows::WindowsAcceptSetup::new(),
            #[cfg(target_os = "linux")]
            linux: linux::LinuxAcceptSetup::new(),
            #[cfg(target_os = "freebsd")]
            freebsd: freebsd::FreeBsdAcceptSetup::new(),
            #[cfg(target_os = "dragonfly")]
            dragonfly: dragonfly::DragonFlyAcceptSetup::new(),
            #[cfg(target_vendor = "apple")]
            apple: apple::AppleAcceptSetup::new(),
        }
    }
}

/// Three-tier setup applied to a connecting socket.
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectSetup {
    /// Tier 1 options present on every target.
    pub common: CommonConnectSetup,
    /// Tier 2 Unix options.
    #[cfg(unix)]
    pub unix: unix::UnixConnectSetup,
    /// Tier 2 Windows options.
    #[cfg(windows)]
    pub windows: windows::WindowsConnectSetup,
    /// Tier 3 Linux options.
    #[cfg(target_os = "linux")]
    pub linux: linux::LinuxConnectSetup,
    /// Tier 3 `FreeBSD` options.
    #[cfg(target_os = "freebsd")]
    pub freebsd: freebsd::FreeBsdConnectSetup,
    /// Tier 3 `DragonFly` options.
    #[cfg(target_os = "dragonfly")]
    pub dragonfly: dragonfly::DragonFlyConnectSetup,
    /// Tier 3 Apple options.
    #[cfg(target_vendor = "apple")]
    pub apple: apple::AppleConnectSetup,
}

impl ConnectSetup {
    /// An empty setup leaving every option untouched.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: CommonConnectSetup::new(),
            #[cfg(unix)]
            unix: unix::UnixConnectSetup::new(),
            #[cfg(windows)]
            windows: windows::WindowsConnectSetup::new(),
            #[cfg(target_os = "linux")]
            linux: linux::LinuxConnectSetup::new(),
            #[cfg(target_os = "freebsd")]
            freebsd: freebsd::FreeBsdConnectSetup::new(),
            #[cfg(target_os = "dragonfly")]
            dragonfly: dragonfly::DragonFlyConnectSetup::new(),
            #[cfg(target_vendor = "apple")]
            apple: apple::AppleConnectSetup::new(),
        }
    }
}

/// An option for a registered socket, set by one system call. All are for TCP, except the
/// Linux options that name another socket family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketOption {
    /// Enable or disable `TCP_NODELAY`.
    TcpNoDelay(bool),
    /// Enable or disable keep-alive probes (`SO_KEEPALIVE`), with the
    /// system's default timing.
    KeepAlive(bool),
    /// Close lingering (`SO_LINGER`).
    Linger(Linger),
    /// Kernel receive buffer size hint (`SO_RCVBUF`).
    RecvBuffer(NonZeroU32),
    /// Kernel send buffer size hint (`SO_SNDBUF`).
    SendBuffer(NonZeroU32),
    /// IPv4 unicast TTL (`IP_TTL`).
    Ttl(u8),
    /// IPv6 unicast hop limit (`IPV6_UNICAST_HOPS`); an IPv4 socket fails
    /// with the kernel's error.
    HopLimit(u8),
    /// IPv4 type-of-service / DSCP byte (`IP_TOS`).
    Tos(u8),
    /// IPv6 traffic class (`IPV6_TCLASS`); an IPv4 socket fails with the
    /// kernel's error.
    TrafficClass(u8),
    /// A tier 2 option of Unix systems. One without a route on this system
    /// fails with [`ErrorKind::Unsupported`].
    #[cfg(unix)]
    Unix(unix::UnixOption),
    /// A tier 2 option of Windows.
    #[cfg(windows)]
    Windows(windows::WindowsOption),
    /// A tier 3 option of Linux.
    #[cfg(target_os = "linux")]
    Linux(linux::LinuxOption),
    /// A tier 3 option of FreeBSD.
    #[cfg(target_os = "freebsd")]
    FreeBsd(freebsd::FreeBsdOption),
    /// A tier 3 option of Apple systems.
    #[cfg(target_vendor = "apple")]
    Apple(apple::AppleOption),
}

/// Validates and copies a short ASCII/UTF-8 option name into a fixed NUL-padded
/// array of capacity `CAP`.
#[cfg(unix)]
fn copy_fixed_name<const CAP: usize>(
    name: &str,
    allow_empty: bool,
) -> Result<([u8; CAP], u8), Error> {
    let bytes = name.as_bytes();
    if (!allow_empty && bytes.is_empty()) || bytes.len() >= CAP || bytes.contains(&0) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let len = u8::try_from(bytes.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut buf = [0_u8; CAP];
    for (dst, &src) in buf.iter_mut().zip(bytes) {
        *dst = src;
    }
    Ok((buf, len))
}

/// Tier 2 Unix socket options.
#[cfg(unix)]
pub mod unix {
    use core::num::NonZeroU32;
    use core::str::FromStr;
    use core::time::Duration;

    use bitflags::bitflags;

    use super::copy_fixed_name;
    use crate::error::Error;

    /// Maximum TCP congestion algorithm name length (`TCP_CA_NAME_MAX` = 16).
    const CONGESTION_NAME_CAP: usize = 16;

    /// Validated TCP congestion-control algorithm name (`TCP_CONGESTION`).
    ///
    /// Stored inline so setups remain `'static` and `Copy`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct CongestionAlgorithm {
        bytes: [u8; CONGESTION_NAME_CAP],
        len: u8,
    }

    impl CongestionAlgorithm {
        /// Validates and constructs a congestion algorithm name (1 to 15 bytes,
        /// with no interior NUL).
        ///
        /// # Errors
        ///
        /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput) if `name` is empty, exceeds 15 bytes,
        /// or contains a NUL byte.
        pub fn new(name: &str) -> Result<Self, Error> {
            let (bytes, len) = copy_fixed_name(name, false)?;
            Ok(Self { bytes, len })
        }

        /// The algorithm name as a string slice.
        #[must_use]
        pub fn as_str(&self) -> &str {
            let slice = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
            core::str::from_utf8(slice).unwrap_or("")
        }
    }

    impl TryFrom<&str> for CongestionAlgorithm {
        type Error = Error;

        fn try_from(value: &str) -> Result<Self, Self::Error> {
            Self::new(value)
        }
    }

    impl FromStr for CongestionAlgorithm {
        type Err = Error;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            Self::new(s)
        }
    }

    bitflags! {
        /// Tier 2 Unix boolean flags for [`UnixSocketSetup`] and
        /// [`UnixConnectSetup`].
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct UnixFlags: u32 {
            /// Allow binding to a non-local or not-yet-assigned address
            /// (`IP_FREEBIND` / `IPV6_FREEBIND` on Linux, `IP_BINDANY` /
            /// `IPV6_BINDANY` on `FreeBSD`; `Unsupported` on `DragonFly`/Apple).
            const FREEBIND = 1 << 0;
            /// Enable transparent proxy routing (`IP_TRANSPARENT` /
            /// `IPV6_TRANSPARENT` on Linux; `Unsupported` elsewhere).
            const TRANSPARENT = 1 << 1;
            /// Request destination / interface packet info ancillary data
            /// (`IP_PKTINFO` / `IP_RECVDSTADDR` / `IPV6_RECVPKTINFO`).
            const PKTINFO = 1 << 2;
        }
    }

    bitflags! {
        /// Tier 2 Unix boolean flags for [`UnixAcceptSetup`].
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct UnixAcceptFlags: u32 {
            /// Request destination / interface packet info ancillary data
            /// (`IP_PKTINFO` / `IP_RECVDSTADDR` / `IPV6_RECVPKTINFO`).
            const PKTINFO = 1 << 0;
        }
    }

    /// Tier 2 Unix options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UnixSocketSetup {
        /// On/off Unix flags.
        pub flags: UnixFlags,
        /// Defer `accept` until incoming data arrives (`TCP_DEFER_ACCEPT` on
        /// Linux, `SO_ACCEPTFILTER` `"dataready"` on `FreeBSD`/`DragonFly`;
        /// `Unsupported` on Apple).
        pub defer_accept: Option<Duration>,
        /// TCP congestion-control algorithm (`TCP_CONGESTION`; Linux and
        /// `FreeBSD`, `Unsupported` on `DragonFly`/Apple).
        pub congestion: Option<CongestionAlgorithm>,
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux and Apple,
        /// `Unsupported` elsewhere).
        pub notsent_lowat: Option<u32>,
        /// Receive buffer low-water mark (`SO_RCVLOWAT`).
        pub rcvlowat: Option<NonZeroU32>,
        /// Maximum TCP segment size (`TCP_MAXSEG`).
        pub maxseg: Option<NonZeroU32>,
    }

    impl UnixSocketSetup {
        /// An empty Unix setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: UnixFlags::empty(),
                defer_accept: None,
                congestion: None,
                notsent_lowat: None,
                rcvlowat: None,
                maxseg: None,
            }
        }
    }

    /// Tier 2 Unix options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UnixAcceptSetup {
        /// On/off Unix flags.
        pub flags: UnixAcceptFlags,
        /// TCP congestion-control algorithm (`TCP_CONGESTION`; Linux and
        /// `FreeBSD`).
        pub congestion: Option<CongestionAlgorithm>,
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux and Apple).
        pub notsent_lowat: Option<u32>,
        /// Receive buffer low-water mark (`SO_RCVLOWAT`).
        pub rcvlowat: Option<NonZeroU32>,
    }

    impl UnixAcceptSetup {
        /// An empty Unix setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: UnixAcceptFlags::empty(),
                congestion: None,
                notsent_lowat: None,
                rcvlowat: None,
            }
        }
    }

    /// A tier 2 option for [`SocketOption::Unix`](super::SocketOption::Unix).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum UnixOption {
        /// Congestion control algorithm (`TCP_CONGESTION`), on Linux and
        /// FreeBSD.
        Congestion(CongestionAlgorithm),
        /// Unsent bytes below which the socket is writable
        /// (`TCP_NOTSENT_LOWAT`), on Linux and Apple systems.
        NotSentLowat(u32),
        /// Bytes that make the socket readable (`SO_RCVLOWAT`).
        RecvLowat(NonZeroU32),
        /// Maximum segment size (`TCP_MAXSEG`). Systems differ in what they
        /// accept once the socket is connected.
        MaxSegment(NonZeroU32),
    }

    /// Tier 2 Unix options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UnixConnectSetup {
        /// On/off Unix flags.
        pub flags: UnixFlags,
        /// TCP congestion-control algorithm (`TCP_CONGESTION`; Linux and
        /// `FreeBSD`).
        pub congestion: Option<CongestionAlgorithm>,
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux and Apple).
        pub notsent_lowat: Option<u32>,
        /// Receive buffer low-water mark (`SO_RCVLOWAT`).
        pub rcvlowat: Option<NonZeroU32>,
        /// Maximum TCP segment size (`TCP_MAXSEG`).
        pub maxseg: Option<NonZeroU32>,
    }

    impl UnixConnectSetup {
        /// An empty Unix setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: UnixFlags::empty(),
                congestion: None,
                notsent_lowat: None,
                rcvlowat: None,
                maxseg: None,
            }
        }
    }
}

/// Tier 2 Windows socket options.
#[cfg(windows)]
pub mod windows {
    use core::num::NonZeroU32;
    use core::time::Duration;

    use bitflags::bitflags;

    use crate::net::BluetoothProtocol;
    use crate::op::SocketDomain;

    bitflags! {
        /// Tier 2 Windows boolean flags for [`WindowsSocketSetup`] and
        /// [`WindowsConnectSetup`].
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct WindowsFlags: u32 {
            /// Fail `connect` immediately on an ICMP unreachable error
            /// (`TCP_FAIL_CONNECT_ON_ICMP_ERROR`).
            const FAIL_CONNECT_ON_ICMP_ERROR = 1 << 0;
            /// Randomize ephemeral outbound source ports (`SO_RANDOMIZE_PORT`).
            const RANDOMIZE_PORT = 1 << 1;
            /// Allow reusing outbound unicast ports (`SO_REUSE_UNICASTPORT`).
            const REUSE_UNICASTPORT = 1 << 2;
            /// Enable per-port RSS scalability hints (`SO_PORT_SCALABILITY`).
            const PORT_SCALABILITY = 1 << 3;
        }
    }

    /// Receive-side scaling CPU affinity (`SIO_CPU_AFFINITY`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CpuAffinity {
        /// Windows processor group number.
        pub group: u16,
        /// Processor number within `group`.
        pub processor: u8,
        /// Preferred NUMA node identifier.
        pub numa_node: u16,
    }

    /// Legacy Windows keep-alive configuration (`SIO_KEEPALIVE_VALS`).
    ///
    /// Prefer [`KeepAlive`](super::KeepAlive) in Tier 1 where `TCP_KEEPIDLE` is
    /// supported.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct KeepAliveVals {
        /// Whether keep-alive probes are enabled.
        pub enabled: bool,
        /// Idle duration in milliseconds before the first probe.
        pub time: Duration,
        /// Interval in milliseconds between subsequent probes.
        pub interval: Duration,
    }

    /// Tier 2 Windows options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct WindowsSocketSetup {
        /// On/off Windows flags.
        pub flags: WindowsFlags,
        /// Explicit TCP timestamps setting (`TCP_TIMESTAMPS`).
        pub tcp_timestamps: Option<bool>,
        /// Delayed-ACK frequency (`SIO_TCP_SET_ACK_FREQUENCY`).
        pub ack_frequency: Option<NonZeroU32>,
        /// Associate socket processing with a processor (`SIO_CPU_AFFINITY`).
        pub cpu_affinity: Option<CpuAffinity>,
        /// Legacy keep-alive timings (`SIO_KEEPALIVE_VALS`).
        pub keepalive_vals: Option<KeepAliveVals>,
    }

    impl WindowsSocketSetup {
        /// An empty Windows setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: WindowsFlags::empty(),
                tcp_timestamps: None,
                ack_frequency: None,
                cpu_affinity: None,
                keepalive_vals: None,
            }
        }
    }

    /// Tier 2 Windows options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct WindowsAcceptSetup {
        /// Delayed-ACK frequency (`SIO_TCP_SET_ACK_FREQUENCY`).
        pub ack_frequency: Option<NonZeroU32>,
        /// Associate socket processing with a processor (`SIO_CPU_AFFINITY`).
        pub cpu_affinity: Option<CpuAffinity>,
        /// Legacy keep-alive timings (`SIO_KEEPALIVE_VALS`).
        pub keepalive_vals: Option<KeepAliveVals>,
    }

    impl WindowsAcceptSetup {
        /// An empty Windows setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { ack_frequency: None, cpu_affinity: None, keepalive_vals: None }
        }
    }

    /// A tier 2 option for
    /// [`SocketOption::Windows`](super::SocketOption::Windows).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum WindowsOption {
        /// Segments received before an acknowledgement
        /// (`SIO_TCP_SET_ACK_FREQUENCY`). Windows 11 takes only 1.
        AckFrequency(NonZeroU32),
        /// Keep-alive probes and their timing in one call
        /// (`SIO_KEEPALIVE_VALS`).
        KeepAliveVals(KeepAliveVals),
        /// An option of a Hyper-V socket (`AF_HYPERV`).
        HyperV(HyperVOption),
        /// An option of an RFCOMM socket (`AF_BTH`), which is borrowed: an engine registers none.
        Bluetooth(BluetoothOption),
    }

    impl WindowsOption {
        /// The socket family the option belongs to, or `None` for TCP.
        pub(crate) const fn domain(self) -> Option<SocketDomain> {
            match self {
                Self::HyperV(_) => Some(SocketDomain::HyperV),
                Self::Bluetooth(_) => Some(SocketDomain::Bluetooth(BluetoothProtocol::Rfcomm)),
                Self::AckFrequency(_) | Self::KeepAliveVals(_) => None,
            }
        }
    }

    /// Options of a Hyper-V socket (`AF_HYPERV`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum HyperVOption {
        /// How long a connect waits for the peer (`HVSOCKET_CONNECT_TIMEOUT`), at most
        /// 300 seconds. Rounded up to a millisecond. Set it before connecting.
        ConnectTimeout(Duration),
        /// Keep the connection while the virtual machine is paused
        /// (`HVSOCKET_CONNECTED_SUSPEND`).
        ConnectedSuspend(bool),
    }

    /// Options of an RFCOMM socket (`AF_BTH`). Set them before connecting or listening.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum BluetoothOption {
        /// Connect and accept only authenticated devices (`SO_BTH_AUTHENTICATE`). Windows
        /// cannot turn it off again.
        Authenticate,
        /// Connect and accept only with encryption (`SO_BTH_ENCRYPT`), which needs an
        /// authenticated device. Windows cannot turn it off again.
        Encrypt,
        /// The frame size to propose (`SO_BTH_MTU`), from 23 to 1011 bytes.
        Mtu(u16),
        /// The smallest frame size to agree to (`SO_BTH_MTU_MIN`), from 23 to 1011 bytes.
        MtuMin(u16),
        /// The largest frame size to agree to (`SO_BTH_MTU_MAX`), from 23 to 1011 bytes.
        MtuMax(u16),
    }

    /// Tier 2 Windows options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct WindowsConnectSetup {
        /// On/off Windows flags.
        pub flags: WindowsFlags,
        /// Explicit TCP timestamps setting (`TCP_TIMESTAMPS`).
        pub tcp_timestamps: Option<bool>,
        /// Delayed-ACK frequency (`SIO_TCP_SET_ACK_FREQUENCY`).
        pub ack_frequency: Option<NonZeroU32>,
        /// Associate socket processing with a processor (`SIO_CPU_AFFINITY`).
        pub cpu_affinity: Option<CpuAffinity>,
        /// Legacy keep-alive timings (`SIO_KEEPALIVE_VALS`).
        pub keepalive_vals: Option<KeepAliveVals>,
    }

    impl WindowsConnectSetup {
        /// An empty Windows setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: WindowsFlags::empty(),
                tcp_timestamps: None,
                ack_frequency: None,
                cpu_affinity: None,
                keepalive_vals: None,
            }
        }
    }
}

/// Tier 3 Linux socket options, including `SO_REUSEPORT` eBPF steering.
#[cfg(target_os = "linux")]
pub mod linux {
    use core::num::NonZeroU32;
    use core::ptr::{self, NonNull};
    use core::str::FromStr;
    use core::sync::atomic::Ordering;
    use core::time::Duration;
    use std::os::fd::{AsRawFd as _, BorrowedFd};

    use bitflags::bitflags;

    use super::{BpfMapInfo, SockArrayValueKind, bpf_map_info, copy_fixed_name, map_sockopt_errno};
    use crate::error::{Error, ErrorKind};
    use crate::net::InterfaceIndex;
    use crate::num::usize_from;
    use crate::op::BorrowedDescriptor;

    /// Kernel-shared atomic counter in a `BPF_F_MMAPABLE` `BPF_MAP_TYPE_ARRAY`.
    /// The kernel's BPF program reads it with native atomic/unlocked loads, so
    /// it must stay `core::sync::atomic::AtomicU32` (AGENTS §11).
    #[allow(clippy::disallowed_types, reason = "kernel-shared eBPF mmap counter (AGENTS §11)")]
    type AtomicU32 = core::sync::atomic::AtomicU32;

    /// Maximum interface name buffer size (`IFNAMSIZ` = 16).
    const IFNAME_CAP: usize = libc::IFNAMSIZ;

    /// Validated network interface name (`SO_BINDTODEVICE`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InterfaceName {
        bytes: [u8; IFNAME_CAP],
        len: u8,
    }

    impl InterfaceName {
        /// Sentinel that clears an existing `SO_BINDTODEVICE` binding.
        pub const UNBIND: Self = Self { bytes: [0; IFNAME_CAP], len: 0 };

        /// Validates an interface name (1 to 15 bytes, with no interior NUL).
        ///
        /// # Errors
        ///
        /// [`ErrorKind::InvalidInput`] if `name` is empty, exceeds 15 bytes,
        /// or contains a NUL byte.
        pub fn new(name: &str) -> Result<Self, Error> {
            let (bytes, len) = copy_fixed_name(name, false)?;
            Ok(Self { bytes, len })
        }

        /// The interface name as a string slice (`""` for [`UNBIND`](Self::UNBIND)).
        #[must_use]
        pub fn as_str(&self) -> &str {
            let slice = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
            core::str::from_utf8(slice).unwrap_or("")
        }

        /// NUL-terminated bytes (or empty slice for [`UNBIND`](Self::UNBIND))
        /// suitable for `setsockopt(SO_BINDTODEVICE)`.
        pub(super) fn opt_bytes(&self) -> &[u8] {
            if self.len == 0 {
                return &[];
            }
            let with_nul = usize::from(self.len).saturating_add(1);
            self.bytes.get(..with_nul).unwrap_or(&[])
        }
    }

    impl TryFrom<&str> for InterfaceName {
        type Error = Error;

        fn try_from(value: &str) -> Result<Self, Self::Error> {
            Self::new(value)
        }
    }

    impl FromStr for InterfaceName {
        type Err = Error;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            Self::new(s)
        }
    }

    /// Classic BPF filter instruction (`struct sock_filter`).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct SockFilter {
        /// BPF opcode.
        pub code: u16,
        /// Jump-true offset.
        pub jt: u8,
        /// Jump-false offset.
        pub jf: u8,
        /// Generic multi-use constant.
        pub k: u32,
    }

    const _: () = {
        assert!(size_of::<SockFilter>() == size_of::<libc::sock_filter>());
        assert!(align_of::<SockFilter>() == align_of::<libc::sock_filter>());
        assert!(
            core::mem::offset_of!(SockFilter, code)
                == core::mem::offset_of!(libc::sock_filter, code)
        );
        assert!(
            core::mem::offset_of!(SockFilter, jt) == core::mem::offset_of!(libc::sock_filter, jt)
        );
        assert!(
            core::mem::offset_of!(SockFilter, jf) == core::mem::offset_of!(libc::sock_filter, jf)
        );
        assert!(
            core::mem::offset_of!(SockFilter, k) == core::mem::offset_of!(libc::sock_filter, k)
        );
    };

    /// Caller-loaded `SK_REUSEPORT` eBPF program and maps for
    /// `SO_ATTACH_REUSEPORT_EBPF` and least-loaded listener steering.
    ///
    /// Charon loads no BPF bytecode: the caller passes descriptors to the
    /// loaded program, optional `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, optional
    /// mmap-able `BPF_MAP_TYPE_ARRAY` load-counter map, and this shard's
    /// slot index.
    #[derive(Debug, Clone, Copy)]
    pub struct EbpfSteering<'a> {
        /// Loaded `BPF_PROG_TYPE_SK_REUSEPORT` program descriptor.
        pub prog: BorrowedDescriptor<'a>,
        /// Optional `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map descriptor, into
        /// whose `shard_index` charon is to insert the listening socket
        /// after `listen`. A `Socket` setup naming it is refused with
        /// [`ErrorKind::Unsupported`]. To enroll a listening socket, use
        /// [`Engine::register_reuseport_listener`](crate::engine::Engine::register_reuseport_listener).
        pub sockarray: Option<BorrowedDescriptor<'a>>,
        /// Optional `BPF_MAP_TYPE_ARRAY` (`BPF_F_MMAPABLE`, 4-byte `u32`
        /// values) map descriptor for publishing active-connection counts.
        /// A `Socket` setup naming it is refused as one naming `sockarray`
        /// is. To publish counts, pass it to
        /// [`Engine::register_reuseport_listener`](crate::engine::Engine::register_reuseport_listener).
        pub load_map: Option<BorrowedDescriptor<'a>>,
        /// Index in `sockarray` and `load_map` belonging to this shard.
        pub shard_index: u32,
    }

    /// Listener selection steering on a `SharedPort` socket group.
    #[derive(Debug, Clone, Copy)]
    pub enum Steering<'a> {
        /// Prefer the listener running on the CPU that received the packet
        /// (`SO_INCOMING_CPU`).
        IncomingCpu(u32),
        /// Attach a classic BPF program (`SO_ATTACH_REUSEPORT_CBPF`).
        Classic(&'a [SockFilter]),
        /// Attach an `SK_REUSEPORT` eBPF program (`SO_ATTACH_REUSEPORT_EBPF`)
        /// with optional socket-array and load-counter maps.
        Ebpf(EbpfSteering<'a>),
    }

    /// Reference clock for `SO_TXTIME` (`CLOCK_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum TxTimeClock {
        /// Wall-clock time (`CLOCK_REALTIME`).
        Realtime,
        /// Monotonic clock (`CLOCK_MONOTONIC`).
        Monotonic,
        /// Monotonic clock including suspend (`CLOCK_BOOTTIME`).
        Boottime,
        /// International Atomic Time (`CLOCK_TAI`).
        Tai,
    }

    impl TxTimeClock {
        pub(super) const fn to_clockid(self) -> libc::clockid_t {
            match self {
                Self::Realtime => libc::CLOCK_REALTIME,
                Self::Monotonic => libc::CLOCK_MONOTONIC,
                Self::Boottime => libc::CLOCK_BOOTTIME,
                Self::Tai => libc::CLOCK_TAI,
            }
        }
    }

    bitflags! {
        /// Behaviour flags for `SO_TXTIME` (`enum txtime_flags` in
        /// `<linux/net_tstamp.h>`).
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct TxTimeFlags: u32 {
            /// Treat transmit timestamp as a hard deadline (`SOF_TXTIME_DEADLINE_MODE`).
            const DEADLINE_MODE = 1 << 0;
            /// Queue transmission errors on the error queue (`SOF_TXTIME_REPORT_ERRORS`).
            const REPORT_ERRORS = 1 << 1;
        }
    }

    /// Earliest-TxTime-First configuration (`SO_TXTIME`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TxTime {
        /// Clock source for transmit timestamps.
        pub clock: TxTimeClock,
        /// Transmission timing flags.
        pub flags: TxTimeFlags,
    }

    bitflags! {
        /// Tier 3 Linux boolean flags.
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct LinuxFlags: u32 {
            /// Prefer busy polling over interrupt-driven wakeup
            /// (`SO_PREFER_BUSY_POLL`).
            const PREFER_BUSY_POLL = 1 << 0;
            /// Use linear retransmission timeouts on thin streams
            /// (`TCP_THIN_LINEAR_TIMEOUTS`).
            const THIN_LINEAR_TIMEOUTS = 1 << 1;
            /// Queue a software transmit timestamp for each send on the
            /// socket's error queue (`SO_TIMESTAMPING` with
            /// `SOF_TIMESTAMPING_TX_SOFTWARE`, `OPT_ID` and `OPT_TSONLY`),
            /// read with
            /// [`ReceiveControl::TransmitTimestamps`](crate::net::ReceiveControl::TransmitTimestamps).
            const TX_TIMESTAMP = 1 << 2;
        }
    }

    /// Tier 3 Linux options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct LinuxSocketSetup<'a> {
        /// On/off Linux flags.
        pub flags: LinuxFlags,
        /// Reuseport listener steering policy.
        pub steering: Option<Steering<'a>>,
        /// Busy-polling duration (`SO_BUSY_POLL`, microsecond resolution).
        pub busy_poll: Option<Duration>,
        /// Maximum packets processed per busy-poll pass (`SO_BUSY_POLL_BUDGET`).
        pub busy_poll_budget: Option<u32>,
        /// Per-socket pacing rate cap in bytes/sec (`SO_MAX_PACING_RATE`).
        pub max_pacing_rate: Option<u32>,
        /// Scheduled transmit timing (`SO_TXTIME`).
        pub txtime: Option<TxTime>,
        /// Netfilter / routing fwmark (`SO_MARK`).
        pub mark: Option<u32>,
        /// Queueing priority (`SO_PRIORITY`).
        pub priority: Option<u32>,
        /// Bind socket traffic to a specific network device (`SO_BINDTODEVICE`).
        pub bind_to_device: Option<InterfaceName>,
        /// Explicit quick-ACK mode (`TCP_QUICKACK`).
        pub quickack: Option<bool>,
        /// Maximum unacknowledged transmit timeout (`TCP_USER_TIMEOUT`).
        pub user_timeout: Option<Duration>,
        /// Explicit Nagle/cork hold (`TCP_CORK`).
        pub cork: Option<bool>,
    }

    impl LinuxSocketSetup<'_> {
        /// An empty Linux setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: LinuxFlags::empty(),
                steering: None,
                busy_poll: None,
                busy_poll_budget: None,
                max_pacing_rate: None,
                txtime: None,
                mark: None,
                priority: None,
                bind_to_device: None,
                quickack: None,
                user_timeout: None,
                cork: None,
            }
        }
    }

    /// Tier 3 Linux options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct LinuxAcceptSetup {
        /// On/off Linux flags.
        pub flags: LinuxFlags,
        /// Busy-polling duration (`SO_BUSY_POLL`, microsecond resolution).
        pub busy_poll: Option<Duration>,
        /// Maximum packets processed per busy-poll pass (`SO_BUSY_POLL_BUDGET`).
        pub busy_poll_budget: Option<u32>,
        /// Per-socket pacing rate cap in bytes/sec (`SO_MAX_PACING_RATE`).
        pub max_pacing_rate: Option<u32>,
        /// Scheduled transmit timing (`SO_TXTIME`).
        pub txtime: Option<TxTime>,
        /// Netfilter / routing fwmark (`SO_MARK`).
        pub mark: Option<u32>,
        /// Queueing priority (`SO_PRIORITY`).
        pub priority: Option<u32>,
        /// Explicit quick-ACK mode (`TCP_QUICKACK`).
        pub quickack: Option<bool>,
        /// Maximum unacknowledged transmit timeout (`TCP_USER_TIMEOUT`).
        pub user_timeout: Option<Duration>,
        /// Explicit Nagle/cork hold (`TCP_CORK`).
        pub cork: Option<bool>,
    }

    impl LinuxAcceptSetup {
        /// An empty Linux setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: LinuxFlags::empty(),
                busy_poll: None,
                busy_poll_budget: None,
                max_pacing_rate: None,
                txtime: None,
                mark: None,
                priority: None,
                quickack: None,
                user_timeout: None,
                cork: None,
            }
        }
    }

    /// A tier 3 option for [`SocketOption::Linux`](super::SocketOption::Linux).
    ///
    /// The kernel refuses some without `CAP_NET_ADMIN`: `Mark`, a `Priority`
    /// above 6, and the busy polling options when they ask for more.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum LinuxOption {
        /// Time to poll the device queue when a receive finds nothing
        /// (`SO_BUSY_POLL`). Rounded up to a microsecond.
        BusyPoll(Duration),
        /// Prefer busy polling to interrupts (`SO_PREFER_BUSY_POLL`).
        PreferBusyPoll(bool),
        /// Packets per busy poll (`SO_BUSY_POLL_BUDGET`).
        BusyPollBudget(u32),
        /// Highest send rate in bytes per second (`SO_MAX_PACING_RATE`);
        /// `u32::MAX` removes the limit.
        MaxPacingRate(u32),
        /// Routing mark (`SO_MARK`).
        Mark(u32),
        /// Queueing priority (`SO_PRIORITY`).
        Priority(u32),
        /// Acknowledge at once (`TCP_QUICKACK`). The kernel may turn it off
        /// again by itself.
        QuickAck(bool),
        /// How long sent data may stay unacknowledged (`TCP_USER_TIMEOUT`);
        /// zero restores the system's default. Rounded up to a millisecond.
        UserTimeout(Duration),
        /// Linear retransmission timeouts for thin streams
        /// (`TCP_THIN_LINEAR_TIMEOUTS`).
        ThinLinearTimeouts(bool),
        /// Hold back partial segments (`TCP_CORK`); turning it off sends them.
        Cork(bool),
        /// An option of a VM socket (`AF_VSOCK`).
        Vsock(VsockOption),
        /// An option of a netlink socket (`AF_NETLINK`).
        Netlink(NetlinkOption),
        /// An option of a TIPC socket (`AF_TIPC`).
        Tipc(TipcOption),
        /// An option of a packet socket (`AF_PACKET`).
        Packet(PacketOption),
        /// An option of a raw CAN socket (`AF_CAN`). The kernel refuses it on a CAN socket
        /// of another protocol.
        CanRaw(CanRawOption),
        /// An option of an ISO-TP socket (`AF_CAN`). The kernel refuses it on a CAN socket of
        /// another protocol and once the socket is bound.
        IsoTp(IsoTpOption),
        /// An option of a J1939 socket (`AF_CAN`). The kernel refuses it on a CAN socket of
        /// another protocol.
        J1939(J1939Option),
        /// An option of an IEEE 802.15.4 datagram socket (`AF_IEEE802154`).
        Wpan(WpanOption),
        /// An option of an L2CAP or RFCOMM socket (`AF_BLUETOOTH`).
        Bluetooth(BluetoothOption),
    }

    impl LinuxOption {
        /// The socket family the option belongs to, or `None` for TCP.
        pub(crate) const fn family(self) -> Option<rustix::net::AddressFamily> {
            use rustix::net::AddressFamily;
            match self {
                Self::Vsock(_) => Some(AddressFamily::VSOCK),
                Self::Netlink(_) => Some(AddressFamily::NETLINK),
                Self::Tipc(_) => Some(AddressFamily::TIPC),
                Self::Packet(_) => Some(AddressFamily::PACKET),
                Self::CanRaw(_) | Self::IsoTp(_) | Self::J1939(_) => Some(AddressFamily::CAN),
                Self::Wpan(_) => Some(AddressFamily::IEEE802154),
                Self::Bluetooth(_) => Some(AddressFamily::BLUETOOTH),
                Self::BusyPoll(_)
                | Self::PreferBusyPoll(_)
                | Self::BusyPollBudget(_)
                | Self::MaxPacingRate(_)
                | Self::Mark(_)
                | Self::Priority(_)
                | Self::QuickAck(_)
                | Self::UserTimeout(_)
                | Self::ThinLinearTimeouts(_)
                | Self::Cork(_) => None,
            }
        }
    }

    /// Options of a VM socket (`AF_VSOCK`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum VsockOption {
        /// Receive buffer in bytes (`SO_VM_SOCKETS_BUFFER_SIZE`). The kernel keeps it
        /// between the two limits below without an error.
        BufferSize(u64),
        /// Smallest buffer (`SO_VM_SOCKETS_BUFFER_MIN_SIZE`).
        BufferMin(u64),
        /// Largest buffer (`SO_VM_SOCKETS_BUFFER_MAX_SIZE`).
        BufferMax(u64),
        /// How long a connect waits for the peer (`SO_VM_SOCKETS_CONNECT_TIMEOUT`);
        /// zero restores the system's default. Rounded up to a microsecond.
        ConnectTimeout(Duration),
    }

    /// Options of a netlink socket (`AF_NETLINK`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum NetlinkOption {
        /// Receive the messages of a multicast group (`NETLINK_ADD_MEMBERSHIP`).
        Join(NonZeroU32),
        /// Stop receiving a multicast group (`NETLINK_DROP_MEMBERSHIP`).
        Leave(NonZeroU32),
        /// Error reports with a message and the offending attribute (`NETLINK_EXT_ACK`).
        ExtendedAck(bool),
        /// Error reports without a copy of the request (`NETLINK_CAP_ACK`).
        CapAck(bool),
        /// Refuse dump requests with unknown fields (`NETLINK_GET_STRICT_CHK`).
        StrictCheck(bool),
    }

    /// Options of a TIPC socket (`AF_TIPC`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum TipcOption {
        /// Which messages an overloaded node or link drops last (`TIPC_IMPORTANCE`).
        Importance(TipcImportance),
        /// How long a connect waits for the peer (`TIPC_CONN_TIMEOUT`). Rounded up to a
        /// millisecond.
        ConnectTimeout(Duration),
    }

    /// Options of a packet socket (`AF_PACKET`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum PacketOption {
        /// Have an interface accept more frames (`PACKET_ADD_MEMBERSHIP`). It ends with
        /// [`PacketOption::Leave`] or when the socket closes.
        Join(InterfaceIndex, PacketMembership),
        /// Undo one [`PacketOption::Join`] (`PACKET_DROP_MEMBERSHIP`). The kernel accepts it
        /// without effect if there was none.
        Leave(InterfaceIndex, PacketMembership),
        /// Send past the interface's queueing discipline (`PACKET_QDISC_BYPASS`). Traffic
        /// shaping does not see these frames, and a full device queue drops them.
        QdiscBypass(bool),
        /// Do not receive frames that this machine sends (`PACKET_IGNORE_OUTGOING`).
        IgnoreOutgoing(bool),
    }

    /// Which frames an interface accepts beyond its own.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum PacketMembership {
        /// All of them (`PACKET_MR_PROMISC`).
        Promiscuous,
        /// All multicast frames (`PACKET_MR_ALLMULTI`).
        AllMulticast,
        /// One Ethernet multicast address (`PACKET_MR_MULTICAST`).
        Multicast([u8; 6]),
    }

    /// Options of a raw CAN socket (`include/uapi/linux/can/raw.h`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum CanRawOption {
        /// Which error classes arrive as error frames (`CAN_RAW_ERR_FILTER`); zero for none.
        ErrorFilter(u32),
        /// Give sent frames to the other sockets of this machine (`CAN_RAW_LOOPBACK`).
        Loopback(bool),
        /// Receive the socket's own frames too (`CAN_RAW_RECV_OWN_MSGS`). It needs
        /// [`CanRawOption::Loopback`].
        ReceiveOwn(bool),
        /// Send and receive CAN FD frames (`CAN_RAW_FD_FRAMES`).
        FdFrames(bool),
        /// Take only frames that pass every filter, not any (`CAN_RAW_JOIN_FILTERS`).
        JoinFilters(bool),
    }

    /// Options of an ISO-TP socket (`include/uapi/linux/can/isotp.h`).
    ///
    /// The mode flags of `CAN_ISOTP_OPTS` are left out: `quic::CanLink` relies on them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum IsoTpOption {
        /// What the socket asks of a sender (`CAN_ISOTP_RECV_FC`).
        FlowControl {
            /// Frames the sender may send before it waits again; zero for all of them.
            block_size: u8,
            /// The `STmin` byte: least time between frames, encoded as in ISO 15765-2.
            separation: u8,
            /// Wait frames to accept in a row when sending; zero for none.
            max_wait_frames: u8,
        },
        /// The CAN frames that carry the messages (`CAN_ISOTP_LL_OPTS`).
        Frames(IsoTpFrames),
    }

    /// The CAN frames that carry ISO-TP messages.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum IsoTpFrames {
        /// Classic frames of 8 bytes, the kernel's default.
        Classic,
        /// CAN FD frames.
        Fd {
            /// Bytes per frame: 8, 12, 16, 20, 24, 32, 48 or 64. The kernel refuses others.
            length: u8,
            /// Send the data at the faster bit rate (`CANFD_BRS`).
            bit_rate_switch: bool,
        },
    }

    /// Options of a J1939 socket (`include/uapi/linux/can/j1939.h`).
    ///
    /// `SO_J1939_PROMISC` is left out: `quic::CanLink` relies on it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum J1939Option {
        /// Priority of sent messages, 0 (first) to 7 (`SO_J1939_SEND_PRIO`). Values below 2
        /// need `CAP_NET_ADMIN`.
        SendPriority(u8),
    }

    /// Options of an IEEE 802.15.4 datagram socket (`include/net/af_ieee802154.h`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum WpanOption {
        /// Ask the receiver to acknowledge each frame (`WPAN_WANTACK`).
        RequestAck(bool),
        /// Whether to secure sent frames (`WPAN_SECURITY`). It needs `CAP_NET_ADMIN` or
        /// `CAP_NET_RAW`.
        Security(WpanSecurity),
        /// Security level of sent frames, 0 to 7, or `None` for the interface's
        /// (`WPAN_SECURITY_LEVEL`). It needs the same capabilities.
        SecurityLevel(Option<u8>),
    }

    /// Whether an IEEE 802.15.4 socket secures the frames it sends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum WpanSecurity {
        /// As the interface is configured.
        Interface,
        /// Always.
        On,
        /// Never.
        Off,
    }

    /// Options of a Bluetooth socket (`include/net/bluetooth/bluetooth.h`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum BluetoothOption {
        /// The least security of the connection (`BT_SECURITY`).
        Security(BluetoothSecurity),
        /// Largest record to receive on L2CAP over Bluetooth LE (`BT_RCVMTU`). Bind the
        /// socket to an LE address first.
        ReceiveMtu(u16),
        /// Largest record to send on L2CAP over Bluetooth LE (`BT_SNDMTU`). Bind the socket to
        /// an LE address first, and set it before connecting. Older kernels refuse it.
        SendMtu(u16),
        /// Largest record to receive on L2CAP over classic Bluetooth (`L2CAP_OPTIONS`). Set it
        /// before connecting.
        ClassicReceiveMtu(u16),
        /// Let an accepted connection wait for the first receive before the peer learns that it
        /// is accepted (`BT_DEFER_SETUP`). Set it on a bound or listening socket.
        DeferSetup(bool),
    }

    /// The least security a Bluetooth connection must have.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum BluetoothSecurity {
        /// `BT_SECURITY_LOW`: none required, the kernel's default.
        Low,
        /// `BT_SECURITY_MEDIUM`: encrypted.
        Medium,
        /// `BT_SECURITY_HIGH`: encrypted, with an authenticated key.
        High,
        /// `BT_SECURITY_FIPS`: as `High`, with Secure Connections and a 128-bit key.
        Fips,
    }

    /// Importance of the messages a TIPC socket sends (`include/uapi/linux/tipc.h`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[repr(u32)]
    pub enum TipcImportance {
        /// `TIPC_LOW_IMPORTANCE`, the kernel's default.
        Low = 0,
        /// `TIPC_MEDIUM_IMPORTANCE`.
        Medium = 1,
        /// `TIPC_HIGH_IMPORTANCE`.
        High = 2,
        /// `TIPC_CRITICAL_IMPORTANCE`.
        Critical = 3,
    }

    impl TipcImportance {
        #[expect(clippy::as_conversions, reason = "reads the enum's own discriminant")]
        pub(crate) const fn raw(self) -> u32 {
            self as u32
        }
    }

    /// Tier 3 Linux options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct LinuxConnectSetup {
        /// On/off Linux flags.
        pub flags: LinuxFlags,
        /// Busy-polling duration (`SO_BUSY_POLL`, microsecond resolution).
        pub busy_poll: Option<Duration>,
        /// Maximum packets processed per busy-poll pass (`SO_BUSY_POLL_BUDGET`).
        pub busy_poll_budget: Option<u32>,
        /// Per-socket pacing rate cap in bytes/sec (`SO_MAX_PACING_RATE`).
        pub max_pacing_rate: Option<u32>,
        /// Scheduled transmit timing (`SO_TXTIME`).
        pub txtime: Option<TxTime>,
        /// Netfilter / routing fwmark (`SO_MARK`).
        pub mark: Option<u32>,
        /// Queueing priority (`SO_PRIORITY`).
        pub priority: Option<u32>,
        /// Bind socket traffic to a specific network device (`SO_BINDTODEVICE`).
        pub bind_to_device: Option<InterfaceName>,
        /// Explicit quick-ACK mode (`TCP_QUICKACK`).
        pub quickack: Option<bool>,
        /// Maximum unacknowledged transmit timeout (`TCP_USER_TIMEOUT`).
        pub user_timeout: Option<Duration>,
        /// Explicit Nagle/cork hold (`TCP_CORK`).
        pub cork: Option<bool>,
    }

    impl LinuxConnectSetup {
        /// An empty Linux setup.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                flags: LinuxFlags::empty(),
                busy_poll: None,
                busy_poll_budget: None,
                max_pacing_rate: None,
                txtime: None,
                mark: None,
                priority: None,
                bind_to_device: None,
                quickack: None,
                user_timeout: None,
                cork: None,
            }
        }
    }

    /// `BPF_MAP_UPDATE_ELEM` command number from `enum bpf_cmd`
    /// (`include/uapi/linux/bpf.h`).
    const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
    /// Refuse an occupied key (`BPF_NOEXIST`, `include/uapi/linux/bpf.h`).
    const BPF_NOEXIST: u64 = 1;

    /// Map-element arm of `union bpf_attr` (`include/uapi/linux/bpf.h`), used by
    /// `BPF_MAP_UPDATE_ELEM`.
    #[repr(C, align(8))]
    struct BpfMapElemAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    const _: () = {
        assert!(size_of::<BpfMapElemAttr>() == 32);
        assert!(align_of::<BpfMapElemAttr>() == 8);
        assert!(core::mem::offset_of!(BpfMapElemAttr, map_fd) == 0);
        assert!(core::mem::offset_of!(BpfMapElemAttr, key) == 8);
        assert!(core::mem::offset_of!(BpfMapElemAttr, value) == 16);
        assert!(core::mem::offset_of!(BpfMapElemAttr, flags) == 24);
    };

    /// Inserts a listening socket `listener` into `sockarray[shard_index]` via
    /// `bpf(BPF_MAP_UPDATE_ELEM)`.
    ///
    /// Validates metadata on the map descriptor first so
    /// wrong map types, sizes, or out-of-range shard indices fail with
    /// [`ErrorKind::InvalidInput`]. An occupied shard keeps its listener.
    pub(crate) fn insert_reuseport_listener(
        sockarray: BorrowedFd<'_>,
        shard_index: u32,
        listener: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        let info = bpf_map_info(sockarray)?;
        let kind = info.validate_sockarray(shard_index)?;
        let map_fd = u32::try_from(sockarray.as_raw_fd())
            .map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        let listener_fd = u32::try_from(listener.as_raw_fd())
            .map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        let key = shard_index;
        let val32 = listener_fd;
        let val64 = u64::from(listener_fd);
        let value_addr = match kind {
            SockArrayValueKind::Fd32 => (&raw const val32).expose_provenance(),
            SockArrayValueKind::Fd64 => (&raw const val64).expose_provenance(),
        };
        let attr = BpfMapElemAttr {
            map_fd,
            _pad: 0,
            key: u64::try_from((&raw const key).expose_provenance())
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            value: u64::try_from(value_addr).map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            flags: BPF_NOEXIST,
        };
        let cmd = libc::c_long::from(BPF_MAP_UPDATE_ELEM);
        let sysno = libc::c_long::from(libc::SYS_bpf);
        // SAFETY: the kernel validates that sockarray is a map. Its immutable
        // metadata supplies the 4-byte key and 4- or 8-byte value widths.
        // The matching stack objects and both borrowed fds live through the call.
        let ret =
            unsafe { libc::syscall(sysno, cmd, &raw const attr, size_of::<BpfMapElemAttr>()) };
        if ret == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error().into())
    }

    /// Mapped atomic `u32` counter slot inside a `BPF_F_MMAPABLE`
    /// `BPF_MAP_TYPE_ARRAY` for publishing a shard's active connection count.
    #[derive(Debug)]
    pub(crate) struct CounterSlot {
        base: NonNull<core::ffi::c_void>,
        len: usize,
        offset: usize,
    }

    impl CounterSlot {
        /// Validates `map_fd` and maps the page(s)
        /// covering `shard_index`.
        pub(crate) fn map(map_fd: BorrowedFd<'_>, shard_index: u32) -> Result<Self, Error> {
            let info = bpf_map_info(map_fd)?;
            let offset = info.validate_load_map(shard_index)?;
            let slot_end = offset
                .checked_add(size_of::<AtomicU32>())
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            let page_size = rustix::param::page_size();
            page_size.is_power_of_two().ok_or(Error::new(ErrorKind::Other))?;
            let mapped_len = slot_end
                .checked_next_multiple_of(page_size)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            // SAFETY: a fresh shared mapping at a kernel-chosen address aliases
            // no existing Rust allocation.
            let raw = unsafe {
                rustix::mm::mmap(
                    ptr::null_mut(),
                    mapped_len,
                    rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
                    rustix::mm::MapFlags::SHARED,
                    map_fd,
                    0,
                )
            }
            .map_err(map_sockopt_errno)?;
            let base = NonNull::new(raw).ok_or(Error::new(ErrorKind::Other))?;
            Ok(Self { base, len: mapped_len, offset })
        }

        fn counter(&self) -> &AtomicU32 {
            let ptr = self.base.as_ptr().wrapping_byte_add(self.offset).cast::<AtomicU32>();
            // SAFETY: `self.base..self.base + self.len` is an active
            // `MAP_SHARED` mapping of `BPF_MAP_TYPE_ARRAY`, `self.offset` is an
            // 8-byte-aligned stride inside `self.len` (validated at `map`), and
            // `&AtomicU32` permits concurrent shared access with the kernel.
            unsafe { &*ptr }
        }

        /// Publishes the shard's current active connection count.
        ///
        /// Uses `Ordering::Relaxed`: the counter is an advisory hint read by the
        /// eBPF reuseport program without cross-thread synchronization.
        pub(crate) fn store(&self, active_connections: u32) {
            self.counter().store(active_connections, Ordering::Relaxed);
        }
    }

    impl Drop for CounterSlot {
        fn drop(&mut self) {
            // SAFETY: `self.base..self.base + self.len` was mapped in
            // `CounterSlot::map` and no reference from `counter()` outlives `&self`.
            let unmapped = unsafe { rustix::mm::munmap(self.base.as_ptr(), self.len) };
            // Failing to unmap leaks address space, nothing worse.
            unmapped.ok();
        }
    }

    impl BpfMapInfo {
        /// Checks that this metadata describes a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`
        /// containing `shard_index` and returns whether values are 32- or 64-bit
        /// descriptors.
        pub(super) const fn validate_sockarray(
            self,
            shard_index: u32,
        ) -> Result<SockArrayValueKind, Error> {
            /// `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` (`include/uapi/linux/bpf.h`).
            const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;
            if self.map_type != BPF_MAP_TYPE_REUSEPORT_SOCKARRAY
                || self.key_size != 4
                || shard_index >= self.max_entries
            {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            match self.value_size {
                4 => Ok(SockArrayValueKind::Fd32),
                8 => Ok(SockArrayValueKind::Fd64),
                _ => Err(Error::new(ErrorKind::InvalidInput)),
            }
        }

        /// Checks that this metadata describes an mmap-able `BPF_MAP_TYPE_ARRAY`
        /// of `u32` values containing `shard_index` and returns its byte offset.
        pub(super) fn validate_load_map(self, shard_index: u32) -> Result<usize, Error> {
            /// `BPF_MAP_TYPE_ARRAY` (`include/uapi/linux/bpf.h`).
            const BPF_MAP_TYPE_ARRAY: u32 = 2;
            /// `BPF_F_MMAPABLE` (`include/uapi/linux/bpf.h`).
            const BPF_F_MMAPABLE: u32 = 1 << 10;
            /// Linux `array_map_alloc` rounds element stride up to 8 bytes.
            const ELEM_STRIDE: usize = 8;

            if self.map_type != BPF_MAP_TYPE_ARRAY
                || self.key_size != 4
                || self.value_size != 4
                || (self.map_flags & BPF_F_MMAPABLE) == 0
                || shard_index >= self.max_entries
            {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            usize_from(shard_index)
                .checked_mul(ELEM_STRIDE)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput))
        }
    }
}

/// Tier 3 `FreeBSD` socket options.
#[cfg(target_os = "freebsd")]
pub mod freebsd {
    use core::str::FromStr;

    use super::copy_fixed_name;
    use crate::error::Error;

    /// Maximum TCP function block name length (`TCP_FUNCTION_NAME_LEN_MAX` = 32).
    const FUNCTION_NAME_CAP: usize = 32;

    /// Validated `FreeBSD` TCP stack function block name (`TCP_FUNCTION_BLK`),
    /// such as `"rack"` or `"bbr"`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TcpFunctionBlock {
        bytes: [u8; FUNCTION_NAME_CAP],
        len: u8,
    }

    impl TcpFunctionBlock {
        /// Validates and constructs a TCP function block name (1 to 31 bytes,
        /// with no interior NUL).
        ///
        /// # Errors
        ///
        /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput) if `name` is empty, exceeds 31 bytes,
        /// or contains a NUL byte.
        pub fn new(name: &str) -> Result<Self, Error> {
            let (bytes, len) = copy_fixed_name(name, false)?;
            Ok(Self { bytes, len })
        }

        /// The function block name as a string slice.
        #[must_use]
        pub fn as_str(&self) -> &str {
            let slice = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
            core::str::from_utf8(slice).unwrap_or("")
        }

        pub(super) const fn raw_bytes(&self) -> [u8; FUNCTION_NAME_CAP] {
            self.bytes
        }
    }

    impl TryFrom<&str> for TcpFunctionBlock {
        type Error = Error;

        fn try_from(value: &str) -> Result<Self, Self::Error> {
            Self::new(value)
        }
    }

    impl FromStr for TcpFunctionBlock {
        type Err = Error;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            Self::new(s)
        }
    }

    /// Tier 3 `FreeBSD` options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FreeBsdSocketSetup {
        /// Alternative TCP stack (`TCP_FUNCTION_BLK`).
        pub function_block: Option<TcpFunctionBlock>,
        /// Routing table / FIB index (`SO_SETFIB`).
        pub fib: Option<u32>,
        /// Packet filter cookie (`SO_USER_COOKIE`).
        pub user_cookie: Option<u32>,
    }

    impl FreeBsdSocketSetup {
        /// An empty `FreeBSD` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { function_block: None, fib: None, user_cookie: None }
        }
    }

    /// Tier 3 `FreeBSD` options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FreeBsdAcceptSetup {
        /// Alternative TCP stack (`TCP_FUNCTION_BLK`).
        pub function_block: Option<TcpFunctionBlock>,
        /// Packet filter cookie (`SO_USER_COOKIE`).
        pub user_cookie: Option<u32>,
    }

    impl FreeBsdAcceptSetup {
        /// An empty `FreeBSD` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { function_block: None, user_cookie: None }
        }
    }

    /// A tier 3 option for
    /// [`SocketOption::FreeBsd`](super::SocketOption::FreeBsd).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FreeBsdOption {
        /// TCP stack (`TCP_FUNCTION_BLK`).
        FunctionBlock(TcpFunctionBlock),
        /// Value that `ipfw` and `dummynet` can match (`SO_USER_COOKIE`).
        UserCookie(u32),
        /// An option of an L2CAP socket (`AF_BLUETOOTH`).
        L2cap(L2capOption),
    }

    /// Options of an L2CAP socket. The kernel refuses them once the socket connects.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum L2capOption {
        /// Largest record to receive (`SO_L2CAP_IMTU`).
        ReceiveMtu(u16),
        /// The flush timeout of the L2CAP configuration, in its units (`SO_L2CAP_FLUSH`).
        FlushTimeout(u16),
        /// Wait for encryption when connecting (`SO_L2CAP_ENCRYPTED`).
        Encrypted(bool),
    }

    /// Tier 3 `FreeBSD` options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FreeBsdConnectSetup {
        /// Alternative TCP stack (`TCP_FUNCTION_BLK`).
        pub function_block: Option<TcpFunctionBlock>,
        /// Routing table / FIB index (`SO_SETFIB`).
        pub fib: Option<u32>,
        /// Packet filter cookie (`SO_USER_COOKIE`).
        pub user_cookie: Option<u32>,
    }

    impl FreeBsdConnectSetup {
        /// An empty `FreeBSD` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { function_block: None, fib: None, user_cookie: None }
        }
    }
}

/// Tier 3 `DragonFly` BSD socket options.
///
/// `SO_REUSEPORT` is the route of [`ReuseMode::SharedPort`](super::ReuseMode::SharedPort);
/// no system-only options are catalogued yet.
#[cfg(target_os = "dragonfly")]
pub mod dragonfly {
    /// Tier 3 `DragonFly` options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct DragonFlySocketSetup {
        _private: (),
    }

    impl DragonFlySocketSetup {
        /// An empty `DragonFly` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { _private: () }
        }
    }

    /// Tier 3 `DragonFly` options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct DragonFlyAcceptSetup {
        _private: (),
    }

    impl DragonFlyAcceptSetup {
        /// An empty `DragonFly` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { _private: () }
        }
    }

    /// Tier 3 `DragonFly` options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct DragonFlyConnectSetup {
        _private: (),
    }

    impl DragonFlyConnectSetup {
        /// An empty `DragonFly` setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { _private: () }
        }
    }
}

/// Tier 3 Apple (`macOS` / iOS) socket options.
#[cfg(target_vendor = "apple")]
pub mod apple {
    use core::num::NonZeroU32;

    use bitflags::bitflags;

    bitflags! {
        /// Tier 3 Apple boolean flags for [`AppleSocketSetup`].
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct AppleFlags: u32 {
            /// Randomize outbound ephemeral port (`SO_RANDOMPORT`).
            const RANDOMPORT = 1 << 0;
            /// Allow port sharing across sockets with the same user ID
            /// (`SO_REUSESHAREUID`).
            const REUSESHAREUID = 1 << 1;
        }
    }

    /// Tier 3 Apple options for [`SocketSetup`](super::SocketSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AppleSocketSetup {
        /// On/off Apple flags.
        pub flags: AppleFlags,
        /// Bind socket traffic to an interface index (`IP_BOUND_IF` /
        /// `IPV6_BOUND_IF`).
        pub bound_if: Option<NonZeroU32>,
        /// Explicit push-hold (`TCP_NOPUSH`).
        pub nopush: Option<bool>,
    }

    impl AppleSocketSetup {
        /// An empty Apple setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { flags: AppleFlags::empty(), bound_if: None, nopush: None }
        }
    }

    /// Tier 3 Apple options for [`AcceptSetup`](super::AcceptSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AppleAcceptSetup {
        /// Explicit push-hold (`TCP_NOPUSH`).
        pub nopush: Option<bool>,
    }

    impl AppleAcceptSetup {
        /// An empty Apple setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { nopush: None }
        }
    }

    /// A tier 3 option for [`SocketOption::Apple`](super::SocketOption::Apple).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum AppleOption {
        /// Hold back partial segments (`TCP_NOPUSH`).
        NoPush(bool),
        /// Seconds until the kernel gives up a connection attempt (`TCP_CONNECTIONTIMEOUT`).
        /// Zero restores its default. Set it before [`SyscallOp::Connect`](crate::op::SyscallOp::Connect),
        /// which then fails after that time with `ETIMEDOUT` or the last network error. The
        /// kernel refuses very large values.
        ConnectTimeout(u32),
        /// What the traffic is for (`SO_NET_SERVICE_TYPE`). The kernel derives the queue on
        /// the network interface from it.
        ServiceType(NetworkServiceType),
    }

    /// The purpose of a socket's traffic (`NET_SERVICE_TYPE_*` in `sys/socket.h`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum NetworkServiceType {
        /// Ordinary traffic, the kernel's default.
        BestEffort,
        /// Transfers that nobody waits for.
        Background,
        /// Call signalling.
        Signaling,
        /// Video of a call.
        InteractiveVideo,
        /// Voice of a call.
        InteractiveVoice,
        /// Audio and video that reacts to the user, such as screen sharing.
        ResponsiveMedia,
        /// Audio and video that is streamed ahead.
        StreamingMedia,
        /// Operation and management of networks.
        Management,
        /// Data that a user waits for.
        ResponsiveData,
    }

    impl NetworkServiceType {
        pub(super) const fn raw(self) -> libc::c_int {
            match self {
                Self::BestEffort => 0,
                Self::Background => 1,
                Self::Signaling => 2,
                Self::InteractiveVideo => 3,
                Self::InteractiveVoice => 4,
                Self::ResponsiveMedia => 5,
                Self::StreamingMedia => 6,
                Self::Management => 7,
                Self::ResponsiveData => 8,
            }
        }
    }

    // `netinet/tcp.h` and `sys/socket.h`, absent from libc.
    pub(crate) const TCP_CONNECTIONTIMEOUT: libc::c_int = 0x20;
    pub(crate) const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;
    pub(crate) const SO_NET_SERVICE_TYPE: libc::c_int = 0x1116;

    /// Tier 3 Apple options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AppleConnectSetup {
        /// Bind socket traffic to an interface index (`IP_BOUND_IF` /
        /// `IPV6_BOUND_IF`).
        pub bound_if: Option<NonZeroU32>,
        /// Explicit push-hold (`TCP_NOPUSH`).
        pub nopush: Option<bool>,
    }

    impl AppleConnectSetup {
        /// An empty Apple setup.
        #[must_use]
        pub const fn new() -> Self {
            Self { bound_if: None, nopush: None }
        }
    }
}

/// Prefix of `struct bpf_map_info` in `include/uapi/linux/bpf.h`.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
#[derive(Debug, Default, Clone, Copy)]
struct BpfMapInfo {
    map_type: u32,
    id: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SockArrayValueKind {
    Fd32,
    Fd64,
}

/// Info arm of `union bpf_attr` in `include/uapi/linux/bpf.h`.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct BpfInfoAttr {
    fd: u32,
    len: u32,
    info: u64,
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<BpfMapInfo>() == 24);
    assert!(core::mem::offset_of!(BpfMapInfo, key_size) == 8);
    assert!(core::mem::offset_of!(BpfMapInfo, map_flags) == 20);
    assert!(size_of::<BpfInfoAttr>() == 16);
    assert!(core::mem::offset_of!(BpfInfoAttr, info) == 8);
};

/// Read BPF metadata from the same descriptor that will be used for the
/// operation. A non-map object cannot be used by the map update syscall.
#[cfg(target_os = "linux")]
fn bpf_map_info(fd: std::os::fd::BorrowedFd<'_>) -> Result<BpfMapInfo, Error> {
    use std::os::fd::AsRawFd as _;

    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const INFO_LEN: u32 = 24;
    let mut info = BpfMapInfo::default();
    let mut attr = BpfInfoAttr {
        fd: u32::try_from(fd.as_raw_fd()).map_err(|_| Error::new(ErrorKind::BadDescriptor))?,
        len: INFO_LEN,
        info: u64::try_from((&raw mut info).expose_provenance())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?,
    };
    // SAFETY: the kernel gets a zeroed 24-byte info buffer and a writable
    // attr with the buffer length. Both are live through the call.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            &raw mut attr,
            size_of::<BpfInfoAttr>(),
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    (attr.len == INFO_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    Ok(info)
}

/// Converts a `Duration` to whole seconds, rounding any fractional second up,
/// checking that the result fits in `u32`.
#[cfg(any(windows, test, kani))]
fn duration_to_secs_ceil_u32(dur: Duration) -> Result<u32, Error> {
    let secs = if dur.subsec_nanos() > 0 {
        dur.as_secs().checked_add(1).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?
    } else {
        dur.as_secs()
    };
    u32::try_from(secs).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Converts a `Duration` to whole seconds, rounding any fractional second up,
/// checking that the result fits in `u16` (for Winsock `LINGER`).
#[cfg(any(windows, test, kani))]
fn duration_to_secs_ceil_u16(dur: Duration) -> Result<u16, Error> {
    let secs = duration_to_secs_ceil_u32(dur)?;
    u16::try_from(secs).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Converts a `Duration` to whole milliseconds, rounding any fraction up,
/// checking `u32` range.
#[cfg(any(target_os = "linux", windows, test, kani))]
fn duration_to_millis_ceil_u32(dur: Duration) -> Result<u32, Error> {
    let below = u64::from(dur.subsec_nanos().div_ceil(1_000_000));
    // Saturation stays outside `u32`.
    u32::try_from(dur.as_secs().saturating_mul(1_000).saturating_add(below))
        .map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Converts a `Duration` to whole microseconds, rounding any fraction up,
/// checking `i32` range (`SO_BUSY_POLL`).
#[cfg(any(target_os = "linux", test, kani))]
fn duration_to_micros_ceil_i32(dur: Duration) -> Result<i32, Error> {
    let below = u64::from(dur.subsec_nanos().div_ceil(1_000));
    // Saturation stays outside `i32`.
    i32::try_from(dur.as_secs().saturating_mul(1_000_000).saturating_add(below))
        .map_err(|_| Error::new(ErrorKind::InvalidInput))
}

#[cfg(unix)]
fn map_sockopt_errno(errno: rustix::io::Errno) -> Error {
    if errno == rustix::io::Errno::NOPROTOOPT {
        Error::with_os_code(ErrorKind::Unsupported, errno.raw_os_error())
    } else {
        errno.into()
    }
}

#[cfg(any(target_os = "linux", kqueue, event_ports))]
fn map_last_os_error() -> Error {
    let err = std::io::Error::last_os_error();
    if let Some(code) = err.raw_os_error() {
        return map_sockopt_errno(rustix::io::Errno::from_raw_os_error(code));
    }
    err.into()
}

/// Applies three-tier `SocketSetup` to a newly created socket descriptor
/// before `bind` or `listen`.
///
/// Not transactional (AGENTS §4 sets this aside here): options are set one
/// at a time, so on an error the ones before it stay set on the socket.
/// Its caller (`Inline`, creating a `Socket` with a setup) owns the socket
/// it just created and closes it on an error, so no half-configured socket
/// outlives the failure.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if an option has no route on this
/// operating system or is rejected as unsupported by the kernel,
/// [`ErrorKind::InvalidInput`] for invalid option values or mismatched socket
/// families/protocols, [`ErrorKind::PermissionDenied`] if privilege is lacking,
/// or the underlying OS error.
pub(crate) fn apply_socket(
    fd: BorrowedDescriptor<'_>,
    setup: &SocketSetup<'_>,
) -> Result<(), Error> {
    os::apply_common_socket(fd, &setup.common)?;
    #[cfg(unix)]
    os::apply_unix_socket(fd, &setup.unix)?;
    #[cfg(windows)]
    os::apply_windows_socket(fd, &setup.windows)?;
    #[cfg(target_os = "linux")]
    os::apply_linux_socket(fd, &setup.linux)?;
    #[cfg(target_os = "freebsd")]
    os::apply_freebsd_socket(fd, &setup.freebsd)?;
    #[cfg(target_os = "dragonfly")]
    os::apply_dragonfly_socket(fd, setup.dragonfly)?;
    #[cfg(target_vendor = "apple")]
    os::apply_apple_socket(fd, &setup.apple)?;
    Ok(())
}

/// Refuses a setup charon cannot carry out whole yet, before any socket
/// exists: Linux eBPF steering that names a socket array or a load map,
/// which promise an insert after `Listen` and a count kept on every accept
/// and close that the engine does not make yet.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for such a setup.
#[cfg_attr(
    not(target_os = "linux"),
    expect(
        clippy::unnecessary_wraps,
        unused_variables,
        reason = "only Linux refuses a setup so far"
    )
)]
pub(crate) const fn refused(setup: &SocketSetup<'_>) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    if let Some(linux::Steering::Ebpf(ebpf)) = setup.linux.steering
        && (ebpf.sockarray.is_some() || ebpf.load_map.is_some())
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(())
}

/// Applies three-tier `AcceptSetup` to an accepted socket descriptor before its
/// completion reports it.
///
/// # Errors
///
/// As for [`apply_socket`].
pub(crate) fn apply_accept(fd: BorrowedDescriptor<'_>, setup: &AcceptSetup) -> Result<(), Error> {
    os::apply_common_accept(fd, &setup.common)?;
    #[cfg(unix)]
    os::apply_unix_accept(fd, &setup.unix)?;
    #[cfg(windows)]
    os::apply_windows_accept(fd, &setup.windows)?;
    #[cfg(target_os = "linux")]
    os::apply_linux_accept(fd, &setup.linux)?;
    #[cfg(target_os = "freebsd")]
    os::apply_freebsd_accept(fd, &setup.freebsd)?;
    #[cfg(target_os = "dragonfly")]
    os::apply_dragonfly_accept(fd, setup.dragonfly)?;
    #[cfg(target_vendor = "apple")]
    os::apply_apple_accept(fd, setup.apple)?;
    Ok(())
}

/// Checks which connect options the backend can apply after connection.
pub(crate) fn validate_connect(
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))] target: crate::sys::Target<'_>,
    #[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))] _target: crate::sys::Target<
        '_,
    >,
    setup: &ConnectSetup,
) -> Result<(), Error> {
    if *setup == ConnectSetup::new() {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    {
        let supported = ConnectSetup {
            common: CommonConnectSetup {
                flags: setup.common.flags & (ConnectFlags::NODELAY | ConnectFlags::KEEPALIVE),
                keepalive: setup.common.keepalive,
                ..CommonConnectSetup::new()
            },
            ..ConnectSetup::new()
        };
        if *setup != supported {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        validate_registered_tcp(target)
    }
    #[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))]
    {
        Err(Error::new(ErrorKind::Unsupported))
    }
}

/// Targets with a verified, read-only TCP admission probe.
pub(crate) const TYPED_TCP_SETUP: bool =
    cfg!(any(target_os = "linux", kqueue, event_ports, windows));

/// Verify socket identity before mutating it.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
pub(crate) fn validate_registered_tcp(target: crate::sys::Target<'_>) -> Result<(), Error> {
    let invalid = Error::new(ErrorKind::InvalidInput);
    target.registered.is_some().ok_or(invalid)?;
    let fd = target.descriptor;
    #[cfg(windows)]
    {
        // `SO_PROTOCOL_INFOW` reads the provider's family, type and protocol.
        crate::sys::windows::ip_tcp_stream(fd).ok_or(invalid)
    }
    #[cfg(unix)]
    {
        use rustix::net::{AddressFamily, SocketType, sockopt};
        (sockopt::socket_type(fd)? == SocketType::STREAM).ok_or(invalid)?;
        let domain = core::cfg_select! {
            any(
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd",
                target_vendor = "apple",
                event_ports,
            ) => {
                rustix::net::getsockname(fd)?.address_family()
            }
            _ => sockopt::socket_domain(fd)?,
        };
        matches!(domain, AddressFamily::INET | AddressFamily::INET6).ok_or(invalid)?;
        core::cfg_select! {
            // Without SO_PROTOCOL, XNU and the DragonFly, NetBSD and OpenBSD
            // kernels answer a read-only TCP option query on unconnected TCP
            // streams and refuse it otherwise. So does illumos, whose
            // `SO_PROTOTYPE` rustix lacks.
            any(
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd",
                target_vendor = "apple",
                event_ports,
            ) => {
                sockopt::tcp_nodelay(fd).map(|_| ()).map_err(Error::from)
            }
            _ => (sockopt::socket_protocol(fd)? == Some(rustix::net::ipproto::TCP)).ok_or(invalid),
        }
    }
}

/// Verify that the registered socket belongs to the option's family.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, windows)),
    expect(clippy::missing_const_for_fn, reason = "reads the socket on the other systems")
)]
pub(crate) fn validate_option(
    target: crate::sys::Target<'_>,
    option: SocketOption,
) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    if let SocketOption::Linux(option) = option
        && let Some(family) = option.family()
    {
        let invalid = Error::new(ErrorKind::InvalidInput);
        target.registered.is_some().ok_or(invalid)?;
        let domain = rustix::net::sockopt::socket_domain(target.descriptor)?;
        return (domain == family).ok_or(invalid);
    }
    #[cfg(windows)]
    if let SocketOption::Windows(option) = option
        && let Some(domain) = option.domain()
    {
        let invalid = Error::new(ErrorKind::InvalidInput);
        // `Engine::register` takes no RFCOMM socket, so a borrowed one has to do.
        let borrowed = matches!(option, windows::WindowsOption::Bluetooth(_));
        (borrowed || target.registered.is_some()).ok_or(invalid)?;
        let found = crate::sys::windows::stream_domain(target.descriptor);
        return (found == Some(domain)).ok_or(invalid);
    }
    // An RFCOMM socket reports success for L2CAP options and ignores them.
    #[cfg(target_os = "freebsd")]
    if let SocketOption::FreeBsd(freebsd::FreeBsdOption::L2cap(_)) = option {
        use rustix::net::{AddressFamily, SocketType, sockopt};
        let invalid = Error::new(ErrorKind::InvalidInput);
        target.registered.is_some().ok_or(invalid)?;
        let fd = target.descriptor;
        let l2cap = sockopt::socket_domain(fd)? == AddressFamily::BLUETOOTH
            && sockopt::socket_type(fd)? == SocketType::SEQPACKET;
        return l2cap.ok_or(invalid);
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", windows)))]
    let _ = option;
    validate_registered_tcp(target)
}

/// Applies one admitted option to a socket that passed
/// [`validate_option`].
///
/// # Errors
///
/// The normalized `setsockopt` error.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
pub(crate) fn set_option(fd: BorrowedDescriptor<'_>, option: SocketOption) -> Result<(), Error> {
    os::set_option(fd, option)
}

#[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))]
pub(crate) const fn validate_registered_tcp(_target: crate::sys::Target<'_>) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// Applies three-tier `ConnectSetup` to a socket descriptor for `Connect`.
///
/// # Errors
///
/// As for [`apply_socket`].
pub(crate) fn apply_connect(fd: BorrowedDescriptor<'_>, setup: &ConnectSetup) -> Result<(), Error> {
    os::apply_common_connect(fd, &setup.common)?;
    #[cfg(unix)]
    os::apply_unix_connect(fd, &setup.unix)?;
    #[cfg(windows)]
    os::apply_windows_connect(fd, &setup.windows)?;
    #[cfg(target_os = "linux")]
    os::apply_linux_connect(fd, &setup.linux)?;
    #[cfg(target_os = "freebsd")]
    os::apply_freebsd_connect(fd, &setup.freebsd)?;
    #[cfg(target_os = "dragonfly")]
    os::apply_dragonfly_connect(fd, setup.dragonfly)?;
    #[cfg(target_vendor = "apple")]
    os::apply_apple_connect(fd, setup.apple)?;
    Ok(())
}

#[cfg(unix)]
mod os {
    use core::num::NonZeroU32;
    use core::time::Duration;
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    use std::os::fd::AsRawFd as _;
    use std::os::fd::BorrowedFd;

    use rustix::net::sockopt;

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    use super::map_last_os_error;
    use super::{
        AcceptFlags, CommonAcceptSetup, CommonConnectSetup, CommonSocketSetup, ConnectFlags,
        KeepAlive, Linger, MulticastMembership, ReuseMode, SocketFlags, map_sockopt_errno, unix,
    };
    use crate::error::{Error, ErrorKind};
    use crate::num::usize_from;

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    fn setsockopt_val<T>(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        optname: libc::c_int,
        val: &T,
    ) -> Result<(), Error> {
        let optlen = libc::socklen_t::try_from(size_of::<T>())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `fd` is borrowed alive for the call and `val` points to
        // `optlen` initialized readable bytes for the duration of `setsockopt`.
        let res = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                optname,
                core::ptr::from_ref(val).cast(),
                optlen,
            )
        };
        if res == 0 {
            return Ok(());
        }
        Err(map_last_os_error())
    }

    #[cfg(target_os = "linux")]
    fn setsockopt_slice(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        optname: libc::c_int,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let optlen = libc::socklen_t::try_from(bytes.len())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `fd` is borrowed alive for the call and `bytes` provides
        // `optlen` readable bytes for the duration of `setsockopt`.
        let res = unsafe {
            libc::setsockopt(fd.as_raw_fd(), level, optname, bytes.as_ptr().cast(), optlen)
        };
        if res == 0 {
            return Ok(());
        }
        Err(map_last_os_error())
    }

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    fn setsockopt_cint(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        optname: libc::c_int,
        val: libc::c_int,
    ) -> Result<(), Error> {
        setsockopt_val(fd, level, optname, &val)
    }

    #[cfg(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    fn socket_ip_family(fd: BorrowedFd<'_>) -> Result<IpFamily, Error> {
        let addr = rustix::net::getsockname(fd).map_err(map_sockopt_errno)?;
        let family = addr.address_family();
        if family == rustix::net::AddressFamily::INET {
            Ok(IpFamily::V4)
        } else if family == rustix::net::AddressFamily::INET6 {
            Ok(IpFamily::V6)
        } else {
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    #[derive(Clone, Copy)]
    enum IpFamily {
        V4,
        V6,
    }

    fn apply_reuse(fd: BorrowedFd<'_>, reuse: ReuseMode) -> Result<(), Error> {
        match reuse {
            ReuseMode::RestartSafe => {
                sockopt::set_socket_reuseaddr(fd, true).map_err(map_sockopt_errno)
            }
            ReuseMode::SharedPort => {
                #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
                {
                    sockopt::set_socket_reuseport(fd, true).map_err(map_sockopt_errno)
                }
                #[cfg(target_os = "freebsd")]
                {
                    sockopt::set_socket_reuseport_lb(fd, true).map_err(map_sockopt_errno)
                }
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "dragonfly",
                    target_os = "freebsd"
                )))]
                {
                    let _ = fd;
                    Err(Error::new(ErrorKind::Unsupported))
                }
            }
        }
    }

    #[derive(Clone, Copy, Default)]
    struct SharedCommon {
        nodelay: bool,
        enable_keepalive: bool,
        recv_buffer: Option<NonZeroU32>,
        send_buffer: Option<NonZeroU32>,
        linger: Option<Linger>,
        keepalive: Option<KeepAlive>,
        ttl: Option<u8>,
        hop_limit: Option<u8>,
        tos: Option<u8>,
        traffic_class: Option<u8>,
    }

    fn apply_shared_common(fd: BorrowedFd<'_>, opts: SharedCommon) -> Result<(), Error> {
        if opts.nodelay {
            sockopt::set_tcp_nodelay(fd, true).map_err(map_sockopt_errno)?;
        }
        if opts.enable_keepalive || opts.keepalive.is_some() {
            sockopt::set_socket_keepalive(fd, true).map_err(map_sockopt_errno)?;
        }
        if let Some(ka) = opts.keepalive {
            apply_keepalive(fd, ka)?;
        }
        if let Some(sz) = opts.recv_buffer {
            sockopt::set_socket_recv_buffer_size(fd, usize_from(sz.get()))
                .map_err(map_sockopt_errno)?;
        }
        if let Some(sz) = opts.send_buffer {
            sockopt::set_socket_send_buffer_size(fd, usize_from(sz.get()))
                .map_err(map_sockopt_errno)?;
        }
        if let Some(linger) = opts.linger {
            let arg = match linger {
                Linger::Disabled => None,
                Linger::Timeout(dur) => Some(dur),
            };
            sockopt::set_socket_linger(fd, arg).map_err(map_sockopt_errno)?;
        }
        if let Some(ttl) = opts.ttl {
            sockopt::set_ip_ttl(fd, u32::from(ttl)).map_err(map_sockopt_errno)?;
        }
        if let Some(hops) = opts.hop_limit {
            sockopt::set_ipv6_unicast_hops(fd, Some(hops)).map_err(map_sockopt_errno)?;
        }
        if let Some(tos) = opts.tos {
            apply_ip_tos(fd, tos)?;
        }
        if let Some(tc) = opts.traffic_class {
            apply_ipv6_tclass(fd, tc)?;
        }
        Ok(())
    }

    #[cfg_attr(
        target_os = "openbsd",
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_keepalive(fd: BorrowedFd<'_>, ka: KeepAlive) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            event_ports
        ))]
        {
            if let Some(idle) = ka.idle {
                sockopt::set_tcp_keepidle(fd, idle).map_err(map_sockopt_errno)?;
            }
            if let Some(interval) = ka.interval {
                sockopt::set_tcp_keepintvl(fd, interval).map_err(map_sockopt_errno)?;
            }
            if let Some(count) = ka.count {
                sockopt::set_tcp_keepcnt(fd, count.get()).map_err(map_sockopt_errno)?;
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            event_ports
        )))]
        {
            let _ = (fd, ka);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_ip_tos(fd: BorrowedFd<'_>, tos: u8) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            sockopt::set_ip_tos(fd, tos).map_err(map_sockopt_errno)
        }
        // rustix has no such function there.
        #[cfg(event_ports)]
        {
            setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_TOS, tos.into())
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            event_ports
        )))]
        {
            let _ = (fd, tos);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue, event_ports)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_ipv6_tclass(fd: BorrowedFd<'_>, tc: u8) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            sockopt::set_ipv6_tclass(fd, u32::from(tc)).map_err(map_sockopt_errno)
        }
        // rustix has no such function there.
        #[cfg(event_ports)]
        {
            setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, tc.into())
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            event_ports
        )))]
        {
            let _ = (fd, tc);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        any(target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd"),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_fastopen(fd: BorrowedFd<'_>, is_connect: bool) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            let opt = if is_connect { libc::TCP_FASTOPEN_CONNECT } else { libc::TCP_FASTOPEN };
            setsockopt_cint(fd, libc::IPPROTO_TCP, opt, 1)
        }
        #[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
        {
            let _ = is_connect;
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 1)
        }
        #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_vendor = "apple")))]
        {
            let _ = (fd, is_connect);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux")
    )]
    fn apply_udp_gso_gro(
        fd: BorrowedFd<'_>,
        gso_size: Option<core::num::NonZeroU16>,
        gro: bool,
    ) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            if let Some(size) = gso_size {
                setsockopt_cint(
                    fd,
                    libc::SOL_UDP,
                    libc::UDP_SEGMENT,
                    libc::c_int::from(size.get()),
                )?;
            }
            if gro {
                setsockopt_cint(fd, libc::SOL_UDP, libc::UDP_GRO, 1)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            if gso_size.is_some() || gro {
                let _ = fd;
                return Err(Error::new(ErrorKind::Unsupported));
            }
            Ok(())
        }
    }

    pub(super) fn apply_common_socket(
        fd: BorrowedFd<'_>,
        common: &CommonSocketSetup,
    ) -> Result<(), Error> {
        if let Some(reuse) = common.reuse {
            apply_reuse(fd, reuse)?;
        }
        if let Some(v6only) = common.ipv6_v6only {
            sockopt::set_ipv6_v6only(fd, v6only).map_err(map_sockopt_errno)?;
        }
        if common.flags.contains(SocketFlags::BROADCAST) {
            sockopt::set_socket_broadcast(fd, true).map_err(map_sockopt_errno)?;
        }
        apply_shared_common(
            fd,
            SharedCommon {
                nodelay: common.flags.contains(SocketFlags::NODELAY),
                enable_keepalive: common.flags.contains(SocketFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )?;
        if common.flags.contains(SocketFlags::TCP_FASTOPEN) {
            apply_fastopen(fd, false)?;
        }
        apply_multicast(fd, common)?;
        apply_receive_records(fd, common.flags)?;
        apply_udp_gso_gro(fd, common.udp_gso_size, common.flags.contains(SocketFlags::UDP_GRO))
    }

    /// Enables the per-datagram receive records that `flags` names.
    #[cfg(any(target_os = "linux", kqueue))]
    fn apply_receive_records(fd: BorrowedFd<'_>, flags: SocketFlags) -> Result<(), Error> {
        let hop = flags.contains(SocketFlags::RECV_HOP_LIMIT);
        let class = flags.contains(SocketFlags::RECV_TRAFFIC_CLASS);
        // Resolve every option name before the first one is set.
        let ip = if hop || class {
            let (level, ttl, tos) = match socket_ip_family(fd)? {
                IpFamily::V4 => (libc::IPPROTO_IP, RECV_TTL, RECV_TOS),
                IpFamily::V6 => (libc::IPPROTO_IPV6, RECV_HOP_LIMIT, Some(libc::IPV6_RECVTCLASS)),
            };
            let tos =
                if class { tos.ok_or(Error::new(ErrorKind::Unsupported)).map(Some)? } else { None };
            Some((level, hop.then_some(ttl), tos))
        } else {
            None
        };
        if flags.contains(SocketFlags::RX_TIMESTAMP) {
            let option = core::cfg_select! {
                target_os = "linux" => libc::SO_TIMESTAMPNS,
                _ => libc::SO_TIMESTAMP,
            };
            setsockopt_cint(fd, libc::SOL_SOCKET, option, 1)?;
        }
        let Some((level, ttl, tos)) = ip else { return Ok(()) };
        for option in [ttl, tos].into_iter().flatten() {
            setsockopt_cint(fd, level, option, 1)?;
        }
        Ok(())
    }

    /// Per-datagram receive records need a system with typed decoding.
    #[cfg(not(any(target_os = "linux", kqueue)))]
    fn apply_receive_records(fd: BorrowedFd<'_>, flags: SocketFlags) -> Result<(), Error> {
        let records = SocketFlags::RECV_HOP_LIMIT
            | SocketFlags::RECV_TRAFFIC_CLASS
            | SocketFlags::RX_TIMESTAMP;
        let _ = fd;
        if flags.intersects(records) { Err(Error::new(ErrorKind::Unsupported)) } else { Ok(()) }
    }

    /// `IP_RECVTTL`; libc lacks it for NetBSD (23) and OpenBSD (31, both
    /// `netinet/in.h`).
    #[cfg(any(target_os = "linux", kqueue))]
    const RECV_TTL: libc::c_int = core::cfg_select! {
        target_os = "netbsd" => 23,
        target_os = "openbsd" => 31,
        _ => libc::IP_RECVTTL,
    };
    /// RFC 3542's `IPV6_RECVHOPLIMIT`; libc lacks it for NetBSD and
    /// OpenBSD (37, `netinet6/in6.h`).
    #[cfg(any(target_os = "linux", kqueue))]
    const RECV_HOP_LIMIT: libc::c_int = core::cfg_select! {
        any(target_os = "netbsd", target_os = "openbsd") => 37,
        _ => libc::IPV6_RECVHOPLIMIT,
    };
    /// `IP_RECVTOS`, where the system reports the IPv4 TOS byte.
    #[cfg(any(target_os = "linux", kqueue))]
    const RECV_TOS: Option<libc::c_int> = core::cfg_select! {
        any(target_os = "linux", target_os = "freebsd", target_vendor = "apple") => {
            Some(libc::IP_RECVTOS)
        }
        _ => None,
    };

    fn apply_multicast(fd: BorrowedFd<'_>, common: &CommonSocketSetup) -> Result<(), Error> {
        if let Some(loop_v4) = common.multicast_loop_v4 {
            sockopt::set_ip_multicast_loop(fd, loop_v4).map_err(map_sockopt_errno)?;
        }
        if let Some(loop_v6) = common.multicast_loop_v6 {
            sockopt::set_ipv6_multicast_loop(fd, loop_v6).map_err(map_sockopt_errno)?;
        }
        if let Some(ttl) = common.multicast_ttl_v4 {
            sockopt::set_ip_multicast_ttl(fd, u32::from(ttl)).map_err(map_sockopt_errno)?;
        }
        if let Some(hops) = common.multicast_hops_v6 {
            sockopt::set_ipv6_multicast_hops(fd, u32::from(hops)).map_err(map_sockopt_errno)?;
        }
        if let Some(iface) = common.multicast_if_v4 {
            sockopt::set_ip_multicast_if(fd, &iface).map_err(map_sockopt_errno)?;
        }
        if let Some(idx) = common.multicast_if_v6 {
            sockopt::set_ipv6_multicast_if(fd, idx).map_err(map_sockopt_errno)?;
        }
        if let Some(join) = common.multicast_join {
            match join {
                MulticastMembership::V4 { group, interface } => {
                    sockopt::set_ip_add_membership(fd, &group, &interface)
                        .map_err(map_sockopt_errno)?;
                }
                MulticastMembership::V6 { group, interface_index } => {
                    sockopt::set_ipv6_add_membership(fd, &group, interface_index)
                        .map_err(map_sockopt_errno)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn apply_common_accept(
        fd: BorrowedFd<'_>,
        common: &CommonAcceptSetup,
    ) -> Result<(), Error> {
        apply_shared_common(
            fd,
            SharedCommon {
                nodelay: common.flags.contains(AcceptFlags::NODELAY),
                enable_keepalive: common.flags.contains(AcceptFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )
    }

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    pub(super) fn set_option(fd: BorrowedFd<'_>, option: super::SocketOption) -> Result<(), Error> {
        let mut opts = SharedCommon::default();
        match option {
            super::SocketOption::TcpNoDelay(enable) => {
                return Ok(sockopt::set_tcp_nodelay(fd, enable)?);
            }
            super::SocketOption::KeepAlive(enable) => {
                return Ok(sockopt::set_socket_keepalive(fd, enable)?);
            }
            super::SocketOption::Linger(linger) => opts.linger = Some(linger),
            super::SocketOption::RecvBuffer(size) => opts.recv_buffer = Some(size),
            super::SocketOption::SendBuffer(size) => opts.send_buffer = Some(size),
            super::SocketOption::Ttl(ttl) => opts.ttl = Some(ttl),
            super::SocketOption::HopLimit(hops) => opts.hop_limit = Some(hops),
            super::SocketOption::Tos(tos) => opts.tos = Some(tos),
            super::SocketOption::TrafficClass(class) => opts.traffic_class = Some(class),
            super::SocketOption::Unix(option) => return set_unix_option(fd, option),
            #[cfg(target_os = "linux")]
            super::SocketOption::Linux(option) => return set_linux_option(fd, option),
            #[cfg(target_os = "freebsd")]
            super::SocketOption::FreeBsd(option) => return set_freebsd_option(fd, option),
            #[cfg(target_vendor = "apple")]
            super::SocketOption::Apple(option) => return set_apple_option(fd, option),
        }
        apply_shared_common(fd, opts)
    }

    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    fn set_unix_option(fd: BorrowedFd<'_>, option: unix::UnixOption) -> Result<(), Error> {
        use unix::UnixOption as O;
        match option {
            O::Congestion(congestion) => apply_congestion(fd, congestion),
            O::NotSentLowat(bytes) => apply_notsent_lowat(fd, bytes),
            O::RecvLowat(bytes) => apply_rcvlowat(fd, bytes),
            O::MaxSegment(size) => apply_maxseg(fd, size),
        }
    }

    #[cfg(target_os = "linux")]
    fn set_linux_option(
        fd: BorrowedFd<'_>,
        option: super::linux::LinuxOption,
    ) -> Result<(), Error> {
        use super::linux::LinuxOption as O;
        let mut opts = SharedLinux::default();
        match option {
            O::PreferBusyPoll(prefer) => {
                let prefer = libc::c_int::from(prefer);
                return setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_PREFER_BUSY_POLL, prefer);
            }
            O::ThinLinearTimeouts(linear) => {
                return sockopt::set_tcp_thin_linear_timeouts(fd, linear)
                    .map_err(map_sockopt_errno);
            }
            O::BusyPoll(time) => opts.busy_poll = Some(time),
            O::BusyPollBudget(packets) => opts.busy_poll_budget = Some(packets),
            O::MaxPacingRate(rate) => opts.max_pacing_rate = Some(rate),
            O::Mark(mark) => opts.mark = Some(mark),
            O::Priority(priority) => opts.priority = Some(priority),
            O::QuickAck(quick) => opts.quickack = Some(quick),
            O::UserTimeout(timeout) => opts.user_timeout = Some(timeout),
            O::Cork(cork) => opts.cork = Some(cork),
            O::Vsock(option) => return set_vsock_option(fd, option),
            O::Netlink(option) => return set_netlink_option(fd, option),
            O::Tipc(option) => return set_tipc_option(fd, option),
            O::Packet(option) => return set_packet_option(fd, option),
            O::CanRaw(option) => return set_can_raw_option(fd, option),
            O::IsoTp(option) => return set_iso_tp_option(fd, option),
            O::J1939(super::linux::J1939Option::SendPriority(priority)) => {
                // `SOL_CAN_J1939` and `SO_J1939_SEND_PRIO`.
                return setsockopt_cint(fd, 107, 3, libc::c_int::from(priority));
            }
            O::Wpan(option) => return set_wpan_option(fd, option),
            O::Bluetooth(option) => return set_bluetooth_option(fd, option),
        }
        apply_linux_shared(fd, opts)
    }

    #[cfg(target_os = "linux")]
    fn set_vsock_option(
        fd: BorrowedFd<'_>,
        option: super::linux::VsockOption,
    ) -> Result<(), Error> {
        use super::linux::VsockOption as O;
        // `include/uapi/linux/vm_sockets.h`; libc has none of them.
        const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
        const SO_VM_SOCKETS_BUFFER_MIN_SIZE: libc::c_int = 1;
        const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
        const SO_VM_SOCKETS_CONNECT_TIMEOUT_OLD: libc::c_int = 6;
        // This family's option level is its address family.
        let (name, size) = match option {
            O::BufferSize(size) => (SO_VM_SOCKETS_BUFFER_SIZE, size),
            O::BufferMin(size) => (SO_VM_SOCKETS_BUFFER_MIN_SIZE, size),
            O::BufferMax(size) => (SO_VM_SOCKETS_BUFFER_MAX_SIZE, size),
            O::ConnectTimeout(time) => {
                let invalid = |_| Error::new(ErrorKind::InvalidInput);
                let micros = time.as_nanos().div_ceil(1000);
                // `struct __kernel_old_timeval`.
                let value = [
                    libc::c_long::try_from(micros / 1_000_000).map_err(invalid)?,
                    libc::c_long::try_from(micros % 1_000_000).map_err(invalid)?,
                ];
                let name = SO_VM_SOCKETS_CONNECT_TIMEOUT_OLD;
                return setsockopt_val(fd, libc::AF_VSOCK, name, &value);
            }
        };
        setsockopt_val(fd, libc::AF_VSOCK, name, &size)
    }

    #[cfg(target_os = "linux")]
    fn set_netlink_option(
        fd: BorrowedFd<'_>,
        option: super::linux::NetlinkOption,
    ) -> Result<(), Error> {
        use super::linux::NetlinkOption as O;
        let (name, value) = match option {
            O::Join(group) => (libc::NETLINK_ADD_MEMBERSHIP, group.get()),
            O::Leave(group) => (libc::NETLINK_DROP_MEMBERSHIP, group.get()),
            O::ExtendedAck(on) => (libc::NETLINK_EXT_ACK, u32::from(on)),
            O::CapAck(on) => (libc::NETLINK_CAP_ACK, u32::from(on)),
            O::StrictCheck(on) => (libc::NETLINK_GET_STRICT_CHK, u32::from(on)),
        };
        setsockopt_val(fd, libc::SOL_NETLINK, name, &value)
    }

    #[cfg(target_os = "linux")]
    fn set_packet_option(
        fd: BorrowedFd<'_>,
        option: super::linux::PacketOption,
    ) -> Result<(), Error> {
        use super::linux::{PacketMembership, PacketOption as O};
        let (name, value) = match option {
            O::Join(interface, frames) | O::Leave(interface, frames) => {
                let mut request = libc::packet_mreq {
                    mr_ifindex: interface.get(),
                    mr_type: 0,
                    mr_alen: 0,
                    mr_address: [0; 8],
                };
                let kind = match frames {
                    PacketMembership::Promiscuous => libc::PACKET_MR_PROMISC,
                    PacketMembership::AllMulticast => libc::PACKET_MR_ALLMULTI,
                    PacketMembership::Multicast(address) => {
                        request.mr_alen = 6;
                        request.mr_address[..6].copy_from_slice(&address);
                        libc::PACKET_MR_MULTICAST
                    }
                };
                request.mr_type = libc::c_ushort::try_from(kind)
                    .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
                let name = if matches!(option, O::Join(..)) {
                    libc::PACKET_ADD_MEMBERSHIP
                } else {
                    libc::PACKET_DROP_MEMBERSHIP
                };
                return setsockopt_val(fd, libc::SOL_PACKET, name, &request);
            }
            O::QdiscBypass(on) => (libc::PACKET_QDISC_BYPASS, on),
            O::IgnoreOutgoing(on) => (libc::PACKET_IGNORE_OUTGOING, on),
        };
        setsockopt_cint(fd, libc::SOL_PACKET, name, libc::c_int::from(value))
    }

    #[cfg(target_os = "linux")]
    fn set_can_raw_option(
        fd: BorrowedFd<'_>,
        option: super::linux::CanRawOption,
    ) -> Result<(), Error> {
        use super::linux::CanRawOption as O;
        // `include/uapi/linux/can/raw.h`.
        const SOL_CAN_RAW: libc::c_int = 101;
        let (name, value) = match option {
            O::ErrorFilter(classes) => (2, classes),
            O::Loopback(on) => (3, u32::from(on)),
            O::ReceiveOwn(on) => (4, u32::from(on)),
            O::FdFrames(on) => (5, u32::from(on)),
            O::JoinFilters(on) => (6, u32::from(on)),
        };
        setsockopt_val(fd, SOL_CAN_RAW, name, &value)
    }

    #[cfg(target_os = "linux")]
    fn set_iso_tp_option(
        fd: BorrowedFd<'_>,
        option: super::linux::IsoTpOption,
    ) -> Result<(), Error> {
        use super::linux::{IsoTpFrames, IsoTpOption as O};
        // `include/uapi/linux/can/isotp.h`. Both structures are three bytes.
        const SOL_CAN_ISOTP: libc::c_int = 106;
        const CAN_ISOTP_RECV_FC: libc::c_int = 2;
        const CAN_ISOTP_LL_OPTS: libc::c_int = 5;
        // `CAN_MTU` and `CANFD_MTU`, the sizes of the two frame structures.
        const CAN_MTU: u8 = 16;
        const CANFD_MTU: u8 = 72;
        let (name, value) = match option {
            O::FlowControl { block_size, separation, max_wait_frames } => {
                (CAN_ISOTP_RECV_FC, [block_size, separation, max_wait_frames])
            }
            O::Frames(IsoTpFrames::Classic) => (CAN_ISOTP_LL_OPTS, [CAN_MTU, 8, 0]),
            O::Frames(IsoTpFrames::Fd { length, bit_rate_switch }) => {
                (CAN_ISOTP_LL_OPTS, [CANFD_MTU, length, u8::from(bit_rate_switch)])
            }
        };
        setsockopt_val(fd, SOL_CAN_ISOTP, name, &value)
    }

    #[cfg(target_os = "linux")]
    fn set_wpan_option(fd: BorrowedFd<'_>, option: super::linux::WpanOption) -> Result<(), Error> {
        use super::linux::{WpanOption as O, WpanSecurity};
        // `include/net/af_ieee802154.h`.
        const SOL_IEEE802154: libc::c_int = 0;
        let (name, value) = match option {
            O::RequestAck(on) => (0, libc::c_int::from(on)),
            O::Security(WpanSecurity::Interface) => (1, 0),
            O::Security(WpanSecurity::On) => (1, 1),
            O::Security(WpanSecurity::Off) => (1, 2),
            O::SecurityLevel(level) => (2, level.map_or(-1, libc::c_int::from)),
        };
        setsockopt_cint(fd, SOL_IEEE802154, name, value)
    }

    #[cfg(target_os = "linux")]
    fn set_bluetooth_option(
        fd: BorrowedFd<'_>,
        option: super::linux::BluetoothOption,
    ) -> Result<(), Error> {
        use super::linux::{BluetoothOption as O, BluetoothSecurity};
        // `include/net/bluetooth/bluetooth.h`.
        const SOL_BLUETOOTH: libc::c_int = 274;
        const BT_SECURITY: libc::c_int = 4;
        const BT_DEFER_SETUP: libc::c_int = 7;
        const BT_SNDMTU: libc::c_int = 12;
        const BT_RCVMTU: libc::c_int = 13;
        let level = match option {
            O::ReceiveMtu(size) => return setsockopt_val(fd, SOL_BLUETOOTH, BT_RCVMTU, &size),
            O::SendMtu(size) => return setsockopt_val(fd, SOL_BLUETOOTH, BT_SNDMTU, &size),
            O::DeferSetup(defer) => {
                return setsockopt_val(fd, SOL_BLUETOOTH, BT_DEFER_SETUP, &u32::from(defer));
            }
            O::ClassicReceiveMtu(size) => {
                use crate::sys::unix::{L2CAP_OPTIONS, L2capOptions, SOL_L2CAP};
                let mut options = L2capOptions::of(fd)?;
                options.incoming_mtu = size;
                return setsockopt_val(fd, SOL_L2CAP, L2CAP_OPTIONS, &options);
            }
            O::Security(BluetoothSecurity::Low) => 1_u8,
            O::Security(BluetoothSecurity::Medium) => 2,
            O::Security(BluetoothSecurity::High) => 3,
            O::Security(BluetoothSecurity::Fips) => 4,
        };
        // `struct bt_security`: the level, then a key size that only reads fill in.
        setsockopt_val(fd, SOL_BLUETOOTH, BT_SECURITY, &[level, 0])
    }

    #[cfg(target_os = "linux")]
    fn set_tipc_option(fd: BorrowedFd<'_>, option: super::linux::TipcOption) -> Result<(), Error> {
        use super::linux::TipcOption as O;
        // `include/uapi/linux/tipc.h`; libc has the level alone.
        const TIPC_IMPORTANCE: libc::c_int = 127;
        const TIPC_CONN_TIMEOUT: libc::c_int = 130;
        let (name, value) = match option {
            O::Importance(importance) => (TIPC_IMPORTANCE, importance.raw()),
            O::ConnectTimeout(time) => {
                (TIPC_CONN_TIMEOUT, super::duration_to_millis_ceil_u32(time)?)
            }
        };
        setsockopt_val(fd, libc::SOL_TIPC, name, &value)
    }

    #[cfg(target_os = "freebsd")]
    fn set_freebsd_option(
        fd: BorrowedFd<'_>,
        option: super::freebsd::FreeBsdOption,
    ) -> Result<(), Error> {
        use super::freebsd::FreeBsdOption as O;
        match option {
            O::FunctionBlock(block) => apply_freebsd_function_block(fd, block),
            O::UserCookie(cookie) => {
                setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, &cookie)
            }
            O::L2cap(option) => set_l2cap_option(fd, option),
        }
    }

    #[cfg(target_os = "freebsd")]
    fn set_l2cap_option(
        fd: BorrowedFd<'_>,
        option: super::freebsd::L2capOption,
    ) -> Result<(), Error> {
        use super::freebsd::L2capOption as O;
        // `netgraph/bluetooth/include/ng_btsocket.h`; libc has none of these.
        const SOL_L2CAP: libc::c_int = 0x1609;
        const SO_L2CAP_IMTU: libc::c_int = 1;
        const SO_L2CAP_FLUSH: libc::c_int = 5;
        const SO_L2CAP_ENCRYPTED: libc::c_int = 6;
        let (name, value) = match option {
            O::ReceiveMtu(size) => (SO_L2CAP_IMTU, size),
            O::FlushTimeout(timeout) => (SO_L2CAP_FLUSH, timeout),
            O::Encrypted(encrypted) => (SO_L2CAP_ENCRYPTED, u16::from(encrypted)),
        };
        setsockopt_val(fd, SOL_L2CAP, name, &value)
    }

    pub(super) fn apply_common_connect(
        fd: BorrowedFd<'_>,
        common: &CommonConnectSetup,
    ) -> Result<(), Error> {
        apply_shared_common(
            fd,
            SharedCommon {
                nodelay: common.flags.contains(ConnectFlags::NODELAY),
                enable_keepalive: common.flags.contains(ConnectFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )?;
        if common.flags.contains(ConnectFlags::TCP_FASTOPEN) {
            apply_fastopen(fd, true)?;
        }
        apply_udp_gso_gro(fd, common.udp_gso_size, common.flags.contains(ConnectFlags::UDP_GRO))
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd")),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux and FreeBSD")
    )]
    fn apply_congestion(
        fd: BorrowedFd<'_>,
        congestion: unix::CongestionAlgorithm,
    ) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            sockopt::set_tcp_congestion(fd, congestion.as_str()).map_err(map_sockopt_errno)
        }
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            let _ = (fd, congestion);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_vendor = "apple")),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux and Apple")
    )]
    fn apply_notsent_lowat(fd: BorrowedFd<'_>, bytes: u32) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            #[cfg(target_os = "linux")]
            const LOWAT: libc::c_int = libc::TCP_NOTSENT_LOWAT;
            #[cfg(target_vendor = "apple")]
            const LOWAT: libc::c_int = super::apple::TCP_NOTSENT_LOWAT;
            let val =
                libc::c_int::try_from(bytes).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::IPPROTO_TCP, LOWAT, val)
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
        {
            let _ = (fd, bytes);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_rcvlowat(fd: BorrowedFd<'_>, bytes: NonZeroU32) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            let val = libc::c_int::try_from(bytes.get())
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_RCVLOWAT, val)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        {
            let _ = (fd, bytes);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_maxseg(fd: BorrowedFd<'_>, mss: NonZeroU32) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            let val = libc::c_int::try_from(mss.get())
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, val)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        {
            let _ = (fd, mss);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd", target_os = "dragonfly")),
        expect(
            clippy::missing_const_for_fn,
            reason = "performs setsockopt on Linux, FreeBSD and DragonFly"
        )
    )]
    fn apply_defer_accept(fd: BorrowedFd<'_>, dur: Duration) -> Result<(), Error> {
        if dur.is_zero() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        core::cfg_select! {
            target_os = "linux" => {{
                let secs = if dur.subsec_nanos() > 0 {
                    dur.as_secs().checked_add(1).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?
                } else {
                    dur.as_secs()
                };
                let val =
                    libc::c_int::try_from(secs).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
                setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, val)
            }}
            any(target_os = "freebsd", target_os = "dragonfly") => {{
                #[repr(C)]
                struct AcceptFilterArg {
                    af_name: [u8; 16],
                    af_arg: [u8; 240],
                }
                const _: () =
                    assert!(size_of::<AcceptFilterArg>() == size_of::<libc::accept_filter_arg>());
                let mut arg = AcceptFilterArg { af_name: [0; 16], af_arg: [0; 240] };
                let name = b"dataready";
                for (dst, &src) in arg.af_name.iter_mut().zip(name) {
                    *dst = src;
                }
                setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_ACCEPTFILTER, &arg)
            }}
            _ => {{
                let _ = fd;
                Err(Error::new(ErrorKind::Unsupported))
            }}
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd")),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux and FreeBSD")
    )]
    fn apply_freebind(fd: BorrowedFd<'_>) -> Result<(), Error> {
        core::cfg_select! {
            target_os = "linux" => {{
                match socket_ip_family(fd)? {
                    IpFamily::V4 => sockopt::set_ip_freebind(fd, true).map_err(map_sockopt_errno),
                    IpFamily::V6 => sockopt::set_ipv6_freebind(fd, true).map_err(map_sockopt_errno),
                }
            }}
            target_os = "freebsd" => {{
                match socket_ip_family(fd)? {
                    IpFamily::V4 => setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_BINDANY, 1),
                    IpFamily::V6 => setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_BINDANY, 1),
                }
            }}
            _ => {{
                let _ = fd;
                Err(Error::new(ErrorKind::Unsupported))
            }}
        }
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux")
    )]
    fn apply_transparent(fd: BorrowedFd<'_>) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            match socket_ip_family(fd)? {
                IpFamily::V4 => setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, 1),
                IpFamily::V6 => setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, 1),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", kqueue)),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt elsewhere")
    )]
    fn apply_pktinfo(fd: BorrowedFd<'_>) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            match socket_ip_family(fd)? {
                IpFamily::V4 => setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1),
                IpFamily::V6 => setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1),
            }
        }
        #[cfg(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            match socket_ip_family(fd)? {
                IpFamily::V4 => setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1),
                IpFamily::V6 => setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1),
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        {
            let _ = fd;
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    fn apply_unix_flags(fd: BorrowedFd<'_>, flags: unix::UnixFlags) -> Result<(), Error> {
        if flags.contains(unix::UnixFlags::FREEBIND) {
            apply_freebind(fd)?;
        }
        if flags.contains(unix::UnixFlags::TRANSPARENT) {
            apply_transparent(fd)?;
        }
        if flags.contains(unix::UnixFlags::PKTINFO) {
            apply_pktinfo(fd)?;
        }
        Ok(())
    }

    pub(super) fn apply_unix_socket(
        fd: BorrowedFd<'_>,
        setup: &unix::UnixSocketSetup,
    ) -> Result<(), Error> {
        apply_unix_flags(fd, setup.flags)?;
        if let Some(dur) = setup.defer_accept {
            apply_defer_accept(fd, dur)?;
        }
        if let Some(congestion) = setup.congestion {
            apply_congestion(fd, congestion)?;
        }
        if let Some(lowat) = setup.notsent_lowat {
            apply_notsent_lowat(fd, lowat)?;
        }
        if let Some(lowat) = setup.rcvlowat {
            apply_rcvlowat(fd, lowat)?;
        }
        if let Some(maxseg) = setup.maxseg {
            apply_maxseg(fd, maxseg)?;
        }
        Ok(())
    }

    pub(super) fn apply_unix_accept(
        fd: BorrowedFd<'_>,
        setup: &unix::UnixAcceptSetup,
    ) -> Result<(), Error> {
        if setup.flags.contains(unix::UnixAcceptFlags::PKTINFO) {
            apply_pktinfo(fd)?;
        }
        if let Some(congestion) = setup.congestion {
            apply_congestion(fd, congestion)?;
        }
        if let Some(lowat) = setup.notsent_lowat {
            apply_notsent_lowat(fd, lowat)?;
        }
        if let Some(lowat) = setup.rcvlowat {
            apply_rcvlowat(fd, lowat)?;
        }
        Ok(())
    }

    pub(super) fn apply_unix_connect(
        fd: BorrowedFd<'_>,
        setup: &unix::UnixConnectSetup,
    ) -> Result<(), Error> {
        apply_unix_flags(fd, setup.flags)?;
        if let Some(congestion) = setup.congestion {
            apply_congestion(fd, congestion)?;
        }
        if let Some(lowat) = setup.notsent_lowat {
            apply_notsent_lowat(fd, lowat)?;
        }
        if let Some(lowat) = setup.rcvlowat {
            apply_rcvlowat(fd, lowat)?;
        }
        if let Some(maxseg) = setup.maxseg {
            apply_maxseg(fd, maxseg)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[derive(Clone, Copy, Default)]
    struct SharedLinux {
        flags: super::linux::LinuxFlags,
        busy_poll: Option<Duration>,
        busy_poll_budget: Option<u32>,
        max_pacing_rate: Option<u32>,
        txtime: Option<super::linux::TxTime>,
        mark: Option<u32>,
        priority: Option<u32>,
        bind_to_device: Option<super::linux::InterfaceName>,
        quickack: Option<bool>,
        user_timeout: Option<Duration>,
        cork: Option<bool>,
    }

    #[cfg(target_os = "linux")]
    fn apply_linux_shared(fd: BorrowedFd<'_>, opts: SharedLinux) -> Result<(), Error> {
        if let Some(dur) = opts.busy_poll {
            let micros = super::duration_to_micros_ceil_i32(dur)?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_BUSY_POLL, micros)?;
        }
        if opts.flags.contains(super::linux::LinuxFlags::PREFER_BUSY_POLL) {
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_PREFER_BUSY_POLL, 1)?;
        }
        if opts.flags.contains(super::linux::LinuxFlags::TX_TIMESTAMP) {
            let flags = libc::SOF_TIMESTAMPING_TX_SOFTWARE
                | libc::SOF_TIMESTAMPING_SOFTWARE
                | libc::SOF_TIMESTAMPING_OPT_ID
                | libc::SOF_TIMESTAMPING_OPT_TSONLY;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPING, flags.cast_signed())?;
        }
        if let Some(budget) = opts.busy_poll_budget {
            let val =
                libc::c_int::try_from(budget).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_BUSY_POLL_BUDGET, val)?;
        }
        if let Some(rate) = opts.max_pacing_rate {
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE, &rate)?;
        }
        if let Some(txtime) = opts.txtime {
            let raw = libc::sock_txtime {
                clockid: txtime.clock.to_clockid(),
                flags: txtime.flags.bits(),
            };
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_TXTIME, &raw)?;
        }
        if let Some(mark) = opts.mark {
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
        }
        if let Some(priority) = opts.priority {
            let val =
                libc::c_int::try_from(priority).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, val)?;
        }
        if let Some(dev) = opts.bind_to_device {
            setsockopt_slice(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.opt_bytes())?;
        }
        if let Some(quickack) = opts.quickack {
            sockopt::set_tcp_quickack(fd, quickack).map_err(map_sockopt_errno)?;
        }
        if let Some(timeout) = opts.user_timeout {
            let millis = super::duration_to_millis_ceil_u32(timeout)?;
            sockopt::set_tcp_user_timeout(fd, millis).map_err(map_sockopt_errno)?;
        }
        if opts.flags.contains(super::linux::LinuxFlags::THIN_LINEAR_TIMEOUTS) {
            sockopt::set_tcp_thin_linear_timeouts(fd, true).map_err(map_sockopt_errno)?;
        }
        if let Some(cork) = opts.cork {
            sockopt::set_tcp_cork(fd, cork).map_err(map_sockopt_errno)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn apply_steering(
        fd: BorrowedFd<'_>,
        steering: super::linux::Steering<'_>,
    ) -> Result<(), Error> {
        use super::linux::Steering;

        match steering {
            Steering::IncomingCpu(cpu) => {
                sockopt::set_socket_incoming_cpu(fd, cpu).map_err(map_sockopt_errno)
            }
            Steering::Classic(insns) => {
                let len = libc::c_ushort::try_from(insns.len())
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
                let prog = libc::sock_fprog {
                    len,
                    filter: insns.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_ATTACH_REUSEPORT_CBPF, &prog)
            }
            Steering::Ebpf(ebpf) => {
                if let Some(sockarray) = ebpf.sockarray {
                    let info = super::bpf_map_info(sockarray)?;
                    info.validate_sockarray(ebpf.shard_index)?;
                }
                if let Some(load_map) = ebpf.load_map {
                    let info = super::bpf_map_info(load_map)?;
                    info.validate_load_map(ebpf.shard_index)?;
                }
                let prog_fd = ebpf.prog.as_raw_fd();
                setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_ATTACH_REUSEPORT_EBPF, prog_fd)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn apply_linux_socket(
        fd: BorrowedFd<'_>,
        setup: &super::linux::LinuxSocketSetup<'_>,
    ) -> Result<(), Error> {
        if let Some(steering) = setup.steering {
            apply_steering(fd, steering)?;
        }
        apply_linux_shared(
            fd,
            SharedLinux {
                flags: setup.flags,
                busy_poll: setup.busy_poll,
                busy_poll_budget: setup.busy_poll_budget,
                max_pacing_rate: setup.max_pacing_rate,
                txtime: setup.txtime,
                mark: setup.mark,
                priority: setup.priority,
                bind_to_device: setup.bind_to_device,
                quickack: setup.quickack,
                user_timeout: setup.user_timeout,
                cork: setup.cork,
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn apply_linux_accept(
        fd: BorrowedFd<'_>,
        setup: &super::linux::LinuxAcceptSetup,
    ) -> Result<(), Error> {
        apply_linux_shared(
            fd,
            SharedLinux {
                flags: setup.flags,
                busy_poll: setup.busy_poll,
                busy_poll_budget: setup.busy_poll_budget,
                max_pacing_rate: setup.max_pacing_rate,
                txtime: setup.txtime,
                mark: setup.mark,
                priority: setup.priority,
                bind_to_device: None,
                quickack: setup.quickack,
                user_timeout: setup.user_timeout,
                cork: setup.cork,
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn apply_linux_connect(
        fd: BorrowedFd<'_>,
        setup: &super::linux::LinuxConnectSetup,
    ) -> Result<(), Error> {
        apply_linux_shared(
            fd,
            SharedLinux {
                flags: setup.flags,
                busy_poll: setup.busy_poll,
                busy_poll_budget: setup.busy_poll_budget,
                max_pacing_rate: setup.max_pacing_rate,
                txtime: setup.txtime,
                mark: setup.mark,
                priority: setup.priority,
                bind_to_device: setup.bind_to_device,
                quickack: setup.quickack,
                user_timeout: setup.user_timeout,
                cork: setup.cork,
            },
        )
    }

    #[cfg(target_os = "freebsd")]
    fn apply_freebsd_function_block(
        fd: BorrowedFd<'_>,
        blk: super::freebsd::TcpFunctionBlock,
    ) -> Result<(), Error> {
        #[repr(C)]
        struct TcpFunctionSet {
            function_set_name: [u8; 32],
            pcbcnt: u32,
        }
        const _: () = assert!(size_of::<TcpFunctionSet>() == size_of::<libc::tcp_function_set>());
        const _: () = assert!(align_of::<TcpFunctionSet>() == align_of::<libc::tcp_function_set>());
        let arg = TcpFunctionSet { function_set_name: blk.raw_bytes(), pcbcnt: 0 };
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_FUNCTION_BLK, &arg)
    }

    #[cfg(target_os = "freebsd")]
    pub(super) fn apply_freebsd_socket(
        fd: BorrowedFd<'_>,
        setup: &super::freebsd::FreeBsdSocketSetup,
    ) -> Result<(), Error> {
        if let Some(blk) = setup.function_block {
            apply_freebsd_function_block(fd, blk)?;
        }
        if let Some(fib) = setup.fib {
            let val =
                libc::c_int::try_from(fib).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_SETFIB, val)?;
        }
        if let Some(cookie) = setup.user_cookie {
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, &cookie)?;
        }
        Ok(())
    }

    #[cfg(target_os = "freebsd")]
    pub(super) fn apply_freebsd_accept(
        fd: BorrowedFd<'_>,
        setup: &super::freebsd::FreeBsdAcceptSetup,
    ) -> Result<(), Error> {
        if let Some(blk) = setup.function_block {
            apply_freebsd_function_block(fd, blk)?;
        }
        if let Some(cookie) = setup.user_cookie {
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, &cookie)?;
        }
        Ok(())
    }

    #[cfg(target_os = "freebsd")]
    pub(super) fn apply_freebsd_connect(
        fd: BorrowedFd<'_>,
        setup: &super::freebsd::FreeBsdConnectSetup,
    ) -> Result<(), Error> {
        if let Some(blk) = setup.function_block {
            apply_freebsd_function_block(fd, blk)?;
        }
        if let Some(fib) = setup.fib {
            let val =
                libc::c_int::try_from(fib).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_SETFIB, val)?;
        }
        if let Some(cookie) = setup.user_cookie {
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, &cookie)?;
        }
        Ok(())
    }

    #[cfg(target_os = "dragonfly")]
    #[expect(clippy::unnecessary_wraps, reason = "the signature of the other systems' setup")]
    pub(super) const fn apply_dragonfly_socket(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlySocketSetup,
    ) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(target_os = "dragonfly")]
    #[expect(clippy::unnecessary_wraps, reason = "the signature of the other systems' setup")]
    pub(super) const fn apply_dragonfly_accept(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlyAcceptSetup,
    ) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(target_os = "dragonfly")]
    #[expect(clippy::unnecessary_wraps, reason = "the signature of the other systems' setup")]
    pub(super) const fn apply_dragonfly_connect(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlyConnectSetup,
    ) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    fn set_apple_option(
        fd: BorrowedFd<'_>,
        option: super::apple::AppleOption,
    ) -> Result<(), Error> {
        use super::apple::{self, AppleOption as O};
        match option {
            O::NoPush(hold) => apply_apple_nopush(fd, hold),
            O::ConnectTimeout(seconds) => {
                let seconds = libc::c_int::try_from(seconds)
                    .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
                setsockopt_cint(fd, libc::IPPROTO_TCP, apple::TCP_CONNECTIONTIMEOUT, seconds)
            }
            O::ServiceType(service) => {
                setsockopt_cint(fd, libc::SOL_SOCKET, apple::SO_NET_SERVICE_TYPE, service.raw())
            }
        }
    }

    #[cfg(target_vendor = "apple")]
    fn apply_apple_nopush(fd: BorrowedFd<'_>, hold: bool) -> Result<(), Error> {
        setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_NOPUSH, libc::c_int::from(hold))
    }

    #[cfg(target_vendor = "apple")]
    fn apply_apple_bound_if(fd: BorrowedFd<'_>, idx: NonZeroU32) -> Result<(), Error> {
        let val = idx.get();
        match socket_ip_family(fd)? {
            IpFamily::V4 => setsockopt_val(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, &val),
            IpFamily::V6 => setsockopt_val(fd, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, &val),
        }
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn apply_apple_socket(
        fd: BorrowedFd<'_>,
        setup: &super::apple::AppleSocketSetup,
    ) -> Result<(), Error> {
        if setup.flags.contains(super::apple::AppleFlags::RANDOMPORT) {
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_RANDOMPORT, 1)?;
        }
        if setup.flags.contains(super::apple::AppleFlags::REUSESHAREUID) {
            setsockopt_cint(fd, libc::SOL_SOCKET, libc::SO_REUSESHAREUID, 1)?;
        }
        if let Some(idx) = setup.bound_if {
            apply_apple_bound_if(fd, idx)?;
        }
        if let Some(nopush) = setup.nopush {
            apply_apple_nopush(fd, nopush)?;
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn apply_apple_accept(
        fd: BorrowedFd<'_>,
        setup: super::apple::AppleAcceptSetup,
    ) -> Result<(), Error> {
        if let Some(nopush) = setup.nopush {
            apply_apple_nopush(fd, nopush)?;
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn apply_apple_connect(
        fd: BorrowedFd<'_>,
        setup: super::apple::AppleConnectSetup,
    ) -> Result<(), Error> {
        if let Some(idx) = setup.bound_if {
            apply_apple_bound_if(fd, idx)?;
        }
        if let Some(nopush) = setup.nopush {
            apply_apple_nopush(fd, nopush)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod os {
    use core::num::NonZeroU32;
    use core::ptr;
    use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

    use windows_sys::Win32::Networking::WinSock::{
        self as W, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IP_MREQ, IPV6_MREQ, LINGER, SOCKET,
    };

    use super::{
        AcceptFlags, CommonAcceptSetup, CommonConnectSetup, CommonSocketSetup, ConnectFlags,
        KeepAlive, Linger, MulticastMembership, ReuseMode, SocketFlags,
        duration_to_millis_ceil_u32, duration_to_secs_ceil_u16, duration_to_secs_ceil_u32, windows,
    };
    use crate::error::{Error, ErrorKind};

    fn socket_of(handle: BorrowedHandle<'_>) -> SOCKET {
        handle.as_raw_handle().addr()
    }

    fn last_wsa_error() -> Error {
        // SAFETY: reads Winsock thread-local last error.
        let code = unsafe { W::WSAGetLastError() };
        Error::from_win32(code.cast_unsigned())
    }

    fn setsockopt_val<T>(sock: SOCKET, level: i32, optname: i32, val: &T) -> Result<(), Error> {
        let optlen =
            i32::try_from(size_of::<T>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `sock` is borrowed alive for this call and `val` points to
        // `optlen` initialized readable bytes for `setsockopt`.
        let res = unsafe { W::setsockopt(sock, level, optname, ptr::from_ref(val).cast(), optlen) };
        if res == 0 {
            return Ok(());
        }
        Err(last_wsa_error())
    }

    fn wsa_ioctl_in<T>(sock: SOCKET, code: u32, input: &T) -> Result<(), Error> {
        let in_len =
            u32::try_from(size_of::<T>()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut returned = 0_u32;
        // SAFETY: `sock` is borrowed alive for the synchronous `WSAIoctl` call,
        // `input` holds `in_len` readable bytes, and `returned` is writable.
        let res = unsafe {
            W::WSAIoctl(
                sock,
                code,
                ptr::from_ref(input).cast(),
                in_len,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
                None,
            )
        };
        if res == 0 {
            return Ok(());
        }
        Err(last_wsa_error())
    }

    #[derive(Clone, Copy, Default)]
    struct SharedCommon {
        nodelay: bool,
        enable_keepalive: bool,
        recv_buffer: Option<NonZeroU32>,
        send_buffer: Option<NonZeroU32>,
        linger: Option<Linger>,
        keepalive: Option<KeepAlive>,
        ttl: Option<u8>,
        hop_limit: Option<u8>,
        tos: Option<u8>,
        traffic_class: Option<u8>,
    }

    fn apply_shared_common(sock: SOCKET, opts: SharedCommon) -> Result<(), Error> {
        if opts.nodelay {
            setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_NODELAY, &1_i32)?;
        }
        if opts.enable_keepalive || opts.keepalive.is_some() {
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_KEEPALIVE, &1_i32)?;
        }
        if let Some(ka) = opts.keepalive {
            if let Some(idle) = ka.idle {
                let secs = duration_to_secs_ceil_u32(idle)?;
                setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_KEEPIDLE, &secs)?;
            }
            if let Some(interval) = ka.interval {
                let secs = duration_to_secs_ceil_u32(interval)?;
                setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_KEEPINTVL, &secs)?;
            }
            if let Some(count) = ka.count {
                let val = count.get();
                setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_KEEPCNT, &val)?;
            }
        }
        if let Some(sz) = opts.recv_buffer {
            let val = i32::try_from(sz.get()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_RCVBUF, &val)?;
        }
        if let Some(sz) = opts.send_buffer {
            let val = i32::try_from(sz.get()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_SNDBUF, &val)?;
        }
        if let Some(linger) = opts.linger {
            let raw = match linger {
                Linger::Disabled => LINGER { l_onoff: 0, l_linger: 0 },
                Linger::Timeout(dur) => {
                    LINGER { l_onoff: 1, l_linger: duration_to_secs_ceil_u16(dur)? }
                }
            };
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_LINGER, &raw)?;
        }
        if let Some(ttl) = opts.ttl {
            setsockopt_val(sock, W::IPPROTO_IP, W::IP_TTL, &i32::from(ttl))?;
        }
        if let Some(hops) = opts.hop_limit {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_UNICAST_HOPS, &i32::from(hops))?;
        }
        if let Some(tos) = opts.tos {
            setsockopt_val(sock, W::IPPROTO_IP, W::IP_TOS, &i32::from(tos))?;
        }
        if let Some(tc) = opts.traffic_class {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_TCLASS, &i32::from(tc))?;
        }
        Ok(())
    }

    pub(super) fn apply_common_socket(
        fd: BorrowedHandle<'_>,
        common: &CommonSocketSetup,
    ) -> Result<(), Error> {
        let sock = socket_of(fd);
        if let Some(reuse) = common.reuse {
            match reuse {
                ReuseMode::RestartSafe => {
                    setsockopt_val(sock, W::SOL_SOCKET, W::SO_EXCLUSIVEADDRUSE, &1_i32)?;
                }
                // SharedPort on Windows uses a shared AcceptEx listener rather
                // than a per-socket bind option.
                ReuseMode::SharedPort => return Err(Error::new(ErrorKind::Unsupported)),
            }
        }
        if let Some(v6only) = common.ipv6_v6only {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_V6ONLY, &i32::from(v6only))?;
        }
        if common.flags.contains(SocketFlags::BROADCAST) {
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_BROADCAST, &1_i32)?;
        }
        apply_shared_common(
            sock,
            SharedCommon {
                nodelay: common.flags.contains(SocketFlags::NODELAY),
                enable_keepalive: common.flags.contains(SocketFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )?;
        if common.flags.contains(SocketFlags::TCP_FASTOPEN) {
            setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_FASTOPEN, &1_i32)?;
        }
        apply_multicast(sock, common)?;
        if let Some(size) = common.udp_gso_size {
            setsockopt_val(sock, W::IPPROTO_UDP, W::UDP_SEND_MSG_SIZE, &u32::from(size.get()))?;
        }
        if common.flags.contains(SocketFlags::UDP_GRO) {
            setsockopt_val(
                sock,
                W::IPPROTO_UDP,
                W::UDP_RECV_MAX_COALESCED_SIZE,
                &u32::from(u16::MAX),
            )?;
        }
        apply_receive_records(fd, common.flags)
    }

    /// Enables the per-datagram receive records that `flags` names. Winsock
    /// receive timestamps need `SIO_TIMESTAMPING`, which is not wired.
    fn apply_receive_records(fd: BorrowedHandle<'_>, flags: SocketFlags) -> Result<(), Error> {
        if flags.contains(SocketFlags::RX_TIMESTAMP) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let hop = flags.contains(SocketFlags::RECV_HOP_LIMIT);
        let class = flags.contains(SocketFlags::RECV_TRAFFIC_CLASS);
        if !(hop || class) {
            return Ok(());
        }
        // Only UDP sockets carry these records.
        let domain = crate::sys::windows::message::udp_domain(fd)
            .ok_or(Error::new(ErrorKind::Unsupported))?;
        let v4 = domain == crate::op::SocketDomain::Ipv4;
        let sock = socket_of(fd);
        if hop {
            let (level, option) = if v4 {
                (W::IPPROTO_IP, W::IP_HOPLIMIT)
            } else {
                (W::IPPROTO_IPV6, W::IPV6_HOPLIMIT)
            };
            setsockopt_val(sock, level, option, &1_i32)?;
        }
        if class {
            let (level, option) = if v4 {
                (W::IPPROTO_IP, W::IP_RECVTOS)
            } else {
                (W::IPPROTO_IPV6, W::IPV6_RECVTCLASS)
            };
            setsockopt_val(sock, level, option, &1_i32)?;
        }
        Ok(())
    }

    fn apply_multicast(sock: SOCKET, common: &CommonSocketSetup) -> Result<(), Error> {
        if let Some(loop_v4) = common.multicast_loop_v4 {
            setsockopt_val(sock, W::IPPROTO_IP, W::IP_MULTICAST_LOOP, &i32::from(loop_v4))?;
        }
        if let Some(loop_v6) = common.multicast_loop_v6 {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_MULTICAST_LOOP, &i32::from(loop_v6))?;
        }
        if let Some(ttl) = common.multicast_ttl_v4 {
            setsockopt_val(sock, W::IPPROTO_IP, W::IP_MULTICAST_TTL, &i32::from(ttl))?;
        }
        if let Some(hops) = common.multicast_hops_v6 {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_MULTICAST_HOPS, &i32::from(hops))?;
        }
        if let Some(iface) = common.multicast_if_v4 {
            let addr = IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(iface.octets()) } };
            setsockopt_val(sock, W::IPPROTO_IP, W::IP_MULTICAST_IF, &addr)?;
        }
        if let Some(idx) = common.multicast_if_v6 {
            setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_MULTICAST_IF, &idx)?;
        }
        if let Some(join) = common.multicast_join {
            match join {
                MulticastMembership::V4 { group, interface } => {
                    let mreq = IP_MREQ {
                        imr_multiaddr: IN_ADDR {
                            S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(group.octets()) },
                        },
                        imr_interface: IN_ADDR {
                            S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(interface.octets()) },
                        },
                    };
                    setsockopt_val(sock, W::IPPROTO_IP, W::IP_ADD_MEMBERSHIP, &mreq)?;
                }
                MulticastMembership::V6 { group, interface_index } => {
                    let mreq = IPV6_MREQ {
                        ipv6mr_multiaddr: IN6_ADDR { u: IN6_ADDR_0 { Byte: group.octets() } },
                        ipv6mr_interface: interface_index,
                    };
                    setsockopt_val(sock, W::IPPROTO_IPV6, W::IPV6_ADD_MEMBERSHIP, &mreq)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn apply_common_accept(
        fd: BorrowedHandle<'_>,
        common: &CommonAcceptSetup,
    ) -> Result<(), Error> {
        apply_shared_common(
            socket_of(fd),
            SharedCommon {
                nodelay: common.flags.contains(AcceptFlags::NODELAY),
                enable_keepalive: common.flags.contains(AcceptFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )
    }

    pub(super) fn set_option(
        fd: BorrowedHandle<'_>,
        option: super::SocketOption,
    ) -> Result<(), Error> {
        let sock = socket_of(fd);
        let mut opts = SharedCommon::default();
        match option {
            super::SocketOption::TcpNoDelay(enable) => {
                return setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_NODELAY, &i32::from(enable));
            }
            super::SocketOption::KeepAlive(enable) => {
                return setsockopt_val(sock, W::SOL_SOCKET, W::SO_KEEPALIVE, &i32::from(enable));
            }
            super::SocketOption::Linger(linger) => opts.linger = Some(linger),
            super::SocketOption::RecvBuffer(size) => opts.recv_buffer = Some(size),
            super::SocketOption::SendBuffer(size) => opts.send_buffer = Some(size),
            super::SocketOption::Ttl(ttl) => opts.ttl = Some(ttl),
            super::SocketOption::HopLimit(hops) => opts.hop_limit = Some(hops),
            super::SocketOption::Tos(tos) => opts.tos = Some(tos),
            super::SocketOption::TrafficClass(class) => opts.traffic_class = Some(class),
            super::SocketOption::Windows(option) => {
                let (ack_frequency, keepalive) = match option {
                    windows::WindowsOption::AckFrequency(segments) => (Some(segments), None),
                    windows::WindowsOption::KeepAliveVals(timing) => (None, Some(timing)),
                    windows::WindowsOption::HyperV(option) => {
                        return set_hyperv_option(sock, option);
                    }
                    windows::WindowsOption::Bluetooth(option) => {
                        return set_bluetooth_option(sock, option);
                    }
                };
                let flags = windows::WindowsFlags::empty();
                return apply_windows_shared(sock, flags, None, ack_frequency, None, keepalive);
            }
        }
        apply_shared_common(sock, opts)
    }

    fn set_hyperv_option(sock: SOCKET, option: windows::HyperVOption) -> Result<(), Error> {
        use windows_sys::Win32::System::Hypervisor::{
            HV_PROTOCOL_RAW, HVSOCKET_CONNECT_TIMEOUT, HVSOCKET_CONNECT_TIMEOUT_MAX,
            HVSOCKET_CONNECTED_SUSPEND,
        };
        let (name, value) = match option {
            windows::HyperVOption::ConnectTimeout(time) => {
                let time = duration_to_millis_ceil_u32(time)?;
                if time > HVSOCKET_CONNECT_TIMEOUT_MAX {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                (HVSOCKET_CONNECT_TIMEOUT, time)
            }
            windows::HyperVOption::ConnectedSuspend(keep) => {
                (HVSOCKET_CONNECTED_SUSPEND, u32::from(keep))
            }
        };
        setsockopt_val(sock, HV_PROTOCOL_RAW.cast_signed(), name.cast_signed(), &value)
    }

    fn set_bluetooth_option(sock: SOCKET, option: windows::BluetoothOption) -> Result<(), Error> {
        use windows::BluetoothOption as O;
        use windows_sys::Win32::Devices::Bluetooth::{
            RFCOMM_MAX_MTU, RFCOMM_MIN_MTU, SO_BTH_AUTHENTICATE, SO_BTH_ENCRYPT, SO_BTH_MTU,
            SO_BTH_MTU_MAX, SO_BTH_MTU_MIN, SOL_RFCOMM,
        };
        let size = |size: u16| {
            let size = u32::from(size);
            let valid = (RFCOMM_MIN_MTU..=RFCOMM_MAX_MTU).contains(&size);
            valid.then_some(size).ok_or(Error::new(ErrorKind::InvalidInput))
        };
        let (name, value) = match option {
            O::Authenticate => (SO_BTH_AUTHENTICATE, 1),
            O::Encrypt => (SO_BTH_ENCRYPT, 1),
            O::Mtu(mtu) => (SO_BTH_MTU, size(mtu)?),
            O::MtuMin(mtu) => (SO_BTH_MTU_MIN, size(mtu)?),
            O::MtuMax(mtu) => (SO_BTH_MTU_MAX, size(mtu)?),
        };
        setsockopt_val(sock, SOL_RFCOMM.cast_signed(), name.cast_signed(), &value)
    }

    pub(super) fn apply_common_connect(
        fd: BorrowedHandle<'_>,
        common: &CommonConnectSetup,
    ) -> Result<(), Error> {
        let sock = socket_of(fd);
        apply_shared_common(
            sock,
            SharedCommon {
                nodelay: common.flags.contains(ConnectFlags::NODELAY),
                enable_keepalive: common.flags.contains(ConnectFlags::KEEPALIVE),
                recv_buffer: common.recv_buffer,
                send_buffer: common.send_buffer,
                linger: common.linger,
                keepalive: common.keepalive,
                ttl: common.ttl,
                hop_limit: common.hop_limit,
                tos: common.tos,
                traffic_class: common.traffic_class,
            },
        )?;
        if common.flags.contains(ConnectFlags::TCP_FASTOPEN) {
            setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_FASTOPEN, &1_i32)?;
        }
        if let Some(size) = common.udp_gso_size {
            setsockopt_val(sock, W::IPPROTO_UDP, W::UDP_SEND_MSG_SIZE, &u32::from(size.get()))?;
        }
        if common.flags.contains(ConnectFlags::UDP_GRO) {
            setsockopt_val(
                sock,
                W::IPPROTO_UDP,
                W::UDP_RECV_MAX_COALESCED_SIZE,
                &u32::from(u16::MAX),
            )?;
        }
        Ok(())
    }

    fn apply_windows_shared(
        sock: SOCKET,
        flags: windows::WindowsFlags,
        tcp_timestamps: Option<bool>,
        ack_frequency: Option<NonZeroU32>,
        cpu_affinity: Option<windows::CpuAffinity>,
        keepalive_vals: Option<windows::KeepAliveVals>,
    ) -> Result<(), Error> {
        if flags.contains(windows::WindowsFlags::FAIL_CONNECT_ON_ICMP_ERROR) {
            setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_FAIL_CONNECT_ON_ICMP_ERROR, &1_i32)?;
        }
        if flags.contains(windows::WindowsFlags::RANDOMIZE_PORT) {
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_RANDOMIZE_PORT, &1_i32)?;
        }
        if flags.contains(windows::WindowsFlags::REUSE_UNICASTPORT) {
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_REUSE_UNICASTPORT, &1_i32)?;
        }
        if flags.contains(windows::WindowsFlags::PORT_SCALABILITY) {
            setsockopt_val(sock, W::SOL_SOCKET, W::SO_PORT_SCALABILITY, &1_i32)?;
        }
        if let Some(ts) = tcp_timestamps {
            setsockopt_val(sock, W::IPPROTO_TCP, W::TCP_TIMESTAMPS, &i32::from(ts))?;
        }
        if let Some(freq) = ack_frequency {
            wsa_ioctl_in(sock, W::SIO_TCP_SET_ACK_FREQUENCY, &freq.get())?;
        }
        if let Some(affinity) = cpu_affinity {
            #[repr(C)]
            struct SocketProcessorAffinity {
                group: u16,
                number: u8,
                reserved_proc: u8,
                numa_node_id: u16,
                reserved: u16,
            }
            const _: () = assert!(size_of::<SocketProcessorAffinity>() == 8);
            let raw = SocketProcessorAffinity {
                group: affinity.group,
                number: affinity.processor,
                reserved_proc: 0,
                numa_node_id: affinity.numa_node,
                reserved: 0,
            };
            wsa_ioctl_in(sock, W::SIO_CPU_AFFINITY, &raw)?;
        }
        if let Some(ka) = keepalive_vals {
            let raw = W::tcp_keepalive {
                onoff: u32::from(ka.enabled),
                keepalivetime: duration_to_millis_ceil_u32(ka.time)?,
                keepaliveinterval: duration_to_millis_ceil_u32(ka.interval)?,
            };
            wsa_ioctl_in(sock, W::SIO_KEEPALIVE_VALS, &raw)?;
        }
        Ok(())
    }

    pub(super) fn apply_windows_socket(
        fd: BorrowedHandle<'_>,
        setup: &windows::WindowsSocketSetup,
    ) -> Result<(), Error> {
        apply_windows_shared(
            socket_of(fd),
            setup.flags,
            setup.tcp_timestamps,
            setup.ack_frequency,
            setup.cpu_affinity,
            setup.keepalive_vals,
        )
    }

    pub(super) fn apply_windows_accept(
        fd: BorrowedHandle<'_>,
        setup: &windows::WindowsAcceptSetup,
    ) -> Result<(), Error> {
        apply_windows_shared(
            socket_of(fd),
            windows::WindowsFlags::empty(),
            None,
            setup.ack_frequency,
            setup.cpu_affinity,
            setup.keepalive_vals,
        )
    }

    pub(super) fn apply_windows_connect(
        fd: BorrowedHandle<'_>,
        setup: &windows::WindowsConnectSetup,
    ) -> Result<(), Error> {
        apply_windows_shared(
            socket_of(fd),
            setup.flags,
            setup.tcp_timestamps,
            setup.ack_frequency,
            setup.cpu_affinity,
            setup.keepalive_vals,
        )
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/options.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/options.rs"]
mod proofs;
