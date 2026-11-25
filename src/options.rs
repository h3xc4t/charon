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
//! ```compile_fail,E0609
//! let setup = charon::options::SocketSetup::default();
//! let _ = (&setup.unix, &setup.windows);
//! ```
//!
//! ```compile_fail,E0609
//! let setup = charon::options::SocketSetup::default();
//! let _ = (&setup.linux, &setup.freebsd, &setup.apple);
//! ```
//!
//! Engine-owned options (`O_NONBLOCK`, `FD_CLOEXEC`, `SO_ZEROCOPY`, `TCP_ULP`,
//! `SO_NOSIGPIPE`, `SO_UPDATE_ACCEPT_CONTEXT`, `SO_UPDATE_CONNECT_CONTEXT`,
//! `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`) belong to no tier.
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

/// Typed options applied when opening a file via
/// [`SyscallOp::OpenAt`](crate::op::SyscallOp::OpenAt).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpenSetup {
    /// Page-cache policy for the opened file descriptor.
    pub cache: CacheMode,
}

impl OpenSetup {
    /// Default options: normal page-cache I/O ([`CacheMode::Cached`]).
    #[must_use]
    pub const fn new() -> Self {
        Self::cached()
    }

    /// Normal page-cache-backed open ([`CacheMode::Cached`]).
    #[must_use]
    pub const fn cached() -> Self {
        Self { cache: CacheMode::Cached }
    }

    /// Direct, unbuffered open ([`CacheMode::Direct`]).
    #[must_use]
    pub const fn direct() -> Self {
        Self { cache: CacheMode::Direct }
    }
}

#[cfg(test)]
mod open_setup_tests {
    use super::*;

    #[test]
    fn open_setup_defaults_to_cached_and_direct_sets_direct() {
        assert_eq!(OpenSetup::default(), OpenSetup::cached());
        assert_eq!(OpenSetup::new(), OpenSetup::cached());
        assert_eq!(OpenSetup::cached().cache, CacheMode::Cached);
        assert_eq!(OpenSetup::direct().cache, CacheMode::Direct);
    }
}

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
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux only,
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
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux only).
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

    /// Tier 2 Unix options for [`ConnectSetup`](super::ConnectSetup).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UnixConnectSetup {
        /// On/off Unix flags.
        pub flags: UnixFlags,
        /// TCP congestion-control algorithm (`TCP_CONGESTION`; Linux and
        /// `FreeBSD`).
        pub congestion: Option<CongestionAlgorithm>,
        /// Unsent-data low-water mark (`TCP_NOTSENT_LOWAT`; Linux only).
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
    use core::ptr::{self, NonNull};
    use core::str::FromStr;
    use core::sync::atomic::Ordering;
    use core::time::Duration;
    use std::os::fd::{AsRawFd as _, BorrowedFd};

    use bitflags::bitflags;

    use super::{BpfMapInfo, SockArrayValueKind, copy_fixed_name, map_sockopt_errno, read_fdinfo};
    use crate::error::{Error, ErrorKind};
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
        /// after `listen`. Not built yet: a `Socket` setup naming it is
        /// refused with [`ErrorKind::Unsupported`].
        pub sockarray: Option<BorrowedDescriptor<'a>>,
        /// Optional `BPF_MAP_TYPE_ARRAY` (`BPF_F_MMAPABLE`, 4-byte `u32`
        /// values) map descriptor for publishing active-connection counts.
        /// Not built yet: refused as `sockarray` is.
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
    /// `BPF_ANY` flag for `BPF_MAP_UPDATE_ELEM` (`include/uapi/linux/bpf.h`).
    const BPF_ANY: u64 = 0;

    /// Map-element arm of `union bpf_attr` (`include/uapi/linux/bpf.h`), used by
    /// `BPF_MAP_UPDATE_ELEM`.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct BpfMapElemAttr {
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
    /// Validates `sockarray` metadata via `/proc/self/fdinfo/<fd>` first so
    /// wrong map types, sizes, or out-of-range shard indices fail with
    /// [`ErrorKind::InvalidInput`].
    #[cfg_attr(any(not(test), miri), expect(dead_code, reason = "unwired until Listen lands"))]
    pub(crate) fn insert_reuseport_listener(
        sockarray: BorrowedFd<'_>,
        shard_index: u32,
        listener: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        let info = read_fdinfo(sockarray)?;
        let kind = info.validate_sockarray(shard_index)?;
        let map_fd = u32::try_from(sockarray.as_raw_fd())
            .map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        let listener_fd = u32::try_from(listener.as_raw_fd())
            .map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        let key = shard_index;
        let val32 = listener_fd;
        let val64 = u64::from(listener_fd);
        let value_addr = match kind {
            SockArrayValueKind::Fd32 => (&raw const val32).addr(),
            SockArrayValueKind::Fd64 => (&raw const val64).addr(),
        };
        let attr = BpfMapElemAttr {
            map_fd,
            _pad: 0,
            key: u64::try_from((&raw const key).addr())
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            value: u64::try_from(value_addr).map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            flags: BPF_ANY,
        };
        bpf_map_update_elem(&attr)
    }

    pub(super) fn bpf_map_update_elem(attr: &BpfMapElemAttr) -> Result<(), Error> {
        let cmd = libc::c_long::from(BPF_MAP_UPDATE_ELEM);
        let sysno = libc::c_long::from(libc::SYS_bpf);
        // SAFETY: `attr` is a valid `BpfMapElemAttr` whose `key` and `value`
        // pointers remain valid and immutable for the duration of `SYS_bpf`.
        let ret =
            unsafe { libc::syscall(sysno, cmd, ptr::from_ref(attr), size_of::<BpfMapElemAttr>()) };
        if ret == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error().into())
    }

    /// Mapped atomic `u32` counter slot inside a `BPF_F_MMAPABLE`
    /// `BPF_MAP_TYPE_ARRAY` for publishing a shard's active connection count.
    #[derive(Debug)]
    #[cfg_attr(
        any(not(test), miri),
        expect(dead_code, reason = "unwired until Listen/AcceptMultishot lands")
    )]
    pub(crate) struct CounterSlot {
        base: NonNull<core::ffi::c_void>,
        len: usize,
        #[cfg_attr(
            not(kani),
            expect(dead_code, reason = "unwired until AcceptMultishot/Close lands")
        )]
        offset: usize,
    }

    impl CounterSlot {
        /// Validates `map_fd` via `/proc/self/fdinfo/<fd>` and maps the page(s)
        /// covering `shard_index`.
        #[cfg_attr(any(not(test), miri), expect(dead_code, reason = "unwired until Listen lands"))]
        pub(crate) fn map(map_fd: BorrowedFd<'_>, shard_index: u32) -> Result<Self, Error> {
            let info = read_fdinfo(map_fd)?;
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

        #[expect(dead_code, reason = "unwired until AcceptMultishot/Close lands")]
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
        #[expect(dead_code, reason = "unwired until AcceptMultishot/Close lands")]
        pub(crate) fn store(&self, active_connections: u32) {
            self.counter().store(active_connections, Ordering::Relaxed);
        }

        /// Reads the shard's published connection count (`Ordering::Relaxed`).
        #[expect(dead_code, reason = "unwired until Listen lands")]
        pub(crate) fn load(&self) -> u32 {
            self.counter().load(Ordering::Relaxed)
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
        /// Checks that this `fdinfo` describes a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`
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

        /// Checks that this `fdinfo` describes an mmap-able `BPF_MAP_TYPE_ARRAY`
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

/// Metadata parsed from `/proc/self/fdinfo/<fd>` for a BPF map descriptor.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BpfMapInfo {
    map_type: u32,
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

#[cfg(any(target_os = "linux", test))]
impl BpfMapInfo {
    /// Parses untrusted `/proc/self/fdinfo/<fd>` bytes into BPF map metadata.
    ///
    /// Unknown lines (such as `pos:`, `flags:`, `memlock:`) are ignored; missing,
    /// malformed, or duplicated required fields yield `None`.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut map_type = None;
        let mut key_size = None;
        let mut value_size = None;
        let mut max_entries = None;
        let mut map_flags = None;

        for raw_line in bytes.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line).trim_ascii();
            if line.is_empty() {
                continue;
            }
            let (key, val) = split_once_byte(line, b':')?;
            let key = key.trim_ascii();
            let val = val.trim_ascii();
            match key {
                b"map_type" => set_once(&mut map_type, parse_dec_u32(val)?)?,
                b"key_size" => set_once(&mut key_size, parse_dec_u32(val)?)?,
                b"value_size" => set_once(&mut value_size, parse_dec_u32(val)?)?,
                b"max_entries" => set_once(&mut max_entries, parse_dec_u32(val)?)?,
                b"map_flags" => set_once(&mut map_flags, parse_flags_u32(val)?)?,
                _ => {}
            }
        }

        Some(Self {
            map_type: map_type?,
            key_size: key_size?,
            value_size: value_size?,
            max_entries: max_entries?,
            map_flags: map_flags?,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
const fn set_once(slot: &mut Option<u32>, value: u32) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

#[cfg(any(target_os = "linux", test))]
fn split_once_byte(bytes: &[u8], at: u8) -> Option<(&[u8], &[u8])> {
    let pos = bytes.iter().position(|&b| b == at)?;
    let (head, tail) = bytes.split_at(pos);
    Some((head, tail.get(1..)?))
}

#[cfg(any(target_os = "linux", test))]
fn parse_dec_u32(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u32, |acc, &b| {
        let digit = b.checked_sub(b'0').filter(|&d| d < 10)?;
        acc.checked_mul(10)?.checked_add(u32::from(digit))
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_flags_u32(digits: &[u8]) -> Option<u32> {
    let Some(hex) = digits.strip_prefix(b"0x").or_else(|| digits.strip_prefix(b"0X")) else {
        return parse_dec_u32(digits);
    };
    if hex.is_empty() {
        return None;
    }
    hex.iter().try_fold(0_u32, |acc, &b| {
        let nibble = match b {
            b'0'..=b'9' => b.checked_sub(b'0')?,
            b'a'..=b'f' => b.checked_sub(b'a')?.checked_add(10)?,
            b'A'..=b'F' => b.checked_sub(b'A')?.checked_add(10)?,
            _ => return None,
        };
        acc.checked_mul(16)?.checked_add(u32::from(nibble))
    })
}

#[cfg(any(target_os = "linux", test))]
fn format_fdinfo_path(raw_fd: u32, buf: &mut [u8; 48]) -> Option<&core::ffi::CStr> {
    const PREFIX: &[u8] = b"/proc/self/fdinfo/";
    let mut number = core::fmt::NumBuffer::new();
    let digit_slice = raw_fd.format_into(&mut number).as_bytes();
    let (prefix_dst, rest) = buf.split_at_mut_checked(PREFIX.len())?;
    prefix_dst.copy_from_slice(PREFIX);
    let (digits_dst, tail) = rest.split_at_mut_checked(digit_slice.len())?;
    digits_dst.copy_from_slice(digit_slice);
    *tail.first_mut()? = 0;
    core::ffi::CStr::from_bytes_until_nul(buf).ok()
}

#[cfg(target_os = "linux")]
fn read_fdinfo(fd: std::os::fd::BorrowedFd<'_>) -> Result<BpfMapInfo, Error> {
    use std::os::fd::AsRawFd as _;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let raw_fd = u32::try_from(fd.as_raw_fd()).map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
    let mut path_buf = [0_u8; 48];
    let path =
        format_fdinfo_path(raw_fd, &mut path_buf).ok_or_else(|| Error::new(ErrorKind::Other))?;
    let info_fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;

    let mut buf = [0_u8; 4096];
    let mut filled = 0_usize;
    loop {
        let Some(free) = buf.get_mut(filled..).filter(|free| !free.is_empty()) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        match rustix::io::read(&info_fd, free) {
            Ok(0) => break,
            Ok(n) => {
                filled =
                    filled.checked_add(n).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            }
            Err(Errno::INTR) => {}
            Err(err) => return Err(err.into()),
        }
    }
    let data = buf.get(..filled).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
    BpfMapInfo::parse(data).ok_or_else(|| Error::new(ErrorKind::InvalidInput))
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

/// Converts a `Duration` to whole milliseconds, rounding sub-millisecond
/// non-zero durations up to 1 ms, checking `u32` range.
#[cfg(any(target_os = "linux", windows, test, kani))]
fn duration_to_millis_ceil_u32(dur: Duration) -> Result<u32, Error> {
    let millis = dur.as_millis();
    let adjusted = if !dur.is_zero() && millis == 0 { 1 } else { millis };
    u32::try_from(adjusted).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Converts a `Duration` to whole microseconds, rounding sub-microsecond
/// non-zero durations up to 1 us, checking `i32` range (`SO_BUSY_POLL`).
#[cfg(any(target_os = "linux", test, kani))]
fn duration_to_micros_ceil_i32(dur: Duration) -> Result<i32, Error> {
    let micros = dur.as_micros();
    let adjusted = if !dur.is_zero() && micros == 0 { 1 } else { micros };
    i32::try_from(adjusted).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

#[cfg(unix)]
fn map_sockopt_errno(errno: rustix::io::Errno) -> Error {
    if errno == rustix::io::Errno::NOPROTOOPT {
        Error::with_os_code(ErrorKind::Unsupported, errno.raw_os_error())
    } else {
        errno.into()
    }
}

#[cfg(unix)]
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
#[cfg_attr(windows, expect(dead_code, reason = "no Windows backend creates sockets yet"))]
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
#[cfg_attr(windows, expect(dead_code, reason = "no Windows backend creates sockets yet"))]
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
    #[cfg(target_os = "linux")] target: crate::sys::Target<'_>,
    #[cfg(not(target_os = "linux"))] _target: crate::sys::Target<'_>,
    setup: &ConnectSetup,
) -> Result<(), Error> {
    if *setup == ConnectSetup::new() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::net::{AddressFamily, SocketType, ipproto, sockopt};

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
        target.registered.is_some().ok_or(Error::new(ErrorKind::InvalidInput))?;
        let domain = sockopt::socket_domain(target.descriptor).map_err(Error::from)?;
        let protocol = sockopt::socket_protocol(target.descriptor).map_err(Error::from)?;
        let socket_type = sockopt::socket_type(target.descriptor).map_err(Error::from)?;
        (matches!(domain, AddressFamily::INET | AddressFamily::INET6)
            && protocol == Some(ipproto::TCP)
            && socket_type == SocketType::STREAM)
            .ok_or(Error::new(ErrorKind::InvalidInput))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::new(ErrorKind::Unsupported))
    }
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
    use std::os::fd::{AsRawFd as _, BorrowedFd};

    use rustix::net::{AddressFamily, sockopt};

    use super::{
        AcceptFlags, CommonAcceptSetup, CommonConnectSetup, CommonSocketSetup, ConnectFlags,
        KeepAlive, Linger, MulticastMembership, ReuseMode, SocketFlags, map_last_os_error,
        map_sockopt_errno, unix,
    };
    use crate::error::{Error, ErrorKind};
    use crate::num::usize_from;

    #[cfg(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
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

    #[cfg(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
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
        target_os = "dragonfly"
    ))]
    fn socket_ip_family(fd: BorrowedFd<'_>) -> Result<IpFamily, Error> {
        let addr = rustix::net::getsockname(fd).map_err(map_sockopt_errno)?;
        let family = addr.address_family();
        if family == AddressFamily::INET {
            Ok(IpFamily::V4)
        } else if family == AddressFamily::INET6 {
            Ok(IpFamily::V6)
        } else {
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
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

    #[derive(Clone, Copy)]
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

    fn apply_keepalive(fd: BorrowedFd<'_>, ka: KeepAlive) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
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
            target_os = "dragonfly"
        )))]
        {
            let _ = (fd, ka);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    fn apply_ip_tos(fd: BorrowedFd<'_>, tos: u8) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        {
            sockopt::set_ip_tos(fd, tos).map_err(map_sockopt_errno)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
        )))]
        {
            let _ = (fd, tos);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    fn apply_ipv6_tclass(fd: BorrowedFd<'_>, tc: u8) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        {
            sockopt::set_ipv6_tclass(fd, u32::from(tc)).map_err(map_sockopt_errno)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
        )))]
        {
            let _ = (fd, tc);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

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
        apply_udp_gso_gro(fd, common.udp_gso_size, common.flags.contains(SocketFlags::UDP_GRO))
    }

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
        not(target_os = "linux"),
        expect(clippy::missing_const_for_fn, reason = "performs setsockopt on Linux")
    )]
    fn apply_notsent_lowat(fd: BorrowedFd<'_>, bytes: u32) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            let val =
                libc::c_int::try_from(bytes).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, val)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, bytes);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    fn apply_rcvlowat(fd: BorrowedFd<'_>, bytes: NonZeroU32) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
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
            target_os = "dragonfly"
        )))]
        {
            let _ = (fd, bytes);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }

    fn apply_maxseg(fd: BorrowedFd<'_>, mss: NonZeroU32) -> Result<(), Error> {
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly"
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
            target_os = "dragonfly"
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

    fn apply_pktinfo(fd: BorrowedFd<'_>) -> Result<(), Error> {
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            match socket_ip_family(fd)? {
                IpFamily::V4 => setsockopt_cint(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1),
                IpFamily::V6 => setsockopt_cint(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1),
            }
        }
        #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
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
            target_os = "dragonfly"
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
    #[derive(Clone, Copy)]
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
                    let info = super::read_fdinfo(sockarray)?;
                    info.validate_sockarray(ebpf.shard_index)?;
                }
                if let Some(load_map) = ebpf.load_map {
                    let info = super::read_fdinfo(load_map)?;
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
    pub(super) const fn apply_dragonfly_socket(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlySocketSetup,
    ) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(target_os = "dragonfly")]
    pub(super) const fn apply_dragonfly_accept(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlyAcceptSetup,
    ) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(target_os = "dragonfly")]
    pub(super) const fn apply_dragonfly_connect(
        _fd: BorrowedFd<'_>,
        _setup: super::dragonfly::DragonFlyConnectSetup,
    ) -> Result<(), Error> {
        Ok(())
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
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_NOPUSH, libc::c_int::from(nopush))?;
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn apply_apple_accept(
        fd: BorrowedFd<'_>,
        setup: super::apple::AppleAcceptSetup,
    ) -> Result<(), Error> {
        if let Some(nopush) = setup.nopush {
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_NOPUSH, libc::c_int::from(nopush))?;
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
            setsockopt_cint(fd, libc::IPPROTO_TCP, libc::TCP_NOPUSH, libc::c_int::from(nopush))?;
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

    #[derive(Clone, Copy)]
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
mod tests {
    use super::*;

    #[test]
    fn defaults_leave_everything_unset() {
        let sock = SocketSetup::default();
        assert_eq!(sock.common.flags, SocketFlags::empty());
        assert_eq!(sock.common.reuse, None);
        assert_eq!(sock.common.ipv6_v6only, None);
        assert_eq!(sock.common.recv_buffer, None);
        assert_eq!(sock.common.send_buffer, None);
        assert_eq!(sock.common.linger, None);
        assert_eq!(sock.common.keepalive, None);
        assert_eq!(sock.common.ttl, None);
        assert_eq!(sock.common.hop_limit, None);
        assert_eq!(sock.common.tos, None);
        assert_eq!(sock.common.traffic_class, None);
        assert_eq!(sock.common.udp_gso_size, None);

        let accept = AcceptSetup::default();
        assert_eq!(accept.common.flags, AcceptFlags::empty());
        assert_eq!(accept.common.recv_buffer, None);

        let connect = ConnectSetup::default();
        assert_eq!(connect.common.flags, ConnectFlags::empty());
        assert_eq!(connect.common.udp_gso_size, None);

        let sock_new = SocketSetup::new();
        assert_eq!(sock_new.common.flags, SocketFlags::empty());
        let accept_new = AcceptSetup::new();
        assert_eq!(accept_new, accept);
        let connect_new = ConnectSetup::new();
        assert_eq!(connect_new, connect);
    }

    #[cfg(unix)]
    #[test]
    fn congestion_name_validation() {
        let cubic = unix::CongestionAlgorithm::new("cubic").expect("valid");
        assert_eq!(cubic.as_str(), "cubic");
        assert_eq!("bbr".parse::<unix::CongestionAlgorithm>().expect("valid").as_str(), "bbr");

        assert_eq!(unix::CongestionAlgorithm::new("").unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(
            unix::CongestionAlgorithm::new("0123456789abcdef").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            unix::CongestionAlgorithm::new("a\0b").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interface_name_validation() {
        let lo = linux::InterfaceName::new("lo").expect("valid");
        assert_eq!(lo.as_str(), "lo");
        assert_eq!(lo.opt_bytes(), b"lo\0");
        assert_eq!(linux::InterfaceName::UNBIND.as_str(), "");
        assert_eq!(linux::InterfaceName::UNBIND.opt_bytes(), b"");

        assert_eq!(linux::InterfaceName::new("").unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(
            linux::InterfaceName::new("0123456789abcdef").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            linux::InterfaceName::new("eth\x000").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn duration_conversions_round_and_reject_overflow() {
        assert_eq!(duration_to_secs_ceil_u32(Duration::ZERO), Ok(0));
        assert_eq!(duration_to_secs_ceil_u32(Duration::from_nanos(1)), Ok(1));
        assert_eq!(duration_to_secs_ceil_u32(Duration::from_secs(5)), Ok(5));
        assert_eq!(
            duration_to_secs_ceil_u16(Duration::from_secs(u64::from(u16::MAX))),
            Ok(u16::MAX)
        );
        assert_eq!(
            duration_to_secs_ceil_u16(Duration::from_secs(u64::from(u16::MAX) + 1))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        assert_eq!(duration_to_millis_ceil_u32(Duration::ZERO), Ok(0));
        assert_eq!(duration_to_millis_ceil_u32(Duration::from_nanos(1)), Ok(1));
        assert_eq!(duration_to_millis_ceil_u32(Duration::from_millis(250)), Ok(250));

        assert_eq!(duration_to_micros_ceil_i32(Duration::ZERO), Ok(0));
        assert_eq!(duration_to_micros_ceil_i32(Duration::from_nanos(1)), Ok(1));
        assert_eq!(duration_to_micros_ceil_i32(Duration::from_micros(50)), Ok(50));
    }

    #[test]
    fn fdinfo_path_formatting() {
        let mut buf = [0_u8; 48];
        assert_eq!(format_fdinfo_path(0, &mut buf).expect("0"), c"/proc/self/fdinfo/0");
        assert_eq!(format_fdinfo_path(42, &mut buf).expect("42"), c"/proc/self/fdinfo/42");
        assert_eq!(
            format_fdinfo_path(u32::MAX, &mut buf).expect("max"),
            c"/proc/self/fdinfo/4294967295"
        );
    }

    #[test]
    fn fdinfo_parses_sockarray_and_load_map() {
        let sockarray_fdinfo = b"\
pos:\t0\n\
flags:\t02000002\n\
mnt_id:\t14\n\
ino:\t999\n\
map_type:\t20\n\
key_size:\t4\n\
value_size:\t4\n\
max_entries:\t16\n\
map_flags:\t0x0\n\
memlock:\t4096\n\
map_id:\t7\n";
        let info = BpfMapInfo::parse(sockarray_fdinfo).expect("valid sockarray fdinfo");
        assert_eq!(
            info,
            BpfMapInfo { map_type: 20, key_size: 4, value_size: 4, max_entries: 16, map_flags: 0 }
        );

        let load_map_fdinfo = b"\
map_type:\t2\r\n\
key_size:   4\r\n\
value_size:\t4\r\n\
max_entries:\t8\r\n\
map_flags:\t0x400\r\n";
        let load = BpfMapInfo::parse(load_map_fdinfo).expect("valid load map fdinfo");
        assert_eq!(
            load,
            BpfMapInfo {
                map_type: 2,
                key_size: 4,
                value_size: 4,
                max_entries: 8,
                map_flags: 0x400,
            }
        );
    }

    #[test]
    fn fdinfo_rejects_malformed_or_incomplete_inputs() {
        // Missing map_flags
        assert_eq!(
            BpfMapInfo::parse(b"map_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\n"),
            None
        );
        // Duplicate field
        assert_eq!(
            BpfMapInfo::parse(
                b"map_type:\t20\nmap_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
            ),
            None
        );
        // Line without colon
        assert_eq!(
            BpfMapInfo::parse(
                b"garbage\nmap_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
            ),
            None
        );
        // Bad hex
        assert_eq!(
            BpfMapInfo::parse(
                b"map_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0xZZ\n"
            ),
            None
        );
        // Empty value
        assert_eq!(
            BpfMapInfo::parse(
                b"map_type:\t\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
            ),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bpf_map_validation_rules() {
        let sockarray32 =
            BpfMapInfo { map_type: 20, key_size: 4, value_size: 4, max_entries: 4, map_flags: 0 };
        assert_eq!(sockarray32.validate_sockarray(3), Ok(SockArrayValueKind::Fd32));
        assert_eq!(sockarray32.validate_sockarray(4).unwrap_err().kind(), ErrorKind::InvalidInput);

        let sockarray64 =
            BpfMapInfo { map_type: 20, key_size: 4, value_size: 8, max_entries: 2, map_flags: 0 };
        assert_eq!(sockarray64.validate_sockarray(1), Ok(SockArrayValueKind::Fd64));

        let wrong_type = BpfMapInfo { map_type: 1, ..sockarray32 };
        assert_eq!(wrong_type.validate_sockarray(0).unwrap_err().kind(), ErrorKind::InvalidInput);

        let load_ok = BpfMapInfo {
            map_type: 2,
            key_size: 4,
            value_size: 4,
            max_entries: 8,
            map_flags: 1 << 10,
        };
        assert_eq!(load_ok.validate_load_map(0), Ok(0));
        assert_eq!(load_ok.validate_load_map(7), Ok(56));
        assert_eq!(load_ok.validate_load_map(8).unwrap_err().kind(), ErrorKind::InvalidInput);

        let unmapped = BpfMapInfo { map_flags: 0, ..load_ok };
        assert_eq!(unmapped.validate_load_map(0).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    mod linux_sockets {
        use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
        use core::num::{NonZeroU16, NonZeroU32};
        use core::time::Duration;
        use std::os::fd::AsFd as _;

        use rustix::net::{AddressFamily, SocketFlags as NetFlags, SocketType, sockopt};

        use super::*;

        fn tcp_v4() -> rustix::fd::OwnedFd {
            rustix::net::socket_with(
                AddressFamily::INET,
                SocketType::STREAM,
                NetFlags::NONBLOCK | NetFlags::CLOEXEC,
                None,
            )
            .expect("tcp v4 socket")
        }

        fn tcp_v6() -> rustix::fd::OwnedFd {
            rustix::net::socket_with(
                AddressFamily::INET6,
                SocketType::STREAM,
                NetFlags::NONBLOCK | NetFlags::CLOEXEC,
                None,
            )
            .expect("tcp v6 socket")
        }

        fn udp_v4() -> rustix::fd::OwnedFd {
            rustix::net::socket_with(
                AddressFamily::INET,
                SocketType::DGRAM,
                NetFlags::NONBLOCK | NetFlags::CLOEXEC,
                None,
            )
            .expect("udp v4 socket")
        }

        #[test]
        fn restart_safe_and_shared_port_bind() {
            let s1 = tcp_v4();
            let mut setup = SocketSetup::default();
            setup.common.reuse = Some(ReuseMode::RestartSafe);
            apply_socket(s1.as_fd(), &setup).expect("restart safe");
            assert_eq!(sockopt::socket_reuseaddr(&s1), Ok(true));
            assert_eq!(sockopt::socket_reuseport(&s1), Ok(false));

            let l1 = tcp_v4();
            let l2 = tcp_v4();
            let mut shared = SocketSetup::default();
            shared.common.reuse = Some(ReuseMode::SharedPort);
            apply_socket(l1.as_fd(), &shared).expect("shared port 1");
            apply_socket(l2.as_fd(), &shared).expect("shared port 2");
            assert_eq!(sockopt::socket_reuseport(&l1), Ok(true));
            assert_eq!(sockopt::socket_reuseport(&l2), Ok(true));

            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            rustix::net::bind(&l1, &addr).expect("bind l1");
            let bound = rustix::net::getsockname(&l1).expect("getsockname");
            rustix::net::bind(&l2, &bound).expect("second SharedPort bind to same port");
        }

        #[test]
        fn applies_common_socket_options() {
            let fd = tcp_v4();
            let mut setup = SocketSetup::default();
            setup.common.flags = SocketFlags::NODELAY | SocketFlags::KEEPALIVE;
            setup.common.recv_buffer = NonZeroU32::new(65_536);
            setup.common.send_buffer = NonZeroU32::new(65_536);
            setup.common.linger = Some(Linger::Timeout(Duration::from_secs(2)));
            setup.common.keepalive = Some(KeepAlive {
                idle: Some(Duration::from_secs(15)),
                interval: Some(Duration::from_secs(5)),
                count: NonZeroU32::new(4),
            });
            setup.common.ttl = Some(42);
            setup.common.tos = Some(0x10);

            apply_socket(fd.as_fd(), &setup).expect("apply common socket");

            assert_eq!(sockopt::tcp_nodelay(&fd), Ok(true));
            assert_eq!(sockopt::socket_keepalive(&fd), Ok(true));
            assert_eq!(sockopt::tcp_keepidle(&fd), Ok(Duration::from_secs(15)));
            assert_eq!(sockopt::tcp_keepintvl(&fd), Ok(Duration::from_secs(5)));
            assert_eq!(sockopt::tcp_keepcnt(&fd), Ok(4));
            assert_eq!(sockopt::socket_linger(&fd), Ok(Some(Duration::from_secs(2))));
            assert!(sockopt::socket_recv_buffer_size(&fd).expect("rcvbuf") >= 65_536);
            assert!(sockopt::socket_send_buffer_size(&fd).expect("sndbuf") >= 65_536);
            assert_eq!(sockopt::ip_ttl(&fd), Ok(42));
            assert_eq!(sockopt::ip_tos(&fd), Ok(0x10));
        }

        #[test]
        fn applies_ipv6_options() {
            let s1 = tcp_v6();
            let mut setup1 = SocketSetup::default();
            setup1.common.ipv6_v6only = Some(true);
            setup1.common.hop_limit = Some(33);
            setup1.common.traffic_class = Some(0x28);
            apply_socket(s1.as_fd(), &setup1).expect("v6only true");
            assert_eq!(sockopt::ipv6_v6only(&s1), Ok(true));
            assert_eq!(sockopt::ipv6_unicast_hops(&s1), Ok(33));
            assert_eq!(sockopt::ipv6_tclass(&s1), Ok(0x28));

            let s2 = tcp_v6();
            let mut setup2 = SocketSetup::default();
            setup2.common.ipv6_v6only = Some(false);
            apply_socket(s2.as_fd(), &setup2).expect("v6only false");
            assert_eq!(sockopt::ipv6_v6only(&s2), Ok(false));
        }

        #[test]
        fn applies_udp_options_and_rejects_tcp_nodelay_on_udp() {
            let udp = udp_v4();
            let mut bad = SocketSetup::default();
            bad.common.flags = SocketFlags::NODELAY;
            let err = apply_socket(udp.as_fd(), &bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unsupported);

            let mut setup = SocketSetup::default();
            setup.common.flags = SocketFlags::BROADCAST | SocketFlags::UDP_GRO;
            setup.common.udp_gso_size = NonZeroU16::new(1200);
            setup.common.multicast_loop_v4 = Some(false);
            setup.common.multicast_ttl_v4 = Some(3);
            apply_socket(udp.as_fd(), &setup).expect("udp setup");
            assert_eq!(sockopt::socket_broadcast(&udp), Ok(true));
            assert_eq!(sockopt::ip_multicast_loop(&udp), Ok(false));
            assert_eq!(sockopt::ip_multicast_ttl(&udp), Ok(3));

            let udp6 = rustix::net::socket_with(
                AddressFamily::INET6,
                SocketType::DGRAM,
                NetFlags::NONBLOCK | NetFlags::CLOEXEC,
                None,
            )
            .expect("udp v6");
            let mut v6_setup = SocketSetup::default();
            v6_setup.common.multicast_loop_v6 = Some(false);
            v6_setup.common.multicast_hops_v6 = Some(4);
            v6_setup.common.multicast_join = Some(MulticastMembership::V6 {
                group: "ff02::1".parse::<Ipv6Addr>().expect("multicast addr"),
                interface_index: 0,
            });
            // Joining ff02::1 may fail with ENODEV in unconfigured netns, so
            // check loop + hops separately first.
            let mut loop_setup = SocketSetup::default();
            loop_setup.common.multicast_loop_v6 = Some(false);
            loop_setup.common.multicast_hops_v6 = Some(4);
            apply_socket(udp6.as_fd(), &loop_setup).expect("udp6 loop/hops");
            assert_eq!(sockopt::ipv6_multicast_loop(&udp6), Ok(false));
            assert_eq!(sockopt::ipv6_multicast_hops(&udp6), Ok(4));
            let _ = v6_setup.common.multicast_join;
        }

        #[test]
        fn applies_unix_and_linux_tier_options() {
            let fd = tcp_v4();
            let mut setup = SocketSetup::default();
            setup.unix.flags = unix::UnixFlags::PKTINFO;
            setup.unix.defer_accept = Some(Duration::from_secs(3));
            setup.unix.congestion = Some(unix::CongestionAlgorithm::new("cubic").expect("cubic"));
            setup.unix.notsent_lowat = Some(16_384);
            setup.unix.rcvlowat = NonZeroU32::new(64);
            setup.unix.maxseg = NonZeroU32::new(1400);

            setup.linux.flags = linux::LinuxFlags::THIN_LINEAR_TIMEOUTS;
            setup.linux.priority = Some(1);
            setup.linux.quickack = Some(true);
            setup.linux.user_timeout = Some(Duration::from_millis(5000));
            setup.linux.cork = Some(true);

            apply_socket(fd.as_fd(), &setup).expect("unix+linux options");
            assert_eq!(sockopt::tcp_user_timeout(&fd), Ok(5000));
            assert_eq!(sockopt::tcp_thin_linear_timeouts(&fd), Ok(true));
            assert_eq!(sockopt::tcp_cork(&fd), Ok(true));
            assert_eq!(sockopt::tcp_quickack(&fd), Ok(true));
        }

        #[test]
        fn applies_classic_reuseport_bpf_and_incoming_cpu() {
            let l1 = tcp_v4();
            let mut cpu_setup = SocketSetup::default();
            cpu_setup.common.reuse = Some(ReuseMode::SharedPort);
            cpu_setup.linux.steering = Some(linux::Steering::IncomingCpu(0));
            apply_socket(l1.as_fd(), &cpu_setup).expect("incoming cpu");
            assert_eq!(sockopt::socket_incoming_cpu(&l1), Ok(0));

            // Minimal classic BPF filter: `BPF_RET | BPF_K` (0x06) returning 0.
            let prog = [linux::SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 }];
            let l2 = tcp_v4();
            let mut cbpf_setup = SocketSetup::default();
            cbpf_setup.common.reuse = Some(ReuseMode::SharedPort);
            cbpf_setup.linux.steering = Some(linux::Steering::Classic(&prog));
            apply_socket(l2.as_fd(), &cbpf_setup).expect("classic reuseport bpf");
        }

        #[test]
        fn applies_connect_and_accept_setups_over_loopback() {
            let listener = tcp_v4();
            let mut l_setup = SocketSetup::default();
            l_setup.common.reuse = Some(ReuseMode::RestartSafe);
            apply_socket(listener.as_fd(), &l_setup).expect("listener setup");
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            rustix::net::bind(&listener, &addr).expect("bind");
            rustix::net::listen(&listener, 4).expect("listen");
            let bound = rustix::net::getsockname(&listener).expect("getsockname");

            let client = tcp_v4();
            let mut c_setup = ConnectSetup::default();
            c_setup.common.flags = ConnectFlags::NODELAY | ConnectFlags::KEEPALIVE;
            c_setup.linux.user_timeout = Some(Duration::from_millis(2500));
            apply_connect(client.as_fd(), &c_setup).expect("connect setup");
            core::assert_matches!(
                rustix::net::connect(&client, &bound),
                Ok(()) | Err(rustix::io::Errno::INPROGRESS)
            );

            let accepted =
                rustix::net::accept_with(&listener, NetFlags::NONBLOCK | NetFlags::CLOEXEC)
                    .expect("accept");
            let mut a_setup = AcceptSetup::default();
            a_setup.common.flags = AcceptFlags::NODELAY;
            a_setup.linux.cork = Some(false);
            a_setup.unix.notsent_lowat = Some(4096);
            apply_accept(accepted.as_fd(), &a_setup).expect("accept setup");

            assert_eq!(sockopt::tcp_nodelay(&client), Ok(true));
            assert_eq!(sockopt::tcp_user_timeout(&client), Ok(2500));
            assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));
            assert_eq!(sockopt::tcp_cork(&accepted), Ok(false));
        }

        #[test]
        fn ebpf_steering_rejects_non_bpf_or_unprivileged() {
            let (r_fd, _w_fd) = rustix::pipe::pipe().expect("pipe");
            let listener = tcp_v4();

            // `fdinfo` validation rejects non-BPF descriptors cleanly.
            let insert_err =
                linux::insert_reuseport_listener(r_fd.as_fd(), 0, listener.as_fd()).unwrap_err();
            assert_eq!(insert_err.kind(), ErrorKind::InvalidInput);

            let map_err = linux::CounterSlot::map(r_fd.as_fd(), 0).unwrap_err();
            assert_eq!(map_err.kind(), ErrorKind::InvalidInput);

            // `apply_socket` with a non-BPF `prog` descriptor fails cleanly.
            let mut bad_ebpf = SocketSetup::default();
            bad_ebpf.common.reuse = Some(ReuseMode::SharedPort);
            bad_ebpf.linux.steering = Some(linux::Steering::Ebpf(linux::EbpfSteering {
                prog: r_fd.as_fd(),
                sockarray: None,
                load_map: None,
                shard_index: 0,
            }));
            let attach_err = apply_socket(listener.as_fd(), &bad_ebpf).unwrap_err();
            core::assert_matches!(
                attach_err.kind(),
                ErrorKind::InvalidInput | ErrorKind::PermissionDenied | ErrorKind::Unsupported
            );

            // Raw `bpf(BPF_MAP_UPDATE_ELEM)` on an unprivileged process (or bad map
            // fd) fails cleanly with `PermissionDenied` or `BadDescriptor` /
            // `InvalidInput`.
            let raw_err =
                linux::bpf_map_update_elem(&linux::BpfMapElemAttr::default()).unwrap_err();
            core::assert_matches!(
                raw_err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::BadDescriptor | ErrorKind::InvalidInput
            );
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[cfg(target_os = "linux")]
    #[kani::proof]
    fn load_map_slot_offset_is_aligned_and_in_bounds() {
        let info = BpfMapInfo {
            map_type: kani::any(),
            key_size: kani::any(),
            value_size: kani::any(),
            max_entries: kani::any(),
            map_flags: kani::any(),
        };
        let shard_index: u32 = kani::any();
        if let Ok(offset) = info.validate_load_map(shard_index) {
            assert_eq!(info.map_type, 2);
            assert_eq!(info.key_size, 4);
            assert_eq!(info.value_size, 4);
            assert_ne!(info.map_flags & (1 << 10), 0);
            assert!(shard_index < info.max_entries);
            assert_eq!(offset % align_of::<core::sync::atomic::AtomicU32>(), 0);
            let slot_end = offset.checked_add(size_of::<u32>()).expect("fits");
            let total = crate::num::usize_from(info.max_entries).checked_mul(8);
            assert!(total.is_some_and(|t| slot_end <= t));
        }
    }

    #[cfg(target_os = "linux")]
    #[kani::proof]
    fn sockarray_validation_enforces_abi_and_bounds() {
        let info = BpfMapInfo {
            map_type: kani::any(),
            key_size: kani::any(),
            value_size: kani::any(),
            max_entries: kani::any(),
            map_flags: kani::any(),
        };
        let shard_index: u32 = kani::any();
        if let Ok(kind) = info.validate_sockarray(shard_index) {
            assert_eq!(info.map_type, 20);
            assert_eq!(info.key_size, 4);
            assert!(shard_index < info.max_entries);
            match kind {
                SockArrayValueKind::Fd32 => assert_eq!(info.value_size, 4),
                SockArrayValueKind::Fd64 => assert_eq!(info.value_size, 8),
            }
        }
    }

    #[kani::proof]
    fn duration_conversions_never_underround() {
        let secs: u64 = kani::any();
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        let dur = Duration::new(secs, nanos);

        if let Ok(s32) = duration_to_secs_ceil_u32(dur) {
            let rounded = Duration::from_secs(u64::from(s32));
            assert!(rounded >= dur);
        }
        if let Ok(s16) = duration_to_secs_ceil_u16(dur) {
            let rounded = Duration::from_secs(u64::from(s16));
            assert!(rounded >= dur);
        }
        if let Ok(ms) = duration_to_millis_ceil_u32(dur) {
            assert_eq!(dur.is_zero(), ms == 0);
        }
        if let Ok(us) = duration_to_micros_ceil_i32(dur) {
            assert!(us >= 0);
            assert_eq!(dur.is_zero(), us == 0);
        }
    }
}
