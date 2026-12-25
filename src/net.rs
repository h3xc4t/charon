//! Socket addresses for [`Bind`](crate::op::SyscallOp::Bind) and
//! [`Connect`](crate::op::SyscallOp::Connect).
//!
//! An address is validated once, when it is built: a Unix-domain path
//! longer than the system's `sun_path`, or one holding a NUL byte, never
//! reaches an operation. Which family a socket has is the kernel's to
//! check: a mismatch fails a bind with no effect, and a connect
//! `Uncertain`, like any failed connect.

pub(crate) mod bluetooth;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod system_address;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use system_address::*;
pub mod family;
#[cfg(any(unix, windows))]
mod handles;
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
mod packet_can;
#[cfg(target_os = "linux")]
pub(crate) mod packet_ring;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
mod rdma;
#[cfg(any(target_os = "linux", kqueue, target_os = "illumos", target_os = "solaris"))]
mod route;
#[cfg(target_os = "linux")]
mod xdp;
pub use bluetooth::*;
#[cfg(any(windows, target_os = "freebsd", test, kani))]
pub(crate) mod hyperv;
#[cfg(any(unix, windows))]
pub(crate) use handles::RawHandleBuf;
#[cfg(windows)]
pub use handles::WinHandleReceive;
#[cfg(any(unix, windows))]
pub use handles::{HandleBuf, HandleReceipt};
#[cfg(any(windows, target_os = "freebsd"))]
pub use hyperv::HyperVAddress;
#[cfg(any(windows, target_os = "freebsd", test, kani))]
pub use hyperv::HyperVId;
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
pub use packet_can::*;
#[cfg(target_os = "linux")]
pub use packet_ring::{
    PacketBlock, PacketFanout, PacketReceiveConfig, PacketReceiveRing, PacketRingStatistics,
    PacketTransmitRing, RingPacket, TransmitFrame,
};
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
pub use rdma::{
    RdmaAccess, RdmaAddress, RdmaConfig, RdmaConnection, RdmaDatagram, RdmaDatagramAddress,
    RdmaDatagramConfig, RdmaDatagramMessage, RdmaDatagramSocket, RdmaEndpoint, RdmaMessage,
    RdmaPeer, RdmaReceived, RdmaWindow,
};
#[cfg(any(target_os = "linux", kqueue, target_os = "illumos", target_os = "solaris"))]
pub use route::*;
#[cfg(target_os = "linux")]
pub use xdp::{
    XdpConfig, XdpInstruction, XdpMode, XdpNotForwarded, XdpParts, XdpProgram, XdpReceived,
    XdpSocket, XdpStatistics, XdpTransmit,
};

use crate::buf::{IoBuf, KernelSource};
use crate::error::Error;
use crate::op::{MAX_IOV, SyscallOp};
use crate::resource::{Datagram, Listener, Registered, Sequential};
use crate::state::Unsubmitted;

/// Network requests over engine-registered sockets.
///
/// Lower a request for immediate submission or graph construction. Stream
/// transfers complete with the actual byte count. Datagram transfers
/// preserve message boundaries and return the normal message metadata.
/// The engine chooses an available backend that preserves the requested
/// result, including any explicitly requested UDP segmentation mechanism.
#[derive(Debug)]
pub enum NetOp<'e, S: KernelSource> {
    /// Connect a stream socket to an IP peer.
    Connect {
        /// The registered stream socket.
        socket: Registered<'e, Sequential>,
        /// The remote IP address and port.
        peer: core::net::SocketAddr,
    },
    /// Accept one connection on a listening socket.
    Accept {
        /// The registered listener.
        socket: Registered<'e, Listener>,
    },
    /// Send bytes on a connected stream socket.
    Send {
        /// The registered stream socket.
        socket: Registered<'e, Sequential>,
        /// The bytes to send.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Receive bytes on a connected stream socket.
    Receive {
        /// The registered stream socket.
        socket: Registered<'e, Sequential>,
        /// The writable buffer.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Send a UDP message with the requested segmentation policy.
    SendDatagram {
        /// The registered UDP socket.
        socket: Registered<'e, Datagram>,
        /// The payload segments. An empty list sends an empty datagram.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// The destination, or the connected peer when absent.
        peer: Option<core::net::SocketAddr>,
        /// Optional local source address and outgoing interface.
        packet_info: Option<SendPacketInfo>,
        /// Socket-default segmentation or an explicit kernel offload.
        segmentation: SendSegmentation,
        /// Requested transmit time, as for
        /// [`SyscallOp::SendMsg`].
        transmit_time: Option<core::time::Duration>,
    },
    /// Receive UDP data and its datagram boundaries.
    ReceiveDatagram {
        /// The registered UDP socket.
        socket: Registered<'e, Datagram>,
        /// The writable payload segments.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// The requested receive control information.
        control: ReceiveControl,
    },
}

impl<'e, S: KernelSource> NetOp<'e, S> {
    /// Lower to the engine operation without starting it or moving its
    /// buffers into flight. The backend validates socket-specific options.
    #[must_use]
    pub fn lower(self) -> SyscallOp<'e, 'static, S> {
        match self {
            Self::Connect { socket, peer } => {
                SyscallOp::Connect { target: socket.into(), address: SocketAddress::Ip(peer) }
            }
            Self::Accept { socket } => SyscallOp::Accept { target: socket.into(), setup: None },
            Self::Send { socket, buf } => SyscallOp::Send { target: socket.into(), buf },
            Self::Receive { socket, buf } => SyscallOp::Recv { target: socket.into(), buf },
            Self::SendDatagram { socket, bufs, peer, packet_info, segmentation, transmit_time } => {
                SyscallOp::SendMsg {
                    target: socket.into(),
                    bufs,
                    destination: peer,
                    packet_info,
                    segmentation,
                    transmit_time,
                }
            }
            Self::ReceiveDatagram { socket, bufs, control } => {
                SyscallOp::RecvMsg { target: socket.into(), bufs, control }
            }
        }
    }
}

/// IPv4 or IPv6 source information for one UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendPacketInfo {
    /// Source address. An unspecified address leaves selection to the kernel.
    pub source: core::net::IpAddr,
    /// Outgoing interface, if selected by the caller. FreeBSD IPv4 refuses it.
    pub interface: Option<core::num::NonZeroU32>,
}

/// Whether the kernel splits one UDP message send into datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendSegmentation {
    /// Follow the socket: one datagram, or datagrams of the
    /// [`CommonSocketSetup::udp_gso_size`](crate::options::CommonSocketSetup::udp_gso_size)
    /// or [`CommonConnectSetup::udp_gso_size`](crate::options::CommonConnectSetup::udp_gso_size)
    /// it was created with.
    Socket,
    /// Ask the kernel to split the payload into datagrams of this size, the
    /// last possibly shorter, overriding the socket's size for this send:
    /// a `UDP_SEGMENT` record on Linux, `UDP_SEND_MSG_SIZE` on Windows.
    /// Other targets refuse it with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported).
    /// The kernel rejects the whole send, sending nothing, when the payload
    /// needs more datagrams than it allows or the size does not fit the path.
    Offload(core::num::NonZeroU16),
}

/// Which control data a UDP message receive requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiveControl {
    /// Receive the payload and source address and report no packet info.
    /// The control buffer is still supplied, for the segment size and the
    /// per-datagram values.
    Ignore,
    /// Collect packet information. Enable `IP_PKTINFO` (`IP_RECVDSTADDR` on
    /// FreeBSD) for IPv4 or `IPV6_RECVPKTINFO` (`IPV6_PKTINFO` on
    /// Windows) for IPv6.
    PacketInfo,
    /// Read one transmit timestamp report from the socket's error queue
    /// (Linux `MSG_ERRQUEUE`) instead of a datagram, into
    /// [`ReceivedMessage::transmit`] and [`ReceivedMessage::timestamp`].
    /// Enable the reports with `options::linux::LinuxFlags::TX_TIMESTAMP`.
    /// The receive waits until an entry is queued and copies no payload
    /// from a report that carries none. Other systems refuse it with
    /// `Unsupported` before receipt.
    TransmitTimestamps,
}

/// Which send a transmit timestamp belongs to, and where it was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransmitReport {
    /// The socket's send counter (`SOF_TIMESTAMPING_OPT_ID`): 0 for the
    /// first send after the reports were enabled, then one more per send
    /// call.
    pub id: u32,
    /// The point at which the kernel took the time.
    pub stage: TransmitStage,
}

/// The point on the transmit path at which a timestamp was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransmitStage {
    /// Entering the packet scheduler (`SCM_TSTAMP_SCHED`).
    Scheduled,
    /// Handed to the device driver (`SCM_TSTAMP_SND`).
    Sent,
    /// Acknowledged by the peer; TCP only (`SCM_TSTAMP_ACK`).
    Acknowledged,
}

/// Destination information delivered with a UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceivedPacketInfo {
    /// The destination address in the packet.
    pub destination: core::net::IpAddr,
    /// The incoming interface, if the kernel supplied an index.
    pub interface: Option<core::num::NonZeroU32>,
}

/// Control data returned by a UDP message receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceivedControl {
    /// No control buffer was requested.
    NotRequested,
    /// The control buffer was complete. The socket may have returned no packet info.
    Complete(Option<ReceivedPacketInfo>),
    /// The kernel truncated control data. Packet info is present only if its record was complete.
    Truncated(Option<ReceivedPacketInfo>),
    /// The kernel returned an invalid control record.
    Malformed,
}

/// Metadata for a received UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceivedMessage {
    /// The peer address, when present and valid.
    pub source: Option<core::net::SocketAddr>,
    /// The kernel discarded payload bytes beyond the supplied buffers.
    pub payload_truncated: bool,
    /// The control buffer's result, independently of payload truncation.
    pub control: ReceivedControl,
    /// How the payload divides into datagrams.
    pub segments: ReceivedSegments,
    /// The kernel's software receive time, as time since the Unix epoch on
    /// the realtime clock, when the socket enabled
    /// [`SocketFlags::RX_TIMESTAMP`](crate::options::SocketFlags::RX_TIMESTAMP)
    /// and the record arrived complete. Microsecond resolution outside
    /// Linux. `None` on Windows.
    pub timestamp: Option<core::time::Duration>,
    /// The datagram's IPv4 TTL or IPv6 hop limit, when the socket enabled
    /// [`SocketFlags::RECV_HOP_LIMIT`](crate::options::SocketFlags::RECV_HOP_LIMIT)
    /// and the record arrived complete.
    pub hop_limit: Option<u8>,
    /// The datagram's IPv4 TOS byte or IPv6 traffic class (DSCP and ECN
    /// bits), when the socket enabled
    /// [`SocketFlags::RECV_TRAFFIC_CLASS`](crate::options::SocketFlags::RECV_TRAFFIC_CLASS)
    /// and the record arrived complete.
    pub traffic_class: Option<u8>,
    /// The report of a [`ReceiveControl::TransmitTimestamps`] receive; the
    /// time is in [`timestamp`](Self::timestamp). `None` for a datagram and
    /// for an error-queue entry that is no timestamp report, such as an
    /// ICMP error with `IP_RECVERR`.
    pub transmit: Option<TransmitReport>,
}

impl ReceivedMessage {
    /// The byte range of each datagram in the first `bytes` received
    /// bytes, in order: one range, possibly empty, for
    /// [`Single`](ReceivedSegments::Single), and segment-size steps for
    /// [`Coalesced`](ReceivedSegments::Coalesced), the last possibly
    /// shorter. When [`payload_truncated`](Self::payload_truncated) is
    /// set, the last range is a datagram cut short and any later ones were
    /// discarded. `None` for [`Unknown`](ReceivedSegments::Unknown).
    #[must_use]
    pub fn datagrams(&self, bytes: u32) -> Option<Datagrams> {
        let (size, empty) = match self.segments {
            ReceivedSegments::Single => (bytes, bytes == 0),
            ReceivedSegments::Coalesced(size) => (u32::from(size.get()), false),
            ReceivedSegments::Unknown => return None,
        };
        Some(Datagrams { next: 0, end: bytes, size, empty })
    }
}

/// How a received UDP payload divides into datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceivedSegments {
    /// The payload is one datagram.
    Single,
    /// The kernel coalesced consecutive datagrams of one flow, each of
    /// this size but the last, which may be shorter: `UDP_GRO` on Linux,
    /// `UDP_COALESCED_INFO` on Windows, both enabled by
    /// [`SocketFlags::UDP_GRO`](crate::options::SocketFlags::UDP_GRO) or
    /// [`ConnectFlags::UDP_GRO`](crate::options::ConnectFlags::UDP_GRO).
    Coalesced(core::num::NonZeroU16),
    /// The kernel truncated or malformed the control data before a
    /// segment record could be read, so the boundaries are lost. Only
    /// Linux and Windows report it, when other control data enabled on
    /// the socket overflows the engine's control buffer.
    Unknown,
}

/// The datagram byte ranges of one receive, from
/// [`ReceivedMessage::datagrams`].
#[derive(Debug, Clone)]
pub struct Datagrams {
    next: u32,
    end: u32,
    size: u32,
    /// One empty range is still owed: an empty datagram.
    empty: bool,
}

impl Iterator for Datagrams {
    type Item = core::ops::Range<u32>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.end {
            return core::mem::take(&mut self.empty).then_some(self.end..self.end);
        }
        let start = self.next;
        let len = self.end.checked_sub(start)?.min(self.size);
        self.next = start.checked_add(len)?;
        Some(start..self.next)
    }
}

impl core::iter::FusedIterator for Datagrams {}

#[cfg(kani)]
#[path = "../tests/kani/portable/net.rs"]
mod proofs;

#[cfg(test)]
#[path = "../tests/unit/portable/net.rs"]
mod portable_tests;

/// Where a socket binds or connects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SocketAddress<'a> {
    /// An IPv4 or IPv6 address and port.
    Ip(core::net::SocketAddr),
    /// A Unix-domain address, borrowed for the submission only. No
    /// Windows backend binds or connects one yet.
    Unix(&'a UnixAddress),
    /// A Bluetooth RFCOMM or L2CAP endpoint.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    ))]
    Bluetooth(BluetoothAddress),
    /// A VM socket (`AF_VSOCK`) CID and port.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    Vsock(VsockAddress),
    /// A Hyper-V socket (`AF_HYPERV`).
    #[cfg(any(windows, target_os = "freebsd"))]
    HyperV(HyperVAddress),
    /// A Linux Netlink socket address (`AF_NETLINK`).
    #[cfg(target_os = "linux")]
    Netlink(NetlinkAddress),
    /// A typed system socket endpoint.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    System(SystemAddress),
    /// A Linux packet socket address (`AF_PACKET`).
    #[cfg(target_os = "linux")]
    Packet(PacketAddress),
    /// A Linux or NetBSD CAN socket address (`AF_CAN`).
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    Can(CanAddress),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl From<SystemAddress> for SocketAddress<'_> {
    fn from(address: SystemAddress) -> Self {
        Self::System(address)
    }
}

impl From<core::net::SocketAddr> for SocketAddress<'_> {
    fn from(address: core::net::SocketAddr) -> Self {
        Self::Ip(address)
    }
}

impl<'a> From<&'a UnixAddress> for SocketAddress<'a> {
    fn from(address: &'a UnixAddress) -> Self {
        Self::Unix(address)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    windows
))]
impl From<BluetoothAddress> for SocketAddress<'_> {
    fn from(address: BluetoothAddress) -> Self {
        Self::Bluetooth(address)
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
impl From<VsockAddress> for SocketAddress<'_> {
    fn from(address: VsockAddress) -> Self {
        Self::Vsock(address)
    }
}

#[cfg(any(windows, target_os = "freebsd"))]
impl From<HyperVAddress> for SocketAddress<'_> {
    fn from(address: HyperVAddress) -> Self {
        Self::HyperV(address)
    }
}

#[cfg(target_os = "linux")]
impl From<NetlinkAddress> for SocketAddress<'_> {
    fn from(address: NetlinkAddress) -> Self {
        Self::Netlink(address)
    }
}

#[cfg(target_os = "linux")]
impl From<PacketAddress> for SocketAddress<'_> {
    fn from(address: PacketAddress) -> Self {
        Self::Packet(address)
    }
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl From<CanAddress> for SocketAddress<'_> {
    fn from(address: CanAddress) -> Self {
        Self::Can(address)
    }
}

impl SocketAddress<'_> {
    /// Whether this names a filesystem path: binding creates an entry,
    /// which no backend that runs during `submit` may do, and connecting
    /// looks it up, which the primary does only with
    /// [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`](crate::quirks::Quirks::UNIX_PATH_CONNECT_MAY_BLOCK).
    pub(crate) const fn names_a_path(&self) -> bool {
        match *self {
            Self::Ip(_) => false,
            Self::Unix(unix) => !unix.is_abstract(),
            #[cfg(any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "dragonfly",
                windows
            ))]
            Self::Bluetooth(_) => false,
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            Self::Vsock(_) => false,
            #[cfg(any(windows, target_os = "freebsd"))]
            Self::HyperV(_) => false,
            #[cfg(target_os = "linux")]
            Self::Netlink(_) => false,
            #[cfg(target_os = "linux")]
            Self::Packet(_) => false,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::System(_) => false,
            #[cfg(any(target_os = "linux", target_os = "netbsd"))]
            Self::Can(_) => false,
        }
    }

    /// `connect(2)`.
    #[cfg(unix)]
    pub(crate) fn connect(&self, fd: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
        match *self {
            Self::Ip(ref ip) => rustix::net::connect(fd, ip),
            Self::Unix(unix) => rustix::net::connect(fd, &unix.to_rustix()?),
            #[cfg(any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            Self::Bluetooth(address) => {
                if !address.is_connectable() {
                    return Err(rustix::io::Errno::INVAL);
                }
                rustix::net::connect(fd, &address)
            }
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            Self::Vsock(ref vsock) => rustix::net::connect(fd, vsock),
            #[cfg(target_os = "freebsd")]
            Self::HyperV(ref address) => {
                hyperv::require_unbound(fd)?;
                rustix::net::connect(fd, address)
            }
            #[cfg(target_os = "linux")]
            Self::Netlink(ref nl) => rustix::net::connect(fd, nl),
            #[cfg(target_os = "linux")]
            Self::Packet(ref packet) => rustix::net::connect(fd, packet),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::System(ref system) => rustix::net::connect(fd, system),
            #[cfg(any(target_os = "linux", target_os = "netbsd"))]
            Self::Can(ref can) => rustix::net::connect(fd, can),
        }
    }

    /// `bind(2)`.
    #[cfg(unix)]
    pub(crate) fn bind(&self, fd: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
        match *self {
            Self::Ip(ref ip) => rustix::net::bind(fd, ip),
            Self::Unix(unix) => rustix::net::bind(fd, &unix.to_rustix()?),
            #[cfg(any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            Self::Bluetooth(address) => rustix::net::bind(fd, &address),
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            Self::Vsock(ref vsock) => rustix::net::bind(fd, vsock),
            #[cfg(target_os = "freebsd")]
            Self::HyperV(ref address) => {
                hyperv::require_unbound(fd)?;
                rustix::net::bind(fd, address)
            }
            #[cfg(target_os = "linux")]
            Self::Netlink(ref nl) => rustix::net::bind(fd, nl),
            #[cfg(target_os = "linux")]
            Self::Packet(ref packet) => rustix::net::bind(fd, packet),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::System(ref system) => rustix::net::bind(fd, system),
            #[cfg(any(target_os = "linux", target_os = "netbsd"))]
            Self::Can(ref can) => rustix::net::bind(fd, can),
        }
    }
}

/// Who holds the other end of a Unix-domain socket, from
/// [`Engine::peer_identity`](crate::engine::Engine::peer_identity). The system recorded it
/// when the socket was connected. `None` marks what the system does not tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PeerIdentity {
    /// The process, on Linux, Apple systems and Windows. The process may have ended, and
    /// the system may have given its number to another one.
    pub process: Option<core::num::NonZeroU32>,
    /// The effective user, on Unix.
    pub user: Option<u32>,
    /// The effective group, on Unix.
    pub group: Option<u32>,
}

/// A socket's own or its peer's address, as the system reports it:
/// [`Engine::local_address`](crate::engine::Engine::local_address) and
/// [`Engine::peer_address`](crate::engine::Engine::peer_address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SocketName {
    /// An IPv4 or IPv6 address and port.
    Ip(core::net::SocketAddr),
    /// A Unix-domain path or Linux abstract name.
    Unix(UnixAddress),
    /// A Bluetooth RFCOMM or L2CAP endpoint.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    ))]
    Bluetooth(BluetoothAddress),
    /// A Unix-domain socket without a name: one never bound, as most
    /// clients are, or the peer of a server-side connection to one.
    Unnamed,
    /// A VM socket (`AF_VSOCK`) CID and port.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    Vsock(VsockAddress),
    /// A Hyper-V socket (`AF_HYPERV`).
    #[cfg(any(windows, target_os = "freebsd"))]
    HyperV(HyperVAddress),
    /// A Linux Netlink socket address (`AF_NETLINK`).
    #[cfg(target_os = "linux")]
    Netlink(NetlinkAddress),
    /// A Linux packet socket address (`AF_PACKET`).
    #[cfg(target_os = "linux")]
    Packet(PacketAddress),
    /// A Linux or NetBSD CAN socket address (`AF_CAN`).
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    Can(CanAddress),
    /// A Linux TIPC socket (`AF_TIPC`), as [`SystemAddress::tipc_socket`]
    /// builds it. A bound service name is not reported.
    #[cfg(target_os = "linux")]
    Tipc(SystemAddress),
}

impl SocketName {
    /// The name in the `sun_path` bytes a system call reported, `path`
    /// being the reported length less the family's. On Linux and Android
    /// a leading NUL marks an abstract name, all of whose bytes count;
    /// otherwise the path ends at the first NUL, since some systems
    /// (OpenBSD) report the whole `sun_path`. No bytes, or a path that is
    /// only NULs, is [`Unnamed`](Self::Unnamed).
    ///
    /// # Errors
    ///
    /// A name too long for this system's `sun_path`:
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind).
    pub(crate) fn from_sun_path(path: &[u8]) -> Result<Self, Error> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some((&0, name)) = path.split_first() {
            return UnixAddress::abstract_name(name).map(Self::Unix);
        }
        let end = path.iter().position(|&byte| byte == 0).unwrap_or(path.len());
        match path.get(..end) {
            None | Some([]) => Ok(Self::Unnamed),
            Some(path) => UnixAddress::from_path_bytes(path).map(Self::Unix),
        }
    }
}

/// A Unix-domain socket address (`AF_UNIX`): a filesystem path, or on
/// Linux and Android an abstract name.
///
/// A path names a socket file that [`Bind`](crate::op::SyscallOp::Bind)
/// creates and the caller removes. An abstract name has no file and
/// vanishes with the last socket bound to it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnixAddress {
    /// The path or abstract name; zero past `len`.
    bytes: [u8; Self::CAPACITY],
    len: u8,
    is_abstract: bool,
}

impl UnixAddress {
    /// The largest `sun_path` among the supported systems (Linux, illumos,
    /// Windows).
    const CAPACITY: usize = 108;

    /// This system's `sun_path`.
    const SUN_PATH: usize = if cfg!(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )) {
        104
    } else {
        Self::CAPACITY
    };

    /// A filesystem path.
    ///
    /// # Errors
    ///
    /// A path that, with its terminating NUL, does not fit the system's
    /// `sun_path` (108 bytes; 104 on macOS and the BSDs), that is empty or
    /// contains a NUL byte, or on Windows is not UTF-8:
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind).
    pub fn path(path: &std::path::Path) -> Result<Self, Error> {
        #[cfg(unix)]
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
        #[cfg(not(unix))]
        let bytes = path.to_str().ok_or_else(|| invalid(()))?.as_bytes();
        Self::from_path_bytes(bytes)
    }

    /// A Linux abstract name: `name` without the leading NUL. Every byte
    /// counts, trailing NULs included.
    ///
    /// # Errors
    ///
    /// A name longer than `sun_path` less one byte (107 bytes):
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn abstract_name(name: &[u8]) -> Result<Self, Error> {
        if name.len() >= Self::SUN_PATH {
            return Err(invalid(()));
        }
        Self::copy(name, true)
    }

    /// A path's bytes, checked as [`path`](Self::path) checks them,
    /// without asking that they be UTF-8 on Windows.
    fn from_path_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() >= Self::SUN_PATH || bytes.contains(&0) {
            return Err(invalid(()));
        }
        Self::copy(bytes, false)
    }

    fn copy(name: &[u8], is_abstract: bool) -> Result<Self, Error> {
        let mut bytes = [0; Self::CAPACITY];
        let len = u8::try_from(name.len()).map_err(invalid)?;
        bytes.get_mut(..name.len()).ok_or_else(|| invalid(()))?.copy_from_slice(name);
        Ok(Self { bytes, len, is_abstract })
    }

    /// Whether this is a Linux abstract name rather than a path.
    #[must_use]
    pub const fn is_abstract(&self) -> bool {
        self.is_abstract
    }

    /// The path's bytes, without a terminating NUL, or the abstract name's
    /// bytes, without the leading NUL.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// The `SOCKADDR_UN` Winsock takes: the path, NUL-terminated (the
    /// path was checked to leave room for the NUL and hold none).
    #[cfg(windows)]
    pub(crate) fn to_windows(self) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_UN {
        use windows_sys::Win32::Networking::WinSock::{AF_UNIX, SOCKADDR_UN};
        let mut raw = SOCKADDR_UN { sun_family: AF_UNIX, sun_path: [0; 108] };
        for (slot, &byte) in raw.sun_path.iter_mut().zip(self.name()) {
            *slot = i8::from_ne_bytes([byte]);
        }
        raw
    }

    /// The `sockaddr_un` rustix passes to the kernel. Cannot fail for an
    /// address built by [`path`](Self::path) or `abstract_name`, which
    /// validated the same bytes.
    #[cfg(unix)]
    pub(crate) fn to_rustix(self) -> rustix::io::Result<rustix::net::SocketAddrUnix> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.is_abstract {
            return rustix::net::SocketAddrUnix::new_abstract_name(self.name());
        }
        rustix::net::SocketAddrUnix::new(self.name())
    }
}

impl core::fmt::Debug for UnixAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = self.name().escape_ascii();
        if self.is_abstract {
            write!(f, "UnixAddress(@\"{name}\")")
        } else {
            write!(f, "UnixAddress(\"{name}\")")
        }
    }
}

/// A VM socket address (`AF_VSOCK`), pairing a 32-bit context identifier
/// (CID) and port.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VsockAddress {
    cid: u32,
    port: u32,
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
impl VsockAddress {
    /// Matches any local CID on bind, or reports an unbound CID
    /// (`VMADDR_CID_ANY`).
    pub const CID_ANY: u32 = u32::MAX;
    /// Targets the hypervisor (`VMADDR_CID_HYPERVISOR`).
    pub const CID_HYPERVISOR: u32 = 0;
    /// Targets the Linux loopback transport (`vsock_loopback`,
    /// `VMADDR_CID_LOCAL`); reserved on macOS.
    pub const CID_LOCAL: u32 = 1;
    /// Targets the host (`VMADDR_CID_HOST`).
    pub const CID_HOST: u32 = 2;
    /// Asks the kernel to assign an unused ephemeral port on bind
    /// (`VMADDR_PORT_ANY`).
    pub const PORT_ANY: u32 = u32::MAX;

    /// A VM socket address from a CID and port.
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self { cid, port }
    }

    /// The 32-bit context identifier.
    #[must_use]
    pub const fn cid(&self) -> u32 {
        self.cid
    }

    /// The 32-bit port number.
    #[must_use]
    pub const fn port(&self) -> u32 {
        self.port
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[expect(unsafe_code, reason = "implements rustix's unsafe SocketAddrArg trait for sockaddr_vm")]
// SAFETY: `with_sockaddr` passes a pointer to an initialized
// `libc::sockaddr_vm` on the stack together with its exact byte length.
unsafe impl rustix::net::addr::SocketAddrArg for VsockAddress {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(
            *const rustix::net::addr::SocketAddrOpaque,
            rustix::net::addr::SocketAddrLen,
        ) -> R,
    ) -> R {
        #[cfg(target_os = "linux")]
        let (raw, len) = {
            const _: () = assert!(size_of::<libc::sockaddr_vm>() == 16);
            (
                libc::sockaddr_vm {
                    svm_family: rustix::net::AddressFamily::VSOCK.as_raw(),
                    svm_reserved1: 0,
                    svm_port: self.port,
                    svm_cid: self.cid,
                    svm_zero: [0; 4],
                },
                16_u32,
            )
        };
        #[cfg(target_vendor = "apple")]
        let (raw, len) = {
            const _: () = assert!(size_of::<libc::sockaddr_vm>() == 12);
            (
                libc::sockaddr_vm {
                    svm_len: 12,
                    svm_family: crate::num::apple_vsock_family(),
                    svm_reserved1: 0,
                    svm_port: self.port,
                    svm_cid: self.cid,
                },
                12_u32,
            )
        };
        let ptr: *const libc::sockaddr_vm = &raw const raw;
        f(ptr.cast(), len)
    }
}

/// TLS record content type carried in TLS 1.3 inner plaintext and in Linux /
/// FreeBSD kTLS control messages (`TLS_SET_RECORD_TYPE`, `TLS_GET_RECORD_TYPE`,
/// `TLS_GET_RECORD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TlsContentType {
    /// Legacy `ChangeCipherSpec` (`20`).
    ChangeCipherSpec = 20,
    /// Alert record (`21`).
    Alert = 21,
    /// Handshake record (`22`).
    Handshake = 22,
    /// Application data record (`23`).
    ApplicationData = 23,
}

impl TlsContentType {
    /// Decodes a raw TLS content-type byte; returns `None` for any unknown
    /// discriminant (AGENTS §10).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            _ => None,
        }
    }

    /// Raw wire/ABI content-type byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::ChangeCipherSpec => 20,
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
        }
    }
}

/// Direction of a TLS record stream on a TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsDirection {
    /// Outbound records encrypted before transmission (`TLS_TX` / `TCP_TXTLS_ENABLE`).
    Tx,
    /// Inbound records authenticated and decrypted on receive (`TLS_RX` / `TCP_RXTLS_ENABLE`).
    Rx,
}

/// Kernel zero-copy receive mechanism requested for
/// [`SyscallOp::RecvZeroCopy`].
///
/// Models receive-side zero-copy primitives in current kernels without silently
/// degrading to a copying receive. Submitting a mode whose kernel primitive
/// and engine driver are unavailable returns [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
/// with the operation intact.
///
/// Linux `ZCRX_REG_NODEV` (software-copying mode without a netdev) is
/// intentionally not modeled here because it always copies in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecvZeroCopyMode {
    /// Linux `io_uring` zero-copy receive (`IORING_OP_RECV_ZC` with
    /// `IORING_REGISTER_ZCRX_IFQ` and `IORING_REGISTER_ZCRX_CTRL`, Linux 6.15+).
    ///
    /// Requires a NIC hardware RX queue with header-data split and RSS/flow
    /// steering.
    IoUringIfq {
        /// Network interface index (`if_nametoindex`).
        interface: core::num::NonZeroU32,
        /// Hardware RX queue index bound to the interface queue.
        rx_queue: u32,
        /// Optional requested RX buffer/page size (`ZCRX_FEATURE_RX_PAGE_SIZE`).
        rx_buf_len: Option<core::num::NonZeroU32>,
        /// Back the receive area with a `dma-buf` (`IORING_ZCRX_AREA_DMABUF`)
        /// rather than host memory.
        dmabuf: bool,
    },
    /// Linux device-memory TCP receive (`MSG_SOCK_DEVMEM` with
    /// `SCM_DEVMEM_DMABUF` / `SCM_DEVMEM_LINEAR` and `SO_DEVMEM_DONTNEED`,
    /// Linux 6.12+) delivering payloads directly into NIC-bound `dma-buf`
    /// memory.
    DevmemTcp,
    /// Linux legacy page-remapping TCP zero-copy receive
    /// (`getsockopt(IPPROTO_TCP, TCP_ZEROCOPY_RECEIVE)`), requiring page-aligned
    /// `mmap` management and synchronous socket calls.
    TcpMmap,
    /// Windows Registered I/O (`RIOReceive` on `Backend::WinRio`) over
    /// pre-registered buffer slices.
    WinRio,
}

/// A name that cannot be a Unix-domain address is the caller's input.
fn invalid<E>(_: E) -> Error {
    Error::new(crate::error::ErrorKind::InvalidInput)
}

#[cfg(all(test, unix))]
#[path = "../tests/unit/unix/net.rs"]
mod tests;

/// macOS event filtering and named kernel control lookup.
#[cfg(target_os = "macos")]
pub mod system {
    use crate::error::{Error, ErrorKind};
    use std::os::fd::BorrowedFd;

    /// A vendor, class and subclass filter for an Apple kernel event socket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EventFilter {
        /// Kernel event vendor code.
        pub vendor: u32,
        /// Event class, or zero for any.
        pub class: u32,
        /// Event subclass, or zero for any.
        pub subclass: u32,
    }

    impl EventFilter {
        /// Replace the filter and return the kernel's selected filter.
        ///
        /// # Errors
        /// Returns the native ioctl error. A failed readback can follow a
        /// successful change. All aliases observe the same filter.
        pub fn install(self, socket: BorrowedFd<'_>) -> Result<Self, Error> {
            let [vendor, class, subclass] =
                crate::sys::unix::event_filter(socket, [self.vendor, self.class, self.subclass])?;
            Ok(Self { vendor, class, subclass })
        }
    }

    /// The fixed part of `kern_event_msg` (`sys/kern_event.h`), which the
    /// libc crate lacks: `KEV_MSG_HEADER_SIZE` is 24.
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
    struct KernelEventHeader {
        total: u32,
        vendor: u32,
        class: u32,
        subclass: u32,
        id: u32,
        code: u32,
    }

    const _: () = assert!(size_of::<KernelEventHeader>() == 24);

    /// One complete Darwin kernel event, borrowing its uninterpreted payload.
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelEvent<'a> {
        /// Vendor and event category.
        pub category: EventFilter,
        /// Kernel event sequence.
        pub id: u32,
        /// Vendor-specific event code.
        pub code: u32,
        /// Data following the fixed header.
        pub payload: &'a [u8],
    }

    impl<'a> KernelEvent<'a> {
        /// Decode one record returned without truncation by the kernel.
        ///
        /// # Errors
        /// Rejects a short header or any mismatch with the advertised length.
        pub fn decode(record: &'a [u8]) -> Result<Self, Error> {
            let invalid = || Error::new(ErrorKind::InvalidInput);
            let (header, payload) = record.split_first_chunk::<24>().ok_or_else(invalid)?;
            let header: KernelEventHeader = bytemuck::must_cast(*header);
            if usize::try_from(header.total).ok() != Some(record.len()) {
                return Err(invalid());
            }
            let category = EventFilter {
                vendor: header.vendor,
                class: header.class,
                subclass: header.subclass,
            };
            Ok(Self { category, id: header.id, code: header.code, payload })
        }
    }

    /// Resolve a controller on an unconnected kernel control socket.
    /// No controller connection or interface is created.
    ///
    /// # Errors
    /// Rejects empty names, embedded NUL or a name without space for the
    /// terminator. Preserves native lookup errors.
    pub fn control_id(socket: BorrowedFd<'_>, name: &[u8]) -> Result<u32, Error> {
        if name.is_empty() || name.contains(&0) || name.len() >= libc::MAX_KCTL_NAME {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let mut info = libc::ctl_info { ctl_id: 0, ctl_name: [0; libc::MAX_KCTL_NAME] };
        for (out, byte) in info.ctl_name.iter_mut().zip(name) {
            *out = i8::from_ne_bytes([*byte]);
        }
        crate::sys::unix::control_id(socket, &mut info)
    }

    /// Bind an independent NDRV socket and install one Ethernet II filter.
    /// Call during setup outside the engine loop. Last close detaches it.
    ///
    /// # Errors
    /// Invalid interface, length field instead of `EtherType`, lack of
    /// privilege or native attachment failure. Errors close the new fd.
    pub fn open_ndrv(
        name: &[u8],
        family: core::num::NonZeroU32,
        ether_type: u16,
    ) -> Result<std::os::fd::OwnedFd, Error> {
        if ether_type < 0x0600 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        crate::sys::unix::attach_ndrv(super::SystemAddress::ndrv(name)?, family, ether_type)
    }
}
