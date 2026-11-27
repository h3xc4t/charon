//! Socket addresses for [`Bind`](crate::op::SyscallOp::Bind) and
//! [`Connect`](crate::op::SyscallOp::Connect).
//!
//! An address is validated once, when it is built: a Unix-domain path
//! longer than the system's `sun_path`, or one holding a NUL byte, never
//! reaches an operation. Which family a socket has is the kernel's to
//! check: a mismatch fails a bind with no effect, and a connect
//! `Uncertain`, like any failed connect.

#[cfg(any(unix, windows))]
mod handles;
#[cfg(any(unix, windows))]
pub(crate) use handles::RawHandleBuf;
#[cfg(windows)]
pub use handles::WinHandleReceive;
#[cfg(any(unix, windows))]
pub use handles::{HandleBuf, HandleReceipt};

use crate::error::Error;

/// IPv4 or IPv6 source information for one UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendPacketInfo {
    /// Source address. An unspecified address leaves selection to the kernel.
    pub source: core::net::IpAddr,
    /// Outgoing interface, if selected by the caller. FreeBSD IPv4 refuses it.
    pub interface: Option<core::num::NonZeroU32>,
}

/// Which control data a UDP message receive requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiveControl {
    /// Receive the payload and source address without a control buffer.
    Ignore,
    /// Collect packet information. Enable `IP_PKTINFO` (`IP_RECVDSTADDR` on
    /// FreeBSD) for IPv4 or `IPV6_RECVPKTINFO` (`IPV6_PKTINFO` on
    /// Windows) for IPv6.
    PacketInfo,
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
}

/// Where a socket binds or connects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SocketAddress<'a> {
    /// An IPv4 or IPv6 address and port.
    Ip(core::net::SocketAddr),
    /// A Unix-domain address, borrowed for the submission only. No
    /// Windows backend binds or connects one yet.
    Unix(&'a UnixAddress),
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

impl SocketAddress<'_> {
    /// Whether this names a filesystem path: binding creates an entry,
    /// which no backend that runs during `submit` may do, and connecting
    /// looks it up, which the primary does only with
    /// [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`](crate::quirks::Quirks::UNIX_PATH_CONNECT_MAY_BLOCK).
    pub(crate) const fn names_a_path(&self) -> bool {
        match *self {
            Self::Ip(_) => false,
            Self::Unix(unix) => !unix.is_abstract(),
        }
    }

    /// `connect(2)`.
    #[cfg(unix)]
    pub(crate) fn connect(&self, fd: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
        match *self {
            Self::Ip(ref ip) => rustix::net::connect(fd, ip),
            Self::Unix(unix) => rustix::net::connect(fd, &unix.to_rustix()?),
        }
    }

    /// `bind(2)`.
    #[cfg(unix)]
    pub(crate) fn bind(&self, fd: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
        match *self {
            Self::Ip(ref ip) => rustix::net::bind(fd, ip),
            Self::Unix(unix) => rustix::net::bind(fd, &unix.to_rustix()?),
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
        if bytes.is_empty() || bytes.len() >= Self::SUN_PATH || bytes.contains(&0) {
            return Err(invalid(()));
        }
        Self::copy(bytes, false)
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

    fn copy(name: &[u8], is_abstract: bool) -> Result<Self, Error> {
        let mut bytes = [0; Self::CAPACITY];
        let len = u8::try_from(name.len()).map_err(invalid)?;
        bytes.get_mut(..name.len()).ok_or_else(|| invalid(()))?.copy_from_slice(name);
        Ok(Self { bytes, len, is_abstract })
    }

    pub(crate) const fn is_abstract(&self) -> bool {
        self.is_abstract
    }

    fn name(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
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

/// A name that cannot be a Unix-domain address is the caller's input.
fn invalid<E>(_: E) -> Error {
    Error::new(crate::error::ErrorKind::InvalidInput)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn a_path_must_fit_sun_path() {
        let fits = "a".repeat(100);
        assert!(UnixAddress::path(fits.as_ref()).is_ok());
        let long = "a".repeat(200);
        let error = UnixAddress::path(long.as_ref()).expect_err("too long");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let nul = UnixAddress::path("a\0b".as_ref()).expect_err("NUL");
        assert_eq!(nul.kind(), ErrorKind::InvalidInput);
    }

    /// The longest path that fits `sun_path` with its NUL reaches the
    /// kernel's form; one byte more is refused when built.
    #[test]
    fn the_longest_path_fits_exactly() {
        let longest = "a".repeat(UnixAddress::SUN_PATH - 1);
        let unix = UnixAddress::path(longest.as_ref()).expect("fits");
        assert!(unix.to_rustix().is_ok());
        let over = "a".repeat(UnixAddress::SUN_PATH);
        let error = UnixAddress::path(over.as_ref()).expect_err("no room for the NUL");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn only_a_path_touches_the_filesystem() {
        let unix = UnixAddress::path("/tmp/x".as_ref()).expect("path");
        let path = SocketAddress::from(&unix);
        assert!(path.names_a_path());
        let ip = SocketAddress::from(core::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        assert!(!ip.names_a_path());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn abstract_names_keep_trailing_nuls() {
        let short = UnixAddress::abstract_name(b"charon").expect("name");
        let padded = UnixAddress::abstract_name(b"charon\0").expect("name");
        assert_ne!(short, padded);
        assert!(!SocketAddress::from(&short).names_a_path());
        let longest = [b'a'; UnixAddress::SUN_PATH - 1];
        let unix = UnixAddress::abstract_name(&longest).expect("fits after the leading NUL");
        assert!(unix.to_rustix().is_ok());
        let long = [b'a'; UnixAddress::SUN_PATH];
        let error = UnixAddress::abstract_name(&long).expect_err("too long");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}
