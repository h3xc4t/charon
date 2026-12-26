//! Operations: what can be asked of the engine, and what comes back.

use core::marker::PhantomData;
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;

use crate::buf::{IoBuf, KernelSource};
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::net::SocketAddress;
use crate::options::{AcceptSetup, ConnectSetup, OpenSetup, SocketOption, SocketSetup};
use crate::path::{AddrBuf, KernelPath, MetadataBuf, SignalBuf};
use crate::resource::{Directory, Kind, Registered, Resource, ResourceId, Seekable, Sequential};
use crate::state::{Canceling, Completed, Phase, Running, Unsubmitted};
pub use crate::sys::fcntl::{FcntlAccess, FcntlCall, IoctlCall, IoctlRequest, RawArg, UringCmd};
use crate::vm::{VmRange, Vouch};

/// A borrowed operating-system descriptor: `BorrowedFd` on Unix,
/// `BorrowedHandle` on Windows.
#[cfg(unix)]
pub type BorrowedDescriptor<'fd> = std::os::fd::BorrowedFd<'fd>;
/// An owned operating-system descriptor: `OwnedFd` on Unix, `OwnedHandle`
/// on Windows.
#[cfg(unix)]
pub type OwnedDescriptor = std::os::fd::OwnedFd;
/// A borrowed operating-system descriptor: `BorrowedFd` on Unix,
/// `BorrowedHandle` on Windows.
#[cfg(windows)]
pub type BorrowedDescriptor<'fd> = std::os::windows::io::BorrowedHandle<'fd>;
/// An owned operating-system descriptor: `OwnedFd` on Unix; on Windows a
/// handle or a socket, each closed the way it needs (`CloseHandle`,
/// `closesocket`).
///
/// `std`'s files, pipes, child streams and TCP sockets convert into it.
/// [`Engine::unregister`](crate::engine::Engine::unregister) hands back the
/// variant that was registered.
#[cfg(windows)]
#[derive(Debug)]
pub enum OwnedDescriptor {
    /// A file, pipe or device handle.
    Handle(std::os::windows::io::OwnedHandle),
    /// A Winsock socket.
    Socket(std::os::windows::io::OwnedSocket),
}

#[cfg(windows)]
impl OwnedDescriptor {
    /// The descriptor as the file handle it is, to name it in an
    /// operation without registering it: a socket's value is a handle of
    /// its provider: never `CloseHandle` or duplicate it as one.
    #[must_use]
    pub fn as_handle(&self) -> BorrowedDescriptor<'_> {
        use std::os::windows::io::{AsHandle as _, AsSocket as _};
        match self {
            Self::Handle(handle) => handle.as_handle(),
            Self::Socket(socket) => crate::sys::os::socket_as_handle(socket.as_socket()),
        }
    }
}

/// Conversions into [`OwnedDescriptor`] for each `std` type that owns a
/// handle or a socket.
#[cfg(windows)]
macro_rules! descriptor_from {
    ($variant:ident: $($source:ty),+) => {$(
        impl From<$source> for OwnedDescriptor {
            fn from(source: $source) -> Self {
                Self::$variant(source.into())
            }
        }
    )+};
}
#[cfg(windows)]
descriptor_from!(Handle:
    std::os::windows::io::OwnedHandle,
    std::fs::File,
    std::io::PipeReader,
    std::io::PipeWriter,
    std::process::ChildStdin,
    std::process::ChildStdout,
    std::process::ChildStderr
);
#[cfg(windows)]
descriptor_from!(Socket:
    std::os::windows::io::OwnedSocket,
    std::net::TcpStream,
    std::net::TcpListener,
    std::net::UdpSocket
);

/// Maximum number of descriptors carried in one handle message.
#[cfg(any(unix, windows))]
pub const MAX_HANDLES: usize = 16;

/// Owned descriptors carried by a handle message.
#[cfg(any(unix, windows))]
pub type HandleList = heapless::Vec<OwnedDescriptor, MAX_HANDLES>;

/// What [`SyscallOp::SendHandles`] does with the caller's originals.
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleTransfer {
    /// Send copies and return the originals on every outcome.
    Copy,
    /// Close the originals when the send completes; on rejection, failure
    /// or cancellation return them unchanged. A completed send returns an
    /// empty list.
    MoveOnSuccess,
}

/// `handles` on the heap, for [`SyscallOp::SendHandles`] on Windows.
///
/// # Errors
///
/// [`ErrorKind::OutOfMemory`] if the
/// allocator refuses; `handles` is dropped, closing its descriptors.
#[cfg(windows)]
pub fn boxed_handles(handles: HandleList) -> Result<Box<HandleList>, Error> {
    crate::fallible::boxed(handles)
}

/// Maximum number of buffer segments in a single vectored transfer
/// ([`SyscallOp::Readv`], [`SyscallOp::Writev`]), and the maximum length of
/// a contiguous read or write chain merged by [`OpGraph`](crate::graph::OpGraph).
pub const MAX_IOV: usize = 16;

flat_enum! {
    /// Every operation the router knows about, without payload. The
    /// discriminant indexes [`OP_BACKEND_TABLE`](crate::backend::OP_BACKEND_TABLE).
    ///
    /// This list is the routing vocabulary; [`SyscallOp`] holds the subset
    /// that can actually be submitted today.
    #[derive(PartialOrd, Ord)]
    pub enum SyscallOpKind {
        /// Read file data.
        Read,
        /// Write file data.
        Write,
        /// Vectored read into up to [`MAX_IOV`] buffers.
        Readv,
        /// Vectored write from up to [`MAX_IOV`] buffers.
        Writev,
        /// Block-aligned read bypassing the page cache.
        ReadDirect,
        /// Block-aligned write bypassing the page cache.
        WriteDirect,
        /// Vectored block-aligned read into up to [`MAX_IOV`] buffers
        /// bypassing the page cache.
        ReadvDirect,
        /// Vectored block-aligned write from up to [`MAX_IOV`] buffers
        /// bypassing the page cache.
        WritevDirect,
        /// Flush file data (and optionally metadata) to storage.
        FsSync,
        /// Preallocate file space.
        Fallocate,
        /// Open a path.
        OpenAt,
        /// Close a descriptor.
        Close,
        /// Query file metadata.
        Statx,
        /// Remove a path.
        UnlinkAt,
        /// Rename a path.
        RenameAt,
        /// Create a directory.
        MkdirAt,
        /// Resize a file to a given byte length.
        Truncate,
        /// Create a symbolic link.
        SymlinkAt,
        /// Create a hard link.
        LinkAt,
        /// Advise the kernel about expected file access patterns.
        FileAdvise,
        /// Initiate or wait for page-cache range writeback (not durable sync).
        SyncFileRange,
        /// Read an extended attribute by path.
        GetXattr,
        /// Set an extended attribute by path.
        SetXattr,
        /// Read an extended attribute on an open descriptor.
        FGetXattr,
        /// Set an extended attribute on an open descriptor.
        FSetXattr,
        /// Take an advisory (Unix) or mandatory (Windows) file lock.
        LockFile,
        /// Release a file lock taken by [`LockFile`](Self::LockFile).
        UnlockFile,
        /// Configure a terminal device, discard its queues or set its
        /// exclusive access.
        SerialControl,
        /// Query an I²C adapter, select the device later transfers address,
        /// or run one SMBus transaction.
        I2cControl,
        /// Watch a file or directory for changes.
        WatchVnode,
        /// Wait until a descriptor is readable, writable or has priority data.
        PollReady,
        /// Wait for the GPU work behind a `sync_file`.
        FenceWait,
        /// Wait until a terminal device has sent what was written to it.
        SerialDrain,
        /// Wait for an event on a serial line.
        SerialWait,
        /// Create a socket.
        Socket,
        /// Accept a connection.
        Accept,
        /// Accept multiple connections in a stream.
        AcceptMultishot,
        /// Connect a socket.
        Connect,
        /// Give a socket its local address.
        Bind,
        /// Make a stream socket accept connections.
        Listen,
        /// Send on a socket.
        Send,
        /// Send a vectored UDP datagram with an optional destination and packet info.
        SendMsg,
        /// Receive on a socket.
        Recv,
        /// Receive a UDP datagram with its source address and optional packet info.
        RecvMsg,
        /// Receive multiple chunks in a stream.
        RecvMultishot,
        /// Read multiple chunks from a pollable descriptor in a stream.
        ReadMultishot,
        /// Send without copying into kernel buffers.
        SendZeroCopy,
        /// Send a UDP message through the kernel's zero-copy message opcode.
        SendMsgZeroCopy,
        /// Transfer copies of Unix descriptors with one marker byte.
        SendHandles,
        /// Receive a marker and owned Unix descriptors.
        RecvHandles,
        /// Receive without copying out of kernel buffers.
        RecvZeroCopy,
        /// Shut down part of a connection.
        Shutdown,
        /// Wait for a client to open the server end of a Windows named pipe.
        PipeConnect,
        /// Drop the client of a Windows named pipe so the server end can
        /// accept another.
        PipeDisconnect,
        /// Move data between descriptors inside the kernel.
        Splice,
        /// Duplicate pipe contents inside the kernel.
        Tee,
        /// Copy a range of one file into another inside the kernel.
        CopyFileRange,
        /// Copy bytes from one buffer into another with the CPU: the
        /// lowering of a [`Transfer`](Self::Transfer) between two buffers,
        /// not submitted as such.
        MemCopy,
        /// Move bytes between a buffer and registered descriptors, by
        /// whichever route their kinds allow.
        Transfer,
        /// Advise the kernel how a buffer's memory will be used.
        MemAdvise,
        /// Back granules of a reservation with memory.
        VmCommit,
        /// Return the memory behind granules of a reservation.
        VmDecommit,
        /// Map a file into granules of a reservation.
        MemMap,
        /// Take a file's mapping out of granules of a reservation.
        MemUnmap,
        /// Complete after a duration.
        Timeout,
        /// Cancel the linked operation after a duration.
        LinkTimeout,
        /// Wait for a signal as an ordinary completion.
        SignalWait,
        /// Create a pipe with two owned endpoints.
        Pipe,
        /// Wait for a child process to exit (observing or reaping).
        WaitChild,
        /// Start a child process.
        Spawn,
        /// Wait on a futex.
        FutexWait,
        /// Wake futex waiters.
        FutexWake,
        /// Resolve a host name.
        ResolveDns,
        /// Run an `fcntl(2)` command from charon's per-system table on a
        /// descriptor.
        RawFcntl,
        /// Run an `ioctl(2)` request on a descriptor (`charon::hazmat`).
        RawIoctl,
        /// Run an io_uring driver command on a descriptor
        /// (`IORING_OP_URING_CMD`, `charon::hazmat`).
        RawUringCmd,
        /// Change a typed option on a registered socket.
        SetOption,
        /// Seal plaintext with an audited AEAD (`crypto` feature).
        AeadEncrypt,
        /// Authenticate and decrypt ciphertext with an audited AEAD (`crypto` feature).
        AeadDecrypt,
        /// Compute a cryptographic hash digest (`crypto` feature).
        Hash,
        /// Compress a buffer (`compression` feature).
        Compress,
        /// Decompress a buffer with bomb limits (`compression` feature).
        Decompress,
        /// Compute a non-cryptographic checksum over a buffer (`checksum` feature).
        Checksum,
        /// Compute a cryptographic MAC over a buffer (`crypto` feature).
        Mac,
        /// Derive key material with HKDF or BLAKE3 KDF (`crypto` feature).
        Kdf,
        /// Sign a message buffer with an asymmetric signing key (`crypto` feature).
        Sign,
        /// Verify an asymmetric signature over a message buffer (`crypto` feature).
        Verify,
        /// Perform Diffie-Hellman key agreement or KEM decapsulation (`crypto` feature).
        KeyExchange,
        /// Seal a buffer to an asymmetric recipient public key using HPKE (`crypto` feature).
        AsymmetricSeal,
        /// Open an HPKE-sealed buffer using an asymmetric private key (`crypto` feature).
        AsymmetricOpen,
        /// Run a caller's closure on another thread
        /// ([`Engine::offload`](crate::engine::Engine::offload)). It has no [`SyscallOp`],
        /// so no chain or graph takes one.
        Offload,
    }
}

/// The address family of a socket [`SyscallOp::Socket`] creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketDomain {
    /// macOS kernel notifications. Raw, receive-only. Install an event filter before receiving.
    #[cfg(target_os = "macos")]
    KernelEvent,
    /// macOS named kernel control. Stream or datagram according to the controller.
    #[cfg(target_os = "macos")]
    KernelControl,
    /// macOS raw network driver socket. Attachment requires additional privileges.
    #[cfg(target_os = "macos")]
    Ndrv,
    /// Linux cluster IPC. Supports stream, sequenced packet, datagram and reliable datagram.
    #[cfg(target_os = "linux")]
    Tipc,
    /// Linux IEEE 802.15.4 MAC datagram or raw socket.
    #[cfg(target_os = "linux")]
    Ieee802154,
    /// IPv4 (`AF_INET`).
    Ipv4,
    /// IPv6 (`AF_INET6`).
    Ipv6,
    /// Unix-domain (`AF_UNIX`), addressed by a
    /// [`UnixAddress`](crate::net::UnixAddress). Windows creates only
    /// stream sockets in this domain.
    Unix,
    /// Bluetooth (`AF_BLUETOOTH` or Windows `AF_BTH`), parameterized by
    /// RFCOMM or L2CAP.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    ))]
    Bluetooth(crate::net::BluetoothProtocol),
    /// VM socket (`AF_VSOCK`), addressed by a
    /// [`VsockAddress`](crate::net::VsockAddress); stream only on the
    /// virtio transports.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    Vsock,
    /// Hyper-V stream socket (`AF_HYPERV`), addressed by a
    /// [`HyperVAddress`](crate::net::HyperVAddress).
    #[cfg(any(windows, target_os = "freebsd"))]
    HyperV,
    /// Netlink socket (`AF_NETLINK`) on Linux, parameterized by its
    /// [`NetlinkProtocol`](crate::net::NetlinkProtocol); requires
    /// [`SocketType::Datagram`] or [`SocketType::Raw`].
    #[cfg(target_os = "linux")]
    Netlink(crate::net::NetlinkProtocol),
    /// Linux packet socket (`AF_PACKET`), parameterized by its
    /// [`PacketProtocol`](crate::net::PacketProtocol); requires
    /// [`SocketType::Datagram`] for cooked packets or [`SocketType::Raw`]
    /// for link-layer frames.
    #[cfg(target_os = "linux")]
    Packet(crate::net::PacketProtocol),
    /// Linux or NetBSD CAN socket (`AF_CAN`), parameterized by its
    /// [`CanProtocol`](crate::net::CanProtocol). Linux ISO-TP and J1939
    /// require [`SocketType::Datagram`]; raw CAN requires
    /// [`SocketType::Raw`]. NetBSD exposes only raw CAN.
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    Can(crate::net::CanProtocol),
    /// BSD, Apple and System V routing socket (`AF_ROUTE`), parameterized
    /// by its [`RouteProtocol`](crate::net::RouteProtocol); requires
    /// [`SocketType::Raw`].
    #[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
    Route(crate::net::RouteProtocol),
}

/// The address family [`SyscallOp::ResolveDns`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpFamily {
    /// IPv4 (`AF_INET`).
    Ipv4,
    /// IPv6 (`AF_INET6`).
    Ipv6,
}

/// Whether [`SyscallOp::LockFile`] shares the lock with other shared
/// holders or excludes every other holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockMode {
    /// A read lock (`LOCK_SH`, `F_RDLCK`; `LockFileEx` without
    /// `LOCKFILE_EXCLUSIVE_LOCK`).
    Shared,
    /// A write lock (`LOCK_EX`, `F_WRLCK`, `LOCKFILE_EXCLUSIVE_LOCK`).
    Exclusive,
}

/// What [`SyscallOp::LockFile`] does when another holder conflicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockWait {
    /// Fail at once with [`ErrorKind::WouldBlock`](crate::error::ErrorKind)
    /// (`LOCK_NB`, `F_OFD_SETLK`, `LOCKFILE_FAIL_IMMEDIATELY`).
    Fail,
    /// Wait until the lock is granted or the operation is cancelled. Only
    /// the Windows completion port waits without a blocked thread. Unix
    /// requires a registered file and [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT);
    /// cancellation of a running worker does not interrupt the lock.
    Wait,
}

/// The bytes a [`SyscallOp::LockFile`] or [`SyscallOp::UnlockFile`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockRange {
    /// The whole file, including bytes appended later: `flock(2)` on Unix,
    /// and bytes `0..u64::MAX` through `LockFileEx` on Windows.
    WholeFile,
    /// `len` bytes from `offset`: Linux open file description locks
    /// (`F_OFD_SETLK`) and Windows `LockFileEx`. Other systems refuse it
    /// with [`ErrorKind::Unsupported`](crate::error::ErrorKind).
    Bytes {
        /// First locked byte.
        offset: u64,
        /// Number of locked bytes.
        len: NonZeroU64,
    },
}

/// What [`SyscallOp::SerialControl`] does to a terminal device: a UART, a
/// USB serial adapter or a pseudoterminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SerialControl {
    /// Put the line in raw mode with these settings (`tcsetattr` with
    /// `TCSANOW`). The kernel may accept settings it does not apply, so the
    /// settings are read back; on a mismatch the previous settings are
    /// restored and the operation fails with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind) and no effect.
    Configure(SerialConfig),
    /// Discard bytes not yet read or not yet sent (`tcflush`).
    Discard(SerialQueue),
    /// Refuse or allow further opens of the device (`TIOCEXCL`,
    /// `TIOCNXCL`). The superuser can still open an exclusive device.
    Access(SerialAccess),
}

/// Line settings for [`SerialControl::Configure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SerialConfig {
    /// Bits per second, in both directions. Each system accepts its own
    /// set of rates; an unaccepted rate fails with no effect.
    pub baud: NonZeroU32,
    /// Bits per character.
    pub data_bits: DataBits,
    /// Parity bit.
    pub parity: Parity,
    /// Stop bits.
    pub stop_bits: StopBits,
    /// Flow control.
    pub flow: FlowControl,
}

/// Bits per character (`CS5` to `CS8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataBits {
    /// `CS5`.
    Five,
    /// `CS6`.
    Six,
    /// `CS7`.
    Seven,
    /// `CS8`.
    Eight,
}

/// Parity bit (`PARENB`, `PARODD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Parity {
    /// No parity bit.
    None,
    /// Even parity.
    Even,
    /// Odd parity.
    Odd,
}

/// Stop bits (`CSTOPB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StopBits {
    /// One stop bit.
    One,
    /// Two stop bits.
    Two,
}

/// Flow control for [`SerialConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlowControl {
    /// None.
    None,
    /// RTS and CTS lines (`CRTSCTS`).
    Hardware,
    /// XON and XOFF characters in both directions (`IXON`, `IXOFF`).
    Software,
}

/// The queue a [`SerialControl::Discard`] empties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SerialQueue {
    /// Received bytes not yet read (`TCIFLUSH`).
    Input,
    /// Written bytes not yet sent (`TCOFLUSH`).
    Output,
    /// Both (`TCIOFLUSH`).
    Both,
}

/// Whether other opens of a terminal device are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SerialAccess {
    /// Allow other opens (`TIOCNXCL`).
    Shared,
    /// Refuse other opens with `EBUSY` until [`Shared`](Self::Shared) or
    /// the last close (`TIOCEXCL`).
    Exclusive,
}

/// What [`SyscallOp::I2cControl`] does on an I²C adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum I2cControl {
    /// Report the adapter's functions (`I2C_FUNCS`) as the outcome's count:
    /// the kernel's `I2C_FUNC_*` bits. Never touches the bus.
    Functions,
    /// Address later transactions on this descriptor to a device
    /// (`I2C_SLAVE`). Never touches the bus. Fails with `EBUSY`, and no
    /// effect, while a kernel driver owns the address; charon never takes
    /// it by force. The address is descriptor state: select it only while
    /// no transaction on the descriptor is in flight, or open one
    /// descriptor per device.
    Select(I2cAddress),
    /// Run one SMBus transaction with the selected device (`I2C_SMBUS`).
    /// A device that does not answer fails (`ENXIO` or `ENODEV`); a failed
    /// transaction may have reached the device, so its effect is uncertain.
    Smbus(Smbus),
}

impl I2cControl {
    /// Whether the control drives the bus.
    pub(crate) const fn drives_bus(self) -> bool {
        matches!(self, Self::Smbus(_))
    }
}

/// A 7-bit I²C device address (`0x00` to `0x7f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I2cAddress(u8);

impl I2cAddress {
    /// The address, or `None` above `0x7f`. Ten-bit addresses are not
    /// supported.
    #[must_use]
    pub const fn new(address: u8) -> Option<Self> {
        if address <= 0x7f { Some(Self(address)) } else { None }
    }

    /// The address as a number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// One SMBus transaction for [`I2cControl::Smbus`]. A read's byte or word
/// is the outcome's count; a write's count is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Smbus {
    /// The address alone, with the read or write bit (`Quick`).
    Quick(SmbusBit),
    /// Read one byte with no command (`Receive Byte`).
    ReceiveByte,
    /// Write one byte with no command (`Send Byte`).
    SendByte(u8),
    /// Read the byte at a command (`Read Byte`).
    ReadByte {
        /// The command or register.
        command: u8,
    },
    /// Write a byte at a command (`Write Byte`).
    WriteByte {
        /// The command or register.
        command: u8,
        /// The byte.
        value: u8,
    },
    /// Read the little-endian word at a command (`Read Word`).
    ReadWord {
        /// The command or register.
        command: u8,
    },
    /// Write a little-endian word at a command (`Write Word`).
    WriteWord {
        /// The command or register.
        command: u8,
        /// The word.
        value: u16,
    },
}

/// The read or write bit of an SMBus [`Smbus::Quick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SmbusBit {
    /// The read bit.
    Read,
    /// The write bit.
    Write,
}

/// The communication style of a socket [`SyscallOp::Socket`] creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketType {
    /// Reliable datagram (`SOCK_RDM`) for Linux TIPC.
    #[cfg(target_os = "linux")]
    Rdm,
    /// A reliable byte stream (`SOCK_STREAM`; TCP for the IP families).
    Stream,
    /// Datagrams (`SOCK_DGRAM`; UDP for the IP families, cooked `AF_PACKET`,
    /// ISO-TP and J1939 for `AF_CAN`, and `SocketDomain::Netlink` on Linux).
    Datagram,
    /// Sequenced packets (`SOCK_SEQPACKET`), used by Bluetooth L2CAP.
    SeqPacket,
    /// Uncooked network, control, or routing socket (`SOCK_RAW`).
    ///
    /// Required for `SocketDomain::Route`, accepted alongside
    /// [`SocketType::Datagram`] for `SocketDomain::Netlink`, requires OS
    /// privileges for raw IP/link families (`AF_PACKET` also requires
    /// `CAP_NET_RAW` on Linux), and is refused with
    /// `ErrorKind::Unsupported` on Windows and unsupported `(domain, kind)` pairs.
    Raw,
}

/// What [`SyscallOp::MemAdvise`] tells the kernel about a buffer's memory.
///
/// Only advice that never changes the bytes after the operation completes:
/// `MADV_FREE` (the kernel may empty the memory at any later time, under a
/// reader) and advice that changes more than this buffer (`MADV_REMOVE`,
/// `MADV_HWPOISON`, the fork and dump flags) are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Advice {
    /// The memory will be used soon; start reading it in
    /// (`MADV_WILLNEED` on Unix, `PrefetchVirtualMemory` on Windows).
    /// This is a hint and gives no residency guarantee.
    WillNeed,
    /// The contents are no longer needed: the kernel frees the pages, and
    /// private anonymous memory reads as zero afterwards (`MADV_DONTNEED`).
    DontNeed,
    /// Make the pages the first to reclaim, keeping their contents
    /// (`MADV_COLD`, Linux 5.4).
    Cold,
    /// Reclaim the pages now, keeping their contents (`MADV_PAGEOUT`,
    /// Linux 5.4).
    PageOut,
    /// Map every page for reading now, so that later reads do not fault
    /// (`MADV_POPULATE_READ`, Linux 5.14).
    PopulateRead,
    /// Map every page writable now, so that later writes do not fault
    /// (`MADV_POPULATE_WRITE`, Linux 5.14).
    PopulateWrite,
    /// Back the memory with transparent huge pages where possible
    /// (`MADV_HUGEPAGE`).
    HugePage,
    /// Never back the memory with transparent huge pages
    /// (`MADV_NOHUGEPAGE`).
    NoHugePage,
}

/// The caller's word for one [`SyscallOp::MemAdvise`] with
/// [`Advice::DontNeed`] that charon would otherwise refuse with
/// [`ErrorKind::InvalidInput`]:
///
/// * on a buffer that is not whole pages of the size mapping it, the range
///   is rounded out to whole pages, so the advice also empties the memory
///   beside the buffer in its first and last page;
/// * on a slab that
///   [`Engine::register_slab`](crate::engine::Engine::register_slab)
///   pinned (io_uring), the advice goes ahead, and `register_slab` no
///   longer reports [`ErrorKind::Busy`] while it is in flight: fixed
///   transfers go on using the pinned pages while the buffer is given
///   fresh ones.
///
/// Advice other than `DontNeed` ignores the word. Not `Clone`: each advice
/// takes its own. The word is given only through `unsafe`:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/op/advise_vouch.md")]
#[derive(Debug)]
#[expect(
    missing_copy_implementations,
    reason = "a word vouches for one advice; copying it would vouch for others"
)]
pub struct AdviseVouch(());

impl AdviseVouch {
    /// The word for one advice.
    ///
    /// # Safety
    ///
    /// From the moment the advice is submitted until the operation's
    /// terminal completion:
    ///
    /// * the memory in the buffer's first and last page that lies outside
    ///   the buffer holds no value anything reads afterwards: it may read as
    ///   zero (private anonymous memory) or as the file's bytes once the
    ///   advice completes, and no reference to it may be live;
    /// * if the buffer lies in a pinned slab, no fixed transfer reads or
    ///   writes the advised range until the slab's registration ends: such
    ///   a transfer would use the pinned pages, which are no longer the
    ///   pages the buffer shows.
    #[must_use]
    #[expect(unsafe_code, reason = "the word is an unchecked caller obligation (T2)")]
    pub const unsafe fn new() -> Self {
        Self(())
    }
}

flat_enum! {
    /// A signal [`SyscallOp::SignalWait`] can wait for.
    ///
    /// Only signals that are sent to a process or thread from outside the
    /// code it is running: `SIGKILL` and `SIGSTOP` cannot be blocked; the
    /// fault signals (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`, `SIGTRAP`,
    /// `SIGSYS`) and `SIGXFSZ` are raised by the faulting thread's own
    /// instruction or call and cannot wait for a completion; `SIGABRT` is
    /// how a process stops itself. Real-time signals are
    /// [`RealtimeSignal`]s.
    #[derive(PartialOrd, Ord)]
    pub enum Signal {
        /// `SIGHUP`: the controlling terminal hung up, or a daemon is asked
        /// to reload.
        Hangup,
        /// `SIGINT`: interrupt from the terminal (Ctrl-C).
        Interrupt,
        /// `SIGQUIT`: quit from the terminal (Ctrl-\\).
        Quit,
        /// `SIGTERM`: a polite request to stop.
        Terminate,
        /// `SIGUSR1`.
        User1,
        /// `SIGUSR2`.
        User2,
        /// `SIGPIPE`: a write to a pipe or socket nobody reads.
        Pipe,
        /// `SIGALRM`: an `alarm(2)` or real-time interval timer ran out.
        Alarm,
        /// `SIGVTALRM`: a virtual interval timer ran out.
        VirtualAlarm,
        /// `SIGPROF`: a profiling interval timer ran out.
        Profile,
        /// `SIGCHLD`: a child stopped, continued or exited.
        Child,
        /// `SIGCONT`: continued after a stop.
        Continue,
        /// `SIGTSTP`: stop from the terminal (Ctrl-Z).
        TerminalStop,
        /// `SIGTTIN`: a background process read from its terminal.
        TerminalInput,
        /// `SIGTTOU`: a background process wrote to its terminal.
        TerminalOutput,
        /// `SIGWINCH`: the terminal's window changed size.
        WindowChange,
        /// `SIGURG`: urgent data arrived on a socket.
        Urgent,
        /// `SIGIO`: a descriptor set up for signal-driven I/O is ready.
        Io,
        /// `SIGXCPU`: the process ran past its soft CPU time limit.
        CpuLimit,
    }
}

/// A real-time signal: `SIGRTMIN + offset`.
///
/// Real-time signals queue: each one sent is taken by its own wait, in the
/// order sent, where a standard [`Signal`] sent again while pending is
/// lost. The C library keeps the numbers below `SIGRTMIN` for itself, so an
/// offset from it is the only portable name. How many there are depends on
/// the system (31 with glibc, 62 on FreeBSD); an offset past `SIGRTMAX` is
/// refused when it is used ([`SignalBuf::new`],
/// [`ProcessControlBlock::block_signals`](crate::process::ProcessControlBlock::block_signals)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RealtimeSignal(u8);

impl RealtimeSignal {
    /// Offsets below this fit a [`SignalSet`]; no system has more
    /// real-time signals.
    pub const LIMIT: u8 = 64;

    /// `SIGRTMIN + offset`, if `offset` is below [`LIMIT`](Self::LIMIT).
    #[must_use]
    pub const fn new(offset: u8) -> Option<Self> {
        if offset < Self::LIMIT { Some(Self(offset)) } else { None }
    }

    /// The offset from `SIGRTMIN`.
    #[must_use]
    pub const fn offset(self) -> u8 {
        self.0
    }
}

// One bit per offset.
const _: () = assert!(RealtimeSignal::LIMIT <= 64);

/// A signal [`SignalSet`] holds and [`SignalInfo`] reports: a standard one
/// or a real-time one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnySignal {
    /// A standard signal.
    Standard(Signal),
    /// A real-time signal.
    Realtime(RealtimeSignal),
}

impl From<Signal> for AnySignal {
    fn from(signal: Signal) -> Self {
        Self::Standard(signal)
    }
}

impl From<RealtimeSignal> for AnySignal {
    fn from(signal: RealtimeSignal) -> Self {
        Self::Realtime(signal)
    }
}

/// A set of signals, standard and real-time, for [`SignalBuf::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SignalSet {
    /// Bit `Signal::index`.
    standard: u32,
    /// Bit `RealtimeSignal::offset`.
    realtime: u64,
}

// One bit per signal.
const _: () = assert!(Signal::COUNT <= 32);

impl SignalSet {
    /// No signal.
    pub const EMPTY: Self = Self { standard: 0, realtime: 0 };

    /// The set holding only `signal`.
    #[must_use]
    pub const fn of(signal: Signal) -> Self {
        Self::EMPTY.with(signal)
    }

    /// The set holding only the real-time `signal`.
    #[must_use]
    pub const fn of_realtime(signal: RealtimeSignal) -> Self {
        Self::EMPTY.with_realtime(signal)
    }

    /// This set with `signal` added.
    #[must_use]
    pub const fn with(self, signal: Signal) -> Self {
        Self { standard: self.standard | Self::bit(signal), realtime: self.realtime }
    }

    /// This set with the real-time `signal` added.
    #[must_use]
    pub const fn with_realtime(self, signal: RealtimeSignal) -> Self {
        Self { standard: self.standard, realtime: self.realtime | Self::realtime_bit(signal) }
    }

    /// This set with `signal`, of either kind, added.
    #[must_use]
    pub const fn with_any(self, signal: AnySignal) -> Self {
        match signal {
            AnySignal::Standard(signal) => self.with(signal),
            AnySignal::Realtime(signal) => self.with_realtime(signal),
        }
    }

    /// Whether the two sets hold a signal in common.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.standard & other.standard != 0 || self.realtime & other.realtime != 0
    }

    /// Whether `signal` is in the set.
    #[must_use]
    pub const fn contains(self, signal: AnySignal) -> bool {
        match signal {
            AnySignal::Standard(signal) => self.standard & Self::bit(signal) != 0,
            AnySignal::Realtime(signal) => self.realtime & Self::realtime_bit(signal) != 0,
        }
    }

    /// Whether the set holds no signal.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.standard == 0 && self.realtime == 0
    }

    /// This set without the signals of `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self {
            standard: self.standard & !other.standard,
            realtime: self.realtime & !other.realtime,
        }
    }

    /// The signals of either set; `|` in `const` code.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self { standard: self.standard | other.standard, realtime: self.realtime | other.realtime }
    }

    /// Whether every signal of this set is in `other`.
    #[must_use]
    pub const fn is_subset(self, other: Self) -> bool {
        self.difference(other).is_empty()
    }

    /// The signals in the set: the standard ones in [`Signal`] order, then
    /// the real-time ones by offset.
    pub fn iter(self) -> impl Iterator<Item = AnySignal> {
        let standard = Signal::ALL.into_iter().map(AnySignal::Standard);
        let realtime =
            (0..RealtimeSignal::LIMIT).filter_map(RealtimeSignal::new).map(AnySignal::Realtime);
        standard.chain(realtime).filter(move |&signal| self.contains(signal))
    }

    /// `1 << index`, which [`Signal::COUNT`] keeps in range.
    const fn bit(signal: Signal) -> u32 {
        1_u32.wrapping_shl(crate::num::u32_from_u8(signal.discriminant()))
    }

    /// `1 << offset`, which [`RealtimeSignal::LIMIT`] keeps in range.
    const fn realtime_bit(signal: RealtimeSignal) -> u64 {
        1_u64.wrapping_shl(crate::num::u32_from_u8(signal.offset()))
    }
}

impl core::ops::BitOr for SignalSet {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

impl From<Signal> for SignalSet {
    fn from(signal: Signal) -> Self {
        Self::of(signal)
    }
}

impl From<RealtimeSignal> for SignalSet {
    fn from(signal: RealtimeSignal) -> Self {
        Self::of_realtime(signal)
    }
}

/// The value sent with a signal by `sigqueue(3)`, or by a timer or message
/// queue that signals: a C `union sigval`, so the sender chose which half
/// it meant. Zero when the signal carries none (`kill(2)`, `tgkill(2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SignalValue {
    /// `sival_int`.
    pub int: i32,
    /// `sival_ptr`, as an address: the whole union.
    pub ptr: u64,
}

/// The signal [`SyscallOp::SignalWait`] took, from the kernel's record of
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalInfo {
    /// The signal.
    pub signal: AnySignal,
    /// Who sent it and how, where the backend's kernel reports it: `None`
    /// where it does not (the macOS opt-in route, Windows console events,
    /// DragonFly `kill(2)`),
    /// so a missing sender never reads as a `kill(2)` from process zero.
    pub origin: Option<SignalOrigin>,
}

/// How a signal was sent, from the kernel's `siginfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalOrigin {
    /// How it was sent: `si_code`, such as `SI_USER` (0) for `kill(2)`,
    /// `SI_QUEUE` (-1 on Linux) for `sigqueue(3)`, `SI_TKILL` (-6, Linux)
    /// for `tgkill(2)`, `SI_KERNEL` (0x80, Linux), or a signal-specific code
    /// (`CLD_EXITED` for [`Signal::Child`]). The numbers are the operating
    /// system's own.
    pub code: i32,
    /// The sending process, where `code` says a process sent it; zero
    /// otherwise.
    pub sender_pid: u32,
    /// The sending process's real user, as for `sender_pid`.
    pub sender_uid: u32,
    /// The value sent with it, where `code` says one was.
    pub value: SignalValue,
}

/// What [`SyscallOp::OpenAt`] opens a file for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileAccess {
    /// Reading only.
    Read,
    /// Writing only.
    Write,
    /// Reading and writing.
    ReadWrite,
}

/// What [`SyscallOp::OpenAt`] does depending on whether the file exists
/// (the names follow Win32's creation dispositions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Disposition {
    /// Open it; fail with [`ErrorKind::NotFound`] if it does not exist.
    OpenExisting,
    /// Open it, creating it if it does not exist.
    OpenOrCreate,
    /// Create it; fail with [`ErrorKind::AlreadyExists`] if it exists.
    CreateNew,
    /// Open it and empty it; fail if it does not exist. Needs write
    /// access.
    TruncateExisting,
    /// Create it, or empty it if it exists. Needs write access.
    CreateOrTruncate,
}

impl Disposition {
    /// Whether opening may create or empty a file.
    #[must_use]
    pub const fn modifies(self) -> bool {
        !matches!(self, Self::OpenExisting)
    }

    /// Whether opening empties an existing file.
    #[must_use]
    pub const fn truncates(self) -> bool {
        matches!(self, Self::TruncateExisting | Self::CreateOrTruncate)
    }
}

/// What [`SyscallOp::Fallocate`] does to its range (`fallocate(2)`'s
/// modes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Allocation {
    /// Allocate storage for the range, growing the file if the range ends
    /// past it. Bytes not written before read as zero.
    Reserve,
    /// Allocate storage for the range without changing the file's size
    /// (`FALLOC_FL_KEEP_SIZE`).
    ReserveKeepSize,
    /// Free the range's storage; it reads as zero afterwards, and the size
    /// is unchanged (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`).
    PunchHole,
    /// Make the range read as zero, allocated, growing the file if the
    /// range ends past it (`FALLOC_FL_ZERO_RANGE`).
    ZeroRange,
}

/// Whether [`SyscallOp::Statx`] describes a symbolic link at the end of
/// its path, or what the link points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Symlinks {
    /// Describe the file the link points to.
    Follow,
    /// Describe the link itself (`AT_SYMLINK_NOFOLLOW`).
    DoNotFollow,
}

/// What kind of file [`Metadata`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A named pipe.
    Fifo,
    /// A Unix-domain socket.
    Socket,
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// A type this crate does not know.
    Other,
}

/// A point in time as seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Seconds; negative before 1970.
    pub seconds: i64,
    /// Nanoseconds within the second, below 1 000 000 000.
    pub nanoseconds: u32,
}

/// What [`SyscallOp::Statx`] found out about a file. A field is `None`
/// when the file system did not report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Metadata {
    /// Regular file, directory, link and so on.
    pub kind: Option<FileKind>,
    /// The permission bits, including set-user-ID, set-group-ID and sticky
    /// (`mode & 0o7777`).
    pub permissions: Option<u16>,
    /// Size in bytes.
    pub size: Option<u64>,
    /// Number of hard links.
    pub links: Option<u32>,
    /// Inode number.
    pub inode: Option<u64>,
    /// Last modification.
    pub modified: Option<Timestamp>,
}

/// What [`SyscallOp::UnlinkAt`] removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnlinkKind {
    /// Anything but a directory (`unlink`).
    File,
    /// An empty directory (`rmdir`).
    Directory,
}

/// Access-pattern hint for [`SyscallOp::FileAdvise`] (`posix_fadvise(2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileAdvice {
    /// No special access pattern (`POSIX_FADV_NORMAL`).
    Normal,
    /// Random access order (`POSIX_FADV_RANDOM`).
    Random,
    /// Sequential access from lower to higher offsets (`POSIX_FADV_SEQUENTIAL`).
    Sequential,
    /// Expect the range to be accessed soon (`POSIX_FADV_WILLNEED`).
    WillNeed,
    /// Expect the range not to be accessed soon (`POSIX_FADV_DONTNEED`).
    DontNeed,
    /// Expect the range to be accessed only once (`POSIX_FADV_NOREUSE`).
    NoReuse,
}

bitflags::bitflags! {
    /// Writeback control flags for [`SyscallOp::SyncFileRange`]
    /// (`sync_file_range(2)`). This controls page-cache writeback only and
    /// does not provide the durability guarantees of [`SyscallOp::FsSync`].
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SyncRangeFlags: u32 {
        /// Wait for in-flight writeback on the range before starting new writes.
        const WAIT_BEFORE = 1;
        /// Initiate asynchronous writeback of dirty pages in the range.
        const WRITE = 2;
        /// Wait for writeback of pages in the range after initiating writes.
        const WAIT_AFTER = 4;
    }
}

/// Creation policy for [`SyscallOp::SetXattr`] and [`SyscallOp::FSetXattr`].
/// FreeBSD takes only [`ReplaceOrCreate`](Self::ReplaceOrCreate); the others
/// are rejected there with [`ErrorKind::Unsupported`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XattrFlags {
    /// Create the attribute if absent, or replace it if present.
    #[default]
    ReplaceOrCreate,
    /// Create only; fail with [`ErrorKind::AlreadyExists`] if present (`XATTR_CREATE`).
    Create,
    /// Replace only; fail if the attribute does not exist (`XATTR_REPLACE`).
    Replace,
}

/// What an operation acts on.
///
/// `'e` is the engine's brand, carried by registered ids; `'fd` the borrow
/// of a descriptor the caller keeps.
#[derive(Debug, Clone, Copy)]
pub enum TargetDescriptor<'e, 'fd> {
    /// A descriptor the caller keeps open. Backends that run the operation
    /// after `submit` returns take their own duplicate of it, so it may be
    /// closed once `submit` has returned.
    Borrowed(BorrowedDescriptor<'fd>),
    /// A descriptor the engine owns. Required for completion ports on
    /// Windows, which associate the handle with the engine's port.
    Registered(ResourceId<'e>),
}

impl<'fd> From<BorrowedDescriptor<'fd>> for TargetDescriptor<'_, 'fd> {
    fn from(descriptor: BorrowedDescriptor<'fd>) -> Self {
        Self::Borrowed(descriptor)
    }
}

impl<'e> From<ResourceId<'e>> for TargetDescriptor<'e, '_> {
    fn from(id: ResourceId<'e>) -> Self {
        Self::Registered(id)
    }
}

impl<'e, K: Kind> From<Registered<'e, K>> for TargetDescriptor<'e, '_> {
    fn from(registered: Registered<'e, K>) -> Self {
        Self::Registered(registered.id())
    }
}

impl<'e> From<Resource<'e>> for TargetDescriptor<'e, '_> {
    fn from(resource: Resource<'e>) -> Self {
        Self::Registered(resource.id())
    }
}

/// The directory a path operation starts from: borrowed, or registered as
/// a [`Directory`].
#[derive(Debug, Clone, Copy)]
pub enum DirectoryDescriptor<'e, 'fd> {
    /// A directory descriptor the caller keeps open, as for
    /// [`TargetDescriptor::Borrowed`].
    Borrowed(BorrowedDescriptor<'fd>),
    /// A directory the engine owns.
    Registered(Registered<'e, Directory>),
}

impl<'e, 'fd> DirectoryDescriptor<'e, 'fd> {
    /// The same descriptor as an operation target.
    #[must_use]
    pub const fn as_target(self) -> TargetDescriptor<'e, 'fd> {
        match self {
            Self::Borrowed(descriptor) => TargetDescriptor::Borrowed(descriptor),
            Self::Registered(registered) => TargetDescriptor::Registered(registered.id()),
        }
    }
}

impl<'fd> From<BorrowedDescriptor<'fd>> for DirectoryDescriptor<'_, 'fd> {
    fn from(descriptor: BorrowedDescriptor<'fd>) -> Self {
        Self::Borrowed(descriptor)
    }
}

impl<'e> From<Registered<'e, Directory>> for DirectoryDescriptor<'e, '_> {
    fn from(registered: Registered<'e, Directory>) -> Self {
        Self::Registered(registered)
    }
}

#[cfg(windows)]
impl<'fd> From<std::os::windows::io::BorrowedSocket<'fd>> for TargetDescriptor<'_, 'fd> {
    fn from(socket: std::os::windows::io::BorrowedSocket<'fd>) -> Self {
        Self::Borrowed(crate::sys::os::socket_as_handle(socket))
    }
}

/// An explicit byte offset representable by each native file API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileOffset(u64);

impl FileOffset {
    /// Check that `bytes` fits in a signed 64-bit file offset.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] above `i64::MAX`.
    pub const fn new(bytes: u64) -> Result<Self, Error> {
        if bytes > i64::MAX.cast_unsigned() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Self(bytes))
    }

    /// The checked byte offset.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Where a typed read or write starts.
///
/// A sequential target has no explicit file offset.
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/op/io_position.md")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoPosition<'e> {
    /// At a seekable file's explicit offset, without moving its cursor.
    At {
        /// Registered seekable file.
        file: Registered<'e, Seekable>,
        /// Checked byte offset.
        offset: FileOffset,
    },
    /// At a seekable file's current cursor, which advances with the transfer.
    Current(Registered<'e, Seekable>),
    /// At a stream's current sequential position.
    Sequential(Registered<'e, Sequential>),
}

impl<'e> IoPosition<'e> {
    const fn parts(self) -> (TargetDescriptor<'e, 'static>, Option<u64>) {
        match self {
            Self::At { file, offset } => {
                (TargetDescriptor::Registered(file.id()), Some(offset.get()))
            }
            Self::Current(file) => (TargetDescriptor::Registered(file.id()), None),
            Self::Sequential(stream) => (TargetDescriptor::Registered(stream.id()), None),
        }
    }
}

/// One end of a [`SyscallOp::Transfer`]: what the bytes come from or go
/// to. A descriptor end is registered, and its kind picks the route;
/// only a [`Seekable`] has an offset.
///
/// A stream is not a file, so it has no offset to name:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/op/endpoint.md")]
#[derive(Debug)]
pub enum Endpoint<'e, S: KernelSource> {
    /// A buffer: as a source its first `len()` bytes, as a destination up
    /// to its capacity. A read-only buffer is rejected as a destination
    /// with [`ErrorKind::InvalidInput`].
    Buffer(IoBuf<S, Unsubmitted>),
    /// A regular file or block device, at `offset`, which must not exceed
    /// `i64::MAX`. The file's own position is neither used nor moved.
    Seekable {
        /// The file.
        file: Registered<'e, Seekable>,
        /// Where to read or write in it.
        offset: u64,
    },
    /// A stream socket, pipe or character device, at its current
    /// position.
    Sequential(Registered<'e, Sequential>),
}

impl<'e, S: KernelSource> Endpoint<'e, S> {
    /// Name an explicit position in a registered seekable file.
    #[must_use]
    pub const fn at(file: Registered<'e, Seekable>, offset: FileOffset) -> Self {
        Self::Seekable { file, offset: offset.get() }
    }

    fn mapped<'b>(
        &self,
        map: &impl Fn(ResourceId<'e>) -> Option<ResourceId<'b>>,
    ) -> Result<Option<Endpoint<'b, S>>, Branded> {
        match *self {
            Self::Buffer(_) => Ok(None),
            Self::Seekable { file, offset } => map(file.id())
                .map(|id| Some(Endpoint::Seekable { file: Registered::new(id), offset }))
                .ok_or(Branded),
            Self::Sequential(stream) => map(stream.id())
                .map(|id| Some(Endpoint::Sequential(Registered::new(id))))
                .ok_or(Branded),
        }
    }

    fn rebuild(self, mapped: Option<Endpoint<'_, S>>) -> Endpoint<'_, S> {
        match (self, mapped) {
            (Self::Buffer(buf), None) => Endpoint::Buffer(buf),
            (Self::Seekable { .. } | Self::Sequential(_), Some(end)) => end,
            (Self::Buffer(_), Some(_)) | (Self::Seekable { .. } | Self::Sequential(_), None) => {
                invalid_endpoint_map()
            }
        }
    }

    /// The registered descriptor this end names, if any.
    const fn registration(&self) -> Option<ResourceId<'e>> {
        match self {
            Self::Buffer(_) => None,
            Self::Seekable { file, .. } => Some(file.id()),
            Self::Sequential(stream) => Some(stream.id()),
        }
    }
}

#[cold]
#[expect(clippy::panic, reason = "endpoint mapping was validated before either end was moved")]
fn invalid_endpoint_map() -> ! {
    panic!("registered endpoint missing its validated mapping")
}

/// An operation, with everything the kernel needs to run it.
///
/// Buffers are passed by value in the [`Unsubmitted`] state and come back in
/// the matching [`Done`] variant.
#[derive(Debug)]
pub enum SyscallOp<'e, 'fd, S: KernelSource> {
    /// Read up to `buf.capacity()` bytes. A buffer mapped read-only
    /// ([`KernelSource::protection`]) or a registered descriptor opened in
    /// direct mode ([`CacheMode::Direct`](crate::options::CacheMode::Direct))
    /// is rejected at submit with [`ErrorKind::InvalidInput`].
    Read {
        /// Where to read from.
        target: TargetDescriptor<'e, 'fd>,
        /// Where the bytes go.
        buf: IoBuf<S, Unsubmitted>,
        /// File offset up to `i64::MAX`, or `None` for the current position (required for
        /// pipes and sockets). A backend that cannot honour `None` for a
        /// seekable file (Windows completion ports keep no file position)
        /// rejects the operation rather than pick an offset.
        offset: Option<u64>,
    },
    /// Write the first `buf.len()` bytes. A write that crosses the
    /// file-size limit (`RLIMIT_FSIZE`) completes short at the limit
    /// (FreeBSD ZFS, NetBSD FFS and DragonFly HAMMER2 may fail it whole, like
    /// a write past it); one
    /// starting at or past it fails with [`ErrorKind::LimitReached`] and
    /// [`FailureEffect::NoEffect`], or on Unix may end the process with
    /// `SIGXFSZ` unless
    /// [`ProcessControlBlock::ignore_file_size_signal`](crate::process::ProcessControlBlock::ignore_file_size_signal)
    /// was called. A registered descriptor opened in direct mode
    /// ([`CacheMode::Direct`](crate::options::CacheMode::Direct)) is rejected
    /// at submit with [`ErrorKind::InvalidInput`].
    Write {
        /// Where to write to.
        target: TargetDescriptor<'e, 'fd>,
        /// The bytes to write.
        buf: IoBuf<S, Unsubmitted>,
        /// File offset up to `i64::MAX`, or `None` for the current position.
        offset: Option<u64>,
    },
    /// Direct (unbuffered) read of up to `buf.capacity()` bytes from a
    /// descriptor opened in direct mode ([`OpenSetup::direct`]), bypassing
    /// the kernel page cache.
    ///
    /// Submitted only after validating at submit time that `target` is in
    /// direct mode, `buf` is writable, and `(buf.as_ptr(), buf.capacity(),
    /// offset)` satisfies the target's
    /// [`DirectAlign`](crate::direct::DirectAlign). Fails validation before
    /// submission with [`ErrorKind::InvalidInput`] and returns the operation
    /// intact in [`Rejected`](crate::engine::Rejected).
    ReadDirect {
        /// A seekable descriptor opened in direct mode.
        target: TargetDescriptor<'e, 'fd>,
        /// Destination buffer whose address and capacity must satisfy
        /// `DirectAlign::mem_align`, `DirectAlign::len_align`, and optional
        /// `DirectAlign::max_io_bytes`.
        buf: IoBuf<S, Unsubmitted>,
        /// File offset in bytes matching `DirectAlign::offset_align`.
        offset: u64,
    },
    /// Direct (unbuffered) write of the first `buf.len()` bytes to a
    /// descriptor opened in direct mode ([`OpenSetup::direct`]), bypassing
    /// the kernel page cache.
    ///
    /// Submitted only after validating at submit time that `target` is in
    /// direct mode and `(buf.as_ptr(), buf.len(), offset)` satisfies the
    /// target's [`DirectAlign`](crate::direct::DirectAlign). Fails validation
    /// before submission with [`ErrorKind::InvalidInput`] and returns the
    /// operation intact in [`Rejected`](crate::engine::Rejected).
    WriteDirect {
        /// A seekable descriptor opened in direct mode.
        target: TargetDescriptor<'e, 'fd>,
        /// Source buffer whose address and `len()` must satisfy
        /// `DirectAlign::mem_align`, `DirectAlign::len_align`, and optional
        /// `DirectAlign::max_io_bytes`.
        buf: IoBuf<S, Unsubmitted>,
        /// File offset in bytes matching `DirectAlign::offset_align`.
        offset: u64,
    },
    /// Read sequentially into up to [`MAX_IOV`] buffers, filling each up to its
    /// `capacity()` in turn.
    ///
    /// Empty `bufs`, any zero-capacity segment, total byte capacity past
    /// `u32::MAX`, or any read-only buffer ([`KernelSource::protection`]) is
    /// rejected at submit with [`ErrorKind::InvalidInput`].
    Readv {
        /// Where to read from.
        target: TargetDescriptor<'e, 'fd>,
        /// Where the bytes go, filled from first to last.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// File offset up to `i64::MAX`, or `None` for the current position (required for
        /// pipes and sockets).
        offset: Option<u64>,
    },
    /// Write sequentially from up to [`MAX_IOV`] buffers, draining `buf.len()`
    /// bytes from each in turn.
    ///
    /// Empty `bufs`, any zero-length segment, or total byte count past
    /// `u32::MAX` is rejected at submit with [`ErrorKind::InvalidInput`].
    Writev {
        /// Where to write to.
        target: TargetDescriptor<'e, 'fd>,
        /// The buffers to write, drained from first to last.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// File offset up to `i64::MAX`, or `None` for the current position.
        offset: Option<u64>,
    },
    /// Vectored direct (unbuffered) read sequentially into up to [`MAX_IOV`]
    /// buffers, filling each up to its `capacity()` in turn.
    ///
    /// Every segment, total length (plus optional `max_io_bytes`), and `offset`
    /// must satisfy the target's [`DirectAlign`](crate::direct::DirectAlign),
    /// `bufs` must be non-empty with writable segments, and `target` must be
    /// opened in direct mode. Validation failures reject cleanly with
    /// [`ErrorKind::InvalidInput`] and return all buffers intact.
    ReadvDirect {
        /// A seekable descriptor opened in direct mode.
        target: TargetDescriptor<'e, 'fd>,
        /// Destination buffers, filled from first to last.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// File offset in bytes matching `DirectAlign::offset_align`.
        offset: u64,
    },
    /// Vectored direct (unbuffered) write sequentially from up to [`MAX_IOV`]
    /// buffers, draining `buf.len()` bytes from each in turn.
    ///
    /// Every segment, total length (plus optional `max_io_bytes`), and `offset`
    /// must satisfy the target's [`DirectAlign`](crate::direct::DirectAlign),
    /// `bufs` must be non-empty, and `target` must be opened in direct mode.
    /// Validation failures reject cleanly with [`ErrorKind::InvalidInput`] and
    /// return all buffers intact.
    WritevDirect {
        /// A seekable descriptor opened in direct mode.
        target: TargetDescriptor<'e, 'fd>,
        /// Source buffers, drained from first to last.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// File offset in bytes matching `DirectAlign::offset_align`.
        offset: u64,
    },
    /// Receive up to `buf.capacity()` bytes from a socket. A stream whose
    /// peer has shut down completes with zero bytes. A read-only buffer is
    /// rejected as for [`Read`](Self::Read).
    Recv {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// Where the bytes go.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Receive one IPv4 or IPv6 UDP datagram, or one coalesced batch when
    /// UDP receive coalescing is enabled, into the buffers in order.
    /// [`ReceivedMessage::datagrams`](crate::net::ReceivedMessage::datagrams)
    /// splits a batch back into its datagrams.
    /// A successful result counts the bytes copied, including zero for
    /// an empty datagram, and reports payload and control truncation separately.
    ///
    /// A missing, empty or read-only segment or a total larger than
    /// `u32::MAX` is rejected with [`ErrorKind::InvalidInput`]. Other socket
    /// types, including Unix-domain datagrams, are rejected before receipt.
    RecvMsg {
        /// The UDP socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The writable payload segments.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// Which control data to receive.
        control: crate::net::ReceiveControl,
    },
    /// Send the first `buf.len()` bytes on a socket. Sending to a peer that
    /// has gone away fails with [`ErrorKind::BrokenPipe`](crate::error::ErrorKind)
    /// and never raises `SIGPIPE` (`MSG_NOSIGNAL`); where the system cannot
    /// promise that (macOS), the operation is not supported.
    Send {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The bytes to send.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Send one IPv4 or IPv6 UDP datagram. The buffers are read in order
    /// and returned at completion. An empty list sends an empty datagram.
    ///
    /// A zero-length segment or a total larger than `u32::MAX` is
    /// rejected with [`ErrorKind::InvalidInput`]. Unsupported socket
    /// types and address-family mismatches are rejected before sending.
    SendMsg {
        /// The UDP socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The payload segments.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// The destination, or `None` to use the socket's connected peer.
        destination: Option<core::net::SocketAddr>,
        /// Optional source address and interface control.
        packet_info: Option<crate::net::SendPacketInfo>,
        /// Whether the kernel splits the payload into datagrams.
        segmentation: crate::net::SendSegmentation,
        /// Requested transmit time on the clock chosen by
        /// `options::linux::LinuxSocketSetup::txtime`,
        /// as time since that clock's epoch: an `SCM_TXTIME` record. Linux only;
        /// other targets refuse it with [`ErrorKind::Unsupported`]. A socket
        /// without `SO_TXTIME` fails with [`ErrorKind::InvalidInput`], sending nothing.
        transmit_time: Option<Duration>,
    },
    #[cfg(any(unix, windows))]
    /// Send a marker and copies of the handles over a connected Unix socket.
    /// Windows requires a registered stream. Socket sources need
    /// `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK`.
    /// Returns the originals unchanged, or closes them after a completed
    /// send under [`HandleTransfer::MoveOnSuccess`].
    SendHandles {
        /// Connected transport socket.
        target: TargetDescriptor<'e, 'fd>,
        /// One byte that carries the ancillary message.
        marker: u8,
        /// Whether a completed send closes the originals.
        transfer: HandleTransfer,
        #[cfg(unix)]
        /// One to `MAX_HANDLES` open descriptors.
        handles: HandleList,
        #[cfg(windows)]
        /// Reusable storage for one to `MAX_HANDLES` source handles; build
        /// it with [`boxed_handles`].
        handles: Box<HandleList>,
        #[cfg(windows)]
        /// The peer process, held open with duplication and query rights.
        process: BorrowedDescriptor<'fd>,
    },
    #[cfg(any(unix, windows))]
    /// Receive a marker and the transferred handles. Unix uses
    /// `SCM_RIGHTS`; Windows requires an explicit ownership vouch.
    /// The completion replaces the buffer's previous receipt, if any.
    RecvHandles {
        #[cfg(unix)]
        /// Connected Unix stream or datagram transport.
        target: TargetDescriptor<'e, 'fd>,
        #[cfg(unix)]
        /// Reusable storage for the received descriptors.
        buf: crate::net::HandleBuf,
        #[cfg(windows)]
        /// Reusable storage with the caller's ownership vouch.
        receive: crate::net::WinHandleReceive<'e, 'fd>,
    },
    /// [`Send`](Self::Send), with the kernel reading `buf` in place
    /// instead of copying it (`IORING_OP_SEND_ZC`). The buffer is held
    /// until the kernel reports it has let go of the pages, which may be
    /// after the bytes were sent; only then does the operation complete.
    /// A socket that cannot send zero-copy (a Unix-domain one) fails with
    /// [`ErrorKind::Unsupported`]. The pages are charged to the
    /// locked-memory limit (`RLIMIT_MEMLOCK`, unless the process has
    /// `CAP_IPC_LOCK`) before anything is sent; past it the send fails
    /// with [`ErrorKind::LimitReached`] and
    /// [`FailureEffect::NoEffect`]. Linux io_uring is the native route.
    /// [`Quirks::COPY_ZERO_COPY_SEND`](crate::quirks::Quirks::COPY_ZERO_COPY_SEND)
    /// permits an ordinary send when a native route is unavailable.
    SendZeroCopy {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The bytes to send.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Like [`SendMsg`](Self::SendMsg), using Linux's `IORING_OP_SENDMSG_ZC`.
    /// The engine holds the source buffers through the kernel's release
    /// notification. As with [`SendZeroCopy`](Self::SendZeroCopy), the
    /// kernel can copy internally if the transport cannot use the pages.
    ///
    /// A backend without this opcode or a timed ring wait refuses the
    /// request with [`ErrorKind::Unsupported`] and returns it intact unless
    /// [`Quirks::COPY_ZERO_COPY_SEND`](crate::quirks::Quirks::COPY_ZERO_COPY_SEND)
    /// permits the ordinary message route.
    /// Locked-memory accounting depends on the Linux version. A kernel
    /// `ENOMEM` is reported as [`ErrorKind::OutOfMemory`].
    SendMsgZeroCopy {
        /// The UDP socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The payload segments.
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
        /// The destination, or `None` for the connected peer.
        destination: Option<core::net::SocketAddr>,
        /// Optional source address and interface control.
        packet_info: Option<crate::net::SendPacketInfo>,
        /// Whether the kernel splits the payload into datagrams.
        segmentation: crate::net::SendSegmentation,
        /// Requested transmit time on the clock chosen by
        /// `options::linux::LinuxSocketSetup::txtime`,
        /// as time since that clock's epoch: an `SCM_TXTIME` record. Linux only;
        /// other targets refuse it with [`ErrorKind::Unsupported`]. A socket
        /// without `SO_TXTIME` fails with [`ErrorKind::InvalidInput`], sending nothing.
        transmit_time: Option<Duration>,
    },
    /// Receive on a socket without copying out of kernel buffers using the
    /// requested [`RecvZeroCopyMode`](crate::net::RecvZeroCopyMode).
    ///
    /// Zero-copy receive is strictly mechanism-specific: Charon never silently
    /// degrades it to a copying [`Recv`](Self::Recv). When the active backend
    /// has no implemented kernel primitive for the requested mode (all modes
    /// until `IORING_OP_RECV_ZC` / `IORING_REGISTER_ZCRX_IFQ` or `WinRio` is
    /// built), submission fails with [`ErrorKind::Unsupported`] and returns
    /// the operation and buffer intact.
    RecvZeroCopy {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// Destination buffer, returned intact on refusal or completion.
        buf: IoBuf<S, Unsubmitted>,
        /// Requested kernel zero-copy receive mechanism.
        mode: crate::net::RecvZeroCopyMode,
    },
    /// Create a socket with the domain's default protocol. The socket is
    /// non-blocking and closed on `exec`, so every backend can connect and
    /// accept on it without blocking the engine's thread. It comes back in
    /// [`Done::Socket`]. Windows creates IPv4 and IPv6 stream (TCP)
    /// sockets, overlapped and not inherited by child processes, and
    /// rejects any other with [`ErrorKind::Unsupported`], intact.
    ///
    /// With a `setup`, the socket is created and set up during `submit`
    /// (`socket(2)` and `setsockopt(2)` never wait), before anything else
    /// can see it. A setup that fails (an option with no
    /// route on this system, [`ErrorKind::Unsupported`]; a value the
    /// system refuses, [`ErrorKind::InvalidInput`]; a privilege the
    /// process lacks, [`ErrorKind::PermissionDenied`]) closes the socket
    /// and rejects the operation, intact: nothing is left of it. Linux
    /// eBPF steering that names a socket array or a load map is refused
    /// with [`ErrorKind::Unsupported`] until `Listen` inserts the
    /// listener into it.
    Socket {
        /// The address family.
        domain: SocketDomain,
        /// Stream or datagram.
        kind: SocketType,
        /// Options to set before the socket is reported, borrowed for the
        /// submission only.
        setup: Option<&'fd SocketSetup<'fd>>,
    },
    /// Accept one connection on a listening socket. The new socket is
    /// non-blocking and closed on `exec`, and comes back in
    /// [`Done::Accept`]; the peer's address is not returned (ask the socket
    /// for it). Readiness backends (epoll, kqueue, event ports) accept only on a
    /// non-blocking listener, since the connection a readiness event
    /// announced may be gone by the time `accept` runs: a blocking one is
    /// rejected with [`ErrorKind::InvalidInput`](crate::error::ErrorKind).
    /// io_uring takes either. On Windows the completion port accepts on a
    /// registered IPv4 or IPv6 listener (`AcceptEx`), into a socket it
    /// creates; any other target is rejected with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind), intact.
    Accept {
        /// The listening socket.
        target: TargetDescriptor<'e, 'fd>,
        /// Optional options applied to each accepted socket before completion,
        /// copied into the engine at submission.
        setup: Option<&'fd AcceptSetup>,
    },
    /// Connect a socket to `address`. Readiness backends require a
    /// non-blocking socket, as for [`Accept`](Self::Accept). A cancelled
    /// connect may still have connected, or still be connecting, and a
    /// failed one leaves the socket in an unspecified state (POSIX): both
    /// effects are `Uncertain`. On Linux a Unix-domain stream connect to a
    /// listener whose backlog is full fails at once with
    /// [`ErrorKind::WouldBlock`](crate::error::ErrorKind) ("Full
    /// Unix-domain backlog" in `docs/quirks.md`). A connect to a
    /// Unix-domain path is refused with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind) and returned
    /// intact unless [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`](crate::quirks::Quirks::UNIX_PATH_CONNECT_MAY_BLOCK)
    /// (Q12) lets the primary look the path up during `submit`; an
    /// abstract name needs no flag. On Windows the completion port
    /// connects a registered IPv4 or IPv6 stream socket to an IP address
    /// (`ConnectEx`), first binding one never bound to its family's
    /// wildcard address, as `connect` does ("Windows completion-port
    /// sockets" in `docs/quirks.md`).
    Connect {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// Where to connect to. Copied into the engine at submission.
        address: SocketAddress<'fd>,
    },
    /// Connect as in [`Self::Connect`] and apply setup before reporting success.
    ///
    /// On Linux, Windows, FreeBSD, DragonFly and Apple systems, nonempty setup
    /// requires a registered TCP stream socket and supports `TCP_NODELAY` and
    /// keepalive. Other options are rejected before connect.
    /// If applying setup fails, the socket is connected and some options may
    /// have changed. The outcome is [`FailureEffect::Uncertain`].
    /// Nonempty setup cannot run in a directly submitted kernel chain.
    /// Elsewhere nonempty setup is rejected with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind), intact.
    ConnectWithSetup {
        /// The socket, registered when setup is nonempty.
        target: TargetDescriptor<'e, 'fd>,
        /// Where to connect to.
        address: SocketAddress<'fd>,
        /// Options to apply after connect. Copied into the engine at submission.
        setup: &'fd ConnectSetup,
    },
    /// Give a socket its local address (`bind(2)`). Runs during `submit`,
    /// or on io_uring (Linux 6.11) where `Inline` is off,
    /// on an IP, Unix-domain (abstract name) or VM socket unless the
    /// address is a Unix-domain path (whose socket file the blocking pool
    /// creates) or a Linux `NetlinkAddress` (bound on the blocking pool under
    /// P6); any other socket has no route yet and is rejected with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind). An address
    /// another socket holds fails with
    /// [`ErrorKind::AddressInUse`](crate::error::ErrorKind), one no local
    /// interface has with
    /// [`ErrorKind::AddressNotAvailable`](crate::error::ErrorKind); a
    /// failed bind leaves the socket as it was. Windows binds IPv4 and
    /// IPv6 stream sockets to an IP address only.
    Bind {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// The local address; port 0 lets the system pick one. Copied into
        /// the engine at submission.
        address: SocketAddress<'fd>,
    },
    /// Make a stream socket accept connections (`listen(2)`), queueing up
    /// to `backlog` of them; the system lowers a larger backlog to its own
    /// limit (`net.core.somaxconn` on Linux). Runs during `submit`, or on
    /// io_uring (Linux 6.11) where `Inline` is off, on an
    /// IP or Unix-domain socket. A listening socket can then
    /// be registered as a
    /// [`Listener`](crate::resource::Listener). A registered socket is
    /// rejected with [`ErrorKind::Unsupported`](crate::error::ErrorKind):
    /// it would listen under the kind it was registered as. Windows
    /// listens on IPv4 and IPv6 stream sockets only.
    Listen {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// How many connections may wait to be accepted.
        backlog: u32,
    },
    /// Change one typed option on a registered IPv4 or IPv6 TCP stream. The Linux
    /// options `Vsock`, `Netlink`, `Tipc`, `Packet`, `CanRaw`, `IsoTp`, `J1939`, `Wpan` and
    /// `Bluetooth`, the Windows option `HyperV` and the FreeBSD option `L2cap` take a
    /// registered socket of that family. The Windows option `Bluetooth` takes a borrowed one.
    /// Any other socket is rejected with `InvalidInput` before a change.
    /// Runs inline on Linux, Windows, FreeBSD, DragonFly, NetBSD, OpenBSD and
    /// Apple systems. It does not wait for unrelated in-flight operations. Use
    /// graph dependencies to order it.
    SetOption {
        /// The registered socket. Borrowed targets are rejected.
        target: TargetDescriptor<'e, 'fd>,
        /// The option to change.
        option: SocketOption,
    },
    /// Encrypt `src` with `key`, `nonce` and `aad`, writing `ciphertext || tag`
    /// (`src.len() + 16` bytes) into `dst`.
    ///
    /// Runs `Inline` up to the crypto threshold, on `CpuBound` (`rayon`
    /// feature) above it, or on `BlockingPool`. Returns both buffers in
    /// [`Done::Aead`].
    #[cfg(feature = "crypto")]
    AeadSeal {
        /// Owned symmetric AEAD key shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        /// Unique nonce (`12` bytes for AES-GCM/GCM-SIV/ChaCha20-Poly1305; `24`
        /// bytes for `XChaCha20Poly1305`).
        nonce: crate::crypto::AeadNonce,
        /// Associated authenticated data.
        aad: crate::crypto::AeadAad,
        /// Plaintext source buffer (must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Ciphertext+tag destination buffer (must allow CPU writes and hold
        /// `src.len() + AEAD_TAG_LEN`).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Authenticate and decrypt `src` (`ciphertext || 16-byte tag`) with `key`,
    /// `nonce` and `aad` into `dst`.
    ///
    /// On authentication failure the touched prefix of `dst` is wiped with
    /// `zeroize` and the operation completes with
    /// [`ErrorKind::InvalidData`] and
    /// [`FailureEffect::NoEffect`].
    #[cfg(feature = "crypto")]
    AeadOpen {
        /// Owned symmetric AEAD key shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        /// Nonce used to seal the ciphertext (`12` or `24` bytes matching `key`).
        nonce: crate::crypto::AeadNonce,
        /// Associated authenticated data.
        aad: crate::crypto::AeadAad,
        /// Ciphertext+tag source buffer (must allow CPU reads and hold at least
        /// `AEAD_TAG_LEN` bytes).
        src: IoBuf<S, Unsubmitted>,
        /// Plaintext destination buffer (must allow CPU writes and hold
        /// `src.len() - AEAD_TAG_LEN` bytes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Compute a cryptographic digest over `buf`, returning the buffer and
    /// [`Digest`](crate::crypto::Digest) in [`Done::Hash`].
    #[cfg(feature = "crypto")]
    Hash {
        /// Hash or bounded XOF variant (`1..=64` bytes for `Digest`).
        algorithm: crate::crypto::HashAlgorithm,
        /// Input buffer (must allow CPU reads).
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Compress `src` into `dst` according to `config`, returning both buffers
    /// in [`Done::Transform`] (`compression` feature).
    #[cfg(feature = "compression")]
    Compress {
        /// Compression algorithm and validated level.
        config: crate::compression::CompressionConfig,
        /// Uncompressed input buffer (must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Destination buffer (must allow CPU writes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Decompress `src` into `dst` with decompression-bomb limits enabled
    /// (`compression` feature), returning both buffers in [`Done::Transform`].
    #[cfg(feature = "compression")]
    Decompress {
        /// Decompression format and safety limits.
        config: crate::compression::DecompressionConfig,
        /// Compressed input buffer (must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Destination buffer (must allow CPU writes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Compute a non-cryptographic checksum over `buf`, returning the buffer
    /// and [`Checksum`](crate::checksum::Checksum) in [`Done::Checksum`]
    /// (`checksum` feature).
    #[cfg(feature = "checksum")]
    Checksum {
        /// Non-cryptographic checksum variant.
        algorithm: crate::checksum::ChecksumAlgorithm,
        /// Input buffer (must allow CPU reads).
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Compute a cryptographic MAC tag over `buf` into `dst`, returning both
    /// buffers in [`Done::CryptoPair`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    Mac {
        /// Owned MAC key shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::MacKey>,
        /// Input message buffer (must allow CPU reads).
        buf: IoBuf<S, Unsubmitted>,
        /// Tag destination buffer (must allow CPU writes and hold
        /// `key.algorithm().tag_len()` bytes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Derive `params.output_len()` key bytes into `dst`, returning the buffer
    /// in [`Done::Kdf`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    Kdf {
        /// Owned input keying material shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::KdfKey>,
        /// Salt, info/context, and requested output byte length.
        params: crate::crypto::KdfParams,
        /// Output buffer (must allow CPU writes and hold `params.output_len()`).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Sign `src` with `key` into `dst`, offloaded above `Inline` and returning
    /// both buffers in [`Done::CryptoPair`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    Sign {
        /// Owned signing key shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::SigningKey>,
        /// Input message buffer (must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Signature destination buffer (must allow CPU writes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Verify `signature` over `message` using `key`, offloaded above `Inline`
    /// and returning both buffers in [`Done::Verify`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    Verify {
        /// Public verifying key shared via `Arc`.
        key: alloc::sync::Arc<crate::crypto::VerifyingKey>,
        /// Signed message buffer (must allow CPU reads).
        message: IoBuf<S, Unsubmitted>,
        /// Signature buffer (must allow CPU reads).
        signature: IoBuf<S, Unsubmitted>,
    },
    /// Perform Diffie-Hellman key agreement or ML-KEM-768 decapsulation into
    /// `dst`, offloaded above `Inline` and returning both buffers in
    /// [`Done::CryptoPair`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    KeyExchange {
        /// Owned local secret / decapsulation key shared via `Arc`.
        secret: alloc::sync::Arc<crate::crypto::KeyExchangeSecret>,
        /// Peer public key or KEM ciphertext buffer (must allow CPU reads).
        peer: IoBuf<S, Unsubmitted>,
        /// Shared secret output buffer (must allow CPU writes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Seal `src` to `recipient` via HPKE Base mode into `dst` (`enc || ct || tag`),
    /// offloaded above `Inline` and returning both buffers in
    /// [`Done::CryptoPair`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    AsymmetricSeal {
        /// Recipient HPKE public key shared via `Arc`.
        recipient: alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        /// Inline HPKE `info` binding.
        info: crate::crypto::HpkeInfo,
        /// Associated authenticated data.
        aad: crate::crypto::AeadAad,
        /// Plaintext source buffer (must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Output buffer (must allow CPU writes and hold `src.len() + wire_overhead()`).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Open an HPKE-sealed buffer `src` into `dst`, wiping `dst` on
    /// authentication failure, offloaded above `Inline` and returning both
    /// buffers in [`Done::CryptoPair`] (`crypto` feature).
    #[cfg(feature = "crypto")]
    AsymmetricOpen {
        /// Owned recipient HPKE private key shared via `Arc`.
        recipient: alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        /// Inline HPKE `info` binding.
        info: crate::crypto::HpkeInfo,
        /// Associated authenticated data.
        aad: crate::crypto::AeadAad,
        /// Wire ciphertext buffer (`enc || ct || tag`, must allow CPU reads).
        src: IoBuf<S, Unsubmitted>,
        /// Plaintext output buffer (must allow CPU writes).
        dst: IoBuf<S, Unsubmitted>,
    },
    /// Shut down the receiving side, the sending side or both of a
    /// connection. On Windows the completion port runs it at once, or the
    /// pool, on a registered stream socket (IPv4, IPv6, Unix-domain, RFCOMM
    /// or Hyper-V); any other target is rejected with
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind), intact.
    Shutdown {
        /// The socket.
        target: TargetDescriptor<'e, 'fd>,
        /// Which side.
        how: std::net::Shutdown,
    },
    /// Wait until a client opens the server end `target` of a Windows named
    /// pipe (`ConnectNamedPipe`). A client that connected before the call
    /// completes it at once. The server handle must be registered with the
    /// completion port; cancellation leaves it unconnected and reusable.
    PipeConnect {
        /// The named pipe server end.
        target: TargetDescriptor<'e, 'fd>,
    },
    /// Disconnect the client from the server end `target` of a Windows named
    /// pipe (`DisconnectNamedPipe`), discarding unread data, so a later
    /// [`PipeConnect`](Self::PipeConnect) can accept another client.
    PipeDisconnect {
        /// The named pipe server end.
        target: TargetDescriptor<'e, 'fd>,
    },
    /// Wait once for any of `events` to happen to the file, directory or
    /// FIFO `target` refers to (`EVFILT_VNODE`). Completes with the events
    /// seen, as bits of [`VnodeEvents`]; [`Done::WatchVnode`] decodes
    /// them. Every change between registration and delivery is coalesced
    /// into that one completion; a change before submission is not
    /// reported, so check the file's state after the watch is accepted.
    ///
    /// [`VnodeEvents::REVOKE`] ends every watch whether requested or not:
    /// the file system was unmounted or access was revoked. An empty
    /// `events` is rejected with [`ErrorKind::InvalidInput`], as is a
    /// socket or anonymous pipe, which the kernel cannot watch. On event
    /// ports it needs
    /// [`Quirks::WATCH_MISSES_TRUNCATION`](crate::quirks::Quirks::WATCH_MISSES_TRUNCATION).
    WatchVnode {
        /// The watched file, directory or FIFO.
        target: TargetDescriptor<'e, 'fd>,
        /// The events that end the watch.
        events: VnodeEvents,
    },
    /// Wait once until `target` is ready for any of `interest`, as `poll(2)`
    /// defines it. Moves no data and leaves `O_NONBLOCK` alone. Completes
    /// with the conditions seen, as bits of [`PollEvents`], which
    /// [`Done::PollReady`] decodes: the requested ones, plus
    /// [`PollEvents::ERR`] and [`PollEvents::HUP`], which end every wait.
    ///
    /// The result is a snapshot. Another reader or writer can use the
    /// readiness up before the caller acts on it, so a transfer that
    /// follows must still be prepared to wait. If that happens before the
    /// result is read, io_uring can end a wait for
    /// [`PollInterest::PRI`] with [`ErrorKind::WouldBlock`].
    ///
    /// An empty `interest` is rejected with [`ErrorKind::InvalidInput`], as
    /// is a regular file, a directory or a block device, which `poll`
    /// always calls ready. A character device whose driver has no poll
    /// support (`/dev/null`) is ready at once; io_uring and epoll refuse to
    /// wait for priority data alone from it, which never comes. A GPU fence needs
    /// [`FenceWait`](Self::FenceWait): a failed one also polls readable.
    /// [`PollInterest::PRI`] is [`ErrorKind::Unsupported`] on kqueue, Redox
    /// and Windows.
    ///
    /// Windows (11 and Server 2022 on) waits for registered sockets only,
    /// and for one poll per socket at a time, duplicated
    /// handles included: a second is [`ErrorKind::Busy`].
    PollReady {
        /// The descriptor to wait for.
        target: TargetDescriptor<'e, 'fd>,
        /// The conditions that end the wait.
        interest: PollInterest,
    },
    /// Wait for the work behind `target`, a Linux `sync_file`
    /// (`VK_KHR_external_semaphore_fd`, `DMA_BUF_IOCTL_EXPORT_SYNC_FILE`),
    /// and complete only if it succeeded. Failed work ends the operation
    /// with [`ErrorKind::FenceFailed`] and the driver's code
    /// ([`Error::os_code`](crate::error::Error::os_code)), so in a graph
    /// what depends on it does not run. A write that saves GPU output must
    /// follow this and not [`PollReady`](Self::PollReady), which reports
    /// failed work as ready.
    ///
    /// Anything but a `sync_file` is rejected with
    /// [`ErrorKind::InvalidInput`]. Cancelling the wait does not affect the
    /// work.
    FenceWait {
        /// The `sync_file`.
        target: TargetDescriptor<'e, 'fd>,
    },
    /// Open the file at `path`. The new descriptor comes back in
    /// [`Done::OpenAt`]. It is closed on `exec`, never becomes a
    /// controlling terminal, and is non-blocking: opening never waits (for
    /// a FIFO's other end, a lease break or a modem line), so the blocking
    /// pool may run it, and the flag stays set. A created file gets mode
    /// `0o666`, less the process's umask. A failure is
    /// [`FailureEffect::Uncertain`] when the disposition may create or
    /// empty a file, except at the limit of descriptors
    /// ([`ErrorKind::LimitReached`]). FreeBSD can create or truncate a
    /// file before returning `EMFILE`, so those dispositions require
    /// [`Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`](crate::quirks::Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT)
    /// there and report [`FailureEffect::Uncertain`] on `EMFILE`.
    /// On Windows, the blocking pool opens or creates a single UTF-8 child
    /// name under a live local directory handle without following reparse
    /// points, returning an overlapped non-inheritable handle.
    ///
    /// [`FileAccess::Read`] with [`Disposition::OpenExisting`] also opens a
    /// directory, which can then be the start of other paths.
    ///
    /// Rejected with [`ErrorKind::InvalidInput`] if the disposition
    /// truncates but `access` is [`FileAccess::Read`].
    OpenAt {
        /// As for [`MkdirAt`](Self::MkdirAt).
        dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// The file to open. Comes back in [`Done::OpenAt`].
        path: KernelPath,
        /// Reading, writing or both.
        access: FileAccess,
        /// What to do if the file exists, or does not.
        disposition: Disposition,
        /// Typed open options such as [`OpenSetup::direct`].
        setup: OpenSetup,
    },
    /// Close `descriptor`. The engine owns it after admission. Cancellation
    /// before the native close returns it in [`Done::Close`]. On Unix an
    /// attempted close consumes the descriptor even if it reports an error.
    /// On Windows the blocking pool accepts disk handles and returns the
    /// handle if the native close fails. Handles protected from close,
    /// sockets, pipes and other non-disk handles are refused at submission.
    Close {
        /// The descriptor to close.
        descriptor: OwnedDescriptor,
    },
    /// Describe the file at `path` (`statx`). An empty path describes `dir`
    /// itself, or the current directory (`AT_EMPTY_PATH`). `dir` is a
    /// directory, so describing an open file of another kind this way is
    /// not possible yet. The result comes back in
    /// [`Done::Statx`]. Available on Linux, kqueue targets, illumos, Redox and
    /// Windows (where `dir` is required and `permissions` is `None`).
    Statx {
        /// As for [`MkdirAt`](Self::MkdirAt).
        dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// The file to describe. Comes back in [`Done::Statx`].
        path: KernelPath,
        /// Whether a final symbolic link is followed.
        symlinks: Symlinks,
        /// Where the kernel writes. Comes back in [`Done::Statx`].
        buf: MetadataBuf,
    },
    /// Create the directory `path`. On Unix the mode is `0o777` less the
    /// process umask. On Windows the blocking pool creates one UTF-8 child
    /// name relative to an open local directory, with inherited security.
    /// Windows requires `dir`, refuses separators, stream names and
    /// trailing dots or spaces, and does not follow a final reparse point.
    MkdirAt {
        /// The directory a relative `path` is resolved in, or `None` for
        /// the process's current directory when the operation runs.
        dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// The directory to create. Comes back in [`Done::MkdirAt`].
        path: KernelPath,
    },
    /// Remove the directory entry `path`. On Windows, requires a live local
    /// directory handle and uses NTFS POSIX unlink semantics.
    UnlinkAt {
        /// As for [`MkdirAt`](Self::MkdirAt).
        dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// The entry to remove. Comes back in [`Done::UnlinkAt`].
        path: KernelPath,
        /// Whether `path` must be a directory or must not be one.
        kind: UnlinkKind,
    },
    /// Rename `from` to `to`, replacing what `to` names, as `rename(2)`
    /// does. On Windows, requires live local directory handles for both
    /// `from_dir` and `to_dir` and uses NTFS POSIX rename semantics.
    RenameAt {
        /// The directory a relative `from` is resolved in, as for
        /// [`MkdirAt`](Self::MkdirAt).
        from_dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// The entry to rename.
        from: KernelPath,
        /// The directory a relative `to` is resolved in.
        to_dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// Its new name.
        to: KernelPath,
    },
    /// Resize `target` to `len` bytes (`ftruncate(2)` on Unix,
    /// `FileEndOfFileInfo` on Windows). Rejects lengths above `i64::MAX`
    /// with [`ErrorKind::InvalidInput`].
    Truncate {
        /// The file to resize.
        target: TargetDescriptor<'e, 'fd>,
        /// New file size in bytes.
        len: u64,
    },
    /// Create a symbolic link at `link` pointing to `target` (`symlinkat(2)`).
    /// On Windows `target` is relative, else
    /// [`Unsupported`](ErrorKind::Unsupported), `dir` is required, and the
    /// link leads to a directory only if `target` is one by then. It takes a
    /// privilege that administrators hold, else
    /// [`PermissionDenied`](ErrorKind::PermissionDenied).
    SymlinkAt {
        /// Link target text stored in the symlink.
        target: KernelPath,
        /// Directory for resolving a relative `link`, or `None` for cwd.
        dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// Path of the symbolic link to create.
        link: KernelPath,
    },
    /// Create a hard link at `new_path` referring to `old_path` (`linkat(2)`).
    /// An existing `new_path` fails with
    /// [`AlreadyExists`](ErrorKind::AlreadyExists). On Windows both need a
    /// directory on a local disk and a single child name.
    LinkAt {
        /// Directory for resolving a relative `old_path`, or `None` for cwd.
        old_dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// Existing entry to link to.
        old_path: KernelPath,
        /// Directory for resolving a relative `new_path`, or `None` for cwd.
        new_dir: Option<DirectoryDescriptor<'e, 'fd>>,
        /// Path of the new hard link.
        new_path: KernelPath,
        /// Whether a symbolic link at `old_path` is followed (`AT_SYMLINK_FOLLOW`).
        symlinks: Symlinks,
    },
    /// Advise the kernel about expected access to `[offset, offset + len)`
    /// (`posix_fadvise(2)` / `IORING_OP_FADVISE`). `len == 0` means to EOF.
    /// Available on Linux, FreeBSD, Apple systems and Windows. The last two
    /// take only [`FileAdvice::WillNeed`]; other advice is
    /// [`Unsupported`](ErrorKind::Unsupported), intact. Windows needs an
    /// overlapped, buffered handle and reads up to the first 64 MiB of the
    /// range into the cache.
    FileAdvise {
        /// The file to advise on.
        target: TargetDescriptor<'e, 'fd>,
        /// Starting byte offset.
        offset: u64,
        /// Length in bytes (`0` means to end of file).
        len: u64,
        /// Access hint.
        advice: FileAdvice,
    },
    /// Initiate or wait for page-cache writeback on `[offset, offset + len)`
    /// (`sync_file_range(2)` / `IORING_OP_SYNC_FILE_RANGE`). Distinct from
    /// durable [`FsSync`](Self::FsSync): this does not flush disk write caches
    /// or metadata barriers. Linux, NetBSD and Windows only. On NetBSD
    /// (`fsync_range(2)`) `flags` must hold [`SyncRangeFlags::WRITE`] and
    /// [`SyncRangeFlags::WAIT_AFTER`]; other flags are rejected with
    /// [`ErrorKind::Unsupported`]. Windows has no range: any step writes the
    /// whole file's dirty data back and waits, on a handle open for writing.
    SyncFileRange {
        /// The file whose dirty pages to write back.
        target: TargetDescriptor<'e, 'fd>,
        /// Starting byte offset.
        offset: u64,
        /// Length in bytes (`0` means to end of file).
        len: u64,
        /// Writeback control flags.
        flags: SyncRangeFlags,
    },
    /// Read extended attribute `name` on `path` into `buf`. An empty `buf`
    /// asks for the value's length alone; a value longer than any other
    /// buffer fails. The four attribute operations are available on Linux,
    /// Apple systems, NetBSD, FreeBSD, whose names start with `user.` or
    /// `system.`, illumos and Windows. On FreeBSD,
    /// NetBSD and Windows the CPU must be able to store to `buf`.
    ///
    /// On Windows `path` starts with a drive letter and a separator and
    /// passes no reparse point on a local disk, and names are ASCII in any
    /// case.
    GetXattr {
        /// Path to the file.
        path: KernelPath,
        /// Extended attribute name.
        name: KernelPath,
        /// Buffer receiving the attribute value.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Set extended attribute `name` on `path` to `value`.
    ///
    /// On Windows `path` and `name` are as for
    /// [`GetXattr`](Self::GetXattr), and only a value of 1 to 65,535 bytes
    /// the CPU can load is taken, with [`XattrFlags::ReplaceOrCreate`].
    SetXattr {
        /// Path to the file.
        path: KernelPath,
        /// Extended attribute name.
        name: KernelPath,
        /// Attribute value bytes.
        value: IoBuf<S, Unsubmitted>,
        /// Create/replace policy.
        flags: XattrFlags,
    },
    /// Read extended attribute `name` on open descriptor `target` into
    /// `buf`, otherwise as [`GetXattr`](Self::GetXattr).
    FGetXattr {
        /// Open file descriptor.
        target: TargetDescriptor<'e, 'fd>,
        /// Extended attribute name.
        name: KernelPath,
        /// Buffer receiving the attribute value.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Set extended attribute `name` on open descriptor `target` to
    /// `value`, otherwise as [`SetXattr`](Self::SetXattr).
    FSetXattr {
        /// Open file descriptor.
        target: TargetDescriptor<'e, 'fd>,
        /// Extended attribute name.
        name: KernelPath,
        /// Attribute value bytes.
        value: IoBuf<S, Unsubmitted>,
        /// Create/replace policy.
        flags: XattrFlags,
    },
    /// Lock `range` of the open file `target` in `mode`.
    ///
    /// Unix locks are advisory and belong to the open file description, so
    /// they last until [`UnlockFile`](Self::UnlockFile) or the last close of
    /// that description; Linux `flock(2)` and `F_OFD_SETLK` locks do not
    /// conflict with each other. Windows locks are mandatory for other
    /// handles and belong to the handle. A conflict ends as `wait` says.
    /// A pending Windows wait is cancellable and takes no lock when
    /// cancelled.
    LockFile {
        /// The open file.
        target: TargetDescriptor<'e, 'fd>,
        /// Shared or exclusive.
        mode: LockMode,
        /// The bytes to lock.
        range: LockRange,
        /// What to do on a conflict.
        wait: LockWait,
    },
    /// Release the lock on `range` of `target`. Windows needs the exact
    /// range of an earlier [`LockFile`](Self::LockFile).
    UnlockFile {
        /// The open file.
        target: TargetDescriptor<'e, 'fd>,
        /// The bytes to unlock.
        range: LockRange,
    },
    /// Configure a terminal device, discard its queues, or set its
    /// exclusive access. Runs at once (`Inline`); none of the controls
    /// waits for the line. Transfers use [`Read`](Self::Read) and
    /// [`Write`](Self::Write) on a readiness or completion primary; the pool
    /// refuses them. A descriptor that is not a terminal fails (`ENOTTY`)
    /// with no effect.
    ///
    /// Windows takes a registered overlapped handle to a communication
    /// port. A port opens for one handle at a time, so
    /// [`SerialAccess::Exclusive`] always holds and
    /// [`SerialAccess::Shared`] is [`Unsupported`](ErrorKind::Unsupported),
    /// intact.
    /// [`SerialControl::Configure`] also sets the port's timeouts: a read ends
    /// with the first bytes to arrive, and with none after 49 days.
    SerialControl {
        /// The open terminal device.
        target: TargetDescriptor<'e, 'fd>,
        /// What to do.
        control: SerialControl,
    },
    /// Wait until a terminal device or a Windows communication port has sent
    /// every byte written to it (`tcdrain`, `FlushFileBuffers`). The line may hold them back for as long as flow control
    /// or, on a pseudoterminal, its reader does, so only an engine's own pool
    /// workers run this, with
    /// [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT).
    /// Cancelling cannot stop a wait that has started: it keeps its worker,
    /// and reports its own result. A descriptor that is not a terminal or port
    /// fails (`ENOTTY` on Unix) with no effect.
    ///
    /// Order it after the writes with a graph dependency.
    SerialDrain {
        /// The open terminal device.
        target: TargetDescriptor<'e, 'fd>,
    },
    /// Wait until one of `events` happens on a serial line. The outcome carries those
    /// that did, as bits of [`SerialEvents`], which [`Done::SerialWait`] decodes.
    ///
    /// **Windows** (`WaitCommEvent`): every event, on a registered communication port
    /// opened with `FILE_FLAG_OVERLAPPED`. The port remembers events from the first wait
    /// on, so one that happens between two waits for the same events ends the second at
    /// once. It takes one wait at a time: another one for the same events fails, and one
    /// for other events ends the first with none.
    ///
    /// **Linux** (`TIOCMIWAIT`): the modem lines [`CTS`](SerialEvents::CTS),
    /// [`DSR`](SerialEvents::DSR), [`CARRIER`](SerialEvents::CARRIER) and
    /// [`RING`](SerialEvents::RING). Others are refused. A line can stay as it is for
    /// ever, so only an engine's own pool workers run this, with
    /// [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT). Cancelling
    /// cannot stop a wait that has started: it keeps its worker, and reports its own
    /// result. A change before the wait starts does not count. A device without modem
    /// lines, such as a pseudoterminal, fails (`ENOTTY`).
    ///
    /// Other systems refuse it.
    SerialWait {
        /// The open serial device.
        target: TargetDescriptor<'e, 'fd>,
        /// What to wait for: at least one event.
        events: SerialEvents,
    },
    /// Query an I²C adapter (`/dev/i2c-N`), select the device later
    /// transfers address, or run one SMBus transaction on Linux. Queries
    /// and selection run at once (`Inline`); a transaction drives the bus
    /// on the pool, as long as the bus driver's transfer takes. Other
    /// systems decline it. See [`I2cControl`] for each control's outcome.
    I2cControl {
        /// The open adapter.
        target: TargetDescriptor<'e, 'fd>,
        /// What to do.
        control: I2cControl,
    },
    /// Flush to stable storage. On Apple systems the backing filesystem
    /// must support `F_FULLFSYNC`.
    FsSync {
        /// The file to flush.
        target: TargetDescriptor<'e, 'fd>,
        /// Skip metadata that is not needed to read the data back where
        /// the platform provides a data-only durable flush.
        data_only: bool,
    },
    /// Run one `fcntl(2)` command on `target`, an opt-in of tier T2
    /// (`docs/quirks.md`): the command must be in charon's table for this
    /// system, with an argument of the shape the table gives
    /// ([`FcntlCall`]). Refused at submit, the operation returned intact:
    /// a command that changes state the engine relies on (`F_SETFD`,
    /// `F_SETFL` clearing `O_NONBLOCK` or setting `O_APPEND`, `O_DIRECT` or
    /// `O_ASYNC`, duplicating the descriptor, `F_SETOWN` and the other
    /// commands that have the kernel signal the process) or an argument of
    /// the wrong shape or length, with [`ErrorKind::InvalidInput`]; a
    /// command outside the table, with [`ErrorKind::Unsupported`], unless
    /// `charon::hazmat::unchecked_fcntl` (T3) vouched for it, which admits it
    /// as a command that can wait.
    ///
    /// A command that cannot wait runs `Inline`, during `submit`. One that
    /// can (`F_SETLKW`, `F_OFD_SETLKW`, `F_FULLFSYNC`, ...) runs only on
    /// the blocking pool, on a registered target, with
    /// [`Quirks::RAW_CONTROL_MAY_BLOCK`](crate::quirks::Quirks::RAW_CONTROL_MAY_BLOCK)
    /// (Q11); otherwise it is [`ErrorKind::Unsupported`]. The outcome's
    /// count is the command's return value, as `u32`
    /// ([`u32::cast_signed`] gives back a negative one, such as a process
    /// group from `F_GETOWN`). A failure has no effect the kernel reports,
    /// but a command that took effect before failing is not excluded, so
    /// it is `Uncertain`.
    RawFcntl {
        /// The descriptor the command acts on.
        target: TargetDescriptor<'e, 'fd>,
        /// The command and its argument.
        call: FcntlCall,
    },
    /// Run one `ioctl(2)` request on `target`, an opt-in of tier T3
    /// (`docs/quirks.md`): only `charon::hazmat::ioctl`, behind
    /// `--cfg charon_hazmat`, makes an [`IoctlCall`], and what the request
    /// does with its argument is the caller's word, which charon cannot
    /// check. A request may wait, so it never runs `Inline`: the blocking
    /// pool runs it, on a registered target, with
    /// [`Quirks::RAW_CONTROL_MAY_BLOCK`](crate::quirks::Quirks::RAW_CONTROL_MAY_BLOCK)
    /// (Q11); otherwise it is [`ErrorKind::Unsupported`]. The outcome's
    /// count is the request's return value, as for
    /// [`RawFcntl`](Self::RawFcntl); a failure is `Uncertain`.
    RawIoctl {
        /// The descriptor the request acts on.
        target: TargetDescriptor<'e, 'fd>,
        /// The request and its argument.
        call: IoctlCall,
    },
    #[cfg(all(windows, charon_hazmat))]
    /// Query a file or directory's compression format through a registered
    /// overlapped disk handle. Submit accepts only `FSCTL_GET_COMPRESSION`
    /// and a writable buffer with room for the two-byte result. The engine
    /// keeps the handle and output until terminal completion.
    ///
    /// The call requires the T3 constructor in `charon::hazmat`.
    DeviceIoControl(crate::hazmat::DeviceControl<'e, 'fd, S>),
    /// Run one io_uring driver command on `target`
    /// (`IORING_OP_URING_CMD` or `IORING_OP_URING_CMD128`), an opt-in of
    /// tier T3 (`docs/quirks.md`). The constructors in `charon::hazmat`
    /// require `--cfg charon_hazmat`. The caller vouches for the driver's
    /// behaviour. An unsupported backend or entry width yields
    /// [`ErrorKind::Unsupported`] and returns the operation intact.
    ///
    /// `buf`, if any, goes in the entry's `addr` and `len`, which the
    /// command may read and write across its whole capacity; it must be
    /// writable and fully initialised (`initialized() == capacity()`, for
    /// example from [`IoBuf::try_heap_zeroed`](crate::buf::IoBuf::try_heap_zeroed)
    /// or after [`zero_init`](crate::buf::IoBuf::zero_init)), and
    /// [`ErrorKind::InvalidInput`] otherwise. The engine keeps it until
    /// the terminal completion and hands it back with its `len` unchanged.
    /// The outcome's count is the command's result, as for
    /// [`RawFcntl`](Self::RawFcntl). A failure and a cancellation are
    /// `Uncertain`: the driver may have acted.
    RawUringCmd {
        /// The descriptor the command acts on.
        target: TargetDescriptor<'e, 'fd>,
        /// The command.
        cmd: UringCmd,
        /// Memory the command may read and write.
        buf: Option<IoBuf<S, Unsubmitted>>,
    },
    /// Allocate, zero or free storage for `len` bytes of `target` from
    /// `offset` (`fallocate(2)`). A failure may have allocated part of the
    /// range, so its effect is `Uncertain`, except at the file-size limit
    /// (`RLIMIT_FSIZE`, [`ErrorKind::LimitReached`]), which refuses before
    /// changing storage ([`FailureEffect::NoEffect`]) or may end the
    /// process with `SIGXFSZ`, as for [`Write`](Self::Write). `offset + len` must
    /// not exceed `i64::MAX`. On Apple systems only
    /// [`Allocation::PunchHole`] is available, and the range must be
    /// aligned to the file system's block size. FreeBSD offers only
    /// [`Allocation::Reserve`], through the blocking pool with
    /// [`Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT`](crate::quirks::Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT).
    /// That route reports `EFBIG` as [`ErrorKind::LimitReached`] with
    /// [`FailureEffect::Uncertain`] because part of the range can be backed.
    Fallocate {
        /// The file.
        target: TargetDescriptor<'e, 'fd>,
        /// Where the range starts.
        offset: u64,
        /// How long it is.
        len: NonZeroU64,
        /// What to do with it.
        mode: Allocation,
    },
    /// Move up to `len` bytes from `from` to `to` inside the kernel
    /// (`splice(2)`); at least one of them must be a pipe. An offset is
    /// where to read or write in a file, or `None` to use and advance its
    /// position; a pipe's must be `None`. Completes with the bytes moved,
    /// which is zero at end of input. A splice into a file that crosses
    /// `RLIMIT_FSIZE` completes short at the limit; one starting at or
    /// past it fails with [`ErrorKind::LimitReached`] and
    /// [`FailureEffect::NoEffect`], its bytes left in the pipe, or may end
    /// the process with `SIGXFSZ`, as for [`Write`](Self::Write). Waits
    /// while the input is empty or
    /// the output full. Into a pipe or socket nobody reads it fails with
    /// [`ErrorKind::BrokenPipe`], and the kernel may also raise
    /// `SIGPIPE`. Linux only: io_uring takes every pair; epoll two pipes, or
    /// a pipe and a non-blocking socket; the pool every pair, behind
    /// [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT).
    Splice {
        /// The input.
        from: TargetDescriptor<'e, 'fd>,
        /// Where to read in `from`.
        from_offset: Option<u64>,
        /// The output.
        to: TargetDescriptor<'e, 'fd>,
        /// Where to write in `to`.
        to_offset: Option<u64>,
        /// The most bytes to move.
        len: u32,
    },
    /// Copy up to `len` bytes from the pipe `from` to the pipe `to`
    /// without consuming them (`tee(2)`). Completes with the bytes copied.
    /// Waits and fails as [`Splice`](Self::Splice) does, on the same backends.
    Tee {
        /// The pipe to copy from; its bytes stay there.
        from: TargetDescriptor<'e, 'fd>,
        /// The pipe to copy to.
        to: TargetDescriptor<'e, 'fd>,
        /// The most bytes to copy.
        len: u32,
    },
    /// Copy up to `len` bytes from the file `from` to the file `to` inside
    /// the kernel (`copy_file_range(2)`), which may share storage instead
    /// of copying it (a reflink). Both must be regular files; the two
    /// ranges of one file must not overlap. An offset is where to read or
    /// write, or `None` to use and advance the file's position. Completes
    /// with the bytes copied, which is zero at end of input. Files on two
    /// file systems fail with [`ErrorKind::CrossesDevices`] unless the file
    /// system type supports copying between them. On Linux,
    /// [`Quirks::COPY_ACROSS_FILESYSTEMS`](crate::quirks::Quirks::COPY_ACROSS_FILESYSTEMS)
    /// permits a short positional user-space copy after `EXDEV`. A failure may
    /// have written part of the range (a server-side copy on a network
    /// file system reports no count), so its effect is `Uncertain`, except
    /// at the file-size limit (`RLIMIT_FSIZE`, [`ErrorKind::LimitReached`]):
    /// a copy crossing it completes short (FreeBSD ZFS refuses it whole),
    /// and one starting at or past it fails with
    /// [`FailureEffect::NoEffect`] or may end the process with `SIGXFSZ`,
    /// as for [`Write`](Self::Write).
    /// Offsets must not exceed `i64::MAX`. Linux and FreeBSD, through the
    /// blocking pool: io_uring has no such operation.
    CopyFileRange {
        /// The file to read.
        from: TargetDescriptor<'e, 'fd>,
        /// Where to read in `from`.
        from_offset: Option<u64>,
        /// The file to write.
        to: TargetDescriptor<'e, 'fd>,
        /// Where to write in `to`.
        to_offset: Option<u64>,
        /// The most bytes to copy.
        len: u32,
    },
    /// Move up to `len` bytes from `from` to `to`, by whichever route
    /// their kinds and the active backends allow:
    ///
    /// | From \\ To | Buffer | `Seekable` | `Sequential` |
    /// |---|---|---|---|
    /// | Buffer | `MemCopy` | `Write` | `Send` to a socket, else `Write` |
    /// | `Seekable` | `Read` | `CopyFileRange` | `Splice` into a pipe |
    /// | `Sequential` | `Recv` from a socket, else `Read` | `Splice` from a pipe | `Splice` where either end is a pipe and neither a device |
    ///
    /// Completes with the bytes moved, zero at end of input, with the
    /// outcome, errors and limits of the operation it lowered to. A buffer
    /// end comes back in [`Done::Transfer`].
    ///
    /// Two descriptors with no single operation between them, or whose
    /// operation no active backend runs, take two steps through one of the
    /// engine's [`handoff_buffers`](crate::engine::Config::handoff_buffers):
    /// a read or receive, then writes or sends until it is empty. Such a
    /// transfer moves at most
    /// [`handoff_buffer_size`](crate::engine::Config::handoff_buffer_size)
    /// bytes, is [`ErrorKind::Busy`] while every buffer is in use, and is
    /// refused for files opened for direct I/O. If the second step is
    /// cancelled or fails, bytes that the first took from a sequential
    /// source are lost ([`FailureEffect::PartialLoss`],
    /// [`CancelEffect::PartialLoss`]). It is [`ErrorKind::Unsupported`] if no
    /// active backend runs either step.
    ///
    /// Between two buffers the CPU copies exactly `len` bytes: during
    /// `submit` up to `INLINE_COPY_MAX` (4 KiB), else on `CpuBound`, rayon's
    /// threads (`rayon` feature), or the blocking pool.
    /// It is rejected with [`ErrorKind::InvalidInput`] if `len` exceeds the
    /// source's `len` or the destination's capacity, or if the source's
    /// [`KernelSource::cpu_view`] does
    /// not allow loads or the destination's stores. A started copy runs to
    /// its end; one the pool has not started yet is cancelled with no
    /// effect. Both buffers come back in
    /// [`Done::TransferBuffers`], the destination's `len` set to `len`.
    ///
    /// Into a socket the transfer is a `Send`, which never raises
    /// `SIGPIPE`. Into a pipe it is a `Write` or a `Splice`, as the
    /// system call would be: when the pipe has no reader it fails with
    /// [`ErrorKind::BrokenPipe`], and the kernel may also raise `SIGPIPE`,
    /// which ends a process that has not ignored it (Rust's runtime
    /// ignores it before `main`).
    Transfer {
        /// Where the bytes come from.
        from: Endpoint<'e, S>,
        /// Where they go.
        to: Endpoint<'e, S>,
        /// The most bytes to move; a buffer end may bound it further,
        /// except between two buffers, which copy exactly this many.
        len: u32,
    },
    /// Tell the kernel how `buf`'s memory will be used (`madvise(2)`),
    /// for its whole capacity. The memory must start on a page boundary
    /// and span whole pages of the size mapping it
    /// ([`KernelSource::page_size`]),
    /// at most `u32::MAX` bytes, or the operation is rejected with
    /// [`ErrorKind::InvalidInput`]: the kernel would otherwise round the
    /// range out to memory the buffer does not own (base pages) or down to
    /// less than the buffer (huge pages). A
    /// [`SlabSlice`](crate::slab::SlabSlice) qualifies when its granule is
    /// at least its slab's page (2 MiB for
    /// [`PageSize::Huge`](crate::slab::PageSize::Huge)). Completes with zero, the buffer's `len` unchanged.
    /// [`Advice::DontNeed`] on a slab that
    /// [`Engine::register_slab`](crate::engine::Engine::register_slab)
    /// pinned is rejected with [`ErrorKind::InvalidInput`]: the kernel would
    /// keep the pinned pages for fixed transfers and give the buffer new
    /// ones; for the same reason `register_slab` reports
    /// [`ErrorKind::Busy`] while a `DontNeed` on the slab is in flight.
    /// [`Advice::PopulateWrite`] on a read-only buffer
    /// ([`Protection::ReadOnly`](crate::buf::Protection::ReadOnly)) is
    /// rejected with [`ErrorKind::InvalidInput`]; `DontNeed` on one drops
    /// only the mapping, and the sealed file keeps its bytes. A
    /// failed `DontNeed` may have emptied part of the buffer, so its
    /// effect is `Uncertain`; every other advice changes no byte. Linux uses
    /// io_uring or the blocking pool. On kqueue systems and illumos the pool
    /// supports [`Advice::WillNeed`]; other advice is rejected with [`ErrorKind::Unsupported`].
    /// The Windows pool accepts `WillNeed`, and with
    /// [`Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES`](crate::quirks::Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES)
    /// `DontNeed`, and with
    /// [`Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER`](crate::quirks::Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER)
    /// `PopulateRead` and `PopulateWrite`.
    ///
    /// [`Quirks::MEM_ADVISE_ROUNDS_OUT`](crate::quirks::Quirks::MEM_ADVISE_ROUNDS_OUT)
    /// accepts a buffer that is not whole pages for every advice but
    /// `DontNeed`, rounding the range out to whole pages; `vouch` does so
    /// for `DontNeed` and also admits it on a pinned slab ([`AdviseVouch`]).
    /// The rounded range must still fit in `u32::MAX` bytes.
    MemAdvise {
        /// The memory; it comes back in [`Done::MemAdvise`].
        buf: IoBuf<S, Unsubmitted>,
        /// What to tell the kernel.
        advice: Advice,
        /// The caller's word for a `DontNeed` that empties memory beside
        /// the buffer or pages a pinned slab still holds; `None` for the
        /// routes that need none.
        vouch: Option<AdviseVouch>,
    },
    /// Back granules of a [`Reservation`](crate::vm::Reservation)
    /// registered with this engine with memory, readable and writable; it
    /// reads as zero. Afterwards [`Reservation::take`](crate::vm::Reservation::take)
    /// hands each granule out as a buffer.
    ///
    /// By default the commit maps every page before it completes, so a
    /// shortage of memory fails it ([`ErrorKind::OutOfMemory`]) instead of
    /// a later touch: `MADV_POPULATE_WRITE` on Linux (5.14, probed at start-up;
    /// before, the commit is [`ErrorKind::Unsupported`]), and `MEM_COMMIT`, which charges the
    /// memory, on Windows. Elsewhere it needs
    /// [`Quirks::LAZY_COMMIT`](crate::quirks::Quirks::LAZY_COMMIT) (Q6),
    /// which only allows access: pages come on first touch, and a
    /// shortage then is the system's to handle (on Linux, the OOM killer).
    ///
    /// The granules must all be reserved, not committed
    /// ([`ErrorKind::InvalidInput`] otherwise), and none may be changing
    /// ([`ErrorKind::Busy`]). A failed commit takes back what it did and
    /// leaves them reserved: [`FailureEffect::NoEffect`], or
    /// [`FailureEffect::Uncertain`] if taking the access back failed too.
    /// A limit met on the way (the data limit, `RLIMIT_DATA`, or the
    /// limit of mappings) is [`ErrorKind::LimitReached`]. A cancelled
    /// one, which never started, leaves them reserved. The
    /// system may hold part of the memory until the
    /// reservation is dropped. On the blocking pool, which runs the
    /// system calls; cancelling has an effect only before a worker starts
    /// it.
    VmCommit {
        /// The granules.
        range: VmRange<'e>,
    },
    /// Return the memory behind committed granules of a
    /// [`Reservation`](crate::vm::Reservation) registered with this
    /// engine: access is taken away, the pages are freed, and they read
    /// as zero when committed again. The address space stays reserved.
    ///
    /// The granules must all be committed ([`ErrorKind::InvalidInput`]
    /// otherwise), and none may be changing or held by a
    /// [`VmSlice`](crate::vm::VmSlice) ([`ErrorKind::Busy`]). A
    /// decommit that fails taking the access away gives it back and
    /// leaves them committed, their bytes kept
    /// ([`FailureEffect::NoEffect`]; [`ErrorKind::LimitReached`] at the
    /// limit of mappings); one that cannot, or fails freeing the pages,
    /// leaves them reserved, its effect uncertain. A cancelled one, which
    /// never started, leaves them committed. Linux appears to keep
    /// the commit charge until the reservation is dropped, though the
    /// pages are freed (Q6).
    ///
    /// Linux and Windows use the blocking pool. On kqueue systems, illumos and Redox,
    /// [`Quirks::DECOMMIT_MAY_LOSE_GRANULES`](crate::quirks::Quirks::DECOMMIT_MAY_LOSE_GRANULES)
    /// allows fixed anonymous replacement (Q15). A failed replacement
    /// leaves the granules poisoned and reports [`FailureEffect::Uncertain`].
    /// Without the opt-in, the operation is [`ErrorKind::Unsupported`].
    VmDecommit {
        /// The granules.
        range: VmRange<'e>,
    },
    /// Map `range.count` granules of `target`, from `offset`, into
    /// reserved granules of a
    /// [`Reservation<KernelOnly>`](crate::vm::Reservation) or
    /// [`Reservation<ReadOnly>`](crate::vm::Reservation) registered with
    /// this engine; a [`ReadWrite`](crate::state::ReadWrite) one takes
    /// one only on the caller's word, `vouch` ([`ErrorKind::InvalidInput`]
    /// without it).
    ///
    /// Into a [`KernelOnly`](crate::state::KernelOnly) reservation the
    /// mapping is shared and readable and writable: what the kernel
    /// writes through it reaches the file, and what others write to the
    /// file shows through it, which is why user code never loads from
    /// it. Afterwards [`Reservation::take`](crate::vm::Reservation::take)
    /// hands each granule out as a buffer the kernel transfers through;
    /// past the end of the file it reports [`ErrorKind::BadAddress`].
    ///
    /// On Linux, into a [`ReadOnly`](crate::state::ReadOnly) reservation the
    /// mapping is shared and read-only, and `target` must be a `memfd`
    /// sealed against writing and shrinking (`F_SEAL_WRITE`,
    /// `F_SEAL_SHRINK`) that reaches past the whole range, checked at
    /// submit ([`ErrorKind::InvalidInput`] otherwise): nothing can write
    /// or truncate it, so its granules are buffers user code reads
    /// ([`IoBuf::as_slice`](crate::buf::IoBuf::as_slice)) and the kernel
    /// sends from, but nothing writes into (a `Read` or `Recv` into one
    /// is rejected at submit). Every page is mapped before the granules
    /// change (`MADV_POPULATE_READ`, Linux 5.14; earlier kernels report
    /// [`ErrorKind::Unsupported`]), so a hole in the file that finds no
    /// memory fails the map with no effect, never a later read.
    ///
    /// With `vouch` (an opt-in of tier T2; [`Vouch`]
    /// states the caller's obligation), `target` may be any regular file
    /// that reaches past the whole range (checked at submit,
    /// [`ErrorKind::InvalidInput`] otherwise): mapped shared and
    /// read-only, as above, into a `ReadOnly` reservation, without the
    /// seals; shared, readable and writable into a `ReadWrite` one, whose
    /// granules user code then reads and writes
    /// ([`IoBuf::as_mut_slice`](crate::buf::IoBuf::as_mut_slice)), the
    /// stores reaching the file. Populated the same way, never for
    /// writing: holes in the file stay holes. A `KernelOnly` reservation
    /// ignores the word.
    ///
    /// `target` must be a regular file or a block device, opened for
    /// reading (and writing, unless the reservation is `ReadOnly`), whose
    /// mapping ends in bounded time; any other is
    /// [`ErrorKind::Unsupported`]. `offset` must be a multiple of the
    /// system's page and leave the range below `i64::MAX`, the granules
    /// must all be reserved ([`ErrorKind::InvalidInput`] otherwise), and
    /// none may be changing ([`ErrorKind::Busy`]).
    ///
    /// On Linux, the file is mapped where the system chooses, then moved onto the
    /// granules, so a file the system refuses to map
    /// (`EACCES` for one opened read-only, unless the reservation maps
    /// [read-only](crate::vm::Reservation::with_read_only_files)) fails with no effect and leaves
    /// them reserved. A map that meets a system limit (the limit of
    /// mappings, `vm.max_map_count`, or of address space) fails with
    /// [`ErrorKind::LimitReached`] and no effect, the granules reserved
    /// and mappable once the limit allows: the reservation's mapping
    /// carries its own name, so the worker can tell it is still there.
    /// If the move fails otherwise, the address space is reserved again
    /// without replacing anything; unless that succeeds, the
    /// effect is `Uncertain` and the granules are lost to the reservation
    /// (poisoned): nothing starts on them again, and dropping the
    /// reservation leaves them mapped. On the blocking pool of Linux,
    /// where the kernel names mappings (`CONFIG_ANON_VMA_NAME`), or with
    /// [`Quirks::MAP_MAY_LOSE_GRANULES`](crate::quirks::Quirks::MAP_MAY_LOSE_GRANULES)
    /// (Q7), which maps without names and loses the granules where a
    /// move refused at the limit cannot be told from one that unmapped
    /// them.
    ///
    /// On macOS, FreeBSD and DragonFly BSD, Q7 enables a shared fixed
    /// mapping of a regular file into a `KernelOnly` reservation, or, on
    /// the caller's word, into a `ReadWrite` one, whose pages are then
    /// wired (`mlock(2)`) until unmap. The pool checks that the file is
    /// open for reading and, unless the reservation maps read-only, writing
    /// before replacing the reservation. A
    /// refused wiring (`RLIMIT_MEMLOCK`, `vm.max_user_wired`) reserves the
    /// granules again and fails with [`ErrorKind::LimitReached`]. A
    /// `ReadOnly` reservation and the default configuration refuse the
    /// operation with [`ErrorKind::Unsupported`]. A failed replacement is
    /// `Uncertain` and poisons the granules.
    ///
    /// On Windows 10 1803 and later, where reservations are placeholders,
    /// a view of the file replaces the granules' placeholder
    /// (`MapViewOfFile3`), into a `KernelOnly` reservation, or into a
    /// `ReadWrite` one on the caller's word; pages come from the file on
    /// first touch. Every failure (a file opened without write access, a
    /// view past the end of the file) leaves the granules reserved. A
    /// `ReadOnly` reservation, or a system without placeholders, is
    /// [`ErrorKind::Unsupported`].
    ///
    /// A Linux `Reservation<KernelOnly>` created with `with_dax`
    /// requires `MAP_SHARED_VALIDATE | MAP_SYNC` for every file mapping.
    /// Other platforms return [`ErrorKind::Unsupported`]. Cancellation
    /// takes effect only before a worker starts the operation.
    MemMap {
        /// The file.
        target: TargetDescriptor<'e, 'fd>,
        /// Where the mapping starts in the file.
        offset: u64,
        /// The granules.
        range: VmRange<'e>,
        /// The caller's word that nothing else changes the file while
        /// the view lives, for a view user code reads (and writes) where
        /// charon cannot check it; `None` for the routes that need none.
        vouch: Option<Vouch>,
    },
    /// Take a file's mapping out of granules that
    /// [`MemMap`](Self::MemMap) mapped, reserving them again. The granules
    /// must all map a file ([`ErrorKind::InvalidInput`] otherwise, so
    /// always on a [`ReadWrite`](crate::state::ReadWrite) reservation
    /// whose granules were not mapped on the caller's word, unless one
    /// is changing or taken: [`ErrorKind::Busy`] first), and
    /// none may be changing or held by a
    /// [`VmSlice`](crate::vm::VmSlice) ([`ErrorKind::Busy`]). A failure
    /// is `Uncertain` and poisons the granules, as for `MemMap`; a
    /// cancelled unmap, which never started, leaves the file mapped. On
    /// the Linux blocking pool. On macOS, FreeBSD and DragonFly BSD, Q7
    /// enables unmap by replacing the file mapping with inaccessible
    /// anonymous pages. A failed replacement is `Uncertain` and poisons
    /// the granules. On Windows each view in the range is taken out
    /// whole, restoring its placeholder (`UnmapViewOfFile2`); a view
    /// reaching outside the range is [`ErrorKind::InvalidInput`] with no
    /// effect, the granules still mapped.
    MemUnmap {
        /// The granules.
        range: VmRange<'e>,
    },
    /// Complete after `duration`. Uses no descriptor.
    Timeout {
        /// How long to wait. kqueue waits at most 2^30 seconds, 34 years.
        duration: Duration,
    },
    /// Bound the operation before it in a chain by `duration`
    /// (`IORING_OP_LINK_TIMEOUT`): if that operation has not finished when
    /// the time is up, it is cancelled and reports
    /// [`TerminalOutcome::Canceled`], as if its ticket had been cancelled.
    /// This operation then completes with zero; if the bounded operation
    /// finishes first, this one is cancelled instead.
    ///
    /// Both chain entry points use the native route for this operation:
    /// [`Engine::submit_chain`](crate::engine::Engine::submit_chain) and
    /// [`Engine::submit_portable_chain`](crate::engine::Engine::submit_portable_chain).
    /// A link timeout must follow the operation it bounds, or admission
    /// returns [`ErrorKind::InvalidInput`].
    /// The operations after it in the chain start once the bounded one
    /// succeeds in time. io_uring only.
    ///
    /// Cancelling this operation's own ticket has no effect: the kernel
    /// cannot find a link timeout by its ticket. Cancel the bounded
    /// operation instead, which cancels both.
    ///
    /// The kernel arms the deadline only once the bounded operation's
    /// first attempt returns, so it never fires on an operation that io_uring
    /// always runs in a worker thread, which makes that attempt there and
    /// blocks in it. Such a chain is rejected with
    /// [`ErrorKind::Unsupported`]:
    /// a link timeout may follow neither [`Shutdown`](Self::Shutdown),
    /// [`Statx`](Self::Statx), [`MkdirAt`](Self::MkdirAt),
    /// [`UnlinkAt`](Self::UnlinkAt), [`RenameAt`](Self::RenameAt),
    /// [`FsSync`](Self::FsSync), [`Fallocate`](Self::Fallocate),
    /// [`Splice`](Self::Splice), [`Tee`](Self::Tee),
    /// [`MemAdvise`](Self::MemAdvise), nor an [`OpenAt`](Self::OpenAt)
    /// that may create or empty a file.
    LinkTimeout {
        /// How long the operation before it may take.
        duration: Duration,
    },
    /// Wait for one of the signals in `buf` and take it, as an ordinary
    /// completion (`signalfd(2)` on Linux). Completes with the size of the
    /// record written (the kernel's 128 bytes on Linux, a [`SignalInfo`]
    /// elsewhere); [`Done::SignalWait`] says which signal came.
    ///
    /// The signals must be blocked on every thread of the process, or the
    /// kernel delivers them the usual way and this operation never sees
    /// them: see [`ProcessControlBlock::block_signals`](crate::process::ProcessControlBlock::block_signals). A signal not
    /// blocked on the submitting thread is rejected with
    /// [`ErrorKind::InvalidInput`]; charon cannot see other threads'
    /// masks, so the rest is the caller's to keep.
    ///
    /// One wait takes one signal: the first of several waits on the same
    /// signal gets it, the others go on waiting. A cancelled wait takes
    /// none, and a signal that arrives meanwhile stays pending. Standard
    /// signals do not queue: one sent several times before it is taken
    /// arrives once, so a wait counts no signals.
    ///
    /// Not in [`Engine::submit_chain`](crate::engine::Engine::submit_chain)
    /// ([`ErrorKind::Unsupported`]). On io_uring and epoll (Linux), kqueue
    /// (FreeBSD and DragonFly; Apple systems only with
    /// [`Quirks::SIGNAL_WAIT_MAY_BLOCK`](crate::quirks::Quirks::SIGNAL_WAIT_MAY_BLOCK))
    /// and Windows, where console control events stand for signals (see
    /// [`ProcessControlBlock::block_signals`](crate::process::ProcessControlBlock::block_signals); a set with [`Signal::Hangup`]
    /// or [`Signal::Terminate`] needs
    /// [`Quirks::CONSOLE_END_NOTIFY_ONLY`](crate::quirks::Quirks::CONSOLE_END_NOTIFY_ONLY),
    /// one with [`Signal::Interrupt`]
    /// [`Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME`](crate::quirks::Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME),
    /// and either is [`ErrorKind::Unsupported`] without it). The blocking pool
    /// cannot wait for a signal.
    SignalWait {
        /// The signals, and where the kernel's record of the one taken
        /// is written. Comes back in [`Done::SignalWait`].
        buf: SignalBuf,
    },
    /// Create a pipe with two owned endpoints (read end, write end) and an
    /// explicit inheritance policy (`O_CLOEXEC` / `bInheritHandle`).
    /// A linked chain does not take it on io_uring.
    Pipe {
        /// Whether the created endpoints may be inherited by child processes.
        setup: crate::process::PipeSetup,
    },
    /// Wait for a child process to exit.
    ///
    /// Takes ownership of [`ChildHandle`](crate::process::ChildHandle) for the
    /// flight and returns it in [`Done::WaitChild`]. [`WaitMode::Observe`](crate::process::WaitMode::Observe)
    /// waits without reaping so the handle remains usable for a later reap;
    /// [`WaitMode::Reap`](crate::process::WaitMode::Reap) reaps the child once.
    WaitChild {
        /// Owned child process handle.
        child: crate::process::ChildHandle,
        /// Whether to only observe exit or also reap the child.
        mode: crate::process::WaitMode,
    },
    /// Start a child process on the blocking pool.
    ///
    /// The child gets the standard handles, environment and directory the
    /// [`ChildCommand`](crate::process::ChildCommand) names and nothing else
    /// of this process. Success means the program is running, and
    /// [`Done::Spawn`] returns its [`ChildHandle`](crate::process::ChildHandle)
    /// for [`Self::WaitChild`]. Any failure, that of `execve(2)` included, is
    /// this operation's error, with no child left.
    ///
    /// A cancel before a worker takes the operation starts nothing. After
    /// that the operation completes as if it had not been cancelled, so a
    /// child that started is always handed over. A completion nobody can
    /// take, because the engine or the operation's future was dropped, kills
    /// and reaps the child.
    ///
    /// Every engine on a system without a spawn route returns
    /// [`ErrorKind::Unsupported`] (Redox).
    Spawn {
        /// What to start. Comes back in [`Done::Spawn`].
        command: crate::process::ChildCommand,
    },
    /// Wait on a heap-pinned 32-bit futex word while its value equals
    /// `expected`.
    ///
    /// Fails with [`ErrorKind::WouldBlock`]
    /// if the word already differs from `expected`. Pair with
    /// [`Ordering::Release`](core::sync::atomic::Ordering::Release) stores
    /// before [`Self::FutexWake`] and [`Ordering::Acquire`](core::sync::atomic::Ordering::Acquire)
    /// loads after completion. Runs on io_uring, or on the pool behind
    /// [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT),
    /// where a wait nobody wakes holds the engine's teardown for ever.
    FutexWait {
        /// Heap-pinned atomic wait word.
        word: crate::process::FutexWord,
        /// Value the word must still hold to sleep.
        expected: u32,
    },
    /// Wake up to `max_waiters` waiters sleeping on `word`.
    ///
    /// Completes with the number of waiters woken in the outcome count.
    FutexWake {
        /// Heap-pinned atomic wait word.
        word: crate::process::FutexWord,
        /// Maximum number of waiters to wake.
        max_waiters: u32,
    },
    /// Look up the addresses of `host` (`getaddrinfo(3)`), as the system
    /// resolves names: the hosts file, DNS and whatever else the system
    /// is configured to ask. A numeric address is returned as it is.
    /// Completes with the number of addresses found; `buf` keeps up to
    /// [`AddrBuf::CAPACITY`] of them, in the resolver's order, each with
    /// `port`, once per address (not once per socket type).
    ///
    /// On Windows' completion port the lookup is the system's own
    /// asynchronous one (`GetAddrInfoExW`), with a 30-second provider wait;
    /// a lookup the provider aborts fails with `TimedOut`.
    /// Cancellation discards a pending lookup's result when Winsock finishes.
    /// The host must be UTF-8 of at most 255 UTF-16
    /// units, and the same address may come back more than once (every
    /// namespace provider is asked), each counted.
    ///
    /// Elsewhere the resolver may wait without bound (a name server that
    /// never answers, a lookup module that hangs), and a lookup cannot be
    /// stopped once it runs: it is taken only with
    /// [`Quirks::DNS_MAY_BLOCK`](crate::quirks::Quirks::DNS_MAY_BLOCK)
    /// (Q5 in `docs/quirks.md`), and [`ErrorKind::Unsupported`] without
    /// it. With it, the blocking pool runs the lookup, a cancellation
    /// stops it only before it starts, and the engine's teardown waits
    /// for every lookup running. On the pool of Linux, macOS, FreeBSD and
    /// DragonFly.
    ///
    /// Fails with [`ErrorKind::NotFound`] if the name has no address (of
    /// `family`), [`ErrorKind::TryAgain`] if a name server failed for
    /// now, [`ErrorKind::Canceled`] if cancelled on Windows, and
    /// [`ErrorKind::InvalidInput`] if the system rejects the family or,
    /// on Windows, the host is not UTF-8 or too long.
    ResolveDns {
        /// The host name or numeric address. Comes back in
        /// [`Done::ResolveDns`].
        host: KernelPath,
        /// The port every address gets.
        port: u16,
        /// Only addresses of this family, or `None` for both.
        family: Option<IpFamily>,
        /// Where the addresses go. Comes back in [`Done::ResolveDns`].
        buf: AddrBuf,
    },
}

/// Rebrand the target if its registered descriptor has a mapping.
fn mapped_target<'e, 'b, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    map: &impl Fn(ResourceId<'e>) -> Option<ResourceId<'b>>,
) -> Option<TargetDescriptor<'b, 'fd>> {
    match target {
        TargetDescriptor::Borrowed(descriptor) => Some(TargetDescriptor::Borrowed(descriptor)),
        TargetDescriptor::Registered(id) => map(id).map(TargetDescriptor::Registered),
    }
}

/// The registration `target` names, if it names one.
const fn registered<'e>(target: Option<TargetDescriptor<'e, '_>>) -> Option<ResourceId<'e>> {
    match target {
        Some(TargetDescriptor::Registered(id)) => Some(id),
        Some(TargetDescriptor::Borrowed(_)) | None => None,
    }
}

/// An operand names its engine's state, so it cannot move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Branded;

/// Rebrand the directory if its registration has a mapping.
fn mapped_dir<'e, 'b, 'fd>(
    dir: Option<DirectoryDescriptor<'e, 'fd>>,
    map: &impl Fn(ResourceId<'e>) -> Option<ResourceId<'b>>,
) -> Result<Option<DirectoryDescriptor<'b, 'fd>>, Branded> {
    match dir {
        None => Ok(None),
        Some(DirectoryDescriptor::Borrowed(descriptor)) => {
            Ok(Some(DirectoryDescriptor::Borrowed(descriptor)))
        }
        Some(DirectoryDescriptor::Registered(directory)) => map(directory.id())
            .map(|id| Some(DirectoryDescriptor::Registered(Registered::new(id))))
            .ok_or(Branded),
    }
}

impl<'e, S: KernelSource> SyscallOp<'e, 'static, S> {
    /// Build a buffered read with a typed registered position.
    #[must_use]
    pub const fn read(position: IoPosition<'e>, buf: IoBuf<S, Unsubmitted>) -> Self {
        let (target, offset) = position.parts();
        Self::Read { target, buf, offset }
    }

    /// Build a buffered write with a typed registered position.
    #[must_use]
    pub const fn write(position: IoPosition<'e>, buf: IoBuf<S, Unsubmitted>) -> Self {
        let (target, offset) = position.parts();
        Self::Write { target, buf, offset }
    }

    /// Build a vectored read with a typed registered position.
    #[must_use]
    pub const fn readv(
        position: IoPosition<'e>,
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
    ) -> Self {
        let (target, offset) = position.parts();
        Self::Readv { target, bufs, offset }
    }

    /// Build a vectored write with a typed registered position.
    #[must_use]
    pub const fn writev(
        position: IoPosition<'e>,
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
    ) -> Self {
        let (target, offset) = position.parts();
        Self::Writev { target, bufs, offset }
    }
    /// Build a [`ReadDirect`](Self::ReadDirect) with a checked seekable offset.
    #[must_use]
    pub const fn read_direct(
        file: Registered<'e, Seekable>,
        offset: FileOffset,
        buf: IoBuf<S, Unsubmitted>,
    ) -> Self {
        Self::ReadDirect {
            target: TargetDescriptor::Registered(file.id()),
            buf,
            offset: offset.get(),
        }
    }

    /// Build a [`WriteDirect`](Self::WriteDirect) with a checked seekable offset.
    #[must_use]
    pub const fn write_direct(
        file: Registered<'e, Seekable>,
        offset: FileOffset,
        buf: IoBuf<S, Unsubmitted>,
    ) -> Self {
        Self::WriteDirect {
            target: TargetDescriptor::Registered(file.id()),
            buf,
            offset: offset.get(),
        }
    }

    /// Build a [`ReadvDirect`](Self::ReadvDirect) with a checked seekable offset.
    #[must_use]
    pub const fn readv_direct(
        file: Registered<'e, Seekable>,
        offset: FileOffset,
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
    ) -> Self {
        Self::ReadvDirect {
            target: TargetDescriptor::Registered(file.id()),
            bufs,
            offset: offset.get(),
        }
    }

    /// Build a [`WritevDirect`](Self::WritevDirect) with a checked seekable offset.
    #[must_use]
    pub const fn writev_direct(
        file: Registered<'e, Seekable>,
        offset: FileOffset,
        bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV>,
    ) -> Self {
        Self::WritevDirect {
            target: TargetDescriptor::Registered(file.id()),
            bufs,
            offset: offset.get(),
        }
    }
}

impl<'e, 'fd, S: KernelSource> SyscallOp<'e, 'fd, S> {
    /// Prepare a Unix descriptor message for a range named by `source`.
    ///
    /// The operation owns a copy of the descriptor and returns it on
    /// completion. The source keeps ownership of its descriptor. Send the
    /// returned `(offset, len)` through the caller's framing protocol.
    /// This method checks that the extent fits in `u64`. It grants no CPU
    /// access to the range and makes no promise about its contents.
    ///
    /// # Errors
    /// Returns `InvalidInput` if the extent overflows, or the OS error if
    /// duplicating the descriptor fails.
    #[cfg(unix)]
    pub fn send_handle_range(
        target: TargetDescriptor<'e, 'fd>,
        marker: u8,
        source: &(impl crate::buf::HandleSource + ?Sized),
    ) -> Result<(Self, (u64, u64)), Error> {
        let range = Self::checked_handle_range(source)?;
        let handles = core::iter::once(source.descriptor().try_clone_to_owned()?).collect();
        Ok((Self::SendHandles { target, marker, transfer: HandleTransfer::Copy, handles }, range))
    }

    /// Prepare a Windows handle message for a descriptor-backed range.
    ///
    /// The operation owns an ordinary handle copy and returns it on
    /// completion. The source keeps ownership of its handle. Send the
    /// returned `(offset, len)` through the caller's framing protocol.
    /// The process handle requires duplication and query access.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an overflowing extent or the OS error
    /// from duplicating the source handle.
    #[cfg(windows)]
    pub fn send_handle_range_to_process(
        target: TargetDescriptor<'e, 'fd>,
        process: BorrowedDescriptor<'fd>,
        marker: u8,
        source: &(impl crate::buf::HandleSource + ?Sized),
    ) -> Result<(Self, (u64, u64)), Error> {
        let range = Self::checked_handle_range(source)?;
        // Allocate before duplicating, so a refusal creates no handle.
        let slot = crate::fallible::uninit_box()?;
        let handle = OwnedDescriptor::Handle(source.descriptor().try_clone_to_owned()?);
        let handles = Box::write(slot, core::iter::once(handle).collect());
        Ok((
            Self::SendHandles { target, marker, transfer: HandleTransfer::Copy, handles, process },
            range,
        ))
    }

    #[cfg(any(unix, windows))]
    fn checked_handle_range(
        source: &(impl crate::buf::HandleSource + ?Sized),
    ) -> Result<(u64, u64), Error> {
        let offset = source.offset();
        let invalid_extent = Error::new(ErrorKind::InvalidInput);
        let len = u64::try_from(source.capacity()).map_err(|_| invalid_extent)?;
        offset.checked_add(len).ok_or(invalid_extent)?;
        Ok((offset, len))
    }

    /// The same operation under the brand `'b`, if it names nothing of
    /// its engine: no registered descriptor and no reservation's range.
    /// Otherwise hands it back unchanged.
    #[cfg_attr(
        feature = "crypto",
        expect(
            clippy::result_large_err,
            reason = "returns rejected SyscallOp without heap allocation"
        )
    )]
    pub(crate) fn rebrand<'b>(self) -> Result<SyscallOp<'b, 'fd, S>, Self> {
        self.rebrand_with(|_| None)
    }

    /// Rebind registered operands. Any unmapped registration or reservation
    /// returns the original operation.
    #[expect(clippy::too_many_lines, reason = "one arm per operation, exhaustive")]
    #[cfg_attr(
        feature = "crypto",
        expect(
            clippy::result_large_err,
            reason = "returns rejected SyscallOp without heap allocation"
        )
    )]
    pub(crate) fn rebrand_with<'b>(
        self,
        map: impl Fn(ResourceId<'e>) -> Option<ResourceId<'b>>,
    ) -> Result<SyscallOp<'b, 'fd, S>, Self> {
        Ok(match self {
            Self::Read { target, buf, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Read { target, buf, offset });
                };
                SyscallOp::Read { target: t, buf, offset }
            }
            Self::Write { target, buf, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Write { target, buf, offset });
                };
                SyscallOp::Write { target: t, buf, offset }
            }
            Self::ReadDirect { target, buf, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::ReadDirect { target, buf, offset });
                };
                SyscallOp::ReadDirect { target: t, buf, offset }
            }
            Self::WriteDirect { target, buf, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::WriteDirect { target, buf, offset });
                };
                SyscallOp::WriteDirect { target: t, buf, offset }
            }
            Self::Readv { target, bufs, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Readv { target, bufs, offset });
                };
                SyscallOp::Readv { target: t, bufs, offset }
            }
            Self::Writev { target, bufs, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Writev { target, bufs, offset });
                };
                SyscallOp::Writev { target: t, bufs, offset }
            }
            Self::ReadvDirect { target, bufs, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::ReadvDirect { target, bufs, offset });
                };
                SyscallOp::ReadvDirect { target: t, bufs, offset }
            }
            Self::WritevDirect { target, bufs, offset } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::WritevDirect { target, bufs, offset });
                };
                SyscallOp::WritevDirect { target: t, bufs, offset }
            }
            Self::Recv { target, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Recv { target, buf });
                };
                SyscallOp::Recv { target: t, buf }
            }
            Self::Send { target, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Send { target, buf });
                };
                SyscallOp::Send { target: t, buf }
            }
            Self::RecvMsg { target, bufs, control } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RecvMsg { target, bufs, control });
                };
                SyscallOp::RecvMsg { target: t, bufs, control }
            }
            Self::SendMsg {
                target,
                bufs,
                destination,
                packet_info,
                segmentation,
                transmit_time,
            } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SendMsg {
                        target,
                        bufs,
                        destination,
                        packet_info,
                        segmentation,
                        transmit_time,
                    });
                };
                SyscallOp::SendMsg {
                    target: t,
                    bufs,
                    destination,
                    packet_info,
                    segmentation,
                    transmit_time,
                }
            }
            Self::SendMsgZeroCopy {
                target,
                bufs,
                destination,
                packet_info,
                segmentation,
                transmit_time,
            } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SendMsgZeroCopy {
                        target,
                        bufs,
                        destination,
                        packet_info,
                        segmentation,
                        transmit_time,
                    });
                };
                SyscallOp::SendMsgZeroCopy {
                    target: t,
                    bufs,
                    destination,
                    packet_info,
                    segmentation,
                    transmit_time,
                }
            }
            #[cfg(any(unix, windows))]
            Self::SendHandles {
                target,
                marker,
                transfer,
                handles,
                #[cfg(windows)]
                process,
            } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SendHandles {
                        target,
                        marker,
                        transfer,
                        handles,
                        #[cfg(windows)]
                        process,
                    });
                };
                SyscallOp::SendHandles {
                    target: t,
                    marker,
                    transfer,
                    handles,
                    #[cfg(windows)]
                    process,
                }
            }
            #[cfg(unix)]
            Self::RecvHandles { target, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RecvHandles { target, buf });
                };
                SyscallOp::RecvHandles { target: t, buf }
            }
            #[cfg(windows)]
            Self::RecvHandles { receive } => {
                let Some(target) = mapped_target(receive.target, &map) else {
                    return Err(Self::RecvHandles { receive });
                };
                SyscallOp::RecvHandles {
                    receive: crate::net::WinHandleReceive {
                        target,
                        buf: receive.buf,
                        accept_sockets: receive.accept_sockets,
                    },
                }
            }
            Self::SendZeroCopy { target, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SendZeroCopy { target, buf });
                };
                SyscallOp::SendZeroCopy { target: t, buf }
            }
            Self::RecvZeroCopy { target, buf, mode } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RecvZeroCopy { target, buf, mode });
                };
                SyscallOp::RecvZeroCopy { target: t, buf, mode }
            }
            Self::Socket { domain, kind, setup } => SyscallOp::Socket { domain, kind, setup },
            Self::Accept { target, setup } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Accept { target, setup });
                };
                SyscallOp::Accept { target: t, setup }
            }
            Self::Connect { target, address } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Connect { target, address });
                };
                SyscallOp::Connect { target: t, address }
            }
            Self::ConnectWithSetup { target, address, setup } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::ConnectWithSetup { target, address, setup });
                };
                SyscallOp::ConnectWithSetup { target: t, address, setup }
            }
            Self::Bind { target, address } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Bind { target, address });
                };
                SyscallOp::Bind { target: t, address }
            }
            Self::Listen { target, backlog } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Listen { target, backlog });
                };
                SyscallOp::Listen { target: t, backlog }
            }
            Self::SetOption { target, option } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SetOption { target, option });
                };
                SyscallOp::SetOption { target: t, option }
            }
            #[cfg(feature = "crypto")]
            Self::AeadSeal { key, nonce, aad, src, dst } => {
                SyscallOp::AeadSeal { key, nonce, aad, src, dst }
            }
            #[cfg(feature = "crypto")]
            Self::AeadOpen { key, nonce, aad, src, dst } => {
                SyscallOp::AeadOpen { key, nonce, aad, src, dst }
            }
            #[cfg(feature = "crypto")]
            Self::Hash { algorithm, buf } => SyscallOp::Hash { algorithm, buf },
            #[cfg(feature = "compression")]
            Self::Compress { config, src, dst } => SyscallOp::Compress { config, src, dst },
            #[cfg(feature = "compression")]
            Self::Decompress { config, src, dst } => SyscallOp::Decompress { config, src, dst },
            #[cfg(feature = "checksum")]
            Self::Checksum { algorithm, buf } => SyscallOp::Checksum { algorithm, buf },
            #[cfg(feature = "crypto")]
            Self::Mac { key, buf, dst } => SyscallOp::Mac { key, buf, dst },
            #[cfg(feature = "crypto")]
            Self::Kdf { key, params, dst } => SyscallOp::Kdf { key, params, dst },
            #[cfg(feature = "crypto")]
            Self::Sign { key, src, dst } => SyscallOp::Sign { key, src, dst },
            #[cfg(feature = "crypto")]
            Self::Verify { key, message, signature } => {
                SyscallOp::Verify { key, message, signature }
            }
            #[cfg(feature = "crypto")]
            Self::KeyExchange { secret, peer, dst } => SyscallOp::KeyExchange { secret, peer, dst },
            #[cfg(feature = "crypto")]
            Self::AsymmetricSeal { recipient, info, aad, src, dst } => {
                SyscallOp::AsymmetricSeal { recipient, info, aad, src, dst }
            }
            #[cfg(feature = "crypto")]
            Self::AsymmetricOpen { recipient, info, aad, src, dst } => {
                SyscallOp::AsymmetricOpen { recipient, info, aad, src, dst }
            }
            Self::Shutdown { target, how } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Shutdown { target, how });
                };
                SyscallOp::Shutdown { target: t, how }
            }
            Self::WatchVnode { target, events } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::WatchVnode { target, events });
                };
                SyscallOp::WatchVnode { target: t, events }
            }
            Self::PollReady { target, interest } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::PollReady { target, interest });
                };
                SyscallOp::PollReady { target: t, interest }
            }
            Self::FenceWait { target } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::FenceWait { target });
                };
                SyscallOp::FenceWait { target: t }
            }
            Self::SerialDrain { target } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SerialDrain { target });
                };
                SyscallOp::SerialDrain { target: t }
            }
            Self::SerialWait { target, events } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SerialWait { target, events });
                };
                SyscallOp::SerialWait { target: t, events }
            }
            Self::OpenAt { dir, path, access, disposition, setup } => {
                let Ok(d) = mapped_dir(dir, &map) else {
                    return Err(Self::OpenAt { dir, path, access, disposition, setup });
                };
                SyscallOp::OpenAt { dir: d, path, access, disposition, setup }
            }
            Self::Close { descriptor } => SyscallOp::Close { descriptor },
            Self::Statx { dir, path, symlinks, buf } => {
                let Ok(d) = mapped_dir(dir, &map) else {
                    return Err(Self::Statx { dir, path, symlinks, buf });
                };
                SyscallOp::Statx { dir: d, path, symlinks, buf }
            }
            Self::MkdirAt { dir, path } => {
                let Ok(d) = mapped_dir(dir, &map) else { return Err(Self::MkdirAt { dir, path }) };
                SyscallOp::MkdirAt { dir: d, path }
            }
            Self::UnlinkAt { dir, path, kind } => {
                let Ok(d) = mapped_dir(dir, &map) else {
                    return Err(Self::UnlinkAt { dir, path, kind });
                };
                SyscallOp::UnlinkAt { dir: d, path, kind }
            }
            Self::RenameAt { from_dir, from, to_dir, to } => {
                let (Ok(f), Ok(t)) = (mapped_dir(from_dir, &map), mapped_dir(to_dir, &map)) else {
                    return Err(Self::RenameAt { from_dir, from, to_dir, to });
                };
                SyscallOp::RenameAt { from_dir: f, from, to_dir: t, to }
            }
            Self::Truncate { target, len } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Truncate { target, len });
                };
                SyscallOp::Truncate { target: t, len }
            }
            Self::SymlinkAt { target, dir, link } => {
                let Ok(d) = mapped_dir(dir, &map) else {
                    return Err(Self::SymlinkAt { target, dir, link });
                };
                SyscallOp::SymlinkAt { target, dir: d, link }
            }
            Self::LinkAt { old_dir, old_path, new_dir, new_path, symlinks } => {
                let (Ok(o), Ok(n)) = (mapped_dir(old_dir, &map), mapped_dir(new_dir, &map)) else {
                    return Err(Self::LinkAt { old_dir, old_path, new_dir, new_path, symlinks });
                };
                SyscallOp::LinkAt { old_dir: o, old_path, new_dir: n, new_path, symlinks }
            }
            Self::FileAdvise { target, offset, len, advice } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::FileAdvise { target, offset, len, advice });
                };
                SyscallOp::FileAdvise { target: t, offset, len, advice }
            }
            Self::SyncFileRange { target, offset, len, flags } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SyncFileRange { target, offset, len, flags });
                };
                SyscallOp::SyncFileRange { target: t, offset, len, flags }
            }
            Self::GetXattr { path, name, buf } => SyscallOp::GetXattr { path, name, buf },
            Self::SetXattr { path, name, value, flags } => {
                SyscallOp::SetXattr { path, name, value, flags }
            }
            Self::FGetXattr { target, name, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::FGetXattr { target, name, buf });
                };
                SyscallOp::FGetXattr { target: t, name, buf }
            }
            Self::FSetXattr { target, name, value, flags } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::FSetXattr { target, name, value, flags });
                };
                SyscallOp::FSetXattr { target: t, name, value, flags }
            }
            Self::FsSync { target, data_only } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::FsSync { target, data_only });
                };
                SyscallOp::FsSync { target: t, data_only }
            }
            Self::LockFile { target, mode, range, wait } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::LockFile { target, mode, range, wait });
                };
                SyscallOp::LockFile { target: t, mode, range, wait }
            }
            Self::UnlockFile { target, range } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::UnlockFile { target, range });
                };
                SyscallOp::UnlockFile { target: t, range }
            }
            Self::SerialControl { target, control } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::SerialControl { target, control });
                };
                SyscallOp::SerialControl { target: t, control }
            }
            Self::I2cControl { target, control } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::I2cControl { target, control });
                };
                SyscallOp::I2cControl { target: t, control }
            }
            Self::PipeConnect { target } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::PipeConnect { target });
                };
                SyscallOp::PipeConnect { target: t }
            }
            Self::PipeDisconnect { target } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::PipeDisconnect { target });
                };
                SyscallOp::PipeDisconnect { target: t }
            }
            Self::RawFcntl { target, call } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RawFcntl { target, call });
                };
                SyscallOp::RawFcntl { target: t, call }
            }
            Self::RawIoctl { target, call } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RawIoctl { target, call });
                };
                SyscallOp::RawIoctl { target: t, call }
            }
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(call) => {
                let Some(target) = mapped_target(call.target, &map) else {
                    return Err(Self::DeviceIoControl(call));
                };
                SyscallOp::DeviceIoControl(crate::hazmat::DeviceControl {
                    target,
                    code: call.code,
                    out: call.out,
                })
            }
            Self::RawUringCmd { target, cmd, buf } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::RawUringCmd { target, cmd, buf });
                };
                SyscallOp::RawUringCmd { target: t, cmd, buf }
            }
            Self::Fallocate { target, offset, len, mode } => {
                let Some(t) = mapped_target(target, &map) else {
                    return Err(Self::Fallocate { target, offset, len, mode });
                };
                SyscallOp::Fallocate { target: t, offset, len, mode }
            }
            Self::Splice { from, from_offset, to, to_offset, len } => {
                let (Some(f), Some(t)) = (mapped_target(from, &map), mapped_target(to, &map))
                else {
                    return Err(Self::Splice { from, from_offset, to, to_offset, len });
                };
                SyscallOp::Splice { from: f, from_offset, to: t, to_offset, len }
            }
            Self::Tee { from, to, len } => {
                let (Some(f), Some(t)) = (mapped_target(from, &map), mapped_target(to, &map))
                else {
                    return Err(Self::Tee { from, to, len });
                };
                SyscallOp::Tee { from: f, to: t, len }
            }
            Self::CopyFileRange { from, from_offset, to, to_offset, len } => {
                let (Some(f), Some(t)) = (mapped_target(from, &map), mapped_target(to, &map))
                else {
                    return Err(Self::CopyFileRange { from, from_offset, to, to_offset, len });
                };
                SyscallOp::CopyFileRange { from: f, from_offset, to: t, to_offset, len }
            }
            Self::Transfer { from, to, len } => {
                let (Ok(mapped_from), Ok(mapped_to)) = (from.mapped(&map), to.mapped(&map)) else {
                    return Err(Self::Transfer { from, to, len });
                };
                SyscallOp::Transfer {
                    from: from.rebuild(mapped_from),
                    to: to.rebuild(mapped_to),
                    len,
                }
            }
            Self::MemAdvise { buf, advice, vouch } => SyscallOp::MemAdvise { buf, advice, vouch },
            op @ (Self::VmCommit { .. }
            | Self::VmDecommit { .. }
            | Self::MemMap { .. }
            | Self::MemUnmap { .. }) => return Err(op),
            Self::Timeout { duration } => SyscallOp::Timeout { duration },
            Self::LinkTimeout { duration } => SyscallOp::LinkTimeout { duration },
            Self::SignalWait { buf } => SyscallOp::SignalWait { buf },
            Self::Pipe { setup } => SyscallOp::Pipe { setup },
            Self::WaitChild { child, mode } => SyscallOp::WaitChild { child, mode },
            Self::Spawn { command } => SyscallOp::Spawn { command },
            Self::FutexWait { word, expected } => SyscallOp::FutexWait { word, expected },
            Self::FutexWake { word, max_waiters } => SyscallOp::FutexWake { word, max_waiters },
            Self::ResolveDns { host, port, family, buf } => {
                SyscallOp::ResolveDns { host, port, family, buf }
            }
        })
    }

    /// Every registered descriptor the operation names, at most two: what
    /// [`Engine::detach`](crate::engine::Engine::detach) waits for while
    /// the operation is in flight.
    pub(crate) const fn registrations(&self) -> [Option<ResourceId<'e>>; 2] {
        if let Self::Transfer { from, to, .. } = self {
            return [to.registration(), from.registration()];
        }
        let second = match self {
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => None,
            #[cfg(any(unix, windows))]
            Self::SendHandles { .. } | Self::RecvHandles { .. } => None,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash { .. }
            | Self::Mac { .. }
            | Self::Kdf { .. }
            | Self::Sign { .. }
            | Self::Verify { .. }
            | Self::KeyExchange { .. }
            | Self::AsymmetricSeal { .. }
            | Self::AsymmetricOpen { .. } => None,
            #[cfg(feature = "compression")]
            Self::Compress { .. } | Self::Decompress { .. } => None,
            #[cfg(feature = "checksum")]
            Self::Checksum { .. } => None,
            Self::Splice { from, .. }
            | Self::Tee { from, .. }
            | Self::CopyFileRange { from, .. } => Some(*from),
            Self::RenameAt { to_dir: Some(dir), .. } | Self::LinkAt { new_dir: Some(dir), .. } => {
                Some(dir.as_target())
            }
            // Returned above.
            Self::Transfer { .. }
            | Self::RenameAt { to_dir: None, .. }
            | Self::LinkAt { new_dir: None, .. }
            | Self::Truncate { .. }
            | Self::SymlinkAt { .. }
            | Self::FileAdvise { .. }
            | Self::SyncFileRange { .. }
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::Read { .. }
            | Self::Write { .. }
            | Self::ReadDirect { .. }
            | Self::WriteDirect { .. }
            | Self::Readv { .. }
            | Self::Writev { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Recv { .. }
            | Self::Send { .. }
            | Self::SendMsg { .. }
            | Self::RecvMsg { .. }
            | Self::SendZeroCopy { .. }
            | Self::SendMsgZeroCopy { .. }
            | Self::RecvZeroCopy { .. }
            | Self::Socket { .. }
            | Self::Accept { .. }
            | Self::Connect { .. }
            | Self::ConnectWithSetup { .. }
            | Self::Bind { .. }
            | Self::Listen { .. }
            | Self::SetOption { .. }
            | Self::Shutdown { .. }
            | Self::PipeConnect { .. }
            | Self::PipeDisconnect { .. }
            | Self::LockFile { .. }
            | Self::UnlockFile { .. }
            | Self::SerialControl { .. }
            | Self::I2cControl { .. }
            | Self::PollReady { .. }
            | Self::FenceWait { .. }
            | Self::SerialDrain { .. }
            | Self::SerialWait { .. }
            | Self::WatchVnode { .. }
            | Self::OpenAt { .. }
            | Self::Close { .. }
            | Self::Statx { .. }
            | Self::MkdirAt { .. }
            | Self::UnlinkAt { .. }
            | Self::FsSync { .. }
            | Self::RawFcntl { .. }
            | Self::RawIoctl { .. }
            | Self::RawUringCmd { .. }
            | Self::Fallocate { .. }
            | Self::MemAdvise { .. }
            | Self::VmCommit { .. }
            | Self::VmDecommit { .. }
            | Self::MemMap { .. }
            | Self::MemUnmap { .. }
            | Self::Timeout { .. }
            | Self::LinkTimeout { .. }
            | Self::SignalWait { .. }
            | Self::Pipe { .. }
            | Self::WaitChild { .. }
            | Self::Spawn { .. }
            | Self::FutexWait { .. }
            | Self::FutexWake { .. }
            | Self::ResolveDns { .. } => None,
        };
        [registered(self.target()), registered(second)]
    }

    /// What the operation acts on, if anything: for a path operation, the
    /// directory its (first) path is resolved in.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
    )]
    #[must_use]
    pub const fn target(&self) -> Option<TargetDescriptor<'e, 'fd>> {
        match self {
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(call) => Some(call.target),
            #[cfg(any(unix, windows))]
            Self::SendHandles { target, .. } => Some(*target),
            #[cfg(unix)]
            Self::RecvHandles { target, .. } => Some(*target),
            #[cfg(windows)]
            Self::RecvHandles { receive } => Some(receive.target),
            Self::Read { target, .. }
            | Self::Write { target, .. }
            | Self::ReadDirect { target, .. }
            | Self::WriteDirect { target, .. }
            | Self::Readv { target, .. }
            | Self::Writev { target, .. }
            | Self::ReadvDirect { target, .. }
            | Self::WritevDirect { target, .. }
            | Self::Recv { target, .. }
            | Self::Send { target, .. }
            | Self::SendMsg { target, .. }
            | Self::RecvMsg { target, .. }
            | Self::SendZeroCopy { target, .. }
            | Self::SendMsgZeroCopy { target, .. }
            | Self::RecvZeroCopy { target, .. }
            | Self::Accept { target, .. }
            | Self::Connect { target, .. }
            | Self::ConnectWithSetup { target, .. }
            | Self::Bind { target, .. }
            | Self::Listen { target, .. }
            | Self::SetOption { target, .. }
            | Self::Shutdown { target, .. }
            | Self::PipeConnect { target }
            | Self::PipeDisconnect { target }
            | Self::LockFile { target, .. }
            | Self::UnlockFile { target, .. }
            | Self::SerialControl { target, .. }
            | Self::I2cControl { target, .. }
            | Self::PollReady { target, .. }
            | Self::FenceWait { target }
            | Self::SerialDrain { target }
            | Self::SerialWait { target, .. }
            | Self::WatchVnode { target, .. }
            | Self::FsSync { target, .. }
            | Self::Truncate { target, .. }
            | Self::FileAdvise { target, .. }
            | Self::SyncFileRange { target, .. }
            | Self::FGetXattr { target, .. }
            | Self::FSetXattr { target, .. }
            | Self::RawFcntl { target, .. }
            | Self::RawIoctl { target, .. }
            | Self::RawUringCmd { target, .. }
            | Self::Fallocate { target, .. }
            | Self::MemMap { target, .. } => Some(*target),
            // The output: what `splice(2)` and `tee(2)` name first.
            Self::Splice { to, .. } | Self::Tee { to, .. } | Self::CopyFileRange { to, .. } => {
                Some(*to)
            }
            Self::OpenAt { dir, .. }
            | Self::Statx { dir, .. }
            | Self::MkdirAt { dir, .. }
            | Self::UnlinkAt { dir, .. }
            | Self::SymlinkAt { dir, .. } => match dir {
                Some(dir) => Some(dir.as_target()),
                None => None,
            },
            Self::RenameAt { from_dir, .. } | Self::LinkAt { old_dir: from_dir, .. } => {
                match from_dir {
                    Some(dir) => Some(dir.as_target()),
                    None => None,
                }
            }
            // The destination's descriptor, else the source's.
            Self::Transfer { from, to, .. } => match to.registration() {
                Some(id) => Some(TargetDescriptor::Registered(id)),
                None => match from.registration() {
                    Some(id) => Some(TargetDescriptor::Registered(id)),
                    None => None,
                },
            },
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash { .. }
            | Self::Mac { .. }
            | Self::Kdf { .. }
            | Self::Sign { .. }
            | Self::Verify { .. }
            | Self::KeyExchange { .. }
            | Self::AsymmetricSeal { .. }
            | Self::AsymmetricOpen { .. } => None,
            #[cfg(feature = "compression")]
            Self::Compress { .. } | Self::Decompress { .. } => None,
            #[cfg(feature = "checksum")]
            Self::Checksum { .. } => None,
            // A descriptor being closed is owned, not targeted.
            Self::Socket { .. }
            | Self::Close { .. }
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::MemAdvise { .. }
            | Self::VmCommit { .. }
            | Self::VmDecommit { .. }
            | Self::MemUnmap { .. }
            | Self::Timeout { .. }
            | Self::LinkTimeout { .. }
            | Self::SignalWait { .. }
            | Self::Pipe { .. }
            | Self::WaitChild { .. }
            | Self::Spawn { .. }
            | Self::FutexWait { .. }
            | Self::FutexWake { .. }
            | Self::ResolveDns { .. } => None,
        }
    }

    /// The payload-free kind of this operation.
    #[expect(clippy::too_many_lines, reason = "one kind per operation")]
    #[must_use]
    pub const fn kind(&self) -> SyscallOpKind {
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
            Self::Send { .. } => SyscallOpKind::Send,
            Self::SendMsg { .. } => SyscallOpKind::SendMsg,
            Self::SendZeroCopy { .. } => SyscallOpKind::SendZeroCopy,
            Self::SendMsgZeroCopy { .. } => SyscallOpKind::SendMsgZeroCopy,
            Self::RecvZeroCopy { .. } => SyscallOpKind::RecvZeroCopy,
            #[cfg(any(unix, windows))]
            Self::SendHandles { .. } => SyscallOpKind::SendHandles,
            #[cfg(any(unix, windows))]
            Self::RecvHandles { .. } => SyscallOpKind::RecvHandles,
            Self::Socket { .. } => SyscallOpKind::Socket,
            Self::Accept { .. } => SyscallOpKind::Accept,
            Self::Connect { .. } | Self::ConnectWithSetup { .. } => SyscallOpKind::Connect,
            Self::Bind { .. } => SyscallOpKind::Bind,
            Self::Listen { .. } => SyscallOpKind::Listen,
            Self::SetOption { .. } => SyscallOpKind::SetOption,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. } => SyscallOpKind::AeadEncrypt,
            #[cfg(feature = "crypto")]
            Self::AeadOpen { .. } => SyscallOpKind::AeadDecrypt,
            #[cfg(feature = "crypto")]
            Self::Hash { .. } => SyscallOpKind::Hash,
            #[cfg(feature = "compression")]
            Self::Compress { .. } => SyscallOpKind::Compress,
            #[cfg(feature = "compression")]
            Self::Decompress { .. } => SyscallOpKind::Decompress,
            #[cfg(feature = "checksum")]
            Self::Checksum { .. } => SyscallOpKind::Checksum,
            #[cfg(feature = "crypto")]
            Self::Mac { .. } => SyscallOpKind::Mac,
            #[cfg(feature = "crypto")]
            Self::Kdf { .. } => SyscallOpKind::Kdf,
            #[cfg(feature = "crypto")]
            Self::Sign { .. } => SyscallOpKind::Sign,
            #[cfg(feature = "crypto")]
            Self::Verify { .. } => SyscallOpKind::Verify,
            #[cfg(feature = "crypto")]
            Self::KeyExchange { .. } => SyscallOpKind::KeyExchange,
            #[cfg(feature = "crypto")]
            Self::AsymmetricSeal { .. } => SyscallOpKind::AsymmetricSeal,
            #[cfg(feature = "crypto")]
            Self::AsymmetricOpen { .. } => SyscallOpKind::AsymmetricOpen,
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
            Self::UnlinkAt { .. } => SyscallOpKind::UnlinkAt,
            Self::RenameAt { .. } => SyscallOpKind::RenameAt,
            Self::Truncate { .. } => SyscallOpKind::Truncate,
            Self::SymlinkAt { .. } => SyscallOpKind::SymlinkAt,
            Self::LinkAt { .. } => SyscallOpKind::LinkAt,
            Self::FileAdvise { .. } => SyscallOpKind::FileAdvise,
            Self::SyncFileRange { .. } => SyscallOpKind::SyncFileRange,
            Self::GetXattr { .. } => SyscallOpKind::GetXattr,
            Self::SetXattr { .. } => SyscallOpKind::SetXattr,
            Self::FGetXattr { .. } => SyscallOpKind::FGetXattr,
            Self::FSetXattr { .. } => SyscallOpKind::FSetXattr,
            Self::FsSync { .. } => SyscallOpKind::FsSync,
            Self::RawFcntl { .. } => SyscallOpKind::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => SyscallOpKind::RawIoctl,
            Self::RawIoctl { .. } => SyscallOpKind::RawIoctl,
            Self::RawUringCmd { .. } => SyscallOpKind::RawUringCmd,
            Self::Fallocate { .. } => SyscallOpKind::Fallocate,
            Self::Splice { .. } => SyscallOpKind::Splice,
            Self::Tee { .. } => SyscallOpKind::Tee,
            Self::CopyFileRange { .. } => SyscallOpKind::CopyFileRange,
            Self::Transfer { .. } => SyscallOpKind::Transfer,
            Self::MemAdvise { .. } => SyscallOpKind::MemAdvise,
            Self::VmCommit { .. } => SyscallOpKind::VmCommit,
            Self::VmDecommit { .. } => SyscallOpKind::VmDecommit,
            Self::MemMap { .. } => SyscallOpKind::MemMap,
            Self::MemUnmap { .. } => SyscallOpKind::MemUnmap,
            Self::Timeout { .. } => SyscallOpKind::Timeout,
            Self::LinkTimeout { .. } => SyscallOpKind::LinkTimeout,
            Self::SignalWait { .. } => SyscallOpKind::SignalWait,
            Self::Pipe { .. } => SyscallOpKind::Pipe,
            Self::WaitChild { .. } => SyscallOpKind::WaitChild,
            Self::Spawn { .. } => SyscallOpKind::Spawn,
            Self::FutexWait { .. } => SyscallOpKind::FutexWait,
            Self::FutexWake { .. } => SyscallOpKind::FutexWake,
            Self::ResolveDns { .. } => SyscallOpKind::ResolveDns,
        }
    }
}

bitflags::bitflags! {
    /// What can happen to a watched file ([`SyscallOp::WatchVnode`]). The
    /// bits are the `NOTE_*` values of `sys/event.h`, which FreeBSD and
    /// Apple share. `docs/quirks.md` says which change reports which
    /// event.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct VnodeEvents: u32 {
        /// A name of the file was removed (`NOTE_DELETE`); it may still
        /// have others.
        const DELETE = 0x1;
        /// The contents changed (`NOTE_WRITE`), or for a directory, an
        /// entry was added or removed.
        const WRITE = 0x2;
        /// A write grew the file (`NOTE_EXTEND`).
        const EXTEND = 0x4;
        /// The attributes changed (`NOTE_ATTRIB`), including the size set
        /// by a truncation in either direction.
        const ATTRIB = 0x8;
        /// The link count went up (`NOTE_LINK`).
        const LINK = 0x10;
        /// The file was renamed (`NOTE_RENAME`).
        const RENAME = 0x20;
        /// The file system was unmounted or access revoked
        /// (`NOTE_REVOKE`).
        const REVOKE = 0x40;
    }
}

bitflags::bitflags! {
    /// The conditions a [`SyscallOp::PollReady`] waits for. The bits are
    /// those of `poll(2)`'s `events`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PollInterest: u32 {
        /// A read would not wait (`POLLIN`).
        const IN = 0x1;
        /// Priority data, such as TCP out-of-band data or a changed sysfs
        /// attribute (`POLLPRI`).
        const PRI = 0x2;
        /// A write would not wait (`POLLOUT`).
        const OUT = 0x4;
    }
}

bitflags::bitflags! {
    /// What a [`SyscallOp::PollReady`] saw. The bits are those of
    /// `poll(2)`'s `revents`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PollEvents: u32 {
        /// A read would not wait (`POLLIN`).
        const IN = 0x1;
        /// Priority data (`POLLPRI`).
        const PRI = 0x2;
        /// A write would not wait (`POLLOUT`).
        const OUT = 0x4;
        /// The descriptor has an error (`POLLERR`), such as a pipe whose
        /// reader is gone.
        const ERR = 0x8;
        /// The other end hung up (`POLLHUP`). Data may be left to read.
        const HUP = 0x10;
    }
}

bitflags::bitflags! {
    /// Events of a serial line, for [`SyscallOp::SerialWait`]. The bits are those of
    /// Windows' `WaitCommEvent`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SerialEvents: u32 {
        /// A byte arrived (`EV_RXCHAR`).
        const INPUT = 0x1;
        /// The last byte to send left the buffer (`EV_TXEMPTY`).
        const OUTPUT_EMPTY = 0x4;
        /// Clear to send changed (`EV_CTS`).
        const CTS = 0x8;
        /// Data set ready changed (`EV_DSR`).
        const DSR = 0x10;
        /// Carrier detect changed (`EV_RLSD`).
        const CARRIER = 0x20;
        /// The peer sent a break (`EV_BREAK`).
        const BREAK = 0x40;
        /// A byte arrived broken or was lost (`EV_ERR`).
        const ERROR = 0x80;
        /// The line rang (`EV_RING`), or stopped to.
        const RING = 0x100;
    }
}

/// What an operation hands back once the kernel is done with it.
#[derive(Debug)]
pub enum Done<S: KernelSource> {
    /// The read buffer; its `len` is the number of bytes received (zero on
    /// failure).
    Read(IoBuf<S, Completed>),
    /// The write buffer, unchanged.
    Write(IoBuf<S, Completed>),
    /// The direct read buffer; its `len` is the number of bytes received
    /// (zero on failure).
    ReadDirect(IoBuf<S, Completed>),
    /// The direct write buffer, unchanged.
    WriteDirect(IoBuf<S, Completed>),
    /// The read buffers, filled sequentially up to each segment's
    /// `capacity()` across the bytes transferred (zero on failure or past the
    /// transferred prefix).
    Readv(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The write buffers, each `len` unchanged.
    Writev(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The direct read buffers, filled sequentially up to each segment's
    /// `capacity()` across the bytes transferred (zero on failure or past the
    /// transferred prefix).
    ReadvDirect(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The direct write buffers, each `len` unchanged.
    WritevDirect(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The receive buffer; its `len` is the number of bytes received.
    Recv(IoBuf<S, Completed>),
    /// The send buffer, unchanged.
    Send(IoBuf<S, Completed>),
    /// The datagram's source buffers, in their original order and state.
    SendMsg(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The receive buffers with their initialized lengths and optional metadata.
    RecvMsg {
        /// The payload segments, filled from first to last.
        bufs: heapless::Vec<IoBuf<S, Completed>, MAX_IOV>,
        /// Metadata on success. Absent on failure or cancellation before receipt.
        message: Option<crate::net::ReceivedMessage>,
    },
    /// The send buffer, unchanged, once the kernel no longer reads it.
    SendZeroCopy(IoBuf<S, Completed>),
    /// The source segments, returned unchanged after the kernel's release.
    SendMsgZeroCopy(heapless::Vec<IoBuf<S, Completed>, MAX_IOV>),
    /// The receive buffer; its `len` is the number of bytes received.
    RecvZeroCopy(IoBuf<S, Completed>),
    #[cfg(unix)]
    /// The descriptors transmitted by copy, returned on every outcome.
    SendHandles(HandleList),
    #[cfg(windows)]
    /// The original handle list and its allocation, returned on every outcome.
    SendHandles(Box<HandleList>),
    #[cfg(any(unix, windows))]
    /// The receive buffer, empty after cancellation or syscall failure.
    RecvHandles(crate::net::HandleBuf),
    /// The new socket, or `None` if the operation failed or was cancelled
    /// before creating one.
    Socket(Option<OwnedDescriptor>),
    /// The accepted connection's socket, or `None` if the operation failed
    /// or was cancelled before accepting one.
    Accept(Option<OwnedDescriptor>),
    /// Nothing to return.
    Connect,
    /// Nothing to return.
    Bind,
    /// Nothing to return.
    Listen,
    /// Nothing to return.
    SetOption,
    /// Nothing to return.
    Shutdown,
    /// Nothing to return; a client is connected.
    PipeConnect,
    /// Nothing to return.
    PipeDisconnect,
    /// The events that ended the watch, never empty, or `None` if it
    /// failed or was cancelled. Only requested events and
    /// [`VnodeEvents::REVOKE`] appear.
    WatchVnode(Option<VnodeEvents>),
    /// The conditions seen, on success.
    PollReady(Option<PollEvents>),
    /// The fence signalled, if the outcome is success.
    FenceWait,
    /// Everything written to the terminal device was sent, if the outcome is
    /// success.
    SerialDrain,
    /// What happened on the serial line. `None` after a failure, and if something
    /// else ended the wait with no event.
    SerialWait(Option<SerialEvents>),
    /// A closure of [`Engine::offload`](crate::engine::Engine::offload) ended. Its result
    /// is in the ticket's [`output`](crate::offload::OffloadTicket::output).
    Offload,
    /// The opened file, or `None` if the operation failed or was cancelled
    /// before opening it, and the path, for reuse.
    OpenAt {
        /// The new descriptor, or `None` on failure, cancellation before
        /// creation, or a graph-owned handoff from `OpBuilder::open_seekable`.
        file: Option<OwnedDescriptor>,
        /// The path.
        path: KernelPath,
    },
    /// The descriptor after cancellation before the native close or a failed
    /// Windows close. Otherwise `None`.
    Close(Option<OwnedDescriptor>),
    /// What was found out, or `None` if the operation failed or was
    /// cancelled, and the path and buffer, for reuse.
    Statx {
        /// The file's metadata.
        metadata: Option<Metadata>,
        /// The path.
        path: KernelPath,
        /// The buffer.
        buf: MetadataBuf,
    },
    /// The path, for reuse.
    MkdirAt(KernelPath),
    /// The path, for reuse.
    UnlinkAt(KernelPath),
    /// The paths, for reuse.
    RenameAt {
        /// The old name.
        from: KernelPath,
        /// The new name.
        to: KernelPath,
    },
    /// Nothing to return.
    Truncate,
    /// The paths, for reuse.
    SymlinkAt {
        /// The link target text.
        target: KernelPath,
        /// The created link path.
        link: KernelPath,
    },
    /// The paths, for reuse.
    LinkAt {
        /// The existing entry path.
        old_path: KernelPath,
        /// The new hard link path.
        new_path: KernelPath,
    },
    /// Nothing to return.
    FileAdvise,
    /// Nothing to return.
    SyncFileRange,
    /// The path, attribute name and buffer (advanced to bytes read on success).
    GetXattr {
        /// The file path.
        path: KernelPath,
        /// The attribute name.
        name: KernelPath,
        /// The buffer holding the attribute value.
        buf: IoBuf<S, Completed>,
    },
    /// The path, attribute name and value buffer, for reuse.
    SetXattr {
        /// The file path.
        path: KernelPath,
        /// The attribute name.
        name: KernelPath,
        /// The value buffer.
        value: IoBuf<S, Completed>,
    },
    /// The attribute name and buffer (advanced to bytes read on success).
    FGetXattr {
        /// The attribute name.
        name: KernelPath,
        /// The buffer holding the attribute value.
        buf: IoBuf<S, Completed>,
    },
    /// The attribute name and value buffer, for reuse.
    FSetXattr {
        /// The attribute name.
        name: KernelPath,
        /// The value buffer.
        value: IoBuf<S, Completed>,
    },
    /// Nothing to return; the lock is held.
    LockFile,
    /// Nothing to return.
    UnlockFile,
    /// Nothing to return.
    SerialControl,
    /// Nothing to return; the outcome's count is the adapter's function
    /// bits, the byte or word read, or zero.
    I2cControl,
    /// Nothing to return.
    FsSync,
    /// Nothing to return; the outcome's count is the command's return
    /// value.
    RawFcntl,
    /// Nothing to return; the outcome's count is the request's return
    /// value.
    RawIoctl,
    #[cfg(all(windows, charon_hazmat))]
    /// The output buffer with two initialized bytes on success. Failure
    /// and cancellation return the buffer with zero initialized bytes.
    DeviceIoControl(IoBuf<S, Completed>),
    /// The buffer, if there was one, its `len` unchanged; the outcome's
    /// count is the command's result.
    RawUringCmd(Option<IoBuf<S, Completed>>),
    /// Nothing to return.
    Fallocate,
    /// Nothing to return; the outcome counts the bytes moved.
    Splice,
    /// Nothing to return; the outcome counts the bytes copied.
    Tee,
    /// Nothing to return; the outcome counts the bytes copied.
    CopyFileRange,
    /// The buffer end, if there was one: a source unchanged, a
    /// destination with its `len` set to the bytes received.
    Transfer(Option<IoBuf<S, Completed>>),
    /// Both ends of a [`SyscallOp::Transfer`] between two buffers: the
    /// source unchanged, the destination with its `len` set to the bytes
    /// copied.
    TransferBuffers {
        /// The buffer copied from.
        from: IoBuf<S, Completed>,
        /// The buffer copied into.
        to: IoBuf<S, Completed>,
    },
    /// A graph node whose buffer stayed inside the engine:
    /// nothing to return; `outcome` carries the bytes moved.
    Handoff,
    /// A caller-supplied buffer returned unchanged after a graph TLS encrypt
    /// or send stage completed.
    #[cfg(feature = "crypto")]
    Buffer(IoBuf<S, Completed>),
    /// Both buffers of a standalone [`SyscallOp::AeadSeal`] or
    /// [`SyscallOp::AeadOpen`]: `src` unchanged, `dst` filled on success and
    /// zeroized (with `len == 0`) on authentication failure.
    #[cfg(feature = "crypto")]
    Aead {
        /// Source buffer.
        src: IoBuf<S, Completed>,
        /// Destination buffer.
        dst: IoBuf<S, Completed>,
    },
    /// Input buffer and computed digest from [`SyscallOp::Hash`].
    #[cfg(feature = "crypto")]
    Hash {
        /// Input buffer, unchanged.
        buf: IoBuf<S, Completed>,
        /// Computed digest on success, or `None` on failure / cancellation.
        digest: Option<crate::crypto::Digest>,
    },
    /// Computed digest from an [`OpBuilder::hash`](crate::graph::OpBuilder::hash)
    /// graph handoff stage.
    #[cfg(feature = "crypto")]
    HandoffDigest(Option<crate::crypto::Digest>),
    /// Computed checksum from an [`OpBuilder::checksum`](crate::graph::OpBuilder::checksum)
    /// graph handoff stage.
    #[cfg(feature = "checksum")]
    HandoffChecksum(Option<crate::checksum::Checksum>),
    /// Both buffers of a standalone [`SyscallOp::Compress`] or
    /// [`SyscallOp::Decompress`]: `src` unchanged, `dst` filled on success.
    #[cfg(feature = "compression")]
    Transform {
        /// Source buffer.
        src: IoBuf<S, Completed>,
        /// Destination buffer.
        dst: IoBuf<S, Completed>,
    },
    /// Input buffer and computed non-cryptographic checksum from
    /// [`SyscallOp::Checksum`].
    #[cfg(feature = "checksum")]
    Checksum {
        /// Input buffer, unchanged.
        buf: IoBuf<S, Completed>,
        /// Computed checksum on success, or `None` on failure / cancellation.
        checksum: Option<crate::checksum::Checksum>,
    },
    /// Both buffers of a standalone [`SyscallOp::Mac`], [`SyscallOp::Sign`],
    /// [`SyscallOp::KeyExchange`], [`SyscallOp::AsymmetricSeal`], or
    /// [`SyscallOp::AsymmetricOpen`]: `src` unchanged, `dst` filled on success
    /// (and zeroized on failure/cancellation).
    #[cfg(feature = "crypto")]
    CryptoPair {
        /// Source/peer/message buffer.
        src: IoBuf<S, Completed>,
        /// Destination buffer.
        dst: IoBuf<S, Completed>,
    },
    /// Derived key output buffer from [`SyscallOp::Kdf`].
    #[cfg(feature = "crypto")]
    Kdf {
        /// Derived key output buffer (`len` is derived byte count, or 0 on error).
        dst: IoBuf<S, Completed>,
    },
    /// Input message and signature buffers from [`SyscallOp::Verify`].
    #[cfg(feature = "crypto")]
    Verify {
        /// Verified message buffer, unchanged.
        message: IoBuf<S, Completed>,
        /// Signature buffer, unchanged.
        signature: IoBuf<S, Completed>,
    },
    /// Decrypted TLS 1.3 record plaintext buffer and inner content type from
    /// a graph TLS receive / decrypt route (kTLS RX or software fallback).
    #[cfg(feature = "crypto")]
    TlsRecord {
        /// Plaintext buffer; `len` is the verified plaintext byte count (zero
        /// on failure or cancellation).
        buf: IoBuf<S, Completed>,
        /// Authenticated TLS record content type on success, or `None` on
        /// failure, EOF or cancellation.
        content_type: Option<crate::net::TlsContentType>,
    },
    /// The buffer, its `len` unchanged. After [`Advice::DontNeed`] its
    /// bytes may read as zero.
    MemAdvise(IoBuf<S, Completed>),
    /// Nothing to return: the caller keeps the range (it is `Copy`). The
    /// granules are committed, or reserved again if the commit failed.
    VmCommit,
    /// Nothing to return; the granules are decommitted.
    VmDecommit,
    /// Nothing to return; the granules map the file, or are as the
    /// outcome left them.
    MemMap,
    /// Nothing to return; the granules are reserved again, or as the
    /// outcome left them.
    MemUnmap,
    /// Nothing to return.
    Timeout,
    /// Nothing to return. `Completed(0)`: the time ran out, and the
    /// operation before it was cancelled; `Canceled`: that operation
    /// finished first.
    LinkTimeout,
    /// The signal taken, or `None` if the wait failed or was cancelled,
    /// and the buffer, for the next wait.
    SignalWait {
        /// The signal and who sent it.
        info: Option<SignalInfo>,
        /// The buffer.
        buf: SignalBuf,
    },
    /// The two owned endpoints `(read, write)` created by [`SyscallOp::Pipe`],
    /// or `None` on failure or cancellation.
    Pipe(Option<(OwnedDescriptor, OwnedDescriptor)>),
    /// The child handle and its decoded exit status from
    /// [`SyscallOp::WaitChild`], or `None` on failure or cancellation.
    WaitChild {
        /// Owned child handle returned after the wait.
        child: crate::process::ChildHandle,
        /// Decoded exit status when the wait completed.
        status: Option<crate::process::ExitStatus>,
    },
    /// The child [`SyscallOp::Spawn`] started, or `None` on failure or
    /// cancellation, and the command.
    Spawn {
        /// The running child.
        child: Option<crate::process::ChildHandle>,
        /// The command, with its standard handles still open.
        command: crate::process::ChildCommand,
    },
    /// Nothing to return; `FutexWait` completed.
    FutexWait,
    /// Nothing to return; the outcome count is the number of waiters woken.
    FutexWake,
    /// The host name, and the buffer, holding what the lookup found if it
    /// succeeded and nothing otherwise.
    ResolveDns {
        /// The host name.
        host: KernelPath,
        /// The addresses.
        buf: AddrBuf,
    },
}

/// What a cancelled operation did before it stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelEffect {
    /// Nothing happened: no byte moved and no state changed.
    NoEffect,
    /// This many bytes moved before the operation stopped; for a read they
    /// are in the returned buffer.
    Partial(NonZeroU32),
    /// A two-step transfer read from a [`Sequential`]
    /// source and delivered only `transferred` bytes before stopping: the
    /// remaining `lost` bytes left the source without reaching the
    /// destination.
    PartialLoss {
        /// Bytes that reached the destination (may be zero).
        transferred: u32,
        /// Bytes consumed from the sequential source that did not reach the
        /// destination.
        lost: NonZeroU32,
    },
    /// The operation's effect took place and cannot be undone, but its
    /// result was not reported (for operations without a byte count).
    Committed,
    /// The backend cannot tell how much happened.
    Uncertain,
}

/// What a failed operation did before it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureEffect {
    /// Nothing happened: no byte moved and no state changed.
    NoEffect,
    /// This many bytes moved before the failure; for a read they are in the
    /// returned buffer.
    Partial(NonZeroU32),
    /// A two-step transfer read from a [`Sequential`]
    /// source and delivered only `transferred` bytes before failing: the
    /// remaining `lost` bytes left the source without reaching the
    /// destination.
    PartialLoss {
        /// Bytes that reached the destination (may be zero).
        transferred: u32,
        /// Bytes consumed from the sequential source that did not reach the
        /// destination.
        lost: NonZeroU32,
    },
    /// Some of the effect may have taken place. A failed `FsSync` is always
    /// uncertain: some data may have reached storage and some not. So is
    /// every [`BadAddress`](crate::error::ErrorKind::BadAddress) failure
    /// that moved no byte: the kernel may have consumed the input (a
    /// datagram) before the copy into the buffer faulted.
    Uncertain,
}

/// How an accepted operation ended.
///
/// Rejection is not an outcome: a rejected operation never had one and comes
/// back intact in [`Rejected`](crate::engine::Rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalOutcome {
    /// It ran to the end; this many bytes moved (zero for operations that
    /// move none, including those that create a descriptor, and at end of
    /// file).
    Completed(u32),
    /// Cancellation stopped it first.
    Canceled(CancelEffect),
    /// It failed.
    Failed {
        /// The normalised error.
        error: Error,
        /// What happened before the failure.
        effect: FailureEffect,
    },
}

impl TerminalOutcome {
    /// Bytes that moved: the full count on success, the partial count after
    /// a cancel or failure, zero otherwise.
    #[must_use]
    pub const fn transferred(&self) -> u32 {
        match *self {
            Self::Completed(bytes) => bytes,
            Self::Canceled(CancelEffect::Partial(bytes))
            | Self::Failed { effect: FailureEffect::Partial(bytes), .. } => bytes.get(),
            Self::Canceled(CancelEffect::PartialLoss { transferred, .. })
            | Self::Failed { effect: FailureEffect::PartialLoss { transferred, .. }, .. } => {
                transferred
            }
            Self::Canceled(
                CancelEffect::NoEffect | CancelEffect::Committed | CancelEffect::Uncertain,
            )
            | Self::Failed { effect: FailureEffect::NoEffect | FailureEffect::Uncertain, .. } => 0,
        }
    }

    /// Bytes consumed from a sequential source that did not reach the
    /// destination during a failed or cancelled two-step transfer, or zero
    /// otherwise.
    #[must_use]
    pub const fn lost(&self) -> u32 {
        match *self {
            Self::Canceled(CancelEffect::PartialLoss { lost, .. })
            | Self::Failed { effect: FailureEffect::PartialLoss { lost, .. }, .. } => lost.get(),
            Self::Completed(_)
            | Self::Canceled(
                CancelEffect::NoEffect
                | CancelEffect::Partial(_)
                | CancelEffect::Committed
                | CancelEffect::Uncertain,
            )
            | Self::Failed {
                effect:
                    FailureEffect::NoEffect | FailureEffect::Partial(_) | FailureEffect::Uncertain,
                ..
            } => 0,
        }
    }

    /// Collapses the outcome into the classic shape, losing the effect: a
    /// cancellation becomes [`ErrorKind::Canceled`].
    ///
    /// # Errors
    ///
    /// The error of a failed operation, or [`ErrorKind::Canceled`] for a
    /// cancelled one.
    pub const fn to_result(&self) -> Result<u32, Error> {
        match *self {
            Self::Completed(bytes) => Ok(bytes),
            Self::Canceled(_) => Err(Error::new(ErrorKind::Canceled)),
            Self::Failed { error, .. } => Err(error),
        }
    }
}

/// The terminal result of one submitted operation.
#[derive(Debug)]
pub struct Completion<S: KernelSource> {
    /// Identifies the operation; equal to its ticket's cookie.
    pub cookie: CompletionCookie,
    /// How the operation ended, and what it did.
    pub outcome: TerminalOutcome,
    /// Resources returned to the caller.
    pub done: Done<S>,
}

impl<S: KernelSource> Completion<S> {
    /// Drops a completion no caller will see, and ends the child of a
    /// [`SyscallOp::Spawn`] with it.
    pub(crate) fn discard(self) {
        self.done.discard();
    }
}

impl<S: KernelSource> Done<S> {
    /// Drops resources no caller will see, and ends the child of a
    /// [`SyscallOp::Spawn`] with them.
    pub(crate) fn discard(self) {
        if let Self::Spawn { child: Some(child), .. } = self {
            child.end();
        }
    }
}

/// Proof that an operation was submitted to the engine of lifetime `'e`,
/// in phase `P`.
///
/// The ticket is a plain token: dropping it neither cancels the operation
/// nor loses its completion. Cancelling consumes a `Ticket<Running>` and
/// yields a `Ticket<Canceling>`, so an operation cannot be cancelled twice:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/op/ticket.md")]
///
/// The ticket is branded with its engine's invariant lifetime, as a
/// registered id is ([`crate::resource`]): another engine's slot of the
/// same index and generation is a different operation, so a ticket from
/// another engine does not compile:
///
#[doc = include_str!("../tests/doctest/compile-fail/unix/op/ticket.md")]
#[derive(Debug)]
#[must_use = "the cookie is needed to match the completion"]
pub struct Ticket<'e, P: Phase> {
    cookie: CompletionCookie,
    phase: PhantomData<fn() -> P>,
    /// Makes `'e` invariant, so no other engine's lifetime may stand in
    /// for it.
    brand: PhantomData<fn(&'e ()) -> &'e ()>,
}

impl<P: Phase> Ticket<'_, P> {
    /// The value that the matching [`Completion`] will carry.
    #[must_use]
    pub const fn cookie(&self) -> CompletionCookie {
        self.cookie
    }
}

impl<'e> Ticket<'e, Running> {
    pub(crate) const fn new(cookie: CompletionCookie) -> Self {
        Self { cookie, phase: PhantomData, brand: PhantomData }
    }

    pub(crate) const fn into_canceling(self) -> Ticket<'e, Canceling> {
        Ticket { cookie: self.cookie, phase: PhantomData, brand: PhantomData }
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/op.rs"]
mod tests;
