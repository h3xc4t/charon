//! The blocking pool: worker threads that run storage operations no kernel
//! interface can run asynchronously (all file I/O on macOS, regular files
//! under epoll, unregistered handles on Windows).
//!
//! By default each engine starts its own workers, scoped threads
//! (`std::thread::scope`) joined when its scope ends. A
//! [`ProcessControlBlock`](crate::process::ProcessControlBlock) built
//! [`with_shared_pool`](crate::process::ProcessControlBlock::with_shared_pool)
//! instead runs one set of workers for every engine on it
//! ([`ProcessPool`]). Either way jobs pass over a `crossbeam-channel`
//! queue, and each job carries its engine's [`Route`]: the slot states, the
//! engine's own results channel and its wakeup. A worker posts each result
//! to that channel first and then wakes the engine, so a result is never
//! left unseen while the engine sleeps. An engine's side waits in `Drop`
//! for every result it has not received, so no worker outlives the memory
//! it was given, whoever owns the threads.
//!
//! The pool only accepts descriptors whose operations end in bounded time
//! (regular files and block devices, or disk handles on Windows). Pipes,
//! sockets and terminals are declined: a worker blocked on one forever
//! would keep the engine's scope from ever ending. The exceptions are
//! socket calls that never wait (Unix only): creating a socket and
//! shutting one down. Behind `Quirks::POOL_MAY_WAIT` an engine's own
//! workers also take work that waits for a peer. Path operations that create, remove or rename an
//! entry (Unix only) touch no file's contents and end in bounded time.
//!
//! Cancellation withdraws a job no worker has started. A job already
//! running finishes normally.
#![allow(unsafe_code, reason = "jobs carry raw buffer pointers to worker threads")]

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use core::num::NonZeroUsize;
use core::panic::AssertUnwindSafe;
use core::time::Duration;
use portable_atomic::{AtomicU8, Ordering};
use std::panic::catch_unwind;
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle, Scope};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::cpu;
use crate::crew::Crew;
use crate::engine::RemoteShared;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
#[cfg(any(target_os = "linux", kqueue, windows))]
use crate::op::IpFamily;
#[cfg(any(unix, windows))]
use crate::op::Symlinks;
use crate::op::SyscallOpKind;
#[cfg(any(unix, windows))]
use crate::op::{Disposition, FileAccess, UnlinkKind};
#[cfg(any(unix, windows))]
use crate::op::{SocketDomain, SocketType};
use crate::quirks::Quirks;
use crate::sys::RawBufs;
#[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
use crate::sys::RawMetadata;
#[cfg(any(unix, windows))]
use crate::sys::RawPath;
use crate::sys::{
    self, Driver, Event, HeldDescriptor, Moved, RawBuf, Request, Start, Target, Wait,
};

/// Job states, one per engine slot.
const QUEUED: u8 = 0;
const RUNNING: u8 = 1;
const WITHDRAWN: u8 = 2;

/// The primary's notifier, which the engine's scope owns.
#[derive(Debug)]
pub(crate) struct Shared {
    notifier: sys::Notifier,
}

impl Shared {
    pub(crate) const fn new(notifier: sys::Notifier) -> Self {
        Self { notifier }
    }

    pub(crate) const fn notifier(&self) -> &sys::Notifier {
        &self.notifier
    }
}

/// Where a worker reports one engine's jobs. Each job holds it, so a
/// worker that is not the engine's own borrows nothing from its scope.
#[derive(Debug)]
struct Route {
    /// Indexed by engine slot. A slot is reused only after its job's result
    /// has been reaped, so one entry never serves two live jobs.
    states: Box<[AtomicU8]>,
    /// One result per slot, so it is never full: a worker never waits on
    /// an engine that is not reaping.
    done: Sender<Event>,
    remote: Arc<RemoteShared>,
}

impl Route {
    fn state(&self, cookie: CompletionCookie) -> Option<&AtomicU8> {
        self.states.get(usize_from(cookie.slot().value()))
    }

    /// Post, then notify (AGENTS §11). Disconnected cannot happen while the engine's
    /// `Pool` waits for this result; a worker the process shares goes on serving the
    /// other engines.
    fn report(&self, event: Event) {
        if self.done.send(event).is_ok() {
            self.remote.notify();
        }
    }
}

/// Marks a job of this slot queued. The caller then sends it.
pub(crate) fn queue_job(state: &AtomicU8) {
    state.store(QUEUED, Ordering::Release);
}

/// Whether the worker that has a queued job may start it: nobody withdrew it.
pub(crate) fn start_job(state: &AtomicU8) -> bool {
    state.compare_exchange(QUEUED, RUNNING, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// Withdraws a job that no worker has started. The worker that dequeues it reports it
/// cancelled. One that has started finishes.
pub(crate) fn withdraw_job(state: &AtomicU8) {
    // AcqRel pairs with the worker's exchange in `start_job`.
    state.compare_exchange(QUEUED, WITHDRAWN, Ordering::AcqRel, Ordering::Acquire).ok();
}

/// Kinds whose only pool route is behind the waiting opt-in.
pub(crate) const fn waiting_kind(kind: SyscallOpKind, os: Os) -> bool {
    use SyscallOpKind as K;
    (matches!(os, Os::Linux) && matches!(kind, K::Splice | K::Tee))
        || matches!(
            kind,
            K::Timeout
                | K::FutexWait
                | K::LockFile
                | K::Recv
                | K::Send
                | K::SendMsg
                | K::RecvMsg
                | K::SendHandles
                | K::RecvHandles
                | K::Accept
                | K::Connect
                | K::PollReady
                | K::FenceWait
                | K::SerialDrain
                | K::SerialWait
        )
}

/// The address of a connect must outlive the submission's borrow.
#[cfg(any(target_os = "linux", kqueue))]
#[derive(Debug, Clone, Copy)]
enum PeerAddress {
    Ip(core::net::SocketAddr),
    Unix(crate::net::UnixAddress),
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    Vsock(crate::net::VsockAddress),
    #[cfg(target_os = "freebsd")]
    HyperV(crate::net::HyperVAddress),
    #[cfg(target_os = "linux")]
    Netlink(crate::net::NetlinkAddress),
    #[cfg(target_os = "linux")]
    Packet(crate::net::PacketAddress),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    System(crate::net::SystemAddress),
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    Can(crate::net::CanAddress),
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    Bluetooth(crate::net::BluetoothAddress),
}

#[cfg(any(target_os = "linux", kqueue))]
impl PeerAddress {
    const fn borrow(&self) -> crate::net::SocketAddress<'_> {
        match self {
            Self::Ip(address) => crate::net::SocketAddress::Ip(*address),
            Self::Unix(address) => crate::net::SocketAddress::Unix(address),
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            Self::Vsock(address) => crate::net::SocketAddress::Vsock(*address),
            #[cfg(target_os = "freebsd")]
            Self::HyperV(address) => crate::net::SocketAddress::HyperV(*address),
            #[cfg(target_os = "linux")]
            Self::Netlink(address) => crate::net::SocketAddress::Netlink(*address),
            #[cfg(target_os = "linux")]
            Self::Packet(address) => crate::net::SocketAddress::Packet(*address),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::System(address) => crate::net::SocketAddress::System(*address),
            #[cfg(any(target_os = "linux", target_os = "netbsd"))]
            Self::Can(address) => crate::net::SocketAddress::Can(*address),
            #[cfg(any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            Self::Bluetooth(address) => crate::net::SocketAddress::Bluetooth(*address),
        }
    }
}

/// The address of a blocking-pool `Bind` must outlive the submission's borrow.
#[derive(Debug, Clone, Copy)]
enum BindAddress {
    Unix(crate::net::UnixAddress),
    #[cfg(target_os = "linux")]
    Netlink(crate::net::NetlinkAddress),
    #[cfg(target_os = "linux")]
    Packet(crate::net::PacketAddress),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    System(crate::net::SystemAddress),
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    Can(crate::net::CanAddress),
}

impl BindAddress {
    const fn borrow(&self) -> crate::net::SocketAddress<'_> {
        match self {
            Self::Unix(address) => crate::net::SocketAddress::Unix(address),
            #[cfg(target_os = "linux")]
            Self::Netlink(address) => crate::net::SocketAddress::Netlink(*address),
            #[cfg(target_os = "linux")]
            Self::Packet(address) => crate::net::SocketAddress::Packet(*address),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::System(address) => crate::net::SocketAddress::System(*address),
            #[cfg(any(target_os = "linux", target_os = "netbsd"))]
            Self::Can(address) => crate::net::SocketAddress::Can(*address),
        }
    }
}

/// What a worker does. The buffer belongs to the engine's slot until the
/// result has been reported.
#[derive(Debug)]
enum Work {
    Sleep(std::time::Instant),
    #[cfg(any(target_os = "linux", kqueue))]
    Peer {
        descriptor: HeldDescriptor,
        attempt: sys::Attempt,
        connect: Option<PeerAddress>,
    },
    /// `tcdrain` or `FlushFileBuffers`, behind `Quirks::POOL_MAY_WAIT`.
    #[cfg(not(target_os = "redox"))]
    Drain {
        descriptor: HeldDescriptor,
    },
    /// `TIOCMIWAIT`, behind `Quirks::POOL_MAY_WAIT`.
    #[cfg(target_os = "linux")]
    LineWait {
        descriptor: HeldDescriptor,
        events: crate::op::SerialEvents,
    },
    #[cfg(unix)]
    Lock {
        descriptor: HeldDescriptor,
        mode: crate::op::LockMode,
        range: crate::op::LockRange,
    },
    Read {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: Option<u64>,
        may_wait: bool,
    },
    Write {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: Option<u64>,
        may_wait: bool,
    },
    ReadDirect {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: u64,
    },
    WriteDirect {
        descriptor: HeldDescriptor,
        buf: RawBuf,
        offset: u64,
    },
    ReadvDirect {
        descriptor: HeldDescriptor,
        bufs: RawBufs,
        offset: u64,
    },
    WritevDirect {
        descriptor: HeldDescriptor,
        bufs: RawBufs,
        offset: u64,
    },
    Readv {
        descriptor: HeldDescriptor,
        bufs: RawBufs,
        offset: Option<u64>,
        may_wait: bool,
    },
    Writev {
        descriptor: HeldDescriptor,
        bufs: RawBufs,
        offset: Option<u64>,
        may_wait: bool,
    },
    FsSync {
        descriptor: HeldDescriptor,
        data_only: bool,
    },
    /// Always the registered descriptor itself: closing a duplicate would
    /// release the process's record locks on the file (`F_SETLK`).
    RawFcntl {
        descriptor: HeldDescriptor,
        call: sys::fcntl::RawCall,
        may_block: bool,
    },
    /// As for `RawFcntl`.
    RawIoctl {
        descriptor: HeldDescriptor,
        call: sys::fcntl::RawIoctlCall,
    },
    #[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd", windows))]
    Fallocate {
        descriptor: HeldDescriptor,
        offset: u64,
        len: core::num::NonZeroU64,
        mode: crate::op::Allocation,
    },
    Truncate {
        descriptor: HeldDescriptor,
        len: u64,
    },
    #[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd", windows))]
    FileAdvise {
        descriptor: HeldDescriptor,
        offset: u64,
        len: u64,
        advice: crate::op::FileAdvice,
    },
    #[cfg(any(target_os = "linux", target_os = "netbsd", windows))]
    SyncFileRange {
        descriptor: HeldDescriptor,
        offset: u64,
        len: u64,
        flags: crate::op::SyncRangeFlags,
    },
    #[cfg(xattr)]
    FGetXattr {
        descriptor: HeldDescriptor,
        name: RawPath,
        buf: RawBuf,
    },
    #[cfg(xattr)]
    FSetXattr {
        descriptor: HeldDescriptor,
        name: RawPath,
        value: RawBuf,
        flags: crate::op::XattrFlags,
    },
    /// Both are regular files, held for the job.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    CopyFileRange {
        from: HeldDescriptor,
        from_offset: Option<u64>,
        to: HeldDescriptor,
        to_offset: Option<u64>,
        len: u32,
        copying: bool,
    },
    /// `madvise(2)` on the range the engine admitted for the operation's
    /// buffer: its own pages, or the pages it touches when
    /// `Quirks::MEM_ADVISE_ROUNDS_OUT` or an `AdviseVouch` rounded it out.
    /// Populating faults in the pages a `Read` into the range would, and
    /// the other advice only marks or drops pages, so it ends.
    #[cfg(any(target_os = "linux", kqueue, event_ports))]
    MemAdvise {
        buf: RawBuf,
        advice: rustix::mm::Advice,
    },
    /// A peer-dependent Winsock call on a registered socket no port
    /// holds, behind `Quirks::POOL_MAY_WAIT`: the worker waits for the
    /// peer. The buffer belongs to the engine's slot, as for `Read`.
    #[cfg(windows)]
    WinPeer {
        descriptor: HeldDescriptor,
        call: sys::os::PeerCall,
    },
    /// A datagram message on a registered UDP socket no port holds,
    /// behind `Quirks::POOL_MAY_WAIT`, waited for on the worker's event.
    #[cfg(windows)]
    WinMessage {
        descriptor: HeldDescriptor,
        call: sys::os::PeerMessage,
    },
    /// A handle frame on a registered `AF_UNIX` stream no port holds,
    /// behind `Quirks::POOL_MAY_WAIT`.
    #[cfg(windows)]
    WinHandles {
        descriptor: HeldDescriptor,
        call: sys::os::handles::PeerHandles,
    },
    /// Prefetches whole pages without changing their bytes or access.
    #[cfg(windows)]
    Prefetch {
        buf: RawBuf,
    },
    /// Discards whole pages' contents (`DiscardVirtualMemory`), behind
    /// `Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES`.
    #[cfg(windows)]
    Discard {
        buf: RawBuf,
    },
    /// A CPU copy between two buffers the engine holds, checked at submit
    /// (`cpu_view`, both lengths): a bounded `memcpy`, so it ends.
    MemCopy(cpu::MemCopy),
    /// Audited pure-Rust compression or decompression work on engine-owned buffers.
    #[cfg(feature = "compression")]
    Compression(cpu::CompressionRequest),
    /// Non-cryptographic checksum work on an engine-owned buffer.
    #[cfg(feature = "checksum")]
    Checksum(cpu::ChecksumRequest),
    /// Audited software crypto work on engine-owned buffers.
    #[cfg(feature = "crypto")]
    Crypto(cpu::CpuCrypto),
    /// Graph handoff transform chain on engine-owned buffers.
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    Transform(cpu::CpuTransform),
    /// `mprotect(2)` and, by default, `MADV_POPULATE_WRITE` on Linux, or
    /// `VirtualAlloc`: they touch only the reservation's granules, which
    /// are changing, so nothing else refers to them; populating maps a
    /// bounded number of pages, so it ends.
    #[cfg(any(unix, windows))]
    VmCommit {
        range: sys::RawRange,
        commit: crate::vm::Commit,
    },
    /// Returns committed pages while keeping the virtual range reserved.
    #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
    VmDecommit {
        range: sys::RawRange,
    },
    /// Map a held file into the reserved granules. Linux stages the
    /// mapping before moving it. The kqueue route uses fixed replacement
    /// of a regular file; Windows replaces a placeholder with a view. The
    /// granules stay inaccessible during the job.
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    MemMap {
        descriptor: HeldDescriptor,
        offset: u64,
        range: sys::RawRange,
        view: crate::vm::View,
    },
    /// `mmap(2)` with `MAP_FIXED` of anonymous memory with no access over
    /// the granules, or `UnmapViewOfFile2` restoring placeholders: bounded
    /// as a decommit.
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    MemUnmap {
        range: sys::RawRange,
    },
    /// `socket(2)` and `WSASocketW` return at once.
    #[cfg(any(unix, windows))]
    Socket {
        domain: SocketDomain,
        kind: SocketType,
    },
    Pipe {
        setup: crate::process::PipeSetup,
        out: sys::RawPipeOut,
    },
    /// The command belongs to the engine's slot. Starting a program reads
    /// its file, as opening one does, and never waits for the child to end.
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    Spawn {
        command: crate::spawn::RawCommand,
    },
    /// `bind(2)` to a Unix-domain path creates the socket file, as
    /// `mknod` would, and Netlink binds on the pool under P6.
    Bind {
        descriptor: HeldDescriptor,
        address: BindAddress,
    },
    /// `I2C_SMBUS` waits for the bus lock and the bus driver's transfer,
    /// which the driver bounds.
    #[cfg(target_os = "linux")]
    I2cControl {
        descriptor: HeldDescriptor,
        control: crate::op::I2cControl,
    },
    /// `shutdown(2)` returns at once; lingering applies to `close`.
    #[cfg(any(unix, windows))]
    Shutdown {
        descriptor: HeldDescriptor,
        how: std::net::Shutdown,
    },
    #[cfg(windows)]
    LinkAt {
        old_dir: HeldDescriptor,
        old_path: RawPath,
        new_dir: HeldDescriptor,
        new_path: RawPath,
        symlinks: Symlinks,
    },
    /// `splice(2)` or `tee(2)`, which wait for either pipe's peer, behind
    /// `Quirks::POOL_MAY_WAIT`.
    #[cfg(target_os = "linux")]
    PipeMove(sys::os::PipeMove),
    /// Sleeps until a waker comes, behind `Quirks::POOL_MAY_WAIT`.
    FutexWait {
        word: crate::process::FutexWord,
        expected: u32,
    },
    /// Never waits.
    FutexWake {
        word: crate::process::FutexWord,
        max_waiters: u32,
    },
    /// The path belongs to the engine's slot, like a buffer. Opening is
    /// non-blocking, so it never waits for a FIFO's other end.
    #[cfg(unix)]
    OpenAt {
        dir: Option<HeldDescriptor>,
        path: RawPath,
        access: FileAccess,
        disposition: Disposition,
        setup: crate::options::OpenSetup,
    },
    /// Open or create a file under a live local directory handle.
    #[cfg(windows)]
    OpenAt {
        dir: HeldDescriptor,
        path: RawPath,
        access: FileAccess,
        disposition: Disposition,
        setup: crate::options::OpenSetup,
    },
    /// The engine owns the descriptor and closes nothing until the job's
    /// result. `close` waits at most for a bounded flush or linger.
    Close {
        descriptor: sys::RawDescriptor,
    },
    /// The buffer belongs to the engine's slot, like a read buffer.
    #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports))]
    Statx {
        dir: Option<HeldDescriptor>,
        path: RawPath,
        symlinks: Symlinks,
        out: RawMetadata,
    },
    #[cfg(windows)]
    Statx {
        dir: HeldDescriptor,
        path: RawPath,
        symlinks: Symlinks,
        out: RawMetadata,
    },
    #[cfg(unix)]
    MkdirAt {
        dir: Option<HeldDescriptor>,
        path: RawPath,
    },
    #[cfg(windows)]
    MkdirAt {
        dir: HeldDescriptor,
        path: RawPath,
    },
    #[cfg(unix)]
    UnlinkAt {
        dir: Option<HeldDescriptor>,
        path: RawPath,
        kind: UnlinkKind,
    },
    #[cfg(windows)]
    UnlinkAt {
        dir: HeldDescriptor,
        path: RawPath,
        kind: UnlinkKind,
    },
    #[cfg(unix)]
    RenameAt {
        from_dir: Option<HeldDescriptor>,
        from: RawPath,
        to_dir: Option<HeldDescriptor>,
        to: RawPath,
    },
    #[cfg(windows)]
    RenameAt {
        from_dir: HeldDescriptor,
        from: RawPath,
        to_dir: HeldDescriptor,
        to: RawPath,
    },
    #[cfg(unix)]
    SymlinkAt {
        target: RawPath,
        dir: Option<HeldDescriptor>,
        link: RawPath,
    },
    #[cfg(windows)]
    SymlinkAt {
        target: RawPath,
        dir: HeldDescriptor,
        link: RawPath,
    },
    #[cfg(unix)]
    LinkAt {
        old_dir: Option<HeldDescriptor>,
        old_path: RawPath,
        new_dir: Option<HeldDescriptor>,
        new_path: RawPath,
        symlinks: Symlinks,
    },
    #[cfg(xattr)]
    GetXattr {
        path: RawPath,
        name: RawPath,
        buf: RawBuf,
    },
    #[cfg(xattr)]
    SetXattr {
        path: RawPath,
        name: RawPath,
        value: RawBuf,
        flags: crate::op::XattrFlags,
    },
    /// `getaddrinfo(3)`, or `GetAddrInfoExW` without an `OVERLAPPED` on
    /// Windows, which may wait without bound: queued only under
    /// `Quirks::DNS_MAY_BLOCK` (Q5). The host name and the buffer belong
    /// to the engine's slot, like a path and a metadata buffer.
    #[cfg(any(target_os = "linux", kqueue, windows))]
    ResolveDns {
        host: RawPath,
        port: u16,
        family: Option<IpFamily>,
        out: crate::path::RawAddrs,
    },
}

impl Work {
    /// Whether the work may wait without bound (Q5, Q11).
    const fn may_wait(&self) -> bool {
        match *self {
            Self::Sleep(_) => true,
            #[cfg(any(target_os = "linux", kqueue))]
            Self::Peer { .. } => true,
            #[cfg(windows)]
            Self::WinPeer { .. } | Self::WinMessage { .. } | Self::WinHandles { .. } => true,
            #[cfg(unix)]
            Self::Lock { .. } => true,
            #[cfg(not(target_os = "redox"))]
            Self::Drain { .. } => true,
            #[cfg(target_os = "linux")]
            Self::LineWait { .. } => true,
            #[cfg(target_os = "linux")]
            Self::PipeMove(_) => true,
            Self::FutexWait { .. } => true,
            Self::Read { may_wait, .. }
            | Self::Write { may_wait, .. }
            | Self::Readv { may_wait, .. }
            | Self::Writev { may_wait, .. } => may_wait,
            #[cfg(any(target_os = "linux", kqueue, windows))]
            Self::ResolveDns { .. } => true,
            Self::RawFcntl { may_block, .. } => may_block,
            Self::RawIoctl { .. } => true,
            // The control group may be frozen.
            #[cfg(target_os = "linux")]
            Self::Spawn { command } => command.may_wait,
            _ => false,
        }
    }

    /// Runs the work and records whether a failure can leave changes.
    fn report(&self, local: &sys::os::Local) -> (Result<u32, Error>, Moved) {
        #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
        if let Self::MemMap { ref descriptor, offset, range, view } = *self {
            return map(descriptor, offset, range, view);
        }
        #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
        if let Self::MemUnmap { range } = *self {
            return unmap_granules(range);
        }
        #[cfg(any(unix, windows))]
        if let Self::VmCommit { range, commit } = *self {
            return commit_granules(range, commit);
        }
        #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
        if let Self::VmDecommit { range } = *self {
            return decommit_granules(range);
        }
        #[cfg(windows)]
        if let Self::SymlinkAt { target, ref dir, link } = *self {
            return symlink(target, dir, link);
        }
        let result = self.run(local);
        #[cfg(target_os = "freebsd")]
        if let Self::OpenAt { disposition, .. } = *self
            && disposition.modifies()
            && result.is_err_and(|error| error.os_code() == rustix::io::Errno::MFILE.raw_os_error())
        {
            // FreeBSD installs the fd after it creates or truncates the file.
            return (result, Moved::Unknown);
        }
        #[cfg(target_os = "freebsd")]
        if matches!(self, Self::Fallocate { .. })
            && result.is_err_and(|error| error.os_code() == rustix::io::Errno::FBIG.raw_os_error())
        {
            // UFS can back sparse blocks before hitting the limit.
            return (result, Moved::Unknown);
        }
        #[cfg(target_os = "redox")]
        if matches!(self, Self::SymlinkAt { .. }) && result.is_err() {
            // relibc creates a symlink inode and writes its target separately.
            return (result, Moved::Unknown);
        }
        (result, Moved::Nothing)
    }

    /// Runs the work on this worker's thread, reusing `local`.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per pool work kind: the exhaustive match is the worker dispatch table"
    )]
    fn run(&self, local: &sys::os::Local) -> Result<u32, Error> {
        match *self {
            Self::Sleep(deadline) => {
                thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
                Ok(0)
            }
            #[cfg(not(target_os = "redox"))]
            Self::Drain { ref descriptor } => sys::os::drain_serial(descriptor.borrow()),
            #[cfg(target_os = "linux")]
            Self::LineWait { ref descriptor, events } => {
                sys::os::wait_modem_lines(descriptor.borrow(), events)
            }
            #[cfg(unix)]
            Self::Lock { ref descriptor, mode, range } => {
                sys::os::lock_file(descriptor.borrow(), Some(mode), range, true)
            }
            #[cfg(target_os = "linux")]
            Self::PipeMove(ref pipes) => pipes.wait(),
            Self::FutexWait { ref word, expected } => word.wait(expected),
            Self::FutexWake { ref word, max_waiters } => word.wake(max_waiters),
            #[cfg(any(target_os = "linux", kqueue))]
            Self::Peer { .. } => Err(Error::new(ErrorKind::InvalidInput)),
            #[cfg(unix)]
            Self::Socket { domain, kind } => sys::os::create_socket(domain, kind),
            #[cfg(windows)]
            Self::Socket { domain, kind } => sys::os::new_socket(domain, kind)
                .ok_or(Error::new(ErrorKind::Unsupported))?
                .and_then(sys::os::release),
            Self::Pipe { setup, out } => {
                let pair = sys::os::create_pipe(setup)?;
                // SAFETY: `out` belongs exclusively to this in-flight `Pipe` job.
                unsafe { out.write(pair) };
                Ok(0)
            }
            #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
            Self::Spawn { command } => {
                // SAFETY: the command belongs exclusively to this job until
                // its result has been reported.
                unsafe { command.run() }
            }
            #[cfg(unix)]
            Self::OpenAt { ref dir, path, access, disposition, setup } => {
                // SAFETY: the engine keeps the path until this job's result
                // has been reported.
                let path = unsafe { path.as_c_str() };
                sys::os::open_at(borrow(dir.as_ref()), path, access, disposition, setup)
            }
            #[cfg(windows)]
            Self::OpenAt { ref dir, path, access, disposition, setup } => {
                // SAFETY: the engine holds the path until this job reports its result.
                let path = unsafe { path.as_c_str() };
                sys::os::open_at(dir.borrow(), path, access, disposition, setup)
            }
            Self::Close { descriptor } => {
                // SAFETY: the engine owns the live descriptor exclusively.
                // It relinquishes ownership when the platform releases it.
                unsafe { sys::os::close(descriptor) }.map(|()| 0)
            }
            #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports))]
            Self::Statx { ref dir, path, symlinks, out } => {
                // SAFETY: as for `OpenAt`.
                let path = unsafe { path.as_c_str() };
                let statx = sys::os::statx_at(borrow(dir.as_ref()), path, symlinks)?;
                // SAFETY: the engine keeps the buffer, untouched, until this
                // job's result has been reported.
                unsafe { out.write(statx) };
                Ok(0)
            }
            #[cfg(windows)]
            Self::Statx { ref dir, path, symlinks, out } => {
                // SAFETY: the engine holds the path until this job reports its result.
                let path = unsafe { path.as_c_str() };
                let stat = sys::os::statx(dir.borrow(), path, symlinks)?;
                // SAFETY: the engine keeps the buffer untouched until completion.
                unsafe { out.write(stat) };
                Ok(0)
            }
            #[cfg(unix)]
            Self::MkdirAt { ref dir, path } => {
                // SAFETY: as for `OpenAt`.
                let path = unsafe { path.as_c_str() };
                sys::os::mkdir_at(borrow(dir.as_ref()), path).map(|()| 0)
            }
            #[cfg(windows)]
            Self::MkdirAt { ref dir, path } => {
                // SAFETY: the engine holds the path until this job reports its result.
                let path = unsafe { path.as_c_str() };
                sys::os::mkdir_at(dir.borrow(), path).map(|()| 0)
            }
            #[cfg(unix)]
            Self::UnlinkAt { ref dir, path, kind } => {
                // SAFETY: as for `MkdirAt`.
                let path = unsafe { path.as_c_str() };
                sys::os::unlink_at(borrow(dir.as_ref()), path, kind).map(|()| 0)
            }
            #[cfg(windows)]
            Self::UnlinkAt { ref dir, path, kind } => {
                // SAFETY: the engine holds the path until this job reports its result.
                let path = unsafe { path.as_c_str() };
                sys::os::unlink_at(dir.borrow(), path, kind).map(|()| 0)
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::CopyFileRange { ref from, from_offset, ref to, to_offset, len, copying } => {
                sys::os::copy_file_range(
                    from.borrow(),
                    from_offset,
                    to.borrow(),
                    to_offset,
                    len,
                    copying,
                )
            }
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Self::MemAdvise { buf, advice } => {
                // SAFETY: the operation is in flight, so the engine keeps
                // the buffer alive and to itself; it spans whole pages
                // (checked when the engine described it).
                unsafe { sys::os::madvise(buf, advice) }
            }
            #[cfg(windows)]
            Self::WinMessage { .. } | Self::WinHandles { .. } => {
                Err(Error::new(ErrorKind::InvalidInput))
            }
            #[cfg(windows)]
            Self::WinPeer { ref descriptor, call } => {
                // SAFETY: the operation is in flight, so the engine keeps its
                // buffer alive and to itself until this job reports.
                unsafe { sys::os::wait_peer(descriptor.borrow(), call) }
            }
            #[cfg(windows)]
            Self::Prefetch { buf } => {
                // SAFETY: the engine owns the live buffer and checked whole pages.
                unsafe { sys::os::prefetch(buf) }
            }
            #[cfg(windows)]
            Self::Discard { buf } => {
                // SAFETY: the engine owns the live buffer and admitted whole
                // pages; a rounded range came with the caller's word.
                unsafe { sys::os::discard(buf) }
            }
            Self::MemCopy(copy) => Ok(copy.run()),
            #[cfg(feature = "compression")]
            Self::Compression(_) => Ok(0),
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => Ok(0),
            #[cfg(feature = "crypto")]
            Self::Crypto(_) => Ok(0),
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform(_) => Ok(0),
            // `report` keeps what a failure left; these drop it.
            #[cfg(any(unix, windows))]
            Self::VmCommit { range, commit } => commit_granules(range, commit).0,
            #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
            Self::VmDecommit { range } => decommit_granules(range).0,
            // `report` keeps what a failure left; these drop it.
            #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
            Self::MemMap { ref descriptor, offset, range, view } => {
                map(descriptor, offset, range, view).0
            }
            #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
            Self::MemUnmap { range } => unmap_granules(range).0,
            #[cfg(unix)]
            Self::RenameAt { ref from_dir, from, ref to_dir, to } => {
                // SAFETY: as for `MkdirAt`.
                let from = unsafe { from.as_c_str() };
                // SAFETY: as for `MkdirAt`.
                let to = unsafe { to.as_c_str() };
                let (from_dir, to_dir) = (borrow(from_dir.as_ref()), borrow(to_dir.as_ref()));
                sys::os::rename_at(from_dir, from, to_dir, to).map(|()| 0)
            }
            #[cfg(windows)]
            Self::RenameAt { ref from_dir, from, ref to_dir, to } => {
                // SAFETY: the engine holds both paths until this job reports its result.
                let from = unsafe { from.as_c_str() };
                // SAFETY: the engine holds both paths until this job reports its result.
                let to = unsafe { to.as_c_str() };
                sys::os::rename_at(from_dir.borrow(), from, to_dir.borrow(), to).map(|()| 0)
            }
            #[cfg(unix)]
            Self::SymlinkAt { target, ref dir, link } => {
                // SAFETY: the engine holds both paths until this job reports its result.
                let target = unsafe { target.as_c_str() };
                // SAFETY: the engine holds both paths until this job reports its result.
                let link = unsafe { link.as_c_str() };
                sys::os::symlink_at(target, borrow(dir.as_ref()), link).map(|()| 0)
            }
            #[cfg(windows)]
            Self::SymlinkAt { target, ref dir, link } => symlink(target, dir, link).0,
            #[cfg(unix)]
            Self::LinkAt { ref old_dir, old_path, ref new_dir, new_path, symlinks } => {
                // SAFETY: the engine holds both paths until this job reports its result.
                let old_path = unsafe { old_path.as_c_str() };
                // SAFETY: the engine holds both paths until this job reports its result.
                let new_path = unsafe { new_path.as_c_str() };
                sys::os::link_at(
                    borrow(old_dir.as_ref()),
                    old_path,
                    borrow(new_dir.as_ref()),
                    new_path,
                    symlinks,
                )
                .map(|()| 0)
            }
            #[cfg(windows)]
            Self::LinkAt { ref old_dir, old_path, ref new_dir, new_path, symlinks } => {
                // SAFETY: the engine holds both paths until this job reports its result.
                let old_path = unsafe { old_path.as_c_str() };
                // SAFETY: the engine holds both paths until this job reports its result.
                let new_path = unsafe { new_path.as_c_str() };
                let (old_dir, new_dir) = (old_dir.borrow(), new_dir.borrow());
                sys::os::link_at(old_dir, old_path, new_dir, new_path, symlinks).map(|()| 0)
            }
            #[cfg(xattr)]
            Self::GetXattr { path, name, buf } => {
                // SAFETY: the engine holds `path` until this job reports its result.
                let path = unsafe { path.as_c_str() };
                // SAFETY: the engine holds `name` until this job reports its result.
                let name = unsafe { name.as_c_str() };
                // SAFETY: the engine holds `buf` exclusively until this job reports its result.
                #[cfg(unix)]
                let n = unsafe { sys::os::getxattr(path, name, buf)? };
                #[cfg(unix)]
                let n = u32::try_from(n).unwrap_or(u32::MAX);
                // SAFETY: as above; the engine admitted memory the CPU may store to.
                #[cfg(windows)]
                let n = unsafe { sys::os::files::getxattr(path, name, buf)? };
                Ok(n)
            }
            #[cfg(xattr)]
            Self::SetXattr { path, name, value, flags } => {
                // SAFETY: the engine holds `path` until this job reports its result.
                let path = unsafe { path.as_c_str() };
                // SAFETY: the engine holds `name` until this job reports its result.
                let name = unsafe { name.as_c_str() };
                // SAFETY: the engine holds `value` exclusively until this job reports its result.
                #[cfg(unix)]
                unsafe {
                    sys::os::setxattr(path, name, value, flags)?;
                };
                #[cfg(windows)]
                debug_assert!(matches!(flags, crate::op::XattrFlags::ReplaceOrCreate));
                // SAFETY: as above; the engine admitted memory the CPU may load.
                #[cfg(windows)]
                unsafe {
                    sys::os::files::setxattr(path, name, value)?;
                };
                Ok(0)
            }
            #[cfg(any(target_os = "linux", kqueue, windows))]
            Self::ResolveDns { host, port, family, out } => {
                // SAFETY: as for `OpenAt`.
                let host = unsafe { host.as_c_str() };
                #[cfg(unix)]
                let addrs = sys::resolve::resolve(host, port, family)?;
                #[cfg(windows)]
                let addrs = sys::iocp::resolve_blocking(host, port, family)?;
                let found = u32::try_from(addrs.found()).unwrap_or(u32::MAX);
                // SAFETY: the engine keeps the buffer, untouched, until this
                // job's result has been reported.
                unsafe { out.write(addrs) };
                Ok(found)
            }
            Self::Read { .. }
            | Self::Write { .. }
            | Self::ReadDirect { .. }
            | Self::WriteDirect { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::FsSync { .. }
            | Self::Truncate { .. } => self.run_on_descriptor(local),
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Self::FileAdvise { .. } => self.run_on_descriptor(local),
            #[cfg(any(target_os = "linux", target_os = "netbsd", windows))]
            Self::SyncFileRange { .. } => self.run_on_descriptor(local),
            #[cfg(xattr)]
            Self::FGetXattr { .. } => self.run_on_descriptor(local),
            #[cfg(xattr)]
            Self::FSetXattr { .. } => self.run_on_descriptor(local),
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Self::Fallocate { .. } => self.run_on_descriptor(local),
            Self::Readv { .. } | Self::Writev { .. } => self.run_on_descriptor(local),
            Self::Bind { .. } => self.run_on_descriptor(local),
            #[cfg(any(unix, windows))]
            Self::Shutdown { .. } => self.run_on_descriptor(local),
            #[cfg(target_os = "linux")]
            Self::I2cControl { .. } => self.run_on_descriptor(local),
            Self::RawFcntl { .. } | Self::RawIoctl { .. } => self.run_on_descriptor(local),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per pool work kind: exhaustive match (AGENTS.md §3)"
    )]
    fn run_on_descriptor(&self, local: &sys::os::Local) -> Result<u32, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (descriptor, request) = match *self {
            Self::Sleep(_) => return Err(invalid()),
            #[cfg(unix)]
            Self::Lock { .. } => return Err(invalid()),
            #[cfg(not(target_os = "redox"))]
            Self::Drain { .. } => return Err(invalid()),
            #[cfg(target_os = "linux")]
            Self::LineWait { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue))]
            Self::Peer { .. } => return Err(invalid()),
            Self::Read { ref descriptor, buf, offset, .. } => {
                (descriptor, Request::Read { target: target(descriptor), buf, offset })
            }
            Self::Write { ref descriptor, buf, offset, .. } => {
                (descriptor, Request::Write { target: target(descriptor), buf, offset })
            }
            Self::Readv { ref descriptor, bufs, offset, .. } => {
                (descriptor, Request::Readv { target: target(descriptor), bufs, offset })
            }
            Self::Writev { ref descriptor, bufs, offset, .. } => {
                (descriptor, Request::Writev { target: target(descriptor), bufs, offset })
            }
            Self::ReadDirect { ref descriptor, buf, offset } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::ReadDirect { target, buf, offset })
            }
            Self::WriteDirect { ref descriptor, buf, offset } => {
                let target = Target { descriptor: descriptor.borrow(), registered: None };
                (descriptor, Request::WriteDirect { target, buf, offset })
            }
            Self::ReadvDirect { ref descriptor, bufs, offset } => {
                (descriptor, Request::ReadvDirect { target: target(descriptor), bufs, offset })
            }
            Self::WritevDirect { ref descriptor, bufs, offset } => {
                (descriptor, Request::WritevDirect { target: target(descriptor), bufs, offset })
            }
            Self::FsSync { ref descriptor, data_only } => {
                (descriptor, Request::FsSync { target: target(descriptor), data_only })
            }
            Self::Truncate { ref descriptor, len } => {
                (descriptor, Request::Truncate { target: target(descriptor), len })
            }
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Self::FileAdvise { ref descriptor, offset, len, advice } => (
                descriptor,
                Request::FileAdvise { target: target(descriptor), offset, len, advice },
            ),
            #[cfg(any(target_os = "linux", target_os = "netbsd", windows))]
            Self::SyncFileRange { ref descriptor, offset, len, flags } => (
                descriptor,
                Request::SyncFileRange { target: target(descriptor), offset, len, flags },
            ),
            #[cfg(xattr)]
            Self::FGetXattr { ref descriptor, name, buf } => {
                (descriptor, Request::FGetXattr { target: target(descriptor), name, buf })
            }
            #[cfg(xattr)]
            Self::FSetXattr { ref descriptor, name, value, flags } => {
                (descriptor, Request::FSetXattr { target: target(descriptor), name, value, flags })
            }
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Self::Fallocate { ref descriptor, offset, len, mode } => {
                (descriptor, Request::Fallocate { target: target(descriptor), offset, len, mode })
            }
            Self::Bind { ref descriptor, ref address } => (
                descriptor,
                Request::Bind { target: target(descriptor), address: address.borrow() },
            ),
            #[cfg(any(unix, windows))]
            Self::Shutdown { ref descriptor, how } => {
                (descriptor, Request::Shutdown { target: target(descriptor), how })
            }
            #[cfg(target_os = "linux")]
            Self::I2cControl { ref descriptor, control } => {
                (descriptor, Request::I2cControl { target: target(descriptor), control })
            }
            Self::RawFcntl { ref descriptor, call, may_block } => {
                (descriptor, Request::RawFcntl { target: target(descriptor), call, may_block })
            }
            Self::RawIoctl { ref descriptor, call } => {
                (descriptor, Request::RawIoctl { target: target(descriptor), call })
            }
            Self::Close { .. }
            | Self::Pipe { .. }
            | Self::MkdirAt { .. }
            | Self::OpenAt { .. }
            | Self::UnlinkAt { .. }
            | Self::RenameAt { .. } => {
                return Err(invalid());
            }
            #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
            Self::Spawn { .. } => return Err(invalid()),
            #[cfg(any(unix, windows))]
            Self::Socket { .. } => return Err(invalid()),
            #[cfg(any(unix, windows))]
            Self::LinkAt { .. } => return Err(invalid()),
            #[cfg(any(unix, windows))]
            Self::SymlinkAt { .. } => return Err(invalid()),
            #[cfg(xattr)]
            Self::GetXattr { .. } => return Err(invalid()),
            #[cfg(xattr)]
            Self::SetXattr { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
            Self::Statx { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue, event_ports))]
            Self::MemAdvise { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::CopyFileRange { .. } => return Err(invalid()),
            #[cfg(feature = "crypto")]
            Self::Crypto(_) => return Err(invalid()),
            #[cfg(feature = "compression")]
            Self::Compression(_) => return Err(invalid()),
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => return Err(invalid()),
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform(_) => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
            Self::MemMap { .. } | Self::MemUnmap { .. } => return Err(invalid()),
            #[cfg(windows)]
            Self::Prefetch { .. } => return Err(invalid()),
            #[cfg(windows)]
            Self::WinPeer { .. } | Self::WinMessage { .. } | Self::WinHandles { .. } => {
                return Err(invalid());
            }
            #[cfg(windows)]
            Self::Discard { .. } => return Err(invalid()),
            Self::MemCopy(_) => return Err(invalid()),
            #[cfg(any(unix, windows))]
            Self::VmCommit { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
            Self::VmDecommit { .. } => return Err(invalid()),
            #[cfg(any(target_os = "linux", kqueue, windows))]
            Self::ResolveDns { .. } => return Err(invalid()),
            #[cfg(target_os = "linux")]
            Self::PipeMove(_) => return Err(invalid()),
            Self::FutexWait { .. } | Self::FutexWake { .. } => return Err(invalid()),
        };
        sys::os::perform_blocking(&request, descriptor.borrow(), local)
    }
}

fn target(descriptor: &HeldDescriptor) -> Target<'_> {
    Target { descriptor: descriptor.borrow(), registered: None }
}

#[cfg(unix)]
fn borrow(dir: Option<&HeldDescriptor>) -> Option<std::os::fd::BorrowedFd<'_>> {
    dir.map(HeldDescriptor::borrow)
}

/// The directory a path operation starts from, held for the job.
#[cfg(unix)]
fn persist(dir: Option<Target<'_>>) -> Result<Option<HeldDescriptor>, Error> {
    dir.map(|dir| dir.persist()).transpose()
}

/// The work for a map: storage only, as for a read (mapping a socket or
/// a device may wait on its driver). Fixed replacement uses regular files.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
fn map_work(request: &Request<'_>) -> Option<Result<Work, Error>> {
    let Request::MemMap { target, offset, range, view } = *request else { return None };
    let eligible = core::cfg_select! {
        any(target_os = "linux", windows) => sys::os::is_disk(target.descriptor),
        _ => sys::os::fixed_file_mapping(target.descriptor, view.protection()),
    };
    match eligible {
        Ok(true) => Some(target.persist().map(|descriptor| Work::MemMap {
            descriptor,
            offset,
            range,
            view,
        })),
        Ok(false) => None,
        Err(error) => Some(Err(error)),
    }
}

/// There is no file mapping work on other targets.
#[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))]
const fn map_work(_request: &Request<'_>) -> Option<Result<Work, Error>> {
    None
}

/// Creates a symbolic link and tells whether a failure left an empty entry.
#[cfg(windows)]
fn symlink(target: RawPath, dir: &HeldDescriptor, link: RawPath) -> (Result<u32, Error>, Moved) {
    // SAFETY: the engine holds both paths until this job reports its result.
    let target = unsafe { target.as_c_str() };
    // SAFETY: the engine holds both paths until this job reports its result.
    let link = unsafe { link.as_c_str() };
    let (result, left) = sys::os::links::symlink_at(target, dir.borrow(), link);
    (result.map(|()| 0), left)
}

/// Maps the file a [`Work::MemMap`] holds: a failure that left the
/// granules reserved moved nothing, one that left them unknown is
/// reported as such.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
fn map(
    descriptor: &HeldDescriptor,
    offset: u64,
    range: sys::RawRange,
    view: crate::vm::View,
) -> (Result<u32, Error>, Moved) {
    // SAFETY: the engine marked the granules changing when it accepted
    // the operation, and keeps them so (and the reservation alive) until
    // this job's result is reported; they are reserved, and the file is
    // held for the job.
    match unsafe { sys::os::map_file(range, descriptor.borrow(), offset, view) } {
        Ok(result) => (Ok(result), Moved::Nothing),
        Err((error, sys::os::Left::Reserved)) => (Err(error), Moved::Nothing),
        Err((error, sys::os::Left::Unknown)) => (Err(error), Moved::Unknown),
    }
}

/// Takes a file's mapping out of granules, saying whether a failure left
/// them as they were: on Unix it never does, since the old mapping may be
/// gone; Windows refuses a view reaching outside the range first.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
fn unmap_granules(range: sys::RawRange) -> (Result<u32, Error>, Moved) {
    // SAFETY: as for `commit_granules`; the granules map the file a
    // `MemMap` mapped.
    let unmapped = unsafe { sys::os::unmap_file(range) };
    core::cfg_select! {
        windows => match unmapped {
            Ok(result) => (Ok(result), Moved::Nothing),
            Err((error, moved)) => (Err(error), moved),
        },
        _ => match unmapped {
            Ok(result) => (Ok(result), Moved::Nothing),
            Err(error) => (Err(error), Moved::Unknown),
        },
    }
}

/// Commits granules, saying whether a failure left them as they were.
#[cfg(any(unix, windows))]
fn commit_granules(range: sys::RawRange, commit: crate::vm::Commit) -> (Result<u32, Error>, Moved) {
    // SAFETY: the engine marked the granules changing when it accepted
    // the operation, and keeps them so (and the reservation alive) until
    // this job's result is reported.
    match unsafe { sys::os::commit(range, commit) } {
        Ok(result) => (Ok(result), Moved::Nothing),
        Err((error, moved)) => (Err(error), moved),
    }
}

/// Decommits granules, saying whether a failure left them as they were.
#[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
fn decommit_granules(range: sys::RawRange) -> (Result<u32, Error>, Moved) {
    // SAFETY: as for `commit_granules`.
    match unsafe { sys::os::decommit(range) } {
        Ok(result) => (Ok(result), Moved::Nothing),
        Err((error, moved)) => (Err(error), moved),
    }
}

/// The work for a call that touches no file contents and never waits for
/// a peer, so any descriptor will do: `None` if the pool does not run it
/// here, or the error from taking the references it needs.
#[cfg(unix)]
#[expect(
    clippy::too_many_lines,
    reason = "one arm per request kind: exhaustive match (AGENTS.md §7)"
)]
fn bounded_work(request: &Request<'_>) -> Option<Result<Work, Error>> {
    let work = match *request {
        #[cfg(any(unix, windows))]
        Request::SendHandles { .. } | Request::RecvHandles { .. } => return None,
        Request::Socket { domain, kind, setup: None } => Ok(Work::Socket { domain, kind }),
        Request::Pipe { setup, out } => Ok(Work::Pipe { setup, out }),
        #[cfg(any(target_os = "linux", kqueue, event_ports))]
        Request::Spawn { command } => Ok(Work::Spawn { command }),
        #[cfg(not(any(target_os = "linux", kqueue, event_ports)))]
        Request::Spawn { .. } => return None,
        Request::FutexWake { word, max_waiters } => {
            Ok(Work::FutexWake { word: word.clone(), max_waiters })
        }
        // `Inline` creates a socket with a setup, before anything sees it.
        Request::Socket { setup: Some(_), .. } => return None,
        Request::Shutdown { target, how } => {
            target.persist().map(|descriptor| Work::Shutdown { descriptor, how })
        }
        #[cfg(target_os = "linux")]
        Request::I2cControl { target, control } => {
            target.persist().map(|descriptor| Work::I2cControl { descriptor, control })
        }
        #[cfg(not(target_os = "linux"))]
        Request::I2cControl { .. } => return None,
        // `Inline` binds IP, abstract Unix-domain and VM sockets during `submit`.
        Request::Bind { target, address: crate::net::SocketAddress::Unix(address) }
            if !address.is_abstract() =>
        {
            target.persist().map(|descriptor| Work::Bind {
                descriptor,
                address: BindAddress::Unix(*address),
            })
        }
        #[cfg(target_os = "linux")]
        Request::Bind { target, address: crate::net::SocketAddress::Netlink(address) } => {
            target.persist().map(|descriptor| Work::Bind {
                descriptor,
                address: BindAddress::Netlink(address),
            })
        }
        #[cfg(target_os = "linux")]
        Request::Bind { target, address: crate::net::SocketAddress::Packet(address) } => {
            target.persist().map(|descriptor| Work::Bind {
                descriptor,
                address: BindAddress::Packet(address),
            })
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Request::Bind { target, address: crate::net::SocketAddress::System(address) } => {
            target.persist().map(|descriptor| Work::Bind {
                descriptor,
                address: BindAddress::System(address),
            })
        }
        #[cfg(any(target_os = "linux", target_os = "netbsd"))]
        Request::Bind { target, address: crate::net::SocketAddress::Can(address) } => {
            target.persist().map(|descriptor| Work::Bind {
                descriptor,
                address: BindAddress::Can(address),
            })
        }
        Request::OpenAt { dir, path, access, disposition, setup } => {
            persist(dir).map(|dir| Work::OpenAt { dir, path, access, disposition, setup })
        }
        Request::Close { descriptor } => Ok(Work::Close { descriptor }),
        #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports))]
        Request::Statx { dir, path, symlinks, out } => {
            persist(dir).map(|dir| Work::Statx { dir, path, symlinks, out })
        }
        #[cfg(not(any(target_os = "linux", kqueue, target_os = "redox", event_ports)))]
        Request::Statx { .. } => return None,
        Request::MkdirAt { dir, path } => persist(dir).map(|dir| Work::MkdirAt { dir, path }),
        Request::UnlinkAt { dir, path, kind } => {
            persist(dir).map(|dir| Work::UnlinkAt { dir, path, kind })
        }
        Request::RenameAt { from_dir, from, to_dir, to } => {
            persist(from_dir).and_then(|from_dir| {
                Ok(Work::RenameAt { from_dir, from, to_dir: persist(to_dir)?, to })
            })
        }
        Request::SymlinkAt { target, dir, link } => {
            persist(dir).map(|dir| Work::SymlinkAt { target, dir, link })
        }
        Request::LinkAt { old_dir, old_path, new_dir, new_path, symlinks } => {
            persist(old_dir).and_then(|old_dir| {
                Ok(Work::LinkAt {
                    old_dir,
                    old_path,
                    new_dir: persist(new_dir)?,
                    new_path,
                    symlinks,
                })
            })
        }
        #[cfg(xattr)]
        Request::GetXattr { path, name, buf } => Ok(Work::GetXattr { path, name, buf }),
        #[cfg(xattr)]
        Request::SetXattr { path, name, value, flags } => {
            Ok(Work::SetXattr { path, name, value, flags })
        }
        #[cfg(not(xattr))]
        Request::GetXattr { .. } => return None,
        #[cfg(not(xattr))]
        Request::SetXattr { .. } => return None,
        #[cfg(all(windows, charon_hazmat))]
        Request::DeviceIoControl { .. } => return None,
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => return None,
        #[cfg(feature = "compression")]
        Request::Compression(_) => return None,
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => return None,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => return None,
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Request::TlsSend { .. } | Request::TlsRecv { .. } => return None,
        Request::Read { .. }
        | Request::Write { .. }
        | Request::ReadDirect { .. }
        | Request::WriteDirect { .. }
        | Request::ReadvDirect { .. }
        | Request::WritevDirect { .. }
        | Request::Readv { .. }
        | Request::Writev { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        // `Inline` runs them.
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::FsSync { .. }
        | Request::RawFcntl { .. }
        | Request::RawIoctl { .. }
        | Request::RawUringCmd { .. }
        | Request::Fallocate { .. }
        | Request::Truncate { .. }
        | Request::FileAdvise { .. }
        | Request::SyncFileRange { .. }
        | Request::FGetXattr { .. }
        | Request::FSetXattr { .. }
        | Request::Splice { .. }
        | Request::Tee { .. }
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::WaitChild { .. }
        | Request::FutexWait { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::WatchVnode { .. } => return None,
    };
    Some(work)
}

/// The work for `copy_file_range(2)` between two regular files, or `None`
/// if either is something else: the kernel refuses anything else, and a
/// pipe or socket could make the pool wait.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn copy_work(
    from: Target<'_>,
    from_offset: Option<u64>,
    to: Target<'_>,
    to_offset: Option<u64>,
    len: u32,
    copying: bool,
) -> Result<Option<Work>, Error> {
    if !(sys::os::is_regular_file(from.descriptor)? && sys::os::is_regular_file(to.descriptor)?) {
        return Ok(None);
    }
    let (from, to) = (from.persist()?, to.persist()?);
    Ok(Some(Work::CopyFileRange { from, from_offset, to, to_offset, len, copying }))
}

#[cfg(windows)]
fn bounded_work(request: &Request<'_>) -> Option<Result<Work, Error>> {
    if let Request::Pipe { setup, out } = *request {
        Some(Ok(Work::Pipe { setup, out }))
    } else if let Request::Spawn { command } = *request {
        Some(Ok(Work::Spawn { command }))
    } else if let Request::FutexWake { word, max_waiters } = *request {
        Some(Ok(Work::FutexWake { word: word.clone(), max_waiters }))
    } else if let Request::Close { descriptor } = *request {
        Some(Ok(Work::Close { descriptor }))
    } else if let Request::Socket { domain, kind, setup: None } = *request {
        sys::os::creatable(domain, kind).map(|_| Ok(Work::Socket { domain, kind }))
    } else if let Request::Shutdown { target, how } = *request {
        // The same sockets as the completion port.
        if target.registered.is_none() || sys::os::stream_domain(target.descriptor).is_none() {
            return None;
        }
        Some(target.persist().map(|descriptor| Work::Shutdown { descriptor, how }))
    } else if let Request::Bind { target, address: crate::net::SocketAddress::Unix(address) } =
        *request
    {
        Some(
            target
                .persist()
                .map(|descriptor| Work::Bind { descriptor, address: BindAddress::Unix(*address) }),
        )
    } else if let Request::MkdirAt { dir: Some(dir), path } = *request {
        Some(dir.persist().map(|dir| Work::MkdirAt { dir, path }))
    } else if let Request::OpenAt { dir: Some(dir), path, access, disposition, setup } = *request {
        Some(dir.persist().map(|dir| Work::OpenAt { dir, path, access, disposition, setup }))
    } else if let Request::Statx { dir: Some(dir), path, symlinks, out } = *request {
        Some(dir.persist().map(|dir| Work::Statx { dir, path, symlinks, out }))
    } else if let Request::UnlinkAt { dir: Some(dir), path, kind } = *request {
        Some(dir.persist().map(|dir| Work::UnlinkAt { dir, path, kind }))
    } else if let Request::RenameAt { from_dir: Some(from_dir), from, to_dir: Some(to_dir), to } =
        *request
    {
        Some(from_dir.persist().and_then(|from_dir| {
            to_dir.persist().map(|to_dir| Work::RenameAt { from_dir, from, to_dir, to })
        }))
    } else if let Request::SymlinkAt { target, dir: Some(dir), link } = *request {
        Some(dir.persist().map(|dir| Work::SymlinkAt { target, dir, link }))
    } else if let Request::LinkAt {
        old_dir: Some(old_dir),
        old_path,
        new_dir: Some(new_dir),
        new_path,
        symlinks,
    } = *request
    {
        Some(old_dir.persist().and_then(|old_dir| {
            let new_dir = new_dir.persist()?;
            Ok(Work::LinkAt { old_dir, old_path, new_dir, new_path, symlinks })
        }))
    } else if let Request::GetXattr { path, name, buf } = *request {
        Some(Ok(Work::GetXattr { path, name, buf }))
    } else if let Request::SetXattr { path, name, value, flags } = *request {
        Some(Ok(Work::SetXattr { path, name, value, flags }))
    } else {
        None
    }
}

#[derive(Debug)]
struct Job {
    cookie: CompletionCookie,
    work: Work,
    route: Arc<Route>,
}

// SAFETY: the raw buffer and path pointers inside `Work` refer to memory
// the engine keeps alive and untouched until the job's result is reported,
// and the engine's `Pool` waits in `Drop` for every result it has not
// received, so this holds even when the engine leaks its slots;
// a `RawFcntl` argument is the caller's, kept so by `FcntlCall::pointer`'s
// contract, until the terminal completion that follows the report.
// The `KernelSource` contract allows a buffer's address to be passed to
// the kernel from any thread, and a `KernelPath` is `Send` and `Sync`.
unsafe impl Send for Job {}

/// What a worker takes from its queue.
#[derive(Debug)]
#[expect(clippy::large_enum_variant, reason = "a queue sized once; boxing would allocate per job")]
enum Task {
    Job(Job),
    /// Only on an engine's own queue.
    Closure(crate::offload::Closure),
    /// A closure that is an operation of its own.
    Offload(CompletionCookie, crate::offload::Erased, Arc<Route>),
}

/// The workers of a [`ProcessControlBlock`](crate::process::ProcessControlBlock)
/// built [`with_shared_pool`](crate::process::ProcessControlBlock::with_shared_pool):
/// started by the first engine that uses them, joined when the block drops.
#[derive(Debug)]
pub(crate) struct ProcessPool {
    /// `None` without the opt-in: each engine starts its own.
    size: Option<(NonZeroUsize, NonZeroUsize)>,
    running: Mutex<Option<Running>>,
}

#[derive(Debug)]
struct Running {
    queue: Queue,
    threads: Vec<JoinHandle<()>>,
}

impl ProcessPool {
    /// Without the opt-in.
    pub(crate) const fn new() -> Self {
        Self { size: None, running: Mutex::new(None) }
    }

    /// Sets the opt-in: `workers` threads sharing a queue of `jobs`.
    pub(crate) const fn share(&mut self, workers: NonZeroUsize, jobs: NonZeroUsize) {
        self.size = Some((workers, jobs));
    }

    /// The queue, starting the workers the first time, or `None`
    /// without the opt-in.
    ///
    /// # Errors
    ///
    /// If no thread could be spawned; a later call tries again.
    fn queue(&self) -> Option<Result<Queue, Error>> {
        let (workers, jobs) = self.size?;
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = running.as_ref() {
            return Some(Ok(running.queue.clone()));
        }
        let mut threads = match crate::fallible::vec(workers.get()) {
            Ok(threads) => threads,
            Err(error) => return Some(Err(error)),
        };
        let (queue, tasks) = Queue::new(jobs.get());
        let spawned = start_workers(workers.get(), &queue, &tasks, |builder, worker| {
            #[expect(
                clippy::disallowed_methods,
                reason = "ProcessControlBlock has no enclosing thread::scope; Drop joins every worker"
            )]
            threads.push(builder.spawn(move || worker.run())?);
            Ok(())
        });
        if let Err(error) = spawned {
            return Some(Err(error));
        }
        *running = Some(Running { queue: queue.clone(), threads });
        Some(Ok(queue))
    }
}

impl Drop for ProcessPool {
    /// Disconnects the queue and joins the workers. No engine borrows the
    /// block any more, so every engine's sender is gone too.
    fn drop(&mut self) {
        let running = self.running.get_mut().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(Running { queue, threads }) = running {
            drop(queue);
            for thread in threads {
                // A job's panic is caught and reported; nothing else can.
                thread.join().ok();
            }
        }
    }
}

/// The sending end of a set of workers' queue.
#[derive(Debug, Clone)]
struct Queue {
    tasks: Sender<Task>,
    crew: Arc<Crew>,
}

impl Queue {
    fn new(room: usize) -> (Self, Receiver<Task>) {
        let (tasks, receiver) = crossbeam_channel::bounded(room);
        (Self { tasks, crew: Arc::new(Crew::new()) }, receiver)
    }

    /// Queues a task claimed from the crew, or gives it back.
    #[expect(clippy::result_large_err, reason = "the task moves on to the next queue")]
    fn send(&self, task: Task) -> Result<(), Task> {
        self.tasks.try_send(task).map_err(|refused| {
            self.crew.finish();
            refused.into_inner()
        })
    }
}

/// One worker's ends of the channels.
#[derive(Debug)]
pub(crate) struct Worker {
    queue: Receiver<Task>,
    crew: Arc<Crew>,
    /// How it reports that it runs, if someone waits for that.
    started: Option<Sender<()>>,
    /// How long an elastic worker waits for work before it ends. `None`
    /// for a fixed one.
    idle: Option<Duration>,
}

/// Starts an engine's own workers in its scope. Behind a reference, so that
/// [`Pool`] can start more later without naming the scope's lifetimes.
pub(crate) trait Spawner: core::fmt::Debug {
    fn spawn(&self, builder: thread::Builder, worker: Worker) -> std::io::Result<()>;
}

impl<'scope> Spawner for &'scope Scope<'scope, '_> {
    fn spawn(&self, builder: thread::Builder, worker: Worker) -> std::io::Result<()> {
        builder.spawn_scoped(self, move || worker.run()).map(drop)
    }
}

/// How many threads an engine starts.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Threads {
    /// Its fixed workers where the process has none.
    pub(crate) workers: usize,
    /// Its fixed workers beside the process's.
    pub(crate) local: usize,
    /// How many more it may start under load.
    pub(crate) elastic: usize,
    /// How long one of those waits for work before it ends.
    pub(crate) idle: Duration,
}

/// The elastic part of an engine's own workers.
#[derive(Debug)]
struct Elastic<'run> {
    spawner: &'run dyn Spawner,
    tasks: Receiver<Task>,
    /// Most members of the crew, the fixed ones included.
    most: u64,
    idle: Duration,
}

impl Elastic<'_> {
    /// Counts a task together with a new worker for it. `false` at the
    /// limit, or if the system refuses the thread.
    fn claim(&self, crew: &Arc<Crew>) -> bool {
        if !crew.recruit(self.most) {
            return false;
        }
        let worker = Worker {
            queue: self.tasks.clone(),
            crew: Arc::clone(crew),
            started: None,
            idle: Some(self.idle),
        };
        let spawned = crate::fallible::string("charon-elastic").is_ok_and(|name| {
            self.spawner.spawn(thread::Builder::new().name(name), worker).is_ok()
        });
        if !spawned {
            crew.dismiss();
        }
        spawned
    }
}

/// What a task needs of a queue to go there.
#[derive(Debug, Clone, Copy)]
enum Need {
    /// A worker with nothing to do.
    Idle,
    /// A new elastic worker, which only the engine's own queue can get.
    New,
    /// Any worker, some time.
    Any,
}

/// `charon-pool-<index>`, allocated fallibly: room for the prefix and any
/// `usize`, so writing never grows it.
fn thread_name(index: usize) -> Result<String, Error> {
    use core::fmt::Write as _;
    let mut name = String::new();
    name.try_reserve_exact(32)?;
    write!(name, "charon-pool-{index}").map_err(|_| Error::new(ErrorKind::Other))?;
    Ok(name)
}

/// Spawns `count` workers on `queue` through `spawn` and waits until each
/// runs: a spawn returns before the thread has set itself up (its signal
/// stack, its `Local`), so without this a worker could still be starting,
/// and allocating, after `Engine::scope` hands the engine to the caller.
///
/// # Errors
///
/// If no thread could be spawned; fewer than `count` is not an error, and
/// returned.
fn start_workers(
    count: usize,
    queue: &Queue,
    tasks: &Receiver<Task>,
    mut spawn: impl FnMut(thread::Builder, Worker) -> std::io::Result<()>,
) -> Result<usize, Error> {
    let (started, running) = crossbeam_channel::bounded::<()>(0);
    let mut spawned = 0_usize;
    for index in 0..count {
        let worker = Worker {
            queue: tasks.clone(),
            crew: Arc::clone(&queue.crew),
            started: Some(started.clone()),
            idle: None,
        };
        let outcome = thread_name(index)
            .and_then(|name| spawn(thread::Builder::new().name(name), worker).map_err(Error::from));
        match outcome {
            Ok(()) => {
                queue.crew.join();
                spawned = spawned.saturating_add(1_usize);
            }
            Err(error) if spawned == 0 => return Err(error),
            Err(_) => break,
        }
    }
    // Every worker drops its sender after reporting, or while unwinding if
    // it failed to start, so with this one gone the loop ends.
    drop(started);
    for _ in 0..spawned {
        if running.recv().is_err() {
            break;
        }
    }
    Ok(spawned)
}

/// An engine's own queue with `room` for tasks, its `fixed` workers, and the
/// means to start the elastic ones.
///
/// # Errors
///
/// As for [`start_workers`].
fn own_workers(
    spawner: &dyn Spawner,
    fixed: usize,
    threads: Threads,
    room: usize,
) -> Result<(Queue, Option<Elastic<'_>>), Error> {
    let (queue, tasks) = Queue::new(room);
    let started =
        start_workers(fixed, &queue, &tasks, |builder, worker| spawner.spawn(builder, worker))?;
    let most = u64::try_from(started.saturating_add(threads.elastic))
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let elastic = Elastic { spawner, tasks, most, idle: threads.idle };
    Ok((queue, (threads.elastic > 0).then_some(elastic)))
}

/// The engine's side of the pool.
#[derive(Debug)]
pub(crate) struct Pool<'run> {
    /// The process's workers' queue, if it has them.
    shared: Option<Queue>,
    results: Receiver<Event>,
    route: Arc<Route>,
    /// Jobs queued whose result this side has not received.
    outstanding: usize,
    /// The engine's own workers' queue, the only one for work that may wait
    /// without bound. `None` beside the process's workers with neither
    /// [`Config::local_workers`](crate::engine::Config::local_workers) nor
    /// [`Config::elastic_workers`](crate::engine::Config::elastic_workers).
    local: Option<Queue>,
    /// Starts more workers for `local`, if the engine may.
    elastic: Option<Elastic<'run>>,
    /// From [`Config::quirks`](crate::engine::Config::quirks).
    quirks: Quirks,
    /// Whether a commit can map its pages so that a shortage fails it:
    /// Linux 5.14 and later, probed once.
    populates: bool,
    /// Whether a reservation's mapping can be named and read back, so a
    /// map refused at the limit of mappings leaves its granules
    /// reserved: `CONFIG_ANON_VMA_NAME`, probed once.
    names: bool,
}

impl<'run> Pool<'run> {
    /// The engine's pool for `capacity` slots: the process's workers if
    /// `process` was built with them, plus `threads.local` of its own for
    /// the work those decline; else `threads.workers` of its own. An
    /// engine's own queue holds one job per slot.
    ///
    /// # Errors
    ///
    /// If no thread could be spawned.
    pub(crate) fn start(
        spawner: &'run dyn Spawner,
        process: &ProcessPool,
        threads: Threads,
        capacity: usize,
        remote: Arc<RemoteShared>,
        quirks: Quirks,
    ) -> Result<Self, Error> {
        let closures = if quirks.contains(Quirks::OFFLOAD_MAY_BLOCK) { capacity } else { 0 };
        let shared = process.queue().transpose()?;
        let fixed = if shared.is_some() { threads.local } else { threads.workers };
        if shared.is_none() && fixed == 0 {
            // The engine starts no pool without workers.
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let (local, elastic) = if fixed == 0 && threads.elastic == 0 {
            (None, None)
        } else {
            // Room for the closures besides, so a job still always fits.
            let room = capacity.checked_add(closures).ok_or(Error::new(ErrorKind::InvalidInput))?;
            let (queue, elastic) = own_workers(spawner, fixed, threads, room)?;
            (Some(queue), elastic)
        };
        let (done, results) = crossbeam_channel::bounded::<Event>(capacity);
        let states = crate::fallible::boxed_slice(capacity, |_| AtomicU8::new(QUEUED))?;
        let (populates, names) = core::cfg_select! {
            all(target_os = "linux", not(miri)) => { (sys::os::populates(), sys::os::names()) }
            // A failed map or unmap leaves placeholders.
            all(windows, not(miri)) => { (false, sys::os::placeholders()) }
            // Miri runs no `madvise` and no test under it commits; nothing
            // is mapped here, or under Miri.
            _ => { (false, false) }
        };
        Ok(Self {
            shared,
            results,
            route: Arc::new(Route { states, done, remote }),
            outstanding: 0,
            local,
            elastic,
            quirks,
            populates,
            names,
        })
    }

    /// Whether the pool takes name lookups: where it can run one, and
    /// only with [`Quirks::DNS_MAY_BLOCK`] (Q5), since a lookup may wait
    /// without bound; only on the engine's own workers, never on the
    /// process's, whose other engines did not opt in to waiting behind it.
    const fn resolves(&self) -> bool {
        cfg!(any(target_os = "linux", kqueue, windows))
            && self.quirks.contains(Quirks::DNS_MAY_BLOCK)
            && self.local.is_some()
    }

    /// FreeBSD reservations can allocate part of the range before failing at a limit.
    const fn reserves_file_space(&self) -> bool {
        cfg!(target_os = "freebsd")
            && self.quirks.contains(Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT)
    }

    /// How the pool commits: populating where the system can (Linux 5.14,
    /// and Windows, whose commit charges the memory); only allowing access
    /// with [`Quirks::LAZY_COMMIT`] (Q6), on Linux too; `None` where it
    /// cannot keep the promise and the flag is not set.
    const fn commit(&self) -> Option<crate::vm::Commit> {
        use crate::vm::Commit;
        if cfg!(windows) {
            Some(Commit::Populate)
        } else if self.quirks.contains(Quirks::LAZY_COMMIT) {
            Some(Commit::Lazy)
        } else if self.populates {
            Some(Commit::Populate)
        } else {
            None
        }
    }

    /// Whether the pool maps files into reservations: where a map
    /// refused at the limit of mappings leaves its granules reserved
    /// (the mapping can be named, or Windows replaces placeholders), or
    /// on Unix with [`Quirks::MAP_MAY_LOSE_GRANULES`] (Q7), which accepts
    /// losing them.
    const fn maps(&self) -> bool {
        self.names || (cfg!(unix) && self.quirks.contains(Quirks::MAP_MAY_LOSE_GRANULES))
    }

    /// Whether the pool can release pages while keeping the reservation.
    const fn decommits(&self) -> bool {
        cfg!(any(target_os = "linux", windows))
            || (cfg!(any(kqueue, target_os = "redox", event_ports))
                && self.quirks.contains(Quirks::DECOMMIT_MAY_LOSE_GRANULES))
    }

    /// The job for an admitted reservation change.
    #[cfg_attr(
        not(any(unix, windows)),
        expect(clippy::unused_self, unused_variables, reason = "no system calls here")
    )]
    fn vm_work(
        &self,
        range: sys::RawRange,
        change: crate::vm::Change,
    ) -> Option<Result<Work, Error>> {
        use crate::vm::Change;
        match change {
            #[cfg(any(unix, windows))]
            Change::Commit => self.commit().map(|commit| Ok(Work::VmCommit { range, commit })),
            #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
            Change::Decommit => self.decommits().then_some(Ok(Work::VmDecommit { range })),
            #[cfg(target_os = "linux")]
            Change::Unmap => Some(Ok(Work::MemUnmap { range })),
            #[cfg(any(kqueue, event_ports, windows))]
            Change::Unmap => self.maps().then_some(Ok(Work::MemUnmap { range })),
            #[cfg(not(any(unix, windows)))]
            Change::Commit => None,
            #[cfg(not(any(
                target_os = "linux",
                kqueue,
                target_os = "redox",
                event_ports,
                windows
            )))]
            Change::Decommit => None,
            #[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))]
            Change::Unmap => None,
            // A map names its file: `Request::MemMap`.
            Change::Map => None,
        }
    }

    /// Whether the pool takes raw controls that may wait: on Unix, with
    /// [`Quirks::RAW_CONTROL_MAY_BLOCK`] (Q11, P8), and, as for
    /// [`resolves`](Self::resolves), only on the engine's own workers.
    const fn raw_may_block(&self) -> bool {
        cfg!(unix) && self.quirks.contains(Quirks::RAW_CONTROL_MAY_BLOCK) && self.local.is_some()
    }

    /// The engine's own workers, and the tasks they have.
    #[cfg(test)]
    pub(crate) fn crew(&self) -> (u64, u64) {
        self.local.as_ref().map_or((0, 0), |local| local.crew.count())
    }

    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    pub(crate) fn running(&self, cookie: CompletionCookie) -> bool {
        self.route.state(cookie).is_some_and(|state| state.load(Ordering::Acquire) == RUNNING)
    }

    const fn may_wait(&self) -> bool {
        self.quirks.contains(Quirks::POOL_MAY_WAIT) && self.local.is_some()
    }

    const fn supports_wait(&self, kind: SyscallOpKind) -> bool {
        use SyscallOpKind as K;
        if !self.may_wait() {
            return false;
        }
        matches!(kind, K::Timeout | K::FutexWait)
            || (cfg!(target_os = "linux") && matches!(kind, K::Splice | K::Tee))
            || (cfg!(all(unix, not(any(target_os = "solaris", target_os = "redox"))))
                && matches!(kind, K::LockFile))
            || (cfg!(not(target_os = "redox")) && matches!(kind, K::SerialDrain))
            || (cfg!(target_os = "linux") && matches!(kind, K::SerialWait))
            || (cfg!(any(target_os = "linux", kqueue, windows))
                && matches!(kind, K::Recv | K::Accept | K::Connect))
            || (cfg!(any(target_os = "linux", kqueue)) && matches!(kind, K::PollReady))
            || (cfg!(target_os = "linux") && matches!(kind, K::FenceWait))
            || (cfg!(windows)
                && matches!(
                    kind,
                    K::Send | K::SendMsg | K::RecvMsg | K::SendHandles | K::RecvHandles
                ))
            || (cfg!(any(
                target_os = "linux",
                all(kqueue, not(target_vendor = "apple")),
                darwin_msg_nosignal
            )) && matches!(kind, K::Send | K::SendHandles | K::RecvHandles))
            || (cfg!(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal))
                && matches!(kind, K::SendMsg))
            || (cfg!(any(target_os = "linux", bsd_dstaddr, target_os = "macos"))
                && matches!(kind, K::RecvMsg))
    }

    fn waiting_work(&self, request: &Request<'_>) -> Result<Option<Work>, Error> {
        if !self.supports_wait(request.kind()) {
            return Ok(None);
        }
        if let Request::Timeout { duration } = *request {
            let deadline = std::time::Instant::now()
                .checked_add(duration)
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            return Ok(Some(Work::Sleep(deadline)));
        }
        #[cfg(unix)]
        if let Request::LockFile { target, mode, range, wait: crate::op::LockWait::Wait } = *request
        {
            if target.registered.is_none() {
                return Ok(None);
            }
            sys::os::check_lock_range(range)?;
            return Ok(Some(Work::Lock { descriptor: target.persist()?, mode, range }));
        }
        #[cfg(not(target_os = "redox"))]
        if let Request::SerialDrain { target } = *request {
            return Ok(Some(Work::Drain { descriptor: target.persist()? }));
        }
        #[cfg(target_os = "linux")]
        if let Request::SerialWait { target, events } = *request {
            if !sys::os::MODEM_LINES.contains(events) {
                return Ok(None);
            }
            return Ok(Some(Work::LineWait { descriptor: target.persist()?, events }));
        }
        if let Request::FutexWait { word, expected } = *request {
            return Ok(Some(Work::FutexWait { word: word.clone(), expected }));
        }
        #[cfg(target_os = "linux")]
        if let Some(pipes) = sys::os::PipeMove::of(request, Target::persist)? {
            return Ok(Some(Work::PipeMove(pipes)));
        }
        #[cfg(any(target_os = "linux", kqueue))]
        if !matches!(request.kind(), SyscallOpKind::LockFile) {
            return self.peer_work(request);
        }
        #[cfg(windows)]
        return win_peer_work(request, self.quirks);
        #[cfg(not(windows))]
        Ok(None)
    }

    #[cfg(any(target_os = "linux", kqueue))]
    fn peer_work(&self, request: &Request<'_>) -> Result<Option<Work>, Error> {
        if cfg!(target_vendor = "apple")
            && matches!(request, Request::RecvHandles { .. })
            && !self.quirks.contains(Quirks::RECV_HANDLES_LATE_CLOEXEC)
        {
            return Ok(None);
        }
        let Some((target, attempt)) = request.readiness() else { return Ok(None) };
        let descriptor = target.persist()?;
        match sys::os::ready_check(descriptor.borrow(), &attempt, None)? {
            sys::os::Readiness::Ready(None) => {}
            sys::os::Readiness::Ready(Some(hold)) => {
                hold.release(descriptor.borrow())?;
                return Err(Error::new(ErrorKind::Unsupported));
            }
            sys::os::Readiness::Forbidden => return Err(rustix::io::Errno::BADF.into()),
        }
        let connect = if let Request::Connect { address, .. } = *request {
            Some(match address {
                crate::net::SocketAddress::Ip(address) => PeerAddress::Ip(address),
                crate::net::SocketAddress::Unix(address) => PeerAddress::Unix(*address),
                #[cfg(any(target_os = "linux", target_vendor = "apple"))]
                crate::net::SocketAddress::Vsock(address) => PeerAddress::Vsock(address),
                #[cfg(target_os = "freebsd")]
                crate::net::SocketAddress::HyperV(address) => PeerAddress::HyperV(address),
                #[cfg(target_os = "linux")]
                crate::net::SocketAddress::Netlink(address) => PeerAddress::Netlink(address),
                #[cfg(target_os = "linux")]
                crate::net::SocketAddress::Packet(address) => PeerAddress::Packet(address),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                crate::net::SocketAddress::System(address) => PeerAddress::System(address),
                #[cfg(any(target_os = "linux", target_os = "netbsd"))]
                crate::net::SocketAddress::Can(address) => PeerAddress::Can(address),
                #[cfg(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                crate::net::SocketAddress::Bluetooth(address) => PeerAddress::Bluetooth(address),
            })
        } else {
            None
        };
        Ok(Some(Work::Peer { descriptor, attempt, connect }))
    }

    /// The descriptor for a raw control (`fcntl(2)`, `ioctl(2)`), or `None`
    /// where the pool does not run it: one that can wait without
    /// [`raw_may_block`](Self::raw_may_block), and any on a borrowed
    /// descriptor, whose duplicate's close would release the process's
    /// record locks on the file.
    fn raw_control(
        &self,
        target: Target<'_>,
        may_block: bool,
    ) -> Option<Result<HeldDescriptor, Error>> {
        if !cfg!(unix) || target.registered.is_none() || (may_block && !self.raw_may_block()) {
            return None;
        }
        Some(target.persist())
    }

    /// Hands `work` to the workers if there is any: `None` declines, an
    /// error from preparing it rejects.
    fn offer(&mut self, cookie: CompletionCookie, work: Option<Result<Work, Error>>) -> Start {
        match work {
            Some(Ok(work)) => self.enqueue(cookie, work),
            Some(Err(error)) => Start::Rejected(error),
            None => Start::Declined,
        }
    }

    /// Hands `work` to the workers.
    fn enqueue(&mut self, cookie: CompletionCookie, work: Work) -> Start {
        let Some(state) = self.route.state(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        queue_job(state);
        // Idle workers first, the process's before the engine's own, then a
        // new elastic one, then the queues. An engine's own queue holds a
        // job per slot, so it is never full; the process's is when the
        // engines on it have queued that many jobs. Work that may wait goes
        // to the engine's own workers alone, which the pool accepts it only
        // with (`resolves`, `raw_may_block`).
        let shared = self.shared.as_ref().filter(|_| !work.may_wait());
        let local = self.local.as_ref();
        let mut task = Task::Job(Job { cookie, work, route: Arc::clone(&self.route) });
        for (queue, need) in [
            (shared, Need::Idle),
            (local, Need::Idle),
            (local, Need::New),
            (shared, Need::Any),
            (local, Need::Any),
        ] {
            let Some(queue) = queue.filter(|queue| self.claim(queue, need)) else { continue };
            match queue.send(task) {
                Ok(()) => {
                    self.outstanding = self.outstanding.saturating_add(1);
                    return Start::Accepted;
                }
                Err(refused) => task = refused,
            }
        }
        Start::Rejected(Error::new(ErrorKind::Busy))
    }

    /// Counts a task for `queue` if it has what the task needs; the caller
    /// then sends it.
    fn claim(&self, queue: &Queue, need: Need) -> bool {
        match need {
            Need::Idle => queue.crew.claim_idle(),
            Need::New => self.elastic.as_ref().is_some_and(|elastic| elastic.claim(&queue.crew)),
            Need::Any => queue.crew.claim(),
        }
    }

    /// Whether the engine's own workers take closures.
    pub(crate) const fn takes_closures(&self) -> bool {
        self.quirks.contains(Quirks::OFFLOAD_MAY_BLOCK) && self.local.is_some()
    }

    /// Counts a closure for the engine's own workers, which the caller must
    /// then [`offload`](Self::offload). `false` if there is none, which is
    /// possible without fixed ones, and no thread for one.
    pub(crate) fn claim_closure(&self) -> bool {
        self.claim_free_closure()
            || self.local.as_ref().is_some_and(|local| self.claim(local, Need::Any))
    }

    /// [Counts a closure](Self::claim_closure) only if a worker can start it at once.
    pub(crate) fn claim_free_closure(&self) -> bool {
        self.local.as_ref().is_some_and(|local| {
            [Need::Idle, Need::New].into_iter().any(|need| self.claim(local, need))
        })
    }

    /// Queues a closure [claimed](Self::claim_closure) for the engine's own
    /// workers. The queue has room for one per slot beside the jobs, and
    /// the scope admits no more.
    pub(crate) fn offload(&self, closure: crate::offload::Closure) {
        if let Some(local) = &self.local {
            local.send(Task::Closure(closure)).ok();
        }
    }

    /// Queues a closure [claimed](Self::claim_closure) for the engine's own workers as
    /// the operation `cookie`. `false` if there are none, and the closure is gone.
    pub(crate) fn offload_operation(
        &mut self,
        cookie: CompletionCookie,
        closure: crate::offload::Erased,
    ) -> bool {
        let (Some(local), Some(state)) = (&self.local, self.route.state(cookie)) else {
            return false;
        };
        queue_job(state);
        let sent = local.send(Task::Offload(cookie, closure, Arc::clone(&self.route))).is_ok();
        self.outstanding = self.outstanding.saturating_add(usize::from(sent));
        sent
    }

    /// The channel the workers' results arrive on, for an engine that
    /// selects on it beside `CpuBound`'s.
    pub(crate) const fn results(&self) -> &Receiver<Event> {
        &self.results
    }

    /// Takes `event`, received from [`results`](Self::results).
    pub(crate) fn received(&mut self, event: Event, out: &mut VecDeque<Event>) {
        self.outstanding = self.outstanding.saturating_sub(1);
        out.push_back(event);
    }

    /// Blocks until one result arrives or `wake` is signalled, then takes
    /// whatever else is ready.
    pub(crate) fn wait(
        &mut self,
        out: &mut VecDeque<Event>,
        wake: &Receiver<()>,
    ) -> Result<(), Error> {
        crossbeam_channel::select! {
            recv(self.results) -> event => {
                let event = event.map_err(|_| Error::new(ErrorKind::Other))?;
                self.received(event, out);
            }
            // Only the engine's own sender could disconnect it, and the
            // engine outlives this call.
            recv(wake) -> _ => {}
        }
        self.poll(out, Wait::No)
    }
}

/// The work for a peer-dependent Winsock call, or `None` where the pool
/// does not run it: an unregistered socket cannot be held across the
/// wait (`Target::persist`), and one a completion port holds is the
/// port's.
#[cfg(windows)]
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "callers pass only `waiting_kind` requests; the rest have no peer call"
)]
fn win_peer_work(request: &Request<'_>, quirks: Quirks) -> Result<Option<Work>, Error> {
    use sys::os::PeerCall;
    use sys::os::handles::PeerHandles;
    let (target, call) = match *request {
        Request::SendHandles { target, message } => {
            return win_handle_work(target, quirks, message.shape().contains_sockets(), |socket| {
                message.hold(socket).map(PeerHandles::Send)
            });
        }
        Request::RecvHandles { target, buf, accept_sockets } => {
            return win_handle_work(target, quirks, accept_sockets, |socket| {
                sys::os::handles::peer_pid(socket)
                    .map(|_| PeerHandles::Receive(buf, accept_sockets))
            });
        }
        Request::Recv { target, buf } => (target, PeerCall::Recv(buf)),
        Request::Send { target, buf } => (target, PeerCall::Send(buf)),
        Request::Accept { target } => (target, PeerCall::Accept),
        Request::Connect { target, address: crate::net::SocketAddress::Ip(address) } => {
            (target, PeerCall::Connect(address))
        }
        Request::Connect { target, address: crate::net::SocketAddress::Unix(address) } => {
            (target, PeerCall::ConnectUnix(*address))
        }
        Request::SendMsg { target, message } => {
            return win_message_work(target, sys::os::PeerMessage::Send(message));
        }
        Request::RecvMsg { target, message } => {
            return win_message_work(target, sys::os::PeerMessage::Receive(message));
        }
        _ => return Ok(None),
    };
    let plain = target.registered.is_some_and(|file| file.attachment == sys::Attachment::Plain);
    if !plain || !sys::os::is_socket(target.descriptor) {
        return Ok(None);
    }
    Ok(Some(Work::WinPeer { descriptor: target.persist()?, call }))
}

/// The work for a handle frame, its peer checked before anything moves;
/// a frame that may carry sockets needs `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK`.
#[cfg(windows)]
fn win_handle_work(
    target: Target<'_>,
    quirks: Quirks,
    sockets: bool,
    call: impl FnOnce(
        std::os::windows::io::BorrowedHandle<'_>,
    ) -> Result<sys::os::handles::PeerHandles, Error>,
) -> Result<Option<Work>, Error> {
    if target.registered.is_none_or(|file| file.attachment != sys::Attachment::Plain) {
        return Ok(None);
    }
    if sockets && !quirks.contains(Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let call = call(target.descriptor)?;
    Ok(Some(Work::WinHandles { descriptor: target.persist()?, call }))
}

/// The work for a datagram message, checked before anything is sent; as
/// for [`win_peer_work`], on registered sockets no port holds.
#[cfg(windows)]
#[expect(clippy::large_types_passed_by_value, reason = "moved into the work it builds")]
fn win_message_work(target: Target<'_>, call: sys::os::PeerMessage) -> Result<Option<Work>, Error> {
    if target.registered.is_none_or(|file| file.attachment != sys::Attachment::Plain) {
        return Ok(None);
    }
    let Some(checked) = call.check(target.descriptor) else { return Ok(None) };
    checked?;
    Ok(Some(Work::WinMessage { descriptor: target.persist()?, call }))
}

fn run_worker_job(cookie: CompletionCookie, work: &Work, local: &sys::os::Local) -> Event {
    #[cfg(windows)]
    if let Work::WinHandles { descriptor, call } = work {
        return match catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: the operation is in flight, so the engine keeps its
            // sources and output alive and to itself until this job
            // reports; a receive carries the caller's vouch.
            unsafe { sys::os::handles::wait_handles(descriptor.borrow(), call) }
        })) {
            Ok(Ok(count)) => Event::new(cookie, Ok(count)),
            Ok(Err((error, moved))) => Event { moved, ..Event::new(cookie, Err(error)) },
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    #[cfg(windows)]
    if let Work::WinMessage { descriptor, call } = work {
        return match catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: the operation is in flight, so the engine keeps its
            // buffers alive and to itself until this job reports.
            unsafe { sys::os::wait_message(descriptor.borrow(), call, local) }
        })) {
            Ok(Ok((bytes, message))) => Event { message, ..Event::new(cookie, Ok(bytes)) },
            Ok(Err(error)) => Event::new(cookie, Err(error)),
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    #[cfg(any(target_os = "linux", kqueue))]
    if let Work::Peer { descriptor, attempt, connect } = work {
        return match catch_unwind(AssertUnwindSafe(|| {
            sys::os::wait_peer(
                descriptor.borrow(),
                attempt,
                connect.as_ref().map(PeerAddress::borrow),
            )
        })) {
            Ok(result) => Event::readiness(cookie, result),
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }

    #[cfg(feature = "compression")]
    if let Work::Compression(job) = work {
        return match catch_unwind(AssertUnwindSafe(|| job.run(cookie))) {
            Ok(event) => event,
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    #[cfg(feature = "checksum")]
    if let Work::Checksum(job) = work {
        return match catch_unwind(AssertUnwindSafe(|| job.run(cookie))) {
            Ok(event) => event,
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    #[cfg(feature = "crypto")]
    if let Work::Crypto(job) = work {
        return match catch_unwind(AssertUnwindSafe(|| job.run(cookie))) {
            Ok(event) => event,
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    if let Work::Transform(job) = work {
        return match catch_unwind(AssertUnwindSafe(|| job.run(cookie))) {
            Ok(event) => event,
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
    }
    match catch_unwind(AssertUnwindSafe(|| work.report(local))) {
        Ok((result, moved)) => Event { moved, ..Event::new(cookie, result) },
        // The work panicked part-way: nobody knows what it did.
        Err(_) => {
            Event { moved: Moved::Unknown, ..Event::new(cookie, Err(Error::new(ErrorKind::Other))) }
        }
    }
}

impl Worker {
    #[cfg(test)]
    pub(crate) const fn is_elastic(&self) -> bool {
        self.idle.is_some()
    }

    fn run(self) {
        // This worker's own, for every job it runs.
        let local = sys::os::Local::new();
        // `start_workers` waits for this; it holds the receiver until every
        // worker has reported, so the send cannot fail.
        if let Some(started) = self.started {
            started.send(()).ok();
        }
        loop {
            let task = match self.idle {
                None => self.queue.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(idle) => self.queue.recv_timeout(idle),
            };
            let task = match task {
                Ok(task) => task,
                Err(RecvTimeoutError::Timeout) if !self.crew.leave() => continue,
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return,
            };
            let Job { cookie, work, route } = match task {
                Task::Job(job) => job,
                Task::Offload(cookie, closure, route) => {
                    let event = closure.run_operation(cookie, route.state(cookie));
                    // As below.
                    self.crew.finish();
                    route.report(event);
                    continue;
                }
                Task::Closure(closure) => {
                    let ended = closure.run();
                    // Before the end, so that the scope finds it idle.
                    self.crew.finish();
                    drop(ended);
                    continue;
                }
            };
            let started = route.state(cookie).is_some_and(start_job);
            let event = if started {
                run_worker_job(cookie, &work, &local)
            } else {
                Event::canceled(cookie)
            };
            // Close the duplicate before reporting, so the descriptor is
            // released by the time the caller sees the completion.
            drop(work);
            // Before the result, so that the engine finds this worker idle.
            self.crew.finish();
            route.report(event);
        }
    }
}

impl Driver for Pool<'_> {
    fn backend(&self) -> Backend {
        Backend::BlockingPool
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        if !cpu::supports_feature(kind) {
            return false;
        }
        (coverage::native(Backend::BlockingPool, Os::CURRENT).contains(kind)
            && (kind != SyscallOpKind::MemMap || self.maps())
            && (kind != SyscallOpKind::MemUnmap || !cfg!(windows) || self.maps())
            // `Os::Bsd` lists FreeBSD's; the other BSDs have no such call.
            && (kind != SyscallOpKind::CopyFileRange
                || cfg!(any(target_os = "linux", target_os = "freebsd")))
            && (kind != SyscallOpKind::SyncFileRange
                || cfg!(any(target_os = "linux", target_os = "netbsd", windows)))
            && (!matches!(
                kind,
                SyscallOpKind::GetXattr
                    | SyscallOpKind::SetXattr
                    | SyscallOpKind::FGetXattr
                    | SyscallOpKind::FSetXattr
            ) || cfg!(xattr))
            && (kind != SyscallOpKind::FileAdvise
                || cfg!(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd", windows))))
            || (kind == SyscallOpKind::Fallocate && self.reserves_file_space())
            || (kind == SyscallOpKind::ResolveDns && self.resolves())
            || (kind == SyscallOpKind::VmCommit && self.commit().is_some())
            || (kind == SyscallOpKind::VmDecommit && self.decommits())
            || (cfg!(any(kqueue, event_ports))
                && matches!(kind, SyscallOpKind::MemMap | SyscallOpKind::MemUnmap)
                && self.maps())
            || (kind == SyscallOpKind::RawFcntl && cfg!(unix))
            || (kind == SyscallOpKind::RawIoctl && self.raw_may_block())
            || self.supports_wait(kind)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request kind: the exhaustive match is the dispatch table (AGENTS.md §7)"
    )]
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if waiting_kind(request.kind(), Os::CURRENT) {
            return self.offer(cookie, self.waiting_work(request).transpose());
        }
        let (target, offset) = match *request {
            #[cfg(any(unix, windows))]
            Request::SendHandles { .. } | Request::RecvHandles { .. } => return Start::Declined,
            Request::Read { target, offset, .. } | Request::Write { target, offset, .. } => {
                (target, offset)
            }
            #[cfg(target_os = "redox")]
            Request::ReadvDirect { .. } | Request::WritevDirect { .. } => return Start::Declined,
            #[cfg(target_os = "solaris")]
            Request::Readv { offset: Some(_), .. }
            | Request::Writev { offset: Some(_), .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. } => return Start::Declined,
            Request::ReadDirect { target, offset, .. }
            | Request::WriteDirect { target, offset, .. } => (target, Some(offset)),
            #[cfg(not(any(target_os = "solaris", target_os = "redox")))]
            Request::ReadvDirect { target, offset, .. }
            | Request::WritevDirect { target, offset, .. } => (target, Some(offset)),
            Request::Readv { target, offset, .. } | Request::Writev { target, offset, .. } => {
                (target, offset)
            }
            // No position involved.
            Request::FsSync { target, .. } | Request::Truncate { target, .. } => (target, Some(0)),
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Request::FileAdvise { target, .. } => (target, Some(0)),
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )))]
            Request::FileAdvise { .. } => return Start::Declined,
            #[cfg(any(target_os = "linux", target_os = "netbsd", windows))]
            Request::SyncFileRange { target, .. } => (target, Some(0)),
            #[cfg(not(any(target_os = "linux", target_os = "netbsd", windows)))]
            Request::SyncFileRange { .. } => return Start::Declined,
            #[cfg(xattr)]
            Request::FGetXattr { target, .. } => (target, Some(0)),
            #[cfg(xattr)]
            Request::FSetXattr { target, .. } => (target, Some(0)),
            #[cfg(not(xattr))]
            Request::FGetXattr { .. } => return Start::Declined,
            #[cfg(not(xattr))]
            Request::FSetXattr { .. } => return Start::Declined,
            Request::MemMap { .. } if !self.maps() => return Start::Declined,
            Request::MemMap { .. } => return self.offer(cookie, map_work(request)),
            #[cfg(target_os = "freebsd")]
            Request::Fallocate { mode, .. }
                if !self.reserves_file_space() || mode != crate::op::Allocation::Reserve =>
            {
                return Start::Declined;
            }
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Request::Fallocate { target, .. } => (target, Some(0)),
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )))]
            Request::Fallocate { .. } => return Start::Declined,
            // Only Linux has them, as waiting work (`waiting_kind`).
            Request::Splice { .. } | Request::Tee { .. } => return Start::Declined,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::CopyFileRange { from, from_offset, to, to_offset, len } => {
                let work = copy_work(
                    from,
                    from_offset,
                    to,
                    to_offset,
                    len,
                    self.quirks.contains(Quirks::COPY_ACROSS_FILESYSTEMS),
                )
                .transpose();
                return self.offer(cookie, work);
            }
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            Request::CopyFileRange { .. } => return Start::Declined,
            #[cfg(target_os = "linux")]
            Request::MemAdvise { buf, advice } => {
                return self
                    .enqueue(cookie, Work::MemAdvise { buf, advice: sys::os::advice(advice) });
            }
            #[cfg(any(kqueue, event_ports))]
            Request::MemAdvise { buf, advice: crate::op::Advice::WillNeed } => {
                return self.enqueue(
                    cookie,
                    Work::MemAdvise { buf, advice: rustix::mm::Advice::WillNeed },
                );
            }
            // The engine admitted the populating advice and `DontNeed` only
            // behind their opt-ins (`engine::advice_routed`).
            #[cfg(windows)]
            Request::MemAdvise {
                buf,
                advice:
                    crate::op::Advice::WillNeed
                    | crate::op::Advice::PopulateRead
                    | crate::op::Advice::PopulateWrite,
            } => {
                return self.enqueue(cookie, Work::Prefetch { buf });
            }
            #[cfg(windows)]
            Request::MemAdvise { buf, advice: crate::op::Advice::DontNeed } => {
                return self.enqueue(cookie, Work::Discard { buf });
            }
            #[cfg(not(target_os = "linux"))]
            Request::MemAdvise { .. } => return Start::Declined,
            Request::Vm { range, change } => {
                return self.offer(cookie, self.vm_work(range, change));
            }
            Request::MemCopy { copy } => return self.enqueue(cookie, Work::MemCopy(copy)),
            #[cfg(feature = "compression")]
            Request::Compression(comp) => return self.enqueue(cookie, Work::Compression(comp)),
            #[cfg(feature = "checksum")]
            Request::Checksum(csum) => return self.enqueue(cookie, Work::Checksum(csum)),
            #[cfg(feature = "crypto")]
            Request::Crypto(crypto) => {
                let job = match crypto.into_owned() {
                    Ok(job) => job,
                    Err(err) => return Start::Rejected(err),
                };
                return self.enqueue(cookie, Work::Crypto(job));
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(job) => {
                return self.enqueue(cookie, Work::Transform(job.into_owned()));
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => return Start::Declined,
            Request::RawFcntl { target, call, may_block } => {
                let work = self.raw_control(target, may_block).map(|held| {
                    held.map(|descriptor| Work::RawFcntl { descriptor, call, may_block })
                });
                return self.offer(cookie, work);
            }
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => return Start::Declined,
            Request::RawIoctl { target, call } => {
                let work = self
                    .raw_control(target, true)
                    .map(|held| held.map(|descriptor| Work::RawIoctl { descriptor, call }));
                return self.offer(cookie, work);
            }
            #[cfg(target_os = "freebsd")]
            Request::OpenAt { disposition, .. }
                if disposition.modifies()
                    && !self.quirks.contains(Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT) =>
            {
                return Start::Declined;
            }
            #[cfg(target_os = "linux")]
            Request::Spawn { command } if command.may_wait && !self.may_wait() => {
                return Start::Declined;
            }
            Request::Socket { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::SetOption { .. }
            | Request::Shutdown { .. }
            | Request::I2cControl { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            | Request::Pipe { .. }
            | Request::Spawn { .. }
            | Request::FutexWake { .. } => return self.offer(cookie, bounded_work(request)),
            #[cfg(any(target_os = "linux", kqueue, windows))]
            Request::ResolveDns { host, port, family, out } if self.resolves() => {
                return self.enqueue(cookie, Work::ResolveDns { host, port, family, out });
            }
            // Peer-dependent operations require the local waiting opt-in.
            // Lookups have their own gate (Q5).
            // `RawUringCmd` is io_uring's only.
            Request::RawUringCmd { .. }
            | Request::Timeout { .. }
            | Request::LinkTimeout { .. }
            | Request::SignalWait { .. }
            | Request::WaitChild { .. }
            | Request::FutexWait { .. }
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::ResolveDns { .. }
            | Request::PollReady { .. }
            | Request::FenceWait { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::WatchVnode { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
            | Request::Connect { .. } => {
                return Start::Declined;
            }
        };
        let may_wait = match sys::os::is_disk(target.descriptor) {
            Ok(true) => false,
            Ok(false)
                if self.may_wait()
                    && offset.is_none()
                    && matches!(
                        request.kind(),
                        SyscallOpKind::Read
                            | SyscallOpKind::Write
                            | SyscallOpKind::Readv
                            | SyscallOpKind::Writev
                    )
                    // A later segment could wait after the first got bytes.
                    && !(cfg!(target_os = "redox")
                        && matches!(
                            request.kind(),
                            SyscallOpKind::Readv | SyscallOpKind::Writev
                        )) =>
            {
                #[cfg(windows)]
                if target.registered.is_some_and(|file| file.attachment != sys::Attachment::Plain) {
                    return Start::Declined;
                }
                match sys::os::pool_wait_descriptor(target.descriptor) {
                    Ok(true) => true,
                    Ok(false) => return Start::Declined,
                    Err(error) => return Start::Rejected(error),
                }
            }
            Ok(false) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        };
        if let Err(error) = sys::os::pool_position_ok(target.descriptor, offset) {
            return Start::Rejected(error);
        }
        let descriptor = match target.persist() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let work = match *request {
            #[cfg(any(unix, windows))]
            Request::SendHandles { .. } | Request::RecvHandles { .. } => return Start::Declined,
            Request::Read { buf, offset, .. } => Work::Read { descriptor, buf, offset, may_wait },
            Request::Write { buf, offset, .. } => Work::Write { descriptor, buf, offset, may_wait },
            Request::ReadDirect { buf, offset, .. } => Work::ReadDirect { descriptor, buf, offset },
            Request::WriteDirect { buf, offset, .. } => {
                Work::WriteDirect { descriptor, buf, offset }
            }
            Request::ReadvDirect { bufs, offset, .. } => {
                Work::ReadvDirect { descriptor, bufs, offset }
            }
            Request::WritevDirect { bufs, offset, .. } => {
                Work::WritevDirect { descriptor, bufs, offset }
            }
            Request::Readv { bufs, offset, .. } => {
                Work::Readv { descriptor, bufs, offset, may_wait }
            }
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => return Start::Declined,
            Request::Writev { bufs, offset, .. } => {
                Work::Writev { descriptor, bufs, offset, may_wait }
            }
            Request::FsSync { data_only, .. } => Work::FsSync { descriptor, data_only },
            Request::Truncate { len, .. } => Work::Truncate { descriptor, len },
            #[cfg(windows)]
            Request::FileAdvise { .. } if !sys::os::files::reads_ahead(target.descriptor) => {
                return Start::Declined;
            }
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Request::FileAdvise { offset, len, advice, .. } => {
                Work::FileAdvise { descriptor, offset, len, advice }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )))]
            Request::FileAdvise { .. } => return Start::Declined,
            #[cfg(any(target_os = "linux", target_os = "netbsd", windows))]
            Request::SyncFileRange { offset, len, flags, .. } => {
                Work::SyncFileRange { descriptor, offset, len, flags }
            }
            #[cfg(not(any(target_os = "linux", target_os = "netbsd", windows)))]
            Request::SyncFileRange { .. } => return Start::Declined,
            #[cfg(xattr)]
            Request::FGetXattr { name, buf, .. } => Work::FGetXattr { descriptor, name, buf },
            #[cfg(xattr)]
            Request::FSetXattr { name, value, flags, .. } => {
                Work::FSetXattr { descriptor, name, value, flags }
            }
            #[cfg(not(xattr))]
            Request::FGetXattr { .. } => return Start::Declined,
            #[cfg(not(xattr))]
            Request::FSetXattr { .. } => return Start::Declined,
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            ))]
            Request::Fallocate { offset, len, mode, .. } => {
                Work::Fallocate { descriptor, offset, len, mode }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "freebsd",
                windows
            )))]
            Request::Fallocate { .. } => return Start::Declined,
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Start::Declined,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => return Start::Declined,
            Request::Splice { .. }
            | Request::MemMap { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemCopy { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. } => {
                return Start::Declined;
            }
            // `RawUringCmd` is io_uring's only.
            Request::RawUringCmd { .. }
            | Request::Timeout { .. }
            | Request::LinkTimeout { .. }
            | Request::SignalWait { .. }
            | Request::WaitChild { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. }
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::I2cControl { .. }
            | Request::ResolveDns { .. }
            | Request::PollReady { .. }
            | Request::FenceWait { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::WatchVnode { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
            | Request::Connect { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::SetOption { .. }
            | Request::Shutdown { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            | Request::Pipe { .. }
            | Request::Spawn { .. } => {
                return Start::Declined;
            }
        };
        self.enqueue(cookie, work)
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if let Some(state) = self.route.state(cookie) {
            withdraw_job(state);
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        while let Ok(event) = self.results.try_recv() {
            self.received(event, out);
        }
        Ok(())
    }
}

impl Drop for Pool<'_> {
    /// Waits for every job whose result the engine has not taken: only
    /// when its drain failed and it leaks the buffers, which may be
    /// borrowed from memory the scope frees once it returns. A job the
    /// pool takes ends (unbounded ones only on the engine's own workers,
    /// whose scope would wait for them anyway), so this ends.
    fn drop(&mut self) {
        while self.outstanding > 0 && self.results.recv().is_ok() {
            self.outstanding = self.outstanding.saturating_sub(1);
        }
    }
}

#[cfg(test)]
#[path = "../tests/kernel/portable/pool.rs"]
mod tests;
