//! The completion engine.
//!
//! The public contract is: [`submit`](Engine::submit) an operation, keep the
//! [`Ticket`], and later take the [`Completion`] from
//! [`reap`](Engine::reap) or [`wait`](Engine::wait).
//!
//! # Scope
//!
//! An engine exists only inside [`Engine::scope`]. The blocking pool's
//! workers are its scoped threads, or the process's, shared by every
//! engine on a block built
//! [`with_shared_pool`](crate::process::ProcessControlBlock::with_shared_pool).
//! Either way the scope cannot end before every job the engine gave them
//! has reported, so no worker can outlive the memory it was given.
//!
//! # Routing
//!
//! An operation goes to the first active backend, in priority order, that
//! accepts it (see [`crate::backend`]). A backend may decline a particular
//! target (epoll declines regular files, the pool declines pipes); then the
//! next one is tried. If none accepts, the operation comes back intact.
//!
//! # Ownership of in-flight memory
//!
//! Submitting moves the operation's buffer into the engine's slot table,
//! where it stays until the backend reports the operation's terminal result.
//! User code never holds an in-flight buffer, so it cannot free or reuse
//! one. Cancelling only *requests* cancellation: the buffer moves to the
//! `Canceling` phase (the limbo set) and still comes back through a
//! completion. Dropping the engine cancels everything and waits for every
//! backend to let go; if waiting fails, the buffers are leaked rather than
//! freed.
#![allow(
    unsafe_code,
    reason = "hands buffers back from the in-flight typestate once a backend reports the terminal result, and registers reservations whose lifetime the buffer type carries"
)]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use core::task::Poll;
use core::time::Duration;
use portable_atomic::{AtomicBool, Ordering};
use std::thread::{self, Scope};
use std::time::Instant;

use arbitrary_int::u24;
use crossbeam_channel::{Receiver, Sender};

#[cfg(feature = "crypto")]
use zeroize::Zeroize as _;

use crate::backend::{Backend, BackendMask, TRANSFER_ROUTES, candidates};
use crate::bounce::{self, BounceAction, BounceSource, BounceStage};
#[cfg(any(feature = "crypto", target_os = "redox"))]
use crate::buf::CpuView;
use crate::buf::{Heap, IoBuf, KernelSource, OpaqueSource, PinPolicy, Protection};
use crate::caps::HardwareCaps;
use crate::cookie::CompletionCookie;
#[cfg(feature = "checksum")]
use crate::cpu::ChecksumRequest;
#[cfg(feature = "compression")]
use crate::cpu::CompressionRequest;
#[cfg(feature = "crypto")]
use crate::cpu::CryptoRequest;
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
use crate::cpu::TransformRequest;
use crate::cpu::{CpuPool, MemCopy};
#[cfg(feature = "crypto")]
use crate::crypto::{TLS_MAX_PLAINTEXT_LEN, TLS_RECORD_OVERHEAD, TlsTrafficKey};
use crate::error::{Error, ErrorKind};
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
use crate::graph::HandoffTransform;
#[cfg(feature = "crypto")]
use crate::graph::TlsEncryptInput;
use crate::graph::repeat::{self, Need, Repeat, StreamEnd};
use crate::graph::steps::{self, Ending, Progress, Step};
use crate::graph::{
    FusedRole, GraphOp, KernelTls, KtlsMask, MAX_EDGES, MAX_NODES, MAX_REPEAT_IN_FLIGHT, NodeOp,
    OpGraph, OutcomeTarget, PlanCaps, PlannedGraph, RepeatEnd, RepeatEvent, RepeatGraph, RepeatId,
    RepeatTicket, VectoredLinks, map_fused_outcome,
};
use crate::inline::Inline;
#[cfg(feature = "crypto")]
use crate::net::{TlsContentType, TlsDirection};
use crate::num::usize_from;
use crate::offload::{
    OffloadOutput, OffloadPlaces, OffloadRejected, OffloadTicket, Outside, Place,
};
use crate::op::{
    Advice, BorrowedDescriptor, CancelEffect, Completion, DirectoryDescriptor, Disposition, Done,
    Endpoint, FailureEffect, FileAccess, MAX_IOV, OwnedDescriptor, PollEvents, SerialEvents,
    SignalInfo, SyscallOp, SyscallOpKind, TargetDescriptor, TerminalOutcome, Ticket, VnodeEvents,
};
use crate::options::{AcceptSetup, ConnectSetup};
use crate::parcel;
use crate::path::{AddrBuf, KernelPath, MetadataBuf, RawPath, SignalBuf};
use crate::pool::{self, Pool};
use crate::process::ProcessControlBlock;
use crate::quirks::Quirks;
use crate::resource::{Kind, Registered, Resource, ResourceId, ResourceKind, Seekable};
use crate::slab::{Pinning, Slab, SlabSlice};
use crate::slots::Slots;
use crate::state::{Backs, Canceling, InFlight, Phase, Running, Unsubmitted};
use crate::stream::{
    PbufBook, StreamBuf, StreamCanceling, StreamEvent, StreamId, StreamItem, StreamKind,
    StreamRunning, StreamTicket, stream_cq_headroom,
};
use crate::sys::fcntl::FcntlOs;
use crate::sys::pbuf::StreamBufPool;
use crate::sys::secondary::{Drivers, RegistrationNamespace};
use crate::sys::{
    Attachment, Driver as _, Event, HeldDescriptor, Medium, ModeChange, Moved, Notifier, Primary,
    RawBuf, RawBufs, RawRange, RegisteredFile, Request, Start, Target, Wait, ZeroRead,
    scatter_extend,
};
use crate::vm::{
    Assurance, Change, Ended, HeldRange, Registration, Reservation, View, VmId, VmRange, VmSlice,
};

/// How to set up an engine. Start from [`Config::default`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Most operations in flight at once. A backend with a smaller limit
    /// (io_uring's completion queue) lowers it further.
    ///
    /// This is also a memory budget: the slot table, the drivers'
    /// per-operation state and the pool's channels are allocated for this
    /// many operations up front, even if a backend lowers the effective
    /// limit.
    pub capacity: u32,
    /// Submission-queue entries for io_uring, at most 32768; more makes
    /// [`Engine::scope`] fail with [`ErrorKind::InvalidInput`] while io_uring
    /// is allowed, unless [`Quirks::CLAMP_RING_ENTRIES`] is set. The completion
    /// queue gets four times as many, capped at
    /// the kernel's 65536, so above 16384 entries the in-flight limit
    /// ([`Engine::capacity`]) is below this number.
    pub ring_entries: u32,
    /// Blocking-pool threads. Zero disables the pool. On a block built
    /// [`with_shared_pool`](ProcessControlBlock::with_shared_pool), any
    /// other number turns on the process's pool instead.
    pub workers: usize,
    /// On a block built
    /// [`with_shared_pool`](ProcessControlBlock::with_shared_pool), threads
    /// this engine starts for itself besides the process's (default zero).
    /// They take the work the process's workers decline, which may wait
    /// without bound: name lookups under [`Quirks::DNS_MAY_BLOCK`] (Q5),
    /// raw controls under [`Quirks::RAW_CONTROL_MAY_BLOCK`] (Q11), peer
    /// work under [`Quirks::POOL_MAY_WAIT`] and the closures of
    /// [`Engine::scoped_offload`]. They also take any other pool work while
    /// no worker of the process is idle. Ignored on other blocks, where
    /// [`workers`](Self::workers) are the engine's own.
    pub local_workers: usize,
    /// Threads the engine may add to its own workers under load (default
    /// zero: none). A submit that finds no idle worker starts one, which
    /// takes a system call, and the thread ends after
    /// [`elastic_idle`](Self::elastic_idle) without work, or with the
    /// engine. At the limit, or if the system refuses a thread, work is
    /// queued as without this. Unused while [`workers`](Self::workers) is
    /// zero.
    ///
    /// On a block built
    /// [`with_shared_pool`](ProcessControlBlock::with_shared_pool) they can
    /// be the engine's only own workers. Work the process's workers decline
    /// is then refused with [`ErrorKind::Busy`] if there is no thread for
    /// it.
    pub elastic_workers: usize,
    /// How long one of the [`elastic_workers`](Self::elastic_workers) waits
    /// for work before it ends (default 10 seconds).
    pub elastic_idle: Duration,
    /// Backends the engine may use. Each one is used only if this build has
    /// a driver for it and its runtime probe passes.
    pub backends: BackendMask,
    /// Most descriptors registered at once.
    pub registered_files: u32,
    /// Most slabs pinned at once (io_uring's buffer table; at most 16384).
    pub registered_buffers: u32,
    /// Most reservations registered at once
    /// ([`Engine::register_reservation`]).
    pub registered_reservations: u32,
    /// Most operation graphs in flight at once
    /// ([`Engine::submit_graph`]). Each takes about 3.6 KiB, allocated
    /// up front.
    pub graphs: u32,
    /// Preallocated engine-owned buffers for graph buffer handoffs
    /// ([`OpBuilder`](crate::graph::OpBuilder)) and two-step
    /// [`Transfer`](SyscallOp::Transfer) bounce copies. Zero disables
    /// both (each rejects with [`ErrorKind::Busy`]).
    pub handoff_buffers: u32,
    /// Size in bytes of each preallocated handoff/bounce buffer. When
    /// [`handoff_buffers`](Self::handoff_buffers) is non-zero, zero fails
    /// [`Engine::scope`] with [`ErrorKind::InvalidInput`].
    pub handoff_buffer_size: u32,
    /// How the engine handles operating-system quirks; empty takes every
    /// default. See [`Quirks`] and `docs/quirks.md`.
    pub quirks: Quirks,
    /// The longest teardown waits for buffers the kernel still holds, under
    /// [`Quirks::LEAK_UNRELEASED_ZERO_COPY`]. Unused without it.
    pub release_grace: Duration,
    /// Number of buffers allocated for multishot receive streams (must be a
    /// power of two in `1..=32768`, or `0` to disable multishot receive
    /// streams). On Linux `io_uring`, registered as a provided buffer ring;
    /// elsewhere, backed by an internal stream buffer pool.
    pub stream_buffers: u16,
    /// Capacity in bytes of each stream buffer when [`stream_buffers`](Self::stream_buffers)
    /// is non-zero.
    pub stream_buffer_size: usize,
    /// Number of completion-queue entries reserved per active multishot stream
    /// when admitting new single-shot operations or streams.
    pub stream_cq_reserve: u32,
    /// Most repeated stream subgraphs ([`RepeatGraph`]) running at once.
    /// Each record takes about 8.6 KiB (8 840 bytes on 64-bit Linux: its
    /// template, about 3 KiB, and a lane's state for each of
    /// [`MAX_REPEAT_IN_FLIGHT`] lanes), allocated up front; the default 4
    /// take about 35 KiB. Zero disables them (each is refused with
    /// [`ErrorKind::Busy`]).
    pub repeaters: u32,
    /// Per-socket receive and send request-queue depth for Windows Registered
    /// I/O ([`Backend::WinRio`], default 4). Each socket registered with
    /// `Engine::register_for_rio` reserves twice this many entries in the
    /// RIO completion queue. Zero fails [`Engine::scope`] with
    /// [`ErrorKind::InvalidInput`] while [`BackendMask::WIN_RIO`] is allowed.
    pub rio_queue_depth: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            capacity: 256,
            ring_entries: 256,
            workers: 4,
            local_workers: 0,
            elastic_workers: 0,
            elastic_idle: Duration::from_secs(10),
            backends: BackendMask::all(),
            registered_files: 1024,
            registered_buffers: 16,
            registered_reservations: 16,
            graphs: 16,
            handoff_buffers: 16,
            handoff_buffer_size: 16 * 1024,
            quirks: Quirks::empty(),
            release_grace: Duration::from_secs(5),
            stream_buffers: 0,
            stream_buffer_size: 4096,
            stream_cq_reserve: 0,
            repeaters: 4,
            rio_queue_depth: 4,
        }
    }
}

impl Config {
    /// Sets [`capacity`](Self::capacity).
    #[must_use]
    pub const fn with_capacity(mut self, capacity: u32) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets [`ring_entries`](Self::ring_entries).
    #[must_use]
    pub const fn with_ring_entries(mut self, entries: u32) -> Self {
        self.ring_entries = entries;
        self
    }

    /// Sets [`workers`](Self::workers).
    #[must_use]
    pub const fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }

    /// Sets [`local_workers`](Self::local_workers).
    #[must_use]
    pub const fn with_local_workers(mut self, workers: usize) -> Self {
        self.local_workers = workers;
        self
    }

    /// Sets [`elastic_workers`](Self::elastic_workers) and
    /// [`elastic_idle`](Self::elastic_idle).
    #[must_use]
    pub const fn with_elastic_workers(mut self, workers: usize, idle: Duration) -> Self {
        self.elastic_workers = workers;
        self.elastic_idle = idle;
        self
    }

    /// Sets [`backends`](Self::backends).
    #[must_use]
    pub const fn with_backends(mut self, backends: BackendMask) -> Self {
        self.backends = backends;
        self
    }

    /// Sets [`registered_files`](Self::registered_files).
    #[must_use]
    pub const fn with_registered_files(mut self, files: u32) -> Self {
        self.registered_files = files;
        self
    }

    /// Sets [`registered_buffers`](Self::registered_buffers).
    #[must_use]
    pub const fn with_registered_buffers(mut self, buffers: u32) -> Self {
        self.registered_buffers = buffers;
        self
    }

    /// Sets [`rio_queue_depth`](Self::rio_queue_depth).
    #[must_use]
    pub const fn with_rio_queue_depth(mut self, depth: u32) -> Self {
        self.rio_queue_depth = depth;
        self
    }

    /// Sets [`registered_reservations`](Self::registered_reservations).
    #[must_use]
    pub const fn with_registered_reservations(mut self, reservations: u32) -> Self {
        self.registered_reservations = reservations;
        self
    }

    /// Sets [`graphs`](Self::graphs).
    #[must_use]
    pub const fn with_graphs(mut self, graphs: u32) -> Self {
        self.graphs = graphs;
        self
    }

    /// Sets [`handoff_buffers`](Self::handoff_buffers).
    #[must_use]
    pub const fn with_handoff_buffers(mut self, buffers: u32) -> Self {
        self.handoff_buffers = buffers;
        self
    }

    /// Sets [`handoff_buffer_size`](Self::handoff_buffer_size).
    #[must_use]
    pub const fn with_handoff_buffer_size(mut self, bytes: u32) -> Self {
        self.handoff_buffer_size = bytes;
        self
    }

    /// Sets [`quirks`](Self::quirks).
    #[must_use]
    pub const fn with_quirks(mut self, quirks: Quirks) -> Self {
        self.quirks = quirks;
        self
    }

    /// Sets [`release_grace`](Self::release_grace).
    #[must_use]
    pub const fn with_release_grace(mut self, grace: Duration) -> Self {
        self.release_grace = grace;
        self
    }

    /// Sets [`stream_buffers`](Self::stream_buffers).
    #[must_use]
    pub const fn with_stream_buffers(mut self, count: u16) -> Self {
        self.stream_buffers = count;
        self
    }

    /// Sets [`stream_buffer_size`](Self::stream_buffer_size).
    #[must_use]
    pub const fn with_stream_buffer_size(mut self, bytes: usize) -> Self {
        self.stream_buffer_size = bytes;
        self
    }

    /// Sets [`stream_cq_reserve`](Self::stream_cq_reserve).
    #[must_use]
    pub const fn with_stream_cq_reserve(mut self, reserve: u32) -> Self {
        self.stream_cq_reserve = reserve;
        self
    }

    /// Sets [`repeaters`](Self::repeaters).
    #[must_use]
    pub const fn with_repeaters(mut self, repeaters: u32) -> Self {
        self.repeaters = repeaters;
        self
    }
}

/// In-flight state of a two-step [`Transfer`](SyscallOp::Transfer) running
/// through an engine-owned bounce buffer.
#[derive(Debug)]
struct BounceTransfer<P: Phase> {
    buf: IoBuf<Heap, InFlight<P>>,
    source: BounceSource,
    dest: BounceDest,
    stage: BounceStage,
}

impl BounceTransfer<Running> {
    fn cancel(self) -> BounceTransfer<Canceling> {
        BounceTransfer {
            buf: self.buf.cancel(),
            source: self.source,
            dest: self.dest,
            stage: self.stage,
        }
    }
}

/// Destination endpoint of a two-step bounce transfer, unbranded for storage
/// inside a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BounceDest {
    Seekable { file: ResourceId<'static>, offset: u64 },
    Sequential(ResourceId<'static>),
}

impl BounceDest {
    const fn id(self) -> ResourceId<'static> {
        match self {
            Self::Seekable { file, .. } => file,
            Self::Sequential(stream) => stream,
        }
    }
}

/// Partner slots and segment lengths carried by a graph-merged vectored node.
#[derive(Debug)]
struct VectoredCarrier {
    partners: heapless::Vec<CompletionCookie, MAX_IOV>,
    links: VectoredLinks,
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandoffDoneKind {
    #[cfg(any(feature = "compression", feature = "crypto"))]
    Buffer,
    #[cfg(feature = "crypto")]
    Digest,
    #[cfg(feature = "checksum")]
    Checksum,
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
impl HandoffDoneKind {
    const fn of(op: &HandoffTransform) -> Self {
        match op {
            #[cfg(feature = "compression")]
            HandoffTransform::Compress(_) | HandoffTransform::Decompress(_) => Self::Buffer,
            #[cfg(feature = "checksum")]
            HandoffTransform::Checksum(_) => Self::Checksum,
            #[cfg(feature = "crypto")]
            HandoffTransform::Hash(_) => Self::Digest,
            #[cfg(feature = "crypto")]
            HandoffTransform::Mac(_)
            | HandoffTransform::Sign(_)
            | HandoffTransform::AeadSeal { .. }
            | HandoffTransform::AeadOpen { .. }
            | HandoffTransform::AsymmetricSeal { .. }
            | HandoffTransform::AsymmetricOpen { .. } => Self::Buffer,
        }
    }

    const fn into_done<S: KernelSource>(self) -> Done<S> {
        match self {
            #[cfg(any(feature = "compression", feature = "crypto"))]
            Self::Buffer => Done::Handoff,
            #[cfg(feature = "crypto")]
            Self::Digest => Done::HandoffDigest(None),
            #[cfg(feature = "checksum")]
            Self::Checksum => Done::HandoffChecksum(None),
        }
    }
}

#[cfg(feature = "crypto")]
fn zeroize_dst_buf<S: KernelSource, P: Phase>(
    dst: &mut IoBuf<S, InFlight<P>>,
    outcome: TerminalOutcome,
) {
    if !matches!(outcome, TerminalOutcome::Completed(_))
        && matches!(dst.cpu_view(), CpuView::ReadWrite)
    {
        let (ptr, cap, _) = dst.raw_parts();
        // SAFETY: backend finished with `dst`, which allows exclusive CPU writes
        // across `cap` bytes and has `initialized_len()` leading bytes initialised.
        unsafe { zeroize_uninit_buf(ptr, cap, dst.initialized_len()) };
    }
}

/// An operation parked in the slot table while a backend owns it.
#[derive(Debug)]
enum Held<S: KernelSource, P: Phase> {
    Read(IoBuf<S, InFlight<P>>),
    Write(IoBuf<S, InFlight<P>>),
    ReadDirect(IoBuf<S, InFlight<P>>),
    WriteDirect(IoBuf<S, InFlight<P>>),
    Readv {
        bufs: heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>,
        vectored: Option<VectoredCarrier>,
    },
    Writev {
        bufs: heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>,
        vectored: Option<VectoredCarrier>,
    },
    ReadvDirect {
        bufs: heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>,
        vectored: Option<VectoredCarrier>,
    },
    WritevDirect {
        bufs: heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>,
        vectored: Option<VectoredCarrier>,
    },
    Recv(IoBuf<S, InFlight<P>>),
    Send(IoBuf<S, InFlight<P>>),
    SendMsg(heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>),
    RecvMsg(heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>),
    SendZeroCopy(IoBuf<S, InFlight<P>>),
    SendMsgZeroCopy(heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>),
    RecvZeroCopy(IoBuf<S, InFlight<P>>),
    #[cfg(unix)]
    SendHandles(crate::op::HandleList, crate::op::HandleTransfer),
    #[cfg(windows)]
    SendHandles(Box<crate::op::HandleList>, crate::op::HandleTransfer),
    #[cfg(any(unix, windows))]
    RecvHandles(crate::net::HandleBuf),
    Socket,
    Accept {
        setup: Option<AcceptSetup>,
    },
    Connect(Option<ConnectSetup>),
    Bind,
    Listen,
    SetOption,
    Shutdown,
    PipeConnect,
    PipeDisconnect,
    LockFile,
    UnlockFile,
    SerialControl,
    /// `bus`: the control drives the bus, so a failure may have moved
    /// bytes.
    I2cControl {
        bus: bool,
    },
    WatchVnode,
    PollReady,
    FenceWait,
    SerialDrain,
    SerialWait,
    /// A caller's closure. The worker has it, and its output goes to the caller's ticket.
    Offload,
    OpenAt {
        path: KernelPath,
        disposition: Disposition,
    },
    /// Not dropped with the operation: once the backend may have closed
    /// it, the number can name another file. `complete` hands it back only
    /// after a cancellation that stopped the close.
    Close(ManuallyDrop<OwnedDescriptor>),
    Statx {
        path: KernelPath,
        buf: MetadataBuf,
    },
    MkdirAt(KernelPath),
    UnlinkAt(KernelPath),
    RenameAt {
        from: KernelPath,
        to: KernelPath,
    },
    Truncate,
    SymlinkAt {
        target: KernelPath,
        link: KernelPath,
    },
    LinkAt {
        old_path: KernelPath,
        new_path: KernelPath,
    },
    FileAdvise,
    SyncFileRange,
    GetXattr {
        path: KernelPath,
        name: KernelPath,
        buf: IoBuf<S, InFlight<P>>,
    },
    SetXattr {
        path: KernelPath,
        name: KernelPath,
        value: IoBuf<S, InFlight<P>>,
    },
    FGetXattr {
        name: KernelPath,
        buf: IoBuf<S, InFlight<P>>,
    },
    FSetXattr {
        name: KernelPath,
        value: IoBuf<S, InFlight<P>>,
    },
    FsSync,
    RawFcntl,
    #[cfg(all(windows, charon_hazmat))]
    DeviceIoControl(IoBuf<S, InFlight<P>>),
    RawIoctl,
    RawUringCmd(Option<IoBuf<S, InFlight<P>>>),
    Fallocate,
    Splice,
    Tee,
    CopyFileRange,
    /// A `Transfer` into its destination buffer.
    TransferIn(IoBuf<S, InFlight<P>>),
    /// A `Transfer` out of its source buffer.
    TransferOut(IoBuf<S, InFlight<P>>),
    /// A `Transfer` between two buffers, which the CPU copies.
    TransferCopy {
        from: IoBuf<S, InFlight<P>>,
        to: IoBuf<S, InFlight<P>>,
    },
    /// A `Transfer` between two descriptors, lowered to the kind named.
    Transfer(SyscallOpKind),
    /// A two-step `Transfer` through an engine-owned bounce buffer.
    TransferBounce(BounceTransfer<P>),
    /// A graph handoff read into an engine-owned intermediate buffer.
    HandoffRead,
    /// A graph handoff receive/read from a stream into an intermediate buffer.
    HandoffRecv,
    /// A graph handoff write from an intermediate buffer to a seekable file.
    HandoffWrite,
    /// A graph handoff send/write from an intermediate buffer to a stream.
    HandoffSend,
    /// A fused `ReadSeekable -> WriteSeekable` lowered to `CopyFileRange`.
    FusedCopyFileRange {
        partner: CompletionCookie,
    },
    /// A fused pipe-involving handoff lowered to `Splice`.
    FusedSplice {
        partner: CompletionCookie,
    },
    #[cfg(feature = "crypto")]
    AeadSeal {
        src: IoBuf<S, InFlight<P>>,
        dst: IoBuf<S, InFlight<P>>,
    },
    #[cfg(feature = "crypto")]
    AeadOpen {
        src: IoBuf<S, InFlight<P>>,
        dst: IoBuf<S, InFlight<P>>,
    },
    #[cfg(feature = "crypto")]
    Hash(IoBuf<S, InFlight<P>>),
    #[cfg(feature = "compression")]
    TransformPair {
        kind: SyscallOpKind,
        src: IoBuf<S, InFlight<P>>,
        dst: IoBuf<S, InFlight<P>>,
    },
    #[cfg(feature = "checksum")]
    Checksum(IoBuf<S, InFlight<P>>),
    #[cfg(feature = "crypto")]
    CryptoPair {
        kind: SyscallOpKind,
        src: IoBuf<S, InFlight<P>>,
        dst: IoBuf<S, InFlight<P>>,
    },
    #[cfg(feature = "crypto")]
    Kdf {
        dst: IoBuf<S, InFlight<P>>,
    },
    #[cfg(feature = "crypto")]
    Verify {
        message: IoBuf<S, InFlight<P>>,
        signature: IoBuf<S, InFlight<P>>,
    },
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    HandoffTransform {
        kind: SyscallOpKind,
        done: HandoffDoneKind,
        partner: Option<CompletionCookie>,
    },
    /// Unfused graph TLS 1.3 record encryption (owns caller buffer when input is `Buf`).
    #[cfg(feature = "crypto")]
    TlsEncrypt(Option<IoBuf<S, InFlight<P>>>),
    /// Unfused graph TLS 1.3 record decryption.
    #[cfg(feature = "crypto")]
    TlsDecrypt(IoBuf<S, InFlight<P>>),
    /// Fused `TlsEncrypt -> SendSequential` lowered to kTLS TX `sendmsg`.
    #[cfg(feature = "crypto")]
    FusedTlsSend {
        buf: Option<IoBuf<S, InFlight<P>>>,
        partner: CompletionCookie,
    },
    /// Fused `RecvSequential -> TlsDecrypt` lowered to kTLS RX `recvmsg`.
    #[cfg(feature = "crypto")]
    FusedTlsRecv {
        out: IoBuf<S, InFlight<P>>,
        partner: CompletionCookie,
    },
    MemAdvise {
        buf: IoBuf<S, InFlight<P>>,
        advice: Advice,
        assurance: Assurance,
    },
    VmCommit(HeldRange),
    VmDecommit(HeldRange),
    MemMap(HeldRange),
    MemUnmap(HeldRange),
    Timeout,
    LinkTimeout,
    SignalWait(SignalBuf),
    Pipe,
    WaitChild {
        child: crate::process::ChildHandle,
        mode: crate::process::WaitMode,
    },
    Spawn(crate::process::ChildCommand),
    FutexWait(crate::process::FutexWord),
    FutexWake(crate::process::FutexWord),
    ResolveDns {
        host: KernelPath,
        buf: AddrBuf,
    },
}

impl<S: KernelSource> Held<S, Running> {
    /// Moves an accepted operation's buffer into its in-flight state.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
    )]
    fn submit(op: SyscallOp<'_, '_, S>) -> Self {
        match op {
            SyscallOp::Read { buf, .. } => Self::Read(buf.submit()),
            SyscallOp::Write { buf, .. } => Self::Write(buf.submit()),
            SyscallOp::ReadDirect { buf, .. } => Self::ReadDirect(buf.submit()),
            SyscallOp::WriteDirect { buf, .. } => Self::WriteDirect(buf.submit()),
            SyscallOp::Readv { bufs, .. } => {
                Self::Readv { bufs: bufs.into_iter().map(IoBuf::submit).collect(), vectored: None }
            }
            SyscallOp::Writev { bufs, .. } => {
                Self::Writev { bufs: bufs.into_iter().map(IoBuf::submit).collect(), vectored: None }
            }
            SyscallOp::ReadvDirect { bufs, .. } => Self::ReadvDirect {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: None,
            },
            SyscallOp::WritevDirect { bufs, .. } => Self::WritevDirect {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: None,
            },
            SyscallOp::Recv { buf, .. } => Self::Recv(buf.submit()),
            SyscallOp::Send { buf, .. } => Self::Send(buf.submit()),
            SyscallOp::RecvMsg { bufs, .. } => {
                Self::RecvMsg(bufs.into_iter().map(IoBuf::submit).collect())
            }
            SyscallOp::SendMsg { bufs, .. } => {
                Self::SendMsg(bufs.into_iter().map(IoBuf::submit).collect())
            }
            SyscallOp::SendZeroCopy { buf, .. } => Self::SendZeroCopy(buf.submit()),
            SyscallOp::SendMsgZeroCopy { bufs, .. } => {
                Self::SendMsgZeroCopy(bufs.into_iter().map(IoBuf::submit).collect())
            }
            SyscallOp::RecvZeroCopy { buf, .. } => Self::RecvZeroCopy(buf.submit()),
            #[cfg(any(unix, windows))]
            SyscallOp::SendHandles { handles, transfer, .. } => {
                Self::SendHandles(handles, transfer)
            }
            #[cfg(unix)]
            SyscallOp::RecvHandles { buf, .. } => Self::RecvHandles(buf),
            #[cfg(windows)]
            SyscallOp::RecvHandles { receive } => Self::RecvHandles(receive.buf),
            SyscallOp::Socket { .. } => Self::Socket,
            SyscallOp::Accept { setup, .. } => Self::Accept { setup: setup.copied() },
            SyscallOp::Connect { .. } => Self::Connect(None),
            SyscallOp::ConnectWithSetup { setup, .. } => {
                Self::Connect(nonempty_connect_setup(setup))
            }
            SyscallOp::Bind { .. } => Self::Bind,
            SyscallOp::Listen { .. } => Self::Listen,
            SyscallOp::SetOption { .. } => Self::SetOption,
            SyscallOp::Shutdown { .. } => Self::Shutdown,
            SyscallOp::PipeConnect { .. } => Self::PipeConnect,
            SyscallOp::PipeDisconnect { .. } => Self::PipeDisconnect,
            SyscallOp::LockFile { .. } => Self::LockFile,
            SyscallOp::UnlockFile { .. } => Self::UnlockFile,
            SyscallOp::SerialControl { .. } => Self::SerialControl,
            SyscallOp::I2cControl { control, .. } => Self::I2cControl { bus: control.drives_bus() },
            SyscallOp::WatchVnode { .. } => Self::WatchVnode,
            SyscallOp::PollReady { .. } => Self::PollReady,
            SyscallOp::FenceWait { .. } => Self::FenceWait,
            SyscallOp::SerialDrain { .. } => Self::SerialDrain,
            SyscallOp::SerialWait { .. } => Self::SerialWait,
            SyscallOp::OpenAt { path, disposition, .. } => Self::OpenAt { path, disposition },
            SyscallOp::Close { descriptor } => Self::Close(ManuallyDrop::new(descriptor)),
            SyscallOp::Statx { path, buf, .. } => Self::Statx { path, buf },
            SyscallOp::MkdirAt { path, .. } => Self::MkdirAt(path),
            SyscallOp::UnlinkAt { path, .. } => Self::UnlinkAt(path),
            SyscallOp::RenameAt { from, to, .. } => Self::RenameAt { from, to },
            SyscallOp::Truncate { .. } => Self::Truncate,
            SyscallOp::SymlinkAt { target, link, .. } => Self::SymlinkAt { target, link },
            SyscallOp::LinkAt { old_path, new_path, .. } => Self::LinkAt { old_path, new_path },
            SyscallOp::FileAdvise { .. } => Self::FileAdvise,
            SyscallOp::SyncFileRange { .. } => Self::SyncFileRange,
            SyscallOp::GetXattr { path, name, buf } => {
                Self::GetXattr { path, name, buf: buf.submit() }
            }
            SyscallOp::SetXattr { path, name, value, .. } => {
                Self::SetXattr { path, name, value: value.submit() }
            }
            SyscallOp::FGetXattr { name, buf, .. } => Self::FGetXattr { name, buf: buf.submit() },
            SyscallOp::FSetXattr { name, value, .. } => {
                Self::FSetXattr { name, value: value.submit() }
            }
            SyscallOp::FsSync { .. } => Self::FsSync,
            SyscallOp::RawFcntl { .. } => Self::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            SyscallOp::DeviceIoControl(call) => Self::DeviceIoControl(call.out.submit()),
            SyscallOp::RawIoctl { .. } => Self::RawIoctl,
            SyscallOp::RawUringCmd { buf, .. } => Self::RawUringCmd(buf.map(IoBuf::submit)),
            SyscallOp::Fallocate { .. } => Self::Fallocate,
            SyscallOp::Splice { .. } => Self::Splice,
            SyscallOp::Tee { .. } => Self::Tee,
            SyscallOp::CopyFileRange { .. } => Self::CopyFileRange,
            SyscallOp::Transfer { from, to, .. } => Self::transfer(from, to),
            SyscallOp::MemAdvise { buf, advice, vouch } => Self::MemAdvise {
                buf: buf.submit(),
                advice,
                assurance: Assurance::from(vouch.as_ref()),
            },
            SyscallOp::VmCommit { range } => Self::VmCommit(range.unbranded()),
            SyscallOp::VmDecommit { range } => Self::VmDecommit(range.unbranded()),
            SyscallOp::MemMap { range, .. } => Self::MemMap(range.unbranded()),
            SyscallOp::MemUnmap { range } => Self::MemUnmap(range.unbranded()),
            SyscallOp::Timeout { .. } => Self::Timeout,
            SyscallOp::LinkTimeout { .. } => Self::LinkTimeout,
            SyscallOp::SignalWait { buf } => Self::SignalWait(buf),
            SyscallOp::Pipe { .. } => Self::Pipe,
            SyscallOp::WaitChild { child, mode } => Self::WaitChild { child, mode },
            SyscallOp::Spawn { command } => Self::Spawn(command),
            SyscallOp::FutexWait { word, .. } => Self::FutexWait(word),
            SyscallOp::FutexWake { word, .. } => Self::FutexWake(word),
            SyscallOp::ResolveDns { host, buf, .. } => Self::ResolveDns { host, buf },
            #[cfg(feature = "crypto")]
            SyscallOp::AeadSeal { src, dst, .. } => {
                Self::AeadSeal { src: src.submit(), dst: dst.submit() }
            }
            #[cfg(feature = "crypto")]
            SyscallOp::AeadOpen { src, dst, .. } => {
                Self::AeadOpen { src: src.submit(), dst: dst.submit() }
            }
            #[cfg(feature = "crypto")]
            SyscallOp::Hash { buf, .. } => Self::Hash(buf.submit()),
            #[cfg(feature = "compression")]
            SyscallOp::Compress { src, dst, .. } => Self::TransformPair {
                kind: SyscallOpKind::Compress,
                src: src.submit(),
                dst: dst.submit(),
            },
            #[cfg(feature = "compression")]
            SyscallOp::Decompress { src, dst, .. } => Self::TransformPair {
                kind: SyscallOpKind::Decompress,
                src: src.submit(),
                dst: dst.submit(),
            },
            #[cfg(feature = "checksum")]
            SyscallOp::Checksum { buf, .. } => Self::Checksum(buf.submit()),
            #[cfg(feature = "crypto")]
            SyscallOp::Mac { buf, dst, .. } => {
                Self::CryptoPair { kind: SyscallOpKind::Mac, src: buf.submit(), dst: dst.submit() }
            }
            #[cfg(feature = "crypto")]
            SyscallOp::Kdf { dst, .. } => Self::Kdf { dst: dst.submit() },
            #[cfg(feature = "crypto")]
            SyscallOp::Sign { src, dst, .. } => {
                Self::CryptoPair { kind: SyscallOpKind::Sign, src: src.submit(), dst: dst.submit() }
            }
            #[cfg(feature = "crypto")]
            SyscallOp::Verify { message, signature, .. } => {
                Self::Verify { message: message.submit(), signature: signature.submit() }
            }
            #[cfg(feature = "crypto")]
            SyscallOp::KeyExchange { peer, dst, .. } => Self::CryptoPair {
                kind: SyscallOpKind::KeyExchange,
                src: peer.submit(),
                dst: dst.submit(),
            },
            #[cfg(feature = "crypto")]
            SyscallOp::AsymmetricSeal { src, dst, .. } => Self::CryptoPair {
                kind: SyscallOpKind::AsymmetricSeal,
                src: src.submit(),
                dst: dst.submit(),
            },
            #[cfg(feature = "crypto")]
            SyscallOp::AsymmetricOpen { src, dst, .. } => Self::CryptoPair {
                kind: SyscallOpKind::AsymmetricOpen,
                src: src.submit(),
                dst: dst.submit(),
            },
        }
    }

    /// A `Transfer`'s buffer ends, moved in flight, or the kind its two
    /// descriptors lowered to.
    fn transfer(from: Endpoint<'_, S>, to: Endpoint<'_, S>) -> Self {
        match (from, to) {
            (Endpoint::Buffer(from), Endpoint::Buffer(to)) => {
                Self::TransferCopy { from: from.submit(), to: to.submit() }
            }
            (_, Endpoint::Buffer(buf)) => Self::TransferIn(buf.submit()),
            (Endpoint::Buffer(buf), _) => Self::TransferOut(buf.submit()),
            (Endpoint::Seekable { .. }, Endpoint::Seekable { .. }) => {
                Self::Transfer(SyscallOpKind::CopyFileRange)
            }
            (Endpoint::Seekable { .. } | Endpoint::Sequential(_), _) => {
                Self::Transfer(SyscallOpKind::Splice)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
    )]
    fn submit_vectored(op: SyscallOp<'_, '_, S>, carrier: Option<VectoredCarrier>) -> Self {
        match op {
            SyscallOp::Readv { bufs, .. } => Self::Readv {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: carrier,
            },
            SyscallOp::Writev { bufs, .. } => Self::Writev {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: carrier,
            },
            SyscallOp::ReadvDirect { bufs, .. } => Self::ReadvDirect {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: carrier,
            },
            SyscallOp::WritevDirect { bufs, .. } => Self::WritevDirect {
                bufs: bufs.into_iter().map(IoBuf::submit).collect(),
                vectored: carrier,
            },
            #[cfg(all(windows, charon_hazmat))]
            op @ SyscallOp::DeviceIoControl(_) => Self::submit(op),
            #[cfg(any(unix, windows))]
            op @ (SyscallOp::SendHandles { .. } | SyscallOp::RecvHandles { .. }) => {
                Self::submit(op)
            }
            #[cfg(feature = "crypto")]
            op @ (SyscallOp::AeadSeal { .. }
            | SyscallOp::AeadOpen { .. }
            | SyscallOp::Hash { .. }
            | SyscallOp::Mac { .. }
            | SyscallOp::Kdf { .. }
            | SyscallOp::Sign { .. }
            | SyscallOp::Verify { .. }
            | SyscallOp::KeyExchange { .. }
            | SyscallOp::AsymmetricSeal { .. }
            | SyscallOp::AsymmetricOpen { .. }) => Self::submit(op),
            #[cfg(feature = "compression")]
            op @ (SyscallOp::Compress { .. } | SyscallOp::Decompress { .. }) => Self::submit(op),
            #[cfg(feature = "checksum")]
            op @ SyscallOp::Checksum { .. } => Self::submit(op),
            other @ (SyscallOp::Read { .. }
            | SyscallOp::Write { .. }
            | SyscallOp::ReadDirect { .. }
            | SyscallOp::WriteDirect { .. }
            | SyscallOp::Recv { .. }
            | SyscallOp::Send { .. }
            | SyscallOp::SendMsg { .. }
            | SyscallOp::RecvMsg { .. }
            | SyscallOp::SendZeroCopy { .. }
            | SyscallOp::SendMsgZeroCopy { .. }
            | SyscallOp::RecvZeroCopy { .. }
            | SyscallOp::Socket { .. }
            | SyscallOp::Accept { .. }
            | SyscallOp::Connect { .. }
            | SyscallOp::ConnectWithSetup { .. }
            | SyscallOp::Bind { .. }
            | SyscallOp::Listen { .. }
            | SyscallOp::SetOption { .. }
            | SyscallOp::Shutdown { .. }
            | SyscallOp::PipeConnect { .. }
            | SyscallOp::PipeDisconnect { .. }
            | SyscallOp::LockFile { .. }
            | SyscallOp::UnlockFile { .. }
            | SyscallOp::SerialControl { .. }
            | SyscallOp::I2cControl { .. }
            | SyscallOp::PollReady { .. }
            | SyscallOp::FenceWait { .. }
            | SyscallOp::SerialDrain { .. }
            | SyscallOp::SerialWait { .. }
            | SyscallOp::WatchVnode { .. }
            | SyscallOp::OpenAt { .. }
            | SyscallOp::Close { .. }
            | SyscallOp::Statx { .. }
            | SyscallOp::MkdirAt { .. }
            | SyscallOp::UnlinkAt { .. }
            | SyscallOp::RenameAt { .. }
            | SyscallOp::Truncate { .. }
            | SyscallOp::SymlinkAt { .. }
            | SyscallOp::LinkAt { .. }
            | SyscallOp::FileAdvise { .. }
            | SyscallOp::SyncFileRange { .. }
            | SyscallOp::GetXattr { .. }
            | SyscallOp::SetXattr { .. }
            | SyscallOp::FGetXattr { .. }
            | SyscallOp::FSetXattr { .. }
            | SyscallOp::FsSync { .. }
            | SyscallOp::RawFcntl { .. }
            | SyscallOp::RawIoctl { .. }
            | SyscallOp::RawUringCmd { .. }
            | SyscallOp::Fallocate { .. }
            | SyscallOp::Splice { .. }
            | SyscallOp::Tee { .. }
            | SyscallOp::CopyFileRange { .. }
            | SyscallOp::Transfer { .. }
            | SyscallOp::MemAdvise { .. }
            | SyscallOp::VmCommit { .. }
            | SyscallOp::VmDecommit { .. }
            | SyscallOp::MemMap { .. }
            | SyscallOp::MemUnmap { .. }
            | SyscallOp::Timeout { .. }
            | SyscallOp::LinkTimeout { .. }
            | SyscallOp::SignalWait { .. }
            | SyscallOp::Pipe { .. }
            | SyscallOp::WaitChild { .. }
            | SyscallOp::Spawn { .. }
            | SyscallOp::FutexWait { .. }
            | SyscallOp::FutexWake { .. }
            | SyscallOp::ResolveDns { .. }) => Self::submit(other),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per held operation kind: exhaustive match (AGENTS.md §3)"
    )]
    fn cancel(self) -> Held<S, Canceling> {
        match self {
            Self::Read(buf) => Held::Read(buf.cancel()),
            Self::Write(buf) => Held::Write(buf.cancel()),
            Self::ReadDirect(buf) => Held::ReadDirect(buf.cancel()),
            Self::WriteDirect(buf) => Held::WriteDirect(buf.cancel()),
            Self::Readv { bufs, vectored } => {
                Held::Readv { bufs: bufs.into_iter().map(IoBuf::cancel).collect(), vectored }
            }
            Self::Writev { bufs, vectored } => {
                Held::Writev { bufs: bufs.into_iter().map(IoBuf::cancel).collect(), vectored }
            }
            Self::ReadvDirect { bufs, vectored } => {
                Held::ReadvDirect { bufs: bufs.into_iter().map(IoBuf::cancel).collect(), vectored }
            }
            Self::WritevDirect { bufs, vectored } => {
                Held::WritevDirect { bufs: bufs.into_iter().map(IoBuf::cancel).collect(), vectored }
            }
            Self::Recv(buf) => Held::Recv(buf.cancel()),
            Self::Send(buf) => Held::Send(buf.cancel()),
            Self::SendMsg(bufs) => Held::SendMsg(bufs.into_iter().map(IoBuf::cancel).collect()),
            Self::RecvMsg(bufs) => Held::RecvMsg(bufs.into_iter().map(IoBuf::cancel).collect()),
            Self::SendZeroCopy(buf) => Held::SendZeroCopy(buf.cancel()),
            Self::SendMsgZeroCopy(bufs) => {
                Held::SendMsgZeroCopy(bufs.into_iter().map(IoBuf::cancel).collect())
            }
            Self::RecvZeroCopy(buf) => Held::RecvZeroCopy(buf.cancel()),
            #[cfg(any(unix, windows))]
            Self::SendHandles(handles, transfer) => Held::SendHandles(handles, transfer),
            #[cfg(any(unix, windows))]
            Self::RecvHandles(buf) => Held::RecvHandles(buf),
            Self::Socket => Held::Socket,
            Self::Accept { setup } => Held::Accept { setup },
            Self::Connect(setup) => Held::Connect(setup),
            Self::Bind => Held::Bind,
            Self::Listen => Held::Listen,
            Self::SetOption => Held::SetOption,
            Self::Shutdown => Held::Shutdown,
            Self::PipeConnect => Held::PipeConnect,
            Self::PipeDisconnect => Held::PipeDisconnect,
            Self::LockFile => Held::LockFile,
            Self::UnlockFile => Held::UnlockFile,
            Self::SerialControl => Held::SerialControl,
            Self::I2cControl { bus } => Held::I2cControl { bus },
            Self::WatchVnode => Held::WatchVnode,
            Self::PollReady => Held::PollReady,
            Self::FenceWait => Held::FenceWait,
            Self::SerialDrain => Held::SerialDrain,
            Self::SerialWait => Held::SerialWait,
            Self::Offload => Held::Offload,
            Self::OpenAt { path, disposition } => Held::OpenAt { path, disposition },
            Self::Close(descriptor) => Held::Close(descriptor),
            Self::Statx { path, buf } => Held::Statx { path, buf },
            Self::MkdirAt(path) => Held::MkdirAt(path),
            Self::UnlinkAt(path) => Held::UnlinkAt(path),
            Self::RenameAt { from, to } => Held::RenameAt { from, to },
            Self::Truncate => Held::Truncate,
            Self::SymlinkAt { target, link } => Held::SymlinkAt { target, link },
            Self::LinkAt { old_path, new_path } => Held::LinkAt { old_path, new_path },
            Self::FileAdvise => Held::FileAdvise,
            Self::SyncFileRange => Held::SyncFileRange,
            Self::GetXattr { path, name, buf } => Held::GetXattr { path, name, buf: buf.cancel() },
            Self::SetXattr { path, name, value } => {
                Held::SetXattr { path, name, value: value.cancel() }
            }
            Self::FGetXattr { name, buf } => Held::FGetXattr { name, buf: buf.cancel() },
            Self::FSetXattr { name, value } => Held::FSetXattr { name, value: value.cancel() },
            Self::FsSync => Held::FsSync,
            Self::RawFcntl => Held::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(out) => Held::DeviceIoControl(out.cancel()),
            Self::RawIoctl => Held::RawIoctl,
            Self::RawUringCmd(buf) => Held::RawUringCmd(buf.map(IoBuf::cancel)),
            Self::Fallocate => Held::Fallocate,
            Self::Splice => Held::Splice,
            Self::Tee => Held::Tee,
            Self::CopyFileRange => Held::CopyFileRange,
            Self::TransferIn(buf) => Held::TransferIn(buf.cancel()),
            Self::TransferOut(buf) => Held::TransferOut(buf.cancel()),
            Self::TransferCopy { from, to } => {
                Held::TransferCopy { from: from.cancel(), to: to.cancel() }
            }
            Self::Transfer(via) => Held::Transfer(via),
            Self::TransferBounce(bounce) => Held::TransferBounce(bounce.cancel()),
            Self::HandoffRead => Held::HandoffRead,
            Self::HandoffRecv => Held::HandoffRecv,
            Self::HandoffWrite => Held::HandoffWrite,
            Self::HandoffSend => Held::HandoffSend,
            Self::FusedCopyFileRange { partner } => Held::FusedCopyFileRange { partner },
            Self::FusedSplice { partner } => Held::FusedSplice { partner },
            #[cfg(feature = "crypto")]
            Self::AeadSeal { src, dst } => Held::AeadSeal { src: src.cancel(), dst: dst.cancel() },
            #[cfg(feature = "crypto")]
            Self::AeadOpen { src, dst } => Held::AeadOpen { src: src.cancel(), dst: dst.cancel() },
            #[cfg(feature = "crypto")]
            Self::Hash(buf) => Held::Hash(buf.cancel()),
            #[cfg(feature = "compression")]
            Self::TransformPair { kind, src, dst } => {
                Held::TransformPair { kind, src: src.cancel(), dst: dst.cancel() }
            }
            #[cfg(feature = "checksum")]
            Self::Checksum(buf) => Held::Checksum(buf.cancel()),
            #[cfg(feature = "crypto")]
            Self::CryptoPair { kind, src, dst } => {
                Held::CryptoPair { kind, src: src.cancel(), dst: dst.cancel() }
            }
            #[cfg(feature = "crypto")]
            Self::Kdf { dst } => Held::Kdf { dst: dst.cancel() },
            #[cfg(feature = "crypto")]
            Self::Verify { message, signature } => {
                Held::Verify { message: message.cancel(), signature: signature.cancel() }
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { kind, done, partner } => {
                Held::HandoffTransform { kind, done, partner }
            }
            #[cfg(feature = "crypto")]
            Self::TlsEncrypt(buf) => Held::TlsEncrypt(buf.map(IoBuf::cancel)),
            #[cfg(feature = "crypto")]
            Self::TlsDecrypt(out) => Held::TlsDecrypt(out.cancel()),
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { buf, partner } => {
                Held::FusedTlsSend { buf: buf.map(IoBuf::cancel), partner }
            }
            #[cfg(feature = "crypto")]
            Self::FusedTlsRecv { out, partner } => {
                Held::FusedTlsRecv { out: out.cancel(), partner }
            }
            Self::MemAdvise { buf, advice, assurance } => {
                Held::MemAdvise { buf: buf.cancel(), advice, assurance }
            }
            Self::VmCommit(range) => Held::VmCommit(range),
            Self::VmDecommit(range) => Held::VmDecommit(range),
            Self::MemMap(range) => Held::MemMap(range),
            Self::MemUnmap(range) => Held::MemUnmap(range),
            Self::Timeout => Held::Timeout,
            Self::LinkTimeout => Held::LinkTimeout,
            Self::SignalWait(buf) => Held::SignalWait(buf),
            Self::Pipe => Held::Pipe,
            Self::WaitChild { child, mode } => Held::WaitChild { child, mode },
            Self::Spawn(command) => Held::Spawn(command),
            Self::FutexWait(word) => Held::FutexWait(word),
            Self::FutexWake(word) => Held::FutexWake(word),
            Self::ResolveDns { host, buf } => Held::ResolveDns { host, buf },
        }
    }
}

impl<S: KernelSource, P: Phase> Held<S, P> {
    /// The granules the operation changes and how, if it changes a
    /// reservation's.
    #[expect(clippy::too_many_lines, reason = "one arm per operation: exhaustive match")]
    const fn change(&self) -> Option<(HeldRange, Change)> {
        match *self {
            #[cfg(any(unix, windows))]
            Self::SendHandles(..) | Self::RecvHandles(_) => None,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => None,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash(_)
            | Self::CryptoPair { .. }
            | Self::Kdf { .. }
            | Self::Verify { .. }
            | Self::TlsEncrypt(_)
            | Self::TlsDecrypt(_)
            | Self::FusedTlsSend { .. }
            | Self::FusedTlsRecv { .. } => None,
            #[cfg(feature = "compression")]
            Self::TransformPair { .. } => None,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => None,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { .. } => None,
            Self::VmCommit(range) => Some((range, Change::Commit)),
            Self::VmDecommit(range) => Some((range, Change::Decommit)),
            Self::MemMap(range) => Some((range, Change::Map)),
            Self::MemUnmap(range) => Some((range, Change::Unmap)),
            Self::Read(_)
            | Self::Write(_)
            | Self::ReadDirect(_)
            | Self::WriteDirect(_)
            | Self::Readv { .. }
            | Self::Writev { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Recv(_)
            | Self::Send(_)
            | Self::SendMsg(_)
            | Self::RecvMsg(_)
            | Self::SendZeroCopy(_)
            | Self::SendMsgZeroCopy(_)
            | Self::RecvZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Connect(_)
            | Self::Bind
            | Self::Listen
            | Self::SetOption
            | Self::Shutdown
            | Self::PipeConnect
            | Self::PipeDisconnect
            | Self::LockFile
            | Self::UnlockFile
            | Self::SerialControl
            | Self::I2cControl { .. }
            | Self::PollReady
            | Self::FenceWait
            | Self::SerialDrain
            | Self::SerialWait
            | Self::Offload
            | Self::WatchVnode
            | Self::OpenAt { .. }
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::Truncate
            | Self::SymlinkAt { .. }
            | Self::LinkAt { .. }
            | Self::FileAdvise
            | Self::SyncFileRange
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::FsSync
            | Self::RawFcntl
            | Self::RawIoctl
            | Self::RawUringCmd(_)
            | Self::Fallocate
            | Self::Splice
            | Self::Tee
            | Self::CopyFileRange
            | Self::TransferIn(_)
            | Self::TransferOut(_)
            | Self::TransferCopy { .. }
            | Self::Transfer(_)
            | Self::TransferBounce(_)
            | Self::HandoffRead
            | Self::HandoffRecv
            | Self::HandoffWrite
            | Self::HandoffSend
            | Self::FusedCopyFileRange { .. }
            | Self::FusedSplice { .. }
            | Self::MemAdvise { .. }
            | Self::Timeout
            | Self::LinkTimeout
            | Self::SignalWait(_)
            | Self::Pipe
            | Self::WaitChild { .. }
            | Self::Spawn(_)
            | Self::FutexWait(_)
            | Self::FutexWake(_)
            | Self::ResolveDns { .. } => None,
        }
    }

    #[expect(clippy::too_many_lines, reason = "one kind per held operation")]
    const fn kind(&self) -> SyscallOpKind {
        match self {
            Self::Read(_) | Self::HandoffRead => SyscallOpKind::Read,
            Self::Write(_) | Self::HandoffWrite => SyscallOpKind::Write,
            Self::ReadDirect(_) => SyscallOpKind::ReadDirect,
            Self::WriteDirect(_) => SyscallOpKind::WriteDirect,
            Self::Readv { .. } => SyscallOpKind::Readv,
            Self::Writev { .. } => SyscallOpKind::Writev,
            Self::ReadvDirect { .. } => SyscallOpKind::ReadvDirect,
            Self::WritevDirect { .. } => SyscallOpKind::WritevDirect,
            Self::Recv(_) | Self::HandoffRecv => SyscallOpKind::Recv,
            Self::Send(_) | Self::HandoffSend => SyscallOpKind::Send,
            Self::SendMsg(_) => SyscallOpKind::SendMsg,
            Self::RecvMsg(_) => SyscallOpKind::RecvMsg,
            Self::SendZeroCopy(_) => SyscallOpKind::SendZeroCopy,
            Self::SendMsgZeroCopy(_) => SyscallOpKind::SendMsgZeroCopy,
            Self::RecvZeroCopy(_) => SyscallOpKind::RecvZeroCopy,
            #[cfg(any(unix, windows))]
            Self::SendHandles(..) => SyscallOpKind::SendHandles,
            #[cfg(any(unix, windows))]
            Self::RecvHandles(_) => SyscallOpKind::RecvHandles,
            Self::Socket => SyscallOpKind::Socket,
            Self::Accept { .. } => SyscallOpKind::Accept,
            Self::Connect(_) => SyscallOpKind::Connect,
            Self::Bind => SyscallOpKind::Bind,
            Self::Listen => SyscallOpKind::Listen,
            Self::SetOption => SyscallOpKind::SetOption,
            Self::Shutdown => SyscallOpKind::Shutdown,
            Self::PipeConnect => SyscallOpKind::PipeConnect,
            Self::PipeDisconnect => SyscallOpKind::PipeDisconnect,
            Self::LockFile => SyscallOpKind::LockFile,
            Self::UnlockFile => SyscallOpKind::UnlockFile,
            Self::SerialControl => SyscallOpKind::SerialControl,
            Self::I2cControl { .. } => SyscallOpKind::I2cControl,
            Self::WatchVnode => SyscallOpKind::WatchVnode,
            Self::PollReady => SyscallOpKind::PollReady,
            Self::FenceWait => SyscallOpKind::FenceWait,
            Self::SerialDrain => SyscallOpKind::SerialDrain,
            Self::SerialWait => SyscallOpKind::SerialWait,
            Self::Offload => SyscallOpKind::Offload,
            Self::OpenAt { .. } => SyscallOpKind::OpenAt,
            Self::Close(_) => SyscallOpKind::Close,
            Self::Statx { .. } => SyscallOpKind::Statx,
            Self::MkdirAt(_) => SyscallOpKind::MkdirAt,
            Self::UnlinkAt(_) => SyscallOpKind::UnlinkAt,
            Self::RenameAt { .. } => SyscallOpKind::RenameAt,
            Self::Truncate => SyscallOpKind::Truncate,
            Self::SymlinkAt { .. } => SyscallOpKind::SymlinkAt,
            Self::LinkAt { .. } => SyscallOpKind::LinkAt,
            Self::FileAdvise => SyscallOpKind::FileAdvise,
            Self::SyncFileRange => SyscallOpKind::SyncFileRange,
            Self::GetXattr { .. } => SyscallOpKind::GetXattr,
            Self::SetXattr { .. } => SyscallOpKind::SetXattr,
            Self::FGetXattr { .. } => SyscallOpKind::FGetXattr,
            Self::FSetXattr { .. } => SyscallOpKind::FSetXattr,
            Self::FsSync => SyscallOpKind::FsSync,
            Self::RawFcntl => SyscallOpKind::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => SyscallOpKind::RawIoctl,
            Self::RawIoctl => SyscallOpKind::RawIoctl,
            Self::RawUringCmd(_) => SyscallOpKind::RawUringCmd,
            Self::Fallocate => SyscallOpKind::Fallocate,
            Self::Splice | Self::FusedSplice { .. } => SyscallOpKind::Splice,
            Self::Tee => SyscallOpKind::Tee,
            Self::CopyFileRange | Self::FusedCopyFileRange { .. } => SyscallOpKind::CopyFileRange,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. } | Self::TlsEncrypt(_) => SyscallOpKind::AeadEncrypt,
            #[cfg(feature = "crypto")]
            Self::AeadOpen { .. } | Self::TlsDecrypt(_) => SyscallOpKind::AeadDecrypt,
            #[cfg(feature = "crypto")]
            Self::Hash(_) => SyscallOpKind::Hash,
            #[cfg(feature = "compression")]
            Self::TransformPair { kind, .. } => *kind,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => SyscallOpKind::Checksum,
            #[cfg(feature = "crypto")]
            Self::CryptoPair { kind, .. } => *kind,
            #[cfg(feature = "crypto")]
            Self::Kdf { .. } => SyscallOpKind::Kdf,
            #[cfg(feature = "crypto")]
            Self::Verify { .. } => SyscallOpKind::Verify,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { kind, .. } => *kind,
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { .. } => SyscallOpKind::SendMsg,
            #[cfg(feature = "crypto")]
            Self::FusedTlsRecv { .. } => SyscallOpKind::RecvMsg,
            Self::TransferIn(_)
            | Self::TransferOut(_)
            | Self::TransferCopy { .. }
            | Self::Transfer(_)
            | Self::TransferBounce(_) => SyscallOpKind::Transfer,
            Self::MemAdvise { .. } => SyscallOpKind::MemAdvise,
            Self::VmCommit(_) => SyscallOpKind::VmCommit,
            Self::VmDecommit(_) => SyscallOpKind::VmDecommit,
            Self::MemMap(_) => SyscallOpKind::MemMap,
            Self::MemUnmap(_) => SyscallOpKind::MemUnmap,
            Self::Timeout => SyscallOpKind::Timeout,
            Self::LinkTimeout => SyscallOpKind::LinkTimeout,
            Self::SignalWait(_) => SyscallOpKind::SignalWait,
            Self::Pipe => SyscallOpKind::Pipe,
            Self::WaitChild { .. } => SyscallOpKind::WaitChild,
            Self::Spawn(_) => SyscallOpKind::Spawn,
            Self::FutexWait(_) => SyscallOpKind::FutexWait,
            Self::FutexWake(_) => SyscallOpKind::FutexWake,
            Self::ResolveDns { .. } => SyscallOpKind::ResolveDns,
        }
    }

    /// Whether a successful result is a descriptor the operation created,
    /// rather than a byte count.
    #[expect(clippy::too_many_lines, reason = "one line per kind of operation")]
    const fn creates_descriptor(&self) -> bool {
        match self {
            #[cfg(any(unix, windows))]
            Self::SendHandles(..) | Self::RecvHandles(_) => false,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => false,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash(_)
            | Self::CryptoPair { .. }
            | Self::Kdf { .. }
            | Self::Verify { .. }
            | Self::TlsEncrypt(_)
            | Self::TlsDecrypt(_)
            | Self::FusedTlsSend { .. }
            | Self::FusedTlsRecv { .. } => false,
            #[cfg(feature = "compression")]
            Self::TransformPair { .. } => false,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => false,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { .. } => false,
            Self::Socket | Self::Accept { .. } | Self::OpenAt { .. } => true,
            Self::Read(_)
            | Self::Write(_)
            | Self::ReadDirect(_)
            | Self::WriteDirect(_)
            | Self::Readv { .. }
            | Self::Writev { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Recv(_)
            | Self::Send(_)
            | Self::SendMsg(_)
            | Self::RecvMsg(_)
            | Self::SendZeroCopy(_)
            | Self::SendMsgZeroCopy(_)
            | Self::RecvZeroCopy(_)
            | Self::Connect(_)
            | Self::Bind
            | Self::Listen
            | Self::SetOption
            | Self::Shutdown
            | Self::PipeConnect
            | Self::PipeDisconnect
            | Self::LockFile
            | Self::UnlockFile
            | Self::SerialControl
            | Self::I2cControl { .. }
            | Self::PollReady
            | Self::FenceWait
            | Self::SerialDrain
            | Self::SerialWait
            | Self::Offload
            | Self::WatchVnode
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::Truncate
            | Self::SymlinkAt { .. }
            | Self::LinkAt { .. }
            | Self::FileAdvise
            | Self::SyncFileRange
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::FsSync
            | Self::RawFcntl
            | Self::RawIoctl
            | Self::RawUringCmd(_)
            | Self::Fallocate
            | Self::Splice
            | Self::Tee
            | Self::CopyFileRange
            | Self::TransferIn(_)
            | Self::TransferOut(_)
            | Self::TransferCopy { .. }
            | Self::Transfer(_)
            | Self::TransferBounce(_)
            | Self::HandoffRead
            | Self::HandoffRecv
            | Self::HandoffWrite
            | Self::HandoffSend
            | Self::FusedCopyFileRange { .. }
            | Self::FusedSplice { .. }
            | Self::MemAdvise { .. }
            | Self::VmCommit(_)
            | Self::VmDecommit(_)
            | Self::MemMap(_)
            | Self::MemUnmap(_)
            | Self::Timeout
            | Self::LinkTimeout
            | Self::SignalWait(_)
            | Self::Pipe
            | Self::WaitChild { .. }
            | Self::Spawn(_)
            | Self::FutexWait(_)
            | Self::FutexWake(_)
            | Self::ResolveDns { .. } => false,
        }
    }

    /// What a failure that reported no byte count did. A failed `read` or
    /// `write` moved nothing (POSIX and Win32 report a short count instead
    /// of an error); a failed `fsync` may have flushed part of the data,
    /// and POSIX leaves a socket's state unspecified after a failed
    /// `connect` (some systems refuse to retry on it).
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per held operation kind: exhaustive match (AGENTS.md §3)"
    )]
    const fn quiet_failure(&self) -> FailureEffect {
        match self {
            #[cfg(any(unix, windows))]
            Self::SendHandles(..) | Self::RecvHandles(_) => FailureEffect::NoEffect,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => FailureEffect::NoEffect,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash(_)
            | Self::CryptoPair { .. }
            | Self::Kdf { .. }
            | Self::Verify { .. }
            | Self::TlsEncrypt(_)
            | Self::TlsDecrypt(_)
            | Self::FusedTlsSend { .. }
            | Self::FusedTlsRecv { .. } => FailureEffect::NoEffect,
            #[cfg(feature = "compression")]
            Self::TransformPair { .. } => FailureEffect::NoEffect,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => FailureEffect::NoEffect,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { .. } => FailureEffect::NoEffect,
            // As for the operation it lowered to.
            Self::Transfer(SyscallOpKind::CopyFileRange) => FailureEffect::Uncertain,
            Self::TransferIn(_)
            | Self::TransferOut(_)
            | Self::TransferCopy { .. }
            | Self::Transfer(_)
            | Self::TransferBounce(_)
            | Self::HandoffRead
            | Self::HandoffRecv
            | Self::HandoffWrite
            | Self::HandoffSend
            | Self::FusedSplice { .. }
            | Self::Read(_)
            | Self::Write(_)
            | Self::ReadDirect(_)
            | Self::WriteDirect(_)
            | Self::Readv { .. }
            | Self::Writev { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Recv(_)
            | Self::Send(_)
            | Self::SendMsg(_)
            | Self::RecvMsg(_)
            | Self::SendZeroCopy(_)
            | Self::SendMsgZeroCopy(_)
            | Self::RecvZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Bind
            | Self::Listen
            | Self::SetOption
            | Self::Shutdown
            | Self::PipeConnect
            | Self::PipeDisconnect
            | Self::LockFile
            | Self::UnlockFile
            | Self::SerialControl
            | Self::PollReady
            | Self::FenceWait
            | Self::SerialDrain
            | Self::SerialWait
            | Self::Offload
            | Self::WatchVnode
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::SymlinkAt { .. }
            | Self::LinkAt { .. }
            | Self::FileAdvise
            | Self::GetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::Splice
            | Self::Tee
            | Self::Timeout
            | Self::LinkTimeout
            // A failed read of a signalfd took no signal; a failed
            // lookup changed nothing.
            | Self::SignalWait(_)
            | Self::Pipe
            | Self::WaitChild { .. }
            | Self::Spawn(_)
            | Self::FutexWait(_)
            | Self::FutexWake(_)
            | Self::ResolveDns { .. }
            // A map that left its granules unknown says so
            // (`Moved::Unknown`); any other failure reserved them again.
            // A commit or decommit that could not undo what it did says
            // so too (`sys::os::commit`, `sys::os::decommit`), as does an
            // unmap (`pool::unmap_granules`: always on Unix).
            | Self::MemMap(_)
            | Self::MemUnmap(_)
            | Self::VmCommit(_)
            | Self::VmDecommit(_) => FailureEffect::NoEffect,
            Self::OpenAt { disposition, .. } if !disposition.modifies() => FailureEffect::NoEffect,
            Self::I2cControl { bus: false } => FailureEffect::NoEffect,
            // Every advice but `DontNeed` leaves the bytes as they were;
            // `madvise` may fail part-way, after emptying some pages.
            Self::MemAdvise { advice, .. } if !matches!(advice, Advice::DontNeed) => {
                FailureEffect::NoEffect
            }
            Self::MemAdvise { .. }
            | Self::FsSync
            | Self::Truncate
            | Self::SyncFileRange
            | Self::SetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::RawFcntl
            | Self::RawIoctl
            // A transfer may have reached the device before it failed.
            | Self::I2cControl { bus: true }
            | Self::RawUringCmd(_)
            | Self::Fallocate
            | Self::CopyFileRange
            | Self::FusedCopyFileRange { .. }
            | Self::Connect(_)
            | Self::OpenAt { .. }
            | Self::Close(_) => FailureEffect::Uncertain,
        }
    }

    /// The address range a `DontNeed` empties, as `(start, end)`; `None`
    /// for every other operation.
    #[cfg(target_os = "linux")]
    fn dont_need_range(&self) -> Option<(usize, usize)> {
        // A vouched advice may run on a pinned slab (`AdviseVouch`).
        let Self::MemAdvise { buf, advice: Advice::DontNeed, assurance: Assurance::Checked } = self
        else {
            return None;
        };
        let (address, capacity, _) = buf.raw_parts();
        let start = address.as_ptr().addr();
        Some((start, start.saturating_add(capacity)))
    }

    /// What a cancellation that reported no byte count did. A cancelled
    /// connect may have connected, or go on connecting: the handshake runs
    /// in the network stack, which the cancel does not stop.
    #[expect(clippy::too_many_lines, reason = "one arm per operation: exhaustive match")]
    const fn quiet_cancel(&self) -> CancelEffect {
        match self {
            #[cfg(any(unix, windows))]
            Self::SendHandles(..) | Self::RecvHandles(_) => CancelEffect::NoEffect,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(_) => CancelEffect::NoEffect,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::Hash(_)
            | Self::CryptoPair { .. }
            | Self::Kdf { .. }
            | Self::Verify { .. }
            | Self::TlsEncrypt(_)
            | Self::TlsDecrypt(_)
            | Self::FusedTlsSend { .. }
            | Self::FusedTlsRecv { .. } => CancelEffect::NoEffect,
            #[cfg(feature = "compression")]
            Self::TransformPair { .. } => CancelEffect::NoEffect,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => CancelEffect::NoEffect,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { .. } => CancelEffect::NoEffect,
            // The driver may have acted on a cancelled command.
            Self::Connect(_) | Self::RawUringCmd(_) => CancelEffect::Uncertain,
            Self::Read(_)
            | Self::Write(_)
            | Self::ReadDirect(_)
            | Self::WriteDirect(_)
            | Self::Readv { .. }
            | Self::Writev { .. }
            | Self::ReadvDirect { .. }
            | Self::WritevDirect { .. }
            | Self::Recv(_)
            | Self::Send(_)
            | Self::SendMsg(_)
            | Self::RecvMsg(_)
            | Self::SendZeroCopy(_)
            | Self::SendMsgZeroCopy(_)
            | Self::RecvZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Bind
            | Self::Listen
            | Self::SetOption
            | Self::Shutdown
            | Self::PipeConnect
            | Self::PipeDisconnect
            | Self::LockFile
            | Self::UnlockFile
            | Self::SerialControl
            | Self::I2cControl { .. }
            | Self::PollReady
            | Self::FenceWait
            | Self::SerialDrain
            | Self::SerialWait
            | Self::Offload
            | Self::WatchVnode
            | Self::OpenAt { .. }
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::Truncate
            | Self::SymlinkAt { .. }
            | Self::LinkAt { .. }
            | Self::FileAdvise
            | Self::SyncFileRange
            | Self::GetXattr { .. }
            | Self::SetXattr { .. }
            | Self::FGetXattr { .. }
            | Self::FSetXattr { .. }
            | Self::FsSync
            | Self::RawFcntl
            | Self::RawIoctl
            | Self::Fallocate
            | Self::Splice
            | Self::Tee
            | Self::CopyFileRange
            | Self::TransferIn(_)
            | Self::TransferOut(_)
            | Self::TransferCopy { .. }
            | Self::Transfer(_)
            | Self::TransferBounce(_)
            | Self::HandoffRead
            | Self::HandoffRecv
            | Self::HandoffWrite
            | Self::HandoffSend
            | Self::FusedCopyFileRange { .. }
            | Self::FusedSplice { .. }
            | Self::MemAdvise { .. }
            | Self::Timeout
            | Self::LinkTimeout
            // The pool cancels a change of granules only before it starts.
            | Self::VmCommit(_)
            | Self::VmDecommit(_)
            | Self::MemMap(_)
            | Self::MemUnmap(_)
            // A cancelled wait took no signal; it stays pending. A
            // lookup is cancelled only before it starts.
            | Self::SignalWait(_)
            | Self::Pipe
            | Self::WaitChild { .. }
            | Self::Spawn(_)
            | Self::FutexWait(_)
            | Self::FutexWake(_)
            | Self::ResolveDns { .. } => CancelEffect::NoEffect,
        }
    }

    /// Takes everything back from the backend. `created` is the descriptor
    /// a successful `Socket`, `Accept` or `OpenAt` reported, and nothing otherwise.
    ///
    /// # Safety
    ///
    /// The backend must have reported the operation's terminal result, so
    /// it holds no pointer into the operation's memory any more. `created`
    /// is a descriptor that operation created, owned by nothing else. A
    /// `Close` reports a cancellation only if it did not close the
    /// descriptor.
    #[expect(clippy::too_many_lines, reason = "one completion arm per held operation")]
    unsafe fn complete(self, outcome: TerminalOutcome, created: Option<u32>) -> Done<S> {
        let transferred = outcome.transferred();
        // SAFETY: forwarded from the caller.
        let adopt = || created.and_then(|raw| unsafe { crate::sys::os::adopt(raw) });
        match self {
            Self::Read(buf) => {
                let len = usize_from(transferred);
                // SAFETY: forwarded from the caller.
                Done::Read(unsafe { buf.complete_with_len(len) })
            }
            Self::ReadDirect(buf) => {
                let len = usize_from(transferred);
                // SAFETY: forwarded from the caller.
                Done::ReadDirect(unsafe { buf.complete_with_len(len) })
            }
            Self::Recv(buf) => {
                let len = usize_from(transferred);
                // SAFETY: forwarded from the caller.
                Done::Recv(unsafe { buf.complete_with_len(len) })
            }
            // SAFETY: forwarded from the caller.
            Self::Write(buf) => Done::Write(unsafe { buf.complete() }),
            Self::Readv { bufs, .. } => Done::Readv(complete_readv_bufs(bufs, transferred)),
            Self::Writev { bufs, .. } => {
                // SAFETY: forwarded from the caller.
                Done::Writev(bufs.into_iter().map(|buf| unsafe { buf.complete() }).collect())
            }
            Self::ReadvDirect { bufs, .. } => {
                Done::ReadvDirect(complete_readv_bufs(bufs, transferred))
            }
            Self::WritevDirect { bufs, .. } => {
                // SAFETY: forwarded from the caller.
                Done::WritevDirect(bufs.into_iter().map(|buf| unsafe { buf.complete() }).collect())
            }
            // SAFETY: forwarded from the caller.
            Self::WriteDirect(buf) => Done::WriteDirect(unsafe { buf.complete() }),
            // SAFETY: forwarded from the caller.
            Self::Send(buf) => Done::Send(unsafe { buf.complete() }),
            Self::RecvMsg(bufs) => {
                Done::RecvMsg { bufs: complete_readv_bufs(bufs, transferred), message: None }
            }
            Self::SendMsg(bufs) => {
                // SAFETY: forwarded from the caller, for every source segment.
                Done::SendMsg(bufs.into_iter().map(|buf| unsafe { buf.complete() }).collect())
            }
            // SAFETY: forwarded from the caller; the driver reports a
            // zero-copy send only after the kernel's release notification.
            Self::SendZeroCopy(buf) => Done::SendZeroCopy(unsafe { buf.complete() }),
            Self::SendMsgZeroCopy(bufs) => {
                // SAFETY: the driver has observed the release for every segment.
                Done::SendMsgZeroCopy(
                    bufs.into_iter().map(|buf| unsafe { buf.complete() }).collect(),
                )
            }
            Self::RecvZeroCopy(buf) => {
                let len = usize_from(transferred);
                // SAFETY: forwarded from the caller; the driver wrote `transferred` bytes.
                Done::RecvZeroCopy(unsafe { buf.complete_with_len(len) })
            }
            #[cfg(any(unix, windows))]
            Self::SendHandles(mut handles, transfer) => {
                // A completed send delivered every right; closing the
                // originals turns the copy into a move.
                if transfer == crate::op::HandleTransfer::MoveOnSuccess
                    && matches!(outcome, TerminalOutcome::Completed(_))
                {
                    handles.clear();
                }
                Done::SendHandles(handles)
            }
            #[cfg(any(unix, windows))]
            Self::RecvHandles(mut buf) => {
                if !matches!(outcome, TerminalOutcome::Completed(_)) {
                    drop(buf.take());
                }
                Done::RecvHandles(buf)
            }
            Self::Socket => Done::Socket(adopt()),
            Self::Accept { .. } => Done::Accept(adopt()),
            Self::Connect(_) => Done::Connect,
            Self::Bind => Done::Bind,
            Self::Listen => Done::Listen,
            Self::SetOption => Done::SetOption,
            Self::Shutdown => Done::Shutdown,
            Self::PipeConnect => Done::PipeConnect,
            Self::PipeDisconnect => Done::PipeDisconnect,
            Self::LockFile => Done::LockFile,
            Self::UnlockFile => Done::UnlockFile,
            Self::SerialControl => Done::SerialControl,
            Self::I2cControl { .. } => Done::I2cControl,
            // Failures and cancellations move nothing; a delivery never is empty.
            Self::WatchVnode => Done::WatchVnode(
                Some(VnodeEvents::from_bits_truncate(transferred)).filter(|e| !e.is_empty()),
            ),
            Self::PollReady => Done::PollReady(
                Some(PollEvents::from_bits_truncate(transferred)).filter(|e| !e.is_empty()),
            ),
            Self::FenceWait => Done::FenceWait,
            Self::SerialDrain => Done::SerialDrain,
            Self::SerialWait => Done::SerialWait(
                Some(SerialEvents::from_bits_truncate(transferred)).filter(|e| !e.is_empty()),
            ),
            Self::Offload => Done::Offload,
            Self::OpenAt { path, .. } => {
                #[cfg(windows)]
                // SAFETY: the result belongs to this file open, as required by the caller.
                let file = created.map(|raw| unsafe { crate::sys::os::adopt_file(raw) });
                #[cfg(not(windows))]
                let file = adopt();
                Done::OpenAt { file, path }
            }
            Self::Close(descriptor) => {
                let still_open = matches!(outcome, TerminalOutcome::Canceled(_))
                    || (cfg!(windows) && matches!(outcome, TerminalOutcome::Failed { .. }));
                Done::Close(still_open.then(|| ManuallyDrop::into_inner(descriptor)))
            }
            Self::Statx { path, buf } => {
                let metadata = if matches!(outcome, TerminalOutcome::Completed(_)) {
                    // SAFETY: the operation succeeded, so its backend wrote
                    // the buffer in full, and it is done with it.
                    unsafe { crate::sys::os::decode_metadata(&buf) }
                } else {
                    None
                };
                Done::Statx { metadata, path, buf }
            }
            Self::MkdirAt(path) => Done::MkdirAt(path),
            Self::UnlinkAt(path) => Done::UnlinkAt(path),
            Self::RenameAt { from, to } => Done::RenameAt { from, to },
            Self::Truncate => Done::Truncate,
            Self::SymlinkAt { target, link } => Done::SymlinkAt { target, link },
            Self::LinkAt { old_path, new_path } => Done::LinkAt { old_path, new_path },
            Self::FileAdvise => Done::FileAdvise,
            Self::SyncFileRange => Done::SyncFileRange,
            Self::GetXattr { path, name, buf } => Done::GetXattr {
                path,
                name,
                // SAFETY: forwarded from the caller; the backend wrote at most `transferred` bytes.
                buf: unsafe { buf.complete_with_len(usize_from(transferred)) },
            },
            Self::SetXattr { path, name, value } => Done::SetXattr {
                path,
                name,
                // SAFETY: forwarded from the caller.
                value: unsafe { value.complete() },
            },
            Self::FGetXattr { name, buf } => Done::FGetXattr {
                name,
                // SAFETY: forwarded from the caller; the backend wrote at most `transferred` bytes.
                buf: unsafe { buf.complete_with_len(usize_from(transferred)) },
            },
            Self::FSetXattr { name, value } => Done::FSetXattr {
                name,
                // SAFETY: forwarded from the caller.
                value: unsafe { value.complete() },
            },
            Self::FsSync => Done::FsSync,
            Self::RawFcntl => Done::RawFcntl,
            #[cfg(all(windows, charon_hazmat))]
            Self::DeviceIoControl(out) => {
                // SAFETY: forwarded from the caller. IOCP validates the initialized count.
                Done::DeviceIoControl(unsafe { out.complete_with_len(usize_from(transferred)) })
            }
            Self::RawIoctl => Done::RawIoctl,
            // SAFETY: forwarded from the caller.
            Self::RawUringCmd(buf) => Done::RawUringCmd(buf.map(|buf| unsafe { buf.complete() })),
            Self::Fallocate => Done::Fallocate,
            Self::Splice => Done::Splice,
            Self::Tee => Done::Tee,
            Self::CopyFileRange => Done::CopyFileRange,
            Self::TransferIn(buf) => {
                let len = usize_from(transferred);
                // SAFETY: forwarded from the caller.
                Done::Transfer(Some(unsafe { buf.complete_with_len(len) }))
            }
            // SAFETY: forwarded from the caller.
            Self::TransferOut(buf) => Done::Transfer(Some(unsafe { buf.complete() })),
            Self::TransferCopy { from, to } => Done::TransferBuffers {
                // SAFETY: forwarded from the caller.
                from: unsafe { from.complete() },
                // SAFETY: forwarded from the caller.
                to: unsafe { to.complete_with_len(usize_from(transferred)) },
            },
            Self::Transfer(_) => Done::Transfer(None),
            Self::TransferBounce(bounce) => {
                // SAFETY: forwarded from the caller.
                drop(unsafe { bounce.buf.complete() });
                Done::Transfer(None)
            }
            Self::HandoffRead
            | Self::HandoffRecv
            | Self::HandoffWrite
            | Self::HandoffSend
            | Self::FusedCopyFileRange { .. }
            | Self::FusedSplice { .. } => Done::Handoff,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { src, dst } | Self::AeadOpen { src, dst } => Done::Aead {
                // SAFETY: forwarded from the caller.
                src: unsafe { src.complete() },
                // SAFETY: forwarded from the caller; on error `transferred == 0`
                // and `aead_open` already wiped `dst`.
                dst: unsafe { dst.complete_with_len(usize_from(transferred)) },
            },
            #[cfg(feature = "crypto")]
            Self::Hash(buf) => Done::Hash {
                // SAFETY: forwarded from the caller.
                buf: unsafe { buf.complete() },
                digest: None,
            },
            #[cfg(feature = "compression")]
            Self::TransformPair { src, dst, .. } => Done::Transform {
                // SAFETY: forwarded from the caller.
                src: unsafe { src.complete() },
                // SAFETY: forwarded from the caller.
                dst: unsafe { dst.complete_with_len(usize_from(transferred)) },
            },
            #[cfg(feature = "checksum")]
            Self::Checksum(buf) => Done::Checksum {
                // SAFETY: forwarded from the caller.
                buf: unsafe { buf.complete() },
                checksum: None,
            },
            #[cfg(feature = "crypto")]
            Self::CryptoPair { src, mut dst, .. } => {
                zeroize_dst_buf(&mut dst, outcome);
                Done::CryptoPair {
                    // SAFETY: forwarded from the caller.
                    src: unsafe { src.complete() },
                    // SAFETY: forwarded from the caller; wiped on non-Completed outcome.
                    dst: unsafe { dst.complete_with_len(usize_from(transferred)) },
                }
            }
            #[cfg(feature = "crypto")]
            Self::Kdf { mut dst } => {
                zeroize_dst_buf(&mut dst, outcome);
                // SAFETY: forwarded from the caller; wiped on non-Completed outcome.
                Done::Kdf { dst: unsafe { dst.complete_with_len(usize_from(transferred)) } }
            }
            #[cfg(feature = "crypto")]
            Self::Verify { message, signature } => Done::Verify {
                // SAFETY: forwarded from the caller.
                message: unsafe { message.complete() },
                // SAFETY: forwarded from the caller.
                signature: unsafe { signature.complete() },
            },
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { done, .. } => done.into_done(),
            #[cfg(feature = "crypto")]
            Self::TlsEncrypt(Some(buf)) | Self::FusedTlsSend { buf: Some(buf), .. } => {
                // SAFETY: forwarded from the caller.
                Done::Buffer(unsafe { buf.complete() })
            }
            #[cfg(feature = "crypto")]
            Self::TlsEncrypt(None) | Self::FusedTlsSend { buf: None, .. } => Done::Handoff,
            #[cfg(feature = "crypto")]
            Self::TlsDecrypt(out) => Done::TlsRecord {
                // SAFETY: forwarded from the caller; `TlsRecordCipher::open_record`
                // never touches `out` on authentication failure (`transferred == 0`).
                buf: unsafe { out.complete_with_len(usize_from(transferred)) },
                content_type: None,
            },
            #[cfg(feature = "crypto")]
            Self::FusedTlsRecv { out, .. } => {
                if !matches!(outcome, TerminalOutcome::Completed(_))
                    && matches!(out.cpu_view(), CpuView::ReadWrite)
                {
                    let (ptr, cap, _) = out.raw_parts();
                    // SAFETY: backend finished with `out`, which allows
                    // exclusive CPU writes across `cap` bytes and has at least
                    // `initialized_len()` leading bytes initialised.
                    unsafe { zeroize_uninit_buf(ptr, cap, out.initialized_len()) };
                }
                Done::TlsRecord {
                    // SAFETY: forwarded from the caller.
                    buf: unsafe { out.complete_with_len(usize_from(transferred)) },
                    content_type: None,
                }
            }
            // SAFETY: forwarded from the caller.
            Self::MemAdvise { buf, .. } => Done::MemAdvise(unsafe { buf.complete() }),
            Self::VmCommit(_) => Done::VmCommit,
            Self::VmDecommit(_) => Done::VmDecommit,
            Self::MemMap(_) => Done::MemMap,
            Self::MemUnmap(_) => Done::MemUnmap,
            Self::Timeout => Done::Timeout,
            Self::LinkTimeout => Done::LinkTimeout,
            Self::SignalWait(buf) => {
                let info = signal_info(&buf, outcome);
                Done::SignalWait { info, buf }
            }
            Self::Pipe => Done::Pipe(None),
            Self::WaitChild { mut child, mode } => {
                let status = finish_wait_child(&mut child, mode, outcome);
                Done::WaitChild { child, status }
            }
            Self::Spawn(mut command) => Done::Spawn { child: command.take_child(), command },
            Self::FutexWait(_) => Done::FutexWait,
            Self::FutexWake(_) => Done::FutexWake,
            Self::ResolveDns { host, mut buf } => {
                if !matches!(outcome, TerminalOutcome::Completed(_)) {
                    buf.clear();
                }
                Done::ResolveDns { host, buf }
            }
        }
    }

    const fn fused_partner(&self) -> Option<CompletionCookie> {
        match *self {
            Self::FusedCopyFileRange { partner } | Self::FusedSplice { partner } => Some(partner),
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { partner, .. } | Self::FusedTlsRecv { partner, .. } => {
                Some(partner)
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::HandoffTransform { partner, .. } => partner,
            _ => None,
        }
    }

    const fn take_vectored(&mut self) -> Option<VectoredCarrier> {
        if let Self::Readv { vectored, .. }
        | Self::Writev { vectored, .. }
        | Self::ReadvDirect { vectored, .. }
        | Self::WritevDirect { vectored, .. } = self
        {
            vectored.take()
        } else {
            None
        }
    }
}

/// Volatile-zeroes `cap` exclusively writable bytes at `ptr` whose tail
/// `init..cap` may still be uninitialised, without ever forming `&mut [u8]`
/// over uninitialised memory.
///
/// # Safety
///
/// `ptr` must point to `cap` exclusively writable bytes (no kernel or other
/// Rust reference may access them), and the first `init.min(cap)` bytes must
/// already be initialised.
#[cfg(feature = "crypto")]
unsafe fn zeroize_uninit_buf(ptr: NonNull<u8>, cap: usize, init: usize) {
    let init = init.min(cap);
    let uninit_tail = cap.saturating_sub(init);
    if uninit_tail > 0 {
        // SAFETY: `init <= cap` stays within the `cap`-byte allocation.
        let tail_ptr = unsafe { ptr.as_ptr().add(init) };
        // SAFETY: `tail_ptr` is exclusively writable for `uninit_tail` bytes;
        // writing zeroes initialises `init..cap` before forming `&mut [u8]`.
        unsafe { tail_ptr.write_bytes(0, uninit_tail) };
    }
    // SAFETY: `ptr` is exclusively writable and now initialised across `0..cap`.
    unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), cap) }.zeroize();
}

const fn apply_event_payload<S: KernelSource>(
    done: &mut Done<S>,
    outcome: TerminalOutcome,
    event: &Event,
) {
    if let Done::RecvMsg { message, .. } = done {
        *message = event.message;
    }
    #[cfg(feature = "crypto")]
    if let Done::Hash { digest, .. } = done
        && matches!(outcome, TerminalOutcome::Completed(_))
    {
        *digest = event.digest;
    }
    #[cfg(feature = "crypto")]
    if let Done::HandoffDigest(digest) = done
        && matches!(outcome, TerminalOutcome::Completed(_))
    {
        *digest = event.digest;
    }
    #[cfg(feature = "checksum")]
    if let Done::Checksum { checksum, .. } | Done::HandoffChecksum(checksum) = done
        && matches!(outcome, TerminalOutcome::Completed(_))
    {
        *checksum = event.checksum;
    }
    #[cfg(feature = "crypto")]
    if let Done::TlsRecord { content_type, .. } = done
        && matches!(outcome, TerminalOutcome::Completed(_))
    {
        *content_type = event.tls_record_type;
    }
    #[cfg(not(any(feature = "crypto", feature = "checksum")))]
    let _ = outcome;
}

const fn take_fused_partner_done<S: KernelSource>(done: &mut Done<S>) -> Done<S> {
    #[cfg(feature = "crypto")]
    if matches!(done, Done::Buffer(_)) {
        return core::mem::replace(done, Done::Handoff);
    }
    #[cfg(not(feature = "crypto"))]
    let _ = done;
    Done::Handoff
}

fn complete_readv_bufs<S: KernelSource, P: Phase>(
    bufs: heapless::Vec<IoBuf<S, InFlight<P>>, MAX_IOV>,
    transferred: u32,
) -> heapless::Vec<IoBuf<S, crate::state::Completed>, MAX_IOV> {
    let mut rem = transferred;
    bufs.into_iter()
        .map(|buf| {
            let (_, cap, _) = buf.raw_parts();
            let take = usize_from(rem).min(cap);
            let taken = u32::try_from(take).unwrap_or(u32::MAX);
            rem = rem.saturating_sub(taken);
            // SAFETY: caller holds ownership of this completed slot's buffers.
            unsafe { buf.complete_with_len(take) }
        })
        .collect()
}

/// Classifies a driver's terminal event. `quiet_failure` and
/// `quiet_cancel` are what the operation's kind says about a failure or a
/// cancellation that reported no byte count.
const fn outcome(
    event: Event,
    quiet_failure: FailureEffect,
    quiet_cancel: CancelEffect,
) -> TerminalOutcome {
    let error = match event.result {
        Ok(bytes) => return TerminalOutcome::Completed(bytes),
        Err(error) => error,
    };
    if matches!(error.kind(), ErrorKind::Canceled) {
        return TerminalOutcome::Canceled(match event.moved {
            Moved::Nothing => quiet_cancel,
            Moved::Bytes(bytes) => CancelEffect::Partial(bytes),
            Moved::Unknown => CancelEffect::Uncertain,
        });
    }
    let effect = match event.moved {
        // A fault copying out can come after the kernel took the data off
        // its queue (`udp_recvmsg` frees the datagram), so no kind can
        // promise that a faulted operation did nothing.
        Moved::Nothing if matches!(error.kind(), ErrorKind::BadAddress) => FailureEffect::Uncertain,
        // A limit refuses before anything happens: the kernel takes the
        // new descriptor's number and file before it opens, accepts or
        // creates. A driver that cannot guarantee this reports `Unknown`
        // (`tests/process/portable/limits.rs`).
        Moved::Nothing if matches!(error.kind(), ErrorKind::LimitReached) => {
            FailureEffect::NoEffect
        }
        Moved::Nothing => quiet_failure,
        Moved::Bytes(bytes) => FailureEffect::Partial(bytes),
        Moved::Unknown => FailureEffect::Uncertain,
    };
    TerminalOutcome::Failed { error, effect }
}

/// A slot's content: which backend runs it, and whether it waits on a
/// graph's predecessors, runs, or is in limbo after a cancellation request.
#[derive(Debug)]
struct Flight<'env, S: KernelSource> {
    /// `None` while the operation waits to start (`FlightPhase::Pending`).
    backend: Option<Backend>,
    phase: FlightPhase<'env, S>,
    /// The registered descriptors a linked operation acts on, held until
    /// its completion so `unregister` reports `Busy` meanwhile: the kernel
    /// may look a link's file up only when the link starts (assumed, not
    /// pinned; holding is safe either way). A waiting graph node holds
    /// every one it names until it starts. Post-connect setup holds its
    /// socket until the options have been applied.
    hold: [Option<Arc<OwnedDescriptor>>; 2],
    /// The registrations it names, each counted in its `flights` until
    /// the completion. Unbranded: a slot outlives no
    /// engine, and the generation keeps a reused registration apart.
    on: [Option<ResourceId<'static>>; 2],
    /// The graph node it is, if it came from
    /// [`submit_graph`](Engine::submit_graph).
    graph: Option<Member>,
}

/// A graph node's place: its graph's key in `Engine::graphs` and its
/// index in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Member {
    graph: (u32, u16),
    node: usize,
    /// The repeater lane whose instance the graph is, if any.
    repeat: Option<RepeatLane>,
}

/// Preallocated engine-owned buffers for graph intermediate handoffs
/// ([`OpBuilder`](crate::graph::OpBuilder)) and two-step
/// [`Transfer`](SyscallOp::Transfer) bounce copies.
#[derive(Debug)]
struct HandoffPool {
    free: Vec<Heap>,
    buffer_size: u32,
    total: usize,
}

impl HandoffPool {
    fn new(count: u32, buffer_size: u32) -> Result<Self, Error> {
        let total = usize_from(count);
        let cap = usize_from(buffer_size);
        let mut free = Vec::new();
        free.try_reserve_exact(total).map_err(|_| Error::new(ErrorKind::OutOfMemory))?;
        for _ in 0..total {
            free.push(Heap::try_new(cap)?);
        }
        Ok(Self { free, buffer_size, total })
    }

    const fn available(&self) -> usize {
        self.free.len()
    }

    const fn total(&self) -> usize {
        self.total
    }

    const fn buffer_size(&self) -> u32 {
        if self.total == 0 { 0 } else { self.buffer_size }
    }

    fn peek(&self) -> Option<(NonNull<u8>, u32)> {
        let heap = self.free.last()?;
        let cap = u32::try_from(heap.capacity()).unwrap_or(self.buffer_size);
        Some((heap.as_ptr(), cap))
    }

    fn take(&mut self) -> Option<Heap> {
        self.free.pop()
    }

    fn give_back(&mut self, buf: Heap) {
        self.free.push(buf);
    }
}

/// An engine-owned intermediate buffer leased for a graph node until the node
/// and every downstream consumer of it have ended.
#[derive(Debug)]
struct GraphBuf {
    memory: GraphMemory,
    len: u32,
    holders: u64,
    exact_send: bool,
}

#[derive(Debug)]
enum GraphMemory {
    Heap(Heap),
    Stream { source: StreamId, lease: Option<crate::sys::pbuf::GraphLease> },
}

/// The descriptors that one node of a graph produces for others: one, or the read and write
/// end of a pipe.
#[derive(Debug)]
struct GraphDescriptor {
    producer: usize,
    ends: [GraphEnd; 2],
}

/// A descriptor held from its producer's completion until every node in `users` has ended.
#[derive(Debug)]
struct GraphEnd {
    users: u64,
    file: Option<OwnedDescriptor>,
}

impl GraphDescriptor {
    fn new((producer, users): (usize, [u64; 2])) -> Self {
        Self { producer, ends: users.map(|users| GraphEnd { users, file: None }) }
    }

    /// Closes each descriptor whose users are all in `ended`.
    fn release(&mut self, ended: u64) {
        for end in &mut self.ends {
            if end.users & !ended == 0 {
                drop(end.file.take());
            }
        }
    }

    /// The descriptor that `node` uses, once it is there.
    fn for_node(&self, node: usize) -> Option<&OwnedDescriptor> {
        self.ends
            .iter()
            .find(|end| end.users & steps::bit(node) != 0)
            .and_then(|end| end.file.as_ref())
    }
}

/// A graph with a node not yet ended: its edges, its nodes' cookies,
/// intermediate buffers, and where each node stands (`graph::steps`).
#[derive(Debug)]
struct GraphRecord {
    /// `preds[j]`: the nodes node `j` waits on, one bit each.
    preds: heapless::Vec<u64, MAX_NODES>,
    /// The cookie of each node's slot.
    cookies: heapless::Vec<CompletionCookie, MAX_NODES>,
    /// How many bytes each started node must move to let its successors
    /// start, read off its request when it starts.
    expected: [Expect; MAX_NODES],
    /// Leased buffers keyed by producer node index (for handoff producers and
    /// unstarted two-step transfers).
    buffers: [Option<GraphBuf>; MAX_NODES],
    descriptor: Option<GraphDescriptor>,
    progress: Progress,
    /// The repeater lane whose instance this graph is, if any.
    repeat: Option<RepeatLane>,
}

/// What a graph node's completion must report to let its successors
/// start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Expect {
    /// Any success.
    Success,
    /// A success moving every one of this many bytes: a short read,
    /// write, splice or tee ends its dependents, as `IOSQE_IO_LINK` does.
    Bytes(u32),
    /// Nothing: an expiring timeout ends its dependents, as the kernel's
    /// `-ETIME` breaks a link.
    Never,
}

impl Expect {
    /// What `request`, a node that just started, must report.
    const fn of(request: &Request<'_>) -> Self {
        match *request {
            Request::Read { buf, .. }
            | Request::Write { buf, .. }
            | Request::ReadDirect { buf, .. }
            | Request::WriteDirect { buf, .. } => Self::Bytes(buf.len),
            Request::Readv { bufs, .. }
            | Request::Writev { bufs, .. }
            | Request::ReadvDirect { bufs, .. }
            | Request::WritevDirect { bufs, .. } => Self::Bytes(bufs.total_bytes()),
            Request::RecvMsg { message, .. } => Self::Bytes(message.bufs.total_bytes()),
            Request::SendMsg { message, .. } | Request::SendMsgZeroCopy { message, .. } => {
                Self::Bytes(match message.bufs {
                    Some(bufs) => bufs.total_bytes(),
                    None => 0,
                })
            }
            Request::Splice { len, .. } | Request::Tee { len, .. } => Self::Bytes(len),
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { out, .. } => Self::Bytes(out.len),
            Request::MemCopy { copy } => Self::Bytes(copy.len()),
            Request::Timeout { .. } => Self::Never,
            #[cfg(any(unix, windows))]
            Request::SendHandles { .. } | Request::RecvHandles { .. } => Self::Bytes(1),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsSend { buf, .. } => Self::Bytes(buf.len),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsRecv { .. } => Self::Success,
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => Self::Success,
            #[cfg(feature = "compression")]
            Request::Compression(_) => Self::Success,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => Self::Success,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => Self::Success,
            Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendZeroCopy { .. }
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
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::I2cControl { .. }
            | Request::PollReady { .. }
            | Request::FenceWait { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::WatchVnode { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            | Request::Truncate { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::FileAdvise { .. }
            | Request::SyncFileRange { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::FGetXattr { .. }
            | Request::FSetXattr { .. }
            | Request::FsSync { .. }
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. }
            | Request::RawUringCmd { .. }
            | Request::Fallocate { .. }
            | Request::CopyFileRange { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::LinkTimeout { .. }
            | Request::SignalWait { .. }
            | Request::Pipe { .. }
            | Request::WaitChild { .. }
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. }
            | Request::ResolveDns { .. } => Self::Success,
        }
    }

    /// How a started node that reported `outcome` ended.
    const fn ending(self, outcome: TerminalOutcome) -> Ending {
        let TerminalOutcome::Completed(moved) = outcome else {
            return Ending::Failed;
        };
        match self {
            Self::Success => Ending::Succeeded,
            Self::Bytes(wanted) if moved >= wanted => Ending::Succeeded,
            Self::Bytes(_) | Self::Never => Ending::Failed,
        }
    }
}

/// Whether a [`SyscallOp::LinkTimeout`] bounds an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Deadline {
    None,
    Linked,
}

#[derive(Debug)]
#[cfg_attr(
    not(feature = "crypto"),
    expect(
        clippy::large_enum_variant,
        reason = "kept inline to avoid per-operation heap allocation (AGENTS.md §0)"
    )
)]
enum PlannedOp<'env, S: KernelSource> {
    Direct(GraphOp<'env, S>),
    Vectored {
        op: SyscallOp<'env, 'static, S>,
        carrier: Option<VectoredCarrier>,
    },
    FusedCopyFileRange {
        from: Registered<'env, Seekable>,
        from_offset: u64,
        to: Registered<'env, Seekable>,
        to_offset: u64,
        len: u32,
        partner: CompletionCookie,
    },
    FusedSplice {
        from: ResourceId<'env>,
        from_offset: Option<u64>,
        to: ResourceId<'env>,
        to_offset: Option<u64>,
        len: u32,
        partner: CompletionCookie,
    },
    #[cfg(feature = "crypto")]
    FusedTlsSend {
        stream: Registered<'env, crate::resource::Sequential>,
        input: TlsEncryptInput<S>,
        content_type: TlsContentType,
        partner: CompletionCookie,
    },
    #[cfg(feature = "crypto")]
    FusedTlsRecv {
        stream: Registered<'env, crate::resource::Sequential>,
        out: IoBuf<S, Unsubmitted>,
        max_len: u32,
        partner: CompletionCookie,
    },
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    FusedTransform {
        source: u16,
        first: HandoffTransform,
        second: HandoffTransform,
        partner: CompletionCookie,
    },
}

impl<'env, S: KernelSource> PlannedOp<'env, S> {
    const fn cookie_kind(&self) -> SyscallOpKind {
        match self {
            Self::Direct(op) => op.cookie_kind(),
            Self::Vectored { op, .. } => op.kind(),
            Self::FusedCopyFileRange { .. } => SyscallOpKind::CopyFileRange,
            Self::FusedSplice { .. } => SyscallOpKind::Splice,
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { .. } => SyscallOpKind::SendMsg,
            #[cfg(feature = "crypto")]
            Self::FusedTlsRecv { .. } => SyscallOpKind::RecvMsg,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::FusedTransform { second, .. } => second.kind(),
        }
    }

    const fn registrations(&self) -> [Option<ResourceId<'env>>; 2] {
        match self {
            Self::Direct(op) => op.registrations(),
            Self::Vectored { op, .. } => op.registrations(),
            Self::FusedCopyFileRange { from, to, .. } => [Some(from.id()), Some(to.id())],
            Self::FusedSplice { from, to, .. } => [Some(*from), Some(*to)],
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { stream, .. } | Self::FusedTlsRecv { stream, .. } => {
                [Some(stream.id()), None]
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::FusedTransform { .. } => [None, None],
        }
    }

    const fn fused_partner(&self) -> Option<CompletionCookie> {
        match *self {
            Self::Direct(_) | Self::Vectored { .. } => None,
            Self::FusedCopyFileRange { partner, .. } | Self::FusedSplice { partner, .. } => {
                Some(partner)
            }
            #[cfg(feature = "crypto")]
            Self::FusedTlsSend { partner, .. } | Self::FusedTlsRecv { partner, .. } => {
                Some(partner)
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::FusedTransform { partner, .. } => Some(partner),
        }
    }

    const fn take_vectored_carrier(&mut self) -> Option<VectoredCarrier> {
        if let Self::Vectored { carrier, .. } = self { carrier.take() } else { None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamMode {
    NativeAccept,
    NativeRecv,
    FallbackAccept { in_flight: bool },
    FallbackRecv { staged_buf: Option<u16>, needs_rearm: bool },
}

#[derive(Debug)]
struct StreamState {
    waiter: Option<CompletionCookie>,
    /// The repeater that holds this stream's items: no other waiter may
    /// take one, and the stream event API skips them.
    claim: Option<RepeaterKey>,
    kind: StreamKind,
    mode: StreamMode,
    target: HeldDescriptor,
    registered: Option<ResourceId<'static>>,
    setup: Option<AcceptSetup>,
    /// What a zero-byte receive means on `target` (receive streams only).
    zero_read: ZeroRead,
    canceling: bool,
    items_delivered: u64,
    pending_error: Option<Error>,
}

const fn stream_cookie_kind(kind: StreamKind, mode: StreamMode) -> SyscallOpKind {
    match (kind, mode) {
        (StreamKind::Accept, StreamMode::NativeAccept) => SyscallOpKind::AcceptMultishot,
        (StreamKind::Recv, StreamMode::NativeRecv) => SyscallOpKind::RecvMultishot,
        (StreamKind::Read, StreamMode::NativeRecv) => SyscallOpKind::ReadMultishot,
        (StreamKind::Accept, _) => SyscallOpKind::Accept,
        (StreamKind::Recv, _) => SyscallOpKind::Recv,
        (StreamKind::Read, _) => SyscallOpKind::Read,
    }
}

const fn fallback_data_op_kind(kind: StreamKind) -> SyscallOpKind {
    match kind {
        StreamKind::Read => SyscallOpKind::Read,
        StreamKind::Accept | StreamKind::Recv => SyscallOpKind::Recv,
    }
}

const fn fallback_data_request(kind: StreamKind, target: Target<'_>, buf: RawBuf) -> Request<'_> {
    match kind {
        StreamKind::Read => Request::Read { target, buf, offset: None },
        StreamKind::Accept | StreamKind::Recv => Request::Recv { target, buf },
    }
}

const fn native_data_request(kind: StreamKind, target: Target<'_>, bgid: u16) -> Request<'_> {
    match kind {
        StreamKind::Read => Request::ReadMultishot { target, bgid },
        StreamKind::Accept | StreamKind::Recv => Request::RecvMultishot { target, bgid },
    }
}

fn borrow_descriptor(fd: &OwnedDescriptor) -> BorrowedDescriptor<'_> {
    #[cfg(unix)]
    {
        std::os::fd::AsFd::as_fd(fd)
    }
    #[cfg(windows)]
    {
        fd.as_handle()
    }
}

#[derive(Debug)]
enum PendingStreamItem {
    Accept(OwnedDescriptor),
    Recv(ReceivedBuffer),
    Ended,
}

/// A completed receive held by the engine before a consumer borrows its bytes.
/// Moving this token preserves the selected ring entry or staged pool buffer.
/// Its consumer must materialize or recycle it before the engine tears down.
#[must_use]
#[derive(Debug)]
enum ReceivedBuffer {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only io_uring uses pbuf ring")
    )]
    Ring {
        buf_id: u16,
        len: usize,
    },
    Pool {
        buf_id: u16,
        len: usize,
    },
    /// An empty message on a message socket ([`ZeroRead::EmptyMessage`]).
    Empty,
}

#[derive(Debug)]
struct PendingStreamOutput {
    id: StreamId,
    more: bool,
    terminal: Option<TerminalOutcome>,
    item: PendingStreamItem,
}

#[derive(Debug)]
// `Held` size varies by target OS, so `expect(large_enum_variant)` fires on macOS and is unfulfilled on Linux/Windows.
#[cfg_attr(feature = "crypto", allow(clippy::large_enum_variant))]
enum FlightPhase<'env, S: KernelSource> {
    /// A graph node waiting on its predecessors; no backend has seen it.
    Pending(PlannedOp<'env, S>),
    Running(Held<S, Running>),
    Canceling(Held<S, Canceling>),
    /// Active multishot accept or receive stream.
    Stream(StreamState),
    /// Producer slot of a fused pair (`CopyFileRange` or `Splice`): delegates
    /// execution to `carrier`, which wakes this slot as
    /// [`Resolved`](Self::Resolved) on completion.
    FusedPartner {
        carrier: CompletionCookie,
    },
    /// Non-tail member slot of a merged vectored transfer (`Readv`/`Writev`):
    /// delegates execution to `carrier`, which wakes this slot as
    /// [`Resolved`](Self::Resolved) with its split outcome and own buffer.
    VectoredPartner {
        carrier: CompletionCookie,
        kind: SyscallOpKind,
    },
    /// Partner slot whose carrier completed and queued its event.
    Resolved(TerminalOutcome, Done<S>),
}

impl<S: KernelSource> FlightPhase<'_, S> {
    const fn quiet_failure(&self) -> FailureEffect {
        match self {
            // Refused when it was to start.
            Self::Pending(_)
            | Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => FailureEffect::NoEffect,
            Self::Running(held) => held.quiet_failure(),
            Self::Canceling(held) => held.quiet_failure(),
        }
    }

    const fn quiet_cancel(&self) -> CancelEffect {
        match self {
            Self::Pending(_)
            | Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => CancelEffect::NoEffect,
            Self::Running(held) => held.quiet_cancel(),
            Self::Canceling(held) => held.quiet_cancel(),
        }
    }

    #[cfg(target_os = "linux")]
    fn dont_need_range(&self) -> Option<(usize, usize)> {
        match self {
            Self::Pending(_)
            | Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => None,
            Self::Running(held) => held.dont_need_range(),
            Self::Canceling(held) => held.dont_need_range(),
        }
    }

    const fn creates_descriptor(&self) -> bool {
        match self {
            Self::Pending(_)
            | Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => false,
            Self::Running(held) => held.creates_descriptor(),
            Self::Canceling(held) => held.creates_descriptor(),
        }
    }

    /// Whether the operation locks the pages it reads, charged to the
    /// locked-memory limit (`RLIMIT_MEMLOCK`): a zero-copy send.
    #[cfg(target_os = "linux")]
    const fn locks_memory(&self) -> bool {
        matches!(
            self,
            Self::Running(Held::SendZeroCopy(_)) | Self::Canceling(Held::SendZeroCopy(_))
        )
    }

    /// The granules the operation changes and how, if it changes a
    /// reservation's.
    const fn change(&self) -> Option<(HeldRange, Change)> {
        match self {
            Self::Pending(_)
            | Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => None,
            Self::Running(held) => held.change(),
            Self::Canceling(held) => held.change(),
        }
    }

    const fn kind(&self) -> SyscallOpKind {
        match self {
            Self::Pending(op) => op.cookie_kind(),
            Self::Running(held) => held.kind(),
            Self::Canceling(held) => held.kind(),
            Self::Stream(state) => stream_cookie_kind(state.kind, state.mode),
            Self::VectoredPartner { kind, .. } => *kind,
            Self::FusedPartner { .. } | Self::Resolved(..) => SyscallOpKind::Splice,
        }
    }

    const fn fused_partner(&self) -> Option<CompletionCookie> {
        match self {
            Self::Pending(op) => op.fused_partner(),
            Self::Running(held) => held.fused_partner(),
            Self::Canceling(held) => held.fused_partner(),
            Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => None,
        }
    }

    const fn take_vectored_carrier(&mut self) -> Option<VectoredCarrier> {
        match self {
            Self::Pending(op) => op.take_vectored_carrier(),
            Self::Running(held) => held.take_vectored(),
            Self::Canceling(held) => held.take_vectored(),
            Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => None,
        }
    }

    /// # Safety
    ///
    /// As for [`Held::complete`].
    unsafe fn complete(self, outcome: TerminalOutcome, created: Option<u32>) -> Done<S> {
        match self {
            Self::Pending(op) => unstarted(op),
            // SAFETY: forwarded from the caller.
            Self::Running(held) => unsafe { held.complete(outcome, created) },
            // SAFETY: forwarded from the caller.
            Self::Canceling(held) => unsafe { held.complete(outcome, created) },
            Self::Stream(_)
            | Self::FusedPartner { .. }
            | Self::VectoredPartner { .. }
            | Self::Resolved(..) => Done::Handoff,
        }
    }
}

/// How a graph node that never started ended: cancelled, or refused when
/// it was to start; either way without effect.
const fn unstarted_outcome(event: Event) -> TerminalOutcome {
    match event.result {
        Err(error) if !matches!(error.kind(), ErrorKind::Canceled) => {
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
        }
        // Only cancellations and refusals end a node that never started.
        Ok(_) | Err(_) => TerminalOutcome::Canceled(CancelEffect::NoEffect),
    }
}

/// What a graph node that never started hands back: caller ops keep their
/// operands intact, and buffer-handoff nodes return [`Done::Handoff`].
fn unstarted<S: KernelSource>(op: PlannedOp<'_, S>) -> Done<S> {
    match op {
        PlannedOp::Direct(GraphOp::Syscall(op)) | PlannedOp::Vectored { op, .. } => {
            unstarted_syscall(op)
        }
        PlannedOp::Direct(GraphOp::ReadOpened { buf, .. }) => Done::Read(buf.unread()),
        PlannedOp::Direct(GraphOp::WriteOpened { buf, .. }) => Done::Write(buf.unsent()),
        PlannedOp::Direct(GraphOp::RecvAccepted { buf }) => Done::Recv(buf.unread()),
        PlannedOp::Direct(GraphOp::SendAccepted { buf }) => Done::Send(buf.unsent()),
        PlannedOp::Direct(GraphOp::ConnectCreated { .. }) => Done::Connect,
        PlannedOp::Direct(GraphOp::ReadPiped { buf }) => Done::Read(buf.unread()),
        PlannedOp::Direct(GraphOp::WritePiped { buf }) => Done::Write(buf.unsent()),
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsEncrypt { input: TlsEncryptInput::Buf(buf), .. })
        | PlannedOp::FusedTlsSend { input: TlsEncryptInput::Buf(buf), .. } => {
            Done::Buffer(buf.unsent())
        }
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsEncrypt { input: TlsEncryptInput::Handoff(_), .. })
        | PlannedOp::FusedTlsSend { input: TlsEncryptInput::Handoff(_), .. } => Done::Handoff,
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsDecrypt { out, .. })
        | PlannedOp::FusedTlsRecv { out, .. } => {
            Done::TlsRecord { buf: out.unread(), content_type: None }
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::Direct(GraphOp::Transform { op, .. }) => HandoffDoneKind::of(&op).into_done(),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::FusedTransform { second, .. } => HandoffDoneKind::of(&second).into_done(),
        PlannedOp::Direct(
            GraphOp::StreamItem { .. }
            | GraphOp::ReadSeekable { .. }
            | GraphOp::RecvSequential { .. }
            | GraphOp::WriteSeekable { .. }
            | GraphOp::SendSequential { .. },
        )
        | PlannedOp::FusedCopyFileRange { .. }
        | PlannedOp::FusedSplice { .. } => Done::Handoff,
    }
}

/// What a standalone graph node that never started hands back: everything it
/// was given, a receiving buffer with nothing received, a descriptor to close
/// still open, and nothing created or decoded.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
)]
pub(crate) fn unstarted_syscall<S: KernelSource>(op: SyscallOp<'_, '_, S>) -> Done<S> {
    match op {
        SyscallOp::Read { buf, .. } => Done::Read(buf.unread()),
        SyscallOp::ReadDirect { buf, .. } => Done::ReadDirect(buf.unread()),
        SyscallOp::Recv { buf, .. } => Done::Recv(buf.unread()),
        SyscallOp::Write { buf, .. } => Done::Write(buf.unsent()),
        SyscallOp::WriteDirect { buf, .. } => Done::WriteDirect(buf.unsent()),
        SyscallOp::Readv { bufs, .. } => Done::Readv(bufs.into_iter().map(IoBuf::unread).collect()),
        SyscallOp::Writev { bufs, .. } => {
            Done::Writev(bufs.into_iter().map(IoBuf::unsent).collect())
        }
        SyscallOp::ReadvDirect { bufs, .. } => {
            Done::ReadvDirect(bufs.into_iter().map(IoBuf::unread).collect())
        }
        SyscallOp::WritevDirect { bufs, .. } => {
            Done::WritevDirect(bufs.into_iter().map(IoBuf::unsent).collect())
        }
        SyscallOp::Send { buf, .. } => Done::Send(buf.unsent()),
        SyscallOp::RecvMsg { bufs, .. } => {
            Done::RecvMsg { bufs: bufs.into_iter().map(IoBuf::unsent).collect(), message: None }
        }
        SyscallOp::SendMsg { bufs, .. } => {
            Done::SendMsg(bufs.into_iter().map(IoBuf::unsent).collect())
        }
        SyscallOp::SendZeroCopy { buf, .. } => Done::SendZeroCopy(buf.unsent()),
        SyscallOp::SendMsgZeroCopy { bufs, .. } => {
            Done::SendMsgZeroCopy(bufs.into_iter().map(IoBuf::unsent).collect())
        }
        SyscallOp::RecvZeroCopy { buf, .. } => Done::RecvZeroCopy(buf.unsent()),
        #[cfg(any(unix, windows))]
        SyscallOp::SendHandles { handles, .. } => Done::SendHandles(handles),
        #[cfg(unix)]
        SyscallOp::RecvHandles { mut buf, .. } => {
            drop(buf.take());
            Done::RecvHandles(buf)
        }
        #[cfg(windows)]
        SyscallOp::RecvHandles { mut receive } => {
            drop(receive.buf.take());
            Done::RecvHandles(receive.buf)
        }
        SyscallOp::Socket { .. } => Done::Socket(None),
        SyscallOp::Accept { .. } => Done::Accept(None),
        SyscallOp::Connect { .. } | SyscallOp::ConnectWithSetup { .. } => Done::Connect,
        SyscallOp::Bind { .. } => Done::Bind,
        SyscallOp::Listen { .. } => Done::Listen,
        SyscallOp::SetOption { .. } => Done::SetOption,
        SyscallOp::Shutdown { .. } => Done::Shutdown,
        SyscallOp::PipeConnect { .. } => Done::PipeConnect,
        SyscallOp::PipeDisconnect { .. } => Done::PipeDisconnect,
        SyscallOp::LockFile { .. } => Done::LockFile,
        SyscallOp::UnlockFile { .. } => Done::UnlockFile,
        SyscallOp::SerialControl { .. } => Done::SerialControl,
        SyscallOp::I2cControl { .. } => Done::I2cControl,
        SyscallOp::WatchVnode { .. } => Done::WatchVnode(None),
        SyscallOp::PollReady { .. } => Done::PollReady(None),
        SyscallOp::FenceWait { .. } => Done::FenceWait,
        SyscallOp::SerialDrain { .. } => Done::SerialDrain,
        SyscallOp::SerialWait { .. } => Done::SerialWait(None),
        SyscallOp::OpenAt { path, .. } => Done::OpenAt { file: None, path },
        SyscallOp::Close { descriptor } => Done::Close(Some(descriptor)),
        SyscallOp::Statx { path, buf, .. } => Done::Statx { metadata: None, path, buf },
        SyscallOp::MkdirAt { path, .. } => Done::MkdirAt(path),
        SyscallOp::UnlinkAt { path, .. } => Done::UnlinkAt(path),
        SyscallOp::RenameAt { from, to, .. } => Done::RenameAt { from, to },
        SyscallOp::Truncate { .. } => Done::Truncate,
        SyscallOp::SymlinkAt { target, link, .. } => Done::SymlinkAt { target, link },
        SyscallOp::LinkAt { old_path, new_path, .. } => Done::LinkAt { old_path, new_path },
        SyscallOp::FileAdvise { .. } => Done::FileAdvise,
        SyscallOp::SyncFileRange { .. } => Done::SyncFileRange,
        SyscallOp::GetXattr { path, name, buf } => Done::GetXattr { path, name, buf: buf.unread() },
        SyscallOp::SetXattr { path, name, value, .. } => {
            Done::SetXattr { path, name, value: value.unsent() }
        }
        SyscallOp::FGetXattr { name, buf, .. } => Done::FGetXattr { name, buf: buf.unread() },
        SyscallOp::FSetXattr { name, value, .. } => Done::FSetXattr { name, value: value.unsent() },
        SyscallOp::FsSync { .. } => Done::FsSync,
        SyscallOp::RawFcntl { .. } => Done::RawFcntl,
        #[cfg(all(windows, charon_hazmat))]
        SyscallOp::DeviceIoControl(call) => Done::DeviceIoControl(call.out.unread()),
        SyscallOp::RawIoctl { .. } => Done::RawIoctl,
        SyscallOp::RawUringCmd { buf, .. } => Done::RawUringCmd(buf.map(IoBuf::unsent)),
        SyscallOp::Fallocate { .. } => Done::Fallocate,
        SyscallOp::Splice { .. } => Done::Splice,
        SyscallOp::Tee { .. } => Done::Tee,
        SyscallOp::CopyFileRange { .. } => Done::CopyFileRange,
        SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), .. } => {
            Done::TransferBuffers { from: from.unsent(), to: to.unread() }
        }
        SyscallOp::Transfer { from, to, .. } => Done::Transfer(match (from, to) {
            (_, Endpoint::Buffer(buf)) => Some(buf.unread()),
            (Endpoint::Buffer(buf), _) => Some(buf.unsent()),
            (Endpoint::Seekable { .. } | Endpoint::Sequential(_), _) => None,
        }),
        SyscallOp::MemAdvise { buf, .. } => Done::MemAdvise(buf.unsent()),
        SyscallOp::VmCommit { .. } => Done::VmCommit,
        SyscallOp::VmDecommit { .. } => Done::VmDecommit,
        SyscallOp::MemMap { .. } => Done::MemMap,
        SyscallOp::MemUnmap { .. } => Done::MemUnmap,
        SyscallOp::Timeout { .. } => Done::Timeout,
        SyscallOp::LinkTimeout { .. } => Done::LinkTimeout,
        SyscallOp::SignalWait { buf } => Done::SignalWait { info: None, buf },
        SyscallOp::Pipe { .. } => Done::Pipe(None),
        SyscallOp::WaitChild { child, .. } => Done::WaitChild { child, status: None },
        SyscallOp::Spawn { command } => Done::Spawn { child: None, command },
        SyscallOp::FutexWait { .. } => Done::FutexWait,
        SyscallOp::FutexWake { .. } => Done::FutexWake,
        SyscallOp::ResolveDns { host, mut buf, .. } => {
            buf.clear();
            Done::ResolveDns { host, buf }
        }
        #[cfg(feature = "crypto")]
        SyscallOp::AeadSeal { src, dst, .. } | SyscallOp::AeadOpen { src, dst, .. } => {
            Done::Aead { src: src.unsent(), dst: dst.unread() }
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Hash { buf, .. } => Done::Hash { buf: buf.unsent(), digest: None },
        #[cfg(feature = "compression")]
        SyscallOp::Compress { src, dst, .. } | SyscallOp::Decompress { src, dst, .. } => {
            Done::Transform { src: src.unsent(), dst: dst.unread() }
        }
        #[cfg(feature = "checksum")]
        SyscallOp::Checksum { buf, .. } => Done::Checksum { buf: buf.unsent(), checksum: None },
        #[cfg(feature = "crypto")]
        SyscallOp::Mac { buf: src, dst, .. }
        | SyscallOp::Sign { src, dst, .. }
        | SyscallOp::KeyExchange { peer: src, dst, .. }
        | SyscallOp::AsymmetricSeal { src, dst, .. }
        | SyscallOp::AsymmetricOpen { src, dst, .. } => {
            Done::CryptoPair { src: src.unsent(), dst: dst.unread() }
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Kdf { dst, .. } => Done::Kdf { dst: dst.unread() },
        #[cfg(feature = "crypto")]
        SyscallOp::Verify { message, signature, .. } => {
            Done::Verify { message: message.unsent(), signature: signature.unsent() }
        }
    }
}

/// The range a change of granules names, and for a map its file looked
/// up; `None` for every other operation.
///
/// # Errors
///
/// As [`resolve`], for a map's file.
fn granule_change<S: KernelSource>(
    op: &SyscallOp<'_, '_, S>,
    files: &Slots<RegisteredFile>,
) -> Result<Option<HeldRange>, Error> {
    if let SyscallOp::MemMap { target, range, .. } = *op {
        resolve(files, target)?;
        return Ok(Some(range.unbranded()));
    }
    let (SyscallOp::VmCommit { range }
    | SyscallOp::VmDecommit { range }
    | SyscallOp::MemUnmap { range }) = *op
    else {
        return Ok(None);
    };
    Ok(Some(range.unbranded()))
}

/// `submit_graph` counted the free slots before taking them, and
/// `Engine::scope` caps the table at what a cookie's slot field holds; a
/// slot missing is a broken invariant of this crate.
#[cold]
#[expect(clippy::panic, reason = "broken internal invariant: free slots were counted first")]
fn slot_vanished() -> ! {
    panic!("a graph node found no free slot")
}

/// Detach has already checked that every registered operand is the bundle's
/// private placeholder.
fn bind_bundle_operand<'env, S: KernelSource>(
    op: SyscallOp<'static, 'static, S>,
    id: ResourceId<'env>,
) -> SyscallOp<'env, 'static, S> {
    match op.rebrand_with(|operand| (operand == parcel::BUNDLE_OPERAND).then_some(id)) {
        Ok(op) => op,
        Err(_) => branded_parcel(),
    }
}

fn bind_pair_operands<'env, S: KernelSource>(
    op: SyscallOp<'static, 'static, S>,
    ids: [ResourceId<'env>; 2],
) -> SyscallOp<'env, 'static, S> {
    match op.rebrand_with(|operand| {
        [parcel::BUNDLE_OPERAND, parcel::SECOND_OPERAND]
            .into_iter()
            .zip(ids)
            .find_map(|(tag, id)| (operand == tag).then_some(id))
    }) {
        Ok(op) => op,
        Err(_) => branded_parcel(),
    }
}

/// A parcel commit follows preflight and cannot lose a descriptor or slot.
#[cold]
#[expect(
    clippy::panic,
    reason = "parcel commit follows exclusive registration and capacity checks"
)]
fn parcel_commit_lost() -> ! {
    panic!("a validated parcel lost its registration")
}

/// Parcel construction checks every engine-local operand before detaching.
#[cold]
#[expect(
    clippy::panic,
    reason = "a validated parcel must have a binding for every registered operand"
)]
fn branded_parcel() -> ! {
    panic!("an operation parcel has an unbound operand")
}

/// An operation the engine did not accept, handed back intact.
#[derive(Debug)]
pub struct Rejected<'e, 'fd, S: KernelSource> {
    /// Why it was not accepted: [`ErrorKind::Unsupported`] if no active
    /// backend takes it, [`ErrorKind::Busy`] if the engine is full,
    /// [`ErrorKind::LimitReached`] if no descriptor was left for the
    /// duplicate the backend keeps, or whatever error a
    /// [`Socket`](SyscallOp::Socket)'s setup met (the socket closed).
    /// From [`OpBuilder::add`](crate::graph::OpBuilder::add), why the
    /// graph has no room for it, or [`ErrorKind::InvalidInput`].
    pub error: Error,
    /// The operation, buffers included, exactly as submitted.
    pub op: SyscallOp<'e, 'fd, S>,
}

/// A chain the engine did not accept, handed back intact.
#[derive(Debug)]
pub struct RejectedChain<'e, S: KernelSource, const N: usize> {
    /// Why admission failed. See [`Engine::submit_chain`] and
    /// [`Engine::submit_portable_chain`].
    pub error: Error,
    /// The operations, buffers included, exactly as submitted.
    pub ops: [SyscallOp<'e, 'static, S>; N],
}

/// A linear graph keeps one standalone operand and ticket per input.
#[cold]
#[expect(clippy::panic, reason = "chain construction prechecks shape and operand count")]
fn chain_shape_lost() -> ! {
    panic!("a validated linear graph lost an operation or ticket")
}

/// A repeater's key in [`Engine::repeaters`](Engine): index and generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RepeaterKey(u32, u16);

/// The lane of a repeater an instance graph runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RepeatLane {
    key: RepeaterKey,
    lane: u8,
}

/// One running instance of a repeater's template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Instance {
    /// Its graph's key in `Engine::graphs`.
    graph: (u32, u16),
    /// Its slots not yet removed; each goes back to the reserve.
    slots: usize,
    /// Every node ended and the graph record was given back.
    done: bool,
    /// Its stream node received an item: it reports an item event.
    received: bool,
    /// A started sink ended without succeeding.
    failed: bool,
    /// Sinks started in `Progress` but held back by the order gate.
    held: u64,
    /// The item's length.
    item_len: u32,
    /// Sinks that moved bytes.
    moved: u8,
    /// The first failed node's outcome, else the first cancelled one's.
    worst: Option<TerminalOutcome>,
}

impl Instance {
    /// How the item ended, as [`RepeatEvent::Item`] reports it.
    const fn outcome(&self) -> TerminalOutcome {
        let Some(worst) = self.worst else {
            return TerminalOutcome::Completed(self.item_len);
        };
        let own = if worst.transferred() > 0 { 1 } else { 0 };
        if self.moved <= own {
            return worst;
        }
        // Another sink moved bytes: the item's effect is not the node's.
        match worst {
            TerminalOutcome::Failed { error, .. } => {
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
            }
            TerminalOutcome::Canceled(_) => TerminalOutcome::Canceled(CancelEffect::Uncertain),
            TerminalOutcome::Completed(_) => worst,
        }
    }

    /// Folds in one node's outcome; `succeeded` is whether it let its
    /// successors start. A sink that sent fewer bytes than the item ranks
    /// with failures, reported as its own `Completed` count.
    const fn fold(&mut self, node: usize, outcome: TerminalOutcome, succeeded: bool) {
        const fn rank(outcome: Option<TerminalOutcome>) -> u8 {
            match outcome {
                None => 0,
                Some(TerminalOutcome::Canceled(_)) => 1,
                Some(TerminalOutcome::Failed { .. } | TerminalOutcome::Completed(_)) => 2,
            }
        }
        if node == 0 {
            self.item_len = outcome.transferred();
            return;
        }
        if outcome.transferred() > 0 {
            self.moved = self.moved.saturating_add(1);
        }
        if succeeded {
            return;
        }
        self.failed |= !matches!(outcome, TerminalOutcome::Canceled(_));
        if rank(Some(outcome)) > rank(self.worst) {
            self.worst = Some(outcome);
        }
    }
}

/// Where one lane of a repeater stands in the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LaneState {
    Free,
    Live(Instance),
    /// The item ended; its event waits for the caller.
    Reported(TerminalOutcome),
}

/// A repeated stream subgraph the engine admitted (`graph::repeat`).
#[derive(Debug)]
struct RepeatRecord<'e, S: KernelSource> {
    graph: RepeatGraph<'e, S>,
    /// Which items run, wait and end.
    lanes: Repeat<MAX_REPEAT_IN_FLIGHT>,
    /// What the engine owes the lanes, carried out by
    /// `Engine::run_repeaters`; at admission, the first lane to arm.
    owed: repeat::Lanes,
    /// Whether `submit_repeat` started it; until then nothing owed is
    /// carried out.
    started: bool,
    /// Slots and graph records reserved for it now; an instance takes its
    /// share out and gives each back as it frees.
    held_slots: usize,
    held_graphs: usize,
    instances: [LaneState; MAX_REPEAT_IN_FLIGHT],
    /// Lanes whose item events wait, in the order the items ended.
    reports: heapless::Deque<u8, MAX_REPEAT_IN_FLIGHT>,
    /// The terminal event, reported once every instance is gone.
    end: Option<RepeatEnd>,
    /// The stream's error, if it failed.
    stream_error: Option<Error>,
}

impl<S: KernelSource> RepeatRecord<'_, S> {
    fn instance_mut(&mut self, lane: usize) -> Option<&mut Instance> {
        match self.instances.get_mut(lane)? {
            LaneState::Live(instance) => Some(instance),
            LaneState::Free | LaneState::Reported(_) => None,
        }
    }

    /// Slots its instances occupy.
    fn live_slots(&self) -> usize {
        self.instances.iter().fold(0, |sum, state| match state {
            LaneState::Live(instance) => sum.saturating_add(instance.slots),
            LaneState::Free | LaneState::Reported(_) => sum,
        })
    }

    fn owe(&mut self, step: repeat::Lanes) {
        let owed = &mut self.owed;
        debug_assert!(owed.arm.is_none() || step.arm.is_none(), "two lanes armed at once");
        owed.arm = owed.arm.or(step.arm);
        owed.cancel |= step.cancel;
        owed.release |= step.release;
        owed.end = owed.end.or(step.end);
    }
}

/// A repeated stream subgraph the engine did not admit, handed back intact.
#[derive(Debug)]
pub struct RejectedRepeat<'e, S: KernelSource> {
    /// Why it was not admitted; see
    /// [`submit_repeat`](Engine::submit_repeat).
    pub error: Error,
    /// The repeater, exactly as submitted.
    pub graph: RepeatGraph<'e, S>,
}

/// An operation graph the engine did not accept, handed back intact.
#[derive(Debug)]
pub struct RejectedGraph<'e, S: KernelSource> {
    /// Why it was not accepted: [`ErrorKind::Unsupported`] if no active
    /// backend takes one of its operations, [`ErrorKind::BadDescriptor`]
    /// if one names a stale registration, [`ErrorKind::Busy`] if fewer
    /// slots are free than it has nodes or [`Config::graphs`] graphs run
    /// already, or why an operation without a predecessor could not be
    /// described to a backend.
    pub error: Error,
    /// The graph, operations and buffers included, exactly as submitted.
    pub graph: OpGraph<'e, S>,
}

/// A completion engine with one wait target, optional coexisting kernel
/// backends, and optional inline, worker-pool and CPU routes.
///
/// Not `Send` or `Sync`: one engine belongs to one thread.
#[derive(Debug)]
pub struct Engine<'env, S: KernelSource> {
    slots: Slots<Flight<'env, S>>,
    files: Slots<RegisteredFile>,
    /// Reservations registered for the engine's life; never removed.
    reservations: Slots<Registration>,
    /// Operation graphs with a node not yet ended
    /// ([`submit_graph`](Self::submit_graph)).
    graphs: Slots<GraphRecord>,
    /// Preallocated buffers for graph handoffs and two-step bounce transfers.
    handoff_pool: HandoffPool,
    /// Per-slot output rooms for in-flight `Pipe` operations.
    pipe_outs: Box<[PipeOutSlot]>,
    /// Software buffer pool used for multishot receive streams when no kernel
    /// provided buffer ring is registered.
    stream_pool: Option<StreamBufPool>,
    /// Configured capacity of the stream buffer ring / pool (`0` disables
    /// multishot receive streams).
    stream_buffers: u16,
    /// Configured per-buffer byte size for multishot receive streams.
    stream_buffer_size: usize,
    /// Configured CQ reserve per active multishot stream.
    stream_cq_reserve: u32,
    /// Number of currently live multishot stream slots in [`slots`](Self::slots).
    active_streams: u32,
    /// Admitted repeated stream subgraphs; `None` if
    /// [`Config::repeaters`] is zero.
    repeaters: Option<Slots<RepeatRecord<'env, S>>>,
    active: BackendMask,
    /// Present if `Inline` is allowed.
    inline: Option<Inline>,
    drivers: Drivers<'env>,
    pool: Option<Pool<'env>>,
    /// Present if `CpuBound` is allowed (`rayon` feature).
    cpu: Option<CpuPool<'env>>,
    /// Present if closures have a place to run.
    ends: Option<crate::offload::Ends>,
    /// Scratch staging queue populated by driver polls and sorted by
    /// [`sort_incoming`](Self::sort_incoming).
    incoming: VecDeque<Event>,
    /// Terminal events for non-stream operations.
    ready: VecDeque<Event>,
    /// Events belonging to live multishot stream slots.
    stream_ready: VecDeque<Event>,
    /// Room for one cookie per slot, so teardown snapshots the running
    /// operations without allocating.
    cancel_scratch: Vec<CompletionCookie>,
    /// Room for one key per repeater, for the same reason.
    repeater_scratch: Vec<RepeaterKey>,
    /// Shared with every [`Remote`] handed out.
    remote: Arc<RemoteShared>,
    /// Signalled by a [`Remote`] when there is no primary to notify.
    wake: Receiver<()>,
    /// Scope used to spawn the optional task readiness waiter.
    task_scope: &'env dyn crate::task::readiness::TaskScope<'env>,
    /// Owned here so scope teardown shuts it down even if the task forgot it.
    task_waiter: Option<crate::task::readiness::Waiter<'env>>,
    /// From [`Config::quirks`].
    quirks: Quirks,
    /// From [`Config::release_grace`].
    release_grace: Duration,
    /// The process's state, shared with every other engine.
    /// The process's hardware capabilities, probed once (`caps`).
    caps: HardwareCaps,
    pcb: &'env ProcessControlBlock,
    _thread: PhantomData<*const ()>,
    /// Makes `'env` invariant: it brands the engine's ids
    /// ([`ResourceId`]), so no other engine's lifetime may stand in for it.
    _brand: PhantomData<fn(&'env ()) -> &'env ()>,
}

/// What [`Engine::wait_or_wake`] returned for.
#[derive(Debug)]
#[must_use = "a completion carries the operation's buffer"]
pub enum Wakeup<S: KernelSource> {
    /// An operation finished.
    Completion(Completion<S>),
    /// A [`Remote`] asked the engine to return.
    Remote,
    /// Nothing is in flight, so nothing could finish.
    Idle,
}

/// What [`Engine::wait_event`] returned for.
#[derive(Debug)]
#[must_use = "a completion carries the operation's buffer"]
pub enum Activity<S: KernelSource> {
    /// An operation finished.
    Completion(Completion<S>),
    /// A stream may have an event: take events with
    /// [`Engine::next_stream_event`] until it returns `None`.
    Stream,
    /// A [`Remote`] asked the engine to return.
    Remote,
    /// Neither an operation nor a stream is in flight.
    Idle,
}

/// State behind every [`Remote`]: allocated once, in [`Engine::scope`].
/// `CpuBound`'s tasks hold it too, to wake the engine after posting.
#[derive(Debug)]
pub(crate) struct RemoteShared {
    /// Set by [`Remote::wake`], cleared by the engine when it reports
    /// [`Wakeup::Remote`].
    requested: AtomicBool,
    /// A duplicate of the primary's notifier, owned so it can outlive the
    /// scope.
    notifier: Notifier,
    /// Wakes a pool-only engine, which waits on the pool's channel.
    pool: Sender<()>,
}

/// Wakes an engine's [`wait_or_wake`](Engine::wait_or_wake) from any thread.
///
/// A `Remote` owns its own handle to the engine's wakeup mechanism, so it
/// may outlive the engine: waking a finished engine does nothing. Wakeups
/// do not queue; several before the engine looks are reported once.
#[derive(Debug, Clone)]
pub struct Remote {
    shared: Arc<RemoteShared>,
}

impl Remote {
    /// Makes the engine's current or next `wait_or_wake` return
    /// [`Wakeup::Remote`].
    pub fn wake(&self) {
        // Release pairs with the Acquire swap in `Engine::wait_or_wake`;
        // post the request, then notify, so a waiter woken by the notifier
        // sees it. A request already pending was posted by a `wake` that
        // notifies after it, and the engine reports both at once.
        if self.shared.requested.swap(true, Ordering::Release) {
            return;
        }
        self.shared.notify();
    }
}

impl RemoteShared {
    /// State for an engine whose primary wakes through `notifier`, and
    /// which, with no primary, waits on `pool`'s receiver.
    pub(crate) const fn new(notifier: Notifier, pool: Sender<()>) -> Self {
        Self { requested: AtomicBool::new(false), notifier, pool }
    }

    /// Wakes the engine's wait: its primary's, or a pool-only one.
    pub(crate) fn notify(&self) {
        self.notifier.notify();
        // Full means a wakeup is already pending; disconnected means the
        // engine is gone. Neither needs another.
        self.pool.try_send(()).ok();
    }
}

// A `Remote` exists to cross threads (wakers must be `Send + Sync`).
const _: () = {
    const fn assert_remote<T: Send + Sync + Clone + 'static>() {}
    assert_remote::<Remote>();
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum VectoredMode {
    CachedRead,
    CachedWrite,
    DirectRead,
    DirectWrite,
}

const fn vectored_member_done<S: KernelSource>(
    mode: VectoredMode,
    buf: IoBuf<S, crate::state::Completed>,
) -> Done<S> {
    match mode {
        VectoredMode::CachedRead => Done::Read(buf),
        VectoredMode::CachedWrite => Done::Write(buf),
        VectoredMode::DirectRead => Done::ReadDirect(buf),
        VectoredMode::DirectWrite => Done::WriteDirect(buf),
    }
}

impl<S: KernelSource> Engine<'_, S> {
    /// Creates an engine, runs `f` with it, and tears it down.
    ///
    /// Teardown cancels every operation still in flight and waits for each
    /// to finish, then joins the pool's workers, unless they are the
    /// process's ([`ProcessControlBlock::with_shared_pool`]). This also
    /// happens if `f` panics.
    ///
    /// `pcb` holds the state charon keeps for the whole process. Give every
    /// engine of the process the same block: engines on different blocks
    /// disagree about state the system has only once, and behave
    /// erratically ([`ProcessControlBlock`]).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if [`Config::ring_entries`] exceeds
    /// the ring maximum while io_uring is allowed without the clamp opt-in,
    /// or [`Config::handoff_buffers`]
    /// is non-zero with a zero [`Config::handoff_buffer_size`], or the error
    /// if a notifier or pool threads (the engine's, or the process's when
    /// it is the first to start them) could not be created, or (`rayon`
    /// feature, `CpuBound` allowed) if rayon's global pool could not start
    /// or an earlier attempt left none. A primary backend
    /// that fails its probe is skipped instead (see
    /// [`active_backends`](Self::active_backends)).
    pub fn scope<R>(
        pcb: &ProcessControlBlock,
        config: &Config,
        f: impl FnOnce(&mut Engine<'_, S>) -> R,
    ) -> Result<R, Error> {
        Self::scope_with(pcb, config, |engine, _outside| f(engine))
    }

    /// [`scope`](Self::scope) for closures that borrow: `f` also gets the proof that
    /// everything that outlives this call outlives the engine, so
    /// [`offload`](Self::offload) takes a closure that borrows it. `f` only has to
    /// accept the proof as an argument, and to hand it to a function that offloads.
    ///
    #[doc = include_str!("../tests/doctest/examples/portable/engine/offload.md")]
    ///
    /// A closure cannot borrow what lives only inside `f`:
    #[doc = include_str!("../tests/doctest/compile-fail/portable/engine/offload_borrow.md")]
    ///
    /// # Errors
    ///
    /// As for [`scope`](Self::scope).
    pub fn scope_with<'data, R>(
        pcb: &ProcessControlBlock,
        config: &Config,
        f: impl for<'env> FnOnce(&mut Engine<'env, S>, Outside<'env, 'data>) -> R,
    ) -> Result<R, Error> {
        let allowed = config.backends & BackendMask::IMPLEMENTED;
        if allowed.contains(BackendMask::LINUX_IO_URING)
            && config.ring_entries > MAX_RING_ENTRIES
            && !config.quirks.contains(Quirks::CLAMP_RING_ENTRIES)
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if allowed.contains(BackendMask::WIN_RIO) && config.rio_queue_depth == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if config.handoff_buffers > 0 && config.handoff_buffer_size == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if config.stream_buffers > 0
            && (config.stream_buffers > PbufBook::MAX_CAPACITY
                || !config.stream_buffers.is_power_of_two()
                || config.stream_buffer_size == 0
                || u32::try_from(config.stream_buffer_size).is_err())
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        // Eagerly, so a pool that cannot start is this call's error.
        #[cfg(feature = "rayon")]
        if allowed.contains(BackendMask::CPU_BOUND) {
            pcb.cpu_pool()?;
        }
        let limit = config.capacity.clamp(1, CompletionCookie::MAX_SLOT.saturating_add(1));
        let shared = pool::Shared::new(Primary::notifier(allowed)?);
        let task_waker = atomic_waker::AtomicWaker::new();
        let drivers = Drivers::open(config, usize_from(limit), shared.notifier(), pcb)?;
        let primary = drivers.primary();
        let stream_pool = (config.stream_buffers > 0 && primary.pbuf_bgid().is_none())
            .then(|| StreamBufPool::new(config.stream_buffers, config.stream_buffer_size))
            .transpose()?;
        let parts = Parts {
            capacity: primary.capacity().map_or(limit, |cap| cap.min(limit)),
            inline: allowed.contains(BackendMask::INLINE),
            files: config.registered_files,
            reservations: config.registered_reservations,
            graphs: config.graphs,
            handoff_buffers: config.handoff_buffers,
            handoff_buffer_size: config.handoff_buffer_size,
            stream_pool,
            stream_buffers: config.stream_buffers,
            stream_buffer_size: config.stream_buffer_size,
            stream_cq_reserve: config.stream_cq_reserve,
            repeaters: config.repeaters,
            threads: pool::Threads {
                workers: if allowed.contains(BackendMask::BLOCKING_POOL) {
                    config.workers
                } else {
                    0
                },
                local: config.local_workers,
                elastic: config.elastic_workers,
                idle: config.elastic_idle,
            },
            #[cfg(feature = "rayon")]
            cpu: allowed.contains(BackendMask::CPU_BOUND),
            quirks: granted(config.quirks),
            release_grace: config.release_grace,
            shared: &shared,
            task_waker: &task_waker,
            pcb,
        };
        thread::scope(move |scope| parts.run(scope, drivers, f))
    }
}

/// The most submission-queue entries io_uring accepts (`IORING_MAX_ENTRIES`).
/// The engine rejects larger requests unless the clamp opt-in is set.
pub(crate) const MAX_RING_ENTRIES: u32 = 32768;

/// What [`Engine::scope`] hands into the thread scope.
struct Parts<'env> {
    capacity: u32,
    inline: bool,
    files: u32,
    reservations: u32,
    graphs: u32,
    handoff_buffers: u32,
    handoff_buffer_size: u32,
    stream_pool: Option<StreamBufPool>,
    stream_buffers: u16,
    stream_buffer_size: usize,
    stream_cq_reserve: u32,
    repeaters: u32,
    threads: pool::Threads,
    /// Whether `CpuBound` is allowed.
    #[cfg(feature = "rayon")]
    cpu: bool,
    quirks: Quirks,
    release_grace: Duration,
    shared: &'env pool::Shared,
    task_waker: &'env atomic_waker::AtomicWaker,
    pcb: &'env ProcessControlBlock,
}

impl<'env> Parts<'env> {
    fn run<'scope, 'data: 'env, S: KernelSource, R>(
        self,
        scope: &'scope Scope<'scope, 'env>,
        drivers: Drivers<'env>,
        f: impl for<'any> FnOnce(&mut Engine<'any, S>, Outside<'any, 'data>) -> R,
    ) -> Result<R, Error> {
        let mut active = drivers.active();
        let inline = self.inline.then(|| Inline::new(usize_from(self.capacity))).transpose()?;
        if inline.is_some() {
            active |= BackendMask::INLINE;
        }
        // `Inline` and the pool create sockets, and the pool resolves names
        // behind Q5. Should Winsock not start, each `Socket` or lookup
        // fails with `WSANOTINITIALISED` instead.
        #[cfg(windows)]
        if inline.is_some() || self.threads.workers > 0 {
            self.pcb.winsock().start().ok();
        }
        let (wake_sender, wake) = crossbeam_channel::bounded(1);
        let remote = Arc::new(RemoteShared::new(self.shared.notifier().try_clone()?, wake_sender));
        let cap_usize = usize_from(self.capacity);
        let pool = if self.threads.workers > 0 {
            let remote = Arc::clone(&remote);
            let process = self.pcb.blocking_pool();
            Some(Pool::start(&scope, process, self.threads, cap_usize, remote, self.quirks)?)
        } else {
            None
        };
        if pool.is_some() {
            active |= BackendMask::BLOCKING_POOL;
        }
        let spawner = crate::task::readiness::TaskSpawner { scope, waker: self.task_waker };
        #[cfg(feature = "rayon")]
        if self.cpu {
            let (done, results) = crossbeam_channel::bounded(cap_usize);
            let cpu_remote = Arc::clone(&remote);
            let closures = self.pcb.rayon_closures().and_then(crate::cpu::Closures::new);
            let slots = if closures.is_some() { cap_usize } else { 0 };
            let states =
                crate::fallible::boxed_slice(slots, |_| portable_atomic::AtomicU8::new(0))?;
            return rayon::in_place_scope(|rayon_scope| {
                let cpu_spawner =
                    crate::cpu::CpuSpawner::new(rayon_scope, &done, &cpu_remote, closures, &states);
                let cpu = Some(CpuPool::new(&cpu_spawner, results));
                let task_scope: &dyn crate::task::readiness::TaskScope<'_> = &spawner;
                self.finish(active, inline, drivers, pool, cpu, remote, wake, task_scope, f)
            });
        }
        let task_scope: &dyn crate::task::readiness::TaskScope<'_> = &spawner;
        self.finish(active, inline, drivers, pool, None, remote, wake, task_scope, f)
    }

    #[expect(clippy::too_many_arguments, reason = "internal handoff inside Engine::scope")]
    fn finish<'run, 'data: 'run, S: KernelSource, R>(
        self,
        mut active: BackendMask,
        inline: Option<Inline>,
        drivers: Drivers<'run>,
        pool: Option<Pool<'run>>,
        cpu: Option<CpuPool<'run>>,
        remote: Arc<RemoteShared>,
        wake: Receiver<()>,
        task_scope: &'run dyn crate::task::readiness::TaskScope<'run>,
        f: impl for<'any> FnOnce(&mut Engine<'any, S>, Outside<'any, 'data>) -> R,
    ) -> Result<R, Error>
    where
        'env: 'run,
    {
        let cap_usize = usize_from(self.capacity);
        let handoff_pool = HandoffPool::new(self.handoff_buffers, self.handoff_buffer_size)?;
        if cpu.is_some() {
            active |= BackendMask::CPU_BOUND;
        }
        #[cfg_attr(not(feature = "rayon"), expect(unused_mut, reason = "rayon is a place too"))]
        let mut offloads = pool.as_ref().is_some_and(Pool::takes_closures);
        #[cfg(feature = "rayon")]
        {
            offloads |= cpu.as_ref().is_some_and(CpuPool::takes_closures);
        }
        let ends = offloads.then(|| crate::offload::Ends::new(cap_usize, Arc::clone(&remote)));
        let mut engine = Engine {
            slots: Slots::new(self.capacity)?,
            files: Slots::new(self.files)?,
            reservations: Slots::new(self.reservations)?,
            graphs: Slots::new(self.graphs)?,
            handoff_pool,
            pipe_outs: crate::fallible::boxed_slice(cap_usize, |_| {
                core::cell::UnsafeCell::new(None)
            })?,
            stream_pool: self.stream_pool,
            stream_buffers: self.stream_buffers,
            stream_buffer_size: self.stream_buffer_size,
            stream_cq_reserve: self.stream_cq_reserve,
            active_streams: 0,
            repeaters: (self.repeaters > 0).then(|| Slots::new(self.repeaters)).transpose()?,
            active,
            inline,
            drivers,
            pool,
            cpu,
            ends,
            incoming: crate::fallible::deque(cap_usize)?,
            ready: crate::fallible::deque(cap_usize)?,
            stream_ready: crate::fallible::deque(cap_usize)?,
            cancel_scratch: crate::fallible::vec(cap_usize)?,
            repeater_scratch: crate::fallible::vec(usize_from(self.repeaters))?,
            remote,
            wake,
            task_scope,
            task_waiter: None,
            quirks: self.quirks,
            release_grace: self.release_grace,
            caps: self.pcb.hardware_caps(),
            pcb: self.pcb,
            _thread: PhantomData,
            _brand: PhantomData,
        };
        // Dropping the engine drains it and disconnects the workers, also
        // while unwinding, so the scope's join cannot hang on them.
        Ok(f(&mut engine, Outside::<'run, 'data>::new()))
    }
}

impl<'env, S: KernelSource> Engine<'env, S> {
    /// Maximum number of operations in flight at once.
    /// [`submit`](Self::submit) rejects with [`ErrorKind::Busy`] beyond it.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    /// Byte capacity of each engine-owned handoff/bounce buffer, or zero when
    /// [`Config::handoff_buffers`] is zero.
    #[must_use]
    pub const fn handoff_buffer_size(&self) -> u32 {
        self.handoff_pool.buffer_size()
    }

    /// Enabled backends that opened and can receive work, including every
    /// secondary whose wakeup was attached at startup.
    #[must_use]
    pub const fn active_backends(&self) -> BackendMask {
        self.active
    }

    /// Installs a prototype secondary driver for coexistence tests,
    /// returning its controller if the simulated probe succeeds.
    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    pub(crate) fn install_prototype_secondary(
        &mut self,
        spec: crate::sys::secondary::prototype::Spec,
    ) -> Option<crate::sys::secondary::prototype::Controller> {
        use crate::sys::secondary::{BridgeWake, prototype::Wake};
        let wake =
            BridgeWake::new(self.remote.notifier.try_clone().ok()?, self.remote.pool.clone());
        self.install_prototype(spec, Wake::Direct(wake), None)
    }

    #[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
    fn install_prototype(
        &mut self,
        spec: crate::sys::secondary::prototype::Spec,
        wake: crate::sys::secondary::prototype::Wake,
        bridge: Option<crate::sys::secondary::WaitBridge<'env>>,
    ) -> Option<crate::sys::secondary::prototype::Controller> {
        let (driver, controller) = crate::sys::secondary::prototype::Driver::open(spec, wake)?;
        let backend = driver.backend();
        self.drivers.push_prototype(driver, bridge)?;
        self.active |= backend.mask();
        Some(controller)
    }

    /// The CPU instruction sets and kernel offloads of this process,
    /// probed when its first engine started ([`HardwareCaps::probe`]) and
    /// kept by the [`ProcessControlBlock`]: every engine on it reports the
    /// same, and none probes again.
    #[must_use]
    pub const fn hardware_caps(&self) -> HardwareCaps {
        self.caps
    }

    /// Number of operations not yet completed, including those in limbo.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.slots.len()
    }

    /// Number of operations waiting for a backend to confirm a
    /// cancellation.
    #[must_use]
    pub fn in_limbo(&self) -> usize {
        self.slots
            .iter()
            .filter(|(_, _, flight)| matches!(flight.phase, FlightPhase::Canceling(_)))
            .count()
    }

    /// Whether some active backend can run `kind` for at least some
    /// targets.
    #[must_use]
    pub fn supports(&self, kind: SyscallOpKind) -> bool {
        if kind == SyscallOpKind::Transfer {
            return TRANSFER_ROUTES.iter().any(|&route| self.supports(route));
        }
        if kind == SyscallOpKind::RecvHandles && late_cloexec_refused(self.quirks) {
            return false;
        }
        if kind == SyscallOpKind::AcceptMultishot {
            return self.drivers.primary().supports(SyscallOpKind::AcceptMultishot)
                || self.drivers.primary().supports(SyscallOpKind::Accept);
        }
        if kind == SyscallOpKind::RecvMultishot {
            return (self.drivers.primary().supports(SyscallOpKind::RecvMultishot)
                && self.drivers.primary().pbuf_bgid().is_some())
                || (self.stream_pool.is_some()
                    && self.drivers.primary().supports(SyscallOpKind::Recv));
        }
        if kind == SyscallOpKind::ReadMultishot {
            return (self.drivers.primary().supports(SyscallOpKind::ReadMultishot)
                && self.drivers.primary().pbuf_bgid().is_some())
                || (self.stream_pool.is_some()
                    && self.drivers.primary().supports(SyscallOpKind::Read));
        }
        if let Some(copy) = copying_send_kind(self.quirks, kind)
            && self.supports(copy)
        {
            return true;
        }
        if kind == SyscallOpKind::Offload {
            return self.ends.is_some();
        }
        self.runs_on(kind, self.active)
    }

    /// Whether transfers and fused graph pairs may lower to `Splice`. Epoll
    /// refuses regular files and the pool only splices behind an opt-in, so
    /// there they keep bouncing.
    fn plans_splice(&self) -> bool {
        let bouncing = BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL);
        self.runs_on(SyscallOpKind::Splice, self.active.difference(bouncing))
    }

    /// Whether a driver among `backends` runs `kind`.
    fn runs_on(&self, kind: SyscallOpKind, backends: BackendMask) -> bool {
        candidates(kind, backends).any(|backend| {
            match Lane::of(backend, self.drivers.has_secondary(backend)) {
                Lane::Inline => self.inline.as_ref().is_some_and(|inline| inline.supports(kind)),
                Lane::Primary => self.drivers.primary().supports(kind),
                Lane::Secondary => {
                    self.drivers.secondary(backend).is_some_and(|driver| driver.supports(kind))
                }
                Lane::Pool => self.pool.as_ref().is_some_and(|pool| pool.supports(kind)),
                Lane::Cpu => self.cpu.as_ref().is_some_and(|cpu| cpu.supports(kind)),
            }
        })
    }

    /// Checks `stream_cq_headroom` when [`Config::stream_cq_reserve`] is set
    /// and the primary driver has a bounded completion queue (`io_uring`).
    fn has_cq_headroom(&self, extra_single_shot: u32, extra_streams: u32) -> bool {
        if self.stream_cq_reserve == 0 {
            return true;
        }
        let Some(cq_entries) = self.drivers.primary().cq_entries() else {
            return true;
        };
        // Reserved slots will hold operations of an admitted repeater.
        let Ok(in_flight_slots) =
            u32::try_from(self.slots.len().saturating_add(self.slots.reserved()))
        else {
            return false;
        };
        let current_single_shot = in_flight_slots.saturating_sub(self.active_streams);
        let Some(single_shot) = current_single_shot.checked_add(extra_single_shot) else {
            return false;
        };
        let Some(streams) = self.active_streams.checked_add(extra_streams) else {
            return false;
        };
        let Some(reserve) = streams.checked_mul(self.stream_cq_reserve) else {
            return false;
        };
        stream_cq_headroom(single_shot, reserve, cq_entries).is_some()
    }

    /// Graph planner capabilities derived from the active backends on this
    /// engine (and passed to [`Shape::plan`](crate::graph::Shape::plan)
    /// during [`submit_graph`](Self::submit_graph)).
    #[must_use]
    pub fn plan_caps(&self) -> PlanCaps {
        PlanCaps {
            has_splice: self.plans_splice(),
            has_copy_file_range: self.supports(SyscallOpKind::CopyFileRange),
            cpu_bound: false,
            vectored_read: self.supports(SyscallOpKind::Readv),
            vectored_write: self.supports(SyscallOpKind::Writev),
            vectored_read_direct: self.supports(SyscallOpKind::ReadvDirect),
            vectored_write_direct: self.supports(SyscallOpKind::WritevDirect),
        }
    }

    /// Hands `descriptor` to the engine, which owns it from now on, and
    /// returns its id, typed by what the descriptor is: a
    /// regular file or block device is [`Seekable`](Resource::Seekable),
    /// a stream socket, pipe, FIFO, character device or other descriptor
    /// with no offset (an eventfd) [`Sequential`](Resource::Sequential), a datagram or
    /// sequenced-packet socket [`Datagram`](Resource::Datagram), a
    /// listening socket [`Listener`](Resource::Listener) and a directory
    /// [`Directory`](Resource::Directory). The id is branded with this
    /// engine: it names nothing in another, and cannot leave the scope.
    ///
    /// Anything with a route into [`OwnedDescriptor`] is accepted: `std`'s
    /// files, sockets and pipes, and through them socket2, mio and tokio
    /// (`into_std`). On Windows that is an `OwnedHandle` or an
    /// `OwnedSocket`; a socket must be overlapped, as `std`'s sockets are,
    /// and closes with `closesocket`.
    /// macOS reads the listener
    /// flag from the socket's process metadata. Where that query is
    /// unavailable on Apple, a stream socket is classified as `Sequential`.
    /// [`register_as`](Self::register_as) also accepts a stream socket with
    /// no peer as a [`Listener`](crate::resource::Listener) on Apple systems.
    ///
    /// A readiness primary (epoll, kqueue, event ports) needs a socket non-blocking for
    /// `Accept` and `Connect`; registering one in blocking mode there sets
    /// `O_NONBLOCK`, and [`unregister`](Self::unregister), or the end of
    /// the scope, clears it again once no other registration of the
    /// socket, in this engine or another on the same
    /// [`ProcessControlBlock`], needs it. The mode belongs to the open
    /// file description, so a duplicate the caller kept is non-blocking
    /// meanwhile (`docs/quirks.md`, Q8). io_uring and completion ports leave every mode as
    /// found, as readiness primaries do for pipes and terminals.
    ///
    /// On Windows this associates the handle with the engine's completion
    /// port, which is what lets that port serve it, until
    /// [`unregister`](Self::unregister) or [`detach`](Self::detach)
    /// removes the association (Windows 8.1 or later), so the handle can
    /// be registered again, here or with another engine.
    ///
    /// # Errors
    ///
    /// Returns the descriptor if the table is full ([`ErrorKind::Busy`]),
    /// it is of no kind above ([`ErrorKind::InvalidInput`]: a symbolic
    /// link opened with `O_PATH`, say), the system refuses to say what it
    /// is, or the backend refuses it. On Windows any socket other than an
    /// IPv4, IPv6, `AF_UNIX` or Hyper-V stream or a UDP socket is
    /// [`ErrorKind::Unsupported`].
    pub fn register(
        &mut self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
        self.register_expecting(descriptor.into(), None)
    }

    /// [`register`](Self::register) that refuses another kind than `expected`,
    /// as [`register_as`](Self::register_as) does for a kind known to the
    /// compiler.
    pub(crate) fn register_expecting(
        &mut self,
        descriptor: OwnedDescriptor,
        expected: Option<ResourceKind>,
    ) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
        self.register_owned(descriptor, expected, primary_attach)
            .map(|(id, kind)| Resource::new(id, kind))
    }

    /// Like [`register`](Self::register), for a descriptor the caller
    /// expects to be of kind `K`, whose id it returns directly.
    ///
    /// # Errors
    ///
    /// As for [`register`](Self::register), and
    /// [`ErrorKind::InvalidInput`] with the descriptor if it is not of
    /// kind `K`.
    pub fn register_as<K: Kind>(
        &mut self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Registered<'env, K>, (Error, OwnedDescriptor)> {
        self.register_owned(descriptor.into(), Some(K::KIND), primary_attach)
            .map(|(id, _)| Registered::new(id))
    }

    /// Like [`register`](Self::register), for an overlapped disk file whose
    /// positioned `Read`, `Write`, `ReadDirect` and `WriteDirect` should run
    /// through IoRing ([`Backend::WinIoRing`]).
    ///
    /// IoRing refuses handles associated with a completion port, so when the
    /// engine runs IoRing this leaves the file unassociated. IOCP then
    /// declines every operation on it and the blocking pool serves what
    /// IoRing does not: `FsSync`, the vectored kinds and the rest. Without
    /// an active IoRing driver, or for any other handle, this is
    /// [`register`](Self::register). A [`parcel`] adopted elsewhere is
    /// associated again there.
    ///
    /// Whether the IoRing submission returns before the transfer completes
    /// depends on the storage stack; charon has measured no speed-up.
    ///
    /// # Errors
    ///
    /// As for [`register`](Self::register).
    #[cfg(windows)]
    pub fn register_for_ioring(
        &mut self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
        let descriptor = descriptor.into();
        let unassociated = self.drivers.has_secondary(Backend::WinIoRing)
            && crate::sys::ioring::Driver::eligible(&descriptor, Attachment::Plain);
        let attach = |drivers: &mut Drivers<'env>, slot, descriptor: &OwnedDescriptor| {
            if unassociated {
                Ok(Attachment::Plain)
            } else {
                primary_attach(drivers, slot, descriptor)
            }
        };
        self.register_owned(descriptor, None, attach).map(|(id, kind)| Resource::new(id, kind))
    }

    /// Registers an IPv4 or IPv6 TCP stream or UDP datagram socket created
    /// with `WSA_FLAG_REGISTERED_IO`, connected or not, so that its
    /// transfers run through Registered I/O ([`Backend::WinRio`]).
    ///
    /// The socket is associated with the completion port, which serves its
    /// `Connect` (`ConnectEx`), `Shutdown`, `SetOption` and `Bind`. RIO
    /// serves `Send` and `Recv` (and `SendMsg` / `RecvMsg` on UDP sockets
    /// with at most one payload slice) whose buffers lie in a slab
    /// registered with [`register_slab`](Self::register_slab); anything else
    /// on the socket is [`ErrorKind::Unsupported`], since such a socket
    /// refuses ordinary transfers. A send reserves its whole slab
    /// registration: it waits, with [`ErrorKind::Busy`], until nothing else
    /// is in flight on that slab, and a receive waits for sends. Use
    /// separate registered slabs for concurrent sends and receives.
    ///
    /// The registration cannot be undone: [`unregister`](Self::unregister)
    /// and [`detach`](Self::detach) are [`ErrorKind::Unsupported`], and
    /// [`unregister_rio`](Self::unregister_rio) closes the socket.
    /// Cancelling any of its operations, explicitly, by dropping a task's
    /// future or at teardown, also closes the socket and ends this
    /// registration: its other operations then end with an error, and its
    /// id is stale. While an operation of another backend
    /// (a `Connect`) holds the socket, the close waits for that to end.
    ///
    /// # Errors
    ///
    /// Returns the descriptor, unchanged, if the engine runs no RIO driver,
    /// the socket is not an IPv4 or IPv6 TCP stream or UDP datagram socket,
    /// or it lacks `WSA_FLAG_REGISTERED_IO` ([`ErrorKind::Unsupported`]); if
    /// it listens ([`ErrorKind::InvalidInput`]); if the table or the
    /// completion queue is full ([`ErrorKind::Busy`]: each socket takes
    /// `2 * Config::rio_queue_depth` entries of a queue twice the engine's
    /// capacity, and a closed socket's entries come back shortly after the
    /// close); or as for [`register`](Self::register).
    #[cfg(windows)]
    pub fn register_for_rio(
        &mut self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
        let descriptor = descriptor.into();
        let Some(expected) = self
            .drivers
            .has_secondary(Backend::WinRio)
            .then(|| crate::sys::rio::Driver::eligible(&descriptor))
            .flatten()
        else {
            return Err((Error::new(ErrorKind::Unsupported), descriptor));
        };
        let attach = |drivers: &mut Drivers<'env>, slot, descriptor: &OwnedDescriptor| {
            let associated = drivers.primary_mut().register(slot, descriptor)?;
            let created = drivers
                .rio_mut()
                .ok_or(Error::new(ErrorKind::Unsupported))
                .and_then(|rio| rio.attach(descriptor));
            // The request queue is the last step: undo the association if
            // it fails, so the socket goes back as it came.
            created.inspect_err(|_| {
                drivers.primary_mut().unregister(associated, descriptor).ok();
            })
        };
        let (id, kind) = self.register_owned(descriptor, Some(expected), attach)?;
        Ok(Resource::new(id, kind))
    }

    /// Closes a socket registered with
    /// [`register_for_rio`](Self::register_for_rio) once none of its
    /// operations is in flight.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more),
    /// [`ErrorKind::InvalidInput`] if it was not registered for RIO, and
    /// [`ErrorKind::Busy`] while an operation names it.
    #[cfg(windows)]
    pub fn unregister_rio(&mut self, id: impl Into<ResourceId<'env>>) -> Result<(), Error> {
        let id = id.into();
        let registered = self
            .files
            .get_mut(id.index, id.generation)
            .ok_or(Error::new(ErrorKind::BadDescriptor))?;
        matches!(registered.attachment, Attachment::Rio(_))
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        (registered.flights == 0 && Arc::get_mut(&mut registered.descriptor).is_some())
            .ok_or(Error::new(ErrorKind::Busy))?;
        self.close_rio(id.index, id.generation);
        Ok(())
    }

    /// Ends a RIO registration and closes its socket: now if the engine
    /// holds the only reference, else when the operation holding the other
    /// ends. The socket's RIO operations then complete with an error.
    #[cfg(windows)]
    fn close_rio(&mut self, index: u32, generation: u16) {
        // Dropping the registration drops the engine's reference; the
        // last reference closes the socket, exactly once.
        drop(self.files.remove(index, generation));
    }

    /// Register a listening IPv4 or IPv6 TCP socket in an empty Linux
    /// reuseport socket-array shard. The listener must already use
    /// `SO_REUSEPORT`. Configure the group's steering program separately.
    ///
    /// The engine uses the listener's ordinary descriptor on every
    /// primary. Socket-array membership follows the kernel listener:
    /// unregistering returns the enrolled socket, and closing its final
    /// descriptor releases the shard. Keep the program or map alive to
    /// retain the routing configuration.
    ///
    /// With `load_map`, a `BPF_F_MMAPABLE` `BPF_MAP_TYPE_ARRAY` of `u32`
    /// values, the engine publishes 0 at `shard_index` and then the number
    /// of connections registered through
    /// [`register_connection`](Self::register_connection) that name this
    /// listener. Unregistering or detaching the listener, or the end of the
    /// scope, publishes 0 again.
    ///
    /// # Errors
    ///
    /// Returns the listener on refusal. In addition to registration
    /// errors, the kernel can refuse an occupied shard, an incompatible
    /// socket or map, or insufficient BPF permissions. A refused
    /// registration leaves both maps unchanged.
    #[cfg(target_os = "linux")]
    pub fn register_reuseport_listener(
        &mut self,
        listener: impl Into<OwnedDescriptor>,
        sockarray: BorrowedDescriptor<'_>,
        load_map: Option<BorrowedDescriptor<'_>>,
        shard_index: u32,
    ) -> Result<Registered<'env, crate::resource::Listener>, (Error, OwnedDescriptor)> {
        use std::os::fd::AsFd as _;

        let mut mapped = None;
        let (id, _) =
            self.register_owned(listener.into(), Some(ResourceKind::Listener), |_, _, socket| {
                let fd = socket.as_fd();
                let protocol = rustix::net::sockopt::socket_protocol(fd)?;
                (protocol == Some(rustix::net::ipproto::TCP))
                    .ok_or(Error::new(ErrorKind::InvalidInput))?;
                mapped = load_map
                    .map(|map| crate::options::linux::CounterSlot::map(map, shard_index))
                    .transpose()?;
                // Publishing is the last fallible step. An ordinary descriptor
                // needs no ring update, so collision leaves no kernel attachment.
                crate::options::linux::insert_reuseport_listener(sockarray, shard_index, fd)?;
                Ok(Attachment::Plain)
            })?;
        if let Some(slot) = mapped
            && let Some(file) = self.files.get_mut(id.index, id.generation)
        {
            file.load = crate::sys::Load::Listener(crate::sys::PublishedLoad::new(slot));
        }
        Ok(Registered::new(id))
    }

    /// Register a connected stream socket, typically one accepted from
    /// `listener`, and count it in the load `listener` publishes (see
    /// [`register_reuseport_listener`](Self::register_reuseport_listener)).
    /// Unregistering or detaching the connection uncounts it. A connection
    /// still registered when its listener leaves the engine is no longer
    /// counted anywhere.
    ///
    /// # Errors
    ///
    /// Returns the connection, with nothing counted, on any registration
    /// error, and with [`ErrorKind::BadDescriptor`] if `listener` is not
    /// registered (any more) or [`ErrorKind::InvalidInput`] if it publishes
    /// no load.
    #[cfg(target_os = "linux")]
    pub fn register_connection(
        &mut self,
        connection: impl Into<OwnedDescriptor>,
        listener: Registered<'env, crate::resource::Listener>,
    ) -> Result<Registered<'env, crate::resource::Sequential>, (Error, OwnedDescriptor)> {
        use crate::sys::Load;

        let connection = connection.into();
        let listener = listener.id();
        let count = match self.files.get(listener.index, listener.generation) {
            Some(RegisteredFile { load: Load::Listener(published), .. }) => published.count,
            Some(_) => return Err((Error::new(ErrorKind::InvalidInput), connection)),
            None => return Err((Error::new(ErrorKind::BadDescriptor), connection)),
        };
        let Some(count) = count.checked_add(1) else {
            return Err((Error::new(ErrorKind::Busy), connection));
        };
        let (id, _) =
            self.register_owned(connection, Some(ResourceKind::Sequential), primary_attach)?;
        if let Some(file) = self.files.get_mut(id.index, id.generation) {
            file.load = Load::Connection { index: listener.index, generation: listener.generation };
        }
        if let Some(RegisteredFile { load: Load::Listener(published), .. }) =
            self.files.get_mut(listener.index, listener.generation)
        {
            published.publish(count);
        }
        Ok(Registered::new(id))
    }

    /// Uncounts a connection leaving the engine from the listener that
    /// counts it, if that listener is still registered.
    /// `unregister` and `take_detached_contents` are the only paths that
    /// remove a registration before the engine drops.
    #[cfg(target_os = "linux")]
    fn uncount(&mut self, load: &crate::sys::Load) {
        use crate::sys::Load;

        if let Load::Connection { index, generation } = *load
            && let Some(RegisteredFile { load: Load::Listener(published), .. }) =
                self.files.get_mut(index, generation)
            && let Some(count) = published.count.checked_sub(1)
        {
            published.publish(count);
        }
    }

    /// Classifies `descriptor`, checks it is `expected` if one is given,
    /// and registers it.
    fn register_owned(
        &mut self,
        descriptor: OwnedDescriptor,
        expected: Option<ResourceKind>,
        attach: impl FnOnce(&mut Drivers<'env>, u32, &OwnedDescriptor) -> Result<Attachment, Error>,
    ) -> Result<(ResourceId<'env>, ResourceKind), (Error, OwnedDescriptor)> {
        let borrowed = core::cfg_select! {
            unix => { std::os::fd::AsFd::as_fd(&descriptor) }
            windows => { descriptor.as_handle() }
        };
        let found = core::cfg_select! {
            unix => { crate::sys::os::classify(borrowed) }
            // Telling a pipe from a socket needs Winsock started.
            windows => { crate::sys::os::classify(borrowed, self.pcb.winsock()) }
        };
        let found = match found {
            Ok(found) => found,
            Err(error) => return Err((error, descriptor)),
        };
        let medium = match crate::sys::os::medium(borrowed) {
            Ok(medium) => medium,
            Err(error) => return Err((error, descriptor)),
        };
        let direct = match crate::sys::os::probe_direct(borrowed) {
            Ok(direct) => direct,
            Err(error) => return Err((error, descriptor)),
        };
        let kind = match expected {
            None => found,
            Some(wanted) => match crate::sys::os::accepts(borrowed, found, wanted) {
                Ok(true) => wanted,
                Ok(false) => return Err((Error::new(ErrorKind::InvalidInput), descriptor)),
                Err(error) => return Err((error, descriptor)),
            },
        };
        let Some(vacant) = self.files.vacant() else {
            return Err((Error::new(ErrorKind::Busy), descriptor));
        };
        let mode = match self.drivers.primary().adopt_mode(&descriptor, kind, self.pcb) {
            Ok(mode) => mode,
            Err(error) => return Err((error, descriptor)),
        };
        let attachment = match attach(&mut self.drivers, vacant.key().0, &descriptor) {
            Ok(attachment) => attachment,
            Err(error) => {
                // Handed back as it came. Should restoring fail, the
                // registration's error is still the one to report.
                mode.undo(&descriptor, self.pcb).ok();
                return Err((error, descriptor));
            }
        };
        let inline = RegisteredFile::classify(&descriptor);
        #[cfg(windows)]
        let calls_inline = crate::sys::os::calls_inline(borrowed);
        #[cfg(windows)]
        let unix_stream = crate::sys::os::unix_stream(borrowed);
        let tls = crate::sys::os::probe_descriptor_tls(borrowed);
        let mut secondary = RegistrationNamespace::empty();
        let (slot, _) = vacant.key();
        self.drivers.register_file(&descriptor, direct, attachment, &mut secondary);
        let (index, generation) = vacant.insert(RegisteredFile {
            index: slot,
            inline,
            #[cfg(windows)]
            calls_inline,
            #[cfg(windows)]
            unix_stream,
            medium,
            #[cfg(any(
                target_os = "linux",
                bsd_dstaddr,
                target_os = "macos",
                event_ports,
                windows
            ))]
            udp: crate::sys::os::udp_domain(borrowed).ok(),
            direct,
            tls,
            secondary,
            descriptor: Arc::new(descriptor),
            attachment,
            mode,
            flights: 0,
            #[cfg(target_os = "linux")]
            load: crate::sys::Load::None,
        });
        Ok((ResourceId::new(index, generation), kind))
    }

    /// Direct I/O alignment requirements of a registered descriptor, or
    /// `None` if it was not opened in direct mode.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more).
    pub fn direct_align(
        &self,
        id: impl Into<ResourceId<'env>>,
    ) -> Result<Option<crate::direct::DirectAlign>, Error> {
        let id = id.into();
        let registered =
            self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        Ok(registered.direct)
    }

    /// Per-descriptor kernel TLS state probed at registration and updated by
    /// `enable_ktls` (under the `crypto` feature).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more).
    pub fn descriptor_tls(&self, id: impl Into<ResourceId<'env>>) -> Result<KernelTls, Error> {
        let id = id.into();
        let registered =
            self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        Ok(registered.tls)
    }

    /// Installs TLS 1.3 kernel offload on a registered sequential socket for
    /// one direction (`Tx` or `Rx`), returning the updated per-descriptor
    /// [`KernelTls`] state.
    ///
    /// Independent TX and RX installation allows directional fallback: if the
    /// kernel accepts TX and refuses RX (or vice versa), the accepted
    /// direction lowers in [`submit_graph`](Self::submit_graph) while the
    /// other stays on the software AEAD route.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::BadDescriptor`] if `stream` is not registered.
    /// * [`ErrorKind::Busy`] if any operation naming `stream` is in flight.
    /// * [`ErrorKind::Unsupported`] on platforms without kTLS or when the
    ///   kernel refuses the TLS ULP / cipher option.
    #[cfg(feature = "crypto")]
    pub fn enable_ktls(
        &mut self,
        stream: Registered<'env, crate::resource::Sequential>,
        direction: TlsDirection,
        key: &TlsTrafficKey,
    ) -> Result<KernelTls, Error> {
        let id = stream.id();
        self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        self.drivers.primary_mut().flush()?;
        let Some(registered) = self.files.get_mut(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        (registered.flights == 0 && Arc::get_mut(&mut registered.descriptor).is_some())
            .ok_or(Error::new(ErrorKind::Busy))?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            let fd = std::os::fd::AsFd::as_fd(&registered.descriptor);
            let tls = crate::sys::unix::tls::enable_ktls(fd, direction, key)?;
            registered.tls = tls;
            Ok(tls)
        }
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            let _ = (direction, key);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }
}

impl<'env, S: KernelSource> Engine<'env, S> {
    /// The address the socket `target` is bound to (`getsockname`): an IP
    /// address and port, a Unix-domain path or Linux abstract name,
    /// [`SocketName::Unnamed`](crate::net::SocketName::Unnamed) for a
    /// Unix-domain socket never bound, a `VsockAddress` on Linux and Apple,
    /// or a `NetlinkAddress` or TIPC socket on Linux. On Unix an IP socket never bound reports the
    /// wildcard address and port 0, and a Unix-domain one `Unnamed`; on
    /// Windows a socket neither bound nor connected has no name. Never
    /// waits, and changes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] for an id that is not registered (any
    /// more); the system's error for a descriptor that is not a socket; on
    /// Windows [`ErrorKind::InvalidInput`] (`WSAEINVAL`) for a socket
    /// neither bound nor connected; [`ErrorKind::InvalidInput`] for a Unix-domain name too long
    /// for this system's `sun_path`; [`ErrorKind::Unsupported`] for a
    /// family other than IPv4, IPv6, Unix-domain, (on Linux and Apple)
    /// `AF_VSOCK`, (on Windows and FreeBSD) `AF_HYPERV` and (on Linux)
    /// `AF_NETLINK`, `AF_PACKET`, `AF_CAN` and `AF_TIPC`.
    pub fn local_address<'fd>(
        &self,
        target: impl Into<TargetDescriptor<'env, 'fd>>,
    ) -> Result<crate::net::SocketName, Error> {
        let target = resolve(&self.files, target.into())?;
        crate::sys::os::socket_name(target.descriptor, crate::sys::NameSide::Local)
    }

    /// The address of the socket `target` is connected to
    /// (`getpeername`), as for [`local_address`](Self::local_address). An
    /// accepted socket names the client that connected, which is
    /// [`SocketName::Unnamed`](crate::net::SocketName::Unnamed) for a
    /// Unix-domain client never bound. Never waits, and changes nothing.
    ///
    /// # Errors
    ///
    /// As for [`local_address`](Self::local_address), and
    /// [`ErrorKind::NotConnected`] for a socket with no peer.
    pub fn peer_address<'fd>(
        &self,
        target: impl Into<TargetDescriptor<'env, 'fd>>,
    ) -> Result<crate::net::SocketName, Error> {
        let target = resolve(&self.files, target.into())?;
        crate::sys::os::socket_name(target.descriptor, crate::sys::NameSide::Peer)
    }

    /// Who holds the other end of the connected Unix-domain stream `target`
    /// (`SO_PEERCRED`, `getpeereid`, `SIO_AF_UNIX_GETPEERPID`). On Linux a listener
    /// reports its own process. Never waits, and changes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] for an id that is not registered (any more),
    /// [`ErrorKind::NotConnected`] for a socket with no peer, [`ErrorKind::Unsupported`] on
    /// illumos, Solaris and Redox, and the system's error for another kind of descriptor.
    pub fn peer_identity<'fd>(
        &self,
        target: impl Into<TargetDescriptor<'env, 'fd>>,
    ) -> Result<crate::net::PeerIdentity, Error> {
        let target = resolve(&self.files, target.into())?;
        crate::sys::os::peer_identity(target.descriptor)
    }

    /// A new descriptor for the same open file as a registered one, such as to send it with
    /// [`SyscallOp::SendHandles`]. It is closed on exec, and shares the position and the blocking
    /// mode, which registration may have changed until [`unregister`](Self::unregister)
    /// (`docs/quirks.md`, Q8).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more), and the system's error,
    /// such as [`ErrorKind::LimitReached`] for a process with too many descriptors.
    #[cfg(unix)]
    pub fn duplicate(&self, id: impl Into<ResourceId<'env>>) -> Result<OwnedDescriptor, Error> {
        let target = resolve(&self.files, TargetDescriptor::Registered(id.into()))?;
        Ok(target.descriptor.try_clone_to_owned()?)
    }

    /// Takes a registered descriptor back.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more),
    /// [`ErrorKind::Busy`] while an operation that holds the descriptor is
    /// in flight or while staged operations could not all be handed to the
    /// kernel (see [`flush`](Self::flush)), or the kernel's error if it
    /// refuses to let go of the descriptor (io_uring's fixed-file table, a
    /// Windows completion-port association), or `fcntl` refuses to restore the mode registration found. It then
    /// stays registered.
    pub fn unregister(
        &mut self,
        id: impl Into<ResourceId<'env>>,
    ) -> Result<OwnedDescriptor, Error> {
        let id = id.into();
        self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        // A staged operation reaches the kernel, which then takes its own
        // reference to the file, only when it is handed over. Hand it over
        // before the engine may close the descriptor.
        self.drivers.primary_mut().flush()?;
        let Some(registered) = self.files.get_mut(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        refuse_rio(registered.attachment)?;
        // Exclusive now means exclusive below: only the engine clones the
        // `Arc`, and it is not doing so concurrently.
        Arc::get_mut(&mut registered.descriptor).ok_or(Error::new(ErrorKind::Busy))?;
        // Restore the mode first, so a failure leaves it registered as
        // it was. The primary's step can fail only on io_uring and
        // completion ports, which change no mode, so nothing restored ever
        // needs making again.
        registered.mode.undo(&registered.descriptor, self.pcb)?;
        self.drivers.primary_mut().unregister(registered.attachment, &registered.descriptor)?;
        self.drivers.primary_mut().forget(id.index, &registered.descriptor);
        self.drivers.unregister_file(&registered.descriptor, &mut registered.secondary);
        let registered =
            self.files.remove(id.index, id.generation).ok_or(Error::new(ErrorKind::Busy))?;
        #[cfg(target_os = "linux")]
        self.uncount(&registered.load);
        Arc::into_inner(registered.descriptor).ok_or(Error::new(ErrorKind::Busy))
    }

    /// Takes a registered descriptor out of this engine as a
    /// [`parcel::Descriptor`], for another engine on the same block to
    /// [`adopt`](Self::adopt). It leaves the engine as by
    /// [`unregister`](Self::unregister), except that the blocking mode
    /// registration set stays, counted by the parcel (`docs/quirks.md`,
    /// Q8), and the kind stays known.
    ///
    /// `pcb` is the block this engine was opened on, passed again so the
    /// parcel can outlive the engine's scope: with a `static` block it is
    /// `'static`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `pcb` is not this engine's block;
    /// otherwise as for [`unregister`](Self::unregister): `BadDescriptor`,
    /// `Busy` while an operation in flight names the descriptor, on every
    /// primary (io_uring's hold the kernel's reference, which
    /// `unregister` does not wait for; a detach does, so no operation of
    /// this engine runs on it once another engine has it), or the
    /// kernel's error. The descriptor then stays registered.
    pub fn detach<'p, K: Kind>(
        &mut self,
        pcb: &'p ProcessControlBlock,
        id: Registered<'env, K>,
    ) -> Result<parcel::Descriptor<'p, K>, Error> {
        core::ptr::eq(pcb, self.pcb).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let id = id.id();
        self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        // As in `unregister`: staged operations reach the kernel first.
        self.drivers.primary_mut().flush()?;
        let Some(registered) = self.files.get_mut(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        refuse_rio(registered.attachment)?;
        // io_uring's operations hold the kernel's reference, not the
        // engine's, so the count is what sees them.
        (registered.flights == 0 && Arc::get_mut(&mut registered.descriptor).is_some())
            .ok_or(Error::new(ErrorKind::Busy))?;
        self.drivers.primary_mut().unregister(registered.attachment, &registered.descriptor)?;
        Ok(parcel::Descriptor::new(self.take_detached_contents(id), pcb))
    }

    /// Registers a descriptor another engine [`detach`](Self::detach)ed,
    /// as the kind it was classified as there, and returns its id here.
    /// A blocking mode the parcel counts carries over as it is, whatever
    /// this engine's primary: the socket stays non-blocking until this
    /// registration lets go (Q8). A socket the parcel left as found gets
    /// what this primary needs, as at [`register`](Self::register).
    ///
    /// # Errors
    ///
    /// Returns the parcel intact if it was detached under another
    /// [`ProcessControlBlock`] ([`ErrorKind::InvalidInput`]), the table is
    /// full ([`ErrorKind::Busy`]), or the mode or the backend refuses it,
    /// as for [`register`](Self::register).
    pub fn adopt<'p, K: Kind>(
        &mut self,
        parcel: parcel::Descriptor<'p, K>,
    ) -> Result<Registered<'env, K>, (Error, parcel::Descriptor<'p, K>)> {
        let pcb = parcel.pcb();
        if !core::ptr::eq(pcb, self.pcb) {
            return Err((Error::new(ErrorKind::InvalidInput), parcel));
        }
        let contents = match parcel.take() {
            Ok(contents) => contents,
            Err(empty) => return Err((Error::new(ErrorKind::BadDescriptor), empty)),
        };
        match self.adopt_contents(contents, K::KIND) {
            Ok(id) => Ok(Registered::new(id)),
            Err((error, contents)) => Err((error, parcel::Descriptor::new(contents, pcb))),
        }
    }

    /// Registers what a parcel held; hands it back unchanged on failure.
    fn adopt_contents(
        &mut self,
        contents: parcel::Contents,
        kind: ResourceKind,
    ) -> Result<ResourceId<'env>, (Error, parcel::Contents)> {
        let Some(vacant) = self.files.vacant() else {
            return Err((Error::new(ErrorKind::Busy), contents));
        };
        let carried = contents.mode != ModeChange::Kept;
        let mode = if carried {
            contents.mode
        } else {
            match self.drivers.primary().adopt_mode(&contents.descriptor, kind, self.pcb) {
                Ok(mode) => mode,
                Err(error) => return Err((error, contents)),
            }
        };
        let attachment =
            match self.drivers.primary_mut().register(vacant.key().0, &contents.descriptor) {
                Ok(attachment) => attachment,
                Err(error) => {
                    // Only what this adoption set is undone; a count the
                    // parcel carried goes back with it.
                    if !carried {
                        mode.undo(&contents.descriptor, self.pcb).ok();
                    }
                    return Err((error, contents));
                }
            };
        let mut secondary = RegistrationNamespace::empty();
        self.drivers.register_file(
            &contents.descriptor,
            contents.direct,
            attachment,
            &mut secondary,
        );
        let (slot, _) = vacant.key();
        let (index, generation) =
            vacant.insert(contents.into_registration(slot, attachment, mode, secondary));
        Ok(ResourceId::new(index, generation))
    }

    /// Takes an unsubmitted operation out of this engine's brand as a
    /// [`parcel::Operation`], for another engine to
    /// [`adopt_op`](Self::adopt_op). Only an operation that
    /// names nothing of this engine moves: no registered descriptor (move
    /// it with [`detach`](Self::detach)) and no reservation's range.
    /// Nothing in the engine changes.
    ///
    /// # Errors
    ///
    /// Returns the operation intact with [`ErrorKind::InvalidInput`] if
    /// it names a registered descriptor or a reservation's range.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn detach_op(
        &self,
        op: SyscallOp<'env, 'static, S>,
    ) -> Result<parcel::Operation<S>, Rejected<'env, 'static, S>>
    where
        S: parcel::Portable,
    {
        op.rebrand()
            .map(parcel::Operation::new)
            .map_err(|op| Rejected { error: Error::new(ErrorKind::InvalidInput), op })
    }

    /// Brands an operation another engine
    /// [`detach_op`](Self::detach_op)ed with this engine, ready to
    /// [`submit`](Self::submit).
    #[must_use]
    pub fn adopt_op(&self, parcel: parcel::Operation<S>) -> SyscallOp<'env, 'static, S>
    where
        S: parcel::Portable,
    {
        match parcel.into_op().rebrand() {
            Ok(op) => op,
            // It names nothing of any engine: rebranding cannot refuse.
            Err(_) => branded_parcel(),
        }
    }

    /// Moves one unsubmitted operation and the registered descriptor it
    /// names. Both operands may name the same registration.
    ///
    /// # Errors
    ///
    /// Returns the operation and leaves the registration intact on
    /// rejection. Other registered descriptors and reservation ranges
    /// are refused. Descriptor and block checks are as for [`Self::detach`].
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn detach_bundle<'p, K: Kind>(
        &mut self,
        pcb: &'p ProcessControlBlock,
        descriptor: Registered<'env, K>,
        op: SyscallOp<'env, 'static, S>,
    ) -> Result<parcel::OperationBundle<'p, K, S>, Rejected<'env, 'static, S>>
    where
        S: parcel::Portable,
    {
        let id = descriptor.id();
        if !op.registrations().contains(&Some(id)) {
            return Err(Rejected { error: Error::new(ErrorKind::InvalidInput), op });
        }
        let op = op
            .rebrand_with(|operand| (operand == id).then_some(parcel::BUNDLE_OPERAND))
            .map_err(|op| Rejected { error: Error::new(ErrorKind::InvalidInput), op })?;
        match self.detach(pcb, Registered::new(id)) {
            Ok(descriptor) => Ok(parcel::OperationBundle { op, descriptor }),
            Err(error) => Err(Rejected { error, op: bind_bundle_operand(op, id) }),
        }
    }

    /// Registers a bundle's descriptor under this engine and returns its
    /// typed registration and the unsubmitted, rebound operation.
    ///
    /// # Errors
    ///
    /// As for [`Self::adopt`]. Every rejection returns the entire bundle.
    #[expect(
        clippy::result_large_err,
        reason = "return the operation and descriptor without allocating on rejection"
    )]
    pub fn adopt_bundle<'p, K: Kind>(
        &mut self,
        bundle: parcel::OperationBundle<'p, K, S>,
    ) -> Result<parcel::AdoptedBundle<'env, K, S>, (Error, parcel::OperationBundle<'p, K, S>)>
    where
        S: parcel::Portable,
    {
        let parcel::OperationBundle { op, descriptor } = bundle;
        match self.adopt(descriptor) {
            Ok(registered) => {
                let id = registered.id();
                Ok(parcel::AdoptedBundle {
                    descriptor: Registered::new(id),
                    op: bind_bundle_operand(op, id),
                })
            }
            Err((error, descriptor)) => Err((error, parcel::OperationBundle { op, descriptor })),
        }
    }

    /// Detaches an operation with two distinct registered descriptors.
    ///
    /// Passing the same registration twice is refused. Use
    /// [`Self::detach_bundle`] for an operation that shares one registration.
    ///
    /// # Errors
    ///
    /// Returns the original operation and preserves both registrations on
    /// refusal. As for [`Self::detach_bundle`]. If the second native update
    /// fails, IOCP re-associates the first handle; if that fails, the first
    /// registration keeps its ID on the pool route. On io_uring a failed
    /// fixed-file update can leave an earlier registration using its ordinary
    /// descriptor under the same ID.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn detach_pair<'p, A: Kind, B: Kind>(
        &mut self,
        pcb: &'p ProcessControlBlock,
        first: Registered<'env, A>,
        second: Registered<'env, B>,
        op: SyscallOp<'env, 'static, S>,
    ) -> Result<parcel::OperationPair<'p, A, B, S>, Rejected<'env, 'static, S>>
    where
        S: parcel::Portable,
    {
        let ids = [first.id(), second.id()];
        let registrations = op.registrations();
        if ids[0] == ids[1] || !ids.iter().all(|&id| registrations.contains(&Some(id))) {
            return Err(Rejected { error: Error::new(ErrorKind::InvalidInput), op });
        }
        let op = op
            .rebrand_with(|operand| {
                ids.into_iter()
                    .zip([parcel::BUNDLE_OPERAND, parcel::SECOND_OPERAND])
                    .find_map(|(id, tag)| (operand == id).then_some(tag))
            })
            .map_err(|op| Rejected { error: Error::new(ErrorKind::InvalidInput), op })?;
        match self.detach_pair_contents(pcb, ids) {
            Ok([first, second]) => Ok(parcel::OperationPair {
                op,
                first: parcel::Descriptor::new(first, pcb),
                second: parcel::Descriptor::new(second, pcb),
            }),
            Err(error) => Err(Rejected { error, op: bind_pair_operands(op, ids) }),
        }
    }

    fn detach_pair_contents(
        &mut self,
        pcb: &ProcessControlBlock,
        ids: [ResourceId<'env>; 2],
    ) -> Result<[parcel::Contents; 2], Error> {
        core::ptr::eq(pcb, self.pcb).ok_or(Error::new(ErrorKind::InvalidInput))?;
        self.drivers.primary_mut().flush()?;
        let [first, second] = ids.map(|id| -> Result<_, Error> {
            let file = self
                .files
                .get_mut(id.index, id.generation)
                .ok_or(Error::new(ErrorKind::BadDescriptor))?;
            refuse_rio(file.attachment)?;
            (file.flights == 0 && Arc::get_mut(&mut file.descriptor).is_some())
                .ok_or(Error::new(ErrorKind::Busy))?;
            Ok(file.attachment)
        });
        let attachments = [first?, second?];
        for (index, (id, attachment)) in ids.into_iter().zip(attachments).enumerate() {
            if attachment == Attachment::Plain {
                continue;
            }
            let Some(file) = self.files.get_mut(id.index, id.generation) else {
                parcel_commit_lost();
            };
            let Err(error) = self.drivers.primary_mut().unregister(attachment, &file.descriptor)
            else {
                // io_uring can keep using this registration's ordinary descriptor
                // if clearing the next fixed slot fails. Both IDs stay live until
                // every native update succeeds.
                file.attachment = Attachment::Plain;
                continue;
            };
            if index == 1 {
                self.restore_first_attachment(ids[0], attachments[0]);
            }
            return Err(error);
        }
        // Both ids were checked, distinct and exclusive. Table removal
        // cannot need rollback now that all kernel updates succeeded.
        Ok(ids.map(|id| self.take_detached_contents(id)))
    }

    /// After the second native update fails, re-associates the first IOCP
    /// handle. If that fails too, it stays `Plain`: the pool still serves an
    /// unassociated overlapped handle. io_uring keeps its ordinary descriptor.
    #[cfg_attr(
        not(windows),
        expect(
            clippy::unused_self,
            clippy::missing_const_for_fn,
            reason = "only IOCP re-associates"
        )
    )]
    fn restore_first_attachment(&mut self, id: ResourceId<'env>, attachment: Attachment) {
        #[cfg(windows)]
        if attachment == Attachment::Associated
            && let Some(file) = self.files.get_mut(id.index, id.generation)
            && let Ok(restored) = self.drivers.primary_mut().register(id.index, &file.descriptor)
        {
            file.attachment = restored;
        }
        #[cfg(not(windows))]
        let _ = (id, attachment);
    }

    fn take_detached_contents(&mut self, id: ResourceId<'env>) -> parcel::Contents {
        let Some(mut file) = self.files.remove(id.index, id.generation) else {
            parcel_commit_lost();
        };
        self.drivers.primary_mut().forget(id.index, &file.descriptor);
        self.drivers.unregister_file(&file.descriptor, &mut file.secondary);
        #[cfg(target_os = "linux")]
        self.uncount(&file.load);
        let Some(descriptor) = Arc::into_inner(file.descriptor) else {
            parcel_commit_lost();
        };
        parcel::Contents {
            descriptor,
            mode: file.mode,
            inline: file.inline,
            #[cfg(windows)]
            calls_inline: file.calls_inline,
            #[cfg(windows)]
            unix_stream: file.unix_stream,
            medium: file.medium,
            direct: file.direct,
        }
    }

    /// Registers both descriptors and rebinds the operation without submitting it.
    ///
    /// # Errors
    ///
    /// Returns the whole pair on refusal. Both slots must be free on the
    /// original process block. If the second of two IOCP associations fails,
    /// the first is dissociated; if that fails, the refused parcel's handle
    /// stays associated with this port and no IOCP engine can adopt it. Readiness can change the flags of both sockets; if the
    /// second change fails, the first is undone. If that undo fails, the
    /// refused parcel keeps the first socket's mode claim until it is adopted
    /// or dropped. Two descriptors for one socket share a flag change when
    /// the kernel exposes an exact socket identity; Apple refuses them.
    /// io_uring uses ordinary file descriptors for both registrations.
    #[expect(
        clippy::result_large_err,
        reason = "return both descriptors and the operation without allocating on refusal"
    )]
    pub fn adopt_pair<'p, A: Kind, B: Kind>(
        &mut self,
        mut pair: parcel::OperationPair<'p, A, B, S>,
    ) -> Result<parcel::AdoptedPair<'env, A, B, S>, parcel::RejectedPair<'p, A, B, S>>
    where
        S: parcel::Portable,
    {
        let attachments = match self.prepare_pair_adoption(&mut pair) {
            Ok(attachments) => attachments,
            Err(error) => return Err(parcel::RejectedPair { error, pair }),
        };
        let (Ok(first), Ok(second)) = (pair.first.take(), pair.second.take()) else {
            parcel_commit_lost();
        };
        let [first, second] =
            [(first, attachments[0]), (second, attachments[1])].map(|(contents, attachment)| {
                let mut secondary = RegistrationNamespace::empty();
                self.drivers.register_file(
                    &contents.descriptor,
                    contents.direct,
                    attachment,
                    &mut secondary,
                );
                let Some(vacant) = self.files.vacant() else { parcel_commit_lost() };
                let mode = contents.mode;
                let (slot, _) = vacant.key();
                let (index, generation) =
                    vacant.insert(contents.into_registration(slot, attachment, mode, secondary));
                ResourceId::new(index, generation)
            });
        Ok(parcel::AdoptedPair {
            first: Registered::new(first),
            second: Registered::new(second),
            op: bind_pair_operands(pair.op, [first, second]),
        })
    }

    fn prepare_pair_adoption<A: Kind, B: Kind>(
        &self,
        pair: &mut parcel::OperationPair<'_, A, B, S>,
    ) -> Result<[Attachment; 2], Error>
    where
        S: parcel::Portable,
    {
        core::ptr::eq(pair.first.pcb(), self.pcb).ok_or(Error::new(ErrorKind::InvalidInput))?;
        (self.files.available() >= 2).ok_or(Error::new(ErrorKind::Busy))?;
        let (Some(first), Some(second)) = (pair.first.contents_mut(), pair.second.contents_mut())
        else {
            parcel_commit_lost();
        };
        if let Some(attachments) =
            self.drivers.primary().associate_pair([&first.descriptor, &second.descriptor])?
        {
            return Ok(attachments);
        }
        let prepare = |contents: &parcel::Contents, kind| {
            contents.mode == ModeChange::Kept && self.drivers.primary().may_adopt_mode(kind)
        };
        let change = match (prepare(first, A::KIND), prepare(second, B::KIND)) {
            (false, false) => None,
            (true, false) => Some((first, A::KIND)),
            (false, true) => Some((second, B::KIND)),
            (true, true) => {
                let descriptors = [&first.descriptor, &second.descriptor];
                let (result, [a, b]) = match ModeChange::for_socket_pair(descriptors, self.pcb) {
                    Ok(modes) => (Ok(()), modes),
                    Err((error, modes)) => (Err(error), modes),
                };
                // A claim whose undo failed travels with the refused parcel.
                first.mode = a;
                second.mode = b;
                result?;
                None
            }
        };
        if let Some((contents, kind)) = change {
            contents.mode =
                self.drivers.primary().adopt_mode(&contents.descriptor, kind, self.pcb)?;
        }
        Ok([Attachment::Plain; 2])
    }

    /// Hands `op` to the first active backend that accepts it.
    ///
    /// Backends are offered the operation while it is still unsubmitted;
    /// only the one that accepts it moves its buffer into the in-flight
    /// state. A declined or rejected operation therefore comes back exactly
    /// as it was given.
    ///
    /// # Errors
    ///
    /// Returns the operation back, untouched, if no backend takes it
    /// ([`ErrorKind::Unsupported`]), the engine is full
    /// ([`ErrorKind::Busy`]: reap completions and retry), a registered
    /// target is stale ([`ErrorKind::BadDescriptor`]), the process has no
    /// descriptor to spare for the duplicate a backend keeps
    /// ([`ErrorKind::LimitReached`]), or the chosen backend refuses it
    /// right now.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn submit<'fd>(
        &mut self,
        op: SyscallOp<'env, 'fd, S>,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'fd, S>> {
        self.admit(op, Entry::Now)
    }

    /// Runs `closure` on another thread as an operation of its own: it takes a slot,
    /// [`cancel`](Self::cancel) withdraws it while it is queued, and it ends with a
    /// [`Completion`] whose [`Done`] is [`Done::Offload`]. The closure's result is then in
    /// the ticket's [`output`](crate::offload::OffloadTicket::output).
    ///
    /// The places and their opt-ins are those of
    /// [`scoped_offload`](Self::scoped_offload). A closure may borrow what outlives the
    /// engine ([`scope_with`](Self::scope_with)). No chain, graph or repeater takes one.
    ///
    /// The completion is:
    ///
    /// - [`Completed`](TerminalOutcome::Completed): it returned, and the output has its
    ///   result.
    /// - [`Canceled`](TerminalOutcome::Canceled): it never ran. One that has started
    ///   cannot be stopped and ends as it does without the cancellation.
    /// - [`Failed`](TerminalOutcome::Failed) with [`ErrorKind::Other`]: it panicked. What
    ///   it did is unknown.
    ///
    /// The engine waits for a running closure when it is torn down. One that waits for
    /// this engine blocks that for ever.
    ///
    /// # Errors
    ///
    /// Every refusal returns the closure unrun:
    ///
    /// - [`ErrorKind::InvalidInput`]: `places` is empty.
    /// - [`ErrorKind::Unsupported`]: a place in `places` is not available.
    /// - [`ErrorKind::Busy`]: the engine is full, or every place is, as for
    ///   [`OffloadScope::spawn`](crate::offload::OffloadScope::spawn).
    /// - [`ErrorKind::OutOfMemory`]: no memory for the closure.
    pub fn offload<F, R>(
        &mut self,
        places: OffloadPlaces,
        closure: F,
    ) -> Result<OffloadTicket<'env, R>, OffloadRejected<F>>
    where
        F: FnOnce() -> R + Send + 'env,
        R: Send + 'env,
    {
        // Before the closure moves, so that a refusal can return it.
        let admitted = crate::fallible::uninit_box().and_then(|room| {
            self.admit_offload(places).map(|(cookie, place)| (room, cookie, place))
        });
        let (room, cookie, place) = match admitted {
            Ok(admitted) => admitted,
            Err(error) => return Err(OffloadRejected { error, closure }),
        };
        let output = OffloadOutput::new();
        let shared = output.share();
        // SAFETY: the workers that get the box run or drop it. `scope_with` joins the
        // engine's own ones and rayon's scope before it returns, also when unwinding, and
        // `'env` outlives both. The process's shared workers get no closure.
        let run = unsafe { crate::offload::erase(room, move || shared.put(closure())) };
        let taken = match place {
            Place::Local => {
                self.pool.as_mut().is_some_and(|pool| pool.offload_operation(cookie, run))
            }
            #[cfg(feature = "rayon")]
            Place::Rayon => self.cpu.as_mut().is_some_and(|cpu| cpu.offload_operation(cookie, run)),
        };
        if !taken {
            // Its workers are gone. The closure is dropped, which the completion says.
            self.ready.push_back(Event::new(cookie, Err(Error::new(ErrorKind::Other))));
        }
        Ok(OffloadTicket { ticket: Ticket::new(cookie), output })
    }

    /// Counts a closure in one of `places` and gives it a slot. The caller must then
    /// hand it over there.
    fn admit_offload(&mut self, places: OffloadPlaces) -> Result<(CompletionCookie, Place), Error> {
        let busy = Error::new(ErrorKind::Busy);
        let headroom = self.active_streams == 0 || self.has_cq_headroom(1, 0);
        let room = headroom && self.slots.vacant().is_some();
        // It checks the room itself, so that a full engine still says "never" rather than
        // "retry" for a place that is not available.
        let place = crate::offload::claim(self, places, |_| room)?;
        let vacant = self.slots.vacant().ok_or(busy)?;
        let (index, generation) = vacant.key();
        let slot = u24::try_new(index).map_err(|_| busy)?;
        let backend = match place {
            Place::Local => Backend::BlockingPool,
            #[cfg(feature = "rayon")]
            Place::Rayon => Backend::CpuBound,
        };
        let phase = FlightPhase::Running(Held::Offload);
        let (hold, on) = ([None, None], [None; 2]);
        vacant.insert(Flight { backend: Some(backend), phase, hold, on, graph: None });
        Ok((CompletionCookie::for_slot(SyscallOpKind::Offload, slot, generation), place))
    }

    /// Like [`submit`](Self::submit), but the operation may wait in the
    /// primary's submission queue until the next [`flush`](Self::flush),
    /// [`submit`](Self::submit), [`cancel`](Self::cancel), [`reap`](Self::reap)
    /// or [`wait`](Self::wait), so several operations share one kernel
    /// entry. Only io_uring stages; other backends start the operation at
    /// once. Either way it is accepted, and in flight, when this returns.
    ///
    /// The kernel looks the target up only when the entry is handed over,
    /// so the target must outlive this call: a `'static` borrow (standard
    /// streams) or a registered file. A borrowed descriptor does not
    /// compile:
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/unix/engine/queue.md")]
    ///
    /// # Errors
    ///
    /// As for [`submit`](Self::submit).
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn queue(
        &mut self,
        op: SyscallOp<'env, 'static, S>,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'static, S>> {
        self.admit(op, Entry::Staged)
    }

    /// Hands every operation staged by [`queue`](Self::queue) to the kernel.
    ///
    /// # Errors
    ///
    /// If the kernel refuses the entry, or takes only part of the staged
    /// operations ([`ErrorKind::Busy`]). What it did not take stays staged
    /// and is retried with the next kernel entry.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.drivers.primary_mut().flush()
    }

    /// Starts `ops` as one linked chain: each starts only after the one
    /// before it completed in full. A failure, a cancellation or a short
    /// read or write ends the chain (a short [`SyscallOp::Recv`] does not:
    /// without `MSG_WAITALL` the kernel counts it as a success), and every later operation completes with
    /// [`TerminalOutcome::Canceled`]. All are accepted, or none is.
    ///
    /// An expiring [`SyscallOp::Timeout`] also ends the chain: it reports
    /// [`TerminalOutcome::Completed`], but the kernel counts its `-ETIME`
    /// as a failure, so it cannot delay the operations after it.
    ///
    /// Only io_uring links in the kernel (`IOSQE_IO_LINK`); with any other
    /// primary the chain is rejected with [`ErrorKind::Unsupported`].
    /// [`submit_portable_chain`](Self::submit_portable_chain) orders
    /// operations on every backend that can run them.
    ///
    /// The kernel may look a linked operation's target up only when the
    /// operation starts, after its predecessor finished, so targets must be
    /// `'static` borrows or registered files, as for [`queue`](Self::queue).
    /// A [`SendMsgZeroCopy`](SyscallOp::SendMsgZeroCopy) can be the
    /// last operation in the chain. A kernel link cannot delay a
    /// successor until the send's release notification. Nor can it wait for
    /// a [`Connect`](SyscallOp::Connect) to a
    /// `VsockAddress`, which the driver may have to finish itself, so a
    /// chain with one is
    /// [`ErrorKind::Unsupported`]. To bound such a connect, run a separate
    /// [`Timeout`](SyscallOp::Timeout) and cancel the one that loses.
    /// A registered file cannot be unregistered until its link completes:
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/unix/engine/submit_chain.md")]
    ///
    /// # Errors
    ///
    /// Returns every operation back, untouched, if the primary cannot link
    /// them ([`ErrorKind::Unsupported`]), fewer than `N` slots are free
    /// ([`ErrorKind::Busy`]), a registered target is stale
    /// ([`ErrorKind::BadDescriptor`]), or the kernel refuses the entries.
    pub fn submit_chain<const N: usize>(
        &mut self,
        ops: [SyscallOp<'env, 'static, S>; N],
    ) -> Result<[Ticket<'env, Running>; N], RejectedChain<'env, S, N>> {
        // A kernel link cannot wait for a retried signal read or for the
        // engine to apply connect setup after the connect completes.
        if !self.drivers.primary().links()
            || !ops.iter().all(|op| self.drivers.primary().supports(op.kind()))
            || ops.iter().any(|op| op.kind() == SyscallOpKind::SignalWait || has_connect_setup(op))
            // The kernel counts a failed fence as ready, so it would start
            // what follows. Only a deadline may.
            || ops
                .iter()
                .skip_while(|op| op.kind() != SyscallOpKind::FenceWait)
                .skip(1)
                .any(|op| op.kind() != SyscallOpKind::LinkTimeout)
        {
            return Err(RejectedChain { error: Error::new(ErrorKind::Unsupported), ops });
        }
        let Some(deadlines) = deadlines(&ops) else {
            return Err(RejectedChain { error: Error::new(ErrorKind::InvalidInput), ops });
        };
        let requests = match describe_all(
            &ops,
            &self.files,
            &self.reservations,
            self.drivers.primary(),
            self.pcb,
            self.quirks,
        ) {
            Ok(requests) => requests,
            Err(error) => return Err(RejectedChain { error, ops }),
        };
        // A deadline the kernel would never arm is refused, not accepted
        // as a bound that does not hold.
        let mut bounded = deadlines.iter().zip(&requests);
        if bounded.any(|(deadline, request)| {
            *deadline == Deadline::Linked && !self.drivers.primary().bounds(request)
        }) || requests.iter().any(|request| primary_refused(self.quirks, request))
        {
            return Err(RejectedChain { error: Error::new(ErrorKind::Unsupported), ops });
        }
        let Some(cookies) = self.slots.next_keys::<N>().and_then(|keys| chain_cookies(&ops, keys))
        else {
            return Err(RejectedChain { error: Error::new(ErrorKind::Busy), ops });
        };
        let extra = u32::try_from(N).unwrap_or(u32::MAX);
        if self.active_streams > 0 && !self.has_cq_headroom(extra, 0) {
            return Err(RejectedChain { error: Error::new(ErrorKind::Busy), ops });
        }
        let backend = Backend::LinuxIoUring;
        match self.drivers.primary_mut().start_chain(cookies.iter().copied().zip(requests.iter())) {
            Start::Accepted => {}
            Start::Declined => {
                return Err(RejectedChain { error: Error::new(ErrorKind::Unsupported), ops });
            }
            Start::Rejected(error) => return Err(RejectedChain { error, ops }),
        }
        let holds = requests.each_ref().map(|request| [registration(request), None]);
        for ((op, cookie), hold) in ops.into_iter().zip(cookies).zip(holds) {
            let on = count_flights(&mut self.files, &op);
            let phase = FlightPhase::Running(Held::submit(op));
            let Some(vacant) = self.slots.vacant() else {
                // `next_keys` found room and nothing was inserted since.
                // Should it ever fail, the kernel owns the memory: leak it.
                debug_assert!(false, "a reserved chain slot vanished");
                let _leaked = ManuallyDrop::new(phase);
                continue;
            };
            debug_assert_eq!(vacant.key(), (cookie.slot().value(), cookie.generation()));
            vacant.insert(Flight { backend: Some(backend), phase, hold, on, graph: None });
        }
        Ok(cookies.map(Ticket::new))
    }

    /// Runs a linear chain under [`Self::submit_graph`]'s scheduling contract.
    ///
    /// All operations are admitted together. Tickets and returned operands
    /// retain input order. An operation starts after its predecessor
    /// succeeds in full. Failure, cancellation, a short transfer that needs
    /// a full result, or an expiring timeout cancels the remaining chain
    /// without starting it. Readiness and pool backends advance the chain
    /// as completions are collected. An empty chain returns no tickets.
    ///
    /// A chain containing [`SyscallOp::LinkTimeout`] uses
    /// [`Self::submit_chain`] and requires its native deadline support.
    ///
    /// # Errors
    ///
    /// Returns every operation intact if `N` exceeds graph limits, or
    /// admission fails as in [`Self::submit_graph`] or [`Self::submit_chain`].
    pub fn submit_portable_chain<const N: usize>(
        &mut self,
        ops: [SyscallOp<'env, 'static, S>; N],
    ) -> Result<[Ticket<'env, Running>; N], RejectedChain<'env, S, N>> {
        if N > MAX_NODES || N.saturating_sub(1) > MAX_EDGES {
            return Err(RejectedChain { error: Error::new(ErrorKind::Busy), ops });
        }
        if ops.iter().any(|op| op.kind() == SyscallOpKind::LinkTimeout) {
            return self.submit_chain(ops);
        }
        #[allow(
            clippy::result_large_err,
            reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
        )]
        let Ok(graph) = OpGraph::build(|builder| {
            let mut previous = None;
            for op in ops {
                previous = Some(builder.add(op, previous.as_slice())?);
            }
            Ok::<_, Rejected<'_, '_, S>>(())
        }) else {
            chain_shape_lost();
        };
        match self.submit_graph(graph) {
            Ok(tickets) => {
                let Ok(tickets) = tickets.into_array() else { chain_shape_lost() };
                Ok(tickets)
            }
            Err(RejectedGraph { error, graph }) => {
                let mut original = graph.into_ops().into_iter();
                let ops = core::array::from_fn(|_| match original.next() {
                    Some(GraphOp::Syscall(op)) => op,
                    _ => chain_shape_lost(),
                });
                Err(RejectedChain { error, ops })
            }
        }
    }

    /// Runs `graph`: each operation starts once every operation it was
    /// added after has completed in full, on whichever backend takes it,
    /// with any primary. Operations without a predecessor start now.
    ///
    /// An operation that fails, is cancelled, or falls short ends every
    /// operation that waits on it, directly or through others: each
    /// completes with [`TerminalOutcome::Canceled`] without effect,
    /// having never started. Short means a read, write,
    /// splice or tee, or a [`Transfer`](SyscallOp::Transfer) lowered to
    /// one, that moved fewer bytes than asked; a short
    /// [`Recv`](SyscallOp::Recv) or [`Send`](SyscallOp::Send) is a
    /// success. A [`Timeout`](SyscallOp::Timeout) that expires reports
    /// [`TerminalOutcome::Completed`] but ends the operations after it,
    /// as in [`submit_chain`](Self::submit_chain). An operation that
    /// cannot start when its turn comes (a change of granules that the
    /// state its predecessors left refuses, a backend that refuses it)
    /// completes with [`TerminalOutcome::Failed`] without effect, and
    /// ends the operations after it.
    ///
    /// Every operation holds a slot from now until its completion, so
    /// [`in_flight`](Self::in_flight) counts the ones still waiting, and a
    /// registered file one of them names cannot be unregistered until it
    /// starts. The tickets come in node order; cancelling one that waits
    /// ends it at once with the operations after it, and cancelling one
    /// that runs ends those at once, and itself when its backend reports.
    /// Where io_uring links them in the kernel, a waiting one ends only after
    /// the one before it, and can still complete if it ends promptly then.
    ///
    /// An empty graph is accepted and yields no ticket.
    ///
    /// # Errors
    ///
    /// Returns the graph back, untouched, if no active backend takes one
    /// of its operations ([`ErrorKind::Unsupported`]), one names a stale
    /// registration ([`ErrorKind::BadDescriptor`]), fewer slots are free
    /// than it has operations, [`Config::graphs`] graphs run already or a
    /// repeater holds a stream it takes an item from
    /// ([`ErrorKind::Busy`]), or an operation without a predecessor is
    /// refused before any backend sees it, for the reasons
    /// [`submit`](Self::submit) gives (a change of granules the
    /// reservation's state refuses, a buffer too large). A change of
    /// granules with a predecessor is checked when it starts, and a
    /// backend's refusal at start is the operation's failure, as above.
    #[expect(
        clippy::result_large_err,
        reason = "the graph comes back whole, as a rejected operation does, without allocating"
    )]
    pub fn submit_graph(
        &mut self,
        graph: OpGraph<'env, S>,
    ) -> Result<heapless::Vec<Ticket<'env, Running>, MAX_NODES>, RejectedGraph<'env, S>> {
        if graph.is_empty() {
            return Ok(heapless::Vec::new());
        }
        let (pipe_nodes, splice_peers) = self.graph_splice_masks(&graph);
        let vectored_cont = graph_vectored_mask(&graph, scatter_page());
        let ktls = self.graph_ktls_masks(&graph);
        let planned = graph.shape().plan_for_engine(
            self.plan_caps(),
            pipe_nodes,
            splice_peers,
            vectored_cont,
            ktls,
        );
        let descriptor = match graph_descriptor_plan(&graph, &planned) {
            Ok(descriptor) => descriptor,
            Err(error) => return Err(RejectedGraph { error, graph }),
        };
        let preds = planned.preds();
        let sources = planned_sources(&planned);
        let buffers_needed =
            match self.check_planned_graph(&graph, &planned, &preds, &sources, None) {
                Ok(needed) => needed,
                Err(error) => return Err(RejectedGraph { error, graph }),
            };
        let free = self.slots.available();
        let extra = u32::try_from(graph.len()).unwrap_or(u32::MAX);
        if free < graph.len()
            || self.handoff_pool.available() < buffers_needed
            || (self.active_streams > 0 && !self.has_cq_headroom(extra, 0))
        {
            return Err(RejectedGraph { error: Error::new(ErrorKind::Busy), graph });
        }
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.plans_splice();
        let Some(record) = self.graphs.vacant() else {
            return Err(RejectedGraph { error: Error::new(ErrorKind::Busy), graph });
        };
        let key = record.key();
        let planned_len = planned.len();
        let (mut planned_ops, orig_kinds) = build_planned_ops(graph, &planned, &sources);
        let buffers = lease_graph_buffers(
            &self.files,
            &mut self.handoff_pool,
            &planned_ops,
            planned_len,
            has_copy,
            has_splice,
        );
        let (tickets, cookies) = insert_graph_slots(
            &mut self.slots,
            &mut self.files,
            (key, None),
            &planned,
            &orig_kinds,
            &mut planned_ops,
        );
        let (progress, step) = Progress::begin(&preds);
        record.insert(GraphRecord {
            preds,
            cookies,
            expected: [Expect::Success; MAX_NODES],
            buffers,
            descriptor,
            progress,
            repeat: None,
        });
        self.advance(key, step);
        Ok(tickets)
    }

    /// Runs `graph` for each item of its stream, at most
    /// [`in_flight`](RepeatGraph::in_flight) items at a time.
    ///
    /// Admission holds everything the run needs, so the repeater is never
    /// [`ErrorKind::Busy`] mid-stream, and claims the stream: no other
    /// graph node may wait on it, and
    /// [`next_stream_event`](Self::next_stream_event) skips its events,
    /// which wait in order for the repeater. Each item runs as a fresh
    /// instance of the template. Item k's sinks to a descriptor start only
    /// after every sink of item k − 1 to it ended, and are never linked in
    /// the kernel, which would bypass that order.
    ///
    /// Events come from [`next_repeat_event`](Self::next_repeat_event) or
    /// [`wait_repeat_event`](Self::wait_repeat_event): a
    /// [`RepeatEvent::Item`] per item as it ends, then one
    /// [`RepeatEvent::Ended`]. A lane frees for the next item only when its
    /// item event is taken. A failed item stops the repeater and cancels
    /// the items in flight; the stream stays armed, cancelling it is its
    /// ticket's authority. The stream's end lets the items in flight drain.
    /// A repeater's operations do not count for [`wait`](Self::wait), which
    /// reports [`Wakeup::Idle`] while only repeaters run.
    ///
    /// # Errors
    ///
    /// Refusals come in phases, nothing changes on any of them, and the
    /// repeater comes back whole in [`RejectedRepeat`]:
    ///
    /// 1. [`ErrorKind::InvalidInput`] for more lanes than
    ///    [`Config::stream_buffers`]: each item in flight holds one.
    /// 2. The template's own, as [`submit_graph`](Self::submit_graph)
    ///    checks a graph: [`ErrorKind::Unsupported`], or
    ///    [`ErrorKind::BadDescriptor`] for a stale stream or descriptor,
    ///    [`ErrorKind::InvalidInput`] for a stream being cancelled,
    ///    [`ErrorKind::Busy`] if a repeater claims the stream already. The
    ///    stream item is the template's first node, so a claim is found
    ///    before a stale sink.
    /// 3. [`ErrorKind::Busy`] if a graph node waits on the stream.
    /// 4. [`ErrorKind::Busy`] if fewer slots, graph records,
    ///    completion-queue entries or repeater records
    ///    ([`Config::repeaters`]) are free than it holds.
    #[expect(
        clippy::result_large_err,
        reason = "the repeater comes back whole, as a rejected graph does, without allocating"
    )]
    pub fn submit_repeat(
        &mut self,
        graph: RepeatGraph<'env, S>,
    ) -> Result<RepeatTicket<'env>, RejectedRepeat<'env, S>> {
        let key = self.admit_repeat(graph)?;
        if let Some(record) = self.repeater_mut(key) {
            record.started = true;
        }
        self.run_repeaters();
        Ok(RepeatTicket::new(RepeatId::new(key.0, key.1)))
    }

    /// Cancels the repeater `ticket` names: it stops claiming items and
    /// its items in flight are cancelled; the stream stays armed. Its
    /// [`RepeatEvent::Ended`] still follows, after every item event.
    pub fn cancel_repeat(&mut self, ticket: RepeatTicket<'env>) {
        let id = ticket.into_id();
        if let Some(record) = self.repeater_mut(RepeaterKey(id.index(), id.generation())) {
            let step = record.lanes.cancel();
            record.owe(step);
        }
        self.run_repeaters();
    }

    /// Returns the next event of any running repeater without blocking,
    /// or `None` if none is ready.
    pub fn next_repeat_event(&mut self) -> Option<RepeatEvent> {
        if self.repeaters.as_ref().is_none_or(Slots::is_empty) {
            return None;
        }
        loop {
            self.run_repeaters();
            if let Some(event) = self.take_repeat_event() {
                self.run_repeaters();
                return Some(event);
            }
            self.collect();
            self.progress_stream_graphs();
            if !self.finish_repeat_events() {
                self.run_repeaters();
                let event = self.take_repeat_event();
                self.run_repeaters();
                return event;
            }
        }
    }

    /// Blocks until a repeater event is ready, returning `Ok(None)` when
    /// no repeater runs.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn wait_repeat_event(&mut self) -> Result<Option<RepeatEvent>, Error> {
        loop {
            if let Some(event) = self.next_repeat_event() {
                return Ok(Some(event));
            }
            let running = self
                .repeaters
                .as_ref()
                .is_some_and(|table| table.iter().any(|(_, _, record)| record.started));
            if !running {
                return Ok(None);
            }
            if !self.wait_any()? {
                return Ok(None);
            }
        }
    }

    fn repeater_mut(&mut self, key: RepeaterKey) -> Option<&mut RepeatRecord<'env, S>> {
        self.repeaters.as_mut()?.get_mut(key.0, key.1)
    }

    /// Slots the instances of live repeaters occupy.
    fn repeat_slots(&self) -> usize {
        self.repeaters.as_ref().map_or(0, |table| {
            table.iter().fold(0, |sum, (_, _, record)| sum.saturating_add(record.live_slots()))
        })
    }

    /// Carries out what the repeaters' lanes asked for, until nothing is
    /// owed.
    fn run_repeaters(&mut self) {
        loop {
            let Some(key) = self.owing_repeater() else {
                return;
            };
            let Some(record) = self.repeater_mut(key) else {
                return;
            };
            let step = core::mem::take(&mut record.owed);
            // A sink can fail before the next waiter has been armed. If
            // both actions are owed, the waiter must exist to be canceled.
            if let Some(lane) = step.arm {
                self.arm_lane(key, lane);
            }
            for lane in steps::nodes(step.cancel) {
                self.cancel_lane(key, lane);
            }
            for lane in steps::nodes(step.release) {
                self.release_lane(key, lane);
            }
            if let Some(end) = step.end
                && let Some(record) = self.repeater_mut(key)
            {
                record.end = Some(end);
            }
        }
    }

    /// A started repeater with something owed.
    fn owing_repeater(&self) -> Option<RepeaterKey> {
        let owing = |record: &RepeatRecord<'env, S>| {
            record.started && record.owed != repeat::Lanes::default()
        };
        self.repeaters.as_ref()?.iter().find_map(|(index, generation, record)| {
            owing(record).then_some(RepeaterKey(index, generation))
        })
    }

    /// Takes the next ready item event, or a terminal event once every
    /// instance is gone, retiring the repeater.
    fn take_repeat_event(&mut self) -> Option<RepeatEvent> {
        let table = self.repeaters.as_mut()?;
        let key = table.iter().find_map(|(index, generation, record)| {
            let gone = !record.instances.iter().any(|state| matches!(state, LaneState::Live(_)));
            (record.started && (!record.reports.is_empty() || (record.end.is_some() && gone)))
                .then_some(RepeaterKey(index, generation))
        })?;
        let record = table.get_mut(key.0, key.1)?;
        let repeat = RepeatId::new(key.0, key.1);
        if let Some(lane) = record.reports.pop_front() {
            let lane = usize::from(lane);
            let state = record.instances.get_mut(lane)?;
            let LaneState::Reported(outcome) = *state else {
                return None;
            };
            *state = LaneState::Free;
            let (seq, step) = record.lanes.take_event(lane)?;
            record.owe(step);
            return Some(RepeatEvent::Item { repeat, seq, outcome });
        }
        let (end, error) = (record.end?, record.stream_error);
        self.retire_repeat(key);
        Some(RepeatEvent::Ended { repeat, end, error })
    }

    /// Finishes the ready events of repeaters' instances, leaving every
    /// other event in order. Returns whether there was one.
    fn finish_repeat_events(&mut self) -> bool {
        let mut any = false;
        let mut at = 0;
        while let Some(event) = self.ready.get(at) {
            let mine = self
                .slots
                .get(event.cookie.slot().value(), event.cookie.generation())
                .and_then(|flight| flight.graph)
                .is_some_and(|member| member.repeat.is_some());
            if !mine {
                at = at.saturating_add(1);
                continue;
            }
            let Some(event) = self.ready.remove(at) else {
                break;
            };
            any = true;
            let completion = self.finish(event);
            debug_assert!(completion.is_none(), "an instance's completion was reported");
        }
        any
    }

    /// Plans one instance of a template, as `submit_graph` plans a graph,
    /// and checks it; `claimant` is the repeater it runs for, exempt from
    /// its own claim on the stream. The instance's nodes must be the
    /// template's, one for one, for the order gate to name them.
    fn plan_instance(
        &self,
        graph: &OpGraph<'env, S>,
        claimant: Option<RepeaterKey>,
    ) -> Result<(PlannedGraph, heapless::Vec<u64, MAX_NODES>, PlanSources), Error> {
        let (pipe_nodes, splice_peers) = self.graph_splice_masks(graph);
        let vectored = graph_vectored_mask(graph, scatter_page());
        let planned = graph.shape().plan_for_engine(
            self.plan_caps(),
            pipe_nodes,
            splice_peers,
            vectored,
            KtlsMask::NONE,
        );
        let preds = planned.preds();
        let sources = planned_sources(&planned);
        let buffers = self.check_planned_graph(graph, &planned, &preds, &sources, claimant)?;
        // The item holds a receive buffer and the sinks send from it, so a
        // template leases no handoff buffer, which could not be reserved.
        (buffers == 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let one_for_one = planned.len() == graph.len()
            && sources.iter().take(planned.len()).enumerate().all(|(node, source)| {
                matches!(source, PlanSource::Direct(orig) if usize::from(*orig) == node)
            });
        one_for_one.ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok((planned, preds, sources))
    }

    /// Admits a repeated stream subgraph: phases 1 to 4 of
    /// [`submit_repeat`](Self::submit_repeat), then holds what it needs and
    /// claims its stream. Its first lane is armed only once it is started.
    #[expect(
        clippy::result_large_err,
        reason = "the graph comes back whole, as a rejected graph does, without allocating"
    )]
    fn admit_repeat(
        &mut self,
        graph: RepeatGraph<'env, S>,
    ) -> Result<RepeaterKey, RejectedRepeat<'env, S>> {
        let refuse = |error: Error, graph| Err(RejectedRepeat { error, graph });
        let need = match self.check_repeat(&graph) {
            Ok(need) => need,
            Err(error) => return refuse(error, graph),
        };
        let begun = Repeat::begin(graph.in_flight().get(), graph.target_mask());
        let stream = graph.stream();
        let (Some((lanes, owed)), Some(repeaters)) = (begun, self.repeaters.as_mut()) else {
            return refuse(Error::new(ErrorKind::InvalidInput), graph);
        };
        let Some(vacant) = repeaters.vacant() else {
            return refuse(Error::new(ErrorKind::Busy), graph);
        };
        let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
            self.slots.get_mut(stream.slot(), stream.generation())
        else {
            return refuse(Error::new(ErrorKind::BadDescriptor), graph);
        };
        let (index, generation) = vacant.key();
        let key = RepeaterKey(index, generation);
        state.claim = Some(key);
        // `check_repeat` found this much available, and nothing ran since.
        let held = self.slots.reserve(need.slots) && self.graphs.reserve(need.graphs);
        debug_assert!(held, "admission found room it could not reserve");
        vacant.insert(RepeatRecord {
            graph,
            lanes,
            owed,
            started: false,
            held_slots: need.slots,
            held_graphs: need.graphs,
            instances: [LaneState::Free; MAX_REPEAT_IN_FLIGHT],
            reports: heapless::Deque::new(),
            end: None,
            stream_error: None,
        });
        Ok(key)
    }

    /// Phases 1 to 4 of [`submit_repeat`](Self::submit_repeat), without
    /// changing anything; what the repeater would hold.
    fn check_repeat(&self, graph: &RepeatGraph<'env, S>) -> Result<Need, Error> {
        let template = graph.instance();
        let need = repeat::need(graph.in_flight().get(), template.len(), self.stream_buffers)
            .map_err(Error::new)?;
        self.plan_instance(&template, None)?;
        let stream = graph.stream();
        let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
            self.slots.get(stream.slot(), stream.generation())
        else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        (state.claim.is_none() && state.waiter.is_none()).ok_or(Error::new(ErrorKind::Busy))?;
        let entries = u32::try_from(need.slots).unwrap_or(u32::MAX);
        let room = self.slots.available() >= need.slots
            && self.graphs.available() >= need.graphs
            && self.has_cq_headroom(entries, 0)
            && self.repeaters.as_ref().is_some_and(|repeaters| repeaters.available() > 0);
        room.ok_or(Error::new(ErrorKind::Busy))?;
        Ok(need)
    }

    /// Starts a fresh instance of `key`'s template in `lane`, out of what
    /// admission reserved. If the template no longer passes its checks (a
    /// sink was unregistered), the lane's waiter fails, which stops the
    /// repeater.
    fn arm_lane(&mut self, key: RepeaterKey, lane: usize) {
        let Some(record) = self.repeaters.as_ref().and_then(|table| table.get(key.0, key.1)) else {
            return;
        };
        let graph = record.graph.instance();
        let len = graph.len();
        let held = record.held_slots.checked_sub(len).zip(record.held_graphs.checked_sub(1));
        let free = matches!(record.instances.get(lane), Some(LaneState::Free));
        let planned = self.plan_instance(&graph, Some(key));
        let (Ok(at), Some((slots_left, graphs_left)), Ok((planned, preds, sources)), true) =
            (u8::try_from(lane), held, planned, free)
        else {
            debug_assert!(held.is_some() && free, "a lane armed without its share");
            if let Some(record) = self.repeater_mut(key) {
                let step = record.lanes.waiter_ended(lane, StreamEnd::Failed);
                record.owe(step);
            }
            return;
        };
        self.slots.release(len);
        self.graphs.release(1);
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.plans_splice();
        let Some(vacant) = self.graphs.vacant() else {
            // Released just now, so a record is free.
            return;
        };
        let graph_key = vacant.key();
        let repeat = Some(RepeatLane { key, lane: at });
        let (mut planned_ops, orig_kinds) = build_planned_ops(graph, &planned, &sources);
        let buffers = lease_graph_buffers(
            &self.files,
            &mut self.handoff_pool,
            &planned_ops,
            planned.len(),
            has_copy,
            has_splice,
        );
        let (tickets, cookies) = insert_graph_slots(
            &mut self.slots,
            &mut self.files,
            (graph_key, repeat),
            &planned,
            &orig_kinds,
            &mut planned_ops,
        );
        // An instance's nodes report through its repeater.
        drop(tickets);
        let (progress, step) = Progress::begin(&preds);
        vacant.insert(GraphRecord {
            preds,
            cookies,
            expected: [Expect::Success; MAX_NODES],
            buffers,
            descriptor: None,
            progress,
            repeat,
        });
        if let Some(record) = self.repeater_mut(key) {
            record.held_slots = slots_left;
            record.held_graphs = graphs_left;
            if let Some(state) = record.instances.get_mut(lane) {
                *state = LaneState::Live(Instance {
                    graph: graph_key,
                    slots: len,
                    done: false,
                    received: false,
                    failed: false,
                    held: 0,
                    item_len: 0,
                    moved: 0,
                    worst: None,
                });
            }
        }
        self.advance(graph_key, step);
    }

    /// Cancels the instance in `lane`: its held-back sinks end now, every
    /// other node gets a cancel request.
    fn cancel_lane(&mut self, key: RepeaterKey, lane: usize) {
        let Some(instance) = self.repeater_mut(key).and_then(|record| record.instance_mut(lane))
        else {
            return;
        };
        let graph_key = instance.graph;
        let held = core::mem::take(&mut instance.held);
        for node in steps::nodes(held) {
            self.end_held(graph_key, node);
        }
        let cookies = self
            .graphs
            .get(graph_key.0, graph_key.1)
            .map_or_default(|record| record.cookies.clone());
        for (node, &cookie) in cookies.iter().enumerate() {
            if held & steps::bit(node) == 0 {
                self.request_cancel(cookie);
            }
        }
    }

    /// Ends a sink the order gate held back: it started in `Progress` but
    /// no backend has it, so no event would come; it ends cancelled
    /// without effect.
    fn end_held(&mut self, graph_key: (u32, u16), node: usize) {
        let Some(cookie) = self.node_cookie(graph_key, node) else {
            return;
        };
        self.ready.push_back(Event::canceled(cookie));
        let Some(record) = self.graphs.get_mut(graph_key.0, graph_key.1) else {
            return;
        };
        let step = record.progress.finish(&record.preds, node, Ending::Failed);
        self.advance(graph_key, step);
    }

    /// Offers the sinks the order gate held back in `lane` again.
    fn release_lane(&mut self, key: RepeaterKey, lane: usize) {
        let Some(instance) = self.repeater_mut(key).and_then(|record| record.instance_mut(lane))
        else {
            return;
        };
        let graph_key = instance.graph;
        let held = core::mem::take(&mut instance.held);
        for node in steps::nodes(held) {
            let step = self.start_member(graph_key, node);
            self.advance(graph_key, step);
        }
    }

    /// The order gate for sink `node` of an instance in `at`: whether it
    /// may start now; if not, it is held back until its lane is released.
    fn gate_open(&mut self, at: RepeatLane, node: usize) -> bool {
        let Some(record) = self.repeater_mut(at.key) else {
            return true;
        };
        let lane = usize::from(at.lane);
        let Some(target) = record.graph.sink_target(node) else {
            return true;
        };
        if record.lanes.request_send(lane, target) {
            return true;
        }
        if let Some(instance) = record.instance_mut(lane) {
            instance.held |= steps::bit(node);
        }
        false
    }

    /// An instance's node ended and its slot was removed: tells the lanes
    /// what its stream node received, folds the outcome into the item and
    /// gives the slot back to the reserve.
    fn repeat_node_ended(
        &mut self,
        at: RepeatLane,
        member: Member,
        started: bool,
        outcome: TerminalOutcome,
    ) {
        let succeeded = started
            && self
                .graphs
                .get(member.graph.0, member.graph.1)
                .and_then(|record| record.expected.get(member.node))
                .is_some_and(|expect| expect.ending(outcome) == Ending::Succeeded);
        let Some(record) =
            self.repeaters.as_mut().and_then(|table| table.get_mut(at.key.0, at.key.1))
        else {
            return;
        };
        let lane = usize::from(at.lane);
        if member.node == 0 {
            if succeeded && let Some(instance) = record.instance_mut(lane) {
                instance.received = true;
            }
            let step = match outcome {
                _ if succeeded => record.lanes.received(lane),
                TerminalOutcome::Failed { error, .. } => {
                    record.stream_error = record.stream_error.or(Some(error));
                    record.lanes.waiter_ended(lane, StreamEnd::Failed)
                }
                TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_) => {
                    record.lanes.waiter_ended(lane, StreamEnd::Closed)
                }
            };
            record.owe(step);
        }
        if let Some(instance) = record.instance_mut(lane) {
            instance.fold(member.node, outcome, succeeded);
            instance.slots = instance.slots.saturating_sub(1);
        }
        let back = self.slots.reserve(1);
        debug_assert!(back, "a freed instance slot could not go back to the reserve");
        record.held_slots = record.held_slots.saturating_add(usize::from(back));
    }

    /// An instance's graph progressed: every target whose sinks all ended
    /// is done for younger items; a graph that ended gives its record back.
    fn repeat_graph_progressed(&mut self, at: RepeatLane, ended: u64, done: bool) {
        let Some(record) =
            self.repeaters.as_mut().and_then(|table| table.get_mut(at.key.0, at.key.1))
        else {
            return;
        };
        let lane = usize::from(at.lane);
        for target in 0..record.graph.target_count() {
            if record.graph.sinks_to(target) & !ended == 0 {
                let step = record.lanes.target_done(lane, target);
                record.owe(step);
            }
        }
        if !done {
            return;
        }
        if let Some(instance) = record.instance_mut(lane) {
            instance.done = true;
        }
        let back = self.graphs.reserve(1);
        debug_assert!(back, "a freed instance record could not go back to the reserve");
        record.held_graphs = record.held_graphs.saturating_add(usize::from(back));
    }

    /// Reports the item of `at`'s instance once every node ended and every
    /// slot was given back; an instance that received no item just frees.
    fn settle_instance(&mut self, at: RepeatLane) {
        let Some(record) = self.repeater_mut(at.key) else {
            return;
        };
        let lane = usize::from(at.lane);
        let Some(&mut instance) = record.instance_mut(lane) else {
            return;
        };
        if !instance.done || instance.slots > 0 {
            return;
        }
        let Some(state) = record.instances.get_mut(lane) else {
            return;
        };
        if !instance.received {
            *state = LaneState::Free;
            return;
        }
        *state = LaneState::Reported(instance.outcome());
        // At most one report per lane is queued.
        record.reports.push_back(at.lane).ok();
        let ending = if instance.failed { Ending::Failed } else { Ending::Succeeded };
        let step = record.lanes.item_ended(lane, ending);
        record.owe(step);
    }

    /// Ends the repeater `key` names: gives back what it holds reserved
    /// and lifts its claim on the stream. Returns whether it was live.
    fn retire_repeat(&mut self, key: RepeaterKey) -> bool {
        let Some(record) = self.repeaters.as_mut().and_then(|table| table.remove(key.0, key.1))
        else {
            return false;
        };
        self.slots.release(record.held_slots);
        self.graphs.release(record.held_graphs);
        let stream = record.graph.stream();
        if let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
            self.slots.get_mut(stream.slot(), stream.generation())
            && state.claim == Some(key)
        {
            state.claim = None;
        }
        true
    }

    /// Stops every repeater and retires it, at teardown: its instances are
    /// cancelled through its lanes (held-back sinks included), and the
    /// claimed streams' events are then drained like any other.
    fn retire_repeaters(&mut self) {
        let mut keys = core::mem::take(&mut self.repeater_scratch);
        keys.clear();
        if let Some(table) = &self.repeaters {
            // At most one key per repeater: within the reserved capacity.
            keys.extend(table.iter().map(|(index, generation, _)| RepeaterKey(index, generation)));
        }
        for &key in &keys {
            if let Some(record) = self.repeater_mut(key) {
                let step = record.lanes.cancel();
                record.owe(step);
                record.started = true;
            }
        }
        self.run_repeaters();
        for &key in &keys {
            self.retire_repeat(key);
        }
        self.repeater_scratch = keys;
    }

    fn graph_splice_masks(&self, graph: &OpGraph<'env, S>) -> (u64, u64) {
        let mut pipes = 0_u64;
        let mut peers = 0_u64;
        for (node, op) in graph.ops().iter().enumerate() {
            let bit = steps::bit(node);
            let (is_pipe, is_peer) = node_splice_flags(&self.files, op);
            if is_pipe {
                pipes |= bit;
            }
            if is_peer {
                peers |= bit;
            }
        }
        (pipes, peers)
    }

    fn graph_ktls_masks(&self, graph: &OpGraph<'env, S>) -> KtlsMask {
        let can_tx = cfg!(any(target_os = "linux", target_os = "freebsd"))
            && self.drivers.primary().supports(SyscallOpKind::SendMsg);
        let can_rx = cfg!(any(target_os = "linux", target_os = "freebsd"))
            && self.drivers.primary().supports(SyscallOpKind::RecvMsg);
        if !can_tx && !can_rx {
            return KtlsMask::NONE;
        }
        let mut tx = 0_u64;
        let mut rx = 0_u64;
        for (node, op) in graph.ops().iter().enumerate() {
            let bit = steps::bit(node);
            if let GraphOp::SendSequential { stream, .. } = op
                && can_tx
                && self
                    .files
                    .get(stream.id().index, stream.id().generation)
                    .is_some_and(|r| r.tls.has_tx())
            {
                tx |= bit;
            } else if let GraphOp::RecvSequential { stream, .. } = op
                && can_rx
                && self
                    .files
                    .get(stream.id().index, stream.id().generation)
                    .is_some_and(|r| r.tls.has_rx())
            {
                rx |= bit;
            }
        }
        KtlsMask { tx, rx }
    }

    /// Whether every operation of `planned` could be accepted: a backend runs
    /// its kind, what it names is registered, and any unfused handoff buffer
    /// length fits [`Config::handoff_buffer_size`]. Returns how many
    /// preallocated handoff/bounce buffers the planned graph needs.
    fn check_planned_graph(
        &self,
        graph: &OpGraph<'env, S>,
        planned: &PlannedGraph,
        preds: &[u64],
        sources: &PlanSources,
        claimant: Option<RepeaterKey>,
    ) -> Result<usize, Error> {
        let mut buffers_needed = 0_usize;
        for ((p_node, &pred), source) in
            planned.nodes().iter().zip(preds).zip(sources.iter().take(planned.len()))
        {
            match source {
                PlanSource::Direct(orig) => {
                    let op = graph
                        .ops()
                        .get(usize::from(*orig))
                        .ok_or(Error::new(ErrorKind::InvalidInput))?;
                    self.check_unfused_node(graph, op, pred, &mut buffers_needed, claimant)?;
                }
                PlanSource::Fused(Some(prod), Some(cons)) => {
                    let prod_op = graph
                        .ops()
                        .get(usize::from(*prod))
                        .ok_or(Error::new(ErrorKind::InvalidInput))?;
                    let cons_op = graph
                        .ops()
                        .get(usize::from(*cons))
                        .ok_or(Error::new(ErrorKind::InvalidInput))?;
                    self.check_fused_node(graph, p_node.op, prod_op, cons_op)?;
                }
                PlanSource::Vectored(members) => {
                    self.check_vectored_node(graph, p_node.op, members, pred, &mut buffers_needed)?;
                }
                PlanSource::Unset | PlanSource::Fused(..) => {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
            }
        }
        Ok(buffers_needed)
    }

    fn check_vectored_node(
        &self,
        graph: &OpGraph<'env, S>,
        planned_op: NodeOp,
        members: &[Option<u16>],
        pred: u64,
        buffers_needed: &mut usize,
    ) -> Result<(), Error> {
        let kind = match planned_op {
            NodeOp::Readv => SyscallOpKind::Readv,
            NodeOp::Writev => SyscallOpKind::Writev,
            NodeOp::ReadvDirect => SyscallOpKind::ReadvDirect,
            NodeOp::WritevDirect => SyscallOpKind::WritevDirect,
            NodeOp::SeekableSource
            | NodeOp::SequentialSource { .. }
            | NodeOp::BufferSource { .. }
            | NodeOp::ReadSeekable { .. }
            | NodeOp::WriteSeekable { .. }
            | NodeOp::SendSequential { .. }
            | NodeOp::RecvSequential { .. }
            | NodeOp::AeadEncrypt { .. }
            | NodeOp::AeadDecrypt { .. }
            | NodeOp::CpuTransform { .. }
            | NodeOp::Splice
            | NodeOp::CopyFileRange
            | NodeOp::FusedCpuTransform { .. }
            | NodeOp::Barrier
            | NodeOp::Syscall(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        };
        self.ensure_routable(kind)?;
        for member in members {
            let orig = (*member).ok_or(Error::new(ErrorKind::InvalidInput))?;
            let GraphOp::Syscall(sys_op) =
                graph.ops().get(usize::from(orig)).ok_or(Error::new(ErrorKind::InvalidInput))?
            else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            self.check_syscall_node(sys_op, pred, buffers_needed)?;
        }
        Ok(())
    }

    /// Refuses a pipe transfer that only the blocking pool could run, unless it may wait.
    #[cfg(not(windows))]
    fn takes_pipe(&self, kind: SyscallOpKind) -> Result<(), Error> {
        let waits = !self
            .active
            .difference(BackendMask::INLINE.union(BackendMask::BLOCKING_POOL))
            .is_empty()
            || self.quirks.contains(Quirks::POOL_MAY_WAIT);
        (waits && self.supports(kind)).ok_or(Error::new(ErrorKind::Unsupported))
    }

    #[expect(clippy::too_many_lines, reason = "one arm per graph node kind: exhaustive validation")]
    fn check_unfused_node(
        &self,
        graph: &OpGraph<'env, S>,
        op: &GraphOp<'env, S>,
        pred: u64,
        buffers_needed: &mut usize,
        claimant: Option<RepeaterKey>,
    ) -> Result<(), Error> {
        match op {
            GraphOp::StreamItem { stream } => {
                let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
                    self.slots.get(stream.slot(), stream.generation())
                else {
                    return Err(Error::new(ErrorKind::BadDescriptor));
                };
                if !matches!(state.kind, StreamKind::Recv | StreamKind::Read) || state.canceling {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                // A repeater holds the stream's items, for its own instances.
                (state.claim.is_none() || state.claim == claimant)
                    .ok_or(Error::new(ErrorKind::Busy))?;
            }
            GraphOp::Syscall(sys_op) => {
                self.check_syscall_node(sys_op, pred, buffers_needed)?;
            }
            GraphOp::ReadOpened { buf, .. } => {
                self.supports(SyscallOpKind::Read).ok_or(Error::new(ErrorKind::Unsupported))?;
                raw(buf, Flow::In)?;
            }
            GraphOp::WriteOpened { buf, .. } => {
                self.supports(SyscallOpKind::Write).ok_or(Error::new(ErrorKind::Unsupported))?;
                raw(buf, Flow::Out)?;
            }
            // A descriptor that the graph produced is not registered with the completion port.
            #[cfg(windows)]
            GraphOp::RecvAccepted { .. }
            | GraphOp::SendAccepted { .. }
            | GraphOp::ConnectCreated { .. }
            | GraphOp::ReadPiped { .. }
            | GraphOp::WritePiped { .. } => {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            #[cfg(not(windows))]
            GraphOp::ConnectCreated { .. } => {
                self.supports(SyscallOpKind::Connect).ok_or(Error::new(ErrorKind::Unsupported))?;
            }
            #[cfg(not(windows))]
            GraphOp::ReadPiped { buf } => {
                self.takes_pipe(SyscallOpKind::Read)?;
                raw(buf, Flow::In)?;
            }
            #[cfg(not(windows))]
            GraphOp::WritePiped { buf } => {
                self.takes_pipe(SyscallOpKind::Write)?;
                raw(buf, Flow::Out)?;
            }
            #[cfg(not(windows))]
            GraphOp::RecvAccepted { buf } => {
                self.supports(SyscallOpKind::Recv).ok_or(Error::new(ErrorKind::Unsupported))?;
                raw(buf, Flow::In)?;
            }
            #[cfg(not(windows))]
            GraphOp::SendAccepted { buf } => {
                self.supports(SyscallOpKind::Send).ok_or(Error::new(ErrorKind::Unsupported))?;
                raw(buf, Flow::Out)?;
            }
            GraphOp::ReadSeekable { file, offset, len } => {
                self.check_handoff_read(file.id(), *offset, *len, true)?;
                *buffers_needed = buffers_needed.saturating_add(1);
            }
            GraphOp::RecvSequential { stream, len } => {
                self.check_handoff_read(stream.id(), 0, *len, false)?;
                *buffers_needed = buffers_needed.saturating_add(1);
            }
            GraphOp::WriteSeekable { file, offset, source } => {
                let len = handoff_producer_len(graph, *source, self.stream_buffer_size);
                self.check_handoff_write(file.id(), Some(*offset), true, len)?;
            }
            GraphOp::SendSequential { stream, source } => {
                let len = handoff_producer_len(graph, *source, self.stream_buffer_size);
                self.check_handoff_write(stream.id(), None, false, len)?;
            }
            #[cfg(feature = "crypto")]
            GraphOp::TlsEncrypt { input, .. } => {
                self.ensure_routable(SyscallOpKind::AeadEncrypt)?;
                let pt_len = match input {
                    TlsEncryptInput::Buf(buf) => {
                        let loads = matches!(buf.cpu_view(), CpuView::Read | CpuView::ReadWrite);
                        loads.ok_or(Error::new(ErrorKind::InvalidInput))?;
                        let (_, _, used) = buf.raw_parts();
                        (used <= TLS_MAX_PLAINTEXT_LEN)
                            .ok_or(Error::new(ErrorKind::InvalidInput))?;
                        u32::try_from(used).map_err(|_| Error::new(ErrorKind::InvalidInput))?
                    }
                    TlsEncryptInput::Handoff(source) => {
                        let len = handoff_producer_len(graph, *source, self.stream_buffer_size);
                        (usize_from(len) <= TLS_MAX_PLAINTEXT_LEN)
                            .ok_or(Error::new(ErrorKind::InvalidInput))?;
                        len
                    }
                };
                let overhead = u32::try_from(TLS_RECORD_OVERHEAD)
                    .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
                let wire_len = pt_len
                    .checked_add(overhead)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
                if self.handoff_pool.total() > 0 && wire_len > self.handoff_pool.buffer_size() {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                *buffers_needed = buffers_needed.saturating_add(1);
            }
            #[cfg(feature = "crypto")]
            GraphOp::TlsDecrypt { out, .. } => {
                self.ensure_routable(SyscallOpKind::AeadDecrypt)?;
                let stores = matches!(out.cpu_view(), CpuView::ReadWrite);
                stores.ok_or(Error::new(ErrorKind::InvalidInput))?;
                raw(out, Flow::In)?;
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            GraphOp::Transform { op, .. } => {
                self.ensure_routable(op.kind())?;
                validate_handoff_transform(op)?;
                if op.outputs_buffer() {
                    let has_pool = self.handoff_pool.total() > 0;
                    has_pool.ok_or(Error::new(ErrorKind::InvalidInput))?;
                    *buffers_needed = buffers_needed.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    fn check_fused_node(
        &self,
        graph: &OpGraph<'env, S>,
        planned_op: NodeOp,
        prod: &GraphOp<'env, S>,
        cons: &GraphOp<'env, S>,
    ) -> Result<(), Error> {
        if planned_op == NodeOp::CopyFileRange {
            let (
                GraphOp::ReadSeekable { file: from, offset: from_off, .. },
                GraphOp::WriteSeekable { file: to, offset: to_off, .. },
            ) = (prod, cons)
            else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            self.ensure_routable(SyscallOpKind::CopyFileRange)?;
            file_offset(*from_off)?;
            file_offset(*to_off)?;
            resolve(&self.files, (*from).into())?;
            resolve(&self.files, (*to).into())?;
            return Ok(());
        }
        if planned_op == NodeOp::Splice {
            self.ensure_routable(SyscallOpKind::Splice)?;
            let (from, from_off, _) =
                handoff_in_end(prod).ok_or(Error::new(ErrorKind::InvalidInput))?;
            let (to, to_off) = handoff_out_end(cons).ok_or(Error::new(ErrorKind::InvalidInput))?;
            if let Some(off) = from_off {
                file_offset(off)?;
            }
            if let Some(off) = to_off {
                file_offset(off)?;
            }
            resolve(&self.files, from.into())?;
            resolve(&self.files, to.into())?;
            return Ok(());
        }
        #[cfg(feature = "crypto")]
        if matches!(planned_op, NodeOp::SendSequential { .. })
            && let (GraphOp::TlsEncrypt { input, .. }, GraphOp::SendSequential { stream, .. }) =
                (prod, cons)
        {
            if !cfg!(any(target_os = "linux", target_os = "freebsd"))
                || !self.drivers.primary().supports(SyscallOpKind::SendMsg)
            {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            let target = resolve(&self.files, (*stream).into())?;
            let tx_ok = target.registered.is_some_and(|r| r.tls.has_tx());
            tx_ok.ok_or(Error::new(ErrorKind::Unsupported))?;
            match input {
                TlsEncryptInput::Buf(buf) => {
                    let raw_buf = raw(buf, Flow::Out)?;
                    (usize_from(raw_buf.len) <= TLS_MAX_PLAINTEXT_LEN)
                        .ok_or(Error::new(ErrorKind::InvalidInput))?;
                }
                TlsEncryptInput::Handoff(source) => {
                    let len = handoff_producer_len(graph, *source, self.stream_buffer_size);
                    (usize_from(len) <= TLS_MAX_PLAINTEXT_LEN)
                        .ok_or(Error::new(ErrorKind::InvalidInput))?;
                }
            }
            return Ok(());
        }
        #[cfg(feature = "crypto")]
        if matches!(planned_op, NodeOp::RecvSequential { .. })
            && let (GraphOp::RecvSequential { stream, .. }, GraphOp::TlsDecrypt { out, .. }) =
                (prod, cons)
        {
            if !cfg!(any(target_os = "linux", target_os = "freebsd"))
                || !self.drivers.primary().supports(SyscallOpKind::RecvMsg)
            {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            let target = resolve(&self.files, (*stream).into())?;
            let rx_ok = target.registered.is_some_and(|r| r.tls.has_rx());
            rx_ok.ok_or(Error::new(ErrorKind::Unsupported))?;
            raw(out, Flow::In)?;
            return Ok(());
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        if matches!(planned_op, NodeOp::FusedCpuTransform { .. })
            && let (GraphOp::Transform { op: first, .. }, GraphOp::Transform { op: second, .. }) =
                (prod, cons)
        {
            self.ensure_routable(first.kind())?;
            self.ensure_routable(second.kind())?;
            validate_handoff_transform(first)?;
            validate_handoff_transform(second)?;
            if (first.outputs_buffer() || second.outputs_buffer()) && self.handoff_pool.total() == 0
            {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            return Ok(());
        }
        #[cfg(not(feature = "crypto"))]
        let _ = graph;
        Err(Error::new(ErrorKind::InvalidInput))
    }

    fn check_syscall_node(
        &self,
        op: &SyscallOp<'env, 'static, S>,
        pred: u64,
        buffers_needed: &mut usize,
    ) -> Result<(), Error> {
        if let SyscallOp::Transfer { from, to, len } = op {
            return self.check_transfer_node(from, to, *len, buffers_needed);
        }
        self.ensure_routable(op.kind())?;
        let region = if pred == 0 { None } else { granule_change(op, &self.files)? };
        match region {
            Some(range) => {
                let (index, generation) = (range.index, range.generation);
                self.reservations
                    .get(index, generation)
                    .ok_or(Error::new(ErrorKind::BadDescriptor))?;
            }
            None => {
                describe(
                    op,
                    &self.files,
                    &self.reservations,
                    self.drivers.primary(),
                    self.pcb,
                    self.quirks,
                )?;
            }
        }
        Ok(())
    }

    fn check_transfer_node(
        &self,
        from: &Endpoint<'env, S>,
        to: &Endpoint<'env, S>,
        len: u32,
        buffers_needed: &mut usize,
    ) -> Result<(), Error> {
        match self.transfer_route_for(from, to, len)? {
            TransferRoute::Direct(request) => self.ensure_routable(request.kind()),
            TransferRoute::Bounce(plan) => {
                self.validate_bounce_plan(plan)?;
                *buffers_needed = buffers_needed.saturating_add(1);
                Ok(())
            }
        }
    }

    fn has_candidate(&self, kind: SyscallOpKind) -> bool {
        let active = if pool::waiting_kind(kind, crate::coverage::Os::CURRENT)
            && !self.pool.as_ref().is_some_and(|pool| pool.supports(kind))
        {
            self.active.difference(BackendMask::BLOCKING_POOL)
        } else {
            self.active
        };
        candidates(kind, active).next().is_some()
            || copying_send_kind(self.quirks, kind).is_some_and(|copy| self.has_candidate(copy))
    }

    fn ensure_routable(&self, kind: SyscallOpKind) -> Result<(), Error> {
        if !self.has_candidate(kind) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        Ok(())
    }

    fn check_handoff_read(
        &self,
        id: ResourceId<'env>,
        offset: u64,
        len: u32,
        seekable: bool,
    ) -> Result<(), Error> {
        if seekable {
            file_offset(offset)?;
        }
        let target = resolve(&self.files, id.into())?;
        if seekable {
            reject_direct(target)?;
        }
        self.can_route_end(target, seekable, Flow::In, len)
            .ok_or(Error::new(ErrorKind::Unsupported))?;
        if self.handoff_pool.total() > 0 && len > self.handoff_pool.buffer_size() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(())
    }

    fn check_handoff_write(
        &self,
        id: ResourceId<'env>,
        offset: Option<u64>,
        seekable: bool,
        len: u32,
    ) -> Result<(), Error> {
        if let Some(off) = offset {
            file_offset(off)?;
        }
        let target = resolve(&self.files, id.into())?;
        if seekable {
            reject_direct(target)?;
        }
        self.can_route_end(target, seekable, Flow::Out, len)
            .ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok(())
    }

    fn effective_bounce_len(&self, requested: u32) -> u32 {
        if self.handoff_pool.total() > 0 {
            requested.min(self.handoff_pool.buffer_size())
        } else {
            requested
        }
    }

    fn validate_bounce_plan(&self, plan: BouncePlan) -> Result<u32, Error> {
        let step_len = self.effective_bounce_len(plan.len);
        let from_target = resolve(&self.files, plan.from_id.into())?;
        let to_target = resolve(&self.files, plan.dest.id().into())?;
        let from_seekable = matches!(plan.source, BounceSource::Seekable);
        let to_seekable = matches!(plan.dest, BounceDest::Seekable { .. });
        if from_seekable {
            reject_direct(from_target)?;
        }
        if to_seekable {
            reject_direct(to_target)?;
        }
        if !self.can_route_end(from_target, from_seekable, Flow::In, step_len)
            || !self.can_route_end(to_target, to_seekable, Flow::Out, step_len)
        {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        if let BounceDest::Seekable { offset, .. } = plan.dest {
            let end =
                offset.checked_add(u64::from(step_len)).filter(|&end| i64::try_from(end).is_ok());
            end.ok_or(Error::new(ErrorKind::InvalidInput))?;
        }
        Ok(step_len)
    }

    fn transfer_route_for(
        &self,
        from: &Endpoint<'_, S>,
        to: &Endpoint<'_, S>,
        len: u32,
    ) -> Result<TransferRoute<'_>, Error> {
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.plans_splice();
        transfer_route(&self.files, from, to, len, has_copy, has_splice)
    }

    fn can_route_end(&self, target: Target<'_>, seekable: bool, flow: Flow, len: u32) -> bool {
        let kind = end_op_kind(medium(target), seekable, flow);
        let may_use_readiness = !seekable && !target.registered.is_some_and(|r| r.inline);
        candidates(kind, self.active).any(|backend| {
            match Lane::of(backend, self.drivers.has_secondary(backend)) {
                Lane::Inline => {
                    self.inline.as_ref().is_some_and(|inline| inline.supports(kind))
                        && !seekable
                        && target.registered.is_some_and(|registered| registered.inline)
                        && len <= crate::inline::MAX_BYTES
                }
                Lane::Primary => {
                    self.drivers.primary().supports(kind)
                        && (!backend.mask().intersects(BackendMask::ALL_READINESS)
                            || may_use_readiness)
                }
                Lane::Secondary => {
                    self.drivers.secondary(backend).is_some_and(|driver| driver.supports(kind))
                        && !target.registered.is_some_and(|r| r.secondary.is_declined(backend))
                        && (backend != Backend::LinuxEpoll || may_use_readiness)
                }
                Lane::Pool => {
                    self.pool.as_ref().is_some_and(|pool| pool.supports(kind)) && seekable
                }
                // A bounce's ends read or write a descriptor; rayon takes none.
                Lane::Cpu => false,
            }
        })
    }

    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    fn admit<'fd>(
        &mut self,
        op: SyscallOp<'env, 'fd, S>,
        entry: Entry,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'fd, S>> {
        let kind = op.kind();
        // Checked before capacity, so a full engine still says "never"
        // rather than "retry" for an operation no backend takes.
        if !self.has_candidate(kind) {
            return Err(Rejected { error: Error::new(ErrorKind::Unsupported), op });
        }
        // Alone, a link timeout has nothing to bound.
        if kind == SyscallOpKind::LinkTimeout {
            return Err(Rejected { error: Error::new(ErrorKind::InvalidInput), op });
        }
        if let SyscallOp::Transfer { ref from, ref to, len } = op {
            let plan = match self.transfer_route_for(from, to, len) {
                Ok(TransferRoute::Direct(_)) => None,
                Ok(TransferRoute::Bounce(plan)) => Some(plan),
                Err(error) => return Err(Rejected { error, op }),
            };
            if let Some(plan) = plan {
                return self.admit_bounce(op, plan, entry);
            }
        }
        let request = match describe(
            &op,
            &self.files,
            &self.reservations,
            self.drivers.primary(),
            self.pcb,
            self.quirks,
        ) {
            Ok(request) => request,
            Err(error) => return Err(Rejected { error, op }),
        };
        if self.active_streams > 0 && !self.has_cq_headroom(1, 0) {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        }
        let Some(vacant) = self.slots.vacant() else {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        let (index, generation) = vacant.key();
        let Ok(slot) = u24::try_new(index) else {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        let cookie = CompletionCookie::for_slot(kind, slot, generation);
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            drivers: &mut self.drivers,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
            quirks: self.quirks,
            pipe_outs: &self.pipe_outs,
        };
        match lanes.offer_all(self.active, cookie, &request, entry) {
            Ok(backend) => {
                // A secondary holds no reference of its own, so the flight
                // holds every registered file the request names until
                // terminal completion. Setup runs on the engine after the
                // backend finishes connecting, so a connect holds its socket.
                // RIO needs no hold: its request queue outlives the
                // operation, and cancelling closes the socket.
                let hold = if holds_files(&self.drivers, backend) {
                    registered_files(&request)
                        .map(|file| file.map(|registered| Arc::clone(&registered.descriptor)))
                } else {
                    [has_connect_setup(&op).then(|| registration(&request)).flatten(), None]
                };
                begin_change(&self.reservations, &op);
                let on = count_flights(&mut self.files, &op);
                let phase = FlightPhase::Running(Held::submit(op));
                // Backends that act after `submit` returns hold their own
                // reference (the kernel's, or `Target::persist`), and
                // `unregister` hands staged entries over first.
                vacant.insert(Flight { backend: Some(backend), phase, hold, on, graph: None });
                Ok(Ticket::new(cookie))
            }
            Err(error) => Err(Rejected { error, op }),
        }
    }

    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    fn admit_bounce<'fd>(
        &mut self,
        op: SyscallOp<'env, 'fd, S>,
        plan: BouncePlan,
        entry: Entry,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'fd, S>> {
        let step_len = match self.validate_bounce_plan(plan) {
            Ok(step_len) => step_len,
            Err(error) => return Err(Rejected { error, op }),
        };
        let Some((ptr, _cap)) = self.handoff_pool.peek() else {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        if self.active_streams > 0 && !self.has_cq_headroom(1, 0) {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        }
        let Some(vacant) = self.slots.vacant() else {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        let (index, generation) = vacant.key();
        let Ok(slot) = u24::try_new(index) else {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Transfer, slot, generation);
        let buf = RawBuf::new(ptr, usize_from(step_len));
        let request = match bounce_read_request(&self.files, plan, buf) {
            Ok(request) => request,
            Err(error) => return Err(Rejected { error, op }),
        };
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            drivers: &mut self.drivers,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
            quirks: self.quirks,
            pipe_outs: &self.pipe_outs,
        };
        let backend = match lanes.offer_all(self.active, cookie, &request, entry) {
            Ok(backend) => backend,
            Err(error) => return Err(Rejected { error, op }),
        };
        let Some(heap) = self.handoff_pool.take() else {
            // `peek` saw a buffer just above; return Busy intact.
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        };
        let on = count_flights(&mut self.files, &op);
        let hold = on.map(|id| {
            let registered = self.files.get(id?.index, id?.generation)?;
            Some(Arc::clone(&registered.descriptor))
        });
        let phase = FlightPhase::Running(Held::TransferBounce(BounceTransfer {
            buf: IoBuf::new(heap).submit(),
            source: plan.source,
            dest: plan.dest,
            stage: BounceStage::Reading,
        }));
        vacant.insert(Flight { backend: Some(backend), phase, hold, on, graph: None });
        Ok(Ticket::new(cookie))
    }

    /// Asks the backend running the operation behind `ticket` to cancel it.
    ///
    /// The operation still completes through [`reap`](Self::reap) or
    /// [`wait`](Self::wait): with [`ErrorKind::Canceled`] if it was stopped,
    /// or with its real result if it finished first. Its buffer stays with
    /// the engine until then. Cancelling an operation whose completion was
    /// already reaped does nothing.
    pub fn cancel(&mut self, ticket: Ticket<'env, Running>) -> Ticket<'env, Canceling> {
        self.request_cancel(ticket.cookie());
        ticket.into_canceling()
    }

    fn request_cancel(&mut self, cookie: CompletionCookie) {
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        let Some(flight) = self.slots.get(index, generation) else {
            return;
        };
        let member = flight.graph;
        // Only a running operation gets a cancel request; this keeps
        // io_uring's completion-queue budget of two entries per operation.
        // A graph node that has not started ends with its descendants.
        // A fused partner slot forwards to its carrier; an already-resolved
        // partner is waiting in `ready`.
        if let (FlightPhase::Running(Held::HandoffRecv), Some(member)) = (&flight.phase, member)
            && let Some(GraphBuf { memory: GraphMemory::Stream { source, .. }, .. }) = self
                .graphs
                .get(member.graph.0, member.graph.1)
                .and_then(|record| record.buffers.get(member.node))
                .and_then(Option::as_ref)
            && let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
                self.slots.get_mut(source.slot(), source.generation())
            && state.waiter == Some(cookie)
        {
            state.waiter = None;
            self.ready.push_back(Event::canceled(cookie));
            self.cancel_node(Some(member));
            return;
        }
        let Some(flight) = self.slots.get(index, generation) else {
            return;
        };
        #[cfg(windows)]
        let on = flight.on;
        let backend = match (&flight.phase, flight.backend) {
            (
                FlightPhase::FusedPartner { carrier }
                | FlightPhase::VectoredPartner { carrier, .. },
                _,
            ) => {
                let carrier = *carrier;
                self.request_cancel(carrier);
                return;
            }
            (FlightPhase::Running(_), Some(backend)) => backend,
            (FlightPhase::Pending(_), _) => {
                self.cancel_node(member);
                return;
            }
            (FlightPhase::Stream(_), _) => {
                self.request_stream_cancel(index, generation);
                return;
            }
            (
                FlightPhase::Resolved(..) | FlightPhase::Running(_) | FlightPhase::Canceling(_),
                _,
            ) => {
                return;
            }
        };
        match Lane::of(backend, self.drivers.has_secondary(backend)) {
            // An inline operation has finished already.
            Lane::Inline => {}
            Lane::Primary => self.drivers.primary_mut().cancel(cookie),
            Lane::Secondary => {
                if let Some(driver) = self.drivers.secondary_mut(backend) {
                    driver.cancel(cookie);
                }
                // RIO cannot cancel one request; closing the socket ends
                // them all.
                #[cfg(windows)]
                if backend == Backend::WinRio
                    && let [Some(id), _] = on
                {
                    self.close_rio(id.index, id.generation);
                }
            }
            Lane::Pool => {
                if let Some(pool) = &mut self.pool {
                    pool.cancel(cookie);
                }
            }
            Lane::Cpu => {
                if let Some(cpu) = &mut self.cpu {
                    cpu.cancel(cookie);
                }
            }
        }
        self.slots.update(index, generation, |flight| Flight {
            phase: match flight.phase {
                FlightPhase::Running(held) => FlightPhase::Canceling(held.cancel()),
                other @ (FlightPhase::Pending(_)
                | FlightPhase::Canceling(_)
                | FlightPhase::Stream(_)
                | FlightPhase::FusedPartner { .. }
                | FlightPhase::VectoredPartner { .. }
                | FlightPhase::Resolved(..)) => other,
            },
            ..flight
        });
        // Its pending descendants end now; linked descendants get a backend
        // cancel request; it ends with its own event.
        self.cancel_node(member);
    }

    /// Cancels graph node `member` in its graph's progress
    /// (`Progress::cancel`). A graph already forgotten has ended every
    /// node: a pending one's event is queued, waiting to be reaped.
    fn cancel_node(&mut self, member: Option<Member>) {
        let Some(member) = member else {
            return;
        };
        let Some(record) = self.graphs.get_mut(member.graph.0, member.graph.1) else {
            return;
        };
        let step = record.progress.cancel(&record.preds, member.node);
        self.advance(member.graph, step);
    }

    /// Carries out what a graph's progress asked for, and what starting
    /// nodes leads to, until nothing is left to do: ended nodes are
    /// queued as cancelled without effect, linked descendants receive a
    /// backend cancel request, started ones offered to their backends
    /// (linking linear chains onto `io_uring` `IOSQE_IO_LINK` where safe),
    /// and a node no backend takes fails without effect, ending its
    /// pending descendants. Releases any handoff buffers whose
    /// holders have all ended and forgets the graph once all nodes ended.
    fn advance(&mut self, key: (u32, u16), first: Step) {
        let mut step = first;
        while step != Step::default() {
            for node in steps::nodes(step.end) {
                self.end_unstarted(key, node);
            }
            for node in steps::nodes(step.cancel_linked) {
                self.cancel_linked_member(key, node);
            }
            let mut next = Step::default();
            for node in steps::nodes(step.start) {
                let failed = self.start_from(key, node);
                next.start |= failed.start;
                next.end |= failed.end;
                next.cancel_linked |= failed.cancel_linked;
            }
            step = next;
        }
        self.release_graph_buffers(key);
        if let Some(record) = self.graphs.get_mut(key.0, key.1)
            && let Some(descriptor) = &mut record.descriptor
        {
            descriptor.release(record.progress.ended());
        }
        let done = self
            .graphs
            .get(key.0, key.1)
            .is_some_and(|record| record.progress.is_done(record.preds.len()));
        let repeat = self
            .graphs
            .get(key.0, key.1)
            .and_then(|record| record.repeat.map(|at| (at, record.progress.ended())));
        if done && let Some(record) = self.graphs.remove(key.0, key.1) {
            debug_assert!(record.buffers.iter().all(Option::is_none));
        }
        if let Some((at, ended)) = repeat {
            self.repeat_graph_progressed(at, ended, done);
            self.settle_instance(at);
        }
    }

    fn cancel_linked_member(&mut self, key: (u32, u16), node: usize) {
        let Some(cookie) = self.node_cookie(key, node) else {
            return;
        };
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        let Some(Flight {
            phase: FlightPhase::Running(_),
            backend: Some(Backend::LinuxIoUring),
            ..
        }) = self.slots.get(index, generation)
        else {
            return;
        };
        self.drivers.primary_mut().cancel(cookie);
        self.slots.update(index, generation, |flight| Flight {
            phase: match flight.phase {
                FlightPhase::Running(held) => FlightPhase::Canceling(held.cancel()),
                other @ (FlightPhase::Pending(_)
                | FlightPhase::Canceling(_)
                | FlightPhase::Stream(_)
                | FlightPhase::FusedPartner { .. }
                | FlightPhase::VectoredPartner { .. }
                | FlightPhase::Resolved(..)) => other,
            },
            ..flight
        });
    }

    fn start_from(&mut self, key: (u32, u16), head: usize) -> Step {
        // A repeater's sinks pass its order gate one by one: a kernel link
        // would start them past it.
        let repeated = self.graphs.get(key.0, key.1).is_some_and(|record| record.repeat.is_some());
        if repeated || !self.drivers.primary().links() || self.drivers.primary().max_chain_len() < 2
        {
            return self.start_member(key, head);
        }
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.plans_splice();
        let has_inline = self.inline.is_some();
        let limit = self.drivers.primary().max_chain_len().min(MAX_NODES);
        let mut chain_nodes: heapless::Vec<usize, MAX_NODES> = heapless::Vec::new();
        let mut chain_items: heapless::Vec<(CompletionCookie, Request<'_>, Expect), MAX_NODES> =
            heapless::Vec::new();
        let mut pending_reads = [None::<u32>; MAX_NODES];
        let mut cur = Some(head);
        while let Some(node) = cur {
            if chain_nodes.len() >= limit {
                break;
            }
            let Some(candidate) = chain_candidate(
                &self.files,
                &self.reservations,
                &self.graphs,
                self.drivers.primary(),
                self.pcb,
                self.quirks,
                &self.slots,
                has_inline,
                has_copy,
                has_splice,
                key,
                node,
                &pending_reads,
            ) else {
                break;
            };
            chain_nodes.push(node).ok();
            chain_items.push((candidate.cookie, candidate.request, candidate.expect)).ok();
            if let Some((buf_node, len)) = candidate.produced_read
                && let Some(slot) = pending_reads.get_mut(buf_node)
            {
                *slot = Some(len);
            }
            cur = candidate.can_precede.then(|| self.pending_linear_successor(key, node)).flatten();
        }
        if chain_nodes.len() < 2 {
            drop(chain_items);
            return self.start_member(key, head);
        }
        let start = self
            .drivers
            .primary_mut()
            .start_chain(chain_items.iter().map(|(cookie, request, _)| (*cookie, request)));
        if !matches!(start, Start::Accepted) {
            drop(chain_items);
            return self.start_member(key, head);
        }
        let accepted: heapless::Vec<(usize, CompletionCookie, Expect), MAX_NODES> = chain_nodes
            .iter()
            .zip(chain_items.iter())
            .map(|(&node, (cookie, _, expect))| (node, *cookie, *expect))
            .collect();
        drop(chain_items);
        if let Some(record) = self.graphs.get_mut(key.0, key.1) {
            record_linked_chain(record, &chain_nodes, &accepted);
        }
        for (_, cookie, _) in accepted {
            let (index, generation) = (cookie.slot().value(), cookie.generation());
            self.slots.update(index, generation, |flight| Flight {
                backend: Some(Backend::LinuxIoUring),
                phase: match flight.phase {
                    FlightPhase::Pending(op) => FlightPhase::Running(held_for_planned_op(op)),
                    other @ (FlightPhase::Running(_)
                    | FlightPhase::Canceling(_)
                    | FlightPhase::Stream(_)
                    | FlightPhase::FusedPartner { .. }
                    | FlightPhase::VectoredPartner { .. }
                    | FlightPhase::Resolved(..)) => other,
                },
                // Keep `hold` until completion so the kernel can resolve linked
                // descriptors when queued SQEs start.
                ..flight
            });
        }
        Step::default()
    }

    fn pending_linear_successor(&self, key: (u32, u16), cur: usize) -> Option<usize> {
        let record = self.graphs.get(key.0, key.1)?;
        sole_linear_successor(&record.preds, record.progress, cur)
    }

    fn release_graph_buffers(&mut self, key: (u32, u16)) {
        let Some(record) = self.graphs.get_mut(key.0, key.1) else {
            return;
        };
        let ended = record.progress.ended();
        for entry in &mut record.buffers {
            let release = entry.as_ref().is_some_and(|buf| buf.holders & !ended == 0);
            if !release {
                continue;
            }
            let Some(buf) = entry.take() else {
                continue;
            };
            match buf.memory {
                GraphMemory::Heap(heap) => {
                    #[cfg(feature = "crypto")]
                    // SAFETY: `Heap::try_new` zeroes all `capacity()` bytes at startup and `buf` is uniquely held here.
                    unsafe {
                        zeroize_uninit_buf(heap.as_ptr(), heap.capacity(), heap.capacity());
                    }
                    self.handoff_pool.give_back(heap);
                }
                GraphMemory::Stream { lease: Some(lease), .. } => {
                    lease.release(self.stream_pool.as_ref(), self.drivers.primary());
                }
                GraphMemory::Stream { lease: None, .. } => {}
            }
        }
    }

    /// Queues node `node` of graph `key`, which never started, as
    /// cancelled.
    fn end_unstarted(&mut self, key: (u32, u16), node: usize) {
        if let Some(cookie) = self.node_cookie(key, node) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    /// Starts node `node` of graph `key`; if it cannot start, queues its
    /// failure and returns what that asks of the graph.
    fn start_member(&mut self, key: (u32, u16), node: usize) -> Step {
        let Some(cookie) = self.node_cookie(key, node) else {
            return Step::default();
        };
        if node != 0
            && let Some(at) = self.graphs.get(key.0, key.1).and_then(|record| record.repeat)
            && !self.gate_open(at, node)
        {
            return Step::default();
        }
        let started = self.start_node(cookie);
        let Some(record) = self.graphs.get_mut(key.0, key.1) else {
            return Step::default();
        };
        match started {
            Ok(expect) => {
                if let Some(slot) = record.expected.get_mut(node) {
                    *slot = expect;
                }
                Step::default()
            }
            Err(error) => {
                self.ready.push_back(Event::new(cookie, Err(error)));
                record.progress.finish(&record.preds, node, Ending::Failed)
            }
        }
    }

    /// The cookie of node `node` of graph `key`.
    fn node_cookie(&self, key: (u32, u16), node: usize) -> Option<CompletionCookie> {
        self.graphs.get(key.0, key.1)?.cookies.get(node).copied()
    }

    /// Offers the pending graph node behind `cookie` to its backends, as
    /// [`submit`](Self::submit) offers an operation, and returns what its
    /// completion must report to let its successors start.
    ///
    /// # Errors
    ///
    /// As for [`submit`](Self::submit), checked now: a change of
    /// granules meets the state its predecessors left. The node stays
    /// pending, for its failure to complete it.
    fn start_node(&mut self, cookie: CompletionCookie) -> Result<Expect, Error> {
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.plans_splice();
        let (member, maybe_bounce) = {
            let Some(Flight { phase: FlightPhase::Pending(op), graph, .. }) =
                self.slots.get(index, generation)
            else {
                // `Progress` starts each node once, and only a pending one.
                debug_assert!(false, "started a graph node that is not pending: {cookie:?}");
                return Ok(Expect::Success);
            };
            let bounce = planned_bounce_plan(&self.files, op, has_copy, has_splice)?;
            (*graph, bounce)
        };
        if let Some(plan) = maybe_bounce {
            return self.start_node_bounce(cookie, member, plan);
        }
        let Some(Flight { phase: FlightPhase::Pending(op), .. }) =
            self.slots.get(index, generation)
        else {
            return Ok(Expect::Success);
        };
        if let PlannedOp::Direct(GraphOp::StreamItem { stream }) = op {
            let stream = *stream;
            let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
                self.slots.get_mut(stream.slot(), stream.generation())
            else {
                return Err(Error::new(ErrorKind::BadDescriptor));
            };
            let own = member.and_then(|member| member.repeat).map(|at| at.key);
            let claimed_by_other = state.claim.is_some() && state.claim != own;
            (!claimed_by_other && state.waiter.is_none()).ok_or(Error::new(ErrorKind::Busy))?;
            state.waiter = Some(cookie);
            self.slots.update(index, generation, |flight| Flight {
                phase: FlightPhase::Running(Held::HandoffRecv),
                ..flight
            });
            return Ok(Expect::Success);
        }
        let (request, expect) = start_node_request(
            &self.files,
            &self.reservations,
            &self.graphs,
            self.drivers.primary(),
            self.pcb,
            self.quirks,
            has_copy,
            has_splice,
            op,
            member,
            None,
        )?;
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            drivers: &mut self.drivers,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
            quirks: self.quirks,
            pipe_outs: &self.pipe_outs,
        };
        let backend = lanes.offer_all(self.active, cookie, &request, Entry::Now)?;
        if let Some(Flight {
            phase: FlightPhase::Pending(PlannedOp::Direct(GraphOp::Syscall(sys_op))),
            ..
        }) = self.slots.get(index, generation)
        {
            begin_change(&self.reservations, sys_op);
        }
        // As in `submit`: a secondary and a connect's setup keep the hold.
        let keep_hold = holds_files(&self.drivers, backend)
            || matches!(op, PlannedOp::Direct(GraphOp::Syscall(op)) if has_connect_setup(op));
        self.slots.update(index, generation, |flight| Flight {
            backend: Some(backend),
            hold: if keep_hold { flight.hold } else { [None, None] },
            phase: match flight.phase {
                FlightPhase::Pending(op) => FlightPhase::Running(held_for_planned_op(op)),
                other @ (FlightPhase::Running(_)
                | FlightPhase::Canceling(_)
                | FlightPhase::Stream(_)
                | FlightPhase::FusedPartner { .. }
                | FlightPhase::VectoredPartner { .. }
                | FlightPhase::Resolved(..)) => other,
            },
            ..flight
        });
        Ok(expect)
    }

    fn start_node_bounce(
        &mut self,
        cookie: CompletionCookie,
        member: Option<Member>,
        plan: BouncePlan,
    ) -> Result<Expect, Error> {
        let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let step_len = self.validate_bounce_plan(plan)?;
        let (ptr, cap) = {
            let record = self
                .graphs
                .get(member.graph.0, member.graph.1)
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            let buf = record
                .buffers
                .get(member.node)
                .and_then(Option::as_ref)
                .ok_or(Error::new(ErrorKind::Busy))?;
            let GraphMemory::Heap(heap) = &buf.memory else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            let cap = u32::try_from(heap.capacity()).unwrap_or(u32::MAX);
            (heap.as_ptr(), cap)
        };
        let raw = RawBuf::new(ptr, usize_from(plan.len.min(step_len).min(cap)));
        let request = bounce_read_request(&self.files, plan, raw)?;
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            drivers: &mut self.drivers,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
            quirks: self.quirks,
            pipe_outs: &self.pipe_outs,
        };
        let backend = lanes.offer_all(self.active, cookie, &request, Entry::Now)?;
        let GraphMemory::Heap(memory) = self
            .graphs
            .get_mut(member.graph.0, member.graph.1)
            .and_then(|record| record.buffers.get_mut(member.node))
            .and_then(Option::take)
            .ok_or(Error::new(ErrorKind::Busy))?
            .memory
        else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        self.slots.update(index, generation, |flight| Flight {
            backend: Some(backend),
            phase: FlightPhase::Running(Held::TransferBounce(BounceTransfer {
                buf: IoBuf::new(memory).submit(),
                source: plan.source,
                dest: plan.dest,
                stage: BounceStage::Reading,
            })),
            // Keep `hold` across both bounce steps so neither registration
            // can be unregistered before Step 2 finishes.
            ..flight
        });
        Ok(Expect::Success)
    }

    /// Records how the started graph node `member` ended, updates any handed-off
    /// intermediate buffer length, and starts or ends the nodes waiting on it.
    fn node_ended(&mut self, member: Member, outcome: TerminalOutcome) {
        let Some(record) = self.graphs.get_mut(member.graph.0, member.graph.1) else {
            return;
        };
        if let Some(Some(buf)) = record.buffers.get_mut(member.node)
            && let GraphMemory::Heap(heap) = &buf.memory
        {
            let cap = u32::try_from(heap.capacity()).unwrap_or(u32::MAX);
            buf.len = outcome.transferred().min(cap);
        }
        let ending = record.expected.get(member.node).map_or(Ending::Failed, |e| e.ending(outcome));
        let step = record.progress.finish(&record.preds, member.node, ending);
        self.advance(member.graph, step);
    }

    /// Takes one finished operation, without blocking.
    pub fn reap(&mut self) -> Option<Completion<S>> {
        self.reap_with(Self::collect)
    }

    fn reap_with(&mut self, collect: fn(&mut Self)) -> Option<Completion<S>> {
        loop {
            self.run_repeaters();
            if let Some(event) = self.ready.pop_front() {
                match self.finish(event) {
                    Some(completion) => return Some(completion),
                    None => continue,
                }
            }
            collect(self);
            self.progress_stream_graphs();
            if self.ready.is_empty() {
                return None;
            }
        }
    }

    /// Routes selected stream events to their waiting graph nodes. Events for
    /// other streams stay in delivery order for the public stream API.
    fn progress_stream_graphs(&mut self) {
        if self.active_streams == 0 || self.graphs.is_empty() {
            return;
        }
        self.rearm_fallback_streams();
        let mut at = 0;
        while let Some(event) = self.stream_ready.get(at) {
            let index = event.cookie.slot().value();
            let generation = event.cookie.generation();
            let waiter = match self.slots.get(index, generation) {
                Some(Flight { phase: FlightPhase::Stream(state), .. }) => state.waiter,
                _ => None,
            };
            let Some(cookie) = waiter else {
                at = at.saturating_add(1);
                continue;
            };
            let Some(event) = self.stream_ready.remove(at) else {
                break;
            };
            let Some(output) = self.step_stream_event(event) else {
                continue;
            };
            if let Some(Flight { phase: FlightPhase::Stream(state), .. }) =
                self.slots.get_mut(index, generation)
            {
                state.waiter = None;
            }
            let result = self.receive_graph_item(cookie, output);
            self.ready.push_back(Event::new(cookie, result));
        }
    }

    fn receive_graph_item(
        &mut self,
        cookie: CompletionCookie,
        output: PendingStreamOutput,
    ) -> Result<u32, Error> {
        let member = self
            .slots
            .get(cookie.slot().value(), cookie.generation())
            .and_then(|flight| flight.graph)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let (lease, result) = match output.item {
            PendingStreamItem::Recv(buffer) => {
                let lease = self
                    .lease_received_buffer(buffer)
                    .ok_or(Error::new(ErrorKind::InvalidInput))?
                    .into_graph();
                let len = lease.raw.len;
                (Some(lease), Ok(len))
            }
            PendingStreamItem::Ended => (
                None,
                match output.terminal {
                    Some(TerminalOutcome::Completed(n)) => Ok(n),
                    Some(TerminalOutcome::Failed { error, .. }) => Err(error),
                    Some(TerminalOutcome::Canceled(_)) => Err(Error::new(ErrorKind::Canceled)),
                    None => Err(Error::new(ErrorKind::InvalidInput)),
                },
            ),
            PendingStreamItem::Accept(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        };
        if let Some(record) = self.graphs.get_mut(member.graph.0, member.graph.1)
            && let Some(Some(GraphBuf { memory: GraphMemory::Stream { lease: held, .. }, .. })) =
                record.buffers.get_mut(member.node)
        {
            if lease.is_none()
                && let Some(expect) = record.expected.get_mut(member.node)
            {
                *expect = Expect::Never;
            }
            *held = lease;
            return result;
        }
        if let Some(lease) = lease {
            lease.release(self.stream_pool.as_ref(), self.drivers.primary());
        }
        Err(Error::new(ErrorKind::InvalidInput))
    }

    /// Moves every event from `incoming` into `ready` or `stream_ready`.
    fn sort_incoming(&mut self) {
        while let Some(event) = self.incoming.pop_front() {
            let is_stream = matches!(
                self.slots.get(event.cookie.slot().value(), event.cookie.generation()),
                Some(Flight { phase: FlightPhase::Stream(_), .. })
            );
            if is_stream {
                self.stream_ready.push_back(event);
            } else {
                self.ready.push_back(event);
            }
        }
    }

    /// Moves every terminal event the backends have into `ready` (or
    /// `stream_ready` for active multishot streams).
    fn collect(&mut self) {
        // Primary first: consuming its wakeup resets the notifier, and only
        // then is the pool's channel read. A worker that posts after that
        // read notifies again, so its result is never left behind while the
        // engine sleeps. A failing primary is reported by `wait`.
        if let Some(inline) = &mut self.inline {
            inline.poll(&mut self.incoming, Wait::No).ok();
        }
        self.drivers.primary_mut().poll(&mut self.incoming, Wait::No).ok();
        #[cfg(windows)]
        {
            let wakes = self.drivers.primary_mut().take_secondary_wakes();
            self.drivers.poll_secondaries(wakes, &mut self.incoming);
        }
        #[cfg(not(windows))]
        self.drivers.poll_secondaries(&mut self.incoming);
        if let Some(pool) = &mut self.pool {
            pool.poll(&mut self.incoming, Wait::No).ok();
        }
        if let Some(cpu) = &mut self.cpu {
            cpu.poll(&mut self.incoming, Wait::No).ok();
        }
        self.sort_incoming();
    }

    /// Like [`collect`](Self::collect), but asks the kernel only if a
    /// backend has something already. Otherwise the caller waits, which asks
    /// it too, or collects in full before it does anything else.
    fn collect_known(&mut self) {
        if let Some(inline) = &mut self.inline {
            inline.poll(&mut self.incoming, Wait::No).ok();
        }
        // The order is that of `collect`, for the same reason.
        self.drivers.primary_mut().poll_known(&mut self.incoming).ok();
        #[cfg(windows)]
        {
            let wakes = self.drivers.primary_mut().take_secondary_wakes();
            self.drivers.poll_secondaries(wakes, &mut self.incoming);
        }
        #[cfg(not(windows))]
        self.drivers.poll_secondaries(&mut self.incoming);
        if let Some(pool) = &mut self.pool {
            pool.poll(&mut self.incoming, Wait::No).ok();
        }
        if let Some(cpu) = &mut self.cpu {
            cpu.poll(&mut self.incoming, Wait::No).ok();
        }
        if !self.incoming.is_empty() {
            // Work that always has a result at hand must not keep the
            // kernel's results, or staged entries, waiting.
            self.collect();
        }
    }

    /// Takes one finished operation, blocking until there is one.
    ///
    /// Returns `Ok(None)` if nothing is in flight. [`Remote`] wakeups are
    /// consumed and ignored; use [`wait_or_wake`](Self::wait_or_wake) to
    /// see them.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn wait(&mut self) -> Result<Option<Completion<S>>, Error> {
        loop {
            match self.wait_or_wake()? {
                Wakeup::Completion(completion) => return Ok(Some(completion)),
                Wakeup::Idle => return Ok(None),
                Wakeup::Remote => {}
            }
        }
    }

    /// Takes one finished operation, blocking until there is one or a
    /// [`Remote`] wakes the engine.
    ///
    /// A pending completion is reported before a pending wakeup, and a
    /// pending wakeup before [`Wakeup::Idle`].
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn wait_or_wake(&mut self) -> Result<Wakeup<S>, Error> {
        loop {
            if let Some(completion) = self.reap_with(Self::collect_known) {
                return Ok(Wakeup::Completion(completion));
            }
            if (self.has_remote_wakeup() || self.only_background_runs())
                && let Some(wakeup) = self.wakeup_without_wait()
            {
                return Ok(wakeup);
            }
            // No backend that waits is active, so nothing can have been
            // accepted.
            if !self.wait_any()? {
                return Ok(Wakeup::Idle);
            }
        }
    }

    /// Like [`wait_or_wake`](Self::wait_or_wake), and returns for the
    /// events of streams too, so one thread can serve operations, streams
    /// and other threads.
    ///
    /// A pending completion is reported before a pending wakeup, that
    /// before a stream's event, and [`Activity::Idle`] means that neither an
    /// operation nor a stream runs. A stream that a repeater claims does
    /// not count.
    ///
    /// # Errors
    ///
    /// If waiting in the kernel fails.
    pub fn wait_event(&mut self) -> Result<Activity<S>, Error> {
        loop {
            if let Some(completion) = self.reap_with(Self::collect_known) {
                return Ok(Activity::Completion(completion));
            }
            // A stream that waited for a buffer must run before the wait.
            self.rearm_fallback_streams();
            if (self.has_remote_wakeup()
                || self.has_deliverable_stream_event()
                || self.nothing_to_wait_for())
                && let Some(activity) = self.activity_without_wait()
            {
                return Ok(activity);
            }
            if !self.wait_any()? {
                return Ok(Activity::Idle);
            }
        }
    }

    /// Runs `body`, which can hand blocking closures to other threads, and
    /// waits for all of them before it returns, as
    /// [`std::thread::scope`] does for threads. A closure can so borrow
    /// anything that outlives this call.
    ///
    /// Each call names the [places](crate::offload::OffloadPlaces) a closure
    /// may run in, and each place needs its own opt-in: the engine's own
    /// pool workers [`Quirks::OFFLOAD_MAY_BLOCK`], and rayon's threads
    /// `ProcessControlBlock::with_rayon_offload`. While it waits, the engine's
    /// operations go on and their completions are kept for
    /// [`reap`](Self::reap); a [`Remote`] wakeup is kept too. Once multishot
    /// streams have as many events waiting as the engine has slots, it only
    /// waits for the closures. A closure that waits for this engine to do
    /// more than that blocks the call for ever.
    ///
    #[doc = include_str!("../tests/doctest/examples/portable/engine/scoped_offload.md")]
    ///
    /// A closure cannot borrow what lives only inside `body`:
    #[doc = include_str!("../tests/doctest/compile-fail/portable/engine/scoped_offload_borrow.md")]
    ///
    /// Nor can a handle leave it:
    #[doc = include_str!("../tests/doctest/compile-fail/portable/engine/scoped_offload_handle.md")]
    pub fn scoped_offload<'data, T>(
        &mut self,
        body: impl for<'scope> FnOnce(&mut crate::offload::OffloadScope<'scope, 'data>) -> T,
    ) -> T {
        crate::offload::scoped(self, body)
    }

    /// Blocks until a backend has an event or a [`Remote`] wakes the
    /// engine: in the primary, or, with none, on the channels of the pool
    /// and `CpuBound` and the wakeup channel. `false` if no backend could
    /// ever report anything.
    fn wait_any(&mut self) -> Result<bool, Error> {
        self.drivers.check_wait()?;
        // Taken after the select, which borrows the pool's channel.
        let mut from_pool = None;
        if self.drivers.primary().backend().is_some() {
            self.drivers.primary_mut().poll(&mut self.incoming, Wait::Yes)?;
        } else {
            match (&mut self.pool, &mut self.cpu) {
                (Some(pool), None) => pool.wait(&mut self.incoming, &self.wake)?,
                (None, None) if !self.drivers.has_secondaries() => return Ok(false),
                (None, None) => self.wake.recv().map_err(|_| Error::new(ErrorKind::Other))?,
                (pool, Some(cpu)) => {
                    let never = crossbeam_channel::never();
                    let results = pool.as_ref().map_or(&never, |pool| pool.results());
                    crossbeam_channel::select! {
                        recv(results) -> event => {
                            from_pool = Some(event.map_err(|_| Error::new(ErrorKind::Other))?);
                        }
                        recv(cpu.results()) -> event => {
                            let event = event.map_err(|_| Error::new(ErrorKind::Other))?;
                            cpu.received(event, &mut self.incoming);
                        }
                        // Only the engine's own sender could disconnect it.
                        recv(self.wake) -> _ => {}
                    }
                }
            }
        }
        if let Some(event) = from_pool
            && let Some(pool) = self.pool.as_mut()
        {
            pool.received(event, &mut self.incoming);
        }
        self.sort_incoming();
        Ok(true)
    }

    /// What [`wait_or_wake`](Self::wait_or_wake) returns if it need not
    /// wait, after a full collection.
    fn wakeup_without_wait(&mut self) -> Option<Wakeup<S>> {
        if let Some(completion) = self.reap() {
            return Some(Wakeup::Completion(completion));
        }
        if self.take_remote_wakeup() {
            return Some(Wakeup::Remote);
        }
        self.only_background_runs().then_some(Wakeup::Idle)
    }

    /// What [`wait_event`](Self::wait_event) returns if it need not wait,
    /// after a full collection.
    fn activity_without_wait(&mut self) -> Option<Activity<S>> {
        if let Some(completion) = self.reap() {
            return Some(Activity::Completion(completion));
        }
        if self.take_remote_wakeup() {
            return Some(Activity::Remote);
        }
        self.rearm_fallback_streams();
        if self.has_deliverable_stream_event() {
            return Some(Activity::Stream);
        }
        self.nothing_to_wait_for().then_some(Activity::Idle)
    }

    /// Whether every operation in flight is a stream or a repeater's.
    fn only_background_runs(&self) -> bool {
        let background = usize_from(self.active_streams).saturating_add(self.repeat_slots());
        self.slots.len() <= background
    }

    fn nothing_to_wait_for(&self) -> bool {
        self.only_background_runs() && !self.has_unclaimed_stream()
    }

    fn has_remote_wakeup(&self) -> bool {
        // Acquire as in `take_remote_wakeup`: what was posted before the
        // wakeup is then collected before it is reported.
        self.remote.requested.load(Ordering::Acquire)
    }

    pub(crate) fn take_remote_wakeup(&self) -> bool {
        // Acquire pairs with the Release swap in `Remote::wake`.
        self.remote.requested.swap(false, Ordering::Acquire)
    }

    pub(crate) const fn has_task_waiter(&self) -> bool {
        self.task_waiter.is_some()
    }

    pub(crate) fn start_task_waiter(&mut self) -> Result<&'env atomic_waker::AtomicWaker, Error> {
        if self.has_task_waiter() {
            return Err(Error::new(ErrorKind::Busy));
        }
        let source = self.drivers.primary().wait_source(&self.wake)?;
        let waiter = crate::task::readiness::Waiter::new(self.task_scope, source)?;
        #[cfg(windows)]
        if let Some(apc) = self.drivers.apc_mut()
            && let Err(error) = apc.suspend()
        {
            waiter.shutdown(|| {});
            return Err(error);
        }
        let waker = waiter.waker();
        self.task_waiter = Some(waiter);
        Ok(waker)
    }

    pub(crate) fn poll_task_waiter(&mut self) -> Poll<Result<bool, Error>> {
        let waiter = self.task_waiter.as_mut().ok_or(Error::new(ErrorKind::Other))?;
        let Poll::Ready(notification) = waiter.poll() else {
            return Poll::Pending;
        };
        let Some(notification) = notification? else {
            return Poll::Ready(Ok(false));
        };
        notification.deliver(self);
        Poll::Ready(Ok(true))
    }

    /// The descriptor that is readable when [`reap`](Self::reap) has something
    /// to do, for a reactor.
    #[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
    pub(crate) fn task_descriptor(&self) -> Result<std::os::fd::OwnedFd, Error> {
        match self.drivers.primary().wait_source(&self.wake)? {
            #[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
            crate::task::readiness::WaitSource::Fd(fd) => Ok(fd),
            crate::task::readiness::WaitSource::Pool(_) => Err(Error::new(ErrorKind::Unsupported)),
        }
    }

    /// How long a reactor may wait on
    /// [`task_descriptor`](Self::task_descriptor).
    #[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
    pub(crate) fn task_timeout(&mut self) -> Result<Option<Duration>, Error> {
        self.drivers.check_wait()?;
        Ok(self.drivers.primary_mut().readiness_timeout())
    }

    /// How many descriptors can be registered.
    #[cfg(all(unix, any(feature = "tokio", feature = "async-io")))]
    pub(crate) const fn file_capacity(&self) -> usize {
        self.files.capacity()
    }

    pub(crate) fn arm_task_waiter(&mut self) -> Result<(), Error> {
        self.drivers.check_wait()?;
        let timeout = self.drivers.primary_mut().readiness_timeout();
        self.task_waiter.as_mut().ok_or(Error::new(ErrorKind::Other))?.arm(timeout)
    }

    pub(crate) fn notify_task_waiter(&self) {
        if self.has_task_waiter() {
            self.remote.notify();
        }
    }

    pub(crate) fn stop_task_waiter(&mut self) {
        if let Some(waiter) = self.task_waiter.take()
            && let Some(notification) = waiter.shutdown(|| self.remote.notify())
        {
            notification.deliver(self);
        }
        #[cfg(windows)]
        if let Some(apc) = self.drivers.apc_mut() {
            apc.resume();
        }
    }

    #[cfg(windows)]
    pub(crate) fn receive_task_packet(&mut self, packet: &crate::sys::iocp::PortPacket) {
        self.drivers.primary_mut().receive_packet(packet, &mut self.incoming);
        self.sort_incoming();
    }

    /// A handle that wakes [`wait_or_wake`](Self::wait_or_wake) from any
    /// thread. Cheap: every `Remote` shares state allocated with the
    /// engine.
    #[must_use]
    pub fn remote(&self) -> Remote {
        Remote { shared: Arc::clone(&self.remote) }
    }

    /// Starts a multishot accept stream on `target`.
    ///
    /// On Linux `io_uring`, uses `IORING_OP_ACCEPT` with
    /// `IORING_ACCEPT_MULTISHOT` (transparently falling back to single-shot
    /// re-arming if the kernel returns `EINVAL` or the opcode is declined). On
    /// readiness backends and the Windows completion port, transparently
    /// re-arms single-shot `Accept`
    /// operations while delivering events through [`next_stream_event`](Self::next_stream_event)
    /// and [`wait_stream_event`](Self::wait_stream_event).
    ///
    /// If `setup` is provided, its [`AcceptSetup`] options are applied to each
    /// accepted socket before delivery.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::Unsupported`] if no active primary accepts connections.
    /// * [`ErrorKind::BadDescriptor`] if `target` names an unregistered descriptor.
    /// * [`ErrorKind::Busy`] if the engine slot table or completion-queue
    ///   headroom is exhausted.
    /// * OS errors from duplicating a borrowed descriptor or starting accept.
    pub fn submit_accept_stream<'fd>(
        &mut self,
        target: TargetDescriptor<'env, 'fd>,
        setup: Option<AcceptSetup>,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let try_native = self.drivers.primary().supports(SyscallOpKind::AcceptMultishot);
        if !try_native && !self.drivers.primary().supports(SyscallOpKind::Accept) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let resolved = resolve(&self.files, target)?;
        self.has_cq_headroom(0, 1).ok_or(Error::new(ErrorKind::Busy))?;
        let (index, generation) = {
            let Some(vacant) = self.slots.vacant() else {
                return Err(Error::new(ErrorKind::Busy));
            };
            vacant.key()
        };
        let Ok(slot) = u24::try_new(index) else {
            return Err(Error::new(ErrorKind::Busy));
        };
        let held = resolved.persist()?;
        let reg_id = match target {
            TargetDescriptor::Registered(id) => Some(ResourceId::new(id.index, id.generation)),
            TargetDescriptor::Borrowed(_) => None,
        };
        let registered = reg_id.and_then(|id| self.files.get(id.index, id.generation));
        let stream_target = Target { descriptor: held.borrow(), registered };

        let mut mode = None;
        if try_native {
            let cookie =
                CompletionCookie::for_slot(SyscallOpKind::AcceptMultishot, slot, generation);
            match self
                .drivers
                .primary_mut()
                .start(cookie, &Request::AcceptMultishot { target: stream_target })
            {
                Start::Accepted => mode = Some(StreamMode::NativeAccept),
                Start::Declined => {}
                Start::Rejected(error) => return Err(error),
            }
        }
        if mode.is_none() {
            let cookie = CompletionCookie::for_slot(SyscallOpKind::Accept, slot, generation);
            match self
                .drivers
                .primary_mut()
                .start(cookie, &Request::Accept { target: stream_target })
            {
                Start::Accepted => mode = Some(StreamMode::FallbackAccept { in_flight: true }),
                Start::Declined => return Err(Error::new(ErrorKind::Unsupported)),
                Start::Rejected(error) => return Err(error),
            }
        }
        let Some(mode) = mode else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let per_kind = (setup, ZeroRead::EndOfStream);
        self.insert_stream_slot(
            StreamKind::Accept,
            mode,
            held,
            reg_id,
            per_kind,
            (slot, generation),
        )
    }

    /// Starts a multishot receive stream on `target` using the configured
    /// stream buffers ([`Config::stream_buffers`]).
    ///
    /// On Linux `io_uring` with a registered provided buffer ring, issues
    /// `IORING_OP_RECV` with `IORING_RECV_MULTISHOT | IOSQE_BUFFER_SELECT` and
    /// transparently falls back to single-shot `Recv` over an internal stream
    /// buffer pool on `EINVAL` or unsupported backends.
    ///
    /// On a message socket (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_RDM`) an empty
    /// message is an empty [`StreamItem::Recv`] and the stream goes on; on
    /// anything else, `SOCK_SEQPACKET` included, a zero-byte receive ends
    /// the stream with `Completed(0)` (`docs/quirks.md`).
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::Unsupported`] if no active primary supports receives,
    ///   or `target` was registered with `Engine::register_for_rio`.
    /// * [`ErrorKind::InvalidInput`] if [`Config::stream_buffers`] is `0`.
    /// * [`ErrorKind::BadDescriptor`] if `target` names an unregistered descriptor.
    /// * [`ErrorKind::Busy`] if the slot table, stream buffer pool, or CQ headroom
    ///   is exhausted.
    pub fn submit_recv_stream<'fd>(
        &mut self,
        target: TargetDescriptor<'env, 'fd>,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        self.submit_data_stream(target, StreamKind::Recv)
    }

    /// Starts a bounded multishot read stream on a pollable `target` (such as a
    /// pipe, FIFO or socket) backed by the engine's provided buffer pool.
    ///
    /// On Linux `io_uring` (6.7+) with a kernel provided buffer ring, uses
    /// `IORING_OP_READ_MULTISHOT`; on earlier kernels and readiness/IOCP
    /// primaries, falls back transparently to bounded single-shot `Read`
    /// re-arming with the same buffer lease and termination contract.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::Unsupported`] if the primary driver supports neither
    ///   multishot nor single-shot reads (for example, a pool-only engine).
    /// * [`ErrorKind::InvalidInput`] if [`Config::stream_buffers`] is `0`.
    /// * [`ErrorKind::BadDescriptor`] if `target` names an unregistered descriptor.
    /// * [`ErrorKind::Busy`] if the slot table, stream buffer pool, or CQ headroom
    ///   is exhausted.
    pub fn submit_read_stream<'fd>(
        &mut self,
        target: TargetDescriptor<'env, 'fd>,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        self.submit_data_stream(target, StreamKind::Read)
    }

    fn submit_data_stream<'fd>(
        &mut self,
        target: TargetDescriptor<'env, 'fd>,
        kind: StreamKind,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let (native_kind, single_kind) = match kind {
            StreamKind::Read => (SyscallOpKind::ReadMultishot, SyscallOpKind::Read),
            StreamKind::Accept | StreamKind::Recv => {
                (SyscallOpKind::RecvMultishot, SyscallOpKind::Recv)
            }
        };
        let try_native = self.drivers.primary().supports(native_kind)
            && self.drivers.primary().pbuf_bgid().is_some();
        if !try_native && !self.drivers.primary().supports(single_kind) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        (self.stream_buffers != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let resolved = resolve(&self.files, target)?;
        // RIO serves no stream: its receives need slab buffers.
        if let Some(registered) = resolved.registered {
            refuse_rio(registered.attachment)?;
        }
        self.has_cq_headroom(0, 1).ok_or(Error::new(ErrorKind::Busy))?;
        let (index, generation) = {
            let Some(vacant) = self.slots.vacant() else {
                return Err(Error::new(ErrorKind::Busy));
            };
            vacant.key()
        };
        let Ok(slot) = u24::try_new(index) else {
            return Err(Error::new(ErrorKind::Busy));
        };
        let held = resolved.persist()?;
        // Asked before any backend starts, so nothing in flight can be
        // orphaned by it; it cannot fail (an unknown type ends at zero).
        let zero_read = crate::sys::os::zero_read(held.borrow());
        let reg_id = match target {
            TargetDescriptor::Registered(id) => Some(ResourceId::new(id.index, id.generation)),
            TargetDescriptor::Borrowed(_) => None,
        };
        let mut mode = None;
        if try_native && let Some(bgid) = self.drivers.primary().pbuf_bgid() {
            let registered = reg_id.and_then(|id| self.files.get(id.index, id.generation));
            let stream_target = Target { descriptor: held.borrow(), registered };
            let cookie = CompletionCookie::for_slot(native_kind, slot, generation);
            let request = match kind {
                StreamKind::Read => Request::ReadMultishot { target: stream_target, bgid },
                StreamKind::Accept | StreamKind::Recv => {
                    Request::RecvMultishot { target: stream_target, bgid }
                }
            };
            match self.drivers.primary_mut().start(cookie, &request) {
                Start::Accepted => mode = Some(StreamMode::NativeRecv),
                Start::Declined => {}
                Start::Rejected(error) => return Err(error),
            }
        }
        if mode.is_none() {
            mode = Some(self.start_fallback_recv_stream(kind, slot, generation, &held, reg_id)?);
        }
        let Some(mode) = mode else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let per_kind = (None, zero_read);
        self.insert_stream_slot(kind, mode, held, reg_id, per_kind, (slot, generation))
    }

    /// Requests cancellation of an active multishot stream.
    ///
    /// Consumes the running ticket so cancellation cannot be requested twice.
    /// The stream continues emitting any already-completed events until its
    /// final `more == false` event arrives through
    /// [`next_stream_event`](Self::next_stream_event) or
    /// [`wait_stream_event`](Self::wait_stream_event).
    pub fn cancel_stream(
        &mut self,
        ticket: StreamTicket<'env, StreamRunning>,
    ) -> StreamTicket<'env, StreamCanceling> {
        self.request_stream_cancel(ticket.slot(), ticket.generation());
        ticket.into_canceling()
    }

    /// Returns the next ready event from any active multishot stream without
    /// blocking, or `None` if no stream event is ready.
    pub fn next_stream_event(&mut self) -> Option<StreamEvent<'_, 'env>> {
        let output = self.next_stream_output()?;
        Some(self.materialize_stream_event(output))
    }

    /// Blocks until a multishot stream event is ready, returning `Ok(None)`
    /// when no streams are active and none have buffered events.
    ///
    /// # Errors
    ///
    /// If waiting on the primary driver fails.
    pub fn wait_stream_event(&mut self) -> Result<Option<StreamEvent<'_, 'env>>, Error> {
        let Some(output) = self.wait_stream_output()? else {
            return Ok(None);
        };
        Ok(Some(self.materialize_stream_event(output)))
    }

    fn insert_stream_slot(
        &mut self,
        kind: StreamKind,
        mode: StreamMode,
        held: HeldDescriptor,
        reg_id: Option<ResourceId<'static>>,
        (setup, zero_read): (Option<AcceptSetup>, ZeroRead),
        key: (u24, u16),
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let Some(vacant) = self.slots.vacant() else {
            return Err(Error::new(ErrorKind::Busy));
        };
        debug_assert_eq!(vacant.key(), (key.0.value(), key.1));
        if let Some(id) = reg_id
            && let Some(registered) = self.files.get_mut(id.index, id.generation)
        {
            registered.flights = registered.flights.saturating_add(1);
        }
        let on = [reg_id, None];
        let phase = FlightPhase::Stream(StreamState {
            waiter: None,
            claim: None,
            kind,
            mode,
            target: held,
            registered: reg_id,
            setup,
            zero_read,
            canceling: false,
            items_delivered: 0,
            pending_error: None,
        });
        let backend = self.drivers.primary().backend();
        vacant.insert(Flight { backend, phase, hold: [None, None], on, graph: None });
        self.active_streams = self.active_streams.saturating_add(1);
        Ok(StreamTicket::new(key.0, key.1, kind))
    }

    fn start_fallback_recv_stream(
        &mut self,
        kind: StreamKind,
        slot: u24,
        generation: u16,
        held: &HeldDescriptor,
        reg_id: Option<ResourceId<'static>>,
    ) -> Result<StreamMode, Error> {
        let (buf_id, raw) = {
            if self.stream_pool.is_none() {
                self.stream_pool =
                    Some(StreamBufPool::new(self.stream_buffers, self.stream_buffer_size)?);
            }
            let Some(pool) = self.stream_pool.as_ref() else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            pool.stage_recv()?
        };
        let registered = reg_id.and_then(|id| self.files.get(id.index, id.generation));
        let stream_target = Target { descriptor: held.borrow(), registered };
        let cookie = CompletionCookie::for_slot(fallback_data_op_kind(kind), slot, generation);
        let request = fallback_data_request(kind, stream_target, raw);
        match self.drivers.primary_mut().start(cookie, &request) {
            Start::Accepted => {
                Ok(StreamMode::FallbackRecv { staged_buf: Some(buf_id), needs_rearm: false })
            }
            Start::Declined => {
                if let Some(pool) = &self.stream_pool {
                    pool.abort_staged(buf_id).ok();
                }
                Err(Error::new(ErrorKind::Unsupported))
            }
            Start::Rejected(error) => {
                if let Some(pool) = &self.stream_pool {
                    pool.abort_staged(buf_id).ok();
                }
                Err(error)
            }
        }
    }

    fn wait_stream_output(&mut self) -> Result<Option<PendingStreamOutput>, Error> {
        loop {
            if let Some(output) = self.next_stream_output() {
                return Ok(Some(output));
            }
            if !self.has_deliverable_stream_event() && !self.has_unclaimed_stream() {
                return Ok(None);
            }
            if self.drivers.primary().backend().is_none() {
                return Ok(None);
            }
            self.drivers.primary_mut().poll(&mut self.incoming, Wait::Yes)?;
            self.sort_incoming();
        }
    }

    fn next_stream_output(&mut self) -> Option<PendingStreamOutput> {
        loop {
            self.progress_stream_graphs();
            self.rearm_fallback_streams();
            if let out @ Some(_) = self.drain_stream_ready() {
                return out;
            }
            self.collect();
            if !self.has_deliverable_stream_event() {
                return None;
            }
        }
    }

    /// Takes the first ready event of a stream no repeater claims; a
    /// claimed stream's events wait, in order, for its repeater.
    fn drain_stream_ready(&mut self) -> Option<PendingStreamOutput> {
        let mut at = 0;
        while let Some(event) = self.stream_ready.get(at) {
            if self.stream_claimed(event.cookie) {
                at = at.saturating_add(1);
                continue;
            }
            let event = self.stream_ready.remove(at)?;
            if let Some(output) = self.step_stream_event(event) {
                return Some(output);
            }
        }
        None
    }

    /// Whether a repeater holds the items of the stream `cookie` names.
    fn stream_claimed(&self, cookie: CompletionCookie) -> bool {
        matches!(
            self.slots.get(cookie.slot().value(), cookie.generation()),
            Some(Flight { phase: FlightPhase::Stream(state), .. }) if state.claim.is_some()
        )
    }

    /// Whether a ready event belongs to a stream no repeater claims.
    fn has_deliverable_stream_event(&self) -> bool {
        self.stream_ready.iter().any(|event| !self.stream_claimed(event.cookie))
    }

    /// Whether a live stream is not claimed by a repeater, so waiting for
    /// a stream event can end.
    fn has_unclaimed_stream(&self) -> bool {
        if self.active_streams == 0 {
            return false;
        }
        if self.repeaters.as_ref().is_none_or(Slots::is_empty) {
            return true;
        }
        self.slots.iter().any(|(_, _, flight)| {
            matches!(&flight.phase, FlightPhase::Stream(state) if state.claim.is_none())
        })
    }

    fn materialize_stream_event(&self, output: PendingStreamOutput) -> StreamEvent<'_, 'env> {
        let item = match output.item {
            PendingStreamItem::Accept(fd) => StreamItem::Accept(fd),
            PendingStreamItem::Recv(buffer) => {
                self.lease_received_buffer(buffer).map_or(StreamItem::Ended, StreamItem::Recv)
            }
            PendingStreamItem::Ended => StreamItem::Ended,
        };
        match (output.more, output.terminal) {
            (true, _) => StreamEvent::next(output.id, item),
            (false, Some(outcome)) => StreamEvent::finish(output.id, item, outcome),
            (false, None) => StreamEvent::ended(output.id, TerminalOutcome::Completed(0)),
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "each selected buffer can be claimed only once"
    )]
    fn lease_received_buffer(&self, buffer: ReceivedBuffer) -> Option<StreamBuf<'_, 'env>> {
        match buffer {
            #[cfg(target_os = "linux")]
            ReceivedBuffer::Ring { buf_id, len }
                if let Some(ring) = self.drivers.primary().pbuf_ring()
                    // SAFETY: the kernel selected `buf_id` in this slot's CQE
                    // with `len` received bytes and has not received it back.
                    && let Ok(leased) = unsafe { ring.checkout(buf_id, len) } =>
            {
                Some(StreamBuf::from_leased(leased))
            }
            ReceivedBuffer::Pool { buf_id, len }
                if let Some(pool) = &self.stream_pool
                    // SAFETY: the fallback single-shot receive into `buf_id`
                    // completed with `len` bytes and no driver holds it anymore.
                    && let Ok(leased) = unsafe { pool.commit_staged(buf_id, len) } =>
            {
                Some(StreamBuf::from_leased(leased))
            }
            ReceivedBuffer::Empty => Some(StreamBuf::empty()),
            // The lease could not be taken: give the buffer back rather than
            // leave it counted as leased, which would keep the pool's slab
            // mapped for good when the pool drops.
            ReceivedBuffer::Ring { buf_id, .. } => {
                self.recycle_ring_buf(buf_id);
                None
            }
            ReceivedBuffer::Pool { buf_id, .. } => {
                if let Some(pool) = &self.stream_pool {
                    pool.abort_staged(buf_id).ok();
                }
                None
            }
        }
    }

    fn request_stream_cancel(&mut self, index: u32, generation: u16) {
        let Some(slot) = u24::try_new(index).ok() else {
            return;
        };
        let Some(flight) = self.slots.get_mut(index, generation) else {
            return;
        };
        let FlightPhase::Stream(state) = &mut flight.phase else {
            return;
        };
        if state.canceling {
            return;
        }
        state.canceling = true;
        let cookie_kind = stream_cookie_kind(state.kind, state.mode);
        let cookie = CompletionCookie::for_slot(cookie_kind, slot, generation);
        let needs_synthetic_cancel = match state.mode {
            StreamMode::NativeAccept | StreamMode::NativeRecv => false,
            StreamMode::FallbackAccept { in_flight } => !in_flight,
            StreamMode::FallbackRecv { needs_rearm, .. } => needs_rearm,
        };
        if needs_synthetic_cancel {
            self.stream_ready.push_back(Event::canceled(cookie));
        } else {
            self.drivers.primary_mut().cancel(cookie);
        }
    }

    fn rearm_fallback_streams(&mut self) {
        loop {
            if self.stream_pool.as_ref().is_none_or(|p| p.available_count() == 0) {
                return;
            }
            let next = self
                .slots
                .iter()
                .filter(|(_, _, flight)| Self::is_rearmable_recv(flight))
                .map(|(index, generation, _)| (index, generation))
                .next();
            let Some((index, generation)) = next else {
                return;
            };
            self.rearm_single_recv(index, generation);
        }
    }

    const fn is_rearmable_recv(flight: &Flight<'_, S>) -> bool {
        let FlightPhase::Stream(ref state) = flight.phase else {
            return false;
        };
        matches!(state.mode, StreamMode::FallbackRecv { needs_rearm: true, .. }) && !state.canceling
    }

    fn rearm_single_recv(&mut self, index: u32, generation: u16) {
        let Some(slot) = u24::try_new(index).ok() else {
            return;
        };
        let Some(pool) = self.stream_pool.as_ref() else {
            return;
        };
        let Ok((buf_id, raw)) = pool.stage_recv() else {
            return;
        };
        let (cookie, started) = {
            let Some(flight) = self.slots.get(index, generation) else {
                pool.abort_staged(buf_id).ok();
                return;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                pool.abort_staged(buf_id).ok();
                return;
            };
            let cookie =
                CompletionCookie::for_slot(fallback_data_op_kind(state.kind), slot, generation);
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            let request = fallback_data_request(state.kind, target, raw);
            (cookie, self.drivers.primary_mut().start(cookie, &request))
        };
        match started {
            Start::Accepted
                if let Some(flight) = self.slots.get_mut(index, generation)
                    && let FlightPhase::Stream(state) = &mut flight.phase =>
            {
                state.mode =
                    StreamMode::FallbackRecv { staged_buf: Some(buf_id), needs_rearm: false };
            }
            Start::Accepted => {}
            Start::Declined | Start::Rejected(_) => {
                if let Some(pool) = self.stream_pool.as_ref() {
                    pool.abort_staged(buf_id).ok();
                }
                if let Some(flight) = self.slots.get_mut(index, generation)
                    && let FlightPhase::Stream(state) = &mut flight.phase
                {
                    state.mode = StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false };
                }
                let err = match started {
                    Start::Rejected(error) => error,
                    Start::Declined | Start::Accepted => Error::new(ErrorKind::Unsupported),
                };
                self.stream_ready.push_back(Event::new(cookie, Err(err)));
            }
        }
    }

    fn remove_stream_slot(&mut self, index: u32, generation: u16) {
        if let Some(flight) = self.slots.remove(index, generation) {
            uncount_flights(&mut self.files, flight.on);
            self.active_streams = self.active_streams.saturating_sub(1);
        }
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unused_self,
            clippy::missing_const_for_fn,
            reason = "only io_uring has a provided buffer ring"
        )
    )]
    fn recycle_ring_buf(&self, buf_id: u16) {
        #[cfg(target_os = "linux")]
        if let Some(ring) = self.drivers.primary().pbuf_ring()
            // SAFETY: `buf_id` arrived in an `io_uring` CQE with no data to
            // hand out; dropping the lease immediately returns `buf_id` to
            // the kernel ring.
            && let Ok(leased) = unsafe { ring.checkout(buf_id, 0) }
        {
            drop(leased);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = buf_id;
    }

    fn step_stream_event(&mut self, event: Event) -> Option<PendingStreamOutput> {
        let (index, generation) = (event.cookie.slot().value(), event.cookie.generation());
        let (kind, mode) = {
            let flight = self.slots.get(index, generation)?;
            let FlightPhase::Stream(ref state) = flight.phase else {
                return None;
            };
            (state.kind, state.mode)
        };
        let id = StreamId::new(event.cookie.slot(), generation, kind);
        match mode {
            StreamMode::NativeAccept => self.step_native_accept(index, generation, id, event),
            StreamMode::NativeRecv => self.step_native_recv(index, generation, id, event),
            StreamMode::FallbackAccept { .. } => {
                self.step_fallback_accept(index, generation, id, event)
            }
            StreamMode::FallbackRecv { .. } => {
                self.step_fallback_recv(index, generation, id, event)
            }
        }
    }

    fn step_native_accept(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        event: Event,
    ) -> Option<PendingStreamOutput> {
        let (canceling, items_delivered, setup) = {
            let flight = self.slots.get(index, generation)?;
            let FlightPhase::Stream(ref state) = flight.phase else {
                return None;
            };
            (state.canceling, state.items_delivered, state.setup)
        };
        if !event.more
            && items_delivered == 0
            && !canceling
            && matches!(event.result, Err(error) if error.kind() == ErrorKind::InvalidInput)
            && self.try_fallback_accept_from_native(index, generation)
        {
            return None;
        }
        match event.result {
            Ok(raw) => {
                // SAFETY: `io_uring` accepted a brand new descriptor in `raw`.
                let Some(fd) = (unsafe { crate::sys::os::adopt(raw) }) else {
                    return self.finish_stream_error(
                        index,
                        generation,
                        id,
                        event.more,
                        Error::new(ErrorKind::InvalidInput),
                    );
                };
                if let Some(setup) = setup
                    && let Err(error) = crate::options::apply_accept(borrow_descriptor(&fd), &setup)
                {
                    drop(fd);
                    return self.finish_stream_error(index, generation, id, event.more, error);
                }
                if let Some(flight) = self.slots.get_mut(index, generation)
                    && let FlightPhase::Stream(state) = &mut flight.phase
                {
                    state.items_delivered = state.items_delivered.saturating_add(1);
                }
                if !event.more {
                    self.remove_stream_slot(index, generation);
                }
                Some(PendingStreamOutput {
                    id,
                    more: event.more,
                    terminal: (!event.more).then_some(TerminalOutcome::Completed(0)),
                    item: PendingStreamItem::Accept(fd),
                })
            }
            Err(error) => self.finish_stream_error(index, generation, id, event.more, error),
        }
    }

    fn step_native_recv(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        event: Event,
    ) -> Option<PendingStreamOutput> {
        let (canceling, items_delivered, zero_read) = {
            let flight = self.slots.get(index, generation)?;
            let FlightPhase::Stream(ref state) = flight.phase else {
                return None;
            };
            (state.canceling, state.items_delivered, state.zero_read)
        };
        if !event.more
            && items_delivered == 0
            && !canceling
            && matches!(event.result, Err(error) if error.kind() == ErrorKind::InvalidInput)
            && self.try_fallback_recv_from_native(index, generation)
        {
            return None;
        }
        match event.result {
            Ok(0) if zero_read == ZeroRead::EmptyMessage => {
                if let Some(buf_id) = event.buf_id {
                    self.recycle_ring_buf(buf_id);
                }
                Some(self.native_empty_message(index, generation, id, event.more, canceling))
            }
            Ok(0) => {
                if let Some(buf_id) = event.buf_id {
                    self.recycle_ring_buf(buf_id);
                }
                if event.more {
                    None
                } else {
                    self.remove_stream_slot(index, generation);
                    Some(PendingStreamOutput {
                        id,
                        more: false,
                        terminal: Some(TerminalOutcome::Completed(0)),
                        item: PendingStreamItem::Ended,
                    })
                }
            }
            Ok(bytes) => {
                let Some(buf_id) = event.buf_id else {
                    return self.finish_stream_error(
                        index,
                        generation,
                        id,
                        event.more,
                        Error::new(ErrorKind::InvalidInput),
                    );
                };
                if let Some(flight) = self.slots.get_mut(index, generation)
                    && let FlightPhase::Stream(state) = &mut flight.phase
                {
                    state.items_delivered = state.items_delivered.saturating_add(1);
                }
                if !event.more {
                    self.remove_stream_slot(index, generation);
                }
                Some(PendingStreamOutput {
                    id,
                    more: event.more,
                    terminal: (!event.more).then_some(TerminalOutcome::Completed(bytes)),
                    item: PendingStreamItem::Recv(ReceivedBuffer::Ring {
                        buf_id,
                        len: usize_from(bytes),
                    }),
                })
            }
            Err(error) => {
                if let Some(buf_id) = event.buf_id {
                    self.recycle_ring_buf(buf_id);
                }
                self.finish_stream_error(index, generation, id, event.more, error)
            }
        }
    }

    /// An empty message on a native receive stream: one event for the
    /// caller, never a silent re-arm, so a descriptor that keeps reading
    /// zero bytes paces with the caller instead of spinning in
    /// [`wait_stream_event`](Self::wait_stream_event).
    ///
    /// `io_uring` ends a multishot receive on a zero-byte result (observed:
    /// `more == false`, no buffer selected), so unless the stream is being
    /// cancelled it is started again under the same cookie; a failed start
    /// queues its error as the stream's terminal event.
    fn native_empty_message(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        more: bool,
        canceling: bool,
    ) -> PendingStreamOutput {
        if let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.items_delivered = state.items_delivered.saturating_add(1);
        }
        let item = PendingStreamItem::Recv(ReceivedBuffer::Empty);
        if more {
            return PendingStreamOutput { id, more: true, terminal: None, item };
        }
        if canceling {
            self.remove_stream_slot(index, generation);
            return PendingStreamOutput {
                id,
                more: false,
                terminal: Some(TerminalOutcome::Completed(0)),
                item,
            };
        }
        self.rearm_native_recv(index, generation);
        PendingStreamOutput { id, more: true, terminal: None, item }
    }

    /// Starts the native multishot receive of a stream whose last one
    /// ended; falls back to single-shot receives where it declines, and
    /// queues the error as the stream's terminal event where neither
    /// starts.
    fn rearm_native_recv(&mut self, index: u32, generation: u16) {
        let Some(slot) = u24::try_new(index).ok() else {
            return;
        };
        let (cookie, started) = {
            let Some(flight) = self.slots.get(index, generation) else {
                return;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                return;
            };
            let native_kind = match state.kind {
                StreamKind::Read => SyscallOpKind::ReadMultishot,
                StreamKind::Accept | StreamKind::Recv => SyscallOpKind::RecvMultishot,
            };
            let cookie = CompletionCookie::for_slot(native_kind, slot, generation);
            let started = match self.drivers.primary().pbuf_bgid() {
                Some(bgid) => {
                    let registered =
                        state.registered.and_then(|id| self.files.get(id.index, id.generation));
                    let target = Target { descriptor: state.target.borrow(), registered };
                    let request = native_data_request(state.kind, target, bgid);
                    self.drivers.primary_mut().start(cookie, &request)
                }
                None => Start::Declined,
            };
            (cookie, started)
        };
        let error = match started {
            Start::Accepted => return,
            Start::Declined if self.try_fallback_recv_from_native(index, generation) => return,
            Start::Declined => Error::new(ErrorKind::Unsupported),
            Start::Rejected(error) => error,
        };
        self.stream_ready.push_back(Event::new(cookie, Err(error)));
    }

    fn step_fallback_accept(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        event: Event,
    ) -> Option<PendingStreamOutput> {
        let Ok(raw) = event.result else {
            let err = event.result.err().unwrap_or_else(|| Error::new(ErrorKind::Other));
            return self.finish_stream_error(index, generation, id, false, err);
        };
        // SAFETY: fallback `Accept` returned a newly created socket in `raw`.
        let Some(fd) = (unsafe { crate::sys::os::adopt(raw) }) else {
            return self.finish_stream_error(
                index,
                generation,
                id,
                false,
                Error::new(ErrorKind::InvalidInput),
            );
        };
        let (canceling, setup) = {
            let flight = self.slots.get(index, generation)?;
            let FlightPhase::Stream(ref state) = flight.phase else {
                return None;
            };
            (state.canceling, state.setup)
        };
        if let Some(setup) = setup
            && let Err(error) = crate::options::apply_accept(borrow_descriptor(&fd), &setup)
        {
            drop(fd);
            return self.finish_stream_error(index, generation, id, false, error);
        }
        if let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.items_delivered = state.items_delivered.saturating_add(1);
        }
        let item = PendingStreamItem::Accept(fd);
        if canceling {
            self.remove_stream_slot(index, generation);
            return Some(PendingStreamOutput {
                id,
                more: false,
                terminal: Some(TerminalOutcome::Completed(0)),
                item,
            });
        }
        self.rearm_fallback_accept(index, generation);
        Some(PendingStreamOutput { id, more: true, terminal: None, item })
    }

    /// Starts the next single-shot accept of a fallback accept stream; a
    /// failed start is queued as the stream's terminal event, after the
    /// connection already accepted, as
    /// [`rearm_fallback_recv_after_data`](Self::rearm_fallback_recv_after_data)
    /// does for receives.
    fn rearm_fallback_accept(&mut self, index: u32, generation: u16) {
        let Some(slot) = u24::try_new(index).ok() else {
            return;
        };
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Accept, slot, generation);
        let started = {
            let Some(flight) = self.slots.get(index, generation) else {
                return;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                return;
            };
            let registered =
                state.registered.and_then(|rid| self.files.get(rid.index, rid.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            self.drivers.primary_mut().start(cookie, &Request::Accept { target })
        };
        let in_flight = matches!(started, Start::Accepted);
        if let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.mode = StreamMode::FallbackAccept { in_flight };
        }
        let error = match started {
            Start::Accepted => return,
            Start::Declined => Error::new(ErrorKind::Unsupported),
            Start::Rejected(error) => error,
        };
        self.stream_ready.push_back(Event::new(cookie, Err(error)));
    }

    fn step_fallback_recv(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        event: Event,
    ) -> Option<PendingStreamOutput> {
        let (prev_buf, canceling, zero_read) = {
            let flight = self.slots.get_mut(index, generation)?;
            let FlightPhase::Stream(state) = &mut flight.phase else {
                return None;
            };
            let prev = if let StreamMode::FallbackRecv { staged_buf, .. } = &mut state.mode {
                staged_buf.take()
            } else {
                None
            };
            (prev, state.canceling, state.zero_read)
        };
        let (bytes, item) = match event.result {
            Ok(0) if zero_read == ZeroRead::EmptyMessage => {
                // The staged buffer holds nothing: give it back now rather
                // than pin it for an empty item.
                if let Some(buf_id) = prev_buf
                    && let Some(pool) = self.stream_pool.as_ref()
                {
                    pool.abort_staged(buf_id).ok();
                }
                (0, PendingStreamItem::Recv(ReceivedBuffer::Empty))
            }
            Ok(n) if n > 0 => {
                let Some(buf_id) = prev_buf else {
                    return self.finish_stream_error(
                        index,
                        generation,
                        id,
                        false,
                        Error::new(ErrorKind::InvalidInput),
                    );
                };
                (n, PendingStreamItem::Recv(ReceivedBuffer::Pool { buf_id, len: usize_from(n) }))
            }
            Ok(_) => {
                if let Some(buf_id) = prev_buf
                    && let Some(pool) = self.stream_pool.as_ref()
                {
                    pool.abort_staged(buf_id).ok();
                }
                self.remove_stream_slot(index, generation);
                return Some(PendingStreamOutput {
                    id,
                    more: false,
                    terminal: Some(TerminalOutcome::Completed(0)),
                    item: PendingStreamItem::Ended,
                });
            }
            Err(error) => {
                if let Some(buf_id) = prev_buf
                    && let Some(pool) = self.stream_pool.as_ref()
                {
                    pool.abort_staged(buf_id).ok();
                }
                return self.finish_stream_error(index, generation, id, false, error);
            }
        };
        if canceling {
            self.remove_stream_slot(index, generation);
            return Some(PendingStreamOutput {
                id,
                more: false,
                terminal: Some(TerminalOutcome::Completed(bytes)),
                item,
            });
        }
        let next_mode = self.rearm_fallback_recv_after_data(index, generation);
        if let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.items_delivered = state.items_delivered.saturating_add(1);
            state.mode = next_mode;
        }
        Some(PendingStreamOutput { id, more: true, terminal: None, item })
    }

    fn rearm_fallback_recv_after_data(&mut self, index: u32, generation: u16) -> StreamMode {
        let Some(pool) = self.stream_pool.as_ref() else {
            return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: true };
        };
        let Ok((next_buf, raw)) = pool.stage_recv() else {
            return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: true };
        };
        let Some(slot) = u24::try_new(index).ok() else {
            pool.abort_staged(next_buf).ok();
            return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: true };
        };
        let (cookie, started) = {
            let Some(flight) = self.slots.get(index, generation) else {
                pool.abort_staged(next_buf).ok();
                return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false };
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                pool.abort_staged(next_buf).ok();
                return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false };
            };
            let cookie =
                CompletionCookie::for_slot(fallback_data_op_kind(state.kind), slot, generation);
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            let request = fallback_data_request(state.kind, target, raw);
            (cookie, self.drivers.primary_mut().start(cookie, &request))
        };
        match started {
            Start::Accepted => {
                StreamMode::FallbackRecv { staged_buf: Some(next_buf), needs_rearm: false }
            }
            Start::Declined | Start::Rejected(_) => {
                if let Some(pool) = self.stream_pool.as_ref() {
                    pool.abort_staged(next_buf).ok();
                }
                let err = match started {
                    Start::Rejected(error) => error,
                    Start::Declined | Start::Accepted => Error::new(ErrorKind::Unsupported),
                };
                self.stream_ready.push_back(Event::new(cookie, Err(err)));
                StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false }
            }
        }
    }

    fn try_fallback_accept_from_native(&mut self, index: u32, generation: u16) -> bool {
        let Some(slot) = u24::try_new(index).ok() else {
            return false;
        };
        let started = {
            let Some(flight) = self.slots.get(index, generation) else {
                return false;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                return false;
            };
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            let cookie = CompletionCookie::for_slot(SyscallOpKind::Accept, slot, generation);
            self.drivers.primary_mut().start(cookie, &Request::Accept { target })
        };
        if matches!(started, Start::Accepted)
            && let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.mode = StreamMode::FallbackAccept { in_flight: true };
            return true;
        }
        false
    }

    fn try_fallback_recv_from_native(&mut self, index: u32, generation: u16) -> bool {
        let Some(slot) = u24::try_new(index).ok() else {
            return false;
        };
        if self.stream_buffers == 0 {
            return false;
        }
        if self.stream_pool.is_none() {
            let Ok(pool) = StreamBufPool::new(self.stream_buffers, self.stream_buffer_size) else {
                return false;
            };
            self.stream_pool = Some(pool);
        }
        let Some((buf_id, raw)) = self.stream_pool.as_ref().and_then(|p| p.stage_recv().ok())
        else {
            return false;
        };
        let started = {
            let Some(flight) = self.slots.get(index, generation) else {
                return false;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                return false;
            };
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            let cookie =
                CompletionCookie::for_slot(fallback_data_op_kind(state.kind), slot, generation);
            let request = fallback_data_request(state.kind, target, raw);
            self.drivers.primary_mut().start(cookie, &request)
        };
        if matches!(started, Start::Accepted)
            && let Some(flight) = self.slots.get_mut(index, generation)
            && let FlightPhase::Stream(state) = &mut flight.phase
        {
            state.mode = StreamMode::FallbackRecv { staged_buf: Some(buf_id), needs_rearm: false };
            return true;
        }
        if let Some(pool) = self.stream_pool.as_ref() {
            pool.abort_staged(buf_id).ok();
        }
        false
    }

    fn finish_stream_error(
        &mut self,
        index: u32,
        generation: u16,
        id: StreamId,
        more: bool,
        error: Error,
    ) -> Option<PendingStreamOutput> {
        if more {
            if let Some(flight) = self.slots.get_mut(index, generation)
                && let FlightPhase::Stream(state) = &mut flight.phase
                && state.pending_error.is_none()
            {
                state.pending_error = Some(error);
            }
            self.request_stream_cancel(index, generation);
            return None;
        }
        let pending = self.slots.get_mut(index, generation).and_then(|flight| {
            let FlightPhase::Stream(state) = &mut flight.phase else {
                return None;
            };
            state.pending_error.take()
        });
        self.remove_stream_slot(index, generation);
        let final_err = pending.unwrap_or(error);
        let outcome = if final_err.kind() == ErrorKind::Canceled {
            TerminalOutcome::Canceled(CancelEffect::NoEffect)
        } else {
            TerminalOutcome::Failed { error: final_err, effect: FailureEffect::NoEffect }
        };
        Some(PendingStreamOutput {
            id,
            more: false,
            terminal: Some(outcome),
            item: PendingStreamItem::Ended,
        })
    }

    fn finish(&mut self, event: Event) -> Option<Completion<S>> {
        enum FinishMode {
            Normal,
            Bounce,
            Resolved,
        }
        let cookie = event.cookie;
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        let mode = {
            let Some(flight) = self.slots.get(index, generation) else {
                debug_assert!(false, "completion for an unknown operation: {cookie:?}");
                return None;
            };
            match &flight.phase {
                FlightPhase::Running(Held::TransferBounce(_))
                | FlightPhase::Canceling(Held::TransferBounce(_)) => FinishMode::Bounce,
                FlightPhase::Resolved(..) => FinishMode::Resolved,
                FlightPhase::Stream(_) => return None,
                FlightPhase::Pending(_)
                | FlightPhase::Running(_)
                | FlightPhase::Canceling(_)
                | FlightPhase::FusedPartner { .. }
                | FlightPhase::VectoredPartner { .. } => FinishMode::Normal,
            }
        };
        match mode {
            FinishMode::Bounce => return self.finish_bounce(event),
            FinishMode::Resolved => {
                let flight = self.slots.remove(index, generation)?;
                uncount_flights(&mut self.files, flight.on);
                let FlightPhase::Resolved(outcome, done) = flight.phase else {
                    return None;
                };
                return Some(Completion { cookie, outcome, done });
            }
            FinishMode::Normal => {}
        }
        let mut flight = self.slots.remove(index, generation)?;
        uncount_flights(&mut self.files, flight.on);
        let accept_setup = Self::accept_setup_of(&flight.phase);
        let member = flight.graph;
        let started = matches!(flight.phase, FlightPhase::Running(_) | FlightPhase::Canceling(_));
        let fused_partner = flight.phase.fused_partner();
        let vectored_carrier = flight.phase.take_vectored_carrier();
        let mut event = event;
        // A created descriptor is a resource, not a byte count.
        let created = match event.result {
            Ok(raw) if flight.phase.creates_descriptor() => {
                event.result = Ok(0);
                Some(raw)
            }
            Ok(_) | Err(_) => None,
        };
        normalise_uring_cancel(flight.backend, &flight.phase, &mut event);
        // A zero-copy send charges the pages it locks before it sends
        // anything; its `ENOMEM` is the locked-memory limit (`tests/process/portable/limits.rs`).
        #[cfg(target_os = "linux")]
        if flight.phase.locks_memory()
            && let Err(error) = event.result
            && error.kind() == ErrorKind::OutOfMemory
        {
            event.result = Err(Error::with_os_code(ErrorKind::LimitReached, error.os_code()));
        }
        let mut outcome = if started {
            outcome(event, flight.phase.quiet_failure(), flight.phase.quiet_cancel())
        } else {
            unstarted_outcome(event)
        };
        Self::apply_connect_setup(&flight, &mut outcome);
        let change = flight.phase.change();
        // SAFETY: this is the operation's terminal event, so its backend
        // holds no pointer into the operation's memory any more, and a
        // successful `Socket`, `Accept` or `OpenAt` reports a descriptor it created
        // for this operation alone (the driver contract), adopted only here.
        let mut done = unsafe { flight.phase.complete(outcome, created) };
        take_pipe_out(&self.pipe_outs, index, &mut done, outcome);
        apply_event_payload(&mut done, outcome, &event);
        Self::apply_accept_setup(accept_setup, &mut done, &mut outcome);
        self.take_graph_descriptor(member, &mut done);
        self.end_change(change, outcome);
        let repeat = member.and_then(|member| member.repeat.map(|at| (member, at)));
        if let Some((member, at)) = repeat {
            self.repeat_node_ended(at, member, started, outcome);
        }
        if started && let Some(member) = member {
            self.node_ended(member, outcome);
        }
        if let Some((_, at)) = repeat {
            // An instance's node reports through its repeater's item.
            drop(done);
            self.settle_instance(at);
            return None;
        }
        if let Some(carrier) = vectored_carrier {
            let (carrier_outcome, carrier_done) =
                self.resolve_vectored_members(carrier, outcome, done);
            return Some(Completion { cookie, outcome: carrier_outcome, done: carrier_done });
        }
        let reported_outcome = if let Some(partner) = fused_partner {
            let partner_done = take_fused_partner_done(&mut done);
            self.resolve_fused_partner(partner, outcome, partner_done);
            map_fused_outcome(outcome, FusedRole::Consumer)
        } else {
            outcome
        };
        Some(Completion { cookie, outcome: reported_outcome, done })
    }

    fn apply_connect_setup(flight: &Flight<'_, S>, outcome: &mut TerminalOutcome) {
        if matches!(*outcome, TerminalOutcome::Completed { .. })
            && let FlightPhase::Running(Held::Connect(Some(setup)))
            | FlightPhase::Canceling(Held::Connect(Some(setup))) = &flight.phase
        {
            let applied = flight
                .hold
                .first()
                .and_then(Option::as_deref)
                .ok_or(Error::new(ErrorKind::BadDescriptor))
                .and_then(|fd| crate::options::apply_connect(borrow_descriptor(fd), setup));
            if let Err(error) = applied {
                *outcome = TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
            }
        }
    }

    fn take_graph_descriptor(&mut self, member: Option<Member>, done: &mut Done<S>) {
        let Some(member) = member else { return };
        let Some(record) = self.graphs.get_mut(member.graph.0, member.graph.1) else { return };
        let Some(descriptor) = &mut record.descriptor else { return };
        if member.node != descriptor.producer {
            return;
        }
        let files =
            if let Done::OpenAt { file, .. } | Done::Accept(file) | Done::Socket(file) = done {
                [file.take(), None]
            } else if let Done::Pipe(pair) = done
                && let Some((read, write)) = pair.take()
            {
                #[cfg(unix)]
                prepare_pipe(self.active, [&read, &write]);
                [Some(read), Some(write)]
            } else {
                return;
            };
        for (end, file) in descriptor.ends.iter_mut().zip(files) {
            end.file = file;
        }
        // A user can end before the producer.
        descriptor.release(record.progress.ended());
    }

    const fn accept_setup_of(phase: &FlightPhase<'_, S>) -> Option<AcceptSetup> {
        match phase {
            FlightPhase::Running(Held::Accept { setup })
            | FlightPhase::Canceling(Held::Accept { setup }) => *setup,
            FlightPhase::Pending(_)
            | FlightPhase::Running(_)
            | FlightPhase::Canceling(_)
            | FlightPhase::Stream(_)
            | FlightPhase::FusedPartner { .. }
            | FlightPhase::VectoredPartner { .. }
            | FlightPhase::Resolved(..) => None,
        }
    }

    fn apply_accept_setup(
        accept_setup: Option<AcceptSetup>,
        done: &mut Done<S>,
        outcome: &mut TerminalOutcome,
    ) {
        if let Some(setup) = accept_setup
            && let Done::Accept(Some(fd)) = done
            && let Err(error) = crate::options::apply_accept(borrow_descriptor(fd), &setup)
        {
            *done = Done::Accept(None);
            *outcome = TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect };
        }
    }

    fn resolve_fused_partner(
        &mut self,
        partner: CompletionCookie,
        outcome: TerminalOutcome,
        partner_done: Done<S>,
    ) {
        let producer_outcome = map_fused_outcome(outcome, FusedRole::Producer);
        self.slots.update(partner.slot().value(), partner.generation(), |flight| Flight {
            phase: FlightPhase::Resolved(producer_outcome, partner_done),
            ..flight
        });
        self.ready.push_back(Event::new(partner, Ok(0)));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per Done variant: exhaustive match (AGENTS.md §3)"
    )]
    fn resolve_vectored_members(
        &mut self,
        carrier: VectoredCarrier,
        outcome: TerminalOutcome,
        done: Done<S>,
    ) -> (TerminalOutcome, Done<S>) {
        let (mode, bufs) = match done {
            #[cfg(any(unix, windows))]
            other @ (Done::SendHandles(_) | Done::RecvHandles(_)) => return (outcome, other),
            Done::Readv(bufs) => (VectoredMode::CachedRead, bufs),
            Done::Writev(bufs) => (VectoredMode::CachedWrite, bufs),
            Done::ReadvDirect(bufs) => (VectoredMode::DirectRead, bufs),
            Done::WritevDirect(bufs) => (VectoredMode::DirectWrite, bufs),
            #[cfg(all(windows, charon_hazmat))]
            other @ Done::DeviceIoControl(_) => return (outcome, other),
            #[cfg(feature = "compression")]
            other @ Done::Transform { .. } => return (outcome, other),
            #[cfg(feature = "checksum")]
            other @ (Done::Checksum { .. } | Done::HandoffChecksum(_)) => return (outcome, other),
            #[cfg(feature = "crypto")]
            other @ (Done::Buffer(_)
            | Done::Aead { .. }
            | Done::Hash { .. }
            | Done::HandoffDigest(_)
            | Done::CryptoPair { .. }
            | Done::Kdf { .. }
            | Done::Verify { .. }
            | Done::TlsRecord { .. }) => return (outcome, other),
            other @ (Done::Read(_)
            | Done::Write(_)
            | Done::ReadDirect(_)
            | Done::WriteDirect(_)
            | Done::Recv(_)
            | Done::Send(_)
            | Done::SendMsg(_)
            | Done::RecvMsg { .. }
            | Done::SendZeroCopy(_)
            | Done::SendMsgZeroCopy(_)
            | Done::RecvZeroCopy(_)
            | Done::Socket(_)
            | Done::Accept(_)
            | Done::Connect
            | Done::Bind
            | Done::Listen
            | Done::SetOption
            | Done::Shutdown
            | Done::PipeConnect
            | Done::PipeDisconnect
            | Done::LockFile
            | Done::UnlockFile
            | Done::SerialControl
            | Done::I2cControl
            | Done::PollReady(_)
            | Done::FenceWait
            | Done::SerialDrain
            | Done::SerialWait(_)
            | Done::Offload
            | Done::WatchVnode(_)
            | Done::OpenAt { .. }
            | Done::Close(_)
            | Done::Statx { .. }
            | Done::MkdirAt(_)
            | Done::UnlinkAt(_)
            | Done::RenameAt { .. }
            | Done::Truncate
            | Done::SymlinkAt { .. }
            | Done::LinkAt { .. }
            | Done::FileAdvise
            | Done::SyncFileRange
            | Done::GetXattr { .. }
            | Done::SetXattr { .. }
            | Done::FGetXattr { .. }
            | Done::FSetXattr { .. }
            | Done::FsSync
            | Done::RawFcntl
            | Done::RawIoctl
            | Done::RawUringCmd(_)
            | Done::Fallocate
            | Done::Splice
            | Done::Tee
            | Done::CopyFileRange
            | Done::Transfer(_)
            | Done::TransferBuffers { .. }
            | Done::Handoff
            | Done::MemAdvise(_)
            | Done::VmCommit
            | Done::VmDecommit
            | Done::MemMap
            | Done::MemUnmap
            | Done::Timeout
            | Done::LinkTimeout
            | Done::SignalWait { .. }
            | Done::Pipe(_)
            | Done::WaitChild { .. }
            | Done::Spawn { .. }
            | Done::FutexWait
            | Done::FutexWake
            | Done::ResolveDns { .. }) => return (outcome, other),
        };
        let split = carrier.links.split_outcome(outcome);
        let mut iter = bufs.into_iter().zip(split);
        for partner in carrier.partners {
            if let Some((buf, member_outcome)) = iter.next() {
                let member_done = vectored_member_done(mode, buf);
                self.slots.update(partner.slot().value(), partner.generation(), |flight| Flight {
                    phase: FlightPhase::Resolved(member_outcome, member_done),
                    ..flight
                });
                self.ready.push_back(Event::new(partner, Ok(0)));
            }
        }
        match iter.next() {
            Some((buf, member_outcome)) => (member_outcome, vectored_member_done(mode, buf)),
            None => (outcome, Done::Handoff),
        }
    }

    fn finish_bounce(&mut self, mut event: Event) -> Option<Completion<S>> {
        let cookie = event.cookie;
        let (index, generation) = (cookie.slot().value(), cookie.generation());
        let (source, dest, stage, ptr, buf_cap, canceling) = {
            let flight = self.slots.get(index, generation)?;
            normalise_uring_cancel(flight.backend, &flight.phase, &mut event);
            bounce_of(&flight.phase)?
        };
        let step_outcome = outcome(event, FailureEffect::NoEffect, CancelEffect::NoEffect);
        let final_outcome = match bounce::step(source, stage, canceling, buf_cap, step_outcome) {
            BounceAction::StartWrite { read, written } => {
                match self.start_bounce_write(cookie, dest, ptr, read, written) {
                    Ok(next_backend) => {
                        self.slots.update(index, generation, |flight| Flight {
                            backend: Some(next_backend),
                            phase: update_bounce_stage(
                                flight.phase,
                                BounceStage::Writing { read, written },
                            ),
                            ..flight
                        });
                        return None;
                    }
                    Err(error) => bounce::write_refused(source, read, written, error),
                }
            }
            BounceAction::Finish(final_outcome) => final_outcome,
        };
        let flight = self.slots.remove(index, generation)?;
        uncount_flights(&mut self.files, flight.on);
        let member = flight.graph;
        if let Some(heap) = take_bounce_heap(flight.phase) {
            self.handoff_pool.give_back(heap);
        }
        if let Some(member) = member {
            self.node_ended(member, final_outcome);
        }
        Some(Completion { cookie, outcome: final_outcome, done: Done::Transfer(None) })
    }

    fn start_bounce_write(
        &mut self,
        cookie: CompletionCookie,
        dest: BounceDest,
        ptr: NonNull<u8>,
        read: u32,
        written: u32,
    ) -> Result<Backend, Error> {
        let remaining = read.saturating_sub(written);
        let sub_buf = RawBuf::new(ptr, usize_from(read))
            .subrange(written, remaining)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let request = bounce_write_request(&self.files, dest, written, sub_buf)?;
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            drivers: &mut self.drivers,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
            quirks: self.quirks,
            pipe_outs: &self.pipe_outs,
        };
        lanes.offer_all(self.active, cookie, &request, Entry::Now)
    }

    /// Cancels everything and waits until every backend has released every
    /// buffer.
    ///
    /// # Errors
    ///
    /// If waiting fails, or with [`ErrorKind::TimedOut`] once
    /// [`Config::release_grace`] has passed while every operation left is
    /// one the kernel holds no matter what ([`Quirks::LEAK_UNRELEASED_ZERO_COPY`]).
    /// Either way the caller leaks what is left.
    fn drain(&mut self) -> Result<(), Error> {
        self.retire_repeaters();
        let mut running = core::mem::take(&mut self.cancel_scratch);
        running.clear();
        // At most one cookie per slot: within the reserved capacity.
        running.extend(self.slots.iter().filter_map(|(index, generation, flight)| {
            // A pending graph node ends with its descendants; fused partners
            // wait on their carrier, and resolved slots wait in `ready`.
            match &flight.phase {
                FlightPhase::Canceling(_)
                | FlightPhase::FusedPartner { .. }
                | FlightPhase::VectoredPartner { .. }
                | FlightPhase::Resolved(..) => return None,
                FlightPhase::Stream(state) if state.canceling => return None,
                FlightPhase::Pending(_) | FlightPhase::Running(_) | FlightPhase::Stream(_) => {}
            }
            // Drivers key operations by the full cookie, kind included.
            let slot = u24::try_new(index).ok()?;
            Some(CompletionCookie::for_slot(flight.phase.kind(), slot, generation))
        }));
        for &cookie in &running {
            self.request_cancel(cookie);
        }
        self.cancel_scratch = running;
        let deadline = self
            .quirks
            .contains(Quirks::LEAK_UNRELEASED_ZERO_COPY)
            .then(|| Instant::now().checked_add(self.release_grace))
            .flatten();
        loop {
            while let Some(completion) = self.reap() {
                completion.discard();
            }
            while let Some(output) = self.next_stream_output() {
                self.discard_stream_output(output);
            }
            if self.slots.is_empty() {
                return Ok(());
            }
            // Only operations no cancel can end are left: wait for them no
            // longer than the user allowed.
            let held = usize_from(self.drivers.primary().unreleased()) == self.slots.len();
            match deadline.filter(|_| held) {
                Some(deadline) => self.wait_held(deadline)?,
                // A completion drained is dropped; `None` means the table is
                // empty, which the next round reports.
                None if self.slots.len() > usize_from(self.active_streams) => {
                    self.wait()?.into_iter().for_each(Completion::discard);
                }
                None => self.wait_and_discard_stream_output()?,
            }
        }
    }

    /// Waits for the next stream event and discards it
    /// ([`discard_stream_output`](Self::discard_stream_output)).
    fn wait_and_discard_stream_output(&mut self) -> Result<(), Error> {
        if let Some(output) = self.wait_stream_output()? {
            self.discard_stream_output(output);
        }
        Ok(())
    }

    /// Drops a stream event no caller will see, through the same leases a
    /// delivered one takes, so every buffer goes back to its pool or ring
    /// and an accepted descriptor is closed.
    fn discard_stream_output(&self, output: PendingStreamOutput) {
        drop(self.materialize_stream_event(output));
    }

    /// Waits for an operation the kernel holds whatever the engine does,
    /// until `deadline`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::TimedOut`] once `deadline` has passed, or if waiting
    /// fails.
    fn wait_held(&mut self, deadline: Instant) -> Result<(), Error> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::new(ErrorKind::TimedOut));
        }
        self.drivers.primary_mut().poll_for(&mut self.incoming, left)?;
        self.sort_incoming();
        Ok(())
    }
}

/// Slabs, for an engine whose buffers can hold slab slices.
impl<S: KernelSource> Engine<'_, S> {
    /// Pins `slab` in the kernel where the engine supports it (Linux
    /// `io_uring`'s buffer table and Windows `WinIoRing`'s registered buffers
    /// via `BuildIoRingRegisterBuffers`). Reads and writes whose buffer lies
    /// in a pinned slab then skip per-operation page pinning
    /// (`READ_FIXED`/`WRITE_FIXED`, `READV_FIXED`/`WRITEV_FIXED` on Linux;
    /// `IORING_REF_REGISTERED` on Windows IoRing).
    /// Unpinned, the slab still works as ordinary memory on every backend.
    /// With a RIO driver, Windows also registers it with
    /// `RIORegisterBuffer`, so that sockets registered with
    /// `register_for_rio` can send and receive through it.
    ///
    /// The slab is borrowed for as long as the engine's slices are, so it
    /// outlives the registration, which lasts as long as the engine.
    /// Registering it again changes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] if the buffer table is full
    /// ([`Config::registered_buffers`]), a [`Advice::DontNeed`] on part
    /// of the slab is still in flight on Linux (pinning first would keep the
    /// pages the advice is about to replace; retry once it completes), or a
    /// `WinIoRing` transfer is in flight (replacing the IoRing buffer table
    /// waits for the ring to be idle); [`ErrorKind::InvalidInput`] if the slab
    /// is larger than one buffer may be (1 GiB on Linux, `u32::MAX` on
    /// Windows), [`ErrorKind::LimitReached`] when the pinned pages would
    /// exceed the locked-memory limit (`RLIMIT_MEMLOCK`; nothing is
    /// registered), or the kernel's error.
    pub fn register_slab<'s, I>(&mut self, slab: &'s Slab) -> Result<Pinning, Error>
    where
        S: crate::buf::Includes<SlabSlice<'s>, I>,
    {
        let (base, len) = slab.range();
        #[cfg(target_os = "linux")]
        if self.would_pin_dont_need(base, len) {
            return Err(Error::new(ErrorKind::Busy));
        }
        #[cfg(windows)]
        let mut ioring_pinned = false;
        #[cfg(windows)]
        {
            if let Some(ioring) = self.drivers.ioring_mut() {
                ioring.check_register_buffer(base, len)?;
            }
            if let Some(rio) = self.drivers.rio_mut() {
                rio.check_register_buffer(base, len)?;
            }
            if let Some(ioring) = self.drivers.ioring_mut() {
                ioring_pinned = ioring.register_buffer(base, len)? == Pinning::Pinned;
            }
            if let Some(rio) = self.drivers.rio_mut() {
                rio.register_buffer(base, len)?;
            }
        }
        let pinned = self.drivers.primary_mut().pin(base, len);
        #[cfg(windows)]
        let pinned = pinned.map(|p| if ioring_pinned { Pinning::Pinned } else { p });
        // Pinning charges the pages to the locked-memory limit
        // (`RLIMIT_MEMLOCK`); `ENOMEM` is that limit, and nothing was
        // registered (`tests/process/portable/limits.rs`).
        #[cfg(target_os = "linux")]
        let pinned = pinned.map_err(|error| {
            if error.kind() == ErrorKind::OutOfMemory {
                Error::with_os_code(ErrorKind::LimitReached, error.os_code())
            } else {
                error
            }
        });
        pinned
    }

    /// Whether pinning `len` bytes from `base` would catch a `DontNeed`
    /// still in flight on them: io_uring would keep the old pages for
    /// fixed transfers while the advice gives the buffer fresh ones. Only
    /// io_uring pins.
    #[cfg(target_os = "linux")]
    fn would_pin_dont_need(&self, base: NonNull<u8>, len: usize) -> bool {
        if !matches!(self.drivers.primary(), Primary::Uring(_)) {
            return false;
        }
        let start = base.as_ptr().addr();
        let end = start.saturating_add(len);
        self.slots.iter().any(|(_, _, flight)| {
            flight.phase.dont_need_range().is_some_and(|(low, high)| low < end && start < high)
        })
    }
}

/// Reservations, for an engine whose buffers are their committed granules.
/// One engine takes reservations of one [`Access`](crate::state::Access),
/// the one its buffer type names.
impl<'env, S: KernelSource> Engine<'env, S> {
    /// Registers `reservation`, so that [`SyscallOp::VmCommit`],
    /// [`SyscallOp::VmDecommit`], [`SyscallOp::MemMap`] and
    /// [`SyscallOp::MemUnmap`] can change its granules through the
    /// returned id.
    ///
    /// The reservation is borrowed for as long as the engine's slices are,
    /// so it outlives the registration, which lasts as long as the engine.
    /// Registering it again takes another entry.
    ///
    /// The engine's buffers are the slices of the reservation, or a set with them
    /// ([`buffer_set!`](crate::buffer_set)). A reservation of another access does not
    /// register, so an engine whose slices user code reads never holds one that may map a
    /// file:
    ///
    #[doc = include_str!("../tests/doctest/compile-fail/portable/engine/register_reservation.md")]
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] if the table is full
    /// ([`Config::registered_reservations`]).
    pub fn register_reservation<'r, A, I>(
        &mut self,
        reservation: &'r Reservation<A>,
    ) -> Result<VmId<'env>, Error>
    where
        A: crate::state::Access,
        S: crate::buf::Includes<VmSlice<'r, A>, I>,
    {
        let vacant = self.reservations.vacant().ok_or(Error::new(ErrorKind::Busy))?;
        // SAFETY: `S` names `VmSlice<'r, A>` (`Includes` is sealed, and only a slice or
        // a set with one implements it), so `'r` outlives the engine and its table, which
        // never hands the registration out.
        let registration = unsafe { Registration::new(reservation) };
        let (index, generation) = vacant.insert(registration);
        Ok(VmId::new(index, generation))
    }
}

impl<S: KernelSource> Engine<'_, S> {
    /// Marks the granules a finished change of them left, as its
    /// outcome says it left them (`vm::settle`).
    fn end_change(&self, change: Option<(HeldRange, Change)>, outcome: TerminalOutcome) {
        let Some((range, change)) = change else {
            return;
        };
        if let Some(registration) = self.reservations.get(range.index, range.generation) {
            registration.get().end(range.first, range.count, change, Ended::from(outcome));
        }
    }
}

impl<S: KernelSource> crate::offload::Host for Engine<'_, S> {
    fn ends(&self) -> Option<&crate::offload::Ends> {
        self.ends.as_ref()
    }

    fn pool(&self) -> Option<&Pool<'_>> {
        self.pool.as_ref()
    }

    #[cfg(feature = "rayon")]
    fn cpu(&self) -> Option<&CpuPool<'_>> {
        self.cpu.as_ref()
    }

    fn drive(&mut self) -> bool {
        // Nothing reaps meanwhile, and a stream's events have no bound of
        // their own: past a slot's worth each, leave them in the kernel.
        self.stream_ready.len() < self.capacity() && self.wait_any().unwrap_or(false)
    }
}

impl<S: KernelSource> Drop for Engine<'_, S> {
    fn drop(&mut self) {
        self.stop_task_waiter();
        if self.drain().is_err() {
            // A backend may still write into these buffers; never free
            // them.
            self.slots.leak();
            self.graphs.leak();
        } else {
            // Nothing is in flight: release what the secondary registered,
            // as `unregister` would.
            for (_, _, registered) in self.files.iter() {
                let mut namespace = registered.secondary;
                self.drivers.unregister_file(&registered.descriptor, &mut namespace);
            }
        }
        // Before any field drops: `CpuPool`'s and `Pool`'s `Drop` wait for
        // every copy rayon and every job the workers still run, whose
        // buffers (handoff ones included) must outlive them even when the
        // drain failed and leaked them.
        self.drivers.stop_bridges();
        self.cpu = None;
        self.pool = None;
        // Duplicates the caller kept see the mode registration found.
        // Nothing can report a failure here; the descriptor closes anyway.
        for (_, _, registered) in self.files.iter() {
            registered.mode.undo(&registered.descriptor, self.pcb).ok();
        }
    }
}

/// The engine's drivers, borrowed for one offer.
type PipeOutSlot = core::cell::UnsafeCell<Option<(OwnedDescriptor, OwnedDescriptor)>>;

const fn finish_wait_child(
    child: &mut crate::process::ChildHandle,
    mode: crate::process::WaitMode,
    outcome: TerminalOutcome,
) -> Option<crate::process::ExitStatus> {
    let TerminalOutcome::Completed(encoded) = outcome else {
        return None;
    };
    if matches!(mode, crate::process::WaitMode::Reap) {
        child.mark_reaped();
    }
    Some(crate::process::ExitStatus::decode(encoded))
}

/// Makes a graph's pipe nonblocking for the primaries that take nothing else. If that fails,
/// they refuse the transfer.
#[cfg(unix)]
fn prepare_pipe(active: BackendMask, ends: [&OwnedDescriptor; 2]) {
    let nonblocking_only =
        BackendMask::POSIX_POLL.union(BackendMask::SOLARIS_DEVPOLL).union(BackendMask::REDOX_EVENT);
    if active.intersects(nonblocking_only) {
        for end in ends {
            crate::sys::unix::set_nonblocking(std::os::fd::AsFd::as_fd(end), true).ok();
        }
    }
}

fn take_pipe_out<S: KernelSource>(
    pipe_outs: &[PipeOutSlot],
    index: u32,
    done: &mut Done<S>,
    outcome: TerminalOutcome,
) {
    if let Done::Pipe(pair_out) = done
        && let Some(cell) = pipe_outs.get(usize_from(index))
    {
        // SAFETY: terminal event arrived; this slot's pipe_out is exclusively ours.
        let taken = unsafe { (*cell.get()).take() };
        if matches!(outcome, TerminalOutcome::Completed(_)) {
            *pair_out = taken;
        }
    }
}

struct Lanes<'a, 'env> {
    inline: Option<&'a mut Inline>,
    drivers: &'a mut Drivers<'env>,
    pool: Option<&'a mut Pool<'env>>,
    cpu: Option<&'a mut CpuPool<'env>>,
    quirks: Quirks,
    pipe_outs: &'a [PipeOutSlot],
}

impl Lanes<'_, '_> {
    /// Offers `request` to the driver that runs `backend`.
    fn offer(
        &mut self,
        backend: Backend,
        cookie: CompletionCookie,
        request: &Request<'_>,
        entry: Entry,
    ) -> Start {
        match Lane::of(backend, self.drivers.has_secondary(backend)) {
            Lane::Inline => self
                .inline
                .as_deref_mut()
                .map_or(Start::Declined, |inline| inline.start(cookie, request)),
            Lane::Primary | Lane::Secondary if primary_refused(self.quirks, request) => {
                Start::Declined
            }
            Lane::Primary => match entry {
                Entry::Now => self.drivers.primary_mut().start(cookie, request),
                Entry::Staged => self.drivers.primary_mut().stage(cookie, request),
            },
            Lane::Secondary => {
                self.drivers.secondary_mut(backend).map_or(Start::Declined, |driver| {
                    driver.start(cookie, request, secondary_registration(request))
                })
            }
            Lane::Pool => {
                self.pool.as_deref_mut().map_or(Start::Declined, |pool| pool.start(cookie, request))
            }
            Lane::Cpu => {
                self.cpu.as_deref_mut().map_or(Start::Declined, |cpu| cpu.start(cookie, request))
            }
        }
    }

    /// Offers `request` to every active candidate backend in priority order.
    fn offer_all(
        &mut self,
        active: BackendMask,
        cookie: CompletionCookie,
        request: &Request<'_>,
        entry: Entry,
    ) -> Result<Backend, Error> {
        let mut bound = *request;
        if let Request::Pipe { ref mut out, .. } = bound {
            let Some(cell) = self.pipe_outs.get(usize_from(cookie.slot().value())) else {
                return Err(Error::new(ErrorKind::Busy));
            };
            *out = crate::sys::RawPipeOut::new(cell.get());
        }
        let copying = copying_send_kind(self.quirks, bound.kind()).is_some();
        if !copying || !known_copy_only(&bound)? {
            match self.offer_candidates(active, cookie, &bound, entry) {
                Ok(Some(backend)) => return Ok(backend),
                Ok(None) => {}
                Err(error) => return Err(error),
            }
        }
        if copying {
            let copy = if let Request::SendZeroCopy { target, buf } = bound {
                Request::Send { target, buf }
            } else if let Request::SendMsgZeroCopy { target, message } = bound {
                Request::SendMsg { target, message }
            } else {
                return Err(Error::new(ErrorKind::Unsupported));
            };
            if let Some(backend) = self.offer_candidates(active, cookie, &copy, entry)? {
                return Ok(backend);
            }
        }
        Err(Error::new(ErrorKind::Unsupported))
    }

    fn offer_candidates(
        &mut self,
        active: BackendMask,
        cookie: CompletionCookie,
        request: &Request<'_>,
        entry: Entry,
    ) -> Result<Option<Backend>, Error> {
        let active = rio_route(request, active);
        for backend in candidates(request.kind(), active) {
            match self.offer(backend, cookie, request, entry) {
                Start::Accepted => return Ok(Some(backend)),
                Start::Declined => {}
                Start::Rejected(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

/// A copying send is an alternative only after the native route declines.
const fn copying_send_kind(quirks: Quirks, kind: SyscallOpKind) -> Option<SyscallOpKind> {
    if !quirks.contains(Quirks::COPY_ZERO_COPY_SEND) {
        return None;
    }
    if matches!(kind, SyscallOpKind::SendZeroCopy) {
        Some(SyscallOpKind::Send)
    } else if matches!(kind, SyscallOpKind::SendMsgZeroCopy) {
        Some(SyscallOpKind::SendMsg)
    } else {
        None
    }
}

/// Linux has known socket families without zero-copy sends. Check before submitting
/// anything so a known copying-only family can take the ordinary send path.
#[cfg_attr(
    not(target_os = "linux"),
    expect(
        clippy::missing_const_for_fn,
        clippy::unnecessary_wraps,
        reason = "Linux probes the descriptor"
    )
)]
fn known_copy_only(request: &Request<'_>) -> Result<bool, Error> {
    #[cfg(target_os = "linux")]
    if let Request::SendZeroCopy { target, .. } = *request {
        use rustix::net::{AddressFamily, sockopt};
        let domain = sockopt::socket_domain(target.descriptor)?;
        return Ok(matches!(
            domain,
            AddressFamily::UNIX | AddressFamily::CAN | AddressFamily::NETLINK
        ) || i32::from(domain.as_raw()) == libc::AF_ALG);
    }
    let _ = request;
    Ok(false)
}

/// The backends that may serve `request`. On a RIO socket `Send` and `Recv`
/// run on RIO alone, `Connect`, `Shutdown`, `SetOption` and `Bind` on the
/// others, and nothing else runs: the socket refuses ordinary transfers
/// with a raw `WSAENOTSOCK`, so they are refused before any syscall.
#[cfg_attr(
    not(windows),
    expect(clippy::missing_const_for_fn, reason = "the Windows check is not const")
)]
fn rio_route(request: &Request<'_>, active: BackendMask) -> BackendMask {
    #[cfg(windows)]
    if registered_files(request)
        .iter()
        .flatten()
        .any(|file| matches!(file.attachment, Attachment::Rio(_)))
    {
        use SyscallOpKind as K;
        let rio = Backend::WinRio.mask();
        let kind = request.kind();
        if matches!(kind, K::Send | K::Recv | K::SendMsg | K::RecvMsg) {
            return active.intersection(rio);
        }
        if matches!(kind, K::Connect | K::Shutdown | K::SetOption | K::Bind) {
            return active.difference(rio);
        }
        return BackendMask::empty();
    }
    let _ = request;
    active
}

/// Whether the primary must decline `request` without the quirk that
/// covers its effect (Q12, Q13).
const fn primary_refused(quirks: Quirks, request: &Request<'_>) -> bool {
    #[cfg(unix)]
    if matches!(request, Request::RecvHandles { .. }) && late_cloexec_refused(quirks) {
        return true;
    }
    // A Darwin controller may run its own callback during connect.
    // The Unix pathname opt-in cannot bound that work.
    #[cfg(target_os = "macos")]
    if matches!(request, Request::Connect { address: crate::net::SocketAddress::System(_), .. }) {
        return true;
    }
    path_connect_refused(quirks, request)
}

/// Whether the primary must decline `request`: a Unix-domain connect to a
/// path, whose lookup runs on the engine thread, without
/// [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`] (Q12, P6).
const fn path_connect_refused(quirks: Quirks, request: &Request<'_>) -> bool {
    matches!(request, Request::Connect { address, .. } if address.names_a_path())
        && !quirks.contains(Quirks::UNIX_PATH_CONNECT_MAY_BLOCK)
}

/// The caller's quirks, with [`Quirks::RECV_HANDLES_LATE_CLOEXEC`] added
/// where the kernel has nothing for it to accept: a current illumos kernel
/// delivers descriptors close-on-exec.
#[cfg_attr(
    not(target_os = "illumos"),
    expect(clippy::missing_const_for_fn, reason = "probes the kernel on illumos")
)]
fn granted(quirks: Quirks) -> Quirks {
    #[cfg(target_os = "illumos")]
    if crate::sys::unix::rights::arrive_closed_on_exec() {
        return quirks.union(Quirks::RECV_HANDLES_LATE_CLOEXEC);
    }
    quirks
}

/// Whether descriptor receives need [`Quirks::RECV_HANDLES_LATE_CLOEXEC`]
/// and lack it: received descriptors become close-on-exec only after
/// `recvmsg` returns (Q13, P10).
const fn late_cloexec_refused(quirks: Quirks) -> bool {
    cfg!(any(target_vendor = "apple", event_ports))
        && !quirks.contains(Quirks::RECV_HANDLES_LATE_CLOEXEC)
}

/// When an accepted operation reaches the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// Before `submit` returns.
    Now,
    /// With the next kernel entry; only for targets that outlive the call.
    Staged,
}

/// Which of the engine's drivers runs a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Inline,
    Primary,
    Secondary,
    Pool,
    Cpu,
}

impl Lane {
    const fn of(backend: Backend, secondary: bool) -> Self {
        if secondary {
            return Self::Secondary;
        }
        let bit = backend.mask();
        if bit.contains(BackendMask::INLINE) {
            Self::Inline
        } else if bit.contains(BackendMask::BLOCKING_POOL) {
            Self::Pool
        } else if bit.contains(BackendMask::CPU_BOUND) {
            Self::Cpu
        } else {
            Self::Primary
        }
    }
}

/// [`ErrorKind::Unsupported`] for a RIO socket, which the engine never
/// gives back: its request queue lives as long as the socket.
#[cfg_attr(
    not(windows),
    expect(clippy::unnecessary_wraps, reason = "only Windows has RIO sockets")
)]
const fn refuse_rio(attachment: Attachment) -> Result<(), Error> {
    #[cfg(windows)]
    if let Attachment::Rio(_) = attachment {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let _ = attachment;
    Ok(())
}

/// Whether an operation `backend` accepted holds the registered files it
/// names: a secondary keeps no reference of its own. A RIO operation holds
/// none, so the registration stays the only owner and cancelling can close
/// the socket.
fn holds_files(drivers: &Drivers<'_>, backend: Backend) -> bool {
    drivers.has_secondary(backend) && backend != Backend::WinRio
}

/// The primary's part of an ordinary registration.
fn primary_attach(
    drivers: &mut Drivers<'_>,
    slot: u32,
    descriptor: &OwnedDescriptor,
) -> Result<Attachment, Error> {
    drivers.primary_mut().register(slot, descriptor)
}

/// Resolves what an operation acts on.
fn resolve<'a>(
    files: &'a Slots<RegisteredFile>,
    target: TargetDescriptor<'_, 'a>,
) -> Result<Target<'a>, Error> {
    match target {
        TargetDescriptor::Borrowed(descriptor) => Ok(Target { descriptor, registered: None }),
        TargetDescriptor::Registered(id) => {
            #[cfg(unix)]
            use std::os::fd::AsFd as _;

            let registered =
                files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
            Ok(Target {
                #[cfg(unix)]
                descriptor: registered.descriptor.as_fd(),
                #[cfg(windows)]
                descriptor: registered.descriptor.as_handle(),
                registered: Some(registered),
            })
        }
    }
}

/// Resolves the directory a path operation starts from; `None` is the
/// current directory.
fn resolve_dir<'a>(
    files: &'a Slots<RegisteredFile>,
    dir: Option<DirectoryDescriptor<'_, 'a>>,
) -> Result<Option<Target<'a>>, Error> {
    dir.map(|dir| resolve(files, dir.as_target())).transpose()
}

/// Which way an operation moves bytes through its buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// The kernel reads the buffer's `len` bytes.
    Out,
    /// The kernel writes up to the buffer's capacity.
    In,
}

/// The raw parts of an unsubmitted buffer, for a request moving bytes
/// `flow`.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if the kernel would write memory mapped
/// read-only ([`KernelSource::protection`]).
fn raw<S: KernelSource>(buf: &IoBuf<S, Unsubmitted>, flow: Flow) -> Result<RawBuf, Error> {
    let (address, capacity, len) = buf.raw_parts();
    Ok(match (flow, buf.protection()) {
        (Flow::Out, Protection::ReadWrite | Protection::ReadOnly) => RawBuf::new(address, len),
        (Flow::In, Protection::ReadWrite) => RawBuf::new(address, capacity),
        (Flow::In, Protection::ReadOnly) => return Err(Error::new(ErrorKind::InvalidInput)),
    }
    .with_pin_policy(buf.pin_policy()))
}

fn raw_bufs<S: KernelSource>(bufs: &[IoBuf<S, Unsubmitted>], flow: Flow) -> Result<RawBufs, Error> {
    if bufs.is_empty() || bufs.len() > MAX_IOV {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let len = u8::try_from(bufs.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut array = [RawBuf::new(NonNull::dangling(), 0); MAX_IOV];
    let mut total = 0_u32;
    for (dst, buf) in array.iter_mut().zip(bufs) {
        let (address, capacity, used) = buf.raw_parts();
        let seg_bytes = match (flow, buf.protection()) {
            (Flow::Out, Protection::ReadWrite | Protection::ReadOnly) => used,
            (Flow::In, Protection::ReadWrite) => capacity,
            (Flow::In, Protection::ReadOnly) => return Err(Error::new(ErrorKind::InvalidInput)),
        };
        (seg_bytes != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let seg_len = u32::try_from(seg_bytes).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        total = total.checked_add(seg_len).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        *dst = RawBuf::new(address, seg_bytes).with_pin_policy(buf.pin_policy());
    }
    Ok(RawBufs::new(array, len, total))
}

/// What the backends are told about an operation that is still
/// unsubmitted. The buffer's address is stable across moves (the
/// `KernelSource` contract), so it stays valid once the operation is
/// parked.
/// [`describe`] for every operation of a chain.
fn describe_all<'a, S: KernelSource, const N: usize>(
    ops: &'a [SyscallOp<'_, 'a, S>; N],
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    quirks: Quirks,
) -> Result<[Request<'a>; N], Error> {
    // Placeholder entries, each overwritten below.
    let mut requests = [Request::Timeout { duration: Duration::ZERO }; N];
    for (request, op) in requests.iter_mut().zip(ops) {
        *request = describe(op, files, reservations, primary, pcb, quirks)?;
    }
    Ok(requests)
}

/// Counts an accepted operation in the registrations it names, and
/// returns them for its slot.
fn count_flights<S: KernelSource>(
    files: &mut Slots<RegisteredFile>,
    op: &SyscallOp<'_, '_, S>,
) -> [Option<ResourceId<'static>>; 2] {
    op.registrations().map(|id| {
        let id = id?;
        let registered = files.get_mut(id.index, id.generation)?;
        // The slot table bounds it far below `u32::MAX`.
        registered.flights = registered.flights.saturating_add(1);
        Some(ResourceId::new(id.index, id.generation))
    })
}

/// Lets go of what [`count_flights`] counted. A registration let go of
/// meanwhile (io_uring allows `unregister` then) is not found again: its
/// slot's generation moved on.
fn uncount_flights(files: &mut Slots<RegisteredFile>, on: [Option<ResourceId<'static>>; 2]) {
    for id in on.into_iter().flatten() {
        if let Some(registered) = files.get_mut(id.index, id.generation) {
            registered.flights = registered.flights.saturating_sub(1);
        }
    }
}

/// The secondary registrations of every registered file a request names:
/// a backend counts as registered only on all of them and as declined on
/// any of them.
const fn secondary_registration(request: &Request<'_>) -> RegistrationNamespace {
    match registered_files(request) {
        [Some(target), Some(input)] => target.secondary.both(input.secondary),
        [Some(file), None] | [None, Some(file)] => file.secondary,
        [None, None] => RegistrationNamespace::empty(),
    }
}

/// The registration a request's target belongs to, if any.
fn registration(request: &Request<'_>) -> Option<Arc<OwnedDescriptor>> {
    let [target, _] = registered_files(request);
    target.map(|registered| Arc::clone(&registered.descriptor))
}

/// The registered files a request names, if any: its target, and the input
/// of a two-file request.
const fn registered_files<'a>(request: &'a Request<'a>) -> [Option<&'a RegisteredFile>; 2] {
    match *request {
        #[cfg(any(unix, windows))]
        Request::SendHandles { target, .. } | Request::RecvHandles { target, .. } => {
            [target.registered, None]
        }
        #[cfg(all(windows, charon_hazmat))]
        Request::DeviceIoControl { target, .. } => [target.registered, None],
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Request::TlsSend { target, .. } | Request::TlsRecv { target, .. } => [target.registered, None],
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => [None, None],
        #[cfg(feature = "compression")]
        Request::Compression(_) => [None, None],
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => [None, None],
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => [None, None],
        Request::Read { target, .. }
        | Request::Write { target, .. }
        | Request::ReadDirect { target, .. }
        | Request::WriteDirect { target, .. }
        | Request::Readv { target, .. }
        | Request::Writev { target, .. }
        | Request::ReadvDirect { target, .. }
        | Request::WritevDirect { target, .. }
        | Request::Recv { target, .. }
        | Request::Send { target, .. }
        | Request::SendMsg { target, .. }
        | Request::RecvMsg { target, .. }
        | Request::SendZeroCopy { target, .. }
        | Request::SendMsgZeroCopy { target, .. }
        | Request::Accept { target }
        | Request::AcceptMultishot { target }
        | Request::RecvMultishot { target, .. }
        | Request::ReadMultishot { target, .. }
        | Request::Connect { target, .. }
        | Request::Bind { target, .. }
        | Request::Listen { target, .. }
        | Request::SetOption { target, .. }
        | Request::Shutdown { target, .. }
        | Request::PipeConnect { target }
        | Request::PipeDisconnect { target }
        | Request::LockFile { target, .. }
        | Request::UnlockFile { target, .. }
        | Request::SerialControl { target, .. }
        | Request::I2cControl { target, .. }
        | Request::WatchVnode { target, .. }
        | Request::PollReady { target, .. }
        | Request::FenceWait { target }
        | Request::SerialDrain { target }
        | Request::SerialWait { target, .. }
        | Request::FsSync { target, .. }
        | Request::Truncate { target, .. }
        | Request::FileAdvise { target, .. }
        | Request::SyncFileRange { target, .. }
        | Request::FGetXattr { target, .. }
        | Request::FSetXattr { target, .. }
        | Request::RawFcntl { target, .. }
        | Request::RawIoctl { target, .. }
        | Request::RawUringCmd { target, .. }
        | Request::Fallocate { target, .. } => [target.registered, None],
        // io_uring and the pool hold their own reference to the input; a
        // secondary holds none.
        Request::Splice { from, to, .. }
        | Request::Tee { from, to, .. }
        | Request::CopyFileRange { from, to, .. } => [to.registered, from.registered],
        // io_uring and the pool hold their own references to directories.
        Request::Socket { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::MemAdvise { .. }
        | Request::MemCopy { .. }
        | Request::Vm { .. } | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        // The engine owns the signalfd, in the operation's slot.
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::ResolveDns { .. } => [None, None],
    }
}

/// Which of a chain's operations a link timeout bounds: the one directly
/// before each [`SyscallOp::LinkTimeout`]. `None` if a link timeout comes
/// first or follows another, with nothing to bound.
fn deadlines<S: KernelSource, const N: usize>(
    ops: &[SyscallOp<'_, '_, S>; N],
) -> Option<[Deadline; N]> {
    let mut deadlines = [Deadline::None; N];
    let mut before: Option<&mut Deadline> = None;
    for (deadline, op) in deadlines.iter_mut().zip(ops) {
        if op.kind() == SyscallOpKind::LinkTimeout {
            *before.take()? = Deadline::Linked;
        } else {
            before = Some(deadline);
        }
    }
    Some(deadlines)
}

/// The cookies a chain's operations get in the slots `keys`.
fn chain_cookies<S: KernelSource, const N: usize>(
    ops: &[SyscallOp<'_, '_, S>; N],
    keys: [(u32, u16); N],
) -> Option<[CompletionCookie; N]> {
    let mut cookies = [CompletionCookie::new_with_raw_value(0); N];
    for ((cookie, op), (index, generation)) in cookies.iter_mut().zip(ops).zip(keys) {
        *cookie = CompletionCookie::for_slot(op.kind(), u24::try_new(index).ok()?, generation);
    }
    Some(cookies)
}

fn nonempty_connect_setup(setup: &ConnectSetup) -> Option<ConnectSetup> {
    (*setup != ConnectSetup::new()).then_some(*setup)
}

fn has_connect_setup<S: KernelSource>(op: &SyscallOp<'_, '_, S>) -> bool {
    matches!(op, SyscallOp::ConnectWithSetup { setup, .. } if **setup != ConnectSetup::new())
}

#[expect(clippy::too_many_lines, reason = "one arm per operation, exhaustive")]
fn describe<'a, S: KernelSource>(
    op: &'a SyscallOp<'_, 'a, S>,
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    quirks: Quirks,
) -> Result<Request<'a>, Error> {
    Ok(match *op {
        SyscallOp::Read { target, ref buf, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
            reject_pin_target(target, buf.pin_policy() == PinPolicy::NoPin)?;
            let offset = offset.map(file_offset).transpose()?;
            Request::Read { target, buf: raw(buf, Flow::In)?, offset }
        }
        SyscallOp::Write { target, ref buf, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
            reject_pin_target(target, buf.pin_policy() == PinPolicy::NoPin)?;
            let offset = offset.map(file_offset).transpose()?;
            Request::Write { target, buf: raw(buf, Flow::Out)?, offset }
        }
        SyscallOp::ReadDirect { target, ref buf, offset } => {
            direct_request(files, target, buf, offset, Flow::In)?
        }
        SyscallOp::WriteDirect { target, ref buf, offset } => {
            direct_request(files, target, buf, offset, Flow::Out)?
        }
        SyscallOp::Readv { target, ref bufs, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
            reject_pin_target(target, any_no_pin(bufs))?;
            let offset = offset.map(file_offset).transpose()?;
            Request::Readv { target, bufs: raw_bufs(bufs, Flow::In)?, offset }
        }
        SyscallOp::Writev { target, ref bufs, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
            reject_pin_target(target, any_no_pin(bufs))?;
            let offset = offset.map(file_offset).transpose()?;
            Request::Writev { target, bufs: raw_bufs(bufs, Flow::Out)?, offset }
        }
        SyscallOp::ReadvDirect { target, ref bufs, offset } => {
            direct_vectored_request(files, target, bufs, offset, Flow::In)?
        }
        SyscallOp::WritevDirect { target, ref bufs, offset } => {
            direct_vectored_request(files, target, bufs, offset, Flow::Out)?
        }
        SyscallOp::Recv { target, ref buf } => {
            Request::Recv { target: resolve(files, target)?, buf: raw(buf, Flow::In)? }
        }
        SyscallOp::Send { target, ref buf } => {
            Request::Send { target: resolve(files, target)?, buf: raw(buf, Flow::Out)? }
        }
        SyscallOp::RecvMsg { target, ref bufs, control } => {
            // Only Linux has a socket error queue.
            if control == crate::net::ReceiveControl::TransmitTimestamps
                && !cfg!(target_os = "linux")
            {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            // The driver copies the payload itself (`redox::receive_datagram`).
            #[cfg(target_os = "redox")]
            if !bufs.iter().all(|buf| matches!(buf.cpu_view(), CpuView::ReadWrite)) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            Request::RecvMsg {
                target: resolve(files, target)?,
                message: crate::sys::RecvMsg { bufs: raw_bufs(bufs, Flow::In)?, control },
            }
        }
        SyscallOp::SendMsg {
            target,
            ref bufs,
            destination,
            packet_info,
            segmentation,
            transmit_time,
        }
        | SyscallOp::SendMsgZeroCopy {
            target,
            ref bufs,
            destination,
            packet_info,
            segmentation,
            transmit_time,
        } => {
            if matches!(op, SyscallOp::SendMsgZeroCopy { .. }) && any_no_pin(bufs) {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            // The driver copies the payload itself (`redox::send_datagram`).
            #[cfg(target_os = "redox")]
            if bufs.iter().any(|buf| matches!(buf.cpu_view(), CpuView::Kernel)) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            let raw = if bufs.is_empty() { None } else { Some(raw_bufs(bufs, Flow::Out)?) };
            let target = resolve(files, target)?;
            let message = crate::sys::SendMsg {
                bufs: raw,
                destination,
                packet_info,
                segmentation,
                transmit_time,
            };
            if matches!(op, SyscallOp::SendMsgZeroCopy { .. }) {
                Request::SendMsgZeroCopy { target, message }
            } else {
                Request::SendMsg { target, message }
            }
        }
        #[cfg(unix)]
        SyscallOp::SendHandles { target, marker, ref handles, .. } => Request::SendHandles {
            target: resolve(files, target)?,
            rights: crate::sys::unix::rights::Send::new(marker, handles)?,
        },
        #[cfg(windows)]
        SyscallOp::SendHandles { target, marker, ref handles, process, .. } => {
            Request::SendHandles {
                target: resolve(files, target)?,
                message: crate::sys::windows::handles::SendInput::new(process, marker, handles)?,
            }
        }
        #[cfg(unix)]
        SyscallOp::RecvHandles { target, ref buf } => {
            Request::RecvHandles { target: resolve(files, target)?, buf: buf.raw() }
        }
        #[cfg(windows)]
        SyscallOp::RecvHandles { ref receive } => Request::RecvHandles {
            target: resolve(files, receive.target)?,
            buf: receive.buf.raw(),
            accept_sockets: receive.accept_sockets,
        },
        SyscallOp::SendZeroCopy { target, ref buf } => {
            if buf.pin_policy() == PinPolicy::NoPin {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::SendZeroCopy { target: resolve(files, target)?, buf: raw(buf, Flow::Out)? }
        }
        // Zero-copy receive never degrades silently to a copying receive;
        // refused until an active driver implements a verified kernel primitive.
        SyscallOp::RecvZeroCopy { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        SyscallOp::Socket { domain, kind, setup } => Request::Socket { domain, kind, setup },
        SyscallOp::Accept { target, .. } => Request::Accept { target: resolve(files, target)? },
        SyscallOp::Connect { target, address } => {
            Request::Connect { target: resolve(files, target)?, address }
        }
        SyscallOp::ConnectWithSetup { target, address, setup } => {
            let target = resolve(files, target)?;
            crate::options::validate_connect(target, setup)?;
            Request::Connect { target, address }
        }
        SyscallOp::Bind { target, address } => {
            Request::Bind { target: resolve(files, target)?, address }
        }
        SyscallOp::Listen { target, backlog } => {
            Request::Listen { target: resolve(files, target)?, backlog }
        }
        SyscallOp::SetOption { target, option } => {
            let target = resolve(files, target)?;
            crate::options::validate_option(target, option)?;
            Request::SetOption { target, option }
        }
        SyscallOp::Shutdown { target, how } => {
            Request::Shutdown { target: resolve(files, target)?, how }
        }
        SyscallOp::PipeConnect { target } => {
            Request::PipeConnect { target: resolve(files, target)? }
        }
        SyscallOp::PipeDisconnect { target } => {
            Request::PipeDisconnect { target: resolve(files, target)? }
        }
        SyscallOp::LockFile { target, mode, range, wait } => {
            Request::LockFile { target: resolve(files, target)?, mode, range, wait }
        }
        SyscallOp::UnlockFile { target, range } => {
            Request::UnlockFile { target: resolve(files, target)?, range }
        }
        SyscallOp::SerialControl { target, control } => {
            Request::SerialControl { target: resolve(files, target)?, control }
        }
        SyscallOp::I2cControl { target, control } => {
            Request::I2cControl { target: resolve(files, target)?, control }
        }
        SyscallOp::WatchVnode { target, events } => {
            if events.is_empty() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::WatchVnode { target: resolve(files, target)?, events }
        }
        SyscallOp::PollReady { target, interest } => {
            if interest.is_empty() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            let target = resolve(files, target)?;
            #[cfg(unix)]
            crate::sys::os::validate_pollable(target.descriptor)?;
            Request::PollReady { target, interest }
        }
        SyscallOp::FenceWait { target } => {
            let target = resolve(files, target)?;
            #[cfg(target_os = "linux")]
            crate::sys::os::validate_fence(target.descriptor)?;
            Request::FenceWait { target }
        }
        SyscallOp::SerialDrain { target } => {
            Request::SerialDrain { target: resolve(files, target)? }
        }
        SyscallOp::SerialWait { target, events } => {
            if events.is_empty() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::SerialWait { target: resolve(files, target)?, events }
        }
        SyscallOp::OpenAt { dir, ref path, access, disposition, setup } => {
            let dir = resolve_dir(files, dir)?;
            #[cfg(windows)]
            crate::sys::os::validate_child(dir, path)?;
            open_at(dir, path, access, disposition, setup)?
        }
        SyscallOp::Close { ref descriptor } => Request::Close {
            descriptor: core::cfg_select! {
                windows => { crate::sys::os::close_target(descriptor)? }
                _ => { crate::sys::os::raw(descriptor) }
            },
        },
        SyscallOp::Statx { dir, ref path, symlinks, ref buf } => {
            let dir = resolve_dir(files, dir)?;
            #[cfg(windows)]
            crate::sys::os::validate_stat_target(dir, path)?;
            Request::Statx { dir, path: RawPath::new(path), symlinks, out: buf.raw() }
        }
        SyscallOp::MkdirAt { dir, ref path } => {
            let dir = resolve_dir(files, dir)?;
            #[cfg(windows)]
            crate::sys::os::validate_child(dir, path)?;
            Request::MkdirAt { dir, path: RawPath::new(path) }
        }
        SyscallOp::UnlinkAt { dir, ref path, kind } => {
            let dir = resolve_dir(files, dir)?;
            #[cfg(windows)]
            crate::sys::os::validate_child(dir, path)?;
            Request::UnlinkAt { dir, path: RawPath::new(path), kind }
        }
        SyscallOp::RenameAt { from_dir, ref from, to_dir, ref to } => {
            let from_dir = resolve_dir(files, from_dir)?;
            let to_dir = resolve_dir(files, to_dir)?;
            #[cfg(windows)]
            {
                crate::sys::os::validate_child(from_dir, from)?;
                crate::sys::os::validate_child(to_dir, to)?;
            }
            Request::RenameAt { from_dir, from: RawPath::new(from), to_dir, to: RawPath::new(to) }
        }
        SyscallOp::FsSync { target, data_only } => {
            Request::FsSync { target: resolve(files, target)?, data_only }
        }
        SyscallOp::Truncate { target, len } => {
            if i64::try_from(len).is_err() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::Truncate { target: resolve(files, target)?, len }
        }
        SyscallOp::SymlinkAt { ref target, dir, ref link } => {
            let dir = resolve_dir(files, dir)?;
            #[cfg(windows)]
            {
                crate::sys::os::validate_child(dir, link)?;
                crate::sys::os::links::validate_target(target.as_c_str())?;
            }
            Request::SymlinkAt { target: RawPath::new(target), dir, link: RawPath::new(link) }
        }
        SyscallOp::LinkAt { old_dir, ref old_path, new_dir, ref new_path, symlinks } => {
            let old_dir = resolve_dir(files, old_dir)?;
            let new_dir = resolve_dir(files, new_dir)?;
            #[cfg(windows)]
            {
                crate::sys::os::validate_child(old_dir, old_path)?;
                crate::sys::os::validate_child(new_dir, new_path)?;
            }
            Request::LinkAt {
                old_dir,
                old_path: RawPath::new(old_path),
                new_dir,
                new_path: RawPath::new(new_path),
                symlinks,
            }
        }
        SyscallOp::FileAdvise { target, offset, len, advice } => {
            if i64::try_from(offset).is_err() || i64::try_from(len).is_err() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            // `F_RDADVISE` reads ahead a range; Apple's other advice is
            // about the whole file.
            #[cfg(target_vendor = "apple")]
            if !matches!(advice, crate::op::FileAdvice::WillNeed) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            #[cfg(windows)]
            crate::sys::os::files::validate_advice(advice)?;
            Request::FileAdvise { target: resolve(files, target)?, offset, len, advice }
        }
        SyscallOp::SyncFileRange { target, offset, len, flags } => {
            if i64::try_from(offset).is_err() || i64::try_from(len).is_err() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            // `fsync_range(2)` writes and waits, and does no part of it alone.
            #[cfg(target_os = "netbsd")]
            if !flags
                .contains(crate::op::SyncRangeFlags::WRITE | crate::op::SyncRangeFlags::WAIT_AFTER)
            {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            Request::SyncFileRange { target: resolve(files, target)?, offset, len, flags }
        }
        SyscallOp::GetXattr { ref path, ref name, ref buf } => {
            #[cfg(windows)]
            {
                crate::sys::os::files::validate_path(path)?;
                crate::sys::os::files::validate_get(name, buf.cpu_view())?;
            }
            #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
            crate::sys::os::validate_get(buf.cpu_view())?;
            Request::GetXattr {
                path: RawPath::new(path),
                name: RawPath::new(name),
                buf: raw(buf, Flow::In)?,
            }
        }
        // `extattr_set_file(2)` cannot tell a new attribute from an old one.
        #[cfg(target_os = "freebsd")]
        SyscallOp::SetXattr { flags, .. } | SyscallOp::FSetXattr { flags, .. }
            if flags != crate::op::XattrFlags::ReplaceOrCreate =>
        {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        // No illumos call replaces only a name that exists.
        #[cfg(event_ports)]
        SyscallOp::SetXattr { flags: crate::op::XattrFlags::Replace, .. }
        | SyscallOp::FSetXattr { flags: crate::op::XattrFlags::Replace, .. } => {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        SyscallOp::SetXattr { ref path, ref name, ref value, flags } => {
            let raw = raw(value, Flow::Out)?;
            #[cfg(windows)]
            {
                crate::sys::os::files::validate_path(path)?;
                crate::sys::os::files::validate_set(name, value.cpu_view(), raw.len, flags)?;
            }
            Request::SetXattr {
                path: RawPath::new(path),
                name: RawPath::new(name),
                value: raw,
                flags,
            }
        }
        SyscallOp::FGetXattr { target, ref name, ref buf } => {
            #[cfg(windows)]
            crate::sys::os::files::validate_get(name, buf.cpu_view())?;
            #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
            crate::sys::os::validate_get(buf.cpu_view())?;
            Request::FGetXattr {
                target: resolve(files, target)?,
                name: RawPath::new(name),
                buf: raw(buf, Flow::In)?,
            }
        }
        SyscallOp::FSetXattr { target, ref name, ref value, flags } => {
            let raw = raw(value, Flow::Out)?;
            #[cfg(windows)]
            crate::sys::os::files::validate_set(name, value.cpu_view(), raw.len, flags)?;
            Request::FSetXattr {
                target: resolve(files, target)?,
                name: RawPath::new(name),
                value: raw,
                flags,
            }
        }
        SyscallOp::RawFcntl { target, ref call } => {
            let call = call.0;
            let may_block =
                crate::sys::fcntl::admit(FcntlOs::CURRENT, call.cmd, call.arg, call.vetting)
                    .map_err(Error::new)?;
            Request::RawFcntl { target: resolve(files, target)?, call, may_block }
        }
        #[cfg(all(windows, charon_hazmat))]
        SyscallOp::DeviceIoControl(ref call) => {
            if call.code != windows_sys::Win32::System::Ioctl::FSCTL_GET_COMPRESSION {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            let target = resolve(files, call.target)?;
            let out = raw(&call.out, Flow::In)?
                .subrange(0, crate::sys::windows::COMPRESSION_SIZE)
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            Request::DeviceIoControl { target, out }
        }
        SyscallOp::RawIoctl { target, ref call } => {
            Request::RawIoctl { target: resolve(files, target)?, call: call.0 }
        }
        SyscallOp::RawUringCmd { target, ref cmd, ref buf } => Request::RawUringCmd {
            target: resolve(files, target)?,
            cmd_op: cmd.cmd_op,
            cmd: cmd.cmd,
            buf: buf
                .as_ref()
                .map(|buf| {
                    // The driver may read past `len` and its writes never
                    // advance `initialized`, so only a fully initialised
                    // buffer keeps stale heap bytes away from it.
                    if buf.initialized() < buf.capacity() {
                        return Err(Error::new(ErrorKind::InvalidInput));
                    }
                    raw(buf, Flow::In)
                })
                .transpose()?,
        },
        SyscallOp::Fallocate { target, offset, len, mode } => {
            // The kernel takes signed offsets and lengths.
            let end = offset.checked_add(len.get()).filter(|&end| i64::try_from(end).is_ok());
            end.ok_or(Error::new(ErrorKind::InvalidInput))?;
            #[cfg(target_vendor = "apple")]
            if !matches!(mode, crate::op::Allocation::PunchHole) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            Request::Fallocate { target: resolve(files, target)?, offset, len, mode }
        }
        SyscallOp::Splice { from, from_offset, to, to_offset, len } => {
            // As for `Fallocate`; `u64::MAX` would also read as "no offset".
            if [from_offset, to_offset].into_iter().flatten().any(|o| i64::try_from(o).is_err()) {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::Splice {
                from: resolve(files, from)?,
                from_offset,
                to: resolve(files, to)?,
                to_offset,
                len,
            }
        }
        SyscallOp::Tee { from, to, len } => {
            Request::Tee { from: resolve(files, from)?, to: resolve(files, to)?, len }
        }
        SyscallOp::CopyFileRange { from, from_offset, to, to_offset, len } => {
            // `loff_t`s, as for `Splice`.
            if [from_offset, to_offset].into_iter().flatten().any(|o| i64::try_from(o).is_err()) {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::CopyFileRange {
                from: resolve(files, from)?,
                from_offset,
                to: resolve(files, to)?,
                to_offset,
                len,
            }
        }
        SyscallOp::Transfer { ref from, ref to, len } => {
            match transfer_route(files, from, to, len, true, true)? {
                TransferRoute::Direct(request) => request,
                TransferRoute::Bounce(_) => return Err(Error::new(ErrorKind::Unsupported)),
            }
        }
        SyscallOp::MemAdvise { ref buf, advice, ref vouch } => {
            let assurance = Assurance::from(vouch.as_ref());
            Request::MemAdvise { buf: advised(buf, advice, assurance, quirks, primary)?, advice }
        }
        SyscallOp::VmCommit { .. }
        | SyscallOp::VmDecommit { .. }
        | SyscallOp::MemMap { .. }
        | SyscallOp::MemUnmap { .. } => vm_request(op, files, reservations)?,
        SyscallOp::Timeout { duration } => Request::Timeout { duration },
        SyscallOp::LinkTimeout { duration } => Request::LinkTimeout { duration },
        SyscallOp::SignalWait { ref buf } => signal_wait(buf, pcb)?,
        SyscallOp::Pipe { setup } => {
            Request::Pipe { setup, out: crate::sys::RawPipeOut::dangling() }
        }
        SyscallOp::WaitChild { ref child, mode } => {
            if child.is_reaped() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            Request::WaitChild {
                pid: child.id(),
                #[cfg(target_os = "linux")]
                pidfd: child.pidfd(),
                #[cfg(windows)]
                handle: child.as_handle(),
                mode,
            }
        }
        SyscallOp::Spawn { ref command } => {
            command.check()?;
            Request::Spawn { command: command.raw() }
        }
        SyscallOp::FutexWait { ref word, expected } => Request::FutexWait { word, expected },
        SyscallOp::FutexWake { ref word, max_waiters } => Request::FutexWake { word, max_waiters },
        SyscallOp::ResolveDns { ref host, port, family, ref buf } => {
            Request::ResolveDns { host: RawPath::new(host), port, family, out: buf.raw() }
        }
        #[cfg(feature = "crypto")]
        SyscallOp::AeadSeal { ref key, nonce, ref aad, ref src, ref dst } => {
            Request::Crypto(CryptoRequest::aead_seal(key, nonce, aad.as_bytes(), src, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::AeadOpen { ref key, nonce, ref aad, ref src, ref dst } => {
            Request::Crypto(CryptoRequest::aead_open(key, nonce, aad.as_bytes(), src, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Hash { algorithm, ref buf } => {
            Request::Crypto(CryptoRequest::hash(algorithm, buf)?)
        }
        #[cfg(feature = "compression")]
        SyscallOp::Compress { config, ref src, ref dst } => {
            Request::Compression(CompressionRequest::compress(config, src, dst)?)
        }
        #[cfg(feature = "compression")]
        SyscallOp::Decompress { config, ref src, ref dst } => {
            Request::Compression(CompressionRequest::decompress(config, src, dst)?)
        }
        #[cfg(feature = "checksum")]
        SyscallOp::Checksum { algorithm, ref buf } => {
            Request::Checksum(ChecksumRequest::new(algorithm, buf)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Mac { ref key, ref buf, ref dst } => {
            Request::Crypto(CryptoRequest::mac(key, buf, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Kdf { ref key, ref params, ref dst } => {
            Request::Crypto(CryptoRequest::kdf(key, params, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Sign { ref key, ref src, ref dst } => {
            Request::Crypto(CryptoRequest::sign(key, src, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::Verify { ref key, ref message, ref signature } => {
            Request::Crypto(CryptoRequest::verify(key, message, signature)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::KeyExchange { ref secret, ref peer, ref dst } => {
            Request::Crypto(CryptoRequest::key_exchange(secret, peer, dst)?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::AsymmetricSeal { ref recipient, ref info, ref aad, ref src, ref dst } => {
            Request::Crypto(CryptoRequest::asymmetric_seal(
                recipient,
                info.as_bytes(),
                aad.as_bytes(),
                src,
                dst,
            )?)
        }
        #[cfg(feature = "crypto")]
        SyscallOp::AsymmetricOpen { ref recipient, ref info, ref aad, ref src, ref dst } => {
            Request::Crypto(CryptoRequest::asymmetric_open(
                recipient,
                info.as_bytes(),
                aad.as_bytes(),
                src,
                dst,
            )?)
        }
    })
}

#[derive(Debug, Clone, Copy)]
struct BouncePlan {
    source: BounceSource,
    from_id: ResourceId<'static>,
    from_offset: Option<u64>,
    dest: BounceDest,
    len: u32,
}

#[expect(
    clippy::large_enum_variant,
    reason = "kept inline to avoid per-operation heap allocation (AGENTS.md §0)"
)]
enum TransferRoute<'a> {
    Direct(Request<'a>),
    Bounce(BouncePlan),
}

const fn unbrand_id(id: ResourceId<'_>) -> ResourceId<'static> {
    ResourceId::new(id.index, id.generation)
}

/// Lowers a `Transfer` either to one direct request or to a two-step bounce
/// plan through an engine-owned buffer.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for an offset past `i64::MAX`, a read-only
/// destination buffer, or two buffers the CPU may not copy `len` bytes
/// between ([`MemCopy::new`]); [`ErrorKind::BadDescriptor`] for an id no
/// longer registered.
fn transfer_route<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    from: &Endpoint<'_, S>,
    to: &Endpoint<'_, S>,
    len: u32,
    has_copy_file_range: bool,
    has_splice: bool,
) -> Result<TransferRoute<'a>, Error> {
    let capped = |buf, flow| raw(buf, flow).map(|raw| raw.capped(len));
    match (from, to) {
        (Endpoint::Buffer(from), Endpoint::Buffer(to)) => {
            Ok(TransferRoute::Direct(Request::MemCopy { copy: MemCopy::new(from, to, len)? }))
        }
        (Endpoint::Buffer(buf), Endpoint::Seekable { file, offset }) => {
            let target = resolve(files, (*file).into())?;
            reject_direct(target)?;
            reject_pin_target(target, buf.pin_policy() == PinPolicy::NoPin)?;
            Ok(TransferRoute::Direct(Request::Write {
                target,
                buf: capped(buf, Flow::Out)?,
                offset: Some(file_offset(*offset)?),
            }))
        }
        (Endpoint::Buffer(buf), Endpoint::Sequential(stream)) => {
            let target = resolve(files, (*stream).into())?;
            let buf = capped(buf, Flow::Out)?;
            Ok(TransferRoute::Direct(sequential_request(target, buf, Flow::Out)))
        }
        (Endpoint::Seekable { file, offset }, Endpoint::Buffer(buf)) => {
            let target = resolve(files, (*file).into())?;
            reject_direct(target)?;
            reject_pin_target(target, buf.pin_policy() == PinPolicy::NoPin)?;
            Ok(TransferRoute::Direct(Request::Read {
                target,
                buf: capped(buf, Flow::In)?,
                offset: Some(file_offset(*offset)?),
            }))
        }
        (Endpoint::Sequential(stream), Endpoint::Buffer(buf)) => {
            let target = resolve(files, (*stream).into())?;
            let buf = capped(buf, Flow::In)?;
            Ok(TransferRoute::Direct(sequential_request(target, buf, Flow::In)))
        }
        _ => transfer_end_to_end(files, from, to, len, has_copy_file_range, has_splice),
    }
}

fn sequential_request(target: Target<'_>, buf: RawBuf, flow: Flow) -> Request<'_> {
    match (medium(target), flow) {
        (Medium::Socket, Flow::In) => Request::Recv { target, buf },
        (Medium::Socket, Flow::Out) => Request::Send { target, buf },
        (Medium::Pipe | Medium::Other, Flow::In) => Request::Read { target, buf, offset: None },
        (Medium::Pipe | Medium::Other, Flow::Out) => Request::Write { target, buf, offset: None },
    }
}

fn transfer_end_to_end<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    from: &Endpoint<'_, S>,
    to: &Endpoint<'_, S>,
    len: u32,
    has_copy_file_range: bool,
    has_splice: bool,
) -> Result<TransferRoute<'a>, Error> {
    let splice = |from, from_offset, to, to_offset| {
        TransferRoute::Direct(Request::Splice { from, from_offset, to, to_offset, len })
    };
    Ok(match (from, to) {
        (
            Endpoint::Seekable { file: from, offset: from_offset },
            Endpoint::Seekable { file: to, offset: to_offset },
        ) => {
            let (from_t, to_t) = (resolve(files, (*from).into())?, resolve(files, (*to).into())?);
            reject_direct(from_t)?;
            reject_direct(to_t)?;
            let (from_off, to_off) = (file_offset(*from_offset)?, file_offset(*to_offset)?);
            if has_copy_file_range {
                TransferRoute::Direct(Request::CopyFileRange {
                    from: from_t,
                    from_offset: Some(from_off),
                    to: to_t,
                    to_offset: Some(to_off),
                    len,
                })
            } else {
                TransferRoute::Bounce(BouncePlan {
                    source: BounceSource::Seekable,
                    from_id: unbrand_id(from.id()),
                    from_offset: Some(from_off),
                    dest: BounceDest::Seekable { file: unbrand_id(to.id()), offset: to_off },
                    len,
                })
            }
        }
        (Endpoint::Seekable { file, offset }, Endpoint::Sequential(stream)) => {
            let (from_t, to_t) =
                (resolve(files, (*file).into())?, resolve(files, (*stream).into())?);
            reject_direct(from_t)?;
            let from_off = file_offset(*offset)?;
            if medium(to_t) == Medium::Pipe && has_splice {
                splice(from_t, Some(from_off), to_t, None)
            } else {
                TransferRoute::Bounce(BouncePlan {
                    source: BounceSource::Seekable,
                    from_id: unbrand_id(file.id()),
                    from_offset: Some(from_off),
                    dest: BounceDest::Sequential(unbrand_id(stream.id())),
                    len,
                })
            }
        }
        (Endpoint::Sequential(stream), Endpoint::Seekable { file, offset }) => {
            let (from_t, to_t) =
                (resolve(files, (*stream).into())?, resolve(files, (*file).into())?);
            reject_direct(to_t)?;
            let to_off = file_offset(*offset)?;
            if medium(from_t) == Medium::Pipe && has_splice {
                splice(from_t, None, to_t, Some(to_off))
            } else {
                TransferRoute::Bounce(BouncePlan {
                    source: BounceSource::Sequential,
                    from_id: unbrand_id(stream.id()),
                    from_offset: None,
                    dest: BounceDest::Seekable { file: unbrand_id(file.id()), offset: to_off },
                    len,
                })
            }
        }
        (Endpoint::Sequential(from), Endpoint::Sequential(to)) => {
            let (from_t, to_t) = (resolve(files, (*from).into())?, resolve(files, (*to).into())?);
            reject_direct(from_t)?;
            reject_direct(to_t)?;
            let from_ktls_rx =
                files.get(from.id().index, from.id().generation).is_some_and(|r| r.tls.has_rx());
            // Keep pipe-splice zero-copy TX-only for kTLS sockets: RX kTLS
            // sockets carry TLS record-type control messages that splice cannot
            // surface cleanly.
            let splice_ok = has_splice
                && match (medium(from_t), medium(to_t)) {
                    (Medium::Pipe, Medium::Pipe | Medium::Socket) => true,
                    (Medium::Socket, Medium::Pipe) => !from_ktls_rx,
                    _ => false,
                };
            if splice_ok {
                splice(from_t, None, to_t, None)
            } else {
                TransferRoute::Bounce(BouncePlan {
                    source: BounceSource::Sequential,
                    from_id: unbrand_id(from.id()),
                    from_offset: None,
                    dest: BounceDest::Sequential(unbrand_id(to.id())),
                    len,
                })
            }
        }
        (Endpoint::Buffer(_), _) | (_, Endpoint::Buffer(_)) => {
            return Err(Error::new(ErrorKind::Unsupported));
        }
    })
}

#[derive(Clone, Copy)]
enum EndOp {
    Read,
    Write,
    Recv,
    Send,
}

impl EndOp {
    const fn as_kind(self) -> SyscallOpKind {
        match self {
            Self::Read => SyscallOpKind::Read,
            Self::Write => SyscallOpKind::Write,
            Self::Recv => SyscallOpKind::Recv,
            Self::Send => SyscallOpKind::Send,
        }
    }
}

const fn end_op(medium: Medium, seekable: bool, flow: Flow) -> EndOp {
    if seekable {
        return match flow {
            Flow::In => EndOp::Read,
            Flow::Out => EndOp::Write,
        };
    }
    match (medium, flow) {
        (Medium::Socket, Flow::In) => EndOp::Recv,
        (Medium::Socket, Flow::Out) => EndOp::Send,
        (Medium::Pipe | Medium::Other, Flow::In) => EndOp::Read,
        (Medium::Pipe | Medium::Other, Flow::Out) => EndOp::Write,
    }
}

const fn end_op_kind(medium: Medium, seekable: bool, flow: Flow) -> SyscallOpKind {
    end_op(medium, seekable, flow).as_kind()
}

enum PlanSource {
    Unset,
    Direct(u16),
    Fused(Option<u16>, Option<u16>),
    Vectored(heapless::Vec<Option<u16>, MAX_IOV>),
}

type PlanSources = [PlanSource; MAX_NODES];

#[derive(Clone, Copy)]
struct VectoredMemberMeta<'e> {
    id: ResourceId<'e>,
    mode: VectoredMode,
    offset: u64,
    len: u32,
    /// The buffer's address, for page lists ([`scatter_page`]).
    addr: usize,
}

fn vectored_member_meta<'e, S: KernelSource>(
    op: &GraphOp<'e, S>,
) -> Option<VectoredMemberMeta<'e>> {
    match op {
        GraphOp::Syscall(SyscallOp::Read {
            target: TargetDescriptor::Registered(id),
            buf,
            offset: Some(offset),
        }) => vectored_read_meta(*id, buf, *offset, VectoredMode::CachedRead),
        GraphOp::Syscall(SyscallOp::Write {
            target: TargetDescriptor::Registered(id),
            buf,
            offset: Some(offset),
        }) => vectored_write_meta(*id, buf, *offset, VectoredMode::CachedWrite),
        GraphOp::Syscall(SyscallOp::ReadDirect {
            target: TargetDescriptor::Registered(id),
            buf,
            offset,
        }) => vectored_read_meta(*id, buf, *offset, VectoredMode::DirectRead),
        GraphOp::Syscall(SyscallOp::WriteDirect {
            target: TargetDescriptor::Registered(id),
            buf,
            offset,
        }) => vectored_write_meta(*id, buf, *offset, VectoredMode::DirectWrite),
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { .. } | GraphOp::TlsDecrypt { .. } => None,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { .. } => None,
        GraphOp::StreamItem { .. }
        | GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::ReadSeekable { .. }
        | GraphOp::RecvSequential { .. }
        | GraphOp::WriteSeekable { .. }
        | GraphOp::SendSequential { .. }
        | GraphOp::Syscall(_) => None,
    }
}

fn vectored_read_meta<'e, S: KernelSource>(
    id: ResourceId<'e>,
    buf: &IoBuf<S, Unsubmitted>,
    offset: u64,
    mode: VectoredMode,
) -> Option<VectoredMemberMeta<'e>> {
    if buf.protection() != Protection::ReadWrite {
        return None;
    }
    let (ptr, cap, _) = buf.raw_parts();
    let len = u32::try_from(cap).ok().filter(|&l| l > 0)?;
    Some(VectoredMemberMeta { id, mode, offset, len, addr: ptr.as_ptr().addr() })
}

fn vectored_write_meta<'e, S: KernelSource>(
    id: ResourceId<'e>,
    buf: &IoBuf<S, Unsubmitted>,
    offset: u64,
    mode: VectoredMode,
) -> Option<VectoredMemberMeta<'e>> {
    let (ptr, _, used) = buf.raw_parts();
    let len = u32::try_from(used).ok().filter(|&l| l > 0)?;
    Some(VectoredMemberMeta { id, mode, offset, len, addr: ptr.as_ptr().addr() })
}

fn record_vectored_edge(
    out_count: &mut [u16; MAX_NODES],
    in_count: &mut [u16; MAX_NODES],
    sole_pred: &mut [Option<u16>; MAX_NODES],
    edge: crate::graph::GraphEdge,
) {
    let linear =
        edge.kind == crate::graph::EdgeKind::Dependency && edge.port == crate::graph::Port::NoData;
    if let Some(slot) = out_count.get_mut(usize::from(edge.src)) {
        *slot = slot.saturating_add(1);
    }
    let Some(slot) = in_count.get_mut(usize::from(edge.dst)) else {
        return;
    };
    *slot = slot.saturating_add(1);
    if let Some(pred) = sole_pred.get_mut(usize::from(edge.dst)) {
        *pred = if *slot == 1 && linear { Some(edge.src) } else { None };
    }
}

/// The page size of the list direct vectored I/O is built from on this
/// target (Windows' `ReadFileScatter` / `WriteFileGather`, the only route
/// there), or `None` where no page list limits it.
#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other targets'")]
fn scatter_page() -> Option<usize> {
    Some(crate::sys::windows::page_size())
}

/// No page list limits vectored I/O off Windows.
#[cfg(not(windows))]
const fn scatter_page() -> Option<usize> {
    None
}

/// The pages a run covers with `meta` appended to a run covering
/// `so_far`: `Some(0)` where no page list applies (`page` is `None`),
/// `None` where the member would break the list's rule
/// ([`scatter_extend`]) or the run already does.
fn run_pages(
    page: Option<usize>,
    so_far: Option<usize>,
    meta: &VectoredMemberMeta<'_>,
) -> Option<usize> {
    let Some(page) = page else {
        return Some(0);
    };
    scatter_extend(page, so_far?, meta.addr, usize_from(meta.len))
}

/// Which nodes continue a contiguous vectored run (`Shape::plan`'s
/// `vectored_cont`). With `page`, a run also keeps Windows' page-list
/// rule, so a fused node never fails where its members would not.
fn graph_vectored_mask<S: KernelSource>(graph: &OpGraph<'_, S>, page: Option<usize>) -> u64 {
    let mut in_count = [0_u16; MAX_NODES];
    let mut out_count = [0_u16; MAX_NODES];
    let mut sole_pred = [None; MAX_NODES];
    for &edge in graph.shape().edges() {
        record_vectored_edge(&mut out_count, &mut in_count, &mut sole_pred, edge);
    }
    let mut run_len = [1_u8; MAX_NODES];
    let mut run_bytes = [0_u32; MAX_NODES];
    let mut run_page_count = [None::<usize>; MAX_NODES];
    let mut mask = 0_u64;
    let metas: heapless::Vec<_, MAX_NODES> = graph.ops().iter().map(vectored_member_meta).collect();
    for cur in 0..graph.len() {
        let Some(Some(cur_meta)) = metas.get(cur) else {
            continue;
        };
        if let Some(slot) = run_bytes.get_mut(cur) {
            *slot = cur_meta.len;
        }
        if let Some(slot) = run_page_count.get_mut(cur) {
            *slot = run_pages(page, Some(0), cur_meta);
        }
        let Some(prev) = sole_pred.get(cur).copied().flatten().map(usize::from) else {
            continue;
        };
        if out_count.get(prev).copied().unwrap_or(0) != 1 {
            continue;
        }
        let Some(Some(prev_meta)) = metas.get(prev) else {
            continue;
        };
        let prev_len = run_len.get(prev).copied().unwrap_or(1);
        let prev_bytes = run_bytes.get(prev).copied().unwrap_or(0);
        let contiguous = prev_meta.id == cur_meta.id
            && prev_meta.mode == cur_meta.mode
            && prev_meta.offset.checked_add(u64::from(prev_meta.len)) == Some(cur_meta.offset);
        let Some(new_bytes) = prev_bytes.checked_add(cur_meta.len) else {
            continue;
        };
        let prev_pages = run_page_count.get(prev).copied().flatten();
        let Some(new_pages) = run_pages(page, prev_pages, cur_meta) else {
            continue;
        };
        if contiguous && usize::from(prev_len) < MAX_IOV {
            mask |= steps::bit(cur);
            if let Some(slot) = run_page_count.get_mut(cur) {
                *slot = Some(new_pages);
            }
            if let Some(slot) = run_len.get_mut(cur) {
                *slot = prev_len.saturating_add(1);
            }
            if let Some(slot) = run_bytes.get_mut(cur) {
                *slot = new_bytes;
            }
        }
    }
    mask
}

fn node_splice_flags<S: KernelSource>(
    files: &Slots<RegisteredFile>,
    op: &GraphOp<'_, S>,
) -> (bool, bool) {
    match op {
        GraphOp::ReadSeekable { .. } | GraphOp::WriteSeekable { .. } => (false, true),
        GraphOp::RecvSequential { stream, .. } => {
            let Ok(target) = resolve(files, stream.id().into()) else {
                return (false, false);
            };
            // Keep splice zero-copy TX-only on kTLS sockets: RX kTLS stays on
            // recvmsg/FusedTlsRecv so non-application-data records are decoded.
            let rx_ktls = files
                .get(stream.id().index, stream.id().generation)
                .is_some_and(|r| r.tls.has_rx());
            match medium(target) {
                Medium::Pipe => (true, true),
                Medium::Socket if !rx_ktls => (false, true),
                Medium::Socket | Medium::Other => (false, false),
            }
        }
        GraphOp::SendSequential { stream, .. } => {
            let Ok(target) = resolve(files, stream.id().into()) else {
                return (false, false);
            };
            match medium(target) {
                Medium::Pipe => (true, true),
                Medium::Socket => (false, true),
                Medium::Other => (false, false),
            }
        }
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { .. } | GraphOp::TlsDecrypt { .. } => (false, false),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { .. } => (false, false),
        GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::StreamItem { .. }
        | GraphOp::Syscall(_) => (false, false),
    }
}

/// A node with a typed descriptor output must have a user for each descriptor
/// ([`steps::plan_handoff`]).
fn graph_descriptor_plan<S: KernelSource>(
    graph: &OpGraph<'_, S>,
    planned: &PlannedGraph,
) -> Result<Option<GraphDescriptor>, Error> {
    use crate::graph::Port;
    let roles =
        graph.shape().nodes().iter().zip(graph.ops()).enumerate().map(|(idx, (shape, op))| {
            let role = match op {
                GraphOp::Syscall(_) => match shape.output_port {
                    Port::Seekable | Port::Sequential | Port::Socket => {
                        steps::HandoffRole::Producer
                    }
                    Port::Pipe => steps::HandoffRole::PairProducer,
                    Port::NoData | Port::Buffer => steps::HandoffRole::Neither,
                },
                GraphOp::ReadOpened { .. }
                | GraphOp::WriteOpened { .. }
                | GraphOp::RecvAccepted { .. }
                | GraphOp::SendAccepted { .. }
                | GraphOp::ConnectCreated { .. }
                | GraphOp::ReadPiped { .. } => steps::HandoffRole::Consumer,
                GraphOp::WritePiped { .. } => steps::HandoffRole::WriteEndConsumer,
                GraphOp::StreamItem { .. }
                | GraphOp::ReadSeekable { .. }
                | GraphOp::RecvSequential { .. }
                | GraphOp::WriteSeekable { .. }
                | GraphOp::SendSequential { .. } => steps::HandoffRole::Neither,
                #[cfg(feature = "crypto")]
                GraphOp::TlsEncrypt { .. } | GraphOp::TlsDecrypt { .. } => {
                    steps::HandoffRole::Neither
                }
                #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
                GraphOp::Transform { .. } => steps::HandoffRole::Neither,
            };
            let index = match planned.outcome_map().get(idx) {
                Some(OutcomeTarget::Direct(index)) => Some(usize::from(*index)),
                _ => None,
            };
            (role, index)
        });
    let plan = steps::plan_handoff(roles).map_err(|()| Error::new(ErrorKind::InvalidInput))?;
    Ok(plan.map(GraphDescriptor::new))
}

fn planned_sources(planned: &PlannedGraph) -> PlanSources {
    let mut sources: PlanSources = [const { PlanSource::Unset }; MAX_NODES];
    for (orig, target) in planned.outcome_map().iter().enumerate() {
        let Ok(orig_u16) = u16::try_from(orig) else {
            continue;
        };
        match *target {
            OutcomeTarget::Direct(p) if let Some(slot) = sources.get_mut(usize::from(p)) => {
                *slot = PlanSource::Direct(orig_u16);
            }
            OutcomeTarget::Direct(_) => {}
            OutcomeTarget::FromFused { planned_node: p, role } => {
                record_fused_source(sources.get_mut(usize::from(p)), role, orig_u16);
            }
            OutcomeTarget::FromVectored { planned_node: p, member_index } => {
                record_vectored_source(sources.get_mut(usize::from(p)), member_index, orig_u16);
            }
        }
    }
    sources
}

fn record_fused_source(slot: Option<&mut PlanSource>, role: FusedRole, orig: u16) {
    let Some(slot) = slot else {
        return;
    };
    match (role, &mut *slot) {
        (FusedRole::Producer, PlanSource::Fused(prod, _)) => *prod = Some(orig),
        (FusedRole::Consumer, PlanSource::Fused(_, cons)) => *cons = Some(orig),
        (
            FusedRole::Producer,
            PlanSource::Unset | PlanSource::Direct(_) | PlanSource::Vectored(_),
        ) => {
            *slot = PlanSource::Fused(Some(orig), None);
        }
        (
            FusedRole::Consumer,
            PlanSource::Unset | PlanSource::Direct(_) | PlanSource::Vectored(_),
        ) => {
            *slot = PlanSource::Fused(None, Some(orig));
        }
    }
}

fn record_vectored_source(slot: Option<&mut PlanSource>, member_index: u8, orig: u16) {
    let Some(slot) = slot else {
        return;
    };
    let idx = usize::from(member_index);
    if idx >= MAX_IOV {
        return;
    }
    if !matches!(slot, PlanSource::Vectored(_)) {
        *slot = PlanSource::Vectored(heapless::Vec::new());
    }
    if let PlanSource::Vectored(vec) = slot {
        if vec.len() <= idx {
            vec.resize(idx + 1, None).ok();
        }
        if let Some(entry) = vec.get_mut(idx) {
            *entry = Some(orig);
        }
    }
}

fn lease_graph_buffers<S: KernelSource>(
    files: &Slots<RegisteredFile>,
    handoff_pool: &mut HandoffPool,
    planned_ops: &[Option<PlannedOp<'_, S>>; MAX_NODES],
    planned_len: usize,
    has_copy: bool,
    has_splice: bool,
) -> [Option<GraphBuf>; MAX_NODES] {
    let mut holders = [0_u64; MAX_NODES];
    let mut needs_buf = [false; MAX_NODES];
    for (node, slot) in planned_ops.iter().enumerate().take(planned_len) {
        match slot {
            Some(PlannedOp::Direct(op)) => {
                record_buffer_holder(
                    files,
                    op,
                    node,
                    has_copy,
                    has_splice,
                    &mut holders,
                    &mut needs_buf,
                );
            }
            #[cfg(feature = "crypto")]
            Some(PlannedOp::FusedTlsSend { input: TlsEncryptInput::Handoff(source), .. })
                if let Some(mask) = holders.get_mut(usize::from(*source)) =>
            {
                *mask |= steps::bit(node);
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Some(PlannedOp::FusedTransform { source, first, second, .. }) => {
                if first.outputs_buffer() || second.outputs_buffer() {
                    set_mask_and_need(&mut holders, &mut needs_buf, node);
                }
                if let Some(mask) = holders.get_mut(usize::from(*source)) {
                    *mask |= steps::bit(node);
                }
            }
            _ => {}
        }
    }
    let mut buffers: [Option<GraphBuf>; MAX_NODES] = [const { None }; MAX_NODES];
    for (node, (&need, &mask)) in needs_buf.iter().zip(holders.iter()).enumerate().take(planned_len)
    {
        if let Some(Some(PlannedOp::Direct(GraphOp::StreamItem { stream }))) = planned_ops.get(node)
            && let Some(slot) = buffers.get_mut(node)
        {
            *slot = Some(GraphBuf {
                memory: GraphMemory::Stream { source: *stream, lease: None },
                len: 0,
                holders: mask,
                exact_send: false,
            });
        } else if need
            && let (Some(slot), Some(memory)) = (buffers.get_mut(node), handoff_pool.take())
        {
            *slot = Some(GraphBuf {
                memory: GraphMemory::Heap(memory),
                len: 0,
                holders: mask,
                exact_send: is_exact_send_handoff(planned_ops.get(node)),
            });
        }
    }
    buffers
}

fn record_buffer_holder<S: KernelSource>(
    files: &Slots<RegisteredFile>,
    op: &GraphOp<'_, S>,
    node: usize,
    has_copy: bool,
    has_splice: bool,
    holders: &mut [u64; MAX_NODES],
    needs_buf: &mut [bool; MAX_NODES],
) {
    match op {
        GraphOp::StreamItem { .. }
        | GraphOp::ReadSeekable { .. }
        | GraphOp::RecvSequential { .. } => {
            set_mask_and_need(holders, needs_buf, node);
        }
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { input, .. } => {
            set_mask_and_need(holders, needs_buf, node);
            if let TlsEncryptInput::Handoff(source) = input
                && let Some(mask) = holders.get_mut(usize::from(*source))
            {
                *mask |= steps::bit(node);
            }
        }
        #[cfg(feature = "crypto")]
        GraphOp::TlsDecrypt { source, .. }
            if let Some(mask) = holders.get_mut(usize::from(*source)) =>
        {
            *mask |= steps::bit(node);
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { source, op } => {
            if op.outputs_buffer() {
                set_mask_and_need(holders, needs_buf, node);
            }
            if let Some(mask) = holders.get_mut(usize::from(*source)) {
                *mask |= steps::bit(node);
            }
        }
        GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. }
            if let Some(mask) = holders.get_mut(usize::from(*source)) =>
        {
            *mask |= steps::bit(node);
        }
        GraphOp::Syscall(SyscallOp::Transfer { from, to, len }) => {
            if matches!(
                transfer_route(files, from, to, *len, has_copy, has_splice),
                Ok(TransferRoute::Bounce(_))
            ) {
                set_mask_and_need(holders, needs_buf, node);
            }
        }
        #[cfg(feature = "crypto")]
        GraphOp::TlsDecrypt { .. } => {}
        GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::WriteSeekable { .. }
        | GraphOp::SendSequential { .. }
        | GraphOp::Syscall(_) => {}
    }
}

fn set_mask_and_need(
    holders: &mut [u64; MAX_NODES],
    needs_buf: &mut [bool; MAX_NODES],
    node: usize,
) {
    if let Some(mask) = holders.get_mut(node) {
        *mask |= steps::bit(node);
    }
    if let Some(flag) = needs_buf.get_mut(node) {
        *flag = true;
    }
}

fn push_vectored_partner(
    partners: &mut [heapless::Vec<CompletionCookie, MAX_IOV>; MAX_NODES],
    planned_idx: usize,
    cookie: CompletionCookie,
) {
    if let Some(list) = partners.get_mut(planned_idx) {
        list.push(cookie).ok();
    }
}

fn insert_graph_slots<'env, S: KernelSource>(
    slots: &mut Slots<Flight<'env, S>>,
    files: &mut Slots<RegisteredFile>,
    (key, repeat): ((u32, u16), Option<RepeatLane>),
    planned: &PlannedGraph,
    orig_kinds: &[SyscallOpKind; MAX_NODES],
    planned_ops: &mut [Option<PlannedOp<'env, S>>; MAX_NODES],
) -> (heapless::Vec<Ticket<'env, Running>, MAX_NODES>, heapless::Vec<CompletionCookie, MAX_NODES>) {
    let mut partner_cookies: [Option<CompletionCookie>; MAX_NODES] = [None; MAX_NODES];
    let mut vectored_partners: [heapless::Vec<CompletionCookie, MAX_IOV>; MAX_NODES] =
        [const { heapless::Vec::new() }; MAX_NODES];
    let mut planned_cookies: [Option<CompletionCookie>; MAX_NODES] = [None; MAX_NODES];
    let mut tickets = heapless::Vec::new();
    for (orig, &target) in planned.outcome_map().iter().enumerate() {
        let cookie = match target {
            OutcomeTarget::FromFused { planned_node, role: FusedRole::Producer } => {
                let kind = orig_kinds.get(orig).copied().unwrap_or(SyscallOpKind::Read);
                let c = insert_fused_partner_slot(slots, kind);
                store_cookie(&mut partner_cookies, usize::from(planned_node), c);
                c
            }
            OutcomeTarget::FromFused { planned_node, role: FusedRole::Consumer } => {
                let p = usize::from(planned_node);
                let partner = partner_cookies.get(p).copied().flatten();
                let c = insert_planned_slot(slots, files, (key, repeat), p, planned_ops, partner);
                store_cookie(&mut planned_cookies, p, c);
                c
            }
            OutcomeTarget::FromVectored { planned_node, member_index } => {
                let p = usize::from(planned_node);
                let total = vectored_member_count(planned_ops, p);
                if usize::from(member_index) + 1 < total {
                    let kind = orig_kinds.get(orig).copied().unwrap_or(SyscallOpKind::Read);
                    let c = insert_vectored_partner_slot(slots, kind);
                    push_vectored_partner(&mut vectored_partners, p, c);
                    c
                } else {
                    let partners = vectored_partners.get_mut(p).map(core::mem::take);
                    attach_vectored_partners(planned_ops, p, partners);
                    let c = insert_planned_slot(slots, files, (key, repeat), p, planned_ops, None);
                    store_cookie(&mut planned_cookies, p, c);
                    c
                }
            }
            OutcomeTarget::Direct(planned_node) => {
                let p = usize::from(planned_node);
                let c = insert_planned_slot(slots, files, (key, repeat), p, planned_ops, None);
                store_cookie(&mut planned_cookies, p, c);
                c
            }
        };
        tickets.push(Ticket::new(cookie)).ok();
    }
    let cookies = planned_cookies.into_iter().take(planned.len()).flatten().collect();
    (tickets, cookies)
}

fn vectored_member_count<S: KernelSource>(
    planned_ops: &[Option<PlannedOp<'_, S>>; MAX_NODES],
    planned_node: usize,
) -> usize {
    let Some(Some(PlannedOp::Vectored { carrier: Some(carrier), .. })) =
        planned_ops.get(planned_node)
    else {
        return 0;
    };
    carrier.links.len()
}

fn attach_vectored_partners<S: KernelSource>(
    planned_ops: &mut [Option<PlannedOp<'_, S>>; MAX_NODES],
    planned_node: usize,
    partners: Option<heapless::Vec<CompletionCookie, MAX_IOV>>,
) {
    if let (Some(partners), Some(Some(PlannedOp::Vectored { carrier: Some(carrier), .. }))) =
        (partners, planned_ops.get_mut(planned_node))
    {
        carrier.partners = partners;
    }
}

fn insert_vectored_partner_slot<S: KernelSource>(
    slots: &mut Slots<Flight<'_, S>>,
    kind: SyscallOpKind,
) -> CompletionCookie {
    let Some(vacant) = slots.vacant() else {
        slot_vanished();
    };
    let (index, generation) = vacant.key();
    let Ok(slot) = u24::try_new(index) else {
        slot_vanished();
    };
    let cookie = CompletionCookie::for_slot(kind, slot, generation);
    vacant.insert(Flight {
        backend: None,
        phase: FlightPhase::VectoredPartner { carrier: cookie, kind },
        hold: [None, None],
        on: [None, None],
        graph: None,
    });
    cookie
}

fn store_cookie(
    table: &mut [Option<CompletionCookie>; MAX_NODES],
    idx: usize,
    cookie: CompletionCookie,
) {
    if let Some(slot) = table.get_mut(idx) {
        *slot = Some(cookie);
    }
}

fn insert_fused_partner_slot<S: KernelSource>(
    slots: &mut Slots<Flight<'_, S>>,
    kind: SyscallOpKind,
) -> CompletionCookie {
    let Some(vacant) = slots.vacant() else {
        slot_vanished();
    };
    let (index, generation) = vacant.key();
    let Ok(slot) = u24::try_new(index) else {
        slot_vanished();
    };
    let cookie = CompletionCookie::for_slot(kind, slot, generation);
    vacant.insert(Flight {
        backend: None,
        phase: FlightPhase::FusedPartner { carrier: cookie },
        hold: [None, None],
        on: [None, None],
        graph: None,
    });
    cookie
}

fn insert_planned_slot<'env, S: KernelSource>(
    slots: &mut Slots<Flight<'env, S>>,
    files: &mut Slots<RegisteredFile>,
    (key, repeat): ((u32, u16), Option<RepeatLane>),
    planned_node: usize,
    planned_ops: &mut [Option<PlannedOp<'env, S>>; MAX_NODES],
    partner: Option<CompletionCookie>,
) -> CompletionCookie {
    let Some(mut op) = planned_ops.get_mut(planned_node).and_then(Option::take) else {
        slot_vanished();
    };
    if let Some(partner_cookie) = partner {
        set_fused_partner(&mut op, partner_cookie);
    }
    let Some(vacant) = slots.vacant() else {
        slot_vanished();
    };
    let (index, generation) = vacant.key();
    let Ok(slot) = u24::try_new(index) else {
        slot_vanished();
    };
    let cookie = CompletionCookie::for_slot(op.cookie_kind(), slot, generation);
    let vectored_partners = if let PlannedOp::Vectored { carrier: Some(carrier), .. } = &op {
        Some((carrier.partners.clone(), op.cookie_kind()))
    } else {
        None
    };
    let on = count_flights_for_regs(files, op.registrations());
    let hold = on.map(|id| {
        let registered = files.get(id?.index, id?.generation)?;
        Some(Arc::clone(&registered.descriptor))
    });
    vacant.insert(Flight {
        backend: None,
        phase: FlightPhase::Pending(op),
        hold,
        on,
        graph: Some(Member { graph: key, node: planned_node, repeat }),
    });
    if let Some(partner_cookie) = partner {
        slots.update(partner_cookie.slot().value(), partner_cookie.generation(), |flight| Flight {
            phase: FlightPhase::FusedPartner { carrier: cookie },
            ..flight
        });
    }
    if let Some((partners, _)) = vectored_partners {
        for p_cookie in partners {
            slots.update(p_cookie.slot().value(), p_cookie.generation(), |flight| {
                let member_kind = flight.phase.kind();
                Flight {
                    phase: FlightPhase::VectoredPartner { carrier: cookie, kind: member_kind },
                    ..flight
                }
            });
        }
    }
    cookie
}

fn record_linked_chain(
    record: &mut GraphRecord,
    chain_nodes: &[usize],
    accepted: &[(usize, CompletionCookie, Expect)],
) {
    let linked = record.progress.link_chain(&record.preds, chain_nodes);
    debug_assert!(linked, "validated linear chain must link on graph progress");
    for &(node, _, expect) in accepted {
        if let Some(slot) = record.expected.get_mut(node) {
            *slot = expect;
        }
    }
}

const fn handoff_in_end<'e, S: KernelSource>(
    op: &GraphOp<'e, S>,
) -> Option<(ResourceId<'e>, Option<u64>, u32)> {
    match *op {
        GraphOp::ReadSeekable { file, offset, len } => Some((file.id(), Some(offset), len)),
        GraphOp::RecvSequential { stream, len } => Some((stream.id(), None, len)),
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { .. } | GraphOp::TlsDecrypt { .. } => None,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { .. } => None,
        GraphOp::StreamItem { .. }
        | GraphOp::Syscall(_)
        | GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::WriteSeekable { .. }
        | GraphOp::SendSequential { .. } => None,
    }
}

const fn handoff_out_end<'e, S: KernelSource>(
    op: &GraphOp<'e, S>,
) -> Option<(ResourceId<'e>, Option<u64>)> {
    match *op {
        GraphOp::WriteSeekable { file, offset, .. } => Some((file.id(), Some(offset))),
        GraphOp::SendSequential { stream, .. } => Some((stream.id(), None)),
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { .. } | GraphOp::TlsDecrypt { .. } => None,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { .. } => None,
        GraphOp::StreamItem { .. }
        | GraphOp::Syscall(_)
        | GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::ReadSeekable { .. }
        | GraphOp::RecvSequential { .. } => None,
    }
}

fn build_planned_ops<'env, S: KernelSource>(
    graph: OpGraph<'env, S>,
    planned: &PlannedGraph,
    sources: &PlanSources,
) -> ([Option<PlannedOp<'env, S>>; MAX_NODES], [SyscallOpKind; MAX_NODES]) {
    let planned_nodes = planned.nodes();
    let mut orig_slots: [Option<GraphOp<'env, S>>; MAX_NODES] = [const { None }; MAX_NODES];
    let mut orig_kinds = [SyscallOpKind::Timeout; MAX_NODES];
    for (orig, op) in graph.into_ops().into_iter().enumerate() {
        if let Some(kind_slot) = orig_kinds.get_mut(orig) {
            *kind_slot = op.cookie_kind();
        }
        if let Some(slot) = orig_slots.get_mut(orig) {
            *slot = Some(op);
        }
    }
    let placeholder = CompletionCookie::for_slot(SyscallOpKind::Splice, u24::new(0), 0);
    let mut planned_ops: [Option<PlannedOp<'env, S>>; MAX_NODES] = [const { None }; MAX_NODES];
    for (p, (p_node, source)) in planned_nodes.iter().zip(sources.iter()).enumerate() {
        let built = match source {
            PlanSource::Direct(orig) => {
                orig_slots.get_mut(usize::from(*orig)).and_then(Option::take).map(|mut op| {
                    remap_handoff_source(planned, &mut op);
                    PlannedOp::Direct(op)
                })
            }
            PlanSource::Fused(Some(prod), Some(cons)) => {
                let prod_op = orig_slots.get_mut(usize::from(*prod)).and_then(Option::take);
                let cons_op = orig_slots.get_mut(usize::from(*cons)).and_then(Option::take);
                build_fused_op(planned, p_node.op, prod_op, cons_op, placeholder)
            }
            PlanSource::Vectored(members) => build_vectored_op(p_node.op, &mut orig_slots, members),
            PlanSource::Unset | PlanSource::Fused(..) => None,
        };
        if let Some(slot) = planned_ops.get_mut(p) {
            *slot = built;
        }
    }
    (planned_ops, orig_kinds)
}

struct VectoredMember<'e, S: KernelSource> {
    target: TargetDescriptor<'e, 'static>,
    buf: IoBuf<S, Unsubmitted>,
    offset: Option<u64>,
    len: u32,
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per operation kind: exhaustive match (AGENTS.md §3)"
)]
fn extract_vectored_member<'e, S: KernelSource>(
    mode: VectoredMode,
    sys_op: SyscallOp<'e, 'static, S>,
) -> Option<VectoredMember<'e, S>> {
    match (mode, sys_op) {
        #[cfg(any(unix, windows))]
        (_, SyscallOp::SendHandles { .. } | SyscallOp::RecvHandles { .. }) => None,
        (VectoredMode::CachedRead, SyscallOp::Read { target, buf, offset }) => {
            let (_, cap, _) = buf.raw_parts();
            Some(VectoredMember { target, buf, offset, len: u32::try_from(cap).ok()? })
        }
        (VectoredMode::CachedWrite, SyscallOp::Write { target, buf, offset }) => {
            let (_, _, used) = buf.raw_parts();
            Some(VectoredMember { target, buf, offset, len: u32::try_from(used).ok()? })
        }
        (VectoredMode::DirectRead, SyscallOp::ReadDirect { target, buf, offset }) => {
            let (_, cap, _) = buf.raw_parts();
            Some(VectoredMember {
                target,
                buf,
                offset: Some(offset),
                len: u32::try_from(cap).ok()?,
            })
        }
        (VectoredMode::DirectWrite, SyscallOp::WriteDirect { target, buf, offset }) => {
            let (_, _, used) = buf.raw_parts();
            Some(VectoredMember {
                target,
                buf,
                offset: Some(offset),
                len: u32::try_from(used).ok()?,
            })
        }
        #[cfg(all(windows, charon_hazmat))]
        (_, SyscallOp::DeviceIoControl(_)) => None,
        #[cfg(feature = "crypto")]
        (_, SyscallOp::AeadSeal { .. } | SyscallOp::AeadOpen { .. } | SyscallOp::Hash { .. }) => {
            None
        }
        #[cfg(feature = "compression")]
        (_, SyscallOp::Compress { .. } | SyscallOp::Decompress { .. }) => None,
        #[cfg(feature = "checksum")]
        (_, SyscallOp::Checksum { .. }) => None,
        #[cfg(feature = "crypto")]
        (
            _,
            SyscallOp::Mac { .. }
            | SyscallOp::Kdf { .. }
            | SyscallOp::Sign { .. }
            | SyscallOp::Verify { .. }
            | SyscallOp::KeyExchange { .. }
            | SyscallOp::AsymmetricSeal { .. }
            | SyscallOp::AsymmetricOpen { .. },
        ) => None,
        (
            _,
            SyscallOp::Read { .. }
            | SyscallOp::Write { .. }
            | SyscallOp::ReadDirect { .. }
            | SyscallOp::WriteDirect { .. }
            | SyscallOp::Readv { .. }
            | SyscallOp::Writev { .. }
            | SyscallOp::ReadvDirect { .. }
            | SyscallOp::WritevDirect { .. }
            | SyscallOp::Recv { .. }
            | SyscallOp::Send { .. }
            | SyscallOp::SendMsg { .. }
            | SyscallOp::RecvMsg { .. }
            | SyscallOp::SendZeroCopy { .. }
            | SyscallOp::SendMsgZeroCopy { .. }
            | SyscallOp::RecvZeroCopy { .. }
            | SyscallOp::Socket { .. }
            | SyscallOp::Accept { .. }
            | SyscallOp::Connect { .. }
            | SyscallOp::ConnectWithSetup { .. }
            | SyscallOp::Bind { .. }
            | SyscallOp::Listen { .. }
            | SyscallOp::SetOption { .. }
            | SyscallOp::Shutdown { .. }
            | SyscallOp::PipeConnect { .. }
            | SyscallOp::PipeDisconnect { .. }
            | SyscallOp::LockFile { .. }
            | SyscallOp::UnlockFile { .. }
            | SyscallOp::SerialControl { .. }
            | SyscallOp::I2cControl { .. }
            | SyscallOp::PollReady { .. }
            | SyscallOp::FenceWait { .. }
            | SyscallOp::SerialDrain { .. }
            | SyscallOp::SerialWait { .. }
            | SyscallOp::WatchVnode { .. }
            | SyscallOp::OpenAt { .. }
            | SyscallOp::Close { .. }
            | SyscallOp::Statx { .. }
            | SyscallOp::MkdirAt { .. }
            | SyscallOp::UnlinkAt { .. }
            | SyscallOp::RenameAt { .. }
            | SyscallOp::Truncate { .. }
            | SyscallOp::SymlinkAt { .. }
            | SyscallOp::LinkAt { .. }
            | SyscallOp::FileAdvise { .. }
            | SyscallOp::SyncFileRange { .. }
            | SyscallOp::GetXattr { .. }
            | SyscallOp::SetXattr { .. }
            | SyscallOp::FGetXattr { .. }
            | SyscallOp::FSetXattr { .. }
            | SyscallOp::FsSync { .. }
            | SyscallOp::RawFcntl { .. }
            | SyscallOp::RawIoctl { .. }
            | SyscallOp::RawUringCmd { .. }
            | SyscallOp::Fallocate { .. }
            | SyscallOp::Splice { .. }
            | SyscallOp::Tee { .. }
            | SyscallOp::CopyFileRange { .. }
            | SyscallOp::Transfer { .. }
            | SyscallOp::MemAdvise { .. }
            | SyscallOp::VmCommit { .. }
            | SyscallOp::VmDecommit { .. }
            | SyscallOp::MemMap { .. }
            | SyscallOp::MemUnmap { .. }
            | SyscallOp::Timeout { .. }
            | SyscallOp::LinkTimeout { .. }
            | SyscallOp::SignalWait { .. }
            | SyscallOp::Pipe { .. }
            | SyscallOp::WaitChild { .. }
            | SyscallOp::Spawn { .. }
            | SyscallOp::FutexWait { .. }
            | SyscallOp::FutexWake { .. }
            | SyscallOp::ResolveDns { .. },
        ) => None,
    }
}

fn build_vectored_op<'env, S: KernelSource>(
    node_op: NodeOp,
    orig_slots: &mut [Option<GraphOp<'env, S>>; MAX_NODES],
    members: &[Option<u16>],
) -> Option<PlannedOp<'env, S>> {
    let mode = match node_op {
        NodeOp::Readv => VectoredMode::CachedRead,
        NodeOp::Writev => VectoredMode::CachedWrite,
        NodeOp::ReadvDirect => VectoredMode::DirectRead,
        NodeOp::WritevDirect => VectoredMode::DirectWrite,
        NodeOp::SeekableSource
        | NodeOp::SequentialSource { .. }
        | NodeOp::BufferSource { .. }
        | NodeOp::ReadSeekable { .. }
        | NodeOp::WriteSeekable { .. }
        | NodeOp::SendSequential { .. }
        | NodeOp::RecvSequential { .. }
        | NodeOp::AeadEncrypt { .. }
        | NodeOp::AeadDecrypt { .. }
        | NodeOp::CpuTransform { .. }
        | NodeOp::Splice
        | NodeOp::CopyFileRange
        | NodeOp::FusedCpuTransform { .. }
        | NodeOp::Barrier
        | NodeOp::Syscall(_) => return None,
    };
    let mut target = None;
    let mut first_offset = None;
    let mut seg_lens: heapless::Vec<u32, MAX_IOV> = heapless::Vec::new();
    let mut bufs: heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV> = heapless::Vec::new();
    for (idx, orig_opt) in members.iter().enumerate() {
        let orig = usize::from((*orig_opt)?);
        let GraphOp::Syscall(sys_op) = orig_slots.get_mut(orig).and_then(Option::take)? else {
            return None;
        };
        let VectoredMember { target: t, buf, offset: off, len: seg_len } =
            extract_vectored_member(mode, sys_op)?;
        if idx == 0 {
            target = Some(t);
            first_offset = off;
        }
        seg_lens.push(seg_len).ok()?;
        bufs.push(buf).ok()?;
    }
    let links = VectoredLinks::new(&seg_lens).ok()?;
    let target = target?;
    let op = match mode {
        VectoredMode::CachedRead => SyscallOp::Readv { target, bufs, offset: first_offset },
        VectoredMode::CachedWrite => SyscallOp::Writev { target, bufs, offset: first_offset },
        VectoredMode::DirectRead => SyscallOp::ReadvDirect { target, bufs, offset: first_offset? },
        VectoredMode::DirectWrite => {
            SyscallOp::WritevDirect { target, bufs, offset: first_offset? }
        }
    };
    Some(PlannedOp::Vectored {
        op,
        carrier: Some(VectoredCarrier { partners: heapless::Vec::new(), links }),
    })
}

const fn handoff_source_mut<'a, S: KernelSource>(
    op: &'a mut GraphOp<'_, S>,
) -> Option<&'a mut u16> {
    match op {
        GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. } => {
            Some(source)
        }
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { input: TlsEncryptInput::Handoff(source), .. }
        | GraphOp::TlsDecrypt { source, .. } => Some(source),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        GraphOp::Transform { source, .. } => Some(source),
        #[cfg(feature = "crypto")]
        GraphOp::TlsEncrypt { input: TlsEncryptInput::Buf(_), .. } => None,
        GraphOp::Syscall(_)
        | GraphOp::StreamItem { .. }
        | GraphOp::ReadOpened { .. }
        | GraphOp::WriteOpened { .. }
        | GraphOp::RecvAccepted { .. }
        | GraphOp::SendAccepted { .. }
        | GraphOp::ConnectCreated { .. }
        | GraphOp::ReadPiped { .. }
        | GraphOp::WritePiped { .. }
        | GraphOp::ReadSeekable { .. }
        | GraphOp::RecvSequential { .. } => None,
    }
}

fn remap_handoff_source<S: KernelSource>(planned: &PlannedGraph, op: &mut GraphOp<'_, S>) {
    let Some(source) = handoff_source_mut(op) else {
        return;
    };
    if let Some(OutcomeTarget::Direct(prod_p)) = planned.outcome_target(usize::from(*source)) {
        *source = prod_p;
    }
}

fn build_fused_op<'env, S: KernelSource>(
    planned: &PlannedGraph,
    node_op: NodeOp,
    prod_op: Option<GraphOp<'env, S>>,
    cons_op: Option<GraphOp<'env, S>>,
    partner: CompletionCookie,
) -> Option<PlannedOp<'env, S>> {
    let (Some(prod), Some(cons)) = (prod_op, cons_op) else {
        return None;
    };
    if matches!(node_op, NodeOp::CopyFileRange)
        && let (
            GraphOp::ReadSeekable { file: from, offset: from_offset, len },
            GraphOp::WriteSeekable { file: to, offset: to_offset, .. },
        ) = (&prod, &cons)
    {
        return Some(PlannedOp::FusedCopyFileRange {
            from: *from,
            from_offset: *from_offset,
            to: *to,
            to_offset: *to_offset,
            len: *len,
            partner,
        });
    }
    if matches!(node_op, NodeOp::Splice)
        && let (Some((from, from_offset, len)), Some((to, to_offset))) =
            (handoff_in_end(&prod), handoff_out_end(&cons))
    {
        return Some(PlannedOp::FusedSplice { from, from_offset, to, to_offset, len, partner });
    }
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    if matches!(node_op, NodeOp::FusedCpuTransform { .. }) {
        if let (
            GraphOp::Transform { mut source, op: first },
            GraphOp::Transform { op: second, .. },
        ) = (prod, cons)
        {
            if let Some(OutcomeTarget::Direct(prod_p)) = planned.outcome_target(usize::from(source))
            {
                source = prod_p;
            }
            return Some(PlannedOp::FusedTransform { source, first, second, partner });
        }
        return None;
    }
    #[cfg(feature = "crypto")]
    match (node_op, prod, cons) {
        (
            NodeOp::SendSequential { .. },
            GraphOp::TlsEncrypt { mut input, content_type, .. },
            GraphOp::SendSequential { stream, .. },
        ) => {
            if let TlsEncryptInput::Handoff(ref mut source) = input
                && let Some(OutcomeTarget::Direct(prod_p)) =
                    planned.outcome_target(usize::from(*source))
            {
                *source = prod_p;
            }
            return Some(PlannedOp::FusedTlsSend { stream, input, content_type, partner });
        }
        (
            NodeOp::RecvSequential { .. },
            GraphOp::RecvSequential { stream, len },
            GraphOp::TlsDecrypt { out, .. },
        ) => {
            return Some(PlannedOp::FusedTlsRecv { stream, out, max_len: len, partner });
        }
        _ => {}
    }
    #[cfg(not(any(feature = "compression", feature = "checksum", feature = "crypto")))]
    let _ = planned;
    None
}

const fn set_fused_partner<S: KernelSource>(
    op: &mut PlannedOp<'_, S>,
    new_partner: CompletionCookie,
) {
    match op {
        PlannedOp::FusedCopyFileRange { partner, .. } | PlannedOp::FusedSplice { partner, .. } => {
            *partner = new_partner;
        }
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsSend { partner, .. } | PlannedOp::FusedTlsRecv { partner, .. } => {
            *partner = new_partner;
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::FusedTransform { partner, .. } => {
            *partner = new_partner;
        }
        PlannedOp::Direct(_) | PlannedOp::Vectored { .. } => {}
    }
}

fn sole_linear_successor(preds: &[u64], progress: Progress, cur: usize) -> Option<usize> {
    let cur_bit = steps::bit(cur);
    let mut only = None;
    for (node, &pred) in preds.iter().enumerate() {
        if pred & cur_bit == 0 {
            continue;
        }
        if only.is_some() || pred != cur_bit || !progress.is_pending(steps::bit(node)) {
            return None;
        }
        only = Some(node);
    }
    only
}

struct ChainCandidate<'a> {
    cookie: CompletionCookie,
    request: Request<'a>,
    expect: Expect,
    can_precede: bool,
    produced_read: Option<(usize, u32)>,
}

#[expect(clippy::too_many_arguments, reason = "disjoint engine borrows keep lanes free")]
fn chain_candidate<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    graphs: &'a Slots<GraphRecord>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    quirks: Quirks,
    slots: &'a Slots<Flight<'_, S>>,
    has_inline: bool,
    has_copy: bool,
    has_splice: bool,
    key: (u32, u16),
    node: usize,
    pending_reads: &[Option<u32>; MAX_NODES],
) -> Option<ChainCandidate<'a>> {
    let record = graphs.get(key.0, key.1)?;
    let cookie = record.cookies.get(node).copied()?;
    let Flight { phase: FlightPhase::Pending(op), graph, .. } =
        slots.get(cookie.slot().value(), cookie.generation())?
    else {
        return None;
    };
    if matches!(op, PlannedOp::Direct(GraphOp::Syscall(op)) if has_connect_setup(op))
        || matches!(planned_granule_change(op, files), Ok(Some(_)) | Err(_))
        || matches!(planned_bounce_plan(files, op, has_copy, has_splice), Ok(Some(_)) | Err(_))
    {
        return None;
    }
    let override_len = match op {
        PlannedOp::Direct(
            GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. },
        ) => pending_reads.get(usize::from(*source)).copied().flatten(),
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsSend { .. } | PlannedOp::FusedTlsRecv { .. } => return None,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::FusedTransform { .. } => return None,
        PlannedOp::Direct(_)
        | PlannedOp::Vectored { .. }
        | PlannedOp::FusedCopyFileRange { .. }
        | PlannedOp::FusedSplice { .. } => None,
    };
    let (request, expect) = start_node_request(
        files,
        reservations,
        graphs,
        primary,
        pcb,
        quirks,
        has_copy,
        has_splice,
        op,
        *graph,
        override_len,
    )
    .ok()?;
    let inline_takes = has_inline && Inline::handles(&request);
    if !primary.supports(request.kind())
        || inline_takes
        || matches!(request.kind(), SyscallOpKind::SignalWait | SyscallOpKind::LinkTimeout)
    {
        return None;
    }
    let can_precede = !matches!(op, PlannedOp::Direct(GraphOp::RecvSequential { .. }))
        && !matches!(
            request,
            Request::Send { .. }
                | Request::SendZeroCopy { .. }
                | Request::SendMsgZeroCopy { .. }
                // The kernel would start what follows a failed fence.
                | Request::FenceWait { .. }
                | Request::SerialDrain { .. }
                | Request::SerialWait { .. }
        );
    let produced_read = if let PlannedOp::Direct(GraphOp::ReadSeekable { len, .. }) = *op {
        Some((node, len))
    } else {
        None
    };
    Some(ChainCandidate { cookie, request, expect, can_precede, produced_read })
}

fn planned_granule_change<S: KernelSource>(
    op: &PlannedOp<'_, S>,
    files: &Slots<RegisteredFile>,
) -> Result<Option<HeldRange>, Error> {
    let PlannedOp::Direct(GraphOp::Syscall(sys_op)) = op else {
        return Ok(None);
    };
    granule_change(sys_op, files)
}

fn planned_bounce_plan<S: KernelSource>(
    files: &Slots<RegisteredFile>,
    op: &PlannedOp<'_, S>,
    has_copy: bool,
    has_splice: bool,
) -> Result<Option<BouncePlan>, Error> {
    let PlannedOp::Direct(GraphOp::Syscall(SyscallOp::Transfer { from, to, len })) = op else {
        return Ok(None);
    };
    match transfer_route(files, from, to, *len, has_copy, has_splice)? {
        TransferRoute::Bounce(plan) => Ok(Some(plan)),
        TransferRoute::Direct(_) => Ok(None),
    }
}

/// The graph-owned descriptor that `member` uses. Without it, [`ErrorKind::Busy`] keeps the
/// node out of a kernel link with its producer.
fn graph_target(graphs: &Slots<GraphRecord>, member: Option<Member>) -> Result<Target<'_>, Error> {
    let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
    let file = graphs
        .get(member.graph.0, member.graph.1)
        .and_then(|record| record.descriptor.as_ref())
        .and_then(|descriptor| descriptor.for_node(member.node))
        .ok_or(Error::new(ErrorKind::Busy))?;
    let descriptor = core::cfg_select! {
        unix => { std::os::fd::AsFd::as_fd(file) }
        windows => { file.as_handle() }
    };
    Ok(Target { descriptor, registered: None })
}

#[expect(clippy::large_types_passed_by_value, reason = "returns the request it takes")]
const fn with_expect(request: Request<'_>) -> (Request<'_>, Expect) {
    let expect = Expect::of(&request);
    (request, expect)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "disjoint engine borrows keep lanes free; one arm per planned graph node kind"
)]
fn start_node_request<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    graphs: &'a Slots<GraphRecord>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    quirks: Quirks,
    has_copy: bool,
    has_splice: bool,
    op: &'a PlannedOp<'_, S>,
    member: Option<Member>,
    override_len: Option<u32>,
) -> Result<(Request<'a>, Expect), Error> {
    match op {
        PlannedOp::Direct(GraphOp::Syscall(SyscallOp::Transfer { from, to, len })) => {
            let TransferRoute::Direct(request) =
                transfer_route(files, from, to, *len, has_copy, has_splice)?
            else {
                return Err(Error::new(ErrorKind::Unsupported));
            };
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
        PlannedOp::Direct(GraphOp::Syscall(other)) | PlannedOp::Vectored { op: other, .. } => {
            let request = describe(other, files, reservations, primary, pcb, quirks)?;
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
        PlannedOp::Direct(GraphOp::StreamItem { .. }) => Err(Error::new(ErrorKind::Unsupported)),
        PlannedOp::Direct(GraphOp::RecvAccepted { buf }) => {
            let target = graph_target(graphs, member)?;
            Ok(with_expect(Request::Recv { target, buf: raw(buf, Flow::In)? }))
        }
        PlannedOp::Direct(GraphOp::SendAccepted { buf }) => {
            let target = graph_target(graphs, member)?;
            Ok(with_expect(Request::Send { target, buf: raw(buf, Flow::Out)? }))
        }
        PlannedOp::Direct(GraphOp::ConnectCreated { address }) => {
            let target = graph_target(graphs, member)?;
            Ok(with_expect(Request::Connect { target, address: *address }))
        }
        PlannedOp::Direct(GraphOp::ReadPiped { buf }) => {
            let target = graph_target(graphs, member)?;
            Ok(with_expect(Request::Read { target, buf: raw(buf, Flow::In)?, offset: None }))
        }
        PlannedOp::Direct(GraphOp::WritePiped { buf }) => {
            let target = graph_target(graphs, member)?;
            Ok(with_expect(Request::Write { target, buf: raw(buf, Flow::Out)?, offset: None }))
        }
        PlannedOp::Direct(GraphOp::ReadOpened { offset, buf }) => {
            let (target, offset) = (graph_target(graphs, member)?, Some(offset.get()));
            Ok(with_expect(Request::Read { target, buf: raw(buf, Flow::In)?, offset }))
        }
        PlannedOp::Direct(GraphOp::WriteOpened { offset, buf }) => {
            let (target, offset) = (graph_target(graphs, member)?, Some(offset.get()));
            Ok(with_expect(Request::Write { target, buf: raw(buf, Flow::Out)?, offset }))
        }
        PlannedOp::Direct(GraphOp::ReadSeekable { file, offset, len }) => {
            let request =
                graph_read_request(files, graphs, member, file.id(), Some(*offset), true, *len)?;
            Ok((request, Expect::Bytes(*len)))
        }
        PlannedOp::Direct(GraphOp::RecvSequential { stream, len }) => {
            let request =
                graph_read_request(files, graphs, member, stream.id(), None, false, *len)?;
            Ok((request, Expect::Success))
        }
        PlannedOp::Direct(GraphOp::WriteSeekable { file, offset, source }) => {
            let request = graph_write_request(
                files,
                graphs,
                member,
                file.id(),
                Some(*offset),
                true,
                *source,
                override_len,
            )?;
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
        PlannedOp::Direct(GraphOp::SendSequential { stream, source }) => {
            let (request, exact_send, len) =
                graph_send_request(files, graphs, member, stream.id(), *source, override_len)?;
            let expect = if exact_send { Expect::Bytes(len) } else { Expect::of(&request) };
            Ok((request, expect))
        }
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsEncrypt { input, cipher, content_type }) => {
            let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
            let record = graphs
                .get(member.graph.0, member.graph.1)
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            let dst_entry = record
                .buffers
                .get(member.node)
                .and_then(Option::as_ref)
                .ok_or(Error::new(ErrorKind::Busy))?;
            let GraphMemory::Heap(dst_heap) = &dst_entry.memory else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            let dst = RawBuf::new(dst_heap.as_ptr(), dst_heap.capacity());
            let src = match input {
                TlsEncryptInput::Buf(buf) => raw(buf, Flow::Out)?,
                TlsEncryptInput::Handoff(source) => {
                    graph_source_raw(graphs, member, *source, override_len)?
                }
            };
            let wire_len = crate::crypto::tls13_wire_len(usize_from(src.len))?;
            let wire_u32 =
                u32::try_from(wire_len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            (usize_from(dst.len) >= wire_len).ok_or(Error::new(ErrorKind::InvalidInput))?;
            Ok((
                Request::Crypto(CryptoRequest::TlsSealRecord {
                    cipher,
                    content_type: *content_type,
                    src,
                    dst,
                }),
                Expect::Bytes(wire_u32),
            ))
        }
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsDecrypt { source, cipher, out }) => {
            let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
            let wire = graph_source_raw(graphs, member, *source, override_len)?;
            let dst = raw(out, Flow::In)?;
            Ok((
                Request::Crypto(CryptoRequest::TlsOpenRecord { cipher, wire, dst }),
                Expect::Success,
            ))
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::Direct(GraphOp::Transform { source, op }) => {
            let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
            let src = graph_source_raw(graphs, member, *source, override_len)?;
            let dst = if op.outputs_buffer() {
                let record = graphs
                    .get(member.graph.0, member.graph.1)
                    .ok_or(Error::new(ErrorKind::InvalidInput))?;
                let dst_entry = record
                    .buffers
                    .get(member.node)
                    .and_then(Option::as_ref)
                    .ok_or(Error::new(ErrorKind::Busy))?;
                let GraphMemory::Heap(dst_heap) = &dst_entry.memory else {
                    return Err(Error::new(ErrorKind::InvalidInput));
                };
                Some(RawBuf::new(dst_heap.as_ptr(), dst_heap.capacity()))
            } else {
                None
            };
            Ok((Request::Transform(TransformRequest::single(op, src, dst)), Expect::Success))
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::FusedTransform { source, first, second, .. } => {
            let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
            let src = graph_source_raw(graphs, member, *source, override_len)?;
            let dst = if first.outputs_buffer() || second.outputs_buffer() {
                let record = graphs
                    .get(member.graph.0, member.graph.1)
                    .ok_or(Error::new(ErrorKind::InvalidInput))?;
                let dst_entry = record
                    .buffers
                    .get(member.node)
                    .and_then(Option::as_ref)
                    .ok_or(Error::new(ErrorKind::Busy))?;
                let GraphMemory::Heap(dst_heap) = &dst_entry.memory else {
                    return Err(Error::new(ErrorKind::InvalidInput));
                };
                Some(RawBuf::new(dst_heap.as_ptr(), dst_heap.capacity()))
            } else {
                None
            };
            Ok((
                Request::Transform(TransformRequest::fused(first, second, src, dst)),
                Expect::Success,
            ))
        }
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsSend { stream, input, content_type, .. } => {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            {
                let target = resolve(files, (*stream).into())?;
                let buf = match input {
                    TlsEncryptInput::Buf(buf) => raw(buf, Flow::Out)?,
                    TlsEncryptInput::Handoff(source) => {
                        let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
                        graph_source_raw(graphs, member, *source, override_len)?
                    }
                };
                Ok((
                    Request::TlsSend { target, buf, content_type: *content_type },
                    Expect::Bytes(buf.len),
                ))
            }
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            {
                let _ = (stream, input, content_type);
                Err(Error::new(ErrorKind::Unsupported))
            }
        }
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsRecv { stream, out, max_len, .. } => {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            {
                let target = resolve(files, (*stream).into())?;
                let raw_out = raw(out, Flow::In)?;
                let buf = raw_out.capped(*max_len);
                Ok((Request::TlsRecv { target, buf }, Expect::Success))
            }
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            {
                let _ = (stream, out, max_len);
                Err(Error::new(ErrorKind::Unsupported))
            }
        }
        PlannedOp::FusedCopyFileRange { from, from_offset, to, to_offset, len, .. } => {
            let request = Request::CopyFileRange {
                from: resolve(files, (*from).into())?,
                from_offset: Some(file_offset(*from_offset)?),
                to: resolve(files, (*to).into())?,
                to_offset: Some(file_offset(*to_offset)?),
                len: *len,
            };
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
        PlannedOp::FusedSplice { from, from_offset, to, to_offset, len, .. } => {
            let from_offset = from_offset.map(file_offset).transpose()?;
            let to_offset = to_offset.map(file_offset).transpose()?;
            let request = Request::Splice {
                from: resolve(files, (*from).into())?,
                from_offset,
                to: resolve(files, (*to).into())?,
                to_offset,
                len: *len,
            };
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
    }
}

fn graph_read_request<'a>(
    files: &'a Slots<RegisteredFile>,
    graphs: &Slots<GraphRecord>,
    member: Option<Member>,
    id: ResourceId<'_>,
    offset: Option<u64>,
    seekable: bool,
    len: u32,
) -> Result<Request<'a>, Error> {
    let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
    let buf = graphs
        .get(member.graph.0, member.graph.1)
        .and_then(|record| record.buffers.get(member.node))
        .and_then(Option::as_ref)
        .ok_or(Error::new(ErrorKind::Busy))?;
    let GraphMemory::Heap(heap) = &buf.memory else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let cap = u32::try_from(heap.capacity()).unwrap_or(u32::MAX);
    (len <= cap).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let raw = RawBuf::new(heap.as_ptr(), usize_from(len));
    end_request(files, id, offset, seekable, raw, Flow::In)
}

#[expect(clippy::too_many_arguments, reason = "explicit graph handoff endpoint arguments")]
fn graph_write_request<'a>(
    files: &'a Slots<RegisteredFile>,
    graphs: &Slots<GraphRecord>,
    member: Option<Member>,
    id: ResourceId<'_>,
    offset: Option<u64>,
    seekable: bool,
    source: u16,
    override_len: Option<u32>,
) -> Result<Request<'a>, Error> {
    let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
    let raw = graph_source_raw(graphs, member, source, override_len)?;
    end_request(files, id, offset, seekable, raw, Flow::Out)
}

fn graph_send_request<'a>(
    files: &'a Slots<RegisteredFile>,
    graphs: &Slots<GraphRecord>,
    member: Option<Member>,
    id: ResourceId<'_>,
    source: u16,
    override_len: Option<u32>,
) -> Result<(Request<'a>, bool, u32), Error> {
    let member = member.ok_or(Error::new(ErrorKind::InvalidInput))?;
    let buf = graphs
        .get(member.graph.0, member.graph.1)
        .and_then(|record| record.buffers.get(usize::from(source)))
        .and_then(Option::as_ref)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let exact_send = buf.exact_send;
    let raw = graph_buf_raw(buf, override_len)?;
    let len = raw.len;
    let request = end_request(files, id, None, false, raw, Flow::Out)?;
    Ok((request, exact_send, len))
}

fn graph_source_raw(
    graphs: &Slots<GraphRecord>,
    member: Member,
    source: u16,
    override_len: Option<u32>,
) -> Result<RawBuf, Error> {
    let buf = graphs
        .get(member.graph.0, member.graph.1)
        .and_then(|record| record.buffers.get(usize::from(source)))
        .and_then(Option::as_ref)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    graph_buf_raw(buf, override_len)
}

fn graph_buf_raw(buf: &GraphBuf, override_len: Option<u32>) -> Result<RawBuf, Error> {
    match &buf.memory {
        GraphMemory::Heap(heap) => RawBuf::new(heap.as_ptr(), heap.capacity())
            .subrange(0, override_len.unwrap_or(buf.len))
            .ok_or(Error::new(ErrorKind::InvalidInput)),
        GraphMemory::Stream { lease: Some(lease), .. } => Ok(lease.raw),
        GraphMemory::Stream { lease: None, .. } => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

fn end_request<'a>(
    files: &'a Slots<RegisteredFile>,
    id: ResourceId<'_>,
    offset: Option<u64>,
    seekable: bool,
    buf: RawBuf,
    flow: Flow,
) -> Result<Request<'a>, Error> {
    let target = resolve(files, id.into())?;
    Ok(match end_op(medium(target), seekable, flow) {
        EndOp::Recv => Request::Recv { target, buf },
        EndOp::Send => Request::Send { target, buf },
        EndOp::Read => Request::Read { target, buf, offset },
        EndOp::Write => Request::Write { target, buf, offset },
    })
}

fn bounce_read_request(
    files: &Slots<RegisteredFile>,
    plan: BouncePlan,
    buf: RawBuf,
) -> Result<Request<'_>, Error> {
    let seekable = matches!(plan.source, BounceSource::Seekable);
    end_request(files, plan.from_id, plan.from_offset, seekable, buf, Flow::In)
}

fn bounce_write_request(
    files: &Slots<RegisteredFile>,
    dest: BounceDest,
    written: u32,
    buf: RawBuf,
) -> Result<Request<'_>, Error> {
    match dest {
        BounceDest::Seekable { file, offset } => {
            let at = offset
                .checked_add(u64::from(written))
                .filter(|&o| i64::try_from(o).is_ok())
                .ok_or(Error::new(ErrorKind::InvalidInput))?;
            end_request(files, file, Some(at), true, buf, Flow::Out)
        }
        BounceDest::Sequential(stream) => end_request(files, stream, None, false, buf, Flow::Out),
    }
}

fn count_flights_for_regs(
    files: &mut Slots<RegisteredFile>,
    regs: [Option<ResourceId<'_>>; 2],
) -> [Option<ResourceId<'static>>; 2] {
    regs.map(|id| {
        let id = id?;
        let registered = files.get_mut(id.index, id.generation)?;
        registered.flights = registered.flights.saturating_add(1);
        Some(unbrand_id(id))
    })
}

fn held_for_planned_op<S: KernelSource>(op: PlannedOp<'_, S>) -> Held<S, Running> {
    match op {
        PlannedOp::Direct(GraphOp::Syscall(sys_op)) => Held::submit(sys_op),
        PlannedOp::Vectored { op, carrier } => Held::submit_vectored(op, carrier),
        PlannedOp::Direct(GraphOp::ReadOpened { buf, .. }) => Held::Read(buf.submit()),
        PlannedOp::Direct(GraphOp::WriteOpened { buf, .. }) => Held::Write(buf.submit()),
        PlannedOp::Direct(GraphOp::RecvAccepted { buf }) => Held::Recv(buf.submit()),
        PlannedOp::Direct(GraphOp::SendAccepted { buf }) => Held::Send(buf.submit()),
        PlannedOp::Direct(GraphOp::ConnectCreated { .. }) => Held::Connect(None),
        PlannedOp::Direct(GraphOp::ReadPiped { buf }) => Held::Read(buf.submit()),
        PlannedOp::Direct(GraphOp::WritePiped { buf }) => Held::Write(buf.submit()),
        PlannedOp::Direct(GraphOp::ReadSeekable { .. }) => Held::HandoffRead,
        PlannedOp::Direct(GraphOp::StreamItem { .. } | GraphOp::RecvSequential { .. }) => {
            Held::HandoffRecv
        }
        PlannedOp::Direct(GraphOp::WriteSeekable { .. }) => Held::HandoffWrite,
        PlannedOp::Direct(GraphOp::SendSequential { .. }) => Held::HandoffSend,
        PlannedOp::FusedCopyFileRange { partner, .. } => Held::FusedCopyFileRange { partner },
        PlannedOp::FusedSplice { partner, .. } => Held::FusedSplice { partner },
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsEncrypt { input, .. }) => Held::TlsEncrypt(match input {
            TlsEncryptInput::Buf(buf) => Some(buf.submit()),
            TlsEncryptInput::Handoff(_) => None,
        }),
        #[cfg(feature = "crypto")]
        PlannedOp::Direct(GraphOp::TlsDecrypt { out, .. }) => Held::TlsDecrypt(out.submit()),
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsSend { input, partner, .. } => Held::FusedTlsSend {
            buf: match input {
                TlsEncryptInput::Buf(buf) => Some(buf.submit()),
                TlsEncryptInput::Handoff(_) => None,
            },
            partner,
        },
        #[cfg(feature = "crypto")]
        PlannedOp::FusedTlsRecv { out, partner, .. } => {
            Held::FusedTlsRecv { out: out.submit(), partner }
        }
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::Direct(GraphOp::Transform { op, .. }) => Held::HandoffTransform {
            kind: op.kind(),
            done: HandoffDoneKind::of(&op),
            partner: None,
        },
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        PlannedOp::FusedTransform { second, partner, .. } => Held::HandoffTransform {
            kind: second.kind(),
            done: HandoffDoneKind::of(&second),
            partner: Some(partner),
        },
    }
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[cfg_attr(
    not(feature = "crypto"),
    expect(clippy::missing_const_for_fn, reason = "crypto variants call non-const trait checks")
)]
#[cfg_attr(not(any(feature = "compression", feature = "crypto")), allow(clippy::unnecessary_wraps))]
fn validate_handoff_transform(op: &HandoffTransform) -> Result<(), Error> {
    match op {
        #[cfg(feature = "compression")]
        HandoffTransform::Compress(cfg) => cfg.validate(),
        #[cfg(feature = "compression")]
        HandoffTransform::Decompress(cfg) => cfg.validate(),
        #[cfg(feature = "checksum")]
        HandoffTransform::Checksum(_) => Ok(()),
        #[cfg(feature = "crypto")]
        HandoffTransform::Hash(alg) => alg.validate_digest(),
        #[cfg(feature = "crypto")]
        HandoffTransform::AeadSeal { key, nonce, .. }
        | HandoffTransform::AeadOpen { key, nonce, .. } => {
            (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))
        }
        #[cfg(feature = "crypto")]
        HandoffTransform::Mac(_)
        | HandoffTransform::Sign(_)
        | HandoffTransform::AsymmetricSeal { .. }
        | HandoffTransform::AsymmetricOpen { .. } => Ok(()),
    }
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[cfg_attr(
    not(any(feature = "compression", feature = "crypto")),
    allow(unused_variables, clippy::missing_const_for_fn)
)]
fn handoff_transform_out_len(op: &HandoffTransform, in_len: u32) -> u32 {
    match op {
        #[cfg(feature = "compression")]
        HandoffTransform::Compress(_) => in_len.saturating_add(128),
        #[cfg(feature = "compression")]
        HandoffTransform::Decompress(cfg) => {
            u32::try_from(cfg.max_output_len()).unwrap_or(u32::MAX)
        }
        #[cfg(feature = "checksum")]
        HandoffTransform::Checksum(_) => 0,
        #[cfg(feature = "crypto")]
        HandoffTransform::Hash(_) => 0,
        #[cfg(feature = "crypto")]
        HandoffTransform::Mac(key) => u32::try_from(key.algorithm().tag_len()).unwrap_or(64),
        #[cfg(feature = "crypto")]
        HandoffTransform::Sign(key) => u32::try_from(key.max_signature_len()).unwrap_or(u32::MAX),
        #[cfg(feature = "crypto")]
        HandoffTransform::AeadSeal { .. } => {
            in_len.saturating_add(u32::try_from(crate::crypto::AEAD_TAG_LEN).unwrap_or(16))
        }
        #[cfg(feature = "crypto")]
        HandoffTransform::AeadOpen { .. } | HandoffTransform::AsymmetricOpen { .. } => in_len,
        #[cfg(feature = "crypto")]
        HandoffTransform::AsymmetricSeal { recipient, .. } => {
            let overhead = u32::try_from(recipient.suite().wire_overhead()).unwrap_or(u32::MAX);
            in_len.saturating_add(overhead)
        }
    }
}

const fn is_exact_send_handoff<S: KernelSource>(slot: Option<&Option<PlannedOp<'_, S>>>) -> bool {
    let Some(Some(planned)) = slot else {
        return false;
    };
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    if matches!(
        planned,
        PlannedOp::Direct(GraphOp::Transform { .. }) | PlannedOp::FusedTransform { .. }
    ) {
        return true;
    }
    #[cfg(feature = "crypto")]
    if matches!(planned, PlannedOp::Direct(GraphOp::TlsEncrypt { .. })) {
        return true;
    }
    let _ = planned;
    false
}

fn handoff_producer_len<S: KernelSource>(
    graph: &OpGraph<'_, S>,
    source: u16,
    stream_buffer_size: usize,
) -> u32 {
    match graph.ops().get(usize::from(source)) {
        Some(GraphOp::ReadSeekable { len, .. } | GraphOp::RecvSequential { len, .. }) => *len,
        Some(GraphOp::StreamItem { .. }) => u32::try_from(stream_buffer_size).unwrap_or(u32::MAX),
        #[cfg(feature = "crypto")]
        Some(GraphOp::TlsEncrypt { input, .. }) => {
            let pt = match input {
                TlsEncryptInput::Buf(buf) => u32::try_from(buf.raw_parts().2).unwrap_or(u32::MAX),
                TlsEncryptInput::Handoff(inner) => {
                    handoff_producer_len(graph, *inner, stream_buffer_size)
                }
            };
            let overhead = u32::try_from(TLS_RECORD_OVERHEAD).unwrap_or(u32::MAX);
            pt.saturating_add(overhead)
        }
        #[cfg(feature = "crypto")]
        Some(GraphOp::TlsDecrypt { .. }) => 0,
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Some(GraphOp::Transform { source: inner, op }) => {
            let in_len = handoff_producer_len(graph, *inner, stream_buffer_size);
            handoff_transform_out_len(op, in_len)
        }
        Some(
            GraphOp::Syscall(_)
            | GraphOp::ReadOpened { .. }
            | GraphOp::WriteOpened { .. }
            | GraphOp::RecvAccepted { .. }
            | GraphOp::SendAccepted { .. }
            | GraphOp::ConnectCreated { .. }
            | GraphOp::ReadPiped { .. }
            | GraphOp::WritePiped { .. }
            | GraphOp::WriteSeekable { .. }
            | GraphOp::SendSequential { .. },
        )
        | None => 0,
    }
}

/// io_uring cancels an operation blocked in one of its worker threads
/// by interrupting it, so it ends with `EINTR`: the cancellation took
/// effect (`cancelled_splice_moves_nothing`). Only where a failure means
/// no effect; otherwise the interruption stays an uncertain failure.
fn normalise_uring_cancel<S: KernelSource>(
    backend: Option<Backend>,
    phase: &FlightPhase<'_, S>,
    event: &mut Event,
) {
    if backend == Some(Backend::LinuxIoUring)
        && matches!(phase, FlightPhase::Canceling(_))
        && matches!(phase.quiet_failure(), FailureEffect::NoEffect)
        && let Err(error) = event.result
        && error.kind() == ErrorKind::Interrupted
    {
        event.result = Err(Error::new(ErrorKind::Canceled));
    }
}

fn bounce_of<S: KernelSource>(
    phase: &FlightPhase<'_, S>,
) -> Option<(BounceSource, BounceDest, BounceStage, NonNull<u8>, u32, bool)> {
    match phase {
        FlightPhase::Running(Held::TransferBounce(bounce)) => {
            let (ptr, cap, _) = bounce.buf.raw_parts();
            let cap = u32::try_from(cap).unwrap_or(u32::MAX);
            Some((bounce.source, bounce.dest, bounce.stage, ptr, cap, false))
        }
        FlightPhase::Canceling(Held::TransferBounce(bounce)) => {
            let (ptr, cap, _) = bounce.buf.raw_parts();
            let cap = u32::try_from(cap).unwrap_or(u32::MAX);
            Some((bounce.source, bounce.dest, bounce.stage, ptr, cap, true))
        }
        FlightPhase::Pending(_)
        | FlightPhase::Running(_)
        | FlightPhase::Canceling(_)
        | FlightPhase::Stream(_)
        | FlightPhase::FusedPartner { .. }
        | FlightPhase::VectoredPartner { .. }
        | FlightPhase::Resolved(..) => None,
    }
}

fn update_bounce_stage<S: KernelSource>(
    phase: FlightPhase<'_, S>,
    stage: BounceStage,
) -> FlightPhase<'_, S> {
    match phase {
        FlightPhase::Running(Held::TransferBounce(bounce)) => {
            FlightPhase::Running(Held::TransferBounce(BounceTransfer { stage, ..bounce }))
        }
        FlightPhase::Canceling(Held::TransferBounce(bounce)) => {
            FlightPhase::Canceling(Held::TransferBounce(BounceTransfer { stage, ..bounce }))
        }
        other @ (FlightPhase::Pending(_)
        | FlightPhase::Running(_)
        | FlightPhase::Canceling(_)
        | FlightPhase::Stream(_)
        | FlightPhase::FusedPartner { .. }
        | FlightPhase::VectoredPartner { .. }
        | FlightPhase::Resolved(..)) => other,
    }
}

fn take_bounce_heap<S: KernelSource>(phase: FlightPhase<'_, S>) -> Option<Heap> {
    match phase {
        FlightPhase::Running(Held::TransferBounce(bounce)) => {
            // SAFETY: both bounce steps finished or Step 2 was refused, so no
            // backend holds a pointer into the buffer.
            Some(unsafe { bounce.buf.complete() }.into_source())
        }
        FlightPhase::Canceling(Held::TransferBounce(bounce)) => {
            // SAFETY: as above.
            Some(unsafe { bounce.buf.complete() }.into_source())
        }
        FlightPhase::Pending(_)
        | FlightPhase::Running(_)
        | FlightPhase::Canceling(_)
        | FlightPhase::Stream(_)
        | FlightPhase::FusedPartner { .. }
        | FlightPhase::VectoredPartner { .. }
        | FlightPhase::Resolved(..) => None,
    }
}

/// What carries a registered target's bytes. A transfer's ends are always
/// registered; a borrowed one would read as [`Medium::Other`].
fn medium(target: Target<'_>) -> Medium {
    target.registered.map_or(Medium::Other, |registered| registered.medium)
}

/// A file offset the kernel takes as `loff_t`.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] past `i64::MAX`, which would turn negative.
fn file_offset(offset: u64) -> Result<u64, Error> {
    crate::op::FileOffset::new(offset).map(crate::op::FileOffset::get)
}

/// Marks the granules an accepted change of them changes.
fn begin_change<S: KernelSource>(reservations: &Slots<Registration>, op: &SyscallOp<'_, '_, S>) {
    let (SyscallOp::VmCommit { range }
    | SyscallOp::VmDecommit { range }
    | SyscallOp::MemMap { range, .. }
    | SyscallOp::MemUnmap { range }) = *op
    else {
        return;
    };
    if let Some(registration) = reservations.get(range.region.index, range.region.generation) {
        registration.get().begin(range.first, range.count);
    }
}

/// The request for `op`, a change of a reservation's granules, if it
/// can start.
///
/// # Errors
///
/// [`ErrorKind::BadDescriptor`] if its range names no reservation of this
/// engine; otherwise as [`Granules::check`](crate::vm::Granules::check),
/// and for a map as [`map_request`].
fn vm_request<'a, S: KernelSource>(
    op: &SyscallOp<'_, 'a, S>,
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
) -> Result<Request<'a>, Error> {
    if let SyscallOp::MemMap { target, offset, range, ref vouch } = *op {
        let assurance = Assurance::from(vouch.as_ref());
        return map_request(resolve(files, target)?, offset, reservations, range, assurance);
    }
    let (range, change) = if let SyscallOp::VmCommit { range } = *op {
        (range, Change::Commit)
    } else if let SyscallOp::VmDecommit { range } = *op {
        (range, Change::Decommit)
    } else if let SyscallOp::MemUnmap { range } = *op {
        (range, Change::Unmap)
    } else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let (index, generation) = (range.region.index, range.region.generation);
    let registration =
        reservations.get(index, generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
    let granules = registration.get();
    let (ptr, len) = granules.check(range.first, range.count, change)?;
    Ok(Request::Vm { range: RawRange { ptr, len, tag: granules.tag() }, change })
}

/// The request to map `target` from `offset` into `range`, if it can
/// start.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `offset` is not a multiple of the
/// system's page or the mapping would reach past `i64::MAX` in the file;
/// [`ErrorKind::BadDescriptor`] if `range` names no reservation of this
/// engine; otherwise as [`Granules::check`](crate::vm::Granules::check),
/// and, for a view user code loads from, as `sealed_for_reading` (a
/// `memfd` sealed and long enough) or, on the caller's word, as `reaches`
/// (a regular file long enough).
fn map_request<'a>(
    target: Target<'a>,
    offset: u64,
    reservations: &Slots<Registration>,
    range: VmRange,
    assurance: Assurance,
) -> Result<Request<'a>, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let page = u64::try_from(crate::sys::os::page_size()).map_err(|_| invalid())?;
    (offset.checked_rem(page) == Some(0)).ok_or(invalid())?;
    let (index, generation) = (range.region.index, range.region.generation);
    let registration =
        reservations.get(index, generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
    let granules = registration.get();
    let (ptr, len) = granules.check_with(range.first, range.count, Change::Map, assurance)?;
    // A sealed `memfd` is Linux's.
    #[cfg(any(kqueue, event_ports, windows))]
    if !matches!(
        (granules.backs(), assurance),
        (Backs::AnyFile, _) | (Backs::Anonymous, Assurance::Vouched)
    ) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    // `off_t`, as for `Fallocate`.
    let end = u64::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .filter(|&end| i64::try_from(end).is_ok())
        .ok_or_else(invalid)?;
    let fd = target.descriptor;
    let view = match (granules.backs(), assurance) {
        #[cfg(target_os = "linux")]
        (Backs::AnyFile, _) if granules.dax() => View::Dax,
        (Backs::AnyFile, Assurance::Checked | Assurance::Vouched) => {
            View::Kernel(granules.protection())
        }
        (Backs::SealedFile, Assurance::Checked) => {
            crate::sys::os::sealed_for_reading(fd, end)?;
            View::Cpu(Protection::ReadOnly)
        }
        (Backs::SealedFile, Assurance::Vouched) => {
            crate::sys::os::reaches(fd, end)?;
            View::Cpu(Protection::ReadOnly)
        }
        (Backs::Anonymous, Assurance::Vouched) => {
            crate::sys::os::reaches(fd, end)?;
            View::Cpu(Protection::ReadWrite)
        }
        // `check_with` refused it already.
        (Backs::Anonymous, Assurance::Checked) => return Err(invalid()),
    };
    let range = RawRange { ptr, len, tag: granules.tag() };
    Ok(Request::MemMap { target, offset, range, view })
}

const fn reject_direct(target: Target<'_>) -> Result<(), Error> {
    if let Some(registered) = target.registered
        && registered.direct.is_some()
    {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

fn reject_pin_target(target: Target<'_>, no_pin: bool) -> Result<(), Error> {
    // Check the live descriptor for NoPin, including borrowed file targets
    // and registrations whose open-file flags another descriptor may change.
    if no_pin && crate::sys::os::probe_direct(target.descriptor)?.is_some() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

fn direct_align<'a>(
    files: &'a Slots<RegisteredFile>,
    target: TargetDescriptor<'_, 'a>,
) -> Result<(Target<'a>, crate::direct::DirectAlign), Error> {
    let target = resolve(files, target)?;
    let align = match target.registered {
        Some(registered) => registered.direct,
        None => crate::sys::os::probe_direct(target.descriptor)?,
    }
    .ok_or(Error::new(ErrorKind::InvalidInput))?;
    Ok((target, align))
}

fn direct_request<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    target: TargetDescriptor<'_, 'a>,
    buf: &IoBuf<S, Unsubmitted>,
    offset: u64,
    flow: Flow,
) -> Result<Request<'a>, Error> {
    if buf.pin_policy() == PinPolicy::NoPin {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let (target, align) = direct_align(files, target)?;
    let offset = file_offset(offset)?;
    let raw_buf = raw(buf, flow)?;
    let requested = match (flow, buf.protection()) {
        (Flow::Out, Protection::ReadWrite | Protection::ReadOnly) => buf.raw_parts().2,
        (Flow::In, Protection::ReadWrite) => buf.raw_parts().1,
        (Flow::In, Protection::ReadOnly) => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    if u32::try_from(requested).is_err() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    align
        .check_single(raw_buf.ptr.as_ptr(), usize_from(raw_buf.len), offset)
        .map_err(Error::new)?;
    Ok(match flow {
        Flow::In => Request::ReadDirect { target, buf: raw_buf, offset },
        Flow::Out => Request::WriteDirect { target, buf: raw_buf, offset },
    })
}

/// Whether any buffer refuses pinning, which direct I/O and zero-copy
/// send would need.
fn any_no_pin<S: KernelSource>(bufs: &[IoBuf<S, Unsubmitted>]) -> bool {
    bufs.iter().any(|buf| buf.pin_policy() == PinPolicy::NoPin)
}

fn direct_vectored_request<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    target: TargetDescriptor<'_, 'a>,
    bufs: &[IoBuf<S, Unsubmitted>],
    offset: u64,
    flow: Flow,
) -> Result<Request<'a>, Error> {
    if any_no_pin(bufs) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let (target, align) = direct_align(files, target)?;
    let offset = file_offset(offset)?;
    align.check_offset(offset).map_err(Error::new)?;
    let bufs = raw_bufs(bufs, flow)?;
    for seg in bufs.iter() {
        align.check_segment(seg.ptr.as_ptr(), usize_from(seg.len)).map_err(Error::new)?;
    }
    if let Some(max) = align.max_io_bytes()
        && usize_from(bufs.total_bytes()) > max.get()
    {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(match flow {
        Flow::In => Request::ReadvDirect { target, bufs, offset },
        Flow::Out => Request::WritevDirect { target, bufs, offset },
    })
}

/// An open's request. `O_TRUNC` without write access is unspecified
/// (POSIX), so it is rejected.
const fn open_at<'a>(
    dir: Option<Target<'a>>,
    path: &KernelPath,
    access: FileAccess,
    disposition: Disposition,
    setup: crate::options::OpenSetup,
) -> Result<Request<'a>, Error> {
    if disposition.truncates() && matches!(access, FileAccess::Read) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    #[cfg(not(windows))]
    if !matches!(setup.pattern, crate::options::AccessPattern::Unspecified) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    if !setup.resolve.difference(crate::options::OpenResolve::SUPPORTED).is_empty() {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(Request::OpenAt { dir, path: RawPath::new(path), access, disposition, setup })
}

/// A signal wait's request. Its signals must be blocked on this thread, or
/// the kernel would deliver them before the signalfd sees them.
#[cfg(target_os = "linux")]
fn signal_wait<'a>(buf: &SignalBuf, pcb: &ProcessControlBlock) -> Result<Request<'a>, Error> {
    pcb.blocked(buf.signals())?.ok_or(Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: an accepted operation's buffer moves into its slot
    // (`Held::SignalWait`) and stays there until the terminal event; a
    // rejected one's request is dropped before the operation goes back.
    let (descriptor, out) = unsafe { buf.raw() };
    let out = RawBuf::new(out, crate::sys::signal::RECORD_LEN);
    let target = Target { descriptor, registered: None };
    Ok(Request::SignalWait { signals: buf.signals(), target, out })
}

/// A signal wait's request. Its signals must be blocked on this thread, or
/// the kernel would deliver them before the driver takes them, and not
/// ignored, or the kernel would discard them (`sys::signal::ignored`).
#[cfg(kqueue)]
fn signal_wait<'a>(buf: &SignalBuf, pcb: &ProcessControlBlock) -> Result<Request<'a>, Error> {
    #[cfg(any(target_os = "netbsd", target_os = "macos"))]
    if pcb.aio_signal_collides(buf.signals()) {
        return Err(Error::new(ErrorKind::Busy));
    }
    if !pcb.blocked(buf.signals())? || crate::sys::signal::ignored(buf.signals())? {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    // SAFETY: as on Linux: the buffer lives in the slot until the terminal
    // event, and a rejected operation's request is dropped first.
    let out = RawBuf::new(unsafe { buf.raw() }, crate::sys::signal::RECORD_LEN);
    Ok(Request::SignalWait { signals: buf.signals(), out })
}

/// A signal wait's request. Its signals must be blocked, or the console
/// handler would leave their events to the default, which ends the
/// process (process-wide on Windows, which has no per-thread mask).
#[cfg(windows)]
fn signal_wait<'a>(buf: &SignalBuf, pcb: &ProcessControlBlock) -> Result<Request<'a>, Error> {
    pcb.blocked(buf.signals())?.ok_or(Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: as on Linux: the buffer lives in the slot until the terminal
    // event, and a rejected operation's request is dropped first.
    let out = RawBuf::new(unsafe { buf.raw() }, crate::sys::signal::RECORD_LEN);
    Ok(Request::SignalWait { signals: buf.signals(), out })
}

#[cfg(not(any(target_os = "linux", kqueue, windows)))]
const fn signal_wait<'a>(
    buf: &SignalBuf,
    _pcb: &ProcessControlBlock,
) -> Result<Request<'a>, Error> {
    buf.unreachable()
}

/// The signal a finished wait took: the record the kernel or the driver
/// wrote, if it wrote a whole one.
#[cfg(any(target_os = "linux", kqueue, windows))]
#[cfg_attr(
    any(kqueue, windows),
    expect(clippy::missing_const_for_fn, reason = "decodes bytes on Linux")
)]
fn signal_info(buf: &SignalBuf, outcome: TerminalOutcome) -> Option<SignalInfo> {
    let TerminalOutcome::Completed(len) = outcome else {
        return None;
    };
    if usize_from(len) != crate::sys::signal::RECORD_LEN {
        return None;
    }
    // SAFETY: the wait completed with a full record, and the backend is
    // done with the buffer (`complete`'s contract).
    let record = unsafe { buf.read() };
    crate::sys::signal::decode(&record)
}

#[cfg(not(any(target_os = "linux", kqueue, windows)))]
const fn signal_info(buf: &SignalBuf, _outcome: TerminalOutcome) -> Option<SignalInfo> {
    buf.unreachable()
}

/// The memory advice range for `buf`: its whole capacity, which must
/// start on a page and span whole pages of the size mapping it (the kernel
/// rounds a base-page range up, which would reach memory the buffer does
/// not own, and a huge-page range down, which would advise less) and fit the 32-bit
/// length io_uring takes. `Quirks::MEM_ADVISE_ROUNDS_OUT` (advice that
/// keeps the bytes) and the caller's word (`DontNeed`) round it out to
/// whole pages instead. `DontNeed` on a pinned slab is refused without
/// the word: the kernel would map fresh pages for the buffer while fixed
/// transfers go on using the pinned ones.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
fn advised<S: KernelSource>(
    buf: &IoBuf<S, Unsubmitted>,
    advice: Advice,
    assurance: Assurance,
    quirks: Quirks,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(unused_variables, reason = "only io_uring pins slabs")
    )]
    primary: &Primary<'_>,
) -> Result<RawBuf, Error> {
    advice_routed(advice, quirks).ok_or(Error::new(ErrorKind::Unsupported))?;
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let (address, capacity, _) = buf.raw_parts();
    let page = buf.page_size().bytes();
    let round_out = match advice {
        Advice::DontNeed => assurance == Assurance::Vouched,
        Advice::WillNeed
        | Advice::Cold
        | Advice::PageOut
        | Advice::PopulateRead
        | Advice::PopulateWrite
        | Advice::HugePage
        | Advice::NoHugePage => quirks.contains(Quirks::MEM_ADVISE_ROUNDS_OUT),
    };
    let (start, len) = crate::num::page_span(address.as_ptr().addr(), capacity, page, round_out)
        .ok_or_else(invalid)?;
    // A read-only view cannot be made writable: the kernel would refuse
    // the advice, so the request is refused before any backend sees it.
    if matches!((advice, buf.protection()), (Advice::PopulateWrite, Protection::ReadOnly)) {
        return Err(invalid());
    }
    // The kernel's pointer, never dereferenced here: rounding down keeps
    // the buffer's provenance while naming the start of its first page.
    let head = address.as_ptr().addr().wrapping_sub(start);
    let first = NonNull::new(address.as_ptr().wrapping_sub(head)).ok_or_else(invalid)?;
    let raw = RawBuf::new(first, usize_from(len));
    #[cfg(target_os = "linux")]
    if matches!(advice, Advice::DontNeed) && assurance == Assurance::Checked && primary.pins(raw) {
        return Err(invalid());
    }
    Ok(raw)
}

/// Whether this target has a route for `advice` under `quirks`: Linux
/// takes every advice; kqueue systems and illumos only `WillNeed`; Windows `WillNeed`,
/// `DontNeed` through `DiscardVirtualMemory` and the populating advice
/// through `PrefetchVirtualMemory` behind their opt-ins.
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
#[cfg_attr(not(windows), expect(unused_variables, reason = "only Windows routes advice by opt-in"))]
const fn advice_routed(advice: Advice, quirks: Quirks) -> bool {
    #[cfg(target_os = "linux")]
    return true;
    #[cfg(any(kqueue, event_ports))]
    return matches!(advice, Advice::WillNeed);
    #[cfg(windows)]
    match advice {
        Advice::WillNeed => true,
        Advice::DontNeed => quirks.contains(Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES),
        Advice::PopulateRead | Advice::PopulateWrite => {
            quirks.contains(Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER)
        }
        Advice::Cold | Advice::PageOut | Advice::HugePage | Advice::NoHugePage => false,
    }
}

/// No backend advises memory on this target.
#[cfg(not(any(target_os = "linux", kqueue, event_ports, windows)))]
const fn advised<S: KernelSource>(
    _buf: &IoBuf<S, Unsubmitted>,
    _advice: Advice,
    _assurance: Assurance,
    _quirks: Quirks,
    _primary: &Primary<'_>,
) -> Result<RawBuf, Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

#[cfg(all(
    test,
    any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox"),
    not(miri)
))]
#[path = "../tests/support/portable/engine.rs"]
mod portable_test_support;

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports), not(miri)))]
#[path = "../tests/support/unix/engine.rs"]
mod unix_test_support;

#[cfg(all(test, target_os = "linux", not(miri)))]
#[path = "../tests/support/linux/engine.rs"]
mod linux_test_support;

/// The classification needs no kernel, so it also runs under Miri.
#[cfg(test)]
#[path = "../tests/unit/portable/engine.rs"]
mod outcome_tests;

#[cfg(all(test, target_os = "linux", not(miri)))]
#[expect(
    clippy::expect_used,
    clippy::excessive_nesting,
    clippy::result_large_err,
    reason = "test helpers fail by panicking, test bodies run in per-backend closures, and OpGraph::build closures propagate Rejected intact without allocating"
)]
#[path = "../tests/kernel/linux/engine.rs"]
mod tests;

#[cfg(all(test, target_os = "redox", not(miri)))]
#[path = "../tests/kernel/redox/engine.rs"]
mod redox_tests;

#[cfg(all(test, event_ports, not(miri)))]
#[expect(
    clippy::expect_used,
    clippy::excessive_nesting,
    reason = "test helpers fail by panicking, test bodies run in per-backend closures"
)]
#[path = "../tests/kernel/illumos/engine.rs"]
mod illumos_tests;
#[cfg(all(
    test,
    any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox"),
    not(miri)
))]
#[path = "../tests/kernel/portable/engine.rs"]
mod shared_tests;
#[cfg(all(
    test,
    any(target_os = "linux", kqueue, event_ports, windows, target_os = "redox"),
    not(miri)
))]
#[path = "../tests/kernel/portable/task_readiness.rs"]
mod task_readiness_tests;

#[cfg(all(
    test,
    any(target_os = "linux", kqueue, event_ports),
    feature = "tokio",
    feature = "async-io",
    not(miri)
))]
#[path = "../tests/kernel/unix/task_local.rs"]
mod task_local_tests;
#[cfg(all(test, any(target_os = "linux", kqueue), not(miri)))]
#[path = "../tests/kernel/unix/engine.rs"]
mod unix_tests;
#[cfg(all(test, windows, not(miri)))]
#[path = "../tests/kernel/windows/engine.rs"]
mod windows_tests;
