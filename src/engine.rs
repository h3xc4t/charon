//! The completion engine.
//!
//! The public contract is: [`submit`](Engine::submit) an operation, keep the
//! [`Ticket`], and later take the [`Completion`] from
//! [`reap`](Engine::reap) or [`wait`](Engine::wait).
//!
//! # Scope
//!
//! An engine exists only inside [`Engine::scope`]. The blocking pool's
//! workers are scoped threads that borrow state living in that scope, and
//! the scope cannot end before every worker has finished, so no worker can
//! outlive the memory it was given.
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
use core::time::Duration;
use portable_atomic::{AtomicBool, Ordering};
use std::thread::{self, Scope};
use std::time::Instant;

use arbitrary_int::u24;
use crossbeam_channel::{Receiver, Sender};

use crate::backend::{Backend, BackendMask, TRANSFER_ROUTES, candidates};
use crate::bounce::{self, BounceAction, BounceSource, BounceStage};
use crate::buf::{Heap, IoBuf, KernelSource, OpaqueSource, Protection};
use crate::caps::HardwareCaps;
use crate::cookie::CompletionCookie;
use crate::cpu::{CpuPool, MemCopy};
use crate::error::{Error, ErrorKind};
use crate::graph::repeat::{self, Need, Repeat, StreamEnd};
use crate::graph::steps::{self, Ending, Progress, Step};
use crate::graph::{
    FusedRole, GraphOp, MAX_NODES, MAX_REPEAT_IN_FLIGHT, NodeOp, OpGraph, OutcomeTarget, PlanCaps,
    PlannedGraph, RepeatEnd, RepeatEvent, RepeatGraph, RepeatId, RepeatTicket, VectoredLinks,
    map_fused_outcome,
};
use crate::inline::Inline;
use crate::num::usize_from;
use crate::op::{
    Advice, BorrowedDescriptor, CancelEffect, Completion, DirectoryDescriptor, Disposition, Done,
    Endpoint, FailureEffect, FileAccess, MAX_IOV, OwnedDescriptor, SignalInfo, SyscallOp,
    SyscallOpKind, TargetDescriptor, TerminalOutcome, Ticket,
};
use crate::options::AcceptSetup;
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
use crate::sys::pbuf::StreamBufPool;
use crate::sys::{
    Driver as _, Event, HeldDescriptor, Medium, ModeChange, Moved, Notifier, Primary, RawBuf,
    RawBufs, RawRange, RegisteredFile, Request, Start, Target, Wait, ZeroRead, scatter_extend,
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
    /// is allowed. The completion queue gets four times as many, capped at
    /// the kernel's 65536, so above 16384 entries the in-flight limit
    /// ([`Engine::capacity`]) is below this number.
    pub ring_entries: u32,
    /// Blocking-pool threads. Zero disables the pool.
    pub workers: usize,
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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            capacity: 256,
            ring_entries: 256,
            workers: 4,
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
    SendZeroCopy(IoBuf<S, InFlight<P>>),
    Socket,
    Accept {
        setup: Option<AcceptSetup>,
    },
    Connect,
    Bind,
    Listen,
    Shutdown,
    OpenAt {
        path: KernelPath,
        disposition: Disposition,
        #[cfg(target_vendor = "apple")]
        cache: crate::options::CacheMode,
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
    FsSync,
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
    MemAdvise {
        buf: IoBuf<S, InFlight<P>>,
        advice: Advice,
    },
    VmCommit(HeldRange),
    VmDecommit(HeldRange),
    MemMap(HeldRange),
    MemUnmap(HeldRange),
    Timeout,
    LinkTimeout,
    SignalWait(SignalBuf),
    ResolveDns {
        host: KernelPath,
        buf: AddrBuf,
    },
}

impl<S: KernelSource> Held<S, Running> {
    /// Moves an accepted operation's buffer into its in-flight state.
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
            SyscallOp::SendZeroCopy { buf, .. } => Self::SendZeroCopy(buf.submit()),
            SyscallOp::Socket { .. } => Self::Socket,
            SyscallOp::Accept { setup, .. } => Self::Accept { setup: setup.copied() },
            SyscallOp::Connect { .. } => Self::Connect,
            SyscallOp::Bind { .. } => Self::Bind,
            SyscallOp::Listen { .. } => Self::Listen,
            SyscallOp::Shutdown { .. } => Self::Shutdown,
            SyscallOp::OpenAt { path, disposition, setup, .. } => {
                #[cfg(not(target_vendor = "apple"))]
                let _ = setup;
                Self::OpenAt {
                    path,
                    disposition,
                    #[cfg(target_vendor = "apple")]
                    cache: setup.cache,
                }
            }
            SyscallOp::Close { descriptor } => Self::Close(ManuallyDrop::new(descriptor)),
            SyscallOp::Statx { path, buf, .. } => Self::Statx { path, buf },
            SyscallOp::MkdirAt { path, .. } => Self::MkdirAt(path),
            SyscallOp::UnlinkAt { path, .. } => Self::UnlinkAt(path),
            SyscallOp::RenameAt { from, to, .. } => Self::RenameAt { from, to },
            SyscallOp::FsSync { .. } => Self::FsSync,
            SyscallOp::Fallocate { .. } => Self::Fallocate,
            SyscallOp::Splice { .. } => Self::Splice,
            SyscallOp::Tee { .. } => Self::Tee,
            SyscallOp::CopyFileRange { .. } => Self::CopyFileRange,
            SyscallOp::Transfer { from, to, .. } => Self::transfer(from, to),
            SyscallOp::MemAdvise { buf, advice } => Self::MemAdvise { buf: buf.submit(), advice },
            SyscallOp::VmCommit { range } => Self::VmCommit(range.unbranded()),
            SyscallOp::VmDecommit { range } => Self::VmDecommit(range.unbranded()),
            SyscallOp::MemMap { range, .. } => Self::MemMap(range.unbranded()),
            SyscallOp::MemUnmap { range } => Self::MemUnmap(range.unbranded()),
            SyscallOp::Timeout { .. } => Self::Timeout,
            SyscallOp::LinkTimeout { .. } => Self::LinkTimeout,
            SyscallOp::SignalWait { buf } => Self::SignalWait(buf),
            SyscallOp::ResolveDns { host, buf, .. } => Self::ResolveDns { host, buf },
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
            other @ (SyscallOp::Read { .. }
            | SyscallOp::Write { .. }
            | SyscallOp::ReadDirect { .. }
            | SyscallOp::WriteDirect { .. }
            | SyscallOp::Recv { .. }
            | SyscallOp::Send { .. }
            | SyscallOp::SendZeroCopy { .. }
            | SyscallOp::Socket { .. }
            | SyscallOp::Accept { .. }
            | SyscallOp::Connect { .. }
            | SyscallOp::Bind { .. }
            | SyscallOp::Listen { .. }
            | SyscallOp::Shutdown { .. }
            | SyscallOp::OpenAt { .. }
            | SyscallOp::Close { .. }
            | SyscallOp::Statx { .. }
            | SyscallOp::MkdirAt { .. }
            | SyscallOp::UnlinkAt { .. }
            | SyscallOp::RenameAt { .. }
            | SyscallOp::FsSync { .. }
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
            | SyscallOp::ResolveDns { .. }) => Self::submit(other),
        }
    }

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
            Self::SendZeroCopy(buf) => Held::SendZeroCopy(buf.cancel()),
            Self::Socket => Held::Socket,
            Self::Accept { setup } => Held::Accept { setup },
            Self::Connect => Held::Connect,
            Self::Bind => Held::Bind,
            Self::Listen => Held::Listen,
            Self::Shutdown => Held::Shutdown,
            Self::OpenAt {
                path,
                disposition,
                #[cfg(target_vendor = "apple")]
                cache,
            } => Held::OpenAt {
                path,
                disposition,
                #[cfg(target_vendor = "apple")]
                cache,
            },
            Self::Close(descriptor) => Held::Close(descriptor),
            Self::Statx { path, buf } => Held::Statx { path, buf },
            Self::MkdirAt(path) => Held::MkdirAt(path),
            Self::UnlinkAt(path) => Held::UnlinkAt(path),
            Self::RenameAt { from, to } => Held::RenameAt { from, to },
            Self::FsSync => Held::FsSync,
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
            Self::MemAdvise { buf, advice } => Held::MemAdvise { buf: buf.cancel(), advice },
            Self::VmCommit(range) => Held::VmCommit(range),
            Self::VmDecommit(range) => Held::VmDecommit(range),
            Self::MemMap(range) => Held::MemMap(range),
            Self::MemUnmap(range) => Held::MemUnmap(range),
            Self::Timeout => Held::Timeout,
            Self::LinkTimeout => Held::LinkTimeout,
            Self::SignalWait(buf) => Held::SignalWait(buf),
            Self::ResolveDns { host, buf } => Held::ResolveDns { host, buf },
        }
    }
}

impl<S: KernelSource, P: Phase> Held<S, P> {
    /// The granules the operation changes and how, if it changes a
    /// reservation's.
    const fn change(&self) -> Option<(HeldRange, Change)> {
        match *self {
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
            | Self::SendZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Connect
            | Self::Bind
            | Self::Listen
            | Self::Shutdown
            | Self::OpenAt { .. }
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::FsSync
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
            | Self::ResolveDns { .. } => None,
        }
    }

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
            Self::SendZeroCopy(_) => SyscallOpKind::SendZeroCopy,
            Self::Socket => SyscallOpKind::Socket,
            Self::Accept { .. } => SyscallOpKind::Accept,
            Self::Connect => SyscallOpKind::Connect,
            Self::Bind => SyscallOpKind::Bind,
            Self::Listen => SyscallOpKind::Listen,
            Self::Shutdown => SyscallOpKind::Shutdown,
            Self::OpenAt { .. } => SyscallOpKind::OpenAt,
            Self::Close(_) => SyscallOpKind::Close,
            Self::Statx { .. } => SyscallOpKind::Statx,
            Self::MkdirAt(_) => SyscallOpKind::MkdirAt,
            Self::UnlinkAt(_) => SyscallOpKind::UnlinkAt,
            Self::RenameAt { .. } => SyscallOpKind::RenameAt,
            Self::FsSync => SyscallOpKind::FsSync,
            Self::Fallocate => SyscallOpKind::Fallocate,
            Self::Splice | Self::FusedSplice { .. } => SyscallOpKind::Splice,
            Self::Tee => SyscallOpKind::Tee,
            Self::CopyFileRange | Self::FusedCopyFileRange { .. } => SyscallOpKind::CopyFileRange,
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
            Self::ResolveDns { .. } => SyscallOpKind::ResolveDns,
        }
    }

    /// Whether a successful result is a descriptor the operation created,
    /// rather than a byte count.
    const fn creates_descriptor(&self) -> bool {
        match self {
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
            | Self::SendZeroCopy(_)
            | Self::Connect
            | Self::Bind
            | Self::Listen
            | Self::Shutdown
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::FsSync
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
            | Self::ResolveDns { .. } => false,
        }
    }

    /// What a failure that reported no byte count did. A failed `read` or
    /// `write` moved nothing (POSIX and Win32 report a short count instead
    /// of an error); a failed `fsync` may have flushed part of the data,
    /// and POSIX leaves a socket's state unspecified after a failed
    /// `connect` (some systems refuse to retry on it).
    const fn quiet_failure(&self) -> FailureEffect {
        match self {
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
            | Self::SendZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Bind
            | Self::Listen
            | Self::Shutdown
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::Splice
            | Self::Tee
            | Self::Timeout
            | Self::LinkTimeout
            // A failed read of a signalfd took no signal; a failed
            // lookup changed nothing.
            | Self::SignalWait(_)
            | Self::ResolveDns { .. }
            // A map that left its granules unknown says so
            // (`Moved::Unknown`); any other failure reserved them again.
            // A commit or decommit that could not undo what it did says
            // so too (`sys::os::commit`, `sys::os::decommit`).
            | Self::MemMap(_)
            | Self::VmCommit(_)
            | Self::VmDecommit(_) => FailureEffect::NoEffect,
            Self::OpenAt { disposition, .. } if !disposition.modifies() => FailureEffect::NoEffect,
            // Every advice but `DontNeed` leaves the bytes as they were;
            // `madvise` may fail part-way, after emptying some pages.
            Self::MemAdvise { advice, .. } if !matches!(advice, Advice::DontNeed) => {
                FailureEffect::NoEffect
            }
            Self::MemAdvise { .. }
            // A failed unmap could not reserve its granules again.
            | Self::MemUnmap(_)
            | Self::FsSync
            | Self::Fallocate
            | Self::CopyFileRange
            | Self::FusedCopyFileRange { .. }
            | Self::Connect
            | Self::OpenAt { .. }
            | Self::Close(_) => FailureEffect::Uncertain,
        }
    }

    /// The address range a `DontNeed` empties, as `(start, end)`; `None`
    /// for every other operation.
    #[cfg(target_os = "linux")]
    fn dont_need_range(&self) -> Option<(usize, usize)> {
        let Self::MemAdvise { buf, advice: Advice::DontNeed } = self else {
            return None;
        };
        let (address, capacity, _) = buf.raw_parts();
        let start = address.as_ptr().addr();
        Some((start, start.saturating_add(capacity)))
    }

    /// What a cancellation that reported no byte count did. A cancelled
    /// connect may have connected, or go on connecting: the handshake runs
    /// in the network stack, which the cancel does not stop.
    const fn quiet_cancel(&self) -> CancelEffect {
        match self {
            Self::Connect => CancelEffect::Uncertain,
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
            | Self::SendZeroCopy(_)
            | Self::Socket
            | Self::Accept { .. }
            | Self::Bind
            | Self::Listen
            | Self::Shutdown
            | Self::OpenAt { .. }
            | Self::Close(_)
            | Self::Statx { .. }
            | Self::MkdirAt(_)
            | Self::UnlinkAt(_)
            | Self::RenameAt { .. }
            | Self::FsSync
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
            // SAFETY: forwarded from the caller; the driver reports a
            // zero-copy send only after the kernel's release notification.
            Self::SendZeroCopy(buf) => Done::SendZeroCopy(unsafe { buf.complete() }),
            Self::Socket => Done::Socket(adopt()),
            Self::Accept { .. } => Done::Accept(adopt()),
            Self::Connect => Done::Connect,
            Self::Bind => Done::Bind,
            Self::Listen => Done::Listen,
            Self::Shutdown => Done::Shutdown,
            Self::OpenAt { path, .. } => Done::OpenAt { file: adopt(), path },
            // Only a cancellation reported before the close leaves the
            // descriptor open; otherwise the wrapper goes without closing.
            Self::Close(descriptor) => Done::Close(
                matches!(outcome, TerminalOutcome::Canceled(_))
                    .then(|| ManuallyDrop::into_inner(descriptor)),
            ),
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
            Self::FsSync => Done::FsSync,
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
            Self::ResolveDns { host, mut buf } => {
                if !matches!(outcome, TerminalOutcome::Completed(_)) {
                    buf.clear();
                }
                Done::ResolveDns { host, buf }
            }
        }
    }

    const fn fused_partner(&self) -> Option<CompletionCookie> {
        let (Self::FusedCopyFileRange { partner } | Self::FusedSplice { partner }) = *self else {
            return None;
        };
        Some(partner)
    }

    #[cfg(target_vendor = "apple")]
    const fn direct_open(&self) -> bool {
        matches!(self, Self::OpenAt { cache: crate::options::CacheMode::Direct, .. })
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
        // creates (`tests/limits.rs`), and a driver reports `LimitReached`
        // otherwise only where it saw the state untouched (decision 37).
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
    /// every one it names until it starts.
    #[expect(dead_code, reason = "held for its strong count, which `unregister` reads")]
    hold: [Option<Arc<OwnedDescriptor>>; 2],
    /// The registrations it names, each counted in its `flights` until
    /// the completion (decision 46). Unbranded: a slot outlives no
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
    fn new(count: u32, buffer_size: u32) -> Self {
        let total = usize_from(count);
        let cap = usize_from(buffer_size);
        let mut free = Vec::with_capacity(total);
        for _ in 0..total {
            free.push(Heap::new(cap));
        }
        Self { free, buffer_size, total }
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
}

#[derive(Debug)]
enum GraphMemory {
    Heap(Heap),
    Stream { source: StreamId, lease: Option<crate::sys::pbuf::GraphLease> },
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
    progress: Progress,
    /// The repeater lane whose instance this graph is, if any.
    repeat: Option<RepeatLane>,
}

/// What a graph node's completion must report to let its successors
/// start (ruling 0142).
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
            Request::Splice { len, .. } | Request::Tee { len, .. } => Self::Bytes(len),
            Request::MemCopy { copy } => Self::Bytes(copy.len()),
            Request::Timeout { .. } => Self::Never,
            Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendZeroCopy { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::Connect { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::Shutdown { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            | Request::FsSync { .. }
            | Request::Fallocate { .. }
            | Request::CopyFileRange { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::LinkTimeout { .. }
            | Request::SignalWait { .. }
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
#[expect(
    clippy::large_enum_variant,
    reason = "kept inline to avoid per-operation heap allocation (AGENTS.md §0)"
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
}

impl<'env, S: KernelSource> PlannedOp<'env, S> {
    const fn cookie_kind(&self) -> SyscallOpKind {
        match self {
            Self::Direct(op) => op.cookie_kind(),
            Self::Vectored { op, .. } => op.kind(),
            Self::FusedCopyFileRange { .. } => SyscallOpKind::CopyFileRange,
            Self::FusedSplice { .. } => SyscallOpKind::Splice,
        }
    }

    const fn registrations(&self) -> [Option<ResourceId<'env>>; 2] {
        match self {
            Self::Direct(op) => op.registrations(),
            Self::Vectored { op, .. } => op.registrations(),
            Self::FusedCopyFileRange { from, to, .. } => [Some(from.id()), Some(to.id())],
            Self::FusedSplice { from, to, .. } => [Some(*from), Some(*to)],
        }
    }

    const fn fused_partner(&self) -> Option<CompletionCookie> {
        match *self {
            Self::Direct(_) | Self::Vectored { .. } => None,
            Self::FusedCopyFileRange { partner, .. } | Self::FusedSplice { partner, .. } => {
                Some(partner)
            }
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
        (StreamKind::Accept, _) => SyscallOpKind::Accept,
        (StreamKind::Recv, _) => SyscallOpKind::Recv,
    }
}

fn borrow_descriptor(fd: &OwnedDescriptor) -> BorrowedDescriptor<'_> {
    #[cfg(unix)]
    {
        std::os::fd::AsFd::as_fd(fd)
    }
    #[cfg(windows)]
    {
        std::os::windows::io::AsHandle::as_handle(fd)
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

    #[cfg(target_vendor = "apple")]
    const fn direct_open(&self) -> bool {
        match self {
            Self::Pending(op) => matches!(
                op,
                PlannedOp::Direct(GraphOp::Syscall(SyscallOp::OpenAt {
                    setup: crate::options::OpenSetup { cache: crate::options::CacheMode::Direct },
                    ..
                }))
            ),
            Self::Running(held) => held.direct_open(),
            Self::Canceling(held) => held.direct_open(),
            Self::Stream(_)
            | Self::VectoredPartner { .. }
            | Self::FusedPartner { .. }
            | Self::Resolved(..) => false,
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
/// it was to start; either way without effect (ruling 0142).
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
fn unstarted_syscall<S: KernelSource>(op: SyscallOp<'_, '_, S>) -> Done<S> {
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
        SyscallOp::SendZeroCopy { buf, .. } => Done::SendZeroCopy(buf.unsent()),
        SyscallOp::Socket { .. } => Done::Socket(None),
        SyscallOp::Accept { .. } => Done::Accept(None),
        SyscallOp::Connect { .. } => Done::Connect,
        SyscallOp::Bind { .. } => Done::Bind,
        SyscallOp::Listen { .. } => Done::Listen,
        SyscallOp::Shutdown { .. } => Done::Shutdown,
        SyscallOp::OpenAt { path, .. } => Done::OpenAt { file: None, path },
        SyscallOp::Close { descriptor } => Done::Close(Some(descriptor)),
        SyscallOp::Statx { path, buf, .. } => Done::Statx { metadata: None, path, buf },
        SyscallOp::MkdirAt { path, .. } => Done::MkdirAt(path),
        SyscallOp::UnlinkAt { path, .. } => Done::UnlinkAt(path),
        SyscallOp::RenameAt { from, to, .. } => Done::RenameAt { from, to },
        SyscallOp::FsSync { .. } => Done::FsSync,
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
        SyscallOp::ResolveDns { host, mut buf, .. } => {
            buf.clear();
            Done::ResolveDns { host, buf }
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
#[expect(clippy::panic, reason = "broken internal invariant: free slots were counted first")]
#[cold]
fn slot_vanished() -> ! {
    panic!("a graph node found no free slot")
}

/// An operation parcel names nothing of any engine, since `detach_op`
/// admits only such operations; one that does is a broken invariant of
/// this crate, which no result could report.
#[expect(
    clippy::panic,
    reason = "broken internal invariant: detach_op admits only unbranded operations"
)]
#[cold]
fn branded_parcel() -> ! {
    panic!("an operation parcel names an engine")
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
    /// Why it was not accepted: [`ErrorKind::Unsupported`] if the primary
    /// cannot link operations or run one of them, [`ErrorKind::Busy`] if
    /// fewer than `N` slots are free.
    pub error: Error,
    /// The operations, buffers included, exactly as submitted.
    pub ops: [SyscallOp<'e, 'static, S>; N],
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

/// A completion engine: one primary backend (io_uring or epoll on Linux,
/// kqueue on macOS and FreeBSD, an I/O completion port on Windows) plus
/// the blocking pool.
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
    primary: Primary<'env>,
    pool: Option<Pool<'env>>,
    /// Present if `CpuBound` is allowed (`rayon` feature).
    cpu: Option<CpuPool>,
    /// Scratch staging queue populated by driver polls and sorted by
    /// [`sort_incoming`](Self::sort_incoming).
    incoming: VecDeque<Event>,
    /// Terminal events for non-stream operations.
    ready: VecDeque<Event>,
    /// Events belonging to live multishot stream slots.
    stream_ready: VecDeque<Event>,
    /// Shared with every [`Remote`] handed out.
    remote: Arc<RemoteShared>,
    /// Signalled by a [`Remote`] when there is no primary to notify.
    wake: Receiver<()>,
    /// From [`Config::quirks`].
    quirks: Quirks,
    /// From [`Config::release_grace`].
    release_grace: Duration,
    /// The process's state, shared with every other engine.
    /// The process's hardware capabilities, probed once (`caps`).
    caps: HardwareCaps,
    pcb: &'env ProcessControlBlock,
    /// Apple `F_NOCACHE` opens recorded at `OpenAt` completion until `register`
    /// consumes them (XNU `F_GETFL` cannot report `F_NOCACHE`).
    #[cfg(target_vendor = "apple")]
    opened_direct: Vec<AppleDirectKey>,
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
    /// to finish, then joins the pool's workers. This also happens if `f`
    /// panics.
    ///
    /// `pcb` holds the state charon keeps for the whole process. Give every
    /// engine of the process the same block: engines on different blocks
    /// disagree about state the system has only once, and behave
    /// erratically ([`ProcessControlBlock`]).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if [`Config::ring_entries`] exceeds
    /// the ring maximum while io_uring is allowed or [`Config::handoff_buffers`]
    /// is non-zero with a zero [`Config::handoff_buffer_size`], or the error
    /// if a notifier or pool threads could not be created, or (`rayon`
    /// feature, `CpuBound` allowed) if rayon's global pool could not start
    /// or an earlier attempt left none. A primary backend
    /// that fails its probe is skipped instead (see
    /// [`active_backends`](Self::active_backends)).
    pub fn scope<R>(
        pcb: &ProcessControlBlock,
        config: &Config,
        f: impl FnOnce(&mut Engine<'_, S>) -> R,
    ) -> Result<R, Error> {
        let allowed = config.backends & BackendMask::IMPLEMENTED;
        if allowed.contains(BackendMask::LINUX_IO_URING) && config.ring_entries > MAX_RING_ENTRIES {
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
        let shared = pool::Shared::new(usize_from(limit), Primary::notifier(allowed)?);
        let primary = Primary::open(config, usize_from(limit), shared.notifier(), pcb);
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
            workers: if allowed.contains(BackendMask::BLOCKING_POOL) { config.workers } else { 0 },
            #[cfg(feature = "rayon")]
            cpu: allowed.contains(BackendMask::CPU_BOUND),
            quirks: config.quirks,
            release_grace: config.release_grace,
            shared: &shared,
            pcb,
        };
        thread::scope(move |scope| parts.run(scope, primary, f))
    }
}

/// The most submission-queue entries io_uring accepts (`IORING_MAX_ENTRIES`).
/// The engine rejects more instead of letting the kernel shrink the ring.
const MAX_RING_ENTRIES: u32 = 32768;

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
    workers: usize,
    /// Whether `CpuBound` is allowed.
    #[cfg(feature = "rayon")]
    cpu: bool,
    quirks: Quirks,
    release_grace: Duration,
    shared: &'env pool::Shared,
    pcb: &'env ProcessControlBlock,
}

impl<'env> Parts<'env> {
    fn run<'scope, S: KernelSource, R>(
        self,
        scope: &'scope Scope<'scope, 'env>,
        primary: Primary<'env>,
        f: impl FnOnce(&mut Engine<'_, S>) -> R,
    ) -> Result<R, Error> {
        let pool = if self.workers > 0 {
            Some(Pool::start(scope, self.workers, self.shared, self.quirks)?)
        } else {
            None
        };
        let mut active = primary.backend().map_or(BackendMask::empty(), Backend::mask);
        if pool.is_some() {
            active |= BackendMask::BLOCKING_POOL;
        }
        let inline = self.inline.then(|| Inline::new(usize_from(self.capacity)));
        if inline.is_some() {
            active |= BackendMask::INLINE;
        }
        let (wake_sender, wake) = crossbeam_channel::bounded(1);
        let remote = Arc::new(RemoteShared {
            requested: AtomicBool::new(false),
            notifier: self.shared.notifier().try_clone()?,
            pool: wake_sender,
        });
        let cap_usize = usize_from(self.capacity);
        let cpu = core::cfg_select! {
            feature = "rayon" => { self.cpu.then(|| CpuPool::new(cap_usize, Arc::clone(&remote))) }
            _ => { None::<CpuPool> }
        };
        if cpu.is_some() {
            active |= BackendMask::CPU_BOUND;
        }
        let mut engine = Engine {
            slots: Slots::new(self.capacity),
            files: Slots::new(self.files),
            reservations: Slots::new(self.reservations),
            graphs: Slots::new(self.graphs),
            handoff_pool: HandoffPool::new(self.handoff_buffers, self.handoff_buffer_size),
            stream_pool: self.stream_pool,
            stream_buffers: self.stream_buffers,
            stream_buffer_size: self.stream_buffer_size,
            stream_cq_reserve: self.stream_cq_reserve,
            active_streams: 0,
            repeaters: (self.repeaters > 0).then(|| Slots::new(self.repeaters)),
            active,
            inline,
            primary,
            pool,
            cpu,
            incoming: VecDeque::with_capacity(cap_usize),
            ready: VecDeque::with_capacity(cap_usize),
            stream_ready: VecDeque::with_capacity(cap_usize),
            remote,
            wake,
            quirks: self.quirks,
            release_grace: self.release_grace,
            caps: self.pcb.hardware_caps(),
            pcb: self.pcb,
            #[cfg(target_vendor = "apple")]
            opened_direct: Vec::new(),
            _thread: PhantomData,
            _brand: PhantomData,
        };
        // Dropping the engine drains it and disconnects the workers, also
        // while unwinding, so the scope's join cannot hang on them.
        Ok(f(&mut engine))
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

    /// The backends this engine routes to: its primary backend, if one
    /// passed its probe, `Inline` and `CpuBound` (`rayon` feature) if
    /// allowed, and the blocking pool, if it has workers.
    #[must_use]
    pub const fn active_backends(&self) -> BackendMask {
        self.active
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
        if kind == SyscallOpKind::AcceptMultishot {
            return self.primary.supports(SyscallOpKind::AcceptMultishot)
                || self.primary.supports(SyscallOpKind::Accept);
        }
        if kind == SyscallOpKind::RecvMultishot {
            return (self.primary.supports(SyscallOpKind::RecvMultishot)
                && self.primary.pbuf_bgid().is_some())
                || (self.stream_pool.is_some() && self.primary.supports(SyscallOpKind::Recv));
        }
        candidates(kind, self.active).any(|backend| match Lane::of(backend) {
            Lane::Inline => self.inline.as_ref().is_some_and(|inline| inline.supports(kind)),
            Lane::Primary => self.primary.supports(kind),
            Lane::Pool => self.pool.as_ref().is_some_and(|pool| pool.supports(kind)),
            Lane::Cpu => self.cpu.as_ref().is_some_and(|cpu| cpu.supports(kind)),
        })
    }

    /// Checks `stream_cq_headroom` when [`Config::stream_cq_reserve`] is set
    /// and the primary driver has a bounded completion queue (`io_uring`).
    fn has_cq_headroom(&self, extra_single_shot: u32, extra_streams: u32) -> bool {
        if self.stream_cq_reserve == 0 {
            return true;
        }
        let Some(cq_entries) = self.primary.cq_entries() else {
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
            has_splice: self.supports(SyscallOpKind::Splice),
            has_copy_file_range: self.supports(SyscallOpKind::CopyFileRange),
            cpu_bound: false,
            vectored_read: self.supports(SyscallOpKind::Readv),
            vectored_write: self.supports(SyscallOpKind::Writev),
            vectored_read_direct: self.supports(SyscallOpKind::ReadvDirect),
            vectored_write_direct: self.supports(SyscallOpKind::WritevDirect),
        }
    }

    /// Hands `descriptor` to the engine, which owns it from now on, and
    /// returns its id, typed by what the descriptor is (decision 38): a
    /// regular file or block device is [`Seekable`](Resource::Seekable),
    /// a stream socket, pipe, FIFO, character device or other descriptor
    /// with no offset (an eventfd) [`Sequential`](Resource::Sequential), a datagram or
    /// sequenced-packet socket [`Datagram`](Resource::Datagram), a
    /// listening socket [`Listener`](Resource::Listener) and a directory
    /// [`Directory`](Resource::Directory). The id is branded with this
    /// engine: it names nothing in another, and cannot leave the scope.
    ///
    /// Anything with a route into `OwnedFd` (`OwnedHandle` on Windows) is
    /// accepted: `std`'s files, sockets and pipes, and through them
    /// socket2, mio and tokio (`into_std`). Windows sockets cannot be
    /// registered yet: they have no route into `OwnedHandle`, and closing
    /// one needs `closesocket`, not `CloseHandle`. Apple systems cannot
    /// tell a listening socket from another stream socket; one is
    /// `Sequential` here, and [`register_as`](Self::register_as) takes it
    /// as a [`Listener`](crate::resource::Listener) if it has no peer.
    ///
    /// A readiness primary (epoll, kqueue) needs a socket non-blocking for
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
    /// port, which is what lets that port serve it; the association is
    /// permanent, even after [`unregister`](Self::unregister).
    ///
    /// # Errors
    ///
    /// Returns the descriptor if the table is full ([`ErrorKind::Busy`]),
    /// it is of no kind above ([`ErrorKind::InvalidInput`]: a symbolic
    /// link opened with `O_PATH`, say), the system refuses to say what it
    /// is, or the backend refuses it.
    pub fn register(
        &mut self,
        descriptor: impl Into<OwnedDescriptor>,
    ) -> Result<Resource<'env>, (Error, OwnedDescriptor)> {
        self.register_owned(descriptor.into(), None).map(|(id, kind)| Resource::new(id, kind))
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
        self.register_owned(descriptor.into(), Some(K::KIND)).map(|(id, _)| Registered::new(id))
    }

    /// Classifies `descriptor`, checks it is `expected` if one is given,
    /// and registers it.
    fn register_owned(
        &mut self,
        descriptor: OwnedDescriptor,
        expected: Option<ResourceKind>,
    ) -> Result<(ResourceId<'env>, ResourceKind), (Error, OwnedDescriptor)> {
        let borrowed = core::cfg_select! {
            unix => { std::os::fd::AsFd::as_fd(&descriptor) }
            windows => { std::os::windows::io::AsHandle::as_handle(&descriptor) }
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
        #[cfg(not(target_vendor = "apple"))]
        let direct = match crate::sys::os::probe_direct(borrowed) {
            Ok(direct) => direct,
            Err(error) => return Err((error, descriptor)),
        };
        #[cfg(target_vendor = "apple")]
        let (apple_key, direct) = match self.apple_direct_for(borrowed) {
            Ok(Some((key, align))) => (Some(key), Some(align)),
            Ok(None) => (None, None),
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
        let mode = match self.primary.adopt_mode(&descriptor, kind, self.pcb) {
            Ok(mode) => mode,
            Err(error) => return Err((error, descriptor)),
        };
        let attachment = match self.primary.register(vacant.key().0, &descriptor) {
            Ok(attachment) => attachment,
            Err(error) => {
                // Handed back as it came. Should restoring fail, the
                // registration's error is still the one to report.
                mode.undo(&descriptor, self.pcb).ok();
                return Err((error, descriptor));
            }
        };
        let inline = RegisteredFile::classify(&descriptor);
        let (index, generation) = vacant.insert(RegisteredFile {
            inline,
            medium,
            direct,
            descriptor: Arc::new(descriptor),
            attachment,
            mode,
            flights: 0,
        });
        #[cfg(target_vendor = "apple")]
        if let Some(key) = apple_key {
            self.opened_direct.retain(|entry| *entry != key);
        }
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
}

#[cfg(target_vendor = "apple")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AppleDirectKey {
    raw: crate::sys::RawDescriptor,
    dev: u64,
    ino: u64,
}

#[cfg(target_vendor = "apple")]
impl<S: KernelSource> Engine<'_, S> {
    fn record_apple_direct(&mut self, fd: &OwnedDescriptor) {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let raw = fd.as_raw_fd();
        self.opened_direct.retain(|entry| entry.raw != raw);
        if let Ok((dev, ino)) = crate::sys::os::file_identity(fd.as_fd()) {
            self.opened_direct.push(AppleDirectKey { raw, dev, ino });
        }
    }

    fn apple_direct_for(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<Option<(AppleDirectKey, crate::direct::DirectAlign)>, Error> {
        use std::os::fd::AsRawFd as _;
        let raw = fd.as_raw_fd();
        let Ok((dev, ino)) = crate::sys::os::file_identity(fd) else {
            return Ok(None);
        };
        let key = AppleDirectKey { raw, dev, ino };
        if self.opened_direct.contains(&key) {
            let align = crate::sys::os::probe_direct_align(fd)?;
            Ok(align.map(|align| (key, align)))
        } else {
            Ok(None)
        }
    }
}

impl<'env, S: KernelSource> Engine<'env, S> {
    /// Takes a registered descriptor back.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadDescriptor`] if `id` is not registered (any more),
    /// [`ErrorKind::Busy`] while an operation that holds the descriptor is
    /// in flight or while staged operations could not all be handed to the
    /// kernel (see [`flush`](Self::flush)), or the kernel's error if it
    /// refuses to let go of the descriptor (io_uring's fixed-file table),
    /// or `fcntl` refuses to restore the mode registration found. It then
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
        self.primary.flush()?;
        let Some(registered) = self.files.get_mut(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        // Exclusive now means exclusive below: only the engine clones the
        // `Arc`, and it is not doing so concurrently.
        Arc::get_mut(&mut registered.descriptor).ok_or(Error::new(ErrorKind::Busy))?;
        // Restore the mode first, so a failure leaves it registered as
        // it was. The primary's step can fail only on io_uring, which
        // changes no mode, so nothing restored ever needs making again.
        registered.mode.undo(&registered.descriptor, self.pcb)?;
        self.primary.unregister(registered.attachment)?;
        self.files
            .remove(id.index, id.generation)
            .and_then(|registered| Arc::into_inner(registered.descriptor))
            .ok_or(Error::new(ErrorKind::Busy))
    }

    /// Takes a registered descriptor out of this engine as a
    /// [`parcel::Descriptor`], for another engine on the same block to
    /// [`adopt`](Self::adopt) (decision 46). It leaves the engine as by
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
    /// kernel's error. On Windows, a handle associated with
    /// the completion port stays with it ([`ErrorKind::Unsupported`]):
    /// the association is permanent. The descriptor then stays registered.
    pub fn detach<'p, K: Kind>(
        &mut self,
        pcb: &'p ProcessControlBlock,
        id: Registered<'env, K>,
    ) -> Result<parcel::Descriptor<'p, K>, Error> {
        core::ptr::eq(pcb, self.pcb).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let id = id.id();
        self.files.get(id.index, id.generation).ok_or(Error::new(ErrorKind::BadDescriptor))?;
        // As in `unregister`: staged operations reach the kernel first.
        self.primary.flush()?;
        let Some(registered) = self.files.get_mut(id.index, id.generation) else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        // io_uring's operations hold the kernel's reference, not the
        // engine's, so the count is what sees them.
        (registered.flights == 0 && Arc::get_mut(&mut registered.descriptor).is_some())
            .ok_or(Error::new(ErrorKind::Busy))?;
        #[cfg(windows)]
        (registered.attachment != crate::sys::Attachment::Associated)
            .ok_or(Error::new(ErrorKind::Unsupported))?;
        self.primary.unregister(registered.attachment)?;
        let registered =
            self.files.remove(id.index, id.generation).ok_or(Error::new(ErrorKind::Busy))?;
        let (mode, inline, medium, direct) =
            (registered.mode, registered.inline, registered.medium, registered.direct);
        let descriptor =
            Arc::into_inner(registered.descriptor).ok_or(Error::new(ErrorKind::Busy))?;
        Ok(parcel::Descriptor::new(
            parcel::Contents { descriptor, mode, inline, medium, direct },
            pcb,
        ))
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
            match self.primary.adopt_mode(&contents.descriptor, kind, self.pcb) {
                Ok(mode) => mode,
                Err(error) => return Err((error, contents)),
            }
        };
        let attachment = match self.primary.register(vacant.key().0, &contents.descriptor) {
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
        let (index, generation) = vacant.insert(RegisteredFile {
            inline: contents.inline,
            medium: contents.medium,
            direct: contents.direct,
            descriptor: Arc::new(contents.descriptor),
            attachment,
            mode,
            flights: 0,
        });
        Ok(ResourceId::new(index, generation))
    }

    /// Takes an unsubmitted operation out of this engine's brand as a
    /// [`parcel::Operation`], for another engine to
    /// [`adopt_op`](Self::adopt_op) (decision 46). Only an operation that
    /// names nothing of this engine moves: no registered descriptor (move
    /// it with [`detach`](Self::detach)) and no reservation's range.
    /// Nothing in the engine changes.
    ///
    /// # Errors
    ///
    /// Returns the operation intact with [`ErrorKind::InvalidInput`] if
    /// it names a registered descriptor or a reservation's range.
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
    pub fn submit<'fd>(
        &mut self,
        op: SyscallOp<'env, 'fd, S>,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'fd, S>> {
        self.admit(op, Entry::Now)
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
    /// ```compile_fail,E0597
    /// # use std::os::fd::AsFd;
    /// # use charon::{buf::{Heap, IoBuf}, engine::Engine, op::SyscallOp};
    /// fn stage(engine: &mut Engine<'_, Heap>) {
    ///     let (reader, _writer) = std::io::pipe().unwrap();
    ///     let buf = IoBuf::new(Heap::new(8));
    ///     let _ = engine.queue(SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None });
    /// } // `reader` dropped here while still borrowed
    /// ```
    ///
    /// # Errors
    ///
    /// As for [`submit`](Self::submit).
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
        self.primary.flush()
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
    /// [`submit_graph`](Self::submit_graph) orders operations on every
    /// backend.
    ///
    /// The kernel may look a linked operation's target up only when the
    /// operation starts, after its predecessor finished, so targets must be
    /// `'static` borrows or registered files, as for [`queue`](Self::queue).
    /// A registered file cannot be unregistered until its link completes:
    ///
    /// ```compile_fail,E0597
    /// # use std::os::fd::AsFd;
    /// # use charon::{buf::{Heap, IoBuf}, engine::Engine, op::SyscallOp};
    /// fn link(engine: &mut Engine<'_, Heap>) {
    ///     let (reader, _writer) = std::io::pipe().unwrap();
    ///     let buf = IoBuf::new(Heap::new(8));
    ///     let read = SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None };
    ///     let _ = engine.submit_chain([read]);
    /// } // `reader` dropped here while still borrowed
    /// ```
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
        // A signal wait is retried by the driver when the kernel gives up
        // on it (`uring::Driver::terminal`), which a link cannot follow.
        if !self.primary.links()
            || !ops.iter().all(|op| self.primary.supports(op.kind()))
            || ops.iter().any(|op| op.kind() == SyscallOpKind::SignalWait)
        {
            return Err(RejectedChain { error: Error::new(ErrorKind::Unsupported), ops });
        }
        let Some(deadlines) = deadlines(&ops) else {
            return Err(RejectedChain { error: Error::new(ErrorKind::InvalidInput), ops });
        };
        let requests =
            match describe_all(&ops, &self.files, &self.reservations, &self.primary, self.pcb) {
                Ok(requests) => requests,
                Err(error) => return Err(RejectedChain { error, ops }),
            };
        // A deadline the kernel would never arm is refused, not accepted
        // as a bound that does not hold.
        let mut bounded = deadlines.iter().zip(&requests);
        if bounded.any(|(deadline, request)| {
            *deadline == Deadline::Linked && !self.primary.bounds(request)
        }) {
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
        match self.primary.start_chain(cookies.iter().copied().zip(requests.iter())) {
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

    /// Runs `graph`: each operation starts once every operation it was
    /// added after has completed in full, on whichever backend takes it,
    /// with any primary. Operations without a predecessor start now.
    ///
    /// An operation that fails, is cancelled, or falls short ends every
    /// operation that waits on it, directly or through others: each
    /// completes with [`TerminalOutcome::Canceled`] without effect,
    /// having never started (ruling 0133). Short means a read, write,
    /// splice or tee, or a [`Transfer`](SyscallOp::Transfer) lowered to
    /// one, that moved fewer bytes than asked; a short
    /// [`Recv`](SyscallOp::Recv) or [`Send`](SyscallOp::Send) is a
    /// success. A [`Timeout`](SyscallOp::Timeout) that expires reports
    /// [`TerminalOutcome::Completed`] but ends the operations after it,
    /// as in [`submit_chain`](Self::submit_chain). An operation that
    /// cannot start when its turn comes (a change of granules that the
    /// state its predecessors left refuses, a backend that refuses it)
    /// completes with [`TerminalOutcome::Failed`] without effect, and
    /// ends the operations after it (ruling 0142).
    ///
    /// Every operation holds a slot from now until its completion, so
    /// [`in_flight`](Self::in_flight) counts the ones still waiting, and a
    /// registered file one of them names cannot be unregistered until it
    /// starts. The tickets come in node order; cancelling one that waits
    /// ends it at once with the operations after it, and cancelling one
    /// that runs ends those at once, and itself when its backend reports.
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
        let planned = graph.shape().plan_for_engine(
            self.plan_caps(),
            pipe_nodes,
            splice_peers,
            vectored_cont,
        );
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
        let has_splice = self.supports(SyscallOpKind::Splice);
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
            progress,
            repeat: None,
        });
        self.advance(key, step);
        Ok(tickets)
    }

    /// Runs `graph` for each item of its stream, at most
    /// [`in_flight`](RepeatGraph::in_flight) items at a time
    /// (`docs/architecture.md`, "Order from here", step 6).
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
            for lane in steps::nodes(step.cancel) {
                self.cancel_lane(key, lane);
            }
            for lane in steps::nodes(step.release) {
                self.release_lane(key, lane);
            }
            if let Some(lane) = step.arm {
                self.arm_lane(key, lane);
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
        let planned =
            graph.shape().plan_for_engine(self.plan_caps(), pipe_nodes, splice_peers, vectored);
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
        let has_splice = self.supports(SyscallOpKind::Splice);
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
        let keys: Vec<RepeaterKey> = self.repeaters.as_ref().map_or_else(Vec::new, |table| {
            table.iter().map(|(index, generation, _)| RepeaterKey(index, generation)).collect()
        });
        for &key in &keys {
            if let Some(record) = self.repeater_mut(key) {
                let step = record.lanes.cancel();
                record.owe(step);
                record.started = true;
            }
        }
        self.run_repeaters();
        for key in keys {
            self.retire_repeat(key);
        }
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
                    self.check_fused_node(p_node.op, prod_op, cons_op)?;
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
                if state.kind != StreamKind::Recv || state.canceling {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                // A repeater holds the stream's items, for its own instances.
                (state.claim.is_none() || state.claim == claimant)
                    .ok_or(Error::new(ErrorKind::Busy))?;
            }
            GraphOp::Syscall(sys_op) => {
                self.check_syscall_node(sys_op, pred, buffers_needed)?;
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
        }
        Ok(())
    }

    fn check_fused_node(
        &self,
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
                describe(op, &self.files, &self.reservations, &self.primary, self.pcb)?;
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

    fn ensure_routable(&self, kind: SyscallOpKind) -> Result<(), Error> {
        candidates(kind, self.active).next().ok_or(Error::new(ErrorKind::Unsupported))?;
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
        let has_splice = self.supports(SyscallOpKind::Splice);
        transfer_route(&self.files, from, to, len, has_copy, has_splice)
    }

    fn can_route_end(&self, target: Target<'_>, seekable: bool, flow: Flow, len: u32) -> bool {
        let kind = end_op_kind(medium(target), seekable, flow);
        candidates(kind, self.active).any(|backend| match Lane::of(backend) {
            Lane::Inline => {
                self.inline.as_ref().is_some_and(|inline| inline.supports(kind))
                    && !seekable
                    && target.registered.is_some_and(|registered| registered.inline)
                    && len <= crate::inline::MAX_BYTES
            }
            Lane::Primary => {
                if !self.primary.supports(kind) {
                    return false;
                }
                if backend.mask().intersects(BackendMask::ALL_READINESS) {
                    !seekable && !target.registered.is_some_and(|registered| registered.inline)
                } else {
                    true
                }
            }
            Lane::Pool => self.pool.as_ref().is_some_and(|pool| pool.supports(kind)) && seekable,
            // A bounce's ends read or write a descriptor; rayon takes none.
            Lane::Cpu => false,
        })
    }

    fn admit<'fd>(
        &mut self,
        op: SyscallOp<'env, 'fd, S>,
        entry: Entry,
    ) -> Result<Ticket<'env, Running>, Rejected<'env, 'fd, S>> {
        let kind = op.kind();
        // Checked before capacity, so a full engine still says "never"
        // rather than "retry" for an operation no backend takes.
        if candidates(kind, self.active).next().is_none() {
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
        let request = match describe(&op, &self.files, &self.reservations, &self.primary, self.pcb)
        {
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
            primary: &mut self.primary,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
        };
        match lanes.offer_all(self.active, cookie, &request, entry) {
            Ok(backend) => {
                begin_change(&self.reservations, &op);
                let on = count_flights(&mut self.files, &op);
                let phase = FlightPhase::Running(Held::submit(op));
                // Backends that act after `submit` returns hold their own
                // reference (the kernel's, or `Target::persist`), and
                // `unregister` hands staged entries over first.
                vacant.insert(Flight {
                    backend: Some(backend),
                    phase,
                    hold: [None, None],
                    on,
                    graph: None,
                });
                Ok(Ticket::new(cookie))
            }
            Err(error) => Err(Rejected { error, op }),
        }
    }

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
            primary: &mut self.primary,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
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
        match Lane::of(backend) {
            // An inline operation has finished already.
            Lane::Inline => {}
            Lane::Primary => self.primary.cancel(cookie),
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
    /// pending descendants (ruling 0142). Releases any handoff buffers whose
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
        self.primary.cancel(cookie);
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
        if repeated || !self.primary.links() || self.primary.max_chain_len() < 2 {
            return self.start_member(key, head);
        }
        let has_copy = self.supports(SyscallOpKind::CopyFileRange);
        let has_splice = self.supports(SyscallOpKind::Splice);
        let has_inline = self.inline.is_some();
        let limit = self.primary.max_chain_len().min(MAX_NODES);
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
                &self.primary,
                self.pcb,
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
            .primary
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
                GraphMemory::Heap(heap) => self.handoff_pool.give_back(heap),
                GraphMemory::Stream { lease: Some(lease), .. } => {
                    lease.release(self.stream_pool.as_ref(), &self.primary);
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
        let has_splice = self.supports(SyscallOpKind::Splice);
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
            &self.primary,
            self.pcb,
            has_copy,
            has_splice,
            op,
            member,
            None,
        )?;
        let mut lanes = Lanes {
            inline: self.inline.as_mut(),
            primary: &mut self.primary,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
        };
        let backend = lanes.offer_all(self.active, cookie, &request, Entry::Now)?;
        if let Some(Flight {
            phase: FlightPhase::Pending(PlannedOp::Direct(GraphOp::Syscall(sys_op))),
            ..
        }) = self.slots.get(index, generation)
        {
            begin_change(&self.reservations, sys_op);
        }
        self.slots.update(index, generation, |flight| Flight {
            backend: Some(backend),
            hold: [None, None],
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
            primary: &mut self.primary,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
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
        loop {
            self.run_repeaters();
            if let Some(event) = self.ready.pop_front() {
                match self.finish(event) {
                    Some(completion) => return Some(completion),
                    None => continue,
                }
            }
            self.collect();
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
            lease.release(self.stream_pool.as_ref(), &self.primary);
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
        self.primary.poll(&mut self.incoming, Wait::No).ok();
        if let Some(pool) = &mut self.pool {
            pool.poll(&mut self.incoming, Wait::No).ok();
        }
        if let Some(cpu) = &mut self.cpu {
            cpu.poll(&mut self.incoming, Wait::No).ok();
        }
        self.sort_incoming();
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
            if let Some(completion) = self.reap() {
                return Ok(Wakeup::Completion(completion));
            }
            // Acquire pairs with the Release store in `Remote::wake`.
            if self.remote.requested.swap(false, Ordering::Acquire) {
                return Ok(Wakeup::Remote);
            }
            let background = usize_from(self.active_streams).saturating_add(self.repeat_slots());
            if self.slots.len() <= background {
                return Ok(Wakeup::Idle);
            }
            // No backend that waits is active, so nothing can have been
            // accepted.
            if !self.wait_any()? {
                return Ok(Wakeup::Idle);
            }
        }
    }

    /// Blocks until a backend has an event or a [`Remote`] wakes the
    /// engine: in the primary, or, with none, on the channels of the pool
    /// and `CpuBound` and the wakeup channel. `false` if no backend could
    /// ever report anything.
    fn wait_any(&mut self) -> Result<bool, Error> {
        if self.primary.backend().is_some() {
            self.primary.poll(&mut self.incoming, Wait::Yes)?;
        } else {
            match (&mut self.pool, &mut self.cpu) {
                (Some(pool), None) => pool.wait(&mut self.incoming, &self.wake)?,
                (None, None) => return Ok(false),
                (pool, Some(cpu)) => {
                    let never = crossbeam_channel::never();
                    let results = pool.as_ref().map_or(&never, |pool| pool.results());
                    crossbeam_channel::select! {
                        recv(results) -> event => {
                            self.incoming.push_back(event.map_err(|_| Error::new(ErrorKind::Other))?);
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
        self.sort_incoming();
        Ok(true)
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
    /// readiness backends, transparently re-arms single-shot `Accept`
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
        let try_native = self.primary.supports(SyscallOpKind::AcceptMultishot);
        if !try_native && !self.primary.supports(SyscallOpKind::Accept) {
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
            match self.primary.start(cookie, &Request::AcceptMultishot { target: stream_target }) {
                Start::Accepted => mode = Some(StreamMode::NativeAccept),
                Start::Declined => {}
                Start::Rejected(error) => return Err(error),
            }
        }
        if mode.is_none() {
            let cookie = CompletionCookie::for_slot(SyscallOpKind::Accept, slot, generation);
            match self.primary.start(cookie, &Request::Accept { target: stream_target }) {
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
            (index, generation),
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
    /// * [`ErrorKind::Unsupported`] if no active primary supports receives.
    /// * [`ErrorKind::InvalidInput`] if [`Config::stream_buffers`] is `0`.
    /// * [`ErrorKind::BadDescriptor`] if `target` names an unregistered descriptor.
    /// * [`ErrorKind::Busy`] if the slot table, stream buffer pool, or CQ headroom
    ///   is exhausted.
    pub fn submit_recv_stream<'fd>(
        &mut self,
        target: TargetDescriptor<'env, 'fd>,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let try_native = self.primary.supports(SyscallOpKind::RecvMultishot)
            && self.primary.pbuf_bgid().is_some();
        if !try_native && !self.primary.supports(SyscallOpKind::Recv) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        (self.stream_buffers != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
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
        // Asked before any backend starts, so nothing in flight can be
        // orphaned by it; it cannot fail (an unknown type ends at zero).
        let zero_read = crate::sys::os::zero_read(held.borrow());
        let reg_id = match target {
            TargetDescriptor::Registered(id) => Some(ResourceId::new(id.index, id.generation)),
            TargetDescriptor::Borrowed(_) => None,
        };
        let mut mode = None;
        if try_native && let Some(bgid) = self.primary.pbuf_bgid() {
            let registered = reg_id.and_then(|id| self.files.get(id.index, id.generation));
            let stream_target = Target { descriptor: held.borrow(), registered };
            let cookie = CompletionCookie::for_slot(SyscallOpKind::RecvMultishot, slot, generation);
            match self
                .primary
                .start(cookie, &Request::RecvMultishot { target: stream_target, bgid })
            {
                Start::Accepted => mode = Some(StreamMode::NativeRecv),
                Start::Declined => {}
                Start::Rejected(error) => return Err(error),
            }
        }
        if mode.is_none() {
            mode = Some(self.start_fallback_recv_stream(slot, generation, &held, reg_id)?);
        }
        let Some(mode) = mode else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        let per_kind = (None, zero_read);
        self.insert_stream_slot(StreamKind::Recv, mode, held, reg_id, per_kind, (index, generation))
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
        key: (u32, u16),
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let Some(vacant) = self.slots.vacant() else {
            return Err(Error::new(ErrorKind::Busy));
        };
        debug_assert_eq!(vacant.key(), key);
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
        let backend = self.primary.backend();
        vacant.insert(Flight { backend, phase, hold: [None, None], on, graph: None });
        self.active_streams = self.active_streams.saturating_add(1);
        Ok(StreamTicket::new(key.0, key.1, kind))
    }

    fn start_fallback_recv_stream(
        &mut self,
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
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Recv, slot, generation);
        match self.primary.start(cookie, &Request::Recv { target: stream_target, buf: raw }) {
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
            if self.primary.backend().is_none() {
                return Ok(None);
            }
            self.primary.poll(&mut self.incoming, Wait::Yes)?;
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
                if let Some(ring) = self.primary.pbuf_ring()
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
            self.primary.cancel(cookie);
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
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Recv, slot, generation);
        let started = {
            let Some(flight) = self.slots.get(index, generation) else {
                pool.abort_staged(buf_id).ok();
                return;
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                pool.abort_staged(buf_id).ok();
                return;
            };
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            self.primary.start(cookie, &Request::Recv { target, buf: raw })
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
        if let Some(ring) = self.primary.pbuf_ring()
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
        let id = StreamId::new(index, generation, kind);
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
        let cookie = CompletionCookie::for_slot(SyscallOpKind::RecvMultishot, slot, generation);
        let started = match self.primary.pbuf_bgid() {
            Some(bgid) => {
                let Some(flight) = self.slots.get(index, generation) else {
                    return;
                };
                let FlightPhase::Stream(ref state) = flight.phase else {
                    return;
                };
                let registered =
                    state.registered.and_then(|id| self.files.get(id.index, id.generation));
                let target = Target { descriptor: state.target.borrow(), registered };
                self.primary.start(cookie, &Request::RecvMultishot { target, bgid })
            }
            None => Start::Declined,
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
            self.primary.start(cookie, &Request::Accept { target })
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
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Recv, slot, generation);
        let started = {
            let Some(flight) = self.slots.get(index, generation) else {
                pool.abort_staged(next_buf).ok();
                return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false };
            };
            let FlightPhase::Stream(ref state) = flight.phase else {
                pool.abort_staged(next_buf).ok();
                return StreamMode::FallbackRecv { staged_buf: None, needs_rearm: false };
            };
            let registered =
                state.registered.and_then(|id| self.files.get(id.index, id.generation));
            let target = Target { descriptor: state.target.borrow(), registered };
            self.primary.start(cookie, &Request::Recv { target, buf: raw })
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
            self.primary.start(cookie, &Request::Accept { target })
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
            let cookie = CompletionCookie::for_slot(SyscallOpKind::Recv, slot, generation);
            self.primary.start(cookie, &Request::Recv { target, buf: raw })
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
        // anything; its `ENOMEM` is the locked-memory limit (decision 37,
        // `tests/limits.rs`).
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
        #[cfg(target_vendor = "apple")]
        let direct_open = flight.phase.direct_open();
        let change = flight.phase.change();
        // SAFETY: this is the operation's terminal event, so its backend
        // holds no pointer into the operation's memory any more, and a
        // successful `Socket`, `Accept` or `OpenAt` reports a descriptor it created
        // for this operation alone (the driver contract), adopted only here.
        let mut done = unsafe { flight.phase.complete(outcome, created) };
        Self::apply_accept_setup(accept_setup, &mut done, &mut outcome);
        #[cfg(target_vendor = "apple")]
        if direct_open && let Done::OpenAt { file: Some(ref fd), .. } = done {
            self.record_apple_direct(fd);
        }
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
            self.resolve_fused_partner(partner, outcome);
            map_fused_outcome(outcome, FusedRole::Consumer)
        } else {
            outcome
        };
        Some(Completion { cookie, outcome: reported_outcome, done })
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

    fn resolve_fused_partner(&mut self, partner: CompletionCookie, outcome: TerminalOutcome) {
        let producer_outcome = map_fused_outcome(outcome, FusedRole::Producer);
        self.slots.update(partner.slot().value(), partner.generation(), |flight| Flight {
            phase: FlightPhase::Resolved(producer_outcome, Done::Handoff),
            ..flight
        });
        self.ready.push_back(Event::new(partner, Ok(0)));
    }

    fn resolve_vectored_members(
        &mut self,
        carrier: VectoredCarrier,
        outcome: TerminalOutcome,
        done: Done<S>,
    ) -> (TerminalOutcome, Done<S>) {
        let (mode, bufs) = match done {
            Done::Readv(bufs) => (VectoredMode::CachedRead, bufs),
            Done::Writev(bufs) => (VectoredMode::CachedWrite, bufs),
            Done::ReadvDirect(bufs) => (VectoredMode::DirectRead, bufs),
            Done::WritevDirect(bufs) => (VectoredMode::DirectWrite, bufs),
            other @ (Done::Read(_)
            | Done::Write(_)
            | Done::ReadDirect(_)
            | Done::WriteDirect(_)
            | Done::Recv(_)
            | Done::Send(_)
            | Done::SendZeroCopy(_)
            | Done::Socket(_)
            | Done::Accept(_)
            | Done::Connect
            | Done::Bind
            | Done::Listen
            | Done::Shutdown
            | Done::OpenAt { .. }
            | Done::Close(_)
            | Done::Statx { .. }
            | Done::MkdirAt(_)
            | Done::UnlinkAt(_)
            | Done::RenameAt { .. }
            | Done::FsSync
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
            primary: &mut self.primary,
            pool: self.pool.as_mut(),
            cpu: self.cpu.as_mut(),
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
        let running: Vec<CompletionCookie> = self
            .slots
            .iter()
            .filter_map(|(index, generation, flight)| {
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
            })
            .collect();
        for cookie in running {
            self.request_cancel(cookie);
        }
        let deadline = self
            .quirks
            .contains(Quirks::LEAK_UNRELEASED_ZERO_COPY)
            .then(|| Instant::now().checked_add(self.release_grace))
            .flatten();
        loop {
            while self.reap().is_some() {}
            while let Some(output) = self.next_stream_output() {
                self.discard_stream_output(output);
            }
            if self.slots.is_empty() {
                return Ok(());
            }
            // Only operations no cancel can end are left: wait for them no
            // longer than the user allowed.
            let held = usize_from(self.primary.unreleased()) == self.slots.len();
            match deadline.filter(|_| held) {
                Some(deadline) => self.wait_held(deadline)?,
                // A completion drained is dropped; `None` means the table is
                // empty, which the next round reports.
                None if self.slots.len() > usize_from(self.active_streams) => drop(self.wait()?),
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
        self.primary.poll_for(&mut self.incoming, left)?;
        self.sort_incoming();
        Ok(())
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) fn stream_pool_available(&self) -> Option<u16> {
        self.stream_pool.as_ref().map(StreamBufPool::available_count)
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn decline_on_uring(&mut self, kind: SyscallOpKind) {
        if let Primary::Uring(driver) = &mut self.primary {
            driver.declined = Some(kind);
        }
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn forget_fixed_files_on_uring(&mut self) {
        if let Primary::Uring(driver) = &mut self.primary {
            driver.forget_fixed_files();
        }
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const fn handoff_buffers_available(&self) -> usize {
        self.handoff_pool.available()
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const fn handoff_buffers_total(&self) -> usize {
        self.handoff_pool.total()
    }

    #[cfg(all(test, target_os = "linux", not(miri)))]
    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn linked_chains(&self) -> Option<u64> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.linked_chains) } else { None }
    }
}

/// Slabs, for an engine whose buffers can hold slab slices.
impl<S: KernelSource> Engine<'_, S> {
    /// Pins `slab` in the kernel where the primary supports it (io_uring's
    /// buffer table). Reads and writes whose buffer lies in a pinned slab
    /// then skip per-operation page pinning (`READ_FIXED`/`WRITE_FIXED`,
    /// `READV_FIXED`/`WRITEV_FIXED`).
    /// Unpinned, the slab still works as ordinary memory on every backend.
    ///
    /// The slab is borrowed for as long as the engine's slices are, so it
    /// outlives the registration, which lasts as long as the engine.
    /// Registering it again changes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] if the buffer table is full
    /// ([`Config::registered_buffers`]) or a [`Advice::DontNeed`] on part
    /// of the slab is still in flight (pinning first would keep the pages
    /// the advice is about to replace; retry once it completes),
    /// [`ErrorKind::InvalidInput`] if the slab is larger than one buffer
    /// may be (1 GiB), [`ErrorKind::LimitReached`] when the pinned pages
    /// would exceed the locked-memory limit (`RLIMIT_MEMLOCK`; nothing is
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
        let pinned = self.primary.pin(base, len);
        // Pinning charges the pages to the locked-memory limit
        // (`RLIMIT_MEMLOCK`); `ENOMEM` is that limit, and nothing was
        // registered (decision 37, `tests/limits.rs`).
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
        if !matches!(self.primary, Primary::Uring(_)) {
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
impl<'env, 'r, A: crate::state::Access> Engine<'env, VmSlice<'r, A>> {
    /// Registers `reservation`, so that [`SyscallOp::VmCommit`],
    /// [`SyscallOp::VmDecommit`], [`SyscallOp::MemMap`] and
    /// [`SyscallOp::MemUnmap`] can change its granules through the
    /// returned id.
    ///
    /// The reservation is borrowed for as long as the engine's slices are,
    /// so it outlives the registration, which lasts as long as the engine.
    /// Registering it again takes another entry.
    ///
    /// A reservation of another access does not register, so an engine
    /// whose slices user code reads never holds one that may map a file:
    ///
    /// ```compile_fail,E0308
    /// use charon::engine::Engine;
    /// use charon::state::KernelOnly;
    /// use charon::vm::{Reservation, VmSlice};
    ///
    /// fn run<'r>(engine: &mut Engine<'_, VmSlice<'r>>, files: &'r Reservation<KernelOnly>) {
    ///     engine.register_reservation(files).ok();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Busy`] if the table is full
    /// ([`Config::registered_reservations`]).
    pub fn register_reservation(
        &mut self,
        reservation: &'r Reservation<A>,
    ) -> Result<VmId<'env>, Error> {
        let vacant = self.reservations.vacant().ok_or(Error::new(ErrorKind::Busy))?;
        // SAFETY: the engine holds `VmSlice<'r>`s, so `'r` outlives it and
        // its table, which never hands the registration out.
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

impl<S: KernelSource> Drop for Engine<'_, S> {
    fn drop(&mut self) {
        if self.drain().is_err() {
            // A backend may still write into these buffers; never free
            // them.
            self.slots.leak();
            self.graphs.leak();
        }
        // Before any field drops: `CpuPool`'s `Drop` waits for every copy
        // rayon still runs, whose buffers (handoff ones included) must
        // outlive it even when the drain failed and leaked them.
        self.cpu = None;
        // Duplicates the caller kept see the mode registration found.
        // Nothing can report a failure here; the descriptor closes anyway.
        for (_, _, registered) in self.files.iter() {
            registered.mode.undo(&registered.descriptor, self.pcb).ok();
        }
    }
}

/// The engine's drivers, borrowed for one offer.
struct Lanes<'a, 'env> {
    inline: Option<&'a mut Inline>,
    primary: &'a mut Primary<'env>,
    pool: Option<&'a mut Pool<'env>>,
    cpu: Option<&'a mut CpuPool>,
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
        match Lane::of(backend) {
            Lane::Inline => self
                .inline
                .as_deref_mut()
                .map_or(Start::Declined, |inline| inline.start(cookie, request)),
            Lane::Primary => match entry {
                Entry::Now => self.primary.start(cookie, request),
                Entry::Staged => self.primary.stage(cookie, request),
            },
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
        let mut error = Error::new(ErrorKind::Unsupported);
        for backend in candidates(request.kind(), active) {
            match self.offer(backend, cookie, request, entry) {
                Start::Accepted => return Ok(backend),
                Start::Declined => {}
                Start::Rejected(rejected) => {
                    error = rejected;
                    break;
                }
            }
        }
        Err(error)
    }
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
    Pool,
    Cpu,
}

impl Lane {
    const fn of(backend: Backend) -> Self {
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
            #[cfg(windows)]
            use std::os::windows::io::AsHandle as _;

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
    })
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
        *dst = RawBuf::new(address, seg_bytes);
    }
    Ok(RawBufs::new(array, len, total))
}

/// What the backends are told about an operation that is still
/// unsubmitted. The buffer's address is stable across moves (the
/// `KernelSource` contract), so it stays valid once the operation is
/// parked.
/// [`describe`] for every operation of a chain.
fn describe_all<'a, S: KernelSource, const N: usize>(
    ops: &[SyscallOp<'_, 'a, S>; N],
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
) -> Result<[Request<'a>; N], Error> {
    // Placeholder entries, each overwritten below.
    let mut requests = [Request::Timeout { duration: Duration::ZERO }; N];
    for (request, op) in requests.iter_mut().zip(ops) {
        *request = describe(op, files, reservations, primary, pcb)?;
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

/// The registration a request's target belongs to, if any.
fn registration(request: &Request<'_>) -> Option<Arc<OwnedDescriptor>> {
    match *request {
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
        | Request::SendZeroCopy { target, .. }
        | Request::Accept { target }
        | Request::AcceptMultishot { target }
        | Request::RecvMultishot { target, .. }
        | Request::Connect { target, .. }
        | Request::Bind { target, .. }
        | Request::Listen { target, .. }
        | Request::Shutdown { target, .. }
        | Request::FsSync { target, .. }
        | Request::Fallocate { target, .. }
        // io_uring holds its own reference to the input.
        | Request::Splice { to: target, .. }
        | Request::Tee { to: target, .. }
        // The pool holds its own references to both files.
        | Request::CopyFileRange { to: target, .. } => {
            target.registered.map(|registered| Arc::clone(&registered.descriptor))
        }
        // io_uring and the pool hold their own references to directories.
        Request::Socket { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. }
        | Request::MemAdvise { .. }
        | Request::MemCopy { .. }
        | Request::Vm { .. } | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        // The engine owns the signalfd, in the operation's slot.
        | Request::SignalWait { .. }
        | Request::ResolveDns { .. } => None,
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

#[expect(clippy::too_many_lines, reason = "one arm per operation, exhaustive")]
fn describe<'a, S: KernelSource>(
    op: &SyscallOp<'_, 'a, S>,
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
) -> Result<Request<'a>, Error> {
    Ok(match *op {
        SyscallOp::Read { target, ref buf, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
            Request::Read { target, buf: raw(buf, Flow::In)?, offset }
        }
        SyscallOp::Write { target, ref buf, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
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
            Request::Readv { target, bufs: raw_bufs(bufs, Flow::In)?, offset }
        }
        SyscallOp::Writev { target, ref bufs, offset } => {
            let target = resolve(files, target)?;
            reject_direct(target)?;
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
        SyscallOp::SendZeroCopy { target, ref buf } => {
            Request::SendZeroCopy { target: resolve(files, target)?, buf: raw(buf, Flow::Out)? }
        }
        SyscallOp::Socket { domain, kind, setup } => Request::Socket { domain, kind, setup },
        SyscallOp::Accept { target, .. } => Request::Accept { target: resolve(files, target)? },
        SyscallOp::Connect { target, address } => {
            Request::Connect { target: resolve(files, target)?, address }
        }
        SyscallOp::Bind { target, address } => {
            Request::Bind { target: resolve(files, target)?, address }
        }
        SyscallOp::Listen { target, backlog } => {
            Request::Listen { target: resolve(files, target)?, backlog }
        }
        SyscallOp::Shutdown { target, how } => {
            Request::Shutdown { target: resolve(files, target)?, how }
        }
        SyscallOp::OpenAt { dir, ref path, access, disposition, setup } => {
            open_at(resolve_dir(files, dir)?, path, access, disposition, setup)?
        }
        SyscallOp::Close { ref descriptor } => {
            Request::Close { descriptor: crate::sys::os::raw(descriptor) }
        }
        SyscallOp::Statx { dir, ref path, symlinks, ref buf } => Request::Statx {
            dir: resolve_dir(files, dir)?,
            path: RawPath::new(path),
            symlinks,
            out: buf.raw(),
        },
        SyscallOp::MkdirAt { dir, ref path } => {
            Request::MkdirAt { dir: resolve_dir(files, dir)?, path: RawPath::new(path) }
        }
        SyscallOp::UnlinkAt { dir, ref path, kind } => {
            Request::UnlinkAt { dir: resolve_dir(files, dir)?, path: RawPath::new(path), kind }
        }
        SyscallOp::RenameAt { from_dir, ref from, to_dir, ref to } => Request::RenameAt {
            from_dir: resolve_dir(files, from_dir)?,
            from: RawPath::new(from),
            to_dir: resolve_dir(files, to_dir)?,
            to: RawPath::new(to),
        },
        SyscallOp::FsSync { target, data_only } => {
            Request::FsSync { target: resolve(files, target)?, data_only }
        }
        SyscallOp::Fallocate { target, offset, len, mode } => {
            // Both backends pass `loff_t`s: a range past `i64::MAX` would
            // turn negative.
            let end = offset.checked_add(len.get()).filter(|&end| i64::try_from(end).is_ok());
            end.ok_or(Error::new(ErrorKind::InvalidInput))?;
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
        SyscallOp::MemAdvise { ref buf, advice } => {
            Request::MemAdvise { buf: advised(buf, advice, primary)?, advice }
        }
        SyscallOp::VmCommit { .. }
        | SyscallOp::VmDecommit { .. }
        | SyscallOp::MemMap { .. }
        | SyscallOp::MemUnmap { .. } => vm_request(op, files, reservations)?,
        SyscallOp::Timeout { duration } => Request::Timeout { duration },
        SyscallOp::LinkTimeout { duration } => Request::LinkTimeout { duration },
        SyscallOp::SignalWait { ref buf } => signal_wait(buf, pcb)?,
        SyscallOp::ResolveDns { ref host, port, family, ref buf } => {
            Request::ResolveDns { host: RawPath::new(host), port, family, out: buf.raw() }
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
/// plan through an engine-owned buffer (decision 39).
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
    let capped = |buf, flow| raw(buf, flow).map(|raw| RawBuf { len: raw.len.min(len), ..raw });
    match (from, to) {
        (Endpoint::Buffer(from), Endpoint::Buffer(to)) => {
            Ok(TransferRoute::Direct(Request::MemCopy { copy: MemCopy::new(from, to, len)? }))
        }
        (Endpoint::Buffer(buf), Endpoint::Seekable { file, offset }) => {
            let target = resolve(files, (*file).into())?;
            reject_direct(target)?;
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
            let splice_ok = has_splice
                && matches!(
                    (medium(from_t), medium(to_t)),
                    (Medium::Pipe, Medium::Pipe | Medium::Socket) | (Medium::Socket, Medium::Pipe)
                );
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
        GraphOp::StreamItem { .. }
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
        GraphOp::RecvSequential { stream, .. } | GraphOp::SendSequential { stream, .. } => {
            let Ok(target) = resolve(files, stream.id().into()) else {
                return (false, false);
            };
            match medium(target) {
                Medium::Pipe => (true, true),
                Medium::Socket => (false, true),
                Medium::Other => (false, false),
            }
        }
        GraphOp::StreamItem { .. } | GraphOp::Syscall(_) => (false, false),
    }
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
        let Some(PlannedOp::Direct(op)) = slot else {
            continue;
        };
        record_buffer_holder(files, op, node, has_copy, has_splice, &mut holders, &mut needs_buf);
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
            });
        } else if need
            && let (Some(slot), Some(memory)) = (buffers.get_mut(node), handoff_pool.take())
        {
            *slot = Some(GraphBuf { memory: GraphMemory::Heap(memory), len: 0, holders: mask });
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
        GraphOp::WriteSeekable { .. } | GraphOp::SendSequential { .. } | GraphOp::Syscall(_) => {}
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
        GraphOp::StreamItem { .. }
        | GraphOp::Syscall(_)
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
        GraphOp::StreamItem { .. }
        | GraphOp::Syscall(_)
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
                build_fused_op(p_node.op, prod_op.as_ref(), cons_op.as_ref(), placeholder)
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

fn extract_vectored_member<'e, S: KernelSource>(
    mode: VectoredMode,
    sys_op: SyscallOp<'e, 'static, S>,
) -> Option<VectoredMember<'e, S>> {
    match (mode, sys_op) {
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
            | SyscallOp::SendZeroCopy { .. }
            | SyscallOp::Socket { .. }
            | SyscallOp::Accept { .. }
            | SyscallOp::Connect { .. }
            | SyscallOp::Bind { .. }
            | SyscallOp::Listen { .. }
            | SyscallOp::Shutdown { .. }
            | SyscallOp::OpenAt { .. }
            | SyscallOp::Close { .. }
            | SyscallOp::Statx { .. }
            | SyscallOp::MkdirAt { .. }
            | SyscallOp::UnlinkAt { .. }
            | SyscallOp::RenameAt { .. }
            | SyscallOp::FsSync { .. }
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

fn remap_handoff_source<S: KernelSource>(planned: &PlannedGraph, op: &mut GraphOp<'_, S>) {
    let (GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. }) = op
    else {
        return;
    };
    if let Some(OutcomeTarget::Direct(prod_p)) = planned.outcome_target(usize::from(*source)) {
        *source = prod_p;
    }
}

const fn build_fused_op<'env, S: KernelSource>(
    node_op: NodeOp,
    prod_op: Option<&GraphOp<'env, S>>,
    cons_op: Option<&GraphOp<'env, S>>,
    partner: CompletionCookie,
) -> Option<PlannedOp<'env, S>> {
    let (Some(prod), Some(cons)) = (prod_op, cons_op) else {
        return None;
    };
    if matches!(node_op, NodeOp::CopyFileRange)
        && let (
            GraphOp::ReadSeekable { file: from, offset: from_offset, len },
            GraphOp::WriteSeekable { file: to, offset: to_offset, .. },
        ) = (prod, cons)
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
            (handoff_in_end(prod), handoff_out_end(cons))
    {
        return Some(PlannedOp::FusedSplice { from, from_offset, to, to_offset, len, partner });
    }
    None
}

const fn set_fused_partner<S: KernelSource>(
    op: &mut PlannedOp<'_, S>,
    new_partner: CompletionCookie,
) {
    if let PlannedOp::FusedCopyFileRange { partner, .. } | PlannedOp::FusedSplice { partner, .. } =
        op
    {
        *partner = new_partner;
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
    graphs: &Slots<GraphRecord>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    slots: &Slots<Flight<'_, S>>,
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
    if matches!(planned_granule_change(op, files), Ok(Some(_)) | Err(_))
        || matches!(planned_bounce_plan(files, op, has_copy, has_splice), Ok(Some(_)) | Err(_))
    {
        return None;
    }
    let override_len = match op {
        PlannedOp::Direct(
            GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. },
        ) => pending_reads.get(usize::from(*source)).copied().flatten(),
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
        && !matches!(request, Request::Send { .. } | Request::SendZeroCopy { .. });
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

#[expect(clippy::too_many_arguments, reason = "disjoint engine borrows keep lanes free")]
fn start_node_request<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    reservations: &Slots<Registration>,
    graphs: &Slots<GraphRecord>,
    primary: &Primary<'_>,
    pcb: &ProcessControlBlock,
    has_copy: bool,
    has_splice: bool,
    op: &PlannedOp<'_, S>,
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
            let request = describe(other, files, reservations, primary, pcb)?;
            let expect = Expect::of(&request);
            Ok((request, expect))
        }
        PlannedOp::Direct(GraphOp::StreamItem { .. }) => Err(Error::new(ErrorKind::Unsupported)),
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
            let request = graph_write_request(
                files,
                graphs,
                member,
                stream.id(),
                None,
                false,
                *source,
                override_len,
            )?;
            let expect = Expect::of(&request);
            Ok((request, expect))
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
    let buf = graphs
        .get(member.graph.0, member.graph.1)
        .and_then(|record| record.buffers.get(usize::from(source)))
        .and_then(Option::as_ref)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let raw = match &buf.memory {
        GraphMemory::Heap(heap) => RawBuf::new(heap.as_ptr(), heap.capacity())
            .subrange(0, override_len.unwrap_or(buf.len))
            .ok_or(Error::new(ErrorKind::InvalidInput))?,
        GraphMemory::Stream { lease: Some(lease), .. } => lease.raw,
        GraphMemory::Stream { lease: None, .. } => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    end_request(files, id, offset, seekable, raw, Flow::Out)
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
        PlannedOp::Direct(GraphOp::ReadSeekable { .. }) => Held::HandoffRead,
        PlannedOp::Direct(GraphOp::StreamItem { .. } | GraphOp::RecvSequential { .. }) => {
            Held::HandoffRecv
        }
        PlannedOp::Direct(GraphOp::WriteSeekable { .. }) => Held::HandoffWrite,
        PlannedOp::Direct(GraphOp::SendSequential { .. }) => Held::HandoffSend,
        PlannedOp::FusedCopyFileRange { partner, .. } => Held::FusedCopyFileRange { partner },
        PlannedOp::FusedSplice { partner, .. } => Held::FusedSplice { partner },
    }
}

fn handoff_producer_len<S: KernelSource>(
    graph: &OpGraph<'_, S>,
    source: u16,
    stream_buffer_size: usize,
) -> u32 {
    match graph.ops().get(usize::from(source)) {
        Some(GraphOp::ReadSeekable { len, .. } | GraphOp::RecvSequential { len, .. }) => *len,
        Some(GraphOp::StreamItem { .. }) => u32::try_from(stream_buffer_size).unwrap_or(u32::MAX),
        Some(
            GraphOp::Syscall(_) | GraphOp::WriteSeekable { .. } | GraphOp::SendSequential { .. },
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
    i64::try_from(offset).map(|_| offset).map_err(|_| Error::new(ErrorKind::InvalidInput))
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
    // `off_t`, as for `Fallocate`.
    let end = u64::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .filter(|&end| i64::try_from(end).is_ok())
        .ok_or_else(invalid)?;
    let fd = target.descriptor;
    let view = match (granules.backs(), assurance) {
        (Backs::AnyFile, Assurance::Checked | Assurance::Vouched) => View::Kernel,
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

fn direct_vectored_request<'a, S: KernelSource>(
    files: &'a Slots<RegisteredFile>,
    target: TargetDescriptor<'_, 'a>,
    bufs: &[IoBuf<S, Unsubmitted>],
    offset: u64,
    flow: Flow,
) -> Result<Request<'a>, Error> {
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

/// The range `madvise` gets for `buf`: its whole capacity, which must
/// start on a page and span whole pages of the size mapping it (the kernel
/// rounds a base-page range up, which would reach memory the buffer does
/// not own, and a huge-page range down, which would advise less) and fit the 32-bit
/// length io_uring takes. `DontNeed` on a pinned slab is refused: the
/// kernel would map fresh pages for the buffer while fixed transfers go on
/// using the pinned ones.
#[cfg(target_os = "linux")]
fn advised<S: KernelSource>(
    buf: &IoBuf<S, Unsubmitted>,
    advice: Advice,
    primary: &Primary<'_>,
) -> Result<RawBuf, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let (address, capacity, _) = buf.raw_parts();
    let page = match buf.page_size() {
        crate::slab::PageSize::Base => rustix::param::page_size(),
        huge @ crate::slab::PageSize::Huge => huge.bytes(),
    };
    let aligned = address.as_ptr().addr().is_multiple_of(page) && capacity.is_multiple_of(page);
    let len = u32::try_from(capacity).map_err(|_| invalid())?;
    (aligned && len != 0).ok_or(invalid())?;
    // A read-only view cannot be made writable: the kernel would refuse
    // the advice, so the request is refused before any backend sees it.
    if matches!((advice, buf.protection()), (Advice::PopulateWrite, Protection::ReadOnly)) {
        return Err(invalid());
    }
    let raw = RawBuf::new(address, capacity);
    if matches!(advice, Advice::DontNeed) && primary.pins(raw) {
        return Err(invalid());
    }
    Ok(raw)
}

/// Only Linux backends advise memory.
#[cfg(not(target_os = "linux"))]
const fn advised<S: KernelSource>(
    _buf: &IoBuf<S, Unsubmitted>,
    _advice: Advice,
    _primary: &Primary<'_>,
) -> Result<RawBuf, Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

#[cfg(all(test, target_os = "linux", not(miri)))]
impl<'env, S: KernelSource> Engine<'env, S> {
    /// The backend running an operation, while it is in flight.
    fn backend_of(&self, cookie: CompletionCookie) -> Option<Backend> {
        self.slots.get(cookie.slot().value(), cookie.generation()).and_then(|flight| flight.backend)
    }

    /// Fixed reads and writes io_uring has issued, if it is the primary.
    const fn fixed_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary {
            Some(driver.fixed_transfers.get())
        } else {
            None
        }
    }

    /// Fixed vectored reads and writes (`READV_FIXED`/`WRITEV_FIXED`)
    /// io_uring has issued, if it is the primary.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    const fn fixed_vectored_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary {
            Some(driver.fixed_vectored_transfers.get())
        } else {
            None
        }
    }

    /// Zero-copy send results io_uring held back for their release
    /// notification, if it is the primary.
    const fn held_back(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.held_back) } else { None }
    }

    /// Signal waits io_uring submitted again after `EAGAIN`, if it is the
    /// primary.
    const fn retried(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.retried) } else { None }
    }

    /// How the primary holds a registered file.
    fn attachment_of(&self, id: impl Into<ResourceId<'env>>) -> Option<crate::sys::Attachment> {
        let id = id.into();
        self.files.get(id.index, id.generation).map(|registered| registered.attachment)
    }
}

/// The classification needs no kernel, so it also runs under Miri.
#[cfg(test)]
mod outcome_tests {
    use core::num::NonZeroU32;

    use arbitrary_int::u24;

    use super::*;

    const CANCELED: Error = Error::new(ErrorKind::Canceled);
    const OTHER: Error = Error::new(ErrorKind::Other);
    const SEVEN: NonZeroU32 = NonZeroU32::MIN.saturating_add(6);

    fn event(result: Result<u32, Error>, moved: Moved) -> Event {
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Read, u24::new(1), 0);
        Event { cookie, result, moved, more: false, buf_id: None }
    }

    #[test]
    fn success_ignores_moved() {
        let got =
            outcome(event(Ok(5), Moved::Unknown), FailureEffect::Uncertain, CancelEffect::NoEffect);
        assert_eq!(got, TerminalOutcome::Completed(5));
        assert_eq!(got.transferred(), 5);
    }

    #[test]
    fn cancel_effects() {
        let cases = [
            (Moved::Nothing, CancelEffect::NoEffect),
            (Moved::Bytes(SEVEN), CancelEffect::Partial(SEVEN)),
            (Moved::Unknown, CancelEffect::Uncertain),
        ];
        for (moved, effect) in cases {
            // The kind's quiet-failure rule never applies to a cancel, and
            // a reported `Moved` overrides the kind's quiet-cancel rule.
            let got = outcome(
                event(Err(CANCELED), moved),
                FailureEffect::Uncertain,
                CancelEffect::NoEffect,
            );
            assert_eq!(got, TerminalOutcome::Canceled(effect));
            assert_eq!(got.to_result(), Err(CANCELED));
        }
    }

    #[test]
    fn failure_effects() {
        let failed =
            |moved, quiet| outcome(event(Err(OTHER), moved), quiet, CancelEffect::NoEffect);
        for quiet in [FailureEffect::NoEffect, FailureEffect::Uncertain] {
            let got = failed(Moved::Nothing, quiet);
            assert_eq!(got, TerminalOutcome::Failed { error: OTHER, effect: quiet });
            assert_eq!(got.transferred(), 0);
        }
        let partial = failed(Moved::Bytes(SEVEN), FailureEffect::Uncertain);
        let expected =
            TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::Partial(SEVEN) };
        assert_eq!(partial, expected);
        assert_eq!(partial.transferred(), 7);
        // A fault may come after the kernel consumed the input.
        let fault = Error::new(ErrorKind::BadAddress);
        let got = outcome(
            event(Err(fault), Moved::Nothing),
            FailureEffect::NoEffect,
            CancelEffect::NoEffect,
        );
        assert_eq!(got, TerminalOutcome::Failed { error: fault, effect: FailureEffect::Uncertain });
        // A limit refuses before anything happens, whatever the kind.
        let limit = Error::new(ErrorKind::LimitReached);
        let got = outcome(
            event(Err(limit), Moved::Nothing),
            FailureEffect::Uncertain,
            CancelEffect::NoEffect,
        );
        assert_eq!(got, TerminalOutcome::Failed { error: limit, effect: FailureEffect::NoEffect });
        let unknown = failed(Moved::Unknown, FailureEffect::NoEffect);
        assert_eq!(
            unknown,
            TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::Uncertain }
        );
    }

    #[test]
    fn only_connect_cancels_uncertainly() {
        use crate::buf::Heap;
        assert_eq!(Held::<Heap, Running>::Connect.quiet_cancel(), CancelEffect::Uncertain);
        assert_eq!(
            Held::<Heap, Running>::Accept { setup: None }.quiet_cancel(),
            CancelEffect::NoEffect
        );
        let got = outcome(
            event(Err(CANCELED), Moved::Nothing),
            FailureEffect::NoEffect,
            Held::<Heap, Running>::Connect.quiet_cancel(),
        );
        assert_eq!(got, TerminalOutcome::Canceled(CancelEffect::Uncertain));
    }

    /// `madvise` may fail part-way, after `DontNeed` emptied some pages;
    /// every other advice leaves the bytes, and a cancelled advice never
    /// ran.
    #[test]
    fn only_dont_need_fails_uncertainly() {
        use crate::buf::{Heap, IoBuf};
        use crate::op::{Advice, SyscallOp};
        for advice in [
            Advice::WillNeed,
            Advice::DontNeed,
            Advice::Cold,
            Advice::PageOut,
            Advice::PopulateRead,
            Advice::PopulateWrite,
            Advice::HugePage,
            Advice::NoHugePage,
        ] {
            let buf = IoBuf::new(Heap::new(8));
            let held = Held::<Heap, Running>::submit(SyscallOp::MemAdvise { buf, advice });
            let expected = if advice == Advice::DontNeed {
                FailureEffect::Uncertain
            } else {
                FailureEffect::NoEffect
            };
            assert_eq!(held.quiet_failure(), expected, "{advice:?}");
            assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect, "{advice:?}");
        }
    }

    /// Both changes may fail after part of their work (a commit's undo
    /// can fail too); neither has started when a cancel stops it.
    /// A map that failed says whether it left its granules unknown
    /// (`Moved::Unknown`), so its quiet failure did nothing; an unmap
    /// fails only when it could not reserve them again. Neither has
    /// started when a cancel stops it.
    #[test]
    fn maps_fail_quietly_and_unmaps_uncertainly() {
        use crate::buf::Heap;
        use crate::vm::{VmId, VmRange};
        let region = VmId::new(0, 0);
        let range = VmRange { region, first: 0, count: NonZeroU32::MIN }.unbranded();
        let (map, unmap) = (Held::<Heap, Running>::MemMap(range), Held::MemUnmap(range));
        assert_eq!(map.quiet_failure(), FailureEffect::NoEffect);
        assert_eq!(unmap.quiet_failure(), FailureEffect::Uncertain);
        for held in [map, unmap] {
            assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect);
        }
    }

    /// A commit or decommit undoes what it did when it fails, and says
    /// when it could not (`Moved::Unknown`).
    #[test]
    fn reservation_changes_fail_quietly() {
        use crate::buf::Heap;
        use crate::vm::{VmId, VmRange};
        let region = VmId::new(0, 0);
        let range = VmRange { region, first: 0, count: NonZeroU32::MIN }.unbranded();
        for held in [Held::<Heap, Running>::VmCommit(range), Held::VmDecommit(range)] {
            assert_eq!(held.quiet_failure(), FailureEffect::NoEffect);
            assert_eq!(held.quiet_cancel(), CancelEffect::NoEffect);
        }
    }

    #[test]
    fn only_fsync_fails_uncertainly() {
        use crate::buf::Heap;
        assert_eq!(Held::<Heap, Running>::FsSync.quiet_failure(), FailureEffect::Uncertain);
        assert_eq!(Held::<Heap, Running>::Timeout.quiet_failure(), FailureEffect::NoEffect);
    }

    #[test]
    fn graph_nodes_end_as_ruling_0142_says() {
        let done = TerminalOutcome::Completed;
        let canceled = TerminalOutcome::Canceled(CancelEffect::NoEffect);
        let failed = TerminalOutcome::Failed { error: OTHER, effect: FailureEffect::NoEffect };
        assert_eq!(Expect::Success.ending(done(0)), Ending::Succeeded);
        assert_eq!(Expect::Bytes(4).ending(done(4)), Ending::Succeeded);
        assert_eq!(Expect::Bytes(4).ending(done(5)), Ending::Succeeded);
        // Short.
        assert_eq!(Expect::Bytes(4).ending(done(3)), Ending::Failed);
        // An expiring timeout.
        assert_eq!(Expect::Never.ending(done(0)), Ending::Failed);
        for expect in [Expect::Success, Expect::Bytes(0), Expect::Never] {
            assert_eq!(expect.ending(canceled), Ending::Failed);
            assert_eq!(expect.ending(failed), Ending::Failed);
        }
    }

    #[test]
    fn unstarted_nodes_have_no_effect() {
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Write, u24::new(1), 0);
        assert_eq!(
            unstarted_outcome(Event::canceled(cookie)),
            TerminalOutcome::Canceled(CancelEffect::NoEffect)
        );
        // Refused when it was to start, even by an error that otherwise
        // leaves the effect uncertain.
        let fault = Error::new(ErrorKind::BadAddress);
        assert_eq!(
            unstarted_outcome(Event::new(cookie, Err(fault))),
            TerminalOutcome::Failed { error: fault, effect: FailureEffect::NoEffect }
        );
        let mut buf = IoBuf::new(Heap::new(4));
        buf.fill_from(b"styx");
        let read = SyscallOp::Read {
            target: TargetDescriptor::Registered(ResourceId::new(0, 0)),
            buf,
            offset: None,
        };
        let Done::Read(buf) = unstarted(PlannedOp::Direct(GraphOp::Syscall(read))) else {
            panic!("a read");
        };
        assert!(buf.as_slice().is_empty(), "nothing read");
        let mut buf = IoBuf::new(Heap::new(4));
        buf.fill_from(b"obol");
        let write = SyscallOp::Write {
            target: TargetDescriptor::Registered(ResourceId::new(0, 0)),
            buf,
            offset: None,
        };
        let Done::Write(buf) = unstarted(PlannedOp::Direct(GraphOp::Syscall(write))) else {
            panic!("a write");
        };
        assert_eq!(buf.as_slice(), b"obol", "handed back as given");
        let handoff = PlannedOp::Direct(GraphOp::<Heap>::ReadSeekable {
            file: Registered::new(ResourceId::new(0, 0)),
            offset: 0,
            len: 4,
        });
        core::assert_matches!(unstarted(handoff), Done::Handoff);
        let fused_cfr = PlannedOp::<Heap>::FusedCopyFileRange {
            from: Registered::new(ResourceId::new(0, 0)),
            from_offset: 0,
            to: Registered::new(ResourceId::new(1, 0)),
            to_offset: 0,
            len: 4,
            partner: cookie,
        };
        core::assert_matches!(unstarted(fused_cfr), Done::Handoff);
        let fused_splice = PlannedOp::<Heap>::FusedSplice {
            from: ResourceId::new(0, 0),
            from_offset: None,
            to: ResourceId::new(1, 0),
            to_offset: Some(0),
            len: 4,
            partner: cookie,
        };
        core::assert_matches!(unstarted(fused_splice), Done::Handoff);
    }
}

#[cfg(all(test, target_os = "linux", not(miri)))]
#[expect(
    clippy::expect_used,
    clippy::excessive_nesting,
    clippy::result_large_err,
    reason = "test helpers fail by panicking, test bodies run in per-backend closures, and OpGraph::build closures propagate Rejected intact without allocating"
)]
mod tests {
    use core::time::Duration;
    use std::os::fd::{AsFd, OwnedFd};
    use std::time::Instant;

    use super::*;
    use crate::buf::{Heap, OpaqueSource};
    use crate::resource::Directory;
    use core::num::NonZeroU64;
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    use crate::op::{
        Allocation, Disposition, FileAccess, FileKind, Metadata, SocketDomain, SocketType,
        Symlinks, UnlinkKind,
    };
    use crate::options::{ReuseMode, SocketSetup};
    use crate::path::MetadataBuf;
    use crate::state::{KernelOnly, ReadOnly, Unsubmitted};
    use crate::sys::{Start, Wait};

    /// The process's state, shared by every test engine as the
    /// documentation asks (`ProcessControlBlock`); a `static`, since
    /// blocking signals needs `&'static`.
    static PCB: ProcessControlBlock = ProcessControlBlock::new();

    /// Held by each test that pins a `STALLED_LEN` zero-copy buffer.
    /// The pages count against `RLIMIT_MEMLOCK`, 8 MiB on GitHub's hosted
    /// runners: two such tests at once already meet it, and the send
    /// fails with `LimitReached` instead of stalling.
    static PINNING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Waits for the other tests that pin a stalled zero-copy buffer.
    fn pinning() -> std::sync::MutexGuard<'static, ()> {
        // A test that panicked while holding it released its pages all
        // the same.
        PINNING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    const URING: BackendMask = BackendMask::LINUX_IO_URING.union(BackendMask::BLOCKING_POOL);
    const EPOLL: BackendMask = BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL);
    const POOL: BackendMask = BackendMask::BLOCKING_POOL;
    const ALL: [BackendMask; 3] = [URING, EPOLL, POOL];
    const POLLERS: [BackendMask; 2] = [URING, EPOLL];

    fn config(backends: BackendMask) -> Config {
        Config::default().with_capacity(8).with_backends(backends)
    }

    /// Runs `test` with an engine on each of `backends`, checking that
    /// exactly those backends passed their probes.
    fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
        for &backends in backends {
            Engine::scope(&PCB, &config(backends), |engine| {
                assert_eq!(engine.active_backends(), backends);
                test(engine);
            })
            .expect("engine");
        }
    }

    fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
        let mut buf = IoBuf::new(Heap::new(bytes.len()));
        buf.fill_from(bytes);
        buf
    }

    fn only<S: KernelSource>(engine: &mut Engine<'_, S>) -> Completion<S> {
        engine.wait().expect("wait").expect("an operation is in flight")
    }

    fn memfd() -> OwnedFd {
        rustix::fs::memfd_create("charon-test", rustix::fs::MemfdFlags::CLOEXEC).expect("memfd")
    }

    fn read_op<'e, 'fd>(target: TargetDescriptor<'e, 'fd>, len: usize) -> SyscallOp<'e, 'fd, Heap> {
        SyscallOp::Read { target, buf: IoBuf::new(Heap::new(len)), offset: None }
    }

    /// Every Linux primary, with `Inline` beside it.
    const WITH_INLINE: [BackendMask; 3] = [
        URING.union(BackendMask::INLINE),
        EPOLL.union(BackendMask::INLINE),
        POOL.union(BackendMask::INLINE),
    ];

    fn device(path: &str) -> File {
        File::options().read(true).write(true).open(path).expect(path)
    }

    /// `path`, registered: only registered devices are classified inline.
    fn registered_device<'e, S: KernelSource>(
        engine: &mut Engine<'e, S>,
        path: &str,
    ) -> Resource<'e> {
        engine.register(device(path)).expect("register")
    }

    #[test]
    fn proven_devices_run_inline() {
        each(&WITH_INLINE, |engine| {
            let null = registered_device(engine, "/dev/null");
            let ticket = engine
                .submit(SyscallOp::Write {
                    target: null.into(),
                    buf: filled(b"lethe"),
                    offset: None,
                })
                .expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
            // Finished already; cancelling reports the real result.
            let _canceling = engine.cancel(ticket);
            let done = engine.reap().expect("finished during submit");
            assert_eq!(done.outcome, TerminalOutcome::Completed(5));

            let zero = registered_device(engine, "/dev/zero");
            let ticket = engine.submit(read_op(zero.into(), 16)).expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
            let done = engine.reap().expect("finished during submit");
            assert_eq!(done.outcome, TerminalOutcome::Completed(16));
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), [0; 16]);

            let timeout =
                engine.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect("submit");
            assert_eq!(engine.backend_of(timeout.cookie()), Some(Backend::Inline));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        });
    }

    #[test]
    fn inline_failures_are_completions() {
        each(&WITH_INLINE, |engine| {
            let full = registered_device(engine, "/dev/full");
            let ticket = engine
                .submit(SyscallOp::Write { target: full.into(), buf: filled(b"x"), offset: None })
                .expect("accepted: the failure is the operation's result");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
            let done = engine.reap().expect("finished during submit");
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("/dev/full accepted a write: {:?}", done.outcome)
            };
            assert_eq!(error.os_code(), rustix::io::Errno::NOSPC.raw_os_error());
            assert_eq!(effect, FailureEffect::NoEffect);
            core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"x");
        });
    }

    /// Negative controls: what is not proven bounded is offered onwards.
    #[test]
    fn unproven_work_is_not_inline() {
        each(&WITH_INLINE, |engine| {
            let not_inline = |engine: &Engine<'_, Heap>, ticket: &Ticket<'_, Running>| {
                assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
            };
            // A pipe can block.
            let (_reader, writer) = std::io::pipe().expect("pipe");
            if let Ok(ticket) = engine.submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(b"x"),
                offset: None,
            }) {
                not_inline(engine, &ticket);
            }
            // An unknown character device declines, even a harmless one.
            let urandom = File::open("/dev/urandom").expect("/dev/urandom");
            let urandom = engine.register(urandom).expect("register");
            if let Ok(ticket) = engine.submit(read_op(urandom.into(), 8)) {
                not_inline(engine, &ticket);
            }
            // A proven device, but borrowed: never probed, so not proven.
            let null = device("/dev/null");
            if let Ok(ticket) = engine.submit(SyscallOp::Write {
                target: null.as_fd().into(),
                buf: filled(b"x"),
                offset: None,
            }) {
                not_inline(engine, &ticket);
            }
            // A regular file is storage, not a proven device.
            let file = memfd();
            let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("pool or ring");
            not_inline(engine, &ticket);
            // Too large to copy on the engine's thread.
            let zero = registered_device(engine, "/dev/zero");
            let big = usize_from(crate::inline::MAX_BYTES) + 1;
            if let Ok(ticket) = engine.submit(read_op(zero.into(), big)) {
                not_inline(engine, &ticket);
            }
            // A timeout that has to wait.
            if let Ok(ticket) =
                engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
            {
                not_inline(engine, &ticket);
            }
            while engine.wait().expect("wait").is_some() {}
        });
    }

    #[test]
    fn inline_is_used_only_when_allowed() {
        each(&[URING], |engine| {
            let null = registered_device(engine, "/dev/null");
            let ticket = engine
                .submit(SyscallOp::Write { target: null.into(), buf: filled(b"x"), offset: None })
                .expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        });
    }

    #[test]
    fn pending_wakeup_comes_before_idle() {
        each(&ALL, |engine| {
            // Negative control: nothing in flight and nobody woke it.
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
            let remote = engine.remote();
            remote.wake();
            remote.wake(); // wakeups do not queue
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
        });
    }

    #[test]
    fn plain_wait_ignores_wakeups() {
        each(&ALL, |engine| {
            engine.remote().wake();
            assert!(engine.wait().expect("wait").is_none());
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle, "consumed");
        });
    }

    #[test]
    fn remote_interrupts_a_blocked_wait() {
        each(&POLLERS, |engine| {
            let ticket = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                .expect("submit");
            let remote = engine.remote();
            let started = Instant::now();
            thread::scope(|scope| {
                scope.spawn(move || {
                    thread::sleep(Duration::from_millis(20));
                    remote.wake();
                });
                core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
            });
            assert!(started.elapsed() < Duration::from_secs(60));
            assert_eq!(engine.in_flight(), 1, "the timeout is still running");
            let _canceling = engine.cancel(ticket);
            assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        });
    }

    #[test]
    fn remote_outlives_its_engine() {
        let remote =
            Engine::<Heap>::scope(&PCB, &config(URING), |engine| engine.remote()).expect("engine");
        remote.wake(); // reaches a notifier nobody waits on
    }

    /// Maps only where the kernel names mappings, by default
    /// (`maps_need_names_or_q7`).
    #[test]
    #[expect(clippy::too_many_lines, reason = "one expected kind list per primary")]
    fn supported_kinds_follow_the_active_backends() {
        use SyscallOpKind as K;
        // Everything each primary routes, so a stranded or newly routed
        // kind fails here.
        let expected: [(BackendMask, &[SyscallOpKind]); 3] = [
            (
                URING,
                &[
                    K::Read,
                    K::Write,
                    K::Readv,
                    K::Writev,
                    K::ReadDirect,
                    K::WriteDirect,
                    K::ReadvDirect,
                    K::WritevDirect,
                    K::FsSync,
                    K::Fallocate,
                    K::OpenAt,
                    K::Close,
                    K::Statx,
                    K::UnlinkAt,
                    K::RenameAt,
                    K::MkdirAt,
                    K::Socket,
                    K::Accept,
                    K::AcceptMultishot,
                    K::Connect,
                    K::Send,
                    K::Recv,
                    K::SendZeroCopy,
                    K::Shutdown,
                    K::Splice,
                    K::Tee,
                    K::CopyFileRange,
                    K::MemCopy,
                    K::Transfer,
                    K::MemAdvise,
                    K::VmCommit,
                    K::VmDecommit,
                    K::MemMap,
                    K::MemUnmap,
                    K::Timeout,
                    K::LinkTimeout,
                    K::SignalWait,
                    K::AsyncCancel,
                ],
            ),
            // fsync and fallocate are not readiness operations; the pool
            // provides them, the path operations and file-range copies.
            // Splice and tee wait on pipes, which the pool never does.
            (
                EPOLL,
                &[
                    K::Read,
                    K::Write,
                    K::Readv,
                    K::Writev,
                    K::ReadDirect,
                    K::WriteDirect,
                    K::ReadvDirect,
                    K::WritevDirect,
                    K::FsSync,
                    K::Fallocate,
                    K::OpenAt,
                    K::Close,
                    K::Statx,
                    K::UnlinkAt,
                    K::RenameAt,
                    K::MkdirAt,
                    K::Socket,
                    K::Accept,
                    K::AcceptMultishot,
                    K::Connect,
                    K::Send,
                    K::Recv,
                    K::Shutdown,
                    K::CopyFileRange,
                    K::MemCopy,
                    K::Transfer,
                    K::MemAdvise,
                    K::VmCommit,
                    K::VmDecommit,
                    K::MemMap,
                    K::MemUnmap,
                    K::Timeout,
                    K::SignalWait,
                    K::AsyncCancel,
                ],
            ),
            (
                POOL,
                &[
                    K::Read,
                    K::Write,
                    K::Readv,
                    K::Writev,
                    K::ReadDirect,
                    K::WriteDirect,
                    K::ReadvDirect,
                    K::WritevDirect,
                    K::FsSync,
                    K::Fallocate,
                    K::OpenAt,
                    K::Close,
                    K::Statx,
                    K::UnlinkAt,
                    K::RenameAt,
                    K::MkdirAt,
                    K::Socket,
                    K::Shutdown,
                    K::CopyFileRange,
                    K::MemCopy,
                    K::Transfer,
                    K::MemAdvise,
                    K::VmCommit,
                    K::VmDecommit,
                    K::MemMap,
                    K::MemUnmap,
                    K::AsyncCancel,
                ],
            ),
        ];
        for (backends, kinds) in expected {
            let names = |kind: &K| *kind != K::MemMap || crate::sys::os::names();
            each(&[backends], |engine| {
                let supported: heapless::Vec<_, { K::COUNT }> =
                    K::ALL.into_iter().filter(|&kind| engine.supports(kind)).collect();
                let kinds = kinds.iter().copied().filter(names);
                assert!(supported.iter().copied().eq(kinds), "{backends:?}: {supported:?}");
            });
        }
    }

    /// Submits a lookup and waits for it alone.
    #[expect(clippy::panic, reason = "test helper: another completion fails the test")]
    fn resolve<'e>(
        engine: &mut Engine<'e, Heap>,
        op: SyscallOp<'e, 'static, Heap>,
    ) -> (TerminalOutcome, KernelPath, AddrBuf) {
        let ticket = engine.submit(op).expect("submit");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        let Done::ResolveDns { host, buf } = done.done else { panic!("a lookup") };
        (done.outcome, host, buf)
    }

    /// A lookup of `host` for port 8080, into a fresh buffer.
    fn lookup<'e>(
        host: &core::ffi::CStr,
        family: Option<SocketDomain>,
    ) -> SyscallOp<'e, 'static, Heap> {
        let host = KernelPath::from(alloc::ffi::CString::from(host));
        SyscallOp::ResolveDns { host, port: 8080, family, buf: AddrBuf::new() }
    }

    /// The resolver may wait without bound (Q5): without the opt-in no
    /// backend takes a lookup, and it comes back intact.
    #[test]
    fn name_lookups_need_the_opt_in() {
        each(&ALL, |engine| {
            assert!(!engine.supports(SyscallOpKind::ResolveDns));
            let rejected = engine.submit(lookup(c"127.0.0.1", None)).expect_err("no route");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let SyscallOp::ResolveDns { host, .. } = rejected.op else { panic!("returned intact") };
            assert_eq!(host.as_c_str(), c"127.0.0.1");
            assert!(engine.reap().is_none(), "nothing in flight");
        });
    }

    /// With the opt-in the pool resolves: numeric addresses as they are,
    /// `localhost` from the hosts file, never the network. A failed lookup
    /// empties the buffer it reuses.
    #[test]
    fn name_lookups_fill_the_buffer() {
        use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        for backends in ALL {
            let config = config(backends).with_quirks(Quirks::DNS_MAY_BLOCK);
            Engine::scope(&PCB, &config, |engine| {
                assert!(engine.supports(SyscallOpKind::ResolveDns));
                let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
                let (outcome, host, buf) = resolve(engine, lookup(c"127.0.0.1", None));
                assert_eq!(outcome, TerminalOutcome::Completed(1), "{backends:?}");
                assert_eq!((host.as_c_str(), buf.addresses()), (c"127.0.0.1", [v4].as_slice()));
                assert!(!buf.truncated());

                let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8080));
                let (outcome, _, buf) = resolve(engine, lookup(c"::1", Some(SocketDomain::Ipv6)));
                assert_eq!(outcome, TerminalOutcome::Completed(1));
                assert_eq!(buf.addresses(), [v6]);

                // Reuse the filled buffer for a lookup that fails.
                let op = SyscallOp::ResolveDns {
                    host: KernelPath::from(alloc::ffi::CString::from(c"127.0.0.1")),
                    port: 8080,
                    family: Some(SocketDomain::Ipv6),
                    buf,
                };
                let (outcome, _, buf) = resolve(engine, op);
                let TerminalOutcome::Failed { error, .. } = outcome else { panic!("{outcome:?}") };
                assert_eq!(error.kind(), ErrorKind::NotFound, "no IPv6 address");
                assert_eq!((buf.addresses(), buf.found()), ([].as_slice(), 0), "emptied");

                let (outcome, _, buf) =
                    resolve(engine, lookup(c"localhost", Some(SocketDomain::Ipv4)));
                assert_eq!(
                    outcome,
                    TerminalOutcome::Completed(u32::try_from(buf.found()).expect("few"))
                );
                assert_ne!(buf.addresses(), []);
                assert!(buf.addresses().iter().all(|a| a.ip().is_loopback() && a.port() == 8080));
            })
            .expect("engine");
        }
    }

    #[test]
    fn file_write_sync_read() {
        each(&ALL, |engine| {
            let file = memfd();
            let target = TargetDescriptor::Borrowed(file.as_fd());

            let ticket = engine
                .submit(SyscallOp::Write { target, buf: filled(b"hello, styx"), offset: Some(0) })
                .expect("submit write");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(11));
            core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

            let _ticket =
                engine.submit(SyscallOp::FsSync { target, data_only: true }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::FsSync);

            let _ticket = engine
                .submit(SyscallOp::Read { target, buf: IoBuf::new(Heap::new(64)), offset: Some(7) })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), b"styx");

            assert_eq!(engine.in_flight(), 0);
            assert!(engine.wait().expect("wait").is_none());
        });
    }

    #[test]
    fn routing_falls_back_by_target() {
        each(&[EPOLL], |engine| {
            let file = memfd();
            let (reader, _writer) = std::io::pipe().expect("pipe");

            // epoll refuses regular files; the pool takes them.
            let disk = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
            assert_eq!(engine.backend_of(disk.cookie()), Some(Backend::BlockingPool));
            let pipe = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
            assert_eq!(engine.backend_of(pipe.cookie()), Some(Backend::LinuxEpoll));
        });
        each(&[URING], |engine| {
            let file = memfd();
            let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
        });
    }

    #[test]
    fn pool_refuses_descriptors_that_can_block_forever() {
        each(&[POOL], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let rejected = engine
                .submit(read_op(reader.as_fd().into(), 8))
                .expect_err("a pipe read could block a worker forever");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let SyscallOp::Read { buf, .. } = rejected.op else {
                panic!("not the read that was submitted")
            };
            assert_eq!(buf.capacity(), 8);

            let rejected = engine
                .submit(SyscallOp::Timeout { duration: Duration::ZERO })
                .expect_err("the pool has no timers");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        });
    }

    #[test]
    fn pipe_round_trip() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(b"obol"),
                    offset: None,
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let _ticket = engine.submit(read_op(reader.as_fd().into(), 16)).expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
        });
    }

    /// A readiness backend must never block the engine thread: a write
    /// larger than the pipe completes short instead of waiting for a
    /// reader.
    #[test]
    fn large_pipe_write_completes_short() {
        each(&POLLERS, |engine| {
            let (_reader, writer) = std::io::pipe().expect("pipe");
            let started = Instant::now();
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(&vec![7; 1 << 20]),
                    offset: None,
                })
                .expect("submit");
            let written = only(engine).outcome.to_result().expect("write");
            assert!(written > 0 && written < 1 << 20, "{written}");
            assert!(started.elapsed() < Duration::from_secs(5));
        });
    }

    #[test]
    fn timeout_completes_without_a_descriptor() {
        each(&POLLERS, |engine| {
            let started = Instant::now();
            let ticket = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_millis(30) })
                .expect("submit");
            assert!(engine.reap().is_none());
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            assert!(started.elapsed() >= Duration::from_millis(30));
        });
    }

    #[test]
    fn cancelled_read_returns_its_buffer() {
        each(&POLLERS, |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let ticket = engine.submit(read_op(reader.as_fd().into(), 32)).expect("submit");
            assert!(engine.reap().is_none(), "nothing was written to the pipe");
            assert_eq!((engine.in_flight(), engine.in_limbo()), (1, 0));

            let ticket = engine.cancel(ticket);
            assert_eq!(engine.in_limbo(), 1);
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert!(buf.is_empty());
            assert_eq!(buf.capacity(), 32);
            assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
        });
    }

    #[test]
    fn cancelled_timeout_completes_cancelled() {
        each(&POLLERS, |engine| {
            let ticket = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                .expect("submit");
            let _canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        });
    }

    #[test]
    fn cancel_after_completion_is_harmless() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: writer.as_fd().into(),
                    buf: filled(b"obol"),
                    offset: None,
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));

            let read = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            // Reaped already: cancelling is a no-op.
            let _canceling = engine.cancel(read);
            assert_eq!(engine.in_flight(), 0);
            assert!(engine.wait().expect("wait").is_none());
        });
    }

    /// The claim eager submission rests on: once `submit` returns, the
    /// backend holds its own reference to the file, so the borrow may end.
    #[test]
    fn target_may_be_closed_once_submitted() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
            drop(reader);

            std::io::Write::write_all(&mut &writer, b"lethe").expect("write");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(5));
            core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"lethe");
        });
    }

    const fn allocate<'e, 'fd>(
        target: TargetDescriptor<'e, 'fd>,
        offset: u64,
        len: u64,
        mode: Allocation,
    ) -> SyscallOp<'e, 'fd, Heap> {
        let len = NonZeroU64::new(len).expect("non-zero");
        SyscallOp::Fallocate { target, offset, len, mode }
    }

    const fn splice<'e, 'fd>(
        from: TargetDescriptor<'e, 'fd>,
        from_offset: Option<u64>,
        to: TargetDescriptor<'e, 'fd>,
        to_offset: Option<u64>,
    ) -> SyscallOp<'e, 'fd, Heap> {
        SyscallOp::Splice { from, from_offset, to, to_offset, len: 16 }
    }

    /// Fills a pipe or file at its position.
    fn put(fd: impl AsFd, bytes: &[u8]) {
        let written = rustix::io::write(fd, bytes).expect("write");
        assert_eq!(written, bytes.len());
    }

    /// Reads what is waiting in a pipe, up to 64 bytes.
    fn take(fd: impl AsFd) -> Vec<u8> {
        let mut buf = [0_u8; 64];
        let read = rustix::io::read(fd, &mut buf).expect("read");
        buf.get(..read).expect("in bounds").to_vec()
    }

    #[test]
    fn fallocate_reserves_and_punches_holes() {
        each(&ALL, |engine| {
            let file = File::from(memfd());
            put(&file, b"hello, styx");
            let target = TargetDescriptor::Borrowed(file.as_fd());
            let size = || file.metadata().expect("metadata").len();

            let _ticket =
                engine.submit(allocate(target, 0, 4096, Allocation::Reserve)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::Fallocate);
            assert_eq!(size(), 4096, "grown to cover the range");

            let _ticket = engine
                .submit(allocate(target, 4096, 4096, Allocation::ReserveKeepSize))
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(size(), 4096, "size kept");

            let _ticket =
                engine.submit(allocate(target, 0, 5, Allocation::PunchHole)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let mut start = [0xff_u8; 11];
            file.read_exact_at(&mut start, 0).expect("read");
            assert_eq!(&start, b"\0\0\0\0\0, styx");
            assert_eq!(size(), 4096, "size kept");
        });
    }

    #[test]
    fn fallocate_failures_are_uncertain() {
        each(&ALL, |engine| {
            // Read-only: every backend reaches the kernel, which refuses.
            let file = File::open("/proc/self/exe").expect("open");
            let _ticket = engine
                .submit(allocate(file.as_fd().into(), 0, 1, Allocation::Reserve))
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("read-only, yet {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(effect, FailureEffect::Uncertain);
        });
    }

    #[test]
    fn fallocate_rejects_ranges_past_i64() {
        each(&ALL, |engine| {
            let file = memfd();
            let at_limit = 0_u64.wrapping_sub(1) >> 1_u32;
            for (offset, len) in [(at_limit, 1), (1, at_limit), (u64::MAX, 1)] {
                let rejected = engine
                    .submit(allocate(file.as_fd().into(), offset, len, Allocation::Reserve))
                    .expect_err("past i64::MAX");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::Fallocate { offset: o, len: l, .. } if o == offset && l.get() == len
                );
            }
            assert_eq!(engine.in_flight(), 0);
        });
    }

    #[test]
    fn splice_moves_between_files_and_pipes() {
        each(&[URING], |engine| {
            let source = File::from(memfd());
            put(&source, b"hello, styx");
            let sink = File::from(memfd());
            let (reader, writer) = std::io::pipe().expect("pipe");

            // From a file at an offset into a pipe.
            let _ticket = engine
                .submit(splice(source.as_fd().into(), Some(7), writer.as_fd().into(), None))
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Splice);

            // From the pipe into a file at an offset.
            let _ticket = engine
                .submit(splice(reader.as_fd().into(), None, sink.as_fd().into(), Some(2)))
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let mut moved = [0xff_u8; 6];
            sink.read_exact_at(&mut moved, 0).expect("read");
            assert_eq!(&moved, b"\0\0styx");

            // Neither end a pipe: the kernel refuses, and nothing moved.
            let _ticket = engine
                .submit(splice(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0)))
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("no pipe, yet {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(effect, FailureEffect::NoEffect);
        });
    }

    #[test]
    fn tee_copies_without_consuming() {
        each(&[URING], |engine| {
            let (a_reader, a_writer) = std::io::pipe().expect("pipe");
            let (b_reader, b_writer) = std::io::pipe().expect("pipe");
            let (c_reader, c_writer) = std::io::pipe().expect("pipe");
            put(&a_writer, b"obol");

            let _ticket = engine
                .submit(SyscallOp::Tee {
                    from: a_reader.as_fd().into(),
                    to: b_writer.as_fd().into(),
                    len: 16,
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Tee);

            // The bytes are still in the first pipe: a splice from pipe to
            // pipe takes them.
            let _ticket = engine
                .submit(splice(a_reader.as_fd().into(), None, c_writer.as_fd().into(), None))
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(take(&b_reader), b"obol");
            assert_eq!(take(&c_reader), b"obol");
        });
    }

    /// The kernel looks a splice's input up only when the splice runs,
    /// after `submit` has returned; the driver's own reference keeps it.
    #[test]
    fn splice_input_may_be_closed_once_submitted() {
        each(&[URING], |engine| {
            let (a_reader, a_writer) = std::io::pipe().expect("pipe");
            let (b_reader, b_writer) = std::io::pipe().expect("pipe");
            let ticket = engine
                .submit(splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None))
                .expect("submit");
            drop(a_reader);

            put(&a_writer, b"lethe");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(5));
            assert_eq!(take(&b_reader), b"lethe");
        });
    }

    #[test]
    fn splice_between_registered_files() {
        each(&[URING], |engine| {
            let source = memfd();
            put(&source, b"charon");
            let (reader, writer) = std::io::pipe().expect("pipe");
            let source = engine.register(source).expect("register");
            let writer = engine.register(writer).expect("register");
            let _ticket =
                engine.submit(splice(source.into(), Some(0), writer.into(), None)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
            assert_eq!(take(&reader), b"charon");
        });
    }

    #[test]
    fn cancelled_splice_moves_nothing() {
        // Cancelled at once, and after a worker thread has blocked in it,
        // which the kernel ends with `EINTR`.
        for wait in [Duration::ZERO, Duration::from_millis(50)] {
            each(&[URING], |engine| {
                let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
                let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
                let ticket = engine
                    .submit(splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None))
                    .expect("submit");
                thread::sleep(wait);
                assert!(engine.reap().is_none());
                let _canceling = engine.cancel(ticket);
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                core::assert_matches!(done.done, Done::Splice);
            });
        }
    }

    #[test]
    fn splice_and_tee_need_io_uring() {
        each(&[EPOLL, POOL], |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let rejected = engine
                .submit(splice(reader.as_fd().into(), None, writer.as_fd().into(), None))
                .expect_err("no backend takes it");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Splice { len: 16, .. });
            let rejected = engine
                .submit(SyscallOp::Tee {
                    from: reader.as_fd().into(),
                    to: writer.as_fd().into(),
                    len: 16,
                })
                .expect_err("no backend takes it");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Tee { len: 16, .. });
            assert_eq!(engine.in_flight(), 0);
        });
    }

    const fn copy<'e, 'fd>(
        from: TargetDescriptor<'e, 'fd>,
        from_offset: Option<u64>,
        to: TargetDescriptor<'e, 'fd>,
        to_offset: Option<u64>,
        len: u32,
    ) -> SyscallOp<'e, 'fd, Heap> {
        SyscallOp::CopyFileRange { from, from_offset, to, to_offset, len }
    }

    /// A file's current position.
    fn position(fd: impl AsFd) -> u64 {
        rustix::fs::seek(fd, rustix::fs::SeekFrom::Current(0)).expect("seek")
    }

    #[test]
    fn copy_file_range_copies_at_offsets_and_positions() {
        each(&ALL, |engine| {
            let source = File::from(memfd());
            put(&source, b"hello, styx");
            rustix::fs::seek(&source, rustix::fs::SeekFrom::Start(0)).expect("seek");
            let sink = File::from(memfd());
            let (from, to) = (source.as_fd().into(), sink.as_fd().into());

            // At offsets: neither position moves.
            let _ticket = engine.submit(copy(from, Some(7), to, Some(2), 64)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "up to end of input");
            core::assert_matches!(done.done, Done::CopyFileRange);
            assert_eq!((position(&source), position(&sink)), (0, 0));

            // At each file's position, which advances.
            let _ticket = engine.submit(copy(from, None, to, None, 2)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
            assert_eq!((position(&source), position(&sink)), (2, 2));
            let mut copied = [0_u8; 6];
            sink.read_exact_at(&mut copied, 0).expect("read");
            assert_eq!(&copied, b"hestyx");

            // At end of input.
            let _ticket = engine.submit(copy(from, Some(11), to, None, 8)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        });
    }

    #[test]
    fn copy_file_range_between_registered_files() {
        each(&ALL, |engine| {
            let source = memfd();
            put(&source, b"charon");
            let sink = File::from(memfd());
            let from = engine.register(source).expect("register");
            let to =
                engine.register(OwnedFd::from(sink.try_clone().expect("dup"))).expect("register");
            let _ticket =
                engine.submit(copy(from.into(), Some(0), to.into(), Some(0), 6)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
            let mut copied = [0_u8; 6];
            sink.read_exact_at(&mut copied, 0).expect("read");
            assert_eq!(&copied, b"charon");
        });
    }

    #[test]
    fn copy_file_range_failures_are_uncertain() {
        each(&ALL, |engine| {
            let source = memfd();
            put(&source, b"x");
            // Read-only: the pool reaches the kernel, which refuses.
            let sink = File::open("/proc/self/exe").expect("open");
            let _ticket = engine
                .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 1))
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("read-only, yet {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(effect, FailureEffect::Uncertain);
        });
    }

    #[test]
    fn copy_file_range_reports_crossing_file_systems() {
        each(&ALL, |engine| {
            // A memfd lives on the kernel's internal shmem mount; `/dev/shm`
            // is a tmpfs of its own, which has no cross-device copy.
            let source = memfd();
            put(&source, b"x");
            let path = format!("/dev/shm/charon-copy-{}", std::process::id());
            let sink = File::create_new(&path).expect("create");
            std::fs::remove_file(&path).expect("unlink");
            let _ticket = engine
                .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 1))
                .expect("submit");
            let TerminalOutcome::Failed { error, .. } = only(engine).outcome else {
                panic!("copied across file systems")
            };
            assert_eq!(error.kind(), ErrorKind::CrossesDevices);
        });
    }

    #[test]
    fn copy_file_range_takes_no_pipe() {
        each(&ALL, |engine| {
            // A pipe could wait forever, so the pool declines it and no
            // other backend copies file ranges.
            let file = memfd();
            let (reader, writer) = std::io::pipe().expect("pipe");
            let (file, reader, writer) =
                (file.as_fd().into(), reader.as_fd().into(), writer.as_fd().into());
            for (from, to) in [(reader, file), (file, writer)] {
                let rejected = engine
                    .submit(copy(from, Some(0), to, Some(0), 16))
                    .expect_err("no backend takes it");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::CopyFileRange { len: 16, .. });
            }
            assert_eq!(engine.in_flight(), 0);
        });
    }

    #[test]
    fn copy_file_range_rejects_offsets_past_i64() {
        each(&ALL, |engine| {
            let file = memfd();
            let past = 1_u64 << 63_u32;
            for (from_offset, to_offset) in [(Some(past), Some(0)), (None, Some(u64::MAX))] {
                let fd = file.as_fd().into();
                let rejected = engine
                    .submit(copy(fd, from_offset, fd, to_offset, 1))
                    .expect_err("past i64::MAX");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::CopyFileRange { from_offset: f, to_offset: t, .. }
                        if f == from_offset && t == to_offset
                );
            }
            assert_eq!(engine.in_flight(), 0);
        });
    }

    fn transfer<'e>(
        engine: &mut Engine<'e, Heap>,
        from: Endpoint<'e, Heap>,
        to: Endpoint<'e, Heap>,
        len: u32,
    ) -> Completion<Heap> {
        let _ticket = engine.submit(SyscallOp::Transfer { from, to, len }).expect("transfer");
        only(engine)
    }

    /// The bytes of a transfer's buffer end.
    #[expect(clippy::panic, reason = "test helper: another completion fails the test")]
    fn transferred_bytes(done: Done<Heap>) -> Vec<u8> {
        let Done::Transfer(Some(buf)) = done else { panic!("a buffer end, got {done:?}") };
        buf.as_slice().to_vec()
    }

    /// A buffer and a registered file trade bytes at the file's offset,
    /// as `Write` and `Read`; `len` and the buffer bound the count.
    #[test]
    fn transfer_between_a_buffer_and_a_file() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            let file = memfd();
            let kept = file.try_clone().expect("dup");
            let id = engine.register_as::<Seekable>(file).expect("register");

            let to = Endpoint::Seekable { file: id, offset: 2 };
            let done = transfer(engine, Endpoint::Buffer(filled(b"charon")), to, 4);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "len bounds it");
            assert_eq!(transferred_bytes(done.done), b"charon", "the source unchanged");
            assert_eq!(file_contents(&kept, 6), b"\0\0char");

            let from = Endpoint::Seekable { file: id, offset: 2 };
            let done = transfer(engine, from, Endpoint::Buffer(IoBuf::new(Heap::new(8))), 64);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "end of file bounds it");
            assert_eq!(transferred_bytes(done.done), b"char");
        });
    }

    /// A buffer and a stream trade bytes: `Send` and `Recv` on a socket,
    /// `Write` and `Read` on a pipe.
    #[test]
    fn transfer_between_a_buffer_and_a_stream() {
        use crate::resource::Sequential;
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let reader = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
            let writer = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let left = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
            let right = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");
            for (from, to) in [(writer, reader), (left, right)] {
                let done = transfer(
                    engine,
                    Endpoint::Buffer(filled(b"obol")),
                    Endpoint::Sequential(from),
                    16,
                );
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                let into = Endpoint::Buffer(IoBuf::new(Heap::new(16)));
                let done = transfer(engine, Endpoint::Sequential(to), into, 16);
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                assert_eq!(transferred_bytes(done.done), b"obol");
            }
        });
    }

    /// Each cell lowers to the operation decision 39 names (either one direct
    /// request or a two-step bounce plan), by the endpoints' kinds, what
    /// carries a stream's bytes, and active kernel copy/splice support.
    #[test]
    fn transfer_lowers_by_kind_and_medium() {
        use crate::resource::{Seekable, Sequential};
        use SyscallOpKind as K;
        each(&[EPOLL], |engine| {
            let file = engine.register_as::<Seekable>(memfd()).expect("file");
            let other = engine.register_as::<Seekable>(memfd()).expect("file");
            let (reader, writer) = std::io::pipe().expect("pipe");
            let pipe_in = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
            let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
            let peer = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");
            let null = File::open("/dev/null").expect("/dev/null");
            let device = engine.register_as::<Sequential>(OwnedFd::from(null)).expect("reg");

            let buffer = || Endpoint::<Heap>::Buffer(IoBuf::new(Heap::new(8)));
            let at = |file, offset| Endpoint::<Heap>::Seekable { file, offset };
            let lower = |from: &Endpoint<'_, Heap>,
                         to: &Endpoint<'_, Heap>,
                         has_copy: bool,
                         has_splice: bool| {
                transfer_route(&engine.files, from, to, 5, has_copy, has_splice).map(|route| {
                    match route {
                        TransferRoute::Direct(req) => Ok(req.kind()),
                        TransferRoute::Bounce(plan) => Err(plan.source),
                    }
                })
            };
            let stream = Endpoint::<Heap>::Sequential;
            let cells = [
                (buffer(), at(file, 3), true, true, Ok(Ok(K::Write))),
                (buffer(), stream(socket), true, true, Ok(Ok(K::Send))),
                (buffer(), stream(pipe_in), true, true, Ok(Ok(K::Write))),
                (buffer(), stream(device), true, true, Ok(Ok(K::Write))),
                (at(file, 0), buffer(), true, true, Ok(Ok(K::Read))),
                (stream(socket), buffer(), true, true, Ok(Ok(K::Recv))),
                (stream(pipe_out), buffer(), true, true, Ok(Ok(K::Read))),
                (at(file, 0), at(other, 0), true, true, Ok(Ok(K::CopyFileRange))),
                (at(file, 0), at(other, 0), false, true, Ok(Err(BounceSource::Seekable))),
                (at(file, 0), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
                (at(file, 0), stream(pipe_in), true, false, Ok(Err(BounceSource::Seekable))),
                (stream(pipe_out), at(file, 0), true, true, Ok(Ok(K::Splice))),
                (stream(pipe_out), at(file, 0), true, false, Ok(Err(BounceSource::Sequential))),
                (stream(pipe_out), stream(socket), true, true, Ok(Ok(K::Splice))),
                (stream(socket), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
                (stream(pipe_out), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
                (at(file, 0), stream(socket), true, true, Ok(Err(BounceSource::Seekable))),
                (stream(socket), at(file, 0), true, true, Ok(Err(BounceSource::Sequential))),
                (stream(socket), stream(peer), true, true, Ok(Err(BounceSource::Sequential))),
                (stream(pipe_out), stream(device), true, true, Ok(Err(BounceSource::Sequential))),
                (stream(device), stream(pipe_in), true, true, Ok(Err(BounceSource::Sequential))),
                (Endpoint::Buffer(filled(b"charon")), buffer(), true, true, Ok(Ok(K::MemCopy))),
                // An empty source holds fewer than `len` bytes.
                (buffer(), buffer(), true, true, Err(ErrorKind::InvalidInput)),
                (at(file, 1 << 63_u32), buffer(), true, true, Err(ErrorKind::InvalidInput)),
            ];
            for (from, to, has_copy, has_splice, expected) in cells {
                let lowered = lower(&from, &to, has_copy, has_splice).map_err(|error| error.kind());
                assert_eq!(lowered, expected, "{from:?} -> {to:?}");
            }
            // `len` bounds a buffer end.
            let full = Endpoint::Buffer(filled(b"charon!!"));
            let Ok(TransferRoute::Direct(Request::Write { buf, .. })) =
                transfer_route(&engine.files, &full, &at(file, 0), 5, true, true)
            else {
                panic!("a write")
            };
            assert_eq!(buf.len, 5);
        });
    }

    /// Where a pipe is one end, io_uring splices without taking a bounce
    /// buffer; epoll lowers the cell through a bounce buffer; pool-only
    /// still refuses pipes.
    #[test]
    fn transfer_splices_where_a_pipe_is_an_end() {
        use crate::resource::{Seekable, Sequential};
        each(&ALL, |engine| {
            let file = memfd();
            put(&file, b"styx");
            let kept = file.try_clone().expect("dup");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let (reader, writer) = std::io::pipe().expect("pipe");
            let reader_kept = reader.try_clone().expect("dup");
            let writer_kept = writer.try_clone().expect("dup");
            let pipe_in = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
            let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");

            let op = SyscallOp::Transfer {
                from: Endpoint::Seekable { file, offset: 1 },
                to: Endpoint::Sequential(pipe_in),
                len: 16,
            };
            if engine.active_backends() == POOL {
                let rejected = engine.submit(op).expect_err("no splice or pipe route on pool");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::Transfer { from: Endpoint::Seekable { offset: 1, .. }, len: 16, .. }
                );
                return;
            }
            let total = engine.handoff_buffers_total();
            let _ticket = engine.submit(op).expect("transfer");
            if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
                assert_eq!(engine.handoff_buffers_available(), total, "splice takes no buffer");
            }
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(take(&reader_kept), b"tyx");

            put(&writer_kept, b"obol");
            let to = Endpoint::Seekable { file, offset: 4 };
            let done = transfer(engine, Endpoint::Sequential(pipe_out), to, 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            assert_eq!(file_contents(&kept, 8), b"styxobol");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    /// The stream cells the lowering splices run on io_uring: pipe to
    /// socket, socket to pipe, pipe to pipe.
    #[test]
    fn transfer_splices_between_streams() {
        use crate::resource::Sequential;
        each(&[URING], |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let writer_kept = writer.try_clone().expect("dup");
            let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
            let (second_reader, second_writer) = std::io::pipe().expect("pipe");
            let second_kept = second_reader.try_clone().expect("dup");
            let pipe_in =
                engine.register_as::<Sequential>(OwnedFd::from(second_writer)).expect("reg");
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let (left_kept, right_kept) =
                (left.try_clone().expect("dup"), right.try_clone().expect("dup"));
            let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
            let peer = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");

            put(&writer_kept, b"obol");
            let done =
                transfer(engine, Endpoint::Sequential(pipe_out), Endpoint::Sequential(socket), 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "pipe to socket");
            assert_eq!(take(&right_kept), b"obol");

            put(&left_kept, b"styx");
            let done =
                transfer(engine, Endpoint::Sequential(peer), Endpoint::Sequential(pipe_in), 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "socket to pipe");
            assert_eq!(take(&second_kept), b"styx");

            put(&writer_kept, b"lethe");
            let done =
                transfer(engine, Endpoint::Sequential(pipe_out), Endpoint::Sequential(pipe_in), 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(5), "pipe to pipe");
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(take(&second_kept), b"lethe");
        });
    }

    /// Between two registered files, the transfer copies in the kernel.
    #[test]
    fn transfer_copies_between_files() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            let source = memfd();
            put(&source, b"acheron");
            let sink = memfd();
            let kept = sink.try_clone().expect("dup");
            let source = engine.register_as::<Seekable>(source).expect("file");
            let sink = engine.register_as::<Seekable>(sink).expect("file");
            let done = transfer(
                engine,
                Endpoint::Seekable { file: source, offset: 1 },
                Endpoint::Seekable { file: sink, offset: 0 },
                4,
            );
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(file_contents(&kept, 4), b"cher");
        });
    }

    /// A transfer the engine cannot start comes back intact: a copy
    /// longer than either buffer, an offset past `i64::MAX`, an id no
    /// longer registered.
    #[test]
    fn a_refused_transfer_comes_back_intact() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            for (to, len) in [(8, 6), (4, 5)] {
                let op = SyscallOp::Transfer {
                    from: Endpoint::Buffer(filled(b"lethe")),
                    to: Endpoint::Buffer(filled(&vec![b'.'; to])),
                    len,
                };
                let rejected = engine.submit(op).expect_err("longer than a buffer");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::Transfer {
                    from: Endpoint::Buffer(from),
                    to: Endpoint::Buffer(sink),
                    ..
                } = rejected.op
                else {
                    panic!("changed")
                };
                assert_eq!(from.as_slice(), b"lethe");
                assert_eq!(sink.as_slice(), vec![b'.'; to]);
            }

            let file = engine.register_as::<Seekable>(memfd()).expect("file");
            let op = SyscallOp::Transfer {
                from: Endpoint::Buffer(filled(b"lethe")),
                to: Endpoint::Seekable { file, offset: 1 << 63_u32 },
                len: 5,
            };
            let rejected = engine.submit(op).expect_err("past i64::MAX");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

            drop(engine.unregister(file).expect("unregister"));
            let op = SyscallOp::Transfer {
                from: Endpoint::Buffer(filled(b"lethe")),
                to: Endpoint::Seekable { file, offset: 0 },
                len: 5,
            };
            let rejected = engine.submit(op).expect_err("stale");
            assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(engine.in_flight(), 0);
        });
    }

    /// `len` bytes of a pattern, a buffer holding them and three more, and
    /// a destination with room to spare, for a copy of `len`.
    fn copy_op<'e>(len: usize) -> (Vec<u8>, SyscallOp<'e, 'static, Heap>) {
        let pattern: Vec<u8> =
            (0..len.saturating_add(3)).map(|i| u8::try_from(i % 251).expect("below 251")).collect();
        let op = SyscallOp::Transfer {
            from: Endpoint::Buffer(filled(&pattern)),
            to: Endpoint::Buffer(IoBuf::new(Heap::new(len.saturating_add(8)))),
            len: u32::try_from(len).expect("small"),
        };
        (pattern, op)
    }

    /// What a copy of `len` from [`copy_op`] must come back as: exactly
    /// `len` bytes copied, both buffers returned, the source unchanged.
    fn copied(done: &Completion<Heap>, pattern: &[u8], len: usize) {
        assert_eq!(done.outcome, TerminalOutcome::Completed(u32::try_from(len).expect("small")));
        let within = pattern.get(..len).expect("within");
        core::assert_matches!(
            done.done,
            Done::TransferBuffers { ref from, ref to }
                if from.as_slice() == pattern && to.as_slice() == within
        );
    }

    /// Between two buffers the CPU copies: during `submit` up to
    /// `INLINE_COPY_MAX`, on the blocking pool above where `CpuBound` is
    /// not active (`cpu_bound_takes_the_large_copies`).
    #[test]
    fn transfer_copies_between_buffers() {
        let max = usize_from(crate::cpu::INLINE_COPY_MAX);
        each(&WITH_INLINE, |engine| {
            for (len, backend) in
                [(0, Backend::Inline), (max, Backend::Inline), (max + 1, Backend::BlockingPool)]
            {
                let (pattern, op) = copy_op(len);
                let ticket = engine.submit(op).expect("submit");
                assert_eq!(engine.backend_of(ticket.cookie()), Some(backend), "{len} bytes");
                copied(&only(engine), &pattern, len);
            }
        });
        // Without `Inline`, the pool takes every copy.
        each(&ALL, |engine| {
            let (pattern, op) = copy_op(16);
            let ticket = engine.submit(op).expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            copied(&only(engine), &pattern, 16);
        });
    }

    /// `CpuBound` beside each primary, beside the pool alone, and with
    /// neither, where the engine waits on its channel.
    #[cfg(feature = "rayon")]
    const CPU: [BackendMask; 5] = [
        URING.union(BackendMask::CPU_BOUND),
        EPOLL.union(BackendMask::CPU_BOUND),
        POOL.union(BackendMask::CPU_BOUND),
        BackendMask::CPU_BOUND,
        BackendMask::CPU_BOUND.union(BackendMask::INLINE),
    ];

    /// Above `INLINE_COPY_MAX` rayon copies, in pieces on its threads for
    /// a copy many chunks long; it declines smaller ones, so without
    /// `Inline` nothing takes them.
    #[cfg(feature = "rayon")]
    #[test]
    fn cpu_bound_takes_the_large_copies() {
        let max = usize_from(crate::cpu::INLINE_COPY_MAX);
        each(&CPU, |engine| {
            for len in [max + 1, (1 << 20) + 5] {
                let (pattern, op) = copy_op(len);
                let ticket = engine.submit(op).expect("submit");
                assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::CpuBound), "{len}");
                copied(&only(engine), &pattern, len);
            }
            let (pattern, op) = copy_op(max);
            match engine.submit(op) {
                Ok(ticket) => {
                    assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::CpuBound));
                    copied(&only(engine), &pattern, max);
                }
                Err(rejected) => {
                    assert!(!engine.active_backends().contains(BackendMask::BLOCKING_POOL));
                    assert!(!engine.active_backends().contains(BackendMask::INLINE));
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                }
            }
        });
    }

    /// Copies on rayon and on the pool at once, with no primary: the
    /// engine waits on both channels and takes both, in any order.
    #[cfg(feature = "rayon")]
    #[test]
    fn cpu_bound_and_the_pool_finish_side_by_side() {
        let max = usize_from(crate::cpu::INLINE_COPY_MAX);
        let config = config(POOL.union(BackendMask::CPU_BOUND));
        Engine::scope(&PCB, &config, |engine| {
            let (rayon_pattern, op) = copy_op(1 << 20);
            let on_rayon = engine.submit(op).expect("rayon").cookie();
            // A copy only the pool takes: `Inline`'s size, `Inline` absent.
            let (pool_pattern, op) = copy_op(max);
            let on_pool = engine.submit(op).expect("pool").cookie();
            assert_eq!(engine.backend_of(on_pool), Some(Backend::BlockingPool));
            for _ in 0..2 {
                let done = engine.wait().expect("wait").expect("one in flight");
                if done.cookie == on_rayon {
                    copied(&done, &rayon_pattern, 1 << 20);
                } else {
                    copied(&done, &pool_pattern, max);
                }
            }
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }

    /// Teardown waits for a copy rayon still runs: the scope returns once
    /// it has posted, and nothing touches the buffers after.
    #[cfg(feature = "rayon")]
    #[test]
    fn teardown_waits_for_rayon_copies() {
        for backends in CPU {
            Engine::scope(&PCB, &config(backends), |engine| {
                let (_, op) = copy_op(8 << 20);
                let _ticket = engine.submit(op).expect("submit");
            })
            .expect("engine");
        }
    }

    /// The barrier itself: a `CpuPool` dropped with a copy whose event
    /// nobody took (a failed drain) waits for it, so the buffers are
    /// written in full before anything may free them.
    #[cfg(feature = "rayon")]
    #[test]
    fn a_dropped_cpu_side_waits_for_its_copies() {
        use crate::sys::Driver as _;
        PCB.cpu_pool().expect("rayon");
        let (wake, _woken) = crossbeam_channel::bounded(1);
        let remote = Arc::new(RemoteShared {
            requested: AtomicBool::new(false),
            notifier: Notifier::None,
            pool: wake,
        });
        let len = 8 << 20;
        let (pattern, op) = copy_op(len);
        let SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), .. } = op
        else {
            panic!("a copy")
        };
        let copy = MemCopy::new(&from, &to, u32::try_from(len).expect("small")).expect("valid");
        let mut cpu = CpuPool::new(1, remote);
        let cookie = CompletionCookie::for_slot(SyscallOpKind::MemCopy, u24::new(0), 0);
        assert!(matches!(cpu.start(cookie, &Request::MemCopy { copy }), Start::Accepted));
        drop(cpu);
        let mut to = to;
        to.set_len(len);
        assert_eq!(to.as_slice(), pattern.get(..len).expect("within"));
    }

    /// A cancel has no effect on a copy rayon took: it completes, both
    /// buffers returned.
    #[cfg(feature = "rayon")]
    #[test]
    fn a_cancelled_rayon_copy_completes() {
        each(&CPU, |engine| {
            let len = 1 << 20_u32;
            let (pattern, op) = copy_op(len);
            let ticket = engine.submit(op).expect("submit");
            let _canceling = engine.cancel(ticket);
            copied(&only(engine), &pattern, len);
        });
    }

    /// A `Remote` wakes an engine whose only backend is `CpuBound`.
    #[cfg(feature = "rayon")]
    #[test]
    fn a_remote_wakes_a_cpu_bound_engine() {
        Engine::scope(&PCB, &config(BackendMask::CPU_BOUND), |engine| {
            engine.remote().wake();
            assert!(matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote));
            let (pattern, op) = copy_op(1 << 16);
            let _ticket = engine.submit(op).expect("submit");
            engine.remote().wake();
            let mut woken = false;
            loop {
                match engine.wait_or_wake().expect("wait") {
                    Wakeup::Completion(done) => {
                        copied(&done, &pattern, 1 << 16);
                        break;
                    }
                    Wakeup::Remote => woken = true,
                    Wakeup::Idle => panic!("a copy is in flight"),
                }
            }
            // Reported before the completion, after it, or with it pending.
            woken |= matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
            assert!(woken);
        })
        .expect("engine");
    }

    /// A copy too large for `Inline` never spills into it: without the
    /// pool it is refused, both buffers intact.
    #[test]
    fn a_large_copy_without_the_pool_is_refused() {
        let backends = BackendMask::LINUX_EPOLL.union(BackendMask::INLINE);
        Engine::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends);
            let (pattern, op) = copy_op(usize_from(crate::cpu::INLINE_COPY_MAX) + 1);
            let rejected = engine.submit(op).expect_err("no backend takes it");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let SyscallOp::Transfer { from: Endpoint::Buffer(from), .. } = rejected.op else {
                panic!("changed")
            };
            assert_eq!(from.as_slice(), pattern);
            let (pattern, op) = copy_op(8);
            let _ticket = engine.submit(op).expect("small copies run inline");
            copied(&only(engine), &pattern, 8);
        })
        .expect("engine");
    }

    /// Cancelling a copy changes nothing it did: it finished, or the
    /// pool never started it; either way both buffers come back.
    #[test]
    fn a_cancelled_copy_returns_both_buffers() {
        each(&ALL, |engine| {
            let len = 1 << 20_u32;
            let (pattern, op) = copy_op(len);
            let ticket = engine.submit(op).expect("submit");
            let _canceling = engine.cancel(ticket);
            let done = only(engine);
            match done.outcome {
                TerminalOutcome::Completed(_) => copied(&done, &pattern, len),
                TerminalOutcome::Canceled(effect) => {
                    assert_eq!(effect, CancelEffect::NoEffect);
                    let Done::TransferBuffers { from, to } = done.done else { panic!("both") };
                    assert_eq!(from.as_slice(), pattern);
                    assert_eq!(to.len(), 0);
                }
                TerminalOutcome::Failed { .. } => panic!("a copy cannot fail: {:?}", done.outcome),
            }
        });
    }

    /// A copy in a graph runs after its predecessor, and one whose
    /// predecessor failed ends without effect, both buffers returned.
    #[test]
    fn a_copy_runs_as_a_graph_node() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let sealed = engine.register(reopened_read_only(&file)).expect("register");
            let graph = OpGraph::build(|g| {
                let writes = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                    &[],
                )?;
                g.add(copy_op(4).1, &[writes])?;
                let fails = g.add(
                    SyscallOp::Write { target: sealed.into(), buf: filled(b"x"), offset: Some(0) },
                    &[],
                )?;
                g.add(copy_op(4).1, &[fails])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let mut done = graph_done(engine, &tickets).into_iter();
            let (_, ran, _, skipped) = (
                done.next().expect("write"),
                done.next().expect("copy"),
                done.next().expect("failed write"),
                done.next().expect("skipped copy"),
            );
            copied(&ran, &copy_op(4).0, 4);
            assert!(
                !matches!(skipped.outcome, TerminalOutcome::Completed(_)),
                "{:?}",
                skipped.outcome
            );
            let Done::TransferBuffers { from, to } = skipped.done else { panic!("both buffers") };
            assert_eq!(from.as_slice(), copy_op(4).0);
            assert_eq!(to.len(), 0);
        });
    }

    /// A copy is not a kernel operation, so no chain links it: refused,
    /// both buffers intact (transfers in chains are later work).
    #[test]
    fn a_copy_in_a_chain_is_refused_intact() {
        each(&ALL, |engine| {
            let (pattern, op) = copy_op(8);
            let rejected = engine.submit_chain([op]).expect_err("no link takes a copy");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let [
                SyscallOp::Transfer {
                    from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), ..
                },
            ] = rejected.ops
            else {
                panic!("changed")
            };
            assert_eq!(from.as_slice(), pattern);
            assert_eq!(to.len(), 0);
            assert_eq!(engine.in_flight(), 0);
        });
    }

    /// A transfer in flight counts in its descriptor's registration, so
    /// `detach` waits for it.
    #[test]
    fn detach_waits_for_a_transfer() {
        use crate::resource::Sequential;
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let reader = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
            let into = Endpoint::Buffer(IoBuf::new(Heap::new(8)));
            let op = SyscallOp::Transfer { from: Endpoint::Sequential(reader), to: into, len: 8 };
            let _ticket = engine.submit(op).expect("waits on an empty pipe");
            let error = engine.detach(&PCB, reader).expect_err("in flight");
            assert_eq!(error.kind(), ErrorKind::Busy);
            put(&writer, b"nyx");
            assert_eq!(transferred_bytes(only(engine).done), b"nyx");
            drop(engine.detach(&PCB, reader).expect("idle"));
        });
    }

    /// The destination counts too: a write waiting on a full pipe keeps
    /// `detach` of its write end waiting.
    #[test]
    fn detach_waits_for_a_transfer_into_its_end() {
        use crate::resource::Sequential;
        use rustix::fs::{OFlags, fcntl_setfl};
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            // Fill the pipe without blocking, whatever its capacity, then
            // hand the engine the write end as it came.
            fcntl_setfl(&writer, OFlags::NONBLOCK).expect("non-blocking");
            while rustix::io::write(&writer, &[0_u8; 4096]).is_ok() {}
            fcntl_setfl(&writer, OFlags::empty()).expect("blocking");
            let writer = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
            let op = SyscallOp::Transfer {
                from: Endpoint::Buffer(filled(b"nyx")),
                to: Endpoint::Sequential(writer),
                len: 3,
            };
            let _ticket = engine.submit(op).expect("waits on a full pipe");
            let error = engine.detach(&PCB, writer).expect_err("in flight");
            assert_eq!(error.kind(), ErrorKind::Busy);
            let mut drain = vec![0_u8; 1 << 20_u32];
            let drained = rustix::io::read(&reader, &mut drain).expect("drain");
            assert!(drained > 0);
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
            drop(engine.detach(&PCB, writer).expect("idle"));
        });
    }

    /// A transfer fails as the operation it lowered to: a copy between
    /// files is `Uncertain`, as `CopyFileRange` is.
    #[test]
    fn a_failed_copy_between_files_is_uncertain() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            let source = memfd();
            put(&source, b"x");
            let source = engine.register_as::<Seekable>(source).expect("file");
            // Read-only: the kernel refuses the copy into it.
            let sink = File::open("/proc/self/exe").expect("open");
            let sink = engine.register_as::<Seekable>(OwnedFd::from(sink)).expect("file");
            let done = transfer(
                engine,
                Endpoint::Seekable { file: source, offset: 0 },
                Endpoint::Seekable { file: sink, offset: 0 },
                1,
            );
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("read-only, yet {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(effect, FailureEffect::Uncertain);
            core::assert_matches!(done.done, Done::Transfer(None));
        });
    }

    /// A send that moved nothing fails with `NoEffect` and hands the
    /// buffer back unchanged: a closed peer is `BrokenPipe`, not a signal.
    #[test]
    fn a_transfer_to_a_closed_peer_has_no_effect() {
        use crate::resource::Sequential;
        each(&POLLERS, |engine| {
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            drop(right);
            let left = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
            let done =
                transfer(engine, Endpoint::Buffer(filled(b"obol")), Endpoint::Sequential(left), 4);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("sent to nobody: {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            assert_eq!(effect, FailureEffect::NoEffect);
            assert_eq!(transferred_bytes(done.done), b"obol");
        });
    }

    /// Negative controls: the pool takes no stream, so pool-only refuses
    /// a stream end while it still copies files; a chain checks its
    /// operations by their own kind, and no primary links a transfer.
    #[test]
    fn transfers_are_refused_without_a_route() {
        use crate::resource::{Seekable, Sequential};
        each(&ALL, |engine| {
            let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
            let file = engine.register_as::<Seekable>(memfd()).expect("file");
            assert!(engine.supports(SyscallOpKind::Transfer), "files copy everywhere");
            if engine.active_backends() == POOL {
                for (from, to) in [
                    (Endpoint::Buffer(filled(b"obol")), Endpoint::Sequential(socket)),
                    (Endpoint::Sequential(socket), Endpoint::Buffer(IoBuf::new(Heap::new(4)))),
                ] {
                    let rejected = engine
                        .submit(SyscallOp::Transfer { from, to, len: 4 })
                        .expect_err("no poller");
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                    core::assert_matches!(rejected.op, SyscallOp::Transfer { len: 4, .. });
                }
            }
            let op = SyscallOp::Transfer {
                from: Endpoint::Buffer(filled(b"obol")),
                to: Endpoint::Seekable { file, offset: 0 },
                len: 4,
            };
            let rejected = engine.submit_chain([op]).expect_err("not linked");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let [SyscallOp::Transfer { from: Endpoint::Buffer(buf), .. }] = rejected.ops else {
                panic!("changed")
            };
            assert_eq!(buf.as_slice(), b"obol");
            assert_eq!(engine.in_flight(), 0);
        });
    }

    /// Submits `MemAdvise` for `buf`, checks it ran on the expected
    /// backend, and returns the buffer.
    fn advise<S: KernelSource + core::fmt::Debug>(
        engine: &mut Engine<'_, S>,
        buf: IoBuf<S, Unsubmitted>,
        advice: Advice,
    ) -> IoBuf<S, crate::state::Completed> {
        let uring = engine.active_backends().contains(BackendMask::LINUX_IO_URING);
        let ticket = engine.submit(SyscallOp::MemAdvise { buf, advice }).expect("submit");
        let expected = if uring { Backend::LinuxIoUring } else { Backend::BlockingPool };
        assert_eq!(engine.backend_of(ticket.cookie()), Some(expected));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let buf = if let Done::MemAdvise(buf) = done.done { Some(buf) } else { None };
        buf.expect("a MemAdvise completion")
    }

    /// Whether the page holding `address` is mapped in this process: bit 63
    /// of its `/proc/self/pagemap` entry, which unprivileged readers see.
    fn resident(address: *const u8) -> bool {
        let page = rustix::param::page_size();
        let entry = address.addr().checked_div(page).and_then(|index| index.checked_mul(8));
        let entry = u64::try_from(entry.expect("in range")).expect("offset");
        let pagemap = File::open("/proc/self/pagemap").expect("pagemap");
        let mut bytes = [0_u8; 8];
        pagemap.read_exact_at(&mut bytes, entry).expect("entry");
        u64::from_ne_bytes(bytes) >> 63 == 1
    }

    #[test]
    fn mem_advise_dont_need_empties_the_buffer() {
        for &backends in &ALL {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let mut buf = IoBuf::new(slab.take().expect("granule"));
                buf.fill_from(b"lethe");
                let buf = advise(engine, buf, Advice::DontNeed);
                assert_eq!(buf.len(), 5, "len unchanged");
                assert_eq!(buf.as_slice(), [0; 5], "private anonymous memory reads as zero");
            })
            .expect("engine");
        }
    }

    /// Control for the one above: advice that keeps the contents does.
    #[test]
    fn mem_advise_keeps_the_bytes_for_other_advice() {
        for &backends in &ALL {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                for advice in [
                    Advice::WillNeed,
                    Advice::Cold,
                    Advice::PageOut,
                    Advice::HugePage,
                    Advice::NoHugePage,
                ] {
                    let mut buf = IoBuf::new(slab.take().expect("granule"));
                    buf.fill_from(b"mnemosyne");
                    let buf = advise(engine, buf, advice);
                    assert_eq!(buf.as_slice(), b"mnemosyne", "{advice:?}");
                }
            })
            .expect("engine");
        }
    }

    #[test]
    fn mem_advise_populates_pages() {
        for &backends in &ALL {
            for advice in [Advice::PopulateRead, Advice::PopulateWrite] {
                let slab = slab();
                Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                    let buf = IoBuf::new(slab.take().expect("granule"));
                    let address = buf.raw_parts().0.as_ptr().cast_const();
                    assert!(!resident(address), "a fresh mapping is not populated yet");
                    let buf = advise(engine, buf, advice);
                    assert!(resident(address), "{advice:?} mapped the page");
                    drop(buf);
                })
                .expect("engine");
            }
        }
    }

    /// The kernel rounds an advised range out to whole pages, so a buffer
    /// that does not span whole pages is rejected before its advice could
    /// empty a neighbour.
    #[test]
    fn mem_advise_rejects_buffers_that_are_not_whole_pages() {
        use crate::slab::{GranuleOrder, PageSize};
        for &backends in &ALL {
            // Two half-page granules share one page.
            let order = GranuleOrder::new(11).expect("order");
            let slab = Slab::new(order, 2, PageSize::Base).expect("slab");
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let mut first = IoBuf::new(slab.take().expect("granule"));
                let mut second = IoBuf::new(slab.take().expect("granule"));
                first.fill_from(b"charon");
                second.fill_from(b"styx");
                let rejected = engine
                    .submit(SyscallOp::MemAdvise { buf: first, advice: Advice::DontNeed })
                    .expect_err("half a page");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::MemAdvise { buf: first, .. } = rejected.op else {
                    panic!("not the operation")
                };
                assert_eq!(first.as_slice(), b"charon", "returned intact");
                // The second granule starts mid-page.
                let rejected = engine
                    .submit(SyscallOp::MemAdvise { buf: second, advice: Advice::DontNeed })
                    .expect_err("starts mid-page");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                assert_eq!(first.as_slice(), b"charon", "the neighbour is untouched");
                assert_eq!(engine.in_flight(), 0);
            })
            .expect("engine");
        }
        // Heap memory is not page-aligned whole pages either.
        each(&ALL, |engine| {
            let buf = filled(b"obol");
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::WillNeed })
                .expect_err("heap");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        });
    }

    /// `DontNeed` would give the buffer fresh pages while io_uring's
    /// buffer table keeps the pinned ones, so fixed transfers would see
    /// other bytes than the buffer: it is refused on pinned memory, and
    /// advice that keeps the pages is not.
    #[test]
    fn mem_advise_refuses_dont_need_on_pinned_slabs() {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            assert_eq!(engine.register_slab(&slab).expect("register"), Pinning::Pinned);
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"obol");
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed })
                .expect_err("pinned");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::MemAdvise { buf, .. } = rejected.op else { panic!("not the operation") };
            let buf = advise(engine, buf, Advice::Cold);
            assert_eq!(buf.as_slice(), b"obol");
        })
        .expect("engine");
    }

    /// Pins the kernel behaviour the refusal above rests on: after
    /// `MADV_DONTNEED`, a pinned page stays in io_uring's buffer table
    /// while the process maps a fresh one, so a fixed write sends the old
    /// bytes. Should a kernel stop doing so, this fails and the refusal
    /// can go.
    #[test]
    fn dont_need_splits_a_pinned_page_from_its_mapping() {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            engine.register_slab(&slab).expect("register");
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"aaaa");
            let (address, capacity, _) = buf.raw_parts();
            // SAFETY: the buffer is not submitted, the test owns it alone,
            // and it is one whole page of the slab's mapping.
            unsafe { crate::sys::os::madvise(RawBuf::new(address, capacity), Advice::DontNeed) }
                .expect("madvise");
            assert_eq!(buf.as_slice(), [0; 4], "the process sees a fresh page");
            buf.fill_from(b"obol");
            let file = memfd();
            let _ticket = engine
                .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(engine.fixed_transfers(), Some(1), "went out fixed");
            let mut sent = [0_u8; 4];
            File::from(file).read_exact_at(&mut sent, 0).expect("read back");
            assert_eq!(&sent, b"aaaa", "the pinned page still held the old bytes");
        })
        .expect("engine");
    }

    /// The refusal above is checked when the advice is described, so a
    /// slab registered while the advice is in flight would be pinned with
    /// the old page and fixed writes would send its bytes (seen: "aaaa"
    /// for "obol"). `register_slab` waits it out with `Busy` instead.
    #[test]
    fn register_slab_refuses_while_dont_need_is_in_flight() {
        let pinned = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            let mut buf = IoBuf::new(pinned.take().expect("granule"));
            buf.fill_from(b"aaaa");
            let _ticket = engine
                .queue(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed })
                .expect("queue");
            let refused = engine.register_slab(&pinned).expect_err("advice in flight");
            assert_eq!(refused.kind(), ErrorKind::Busy);
            engine.flush().expect("flush");
            let Done::MemAdvise(buf) = only(engine).done else { panic!("not the operation") };
            assert_eq!(engine.register_slab(&pinned).expect("register"), Pinning::Pinned);
            let mut buf = buf.reset();
            buf.fill_from(b"obol");
            let file = memfd();
            let _ticket = engine
                .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(engine.fixed_transfers(), Some(1), "went out fixed");
            let mut sent = [0_u8; 4];
            File::from(file).read_exact_at(&mut sent, 0).expect("read back");
            assert_eq!(&sent, b"obol", "the pinned page is the buffer's");
        })
        .expect("engine");
        // Other advice keeps the pages, and other primaries do not pin.
        for &backends in &ALL {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let buf = IoBuf::new(slab.take().expect("granule"));
                let advice = if backends == URING { Advice::Cold } else { Advice::DontNeed };
                let _ticket = engine.queue(SyscallOp::MemAdvise { buf, advice }).expect("queue");
                engine.register_slab(&slab).expect("nothing to wait for");
                engine.flush().expect("flush");
                drop(only(engine));
            })
            .expect("engine");
        }
    }

    /// A base-page granule that claims huge pages, standing in for a
    /// hugetlb slab, which needs a reserved pool this machine may lack.
    #[derive(Debug)]
    struct ClaimsHuge<'s>(SlabSlice<'s>);

    // SAFETY: address, capacity and access are the inner slice's, which
    // upholds the contract; `page_size` is not part of it.
    unsafe impl KernelSource for ClaimsHuge<'_> {
        fn as_ptr(&self) -> NonNull<u8> {
            self.0.as_ptr()
        }

        fn page_size(&self) -> crate::slab::PageSize {
            crate::slab::PageSize::Huge
        }
    }

    // SAFETY: as for `KernelSource` above.
    unsafe impl OpaqueSource for ClaimsHuge<'_> {
        fn capacity(&self) -> usize {
            self.0.capacity()
        }
    }

    // SAFETY: the facts above cover this contract too: the memory is
    // mapped, initialised, and reached only through this value.
    unsafe impl crate::buf::MemorySource for ClaimsHuge<'_> {}

    /// On huge pages the kernel fails `DontNeed` from an unaligned start
    /// and rounds the end down to a whole huge page (`mm/madvise.c`), so a
    /// 4 KiB granule would complete having advised nothing: it is rejected
    /// like part of a base page.
    #[test]
    fn mem_advise_rejects_parts_of_huge_pages() {
        use crate::slab::{GranuleOrder, PageSize};
        for &backends in &ALL {
            let slab = slab();
            Engine::<ClaimsHuge<'_>>::scope(&PCB, &config(backends), |engine| {
                for advice in [Advice::DontNeed, Advice::WillNeed] {
                    let buf = IoBuf::new(ClaimsHuge(slab.take().expect("granule")));
                    let rejected = engine
                        .submit(SyscallOp::MemAdvise { buf, advice })
                        .expect_err("a 4 KiB part of a huge page");
                    assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput, "{advice:?}");
                }
                assert_eq!(engine.in_flight(), 0);
            })
            .expect("engine");
        }
        // Slices report their slab's pages (huge ones only where a pool is
        // reserved; none is needed for the base case).
        let base = slab();
        assert_eq!(base.take().expect("granule").page_size(), PageSize::Base);
        let order = GranuleOrder::new(21).expect("order");
        if let Ok(huge) = Slab::new(order, 1, PageSize::Huge) {
            assert_eq!(huge.take().expect("granule").page_size(), PageSize::Huge);
        }
    }

    /// A fresh anonymous mapping of `len` bytes, never touched.
    #[derive(Debug)]
    struct Mapping {
        base: NonNull<u8>,
        len: usize,
    }

    impl Mapping {
        fn new(len: usize) -> Self {
            let pages = crate::slab::PageSize::Base;
            Self { base: crate::sys::os::map_anonymous(len, pages).expect("map"), len }
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: this value mapped the range and is its only user.
            unsafe { crate::sys::os::unmap(self.base, self.len) }.expect("unmap");
        }
    }

    // SAFETY: the private anonymous mapping is readable, writable and
    // zeroed for `len` bytes, used only through this value, and stays put
    // until `drop` unmaps it.
    unsafe impl KernelSource for Mapping {
        fn as_ptr(&self) -> NonNull<u8> {
            self.base
        }
    }

    // SAFETY: as for `KernelSource` above.
    unsafe impl OpaqueSource for Mapping {
        fn capacity(&self) -> usize {
            self.len
        }
    }

    // SAFETY: the facts above cover this contract too: the memory is
    // mapped, initialised, and reached only through this value.
    unsafe impl crate::buf::MemorySource for Mapping {}

    /// A shared mapping of a file: memory another descriptor can change
    /// or truncate away, so only a [`KernelSource`].
    #[derive(Debug)]
    struct FileWindow {
        base: NonNull<u8>,
        len: usize,
    }

    impl FileWindow {
        fn new(file: &OwnedFd, len: usize) -> Self {
            use rustix::mm::{MapFlags, ProtFlags};
            let access = ProtFlags::READ | ProtFlags::WRITE;
            // SAFETY: a new mapping at an address the kernel chooses
            // replaces nothing that exists.
            let base = unsafe {
                rustix::mm::mmap(core::ptr::null_mut(), len, access, MapFlags::SHARED, file, 0)
            }
            .expect("map");
            Self { base: NonNull::new(base.cast()).expect("mapped"), len }
        }
    }

    impl Drop for FileWindow {
        fn drop(&mut self) {
            // SAFETY: this value mapped the range and is its only user.
            unsafe { crate::sys::os::unmap(self.base, self.len) }.expect("unmap");
        }
    }

    /// The whole of a [`FileWindow`], as a buffer.
    #[derive(Debug)]
    struct View<'w>(&'w FileWindow);

    // SAFETY: the window holds the mapping while the view borrows it, and
    // no Rust reference into the mapping is formed.
    unsafe impl KernelSource for View<'_> {
        fn as_ptr(&self) -> NonNull<u8> {
            self.0.base
        }
    }

    // SAFETY: as for `KernelSource` above.
    unsafe impl OpaqueSource for View<'_> {
        fn capacity(&self) -> usize {
            self.0.len
        }
    }

    /// Reads into (`read`) or writes from the whole of `window`, at the
    /// start of `target`.
    fn window_transfer<'w>(
        engine: &mut Engine<'_, View<'w>>,
        window: &'w FileWindow,
        target: std::os::fd::BorrowedFd<'_>,
        read: bool,
    ) -> TerminalOutcome {
        let mut buf = IoBuf::new(View(window));
        buf.set_len(window.len);
        let target = target.into();
        let op = if read {
            SyscallOp::Read { target, buf, offset: Some(0) }
        } else {
            SyscallOp::Write { target, buf, offset: Some(0) }
        };
        let _ticket = engine.submit(op).expect("submit");
        only(engine).outcome
    }

    /// The Native row for file mappings rests on this: a transfer through
    /// a shared mapping whose file was truncated under it fails with
    /// `EFAULT` instead of raising `SIGBUS`, both ways and on every
    /// primary (control: before the truncation the same transfers move the
    /// bytes).
    #[test]
    fn truncated_mappings_fail_transfers() {
        let len = rustix::param::page_size().checked_mul(2).expect("len");
        let size = u64::try_from(len).expect("size");
        for &backends in &ALL {
            let (file, other) = (memfd(), memfd());
            rustix::fs::ftruncate(&file, size).expect("size");
            rustix::fs::ftruncate(&other, size).expect("size");
            let window = FileWindow::new(&file, len);
            Engine::<View<'_>>::scope(&PCB, &config(backends), |engine| {
                for read in [false, true] {
                    let outcome = window_transfer(engine, &window, other.as_fd(), read);
                    assert_eq!(
                        outcome,
                        TerminalOutcome::Completed(u32::try_from(len).expect("len"))
                    );
                }
                // Half the window still backed: the transfer stops at the
                // fault and reports what it moved.
                rustix::fs::ftruncate(&file, size.checked_div(2).expect("half")).expect("half");
                for read in [false, true] {
                    let outcome = window_transfer(engine, &window, other.as_fd(), read);
                    let half = u32::try_from(len.checked_div(2).expect("half")).expect("len");
                    assert_eq!(
                        outcome,
                        TerminalOutcome::Completed(half),
                        "read {read} {backends:?}"
                    );
                }
                rustix::fs::ftruncate(&file, 0).expect("truncate");
                for read in [false, true] {
                    let outcome = window_transfer(engine, &window, other.as_fd(), read);
                    let TerminalOutcome::Failed { error, effect } = outcome else {
                        panic!(
                            "read {read} through a truncated mapping: {outcome:?} ({backends:?})"
                        );
                    };
                    assert_eq!(error.kind(), ErrorKind::BadAddress, "read {read} {backends:?}");
                    assert_eq!(
                        error.os_code(),
                        rustix::io::Errno::FAULT.raw_os_error(),
                        "read {read} {backends:?}"
                    );
                    assert_eq!(effect, FailureEffect::Uncertain, "read {read} {backends:?}");
                }
            })
            .expect("engine");
        }
    }

    /// A fault while copying a datagram out loses it: the kernel took it
    /// off the queue before copying (`udp_recvmsg`). So a `BadAddress`
    /// failure is uncertain even for `Recv`, whose other failures do
    /// nothing (control: the same datagram into a backed window arrives).
    #[test]
    fn faulted_receives_lose_the_datagram() {
        let len = rustix::param::page_size();
        for &backends in &POLLERS {
            let file = memfd();
            rustix::fs::ftruncate(&file, u64::try_from(len).expect("size")).expect("size");
            let window = FileWindow::new(&file, len);
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            sender.connect(receiver.local_addr().expect("addr")).expect("connect");
            Engine::<View<'_>>::scope(&PCB, &config(backends), |engine| {
                let mut receive = || {
                    let buf = IoBuf::new(View(&window));
                    let op = SyscallOp::Recv { target: receiver.as_fd().into(), buf };
                    let _ticket = engine.submit(op).expect("submit");
                    only(engine).outcome
                };
                assert_eq!(sender.send(b"styx").expect("send"), 4);
                assert_eq!(receive(), TerminalOutcome::Completed(4), "{backends:?}");

                rustix::fs::ftruncate(&file, 0).expect("truncate");
                assert_eq!(sender.send(b"styx").expect("send"), 4);
                let outcome = receive();
                let TerminalOutcome::Failed { error, effect } = outcome else {
                    panic!("receive into a truncated mapping: {outcome:?} ({backends:?})");
                };
                assert_eq!(error.kind(), ErrorKind::BadAddress, "{backends:?}");
                assert_eq!(effect, FailureEffect::Uncertain, "{backends:?}");
            })
            .expect("engine");
            receiver.set_nonblocking(true).expect("nonblocking");
            let gone = receiver.recv(&mut [0_u8; 8]).expect_err("the datagram is gone");
            assert_eq!(gone.kind(), std::io::ErrorKind::WouldBlock, "{backends:?}");
        }
    }

    /// One engine carries heap memory and a file window as one buffer set:
    /// each member transfers through its own address, comes back as its
    /// own type, and only the `Heap` regains the byte accessors (control:
    /// narrowing to the other member hands the buffer back unchanged).
    #[test]
    fn buffer_sets_carry_every_member() {
        type Buffers<'w> = crate::buffer_set![Heap, View<'w>];
        let len = rustix::param::page_size();
        let size = u64::try_from(len).expect("size");
        for &backends in &ALL {
            let (file, other) = (memfd(), memfd());
            rustix::fs::ftruncate(&file, size).expect("size");
            let window = FileWindow::new(&file, len);
            Engine::<Buffers<'_>>::scope(&PCB, &config(backends), |engine| {
                let mut buf = IoBuf::new(Heap::new(8));
                buf.fill_from(b"obol");
                let buf = buf.widen::<Buffers<'_>, _>();
                let op = SyscallOp::Write { target: other.as_fd().into(), buf, offset: Some(0) };
                let _ticket = engine.submit(op).expect("submit");
                let completion = only(engine);
                assert_eq!(completion.outcome, TerminalOutcome::Completed(4), "{backends:?}");
                let Done::Write(buf) = completion.done else { panic!("{:?}", completion.done) };
                let Err(buf) = buf.narrow::<View<'_>, _>() else { panic!("a `Heap` is no view") };
                let Ok(buf) = buf.narrow::<Heap, _>() else { panic!("a `Heap` is a `Heap`") };
                assert_eq!(buf.as_slice(), b"obol");

                let mut buf = IoBuf::new(View(&window));
                buf.set_len(4);
                let buf = buf.widen::<Buffers<'_>, _>();
                let op = SyscallOp::Read { target: other.as_fd().into(), buf, offset: Some(0) };
                let _ticket = engine.submit(op).expect("submit");
                let completion = only(engine);
                assert_eq!(completion.outcome, TerminalOutcome::Completed(4), "{backends:?}");
                let Done::Read(buf) = completion.done else { panic!("{:?}", completion.done) };
                let Err(buf) = buf.narrow::<Heap, _>() else { panic!("a view is no `Heap`") };
                assert_eq!(buf.len(), 4);
                let Ok(buf) = buf.narrow::<View<'_>, _>() else { panic!("a view is a view") };
                assert_eq!(buf.into_source().0.base, window.base);
            })
            .expect("engine");
            let mut bytes = [0_u8; 4];
            assert_eq!(rustix::io::pread(&file, &mut bytes, 0).expect("pread"), 4);
            assert_eq!(&bytes, b"obol", "{backends:?}");
        }
    }

    /// io_uring takes a 32-bit length, so advice for more is rejected
    /// rather than cut short (4 GiB and a page would become one page).
    #[test]
    fn mem_advise_rejects_more_than_u32_bytes() {
        let len = usize::try_from(1_u64 << 32_u32)
            .ok()
            .and_then(|len| len.checked_add(rustix::param::page_size()))
            .expect("64-bit");
        for &backends in &ALL {
            Engine::<Mapping>::scope(&PCB, &config(backends), |engine| {
                let buf = IoBuf::new(Mapping::new(len));
                let rejected = engine
                    .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed })
                    .expect_err("past u32::MAX");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                assert_eq!(engine.in_flight(), 0);
            })
            .expect("engine");
        }
    }

    /// A cancelled `DontNeed` never ran and leaves the bytes; one that
    /// completed first emptied them. Either way the buffer comes back.
    #[test]
    fn mem_advise_cancel_returns_the_buffer() {
        for &backends in &ALL {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                for _ in 0..50 {
                    let mut buf = IoBuf::new(slab.take().expect("granule"));
                    buf.fill_from(b"obol");
                    let advice = Advice::DontNeed;
                    let ticket =
                        engine.submit(SyscallOp::MemAdvise { buf, advice }).expect("submit");
                    let _canceling = engine.cancel(ticket);
                    let done = only(engine);
                    let Done::MemAdvise(buf) = done.done else { panic!("not the operation") };
                    if done.outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect) {
                        assert_eq!(buf.as_slice(), b"obol", "a cancelled advice never ran");
                    } else {
                        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                        assert_eq!(buf.as_slice(), [0; 4]);
                    }
                    assert_eq!(engine.in_flight(), 0);
                }
            })
            .expect("engine");
        }
    }

    use core::num::NonZeroU32;

    /// A reservation of four 64 KiB granules.
    fn reservation() -> Reservation {
        Reservation::new(crate::slab::GranuleOrder::new(16).expect("order"), 4).expect("reserve")
    }

    const fn granules(region: VmId, first: u32, count: u32) -> VmRange {
        VmRange { region, first, count: NonZeroU32::new(count).expect("count") }
    }

    /// Submits a commit, decommit or unmap of `range` and returns its
    /// outcome.
    fn change<'e, A: crate::state::Access>(
        engine: &mut Engine<'e, VmSlice<'_, A>>,
        range: VmRange<'e>,
        change: Change,
    ) -> TerminalOutcome {
        let op = match change {
            Change::Commit => SyscallOp::VmCommit { range },
            Change::Decommit => SyscallOp::VmDecommit { range },
            Change::Unmap => SyscallOp::MemUnmap { range },
            // A map names its file: `map` submits it.
            Change::Map => {
                let error = Error::new(ErrorKind::InvalidInput);
                return TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect };
            }
        };
        let _ticket = engine.submit(op).expect("submit");
        let done = only(engine);
        core::assert_matches!(
            done.done,
            Done::VmCommit | Done::VmDecommit | Done::MemUnmap,
            "a change of granules completes as one"
        );
        done.outcome
    }

    #[test]
    fn reservations_commit_and_decommit_granules() {
        for &backends in &ALL {
            let reservation = reservation();
            Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                assert!(reservation.take(0).is_none(), "reserved only");
                let commit = granules(id, 0, 2);
                assert_eq!(change(engine, commit, Change::Commit), TerminalOutcome::Completed(0));
                assert!(reservation.is_committed(1) && !reservation.is_committed(2));

                let mut slice = IoBuf::new(reservation.take(0).expect("committed"));
                assert!(slice.as_slice().is_empty() && slice.capacity() == 1 << 16);
                slice.fill_from(&vec![7; 1 << 16]);
                assert!(reservation.take(0).is_none(), "taken");
                // A held granule cannot lose its memory.
                let held = SyscallOp::VmDecommit { range: granules(id, 0, 2) };
                let refused = engine.submit(held).expect_err("held by a slice");
                assert_eq!(refused.error.kind(), ErrorKind::Busy);
                drop(slice);

                let decommit = granules(id, 0, 2);
                assert_eq!(
                    change(engine, decommit, Change::Decommit),
                    TerminalOutcome::Completed(0)
                );
                assert!(reservation.take(0).is_none(), "decommitted");
                let commit = granules(id, 0, 1);
                assert_eq!(change(engine, commit, Change::Commit), TerminalOutcome::Completed(0));
                let mut slice = IoBuf::new(reservation.take(0).expect("committed again"));
                slice.fill_from(&[]);
                let address = slice.raw_parts().0.as_ptr().cast_const();
                // SAFETY: the granule is committed and held by `slice`.
                let first = unsafe { address.read() };
                assert_eq!(first, 0, "the old bytes are gone");
            })
            .expect("engine");
        }
    }

    #[test]
    fn reservations_refuse_changes_that_cannot_start() {
        for &backends in &ALL {
            refuses_changes_that_cannot_start(backends);
        }
        // Without workers nothing commits; the pool is then off, so only
        // the pollers remain.
        for &backends in &POLLERS {
            let idle = reservation();
            let config = config(backends).with_workers(0);
            Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                let id = engine.register_reservation(&idle).expect("register");
                let op = SyscallOp::VmCommit { range: granules(id, 0, 1) };
                assert_eq!(
                    engine.submit(op).expect_err("no pool").error.kind(),
                    ErrorKind::Unsupported
                );
                assert!(!idle.is_committed(0), "a rejected commit changes nothing");
            })
            .expect("engine");
        }
    }

    fn refuses_changes_that_cannot_start(backends: BackendMask) {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let cases = [
                (SyscallOp::VmDecommit { range: granules(id, 0, 1) }, ErrorKind::InvalidInput),
                (SyscallOp::VmCommit { range: granules(id, 3, 2) }, ErrorKind::InvalidInput),
                (SyscallOp::VmCommit { range: granules(id, u32::MAX, 1) }, ErrorKind::InvalidInput),
                (
                    SyscallOp::VmCommit { range: granules(VmId::new(1, 0), 0, 1) },
                    ErrorKind::BadDescriptor,
                ),
            ];
            for (op, kind) in cases {
                let refused = engine.submit(op).expect_err("refused");
                assert_eq!(refused.error.kind(), kind);
            }
            // While one commit is in flight, an overlapping one waits.
            let _ticket =
                engine.submit(SyscallOp::VmCommit { range: granules(id, 0, 2) }).expect("submit");
            let overlapping = SyscallOp::VmCommit { range: granules(id, 1, 1) };
            assert_eq!(
                engine.submit(overlapping).expect_err("changing").error.kind(),
                ErrorKind::Busy
            );
            assert!(reservation.take(0).is_none(), "changing");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let again = SyscallOp::VmCommit { range: granules(id, 0, 1) };
            assert_eq!(
                engine.submit(again).expect_err("committed").error.kind(),
                ErrorKind::InvalidInput
            );
        })
        .expect("engine");
    }

    #[test]
    fn reservation_tables_fill_up() {
        for &backends in &ALL {
            let (first, second) = (reservation(), reservation());
            let config = config(backends).with_registered_reservations(1);
            Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                engine.register_reservation(&first).expect("room for one");
                let full = engine.register_reservation(&second).expect_err("full");
                assert_eq!(full.kind(), ErrorKind::Busy);
            })
            .expect("engine");
        }
    }

    /// Q6, both sides against the kernel: by default a commit maps every
    /// page before it completes; with `LAZY_COMMIT` it only allows access.
    #[test]
    fn commits_populate_unless_lazy() {
        for (quirks, populated) in [(Quirks::empty(), true), (Quirks::LAZY_COMMIT, false)] {
            for &backends in &ALL {
                let reservation = reservation();
                let config = config(backends).with_quirks(quirks);
                Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                    let id = engine.register_reservation(&reservation).expect("register");
                    let commit = granules(id, 2, 2);
                    assert_eq!(
                        change(engine, commit, Change::Commit),
                        TerminalOutcome::Completed(0)
                    );
                    for index in [2, 3] {
                        let slice = IoBuf::new(reservation.take(index).expect("committed"));
                        let address = slice.raw_parts().0.as_ptr().cast_const();
                        assert_eq!(resident(address), populated, "{quirks:?}");
                    }
                })
                .expect("engine");
            }
        }
    }

    /// Committed granules carry real transfers, committed both ways: a
    /// write from one granule and a read back into another.
    #[test]
    fn committed_granules_carry_transfers() {
        let pattern: Vec<u8> = (0..1_u32 << 16).map(|i| (i % 251).to_le_bytes()[0]).collect();
        for quirks in [Quirks::empty(), Quirks::LAZY_COMMIT] {
            for &backends in &ALL {
                let reservation = reservation();
                let file = memfd();
                let config = config(backends).with_quirks(quirks);
                Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                    let id = engine.register_reservation(&reservation).expect("register");
                    let outcome = change(engine, granules(id, 0, 2), Change::Commit);
                    assert_eq!(outcome, TerminalOutcome::Completed(0));
                    let mut source = IoBuf::new(reservation.take(0).expect("committed"));
                    source.fill_from(&pattern);
                    let write = SyscallOp::Write {
                        target: file.as_fd().into(),
                        buf: source,
                        offset: Some(0),
                    };
                    let _ticket = engine.submit(write).expect("submit");
                    let done = only(engine);
                    assert_eq!(done.outcome, TerminalOutcome::Completed(1 << 16), "{quirks:?}");
                    drop(done);

                    let sink = IoBuf::new(reservation.take(1).expect("committed"));
                    let read =
                        SyscallOp::Read { target: file.as_fd().into(), buf: sink, offset: Some(0) };
                    let _ticket = engine.submit(read).expect("submit");
                    let done = only(engine);
                    assert_eq!(done.outcome, TerminalOutcome::Completed(1 << 16), "{quirks:?}");
                    let Done::Read(sink) = done.done else { panic!("not a read") };
                    assert!(sink.as_slice() == pattern.as_slice(), "{quirks:?} {backends:?}");
                })
                .expect("engine");
            }
        }
    }

    /// Leaving the scope with changes in flight cancels them and waits for
    /// each to end: no granule stays changing.
    #[test]
    fn teardown_ends_changes_in_flight() {
        for &backends in &ALL {
            let reservation = reservation();
            Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let outcome = change(engine, granules(id, 2, 2), Change::Commit);
                assert_eq!(outcome, TerminalOutcome::Completed(0));
                let commit = SyscallOp::VmCommit { range: granules(id, 0, 2) };
                let decommit = SyscallOp::VmDecommit { range: granules(id, 2, 2) };
                let _first = engine.submit(commit).expect("submit");
                let _second = engine.submit(decommit).expect("submit");
                assert_eq!(engine.in_flight(), 2);
            })
            .expect("engine");
            let two = NonZeroU32::new(2).expect("two");
            for change in [Change::Commit, Change::Decommit] {
                for first in [0, 2] {
                    let state = reservation.core().check(first, two, change);
                    let busy = state.as_ref().is_err_and(|error| error.kind() == ErrorKind::Busy);
                    assert!(!busy, "granules {first}.. still changing ({backends:?})");
                }
            }
            // Teardown cancels both, so each either ran or not, as a whole.
            for first in [0, 2] {
                let second = first + 1;
                assert_eq!(reservation.is_committed(first), reservation.is_committed(second));
            }
        }
    }

    #[test]
    fn cancelled_changes_leave_granules_as_they_were() {
        for &backends in &ALL {
            let reservation = reservation();
            Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                for _ in 0..50 {
                    let range = granules(id, 0, 4);
                    let ticket = engine.submit(SyscallOp::VmCommit { range }).expect("submit");
                    let _canceling = engine.cancel(ticket);
                    let outcome = only(engine).outcome;
                    let committed = outcome == TerminalOutcome::Completed(0);
                    let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                    assert!(committed || stopped, "{outcome:?}");
                    assert_eq!(reservation.is_committed(3), committed);
                    if !committed {
                        continue;
                    }
                    let ticket = engine.submit(SyscallOp::VmDecommit { range }).expect("submit");
                    let _canceling = engine.cancel(ticket);
                    let outcome = only(engine).outcome;
                    let decommitted = outcome == TerminalOutcome::Completed(0);
                    let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                    assert!(decommitted || stopped, "{outcome:?}");
                    assert_eq!(reservation.is_committed(3), !decommitted);
                    if !decommitted {
                        let outcome = change(engine, range, Change::Decommit);
                        assert_eq!(outcome, TerminalOutcome::Completed(0));
                    }
                }
            })
            .expect("engine");
        }
    }

    const GRANULE: usize = 1 << 16;

    /// A reservation of four 64 KiB granules that may map files.
    /// [`config`] for maps: with Q7, which changes nothing where the
    /// kernel names mappings, and lets this one map where it does not
    /// (`maps_need_names_or_q7` checks the default).
    fn mapping(backends: BackendMask) -> Config {
        config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES)
    }

    fn kernel_only() -> Reservation<KernelOnly> {
        let order = crate::slab::GranuleOrder::new(16).expect("order");
        Reservation::with_access(order, 4).expect("reserve")
    }

    /// A memfd of two granules: the first all `0x5a`, the second zero.
    fn mappable() -> File {
        let file = File::from(memfd());
        let len = u64::try_from(2 * GRANULE).expect("len");
        file.set_len(len).expect("size");
        file.write_all_at(&vec![0x5a; GRANULE], 0).expect("fill");
        file
    }

    /// Maps `file` from `offset` into `range` and returns the outcome.
    fn map<'e, A: crate::state::Access>(
        engine: &mut Engine<'e, VmSlice<'_, A>>,
        file: &impl AsFd,
        offset: u64,
        range: VmRange<'e>,
    ) -> TerminalOutcome {
        let op = SyscallOp::MemMap { target: file.as_fd().into(), offset, range, vouch: None };
        let _ticket = engine.submit(op).expect("submit");
        let done = only(engine);
        core::assert_matches!(done.done, Done::MemMap, "a map completes as one");
        done.outcome
    }

    /// A mapped file's granules carry transfers both ways: the kernel
    /// reads the file through them and writes it through them. A taken
    /// granule is not unmapped; unmapping reserves the granules again.
    #[test]
    fn files_map_into_kernel_only_granules() {
        for &backends in &ALL {
            let (reservation, file, sink) = (kernel_only(), mappable(), File::from(memfd()));
            Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
                assert!(reservation.is_committed(1) && !reservation.is_committed(2));
                let whole = u32::try_from(GRANULE).expect("granule");

                let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
                first.set_len(GRANULE);
                let target = sink.as_fd().into();
                let write = SyscallOp::Write { target, buf: first, offset: Some(0) };
                let _ticket = engine.submit(write).expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
                let Done::Write(held) = done.done else { panic!("a write") };
                let mut copied = vec![0; GRANULE];
                sink.read_exact_at(&mut copied, 0).expect("read");
                assert!(copied.iter().all(|&byte| byte == 0x5a), "read through the mapping");

                let second = IoBuf::new(reservation.take(1).expect("mapped"));
                let read = SyscallOp::Read { target, buf: second, offset: Some(0) };
                let _ticket = engine.submit(read).expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(whole));
                let at = u64::try_from(GRANULE).expect("offset");
                file.read_exact_at(&mut copied, at).expect("read");
                assert!(copied.iter().all(|&byte| byte == 0x5a), "written through the mapping");

                let busy = engine.submit(SyscallOp::MemUnmap { range }).expect_err("taken");
                assert_eq!(busy.error.kind(), ErrorKind::Busy);
                drop(held);
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
                // Reserved again, as a commit sees.
                assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// What a map cannot start on is refused with the operation back, and
    /// the granules stay as they were.
    #[test]
    fn maps_refuse_what_cannot_start() {
        for &backends in &ALL {
            let (reservation, file) = (kernel_only(), mappable());
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 1);
                let page = u64::try_from(crate::sys::os::page_size()).expect("page");
                let cases = [
                    (file.as_fd(), 1, range, ErrorKind::InvalidInput),
                    (file.as_fd(), u64::MAX - page + 1, range, ErrorKind::InvalidInput),
                    (file.as_fd(), 0, granules(id, 3, 2), ErrorKind::InvalidInput),
                    // A socket's mapping may wait on its driver: no backend
                    // takes it.
                    (socket.as_fd(), 0, range, ErrorKind::Unsupported),
                ];
                for (target, offset, range, kind) in cases {
                    let op =
                        SyscallOp::MemMap { target: target.into(), offset, range, vouch: None };
                    let refused = engine.submit(op).expect_err("refused");
                    assert_eq!(refused.error.kind(), kind, "{:?}", refused.op);
                }
                let reserved =
                    engine.submit(SyscallOp::MemUnmap { range }).expect_err("nothing mapped");
                assert_eq!(reserved.error.kind(), ErrorKind::InvalidInput);
                assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
                let decommit = SyscallOp::VmDecommit { range };
                let mapped = engine.submit(decommit).expect_err("a file, not committed memory");
                assert_eq!(mapped.error.kind(), ErrorKind::InvalidInput);
            })
            .expect("engine");
        }
    }

    /// Write and shrink seals: what a read-only view needs.
    const SEALED: rustix::fs::SealFlags =
        rustix::fs::SealFlags::WRITE.union(rustix::fs::SealFlags::SHRINK);

    /// A memfd of two granules, the first all `0x5a`, then sealed with
    /// `seals`.
    fn sealed(seals: rustix::fs::SealFlags) -> File {
        let flags = rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING;
        let file = File::from(rustix::fs::memfd_create("charon-test", flags).expect("memfd"));
        file.set_len(u64::try_from(2 * GRANULE).expect("len")).expect("size");
        file.write_all_at(&vec![0x5a; GRANULE], 0).expect("fill");
        rustix::fs::fcntl_add_seals(&file, seals).expect("seal");
        file
    }

    /// A reservation of four 64 KiB granules that maps sealed memfds
    /// read-only.
    fn read_only() -> Reservation<ReadOnly> {
        let order = crate::slab::GranuleOrder::new(16).expect("order");
        Reservation::with_access(order, 4).expect("reserve")
    }

    /// A read-only view maps a sealed memfd: user code reads it and the
    /// kernel sends from it, but nothing that would write it starts: a
    /// read or receive into it, submitted, staged or chained, or a commit
    /// of anonymous memory. Each comes back intact.
    #[test]
    fn read_only_views_map_sealed_memfds() {
        for &backends in &ALL {
            let (reservation, file, sink) = (read_only(), sealed(SEALED), memfd());
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
                let target = engine.register(sink.try_clone().expect("dup")).expect("register");

                let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
                first.set_len(GRANULE);
                assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
                let write = SyscallOp::Write { target: target.into(), buf: first, offset: Some(0) };
                let _ticket = engine.submit(write).expect("submit");
                let done = only(engine);
                let whole = u32::try_from(GRANULE).expect("granule");
                assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
                assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));
                let Done::Write(first) = done.done else { panic!("a write") };

                // Advice that would make the view writable is refused;
                // dropping the pages only drops the mapping.
                let advise =
                    SyscallOp::MemAdvise { buf: first.reset(), advice: Advice::PopulateWrite };
                let refused = engine.submit(advise).expect_err("a read-only view");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::MemAdvise { buf, .. } = refused.op else { panic!("the advice") };
                let ticket = engine
                    .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed })
                    .expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                let Done::MemAdvise(first) = done.done else { panic!("the advice") };
                drop(ticket);
                let first = first.reset();
                assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file keeps them");

                let buf = IoBuf::new(reservation.take(1).expect("mapped"));
                let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
                let refused = engine.submit(read).expect_err("the kernel would write it");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::Read { buf, .. } = refused.op else { panic!("the read") };
                let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
                let refused = engine.queue(read).expect_err("staged too");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::Read { buf, .. } = refused.op else { panic!("the read") };
                let buf = if backends == URING {
                    let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
                    let refused = engine.submit_chain([read]).expect_err("chained too");
                    assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                    let [SyscallOp::Read { buf, .. }] = refused.ops else { panic!("the read") };
                    buf
                } else {
                    buf
                };
                let recv = SyscallOp::Recv { target: socket.as_fd().into(), buf };
                let received = engine.submit(recv).expect_err("a receive writes it too");
                // The pool takes no socket, which routing finds first.
                let kind =
                    if backends == POOL { ErrorKind::Unsupported } else { ErrorKind::InvalidInput };
                assert_eq!(received.error.kind(), kind);
                assert_eq!(engine.in_flight(), 0);
                assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));

                let commit = SyscallOp::VmCommit { range: granules(id, 2, 1) };
                let refused = engine.submit(commit).expect_err("no anonymous memory");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                assert!(!reservation.is_committed(2));
                drop((first, received));
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            })
            .expect("engine");
        }
    }

    /// A read-only view populates at map time: a hole in the file gets its
    /// page then, so later loads never fault for want of memory (`MemorySource`
    /// on `VmSlice` rests on it). The file's allocated blocks grow by the
    /// hole's size during the map (control: before it they cover only the
    /// written granule).
    #[test]
    fn read_only_views_fill_holes_at_map() {
        let blocks = |file: &File| rustix::fs::fstat(file).expect("fstat").st_blocks;
        let granule_blocks = i64::try_from(GRANULE / 512).expect("blocks");
        for &backends in &ALL {
            let (reservation, file) = (read_only(), sealed(SEALED));
            assert_eq!(blocks(&file), granule_blocks, "only the written granule {backends:?}");
            Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 1);
                let offset = u64::try_from(GRANULE).expect("offset");
                assert_eq!(map(engine, &file, offset, range), TerminalOutcome::Completed(0));
                let filled = granule_blocks.checked_mul(2).expect("blocks");
                assert_eq!(blocks(&file), filled, "the hole got its pages {backends:?}");
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// A read-only view maps only a memfd sealed against writing and
    /// shrinking that reaches the whole range; anything else is refused
    /// with the operation back, and the granules stay reserved.
    #[test]
    fn read_only_views_refuse_unsealed_files() {
        use rustix::fs::SealFlags;
        let short = sealed(SealFlags::empty());
        short.set_len(u64::try_from(GRANULE).expect("len")).expect("shrink");
        rustix::fs::fcntl_add_seals(&short, SEALED).expect("seal");
        // Not a memfd: `F_GET_SEALS` is `EINVAL`.
        let regular = File::open(std::env::current_exe().expect("exe")).expect("open");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let files = [
            sealed(SealFlags::empty()),
            sealed(SealFlags::WRITE),
            sealed(SealFlags::SHRINK),
            // Writable mappings made before it stay writable.
            sealed(SealFlags::FUTURE_WRITE | SealFlags::SHRINK),
            short,
            regular,
        ];
        for &backends in &ALL {
            let reservation = read_only();
            Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                let targets = files.iter().map(AsFd::as_fd).chain([socket.as_fd()]);
                for (case, target) in targets.enumerate() {
                    let op =
                        SyscallOp::MemMap { target: target.into(), offset: 0, range, vouch: None };
                    let refused = engine.submit(op).expect_err("refused");
                    assert_eq!(refused.error.kind(), ErrorKind::InvalidInput, "case {case}");
                    core::assert_matches!(refused.op, SyscallOp::MemMap { .. });
                }
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
                let ok = sealed(SEALED);
                assert_eq!(map(engine, &ok, 0, range), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// Maps `file` from `offset` into `range` on the caller's word and
    /// returns the outcome.
    fn map_vouched<'e, A: crate::state::Access>(
        engine: &mut Engine<'e, VmSlice<'_, A>>,
        file: &impl AsFd,
        offset: u64,
        range: VmRange<'e>,
    ) -> TerminalOutcome {
        // SAFETY: each test's file is its own; nothing but the
        // reservation's slices reads, writes or shrinks it while the
        // granules map it.
        let vouch = Some(unsafe { crate::vm::Vouch::new() });
        let op = SyscallOp::MemMap { target: file.as_fd().into(), offset, range, vouch };
        let _ticket = engine.submit(op).expect("submit");
        let done = only(engine);
        core::assert_matches!(done.done, Done::MemMap, "a map completes as one");
        done.outcome
    }

    /// A reservation of four 64 KiB granules of anonymous memory, which
    /// maps a file only on the caller's word.
    fn read_write() -> Reservation {
        let order = crate::slab::GranuleOrder::new(16).expect("order");
        Reservation::new(order, 4).expect("reserve")
    }

    /// On the caller's word, a `ReadWrite` reservation maps any regular
    /// file readable and writable: user code reads the file's bytes and
    /// its stores reach the file; the kernel sends from the view. Without
    /// the word the map is refused, the operation back intact. Unmapping
    /// reserves the granules again, so they commit anonymous memory.
    #[test]
    fn vouched_views_read_and_write_files() {
        for &backends in &ALL {
            let (reservation, file, sink) = (read_write(), mappable(), memfd());
            Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                let op = SyscallOp::MemMap {
                    target: file.as_fd().into(),
                    offset: 0,
                    range,
                    vouch: None,
                };
                let refused = engine.submit(op).expect_err("no word");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                core::assert_matches!(refused.op, SyscallOp::MemMap { vouch: None, .. });
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
                // An unmap of anonymous memory: busy while a slice holds
                // it, invalid once given back.
                let third = granules(id, 2, 1);
                assert_eq!(change(engine, third, Change::Commit), TerminalOutcome::Completed(0));
                let held = reservation.take(2).expect("committed");
                let unmap = SyscallOp::MemUnmap { range: third };
                assert_eq!(engine.submit(unmap).expect_err("taken").error.kind(), ErrorKind::Busy);
                drop(held);
                let unmap = SyscallOp::MemUnmap { range: third };
                let anonymous = engine.submit(unmap).expect_err("no file");
                assert_eq!(anonymous.error.kind(), ErrorKind::InvalidInput);

                assert_eq!(map_vouched(engine, &file, 0, range), TerminalOutcome::Completed(0));
                let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
                first.set_len(GRANULE);
                assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
                let mut second = IoBuf::new(reservation.take(1).expect("mapped"));
                second.set_len(GRANULE);
                second.as_mut_slice().fill(0xa5);

                let target = engine.register(sink.try_clone().expect("dup")).expect("register");
                let write = SyscallOp::Write { target: target.into(), buf: first, offset: Some(0) };
                let _ticket = engine.submit(write).expect("submit");
                let done = only(engine);
                let whole = u32::try_from(GRANULE).expect("granule");
                assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
                assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));

                let busy = engine.submit(SyscallOp::MemUnmap { range }).expect_err("taken");
                assert_eq!(busy.error.kind(), ErrorKind::Busy);
                drop((done, second));
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
                let mut stored = vec![0; GRANULE];
                let at = u64::try_from(GRANULE).expect("offset");
                file.read_exact_at(&mut stored, at).expect("read");
                assert!(stored.iter().all(|&byte| byte == 0xa5), "stores reach the file");
                assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// On the caller's word, a `ReadOnly` reservation maps a file that is
    /// not sealed, read-only: user code reads it, and nothing that would
    /// write it starts.
    #[test]
    fn vouched_read_only_views_map_unsealed_files() {
        for &backends in &ALL {
            let (reservation, file, source) = (read_only(), mappable(), memfd());
            Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                assert_eq!(map_vouched(engine, &file, 0, range), TerminalOutcome::Completed(0));
                let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
                first.set_len(GRANULE);
                assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
                assert_eq!(first.protection(), Protection::ReadOnly);
                let buf = IoBuf::new(reservation.take(1).expect("mapped"));
                let read = SyscallOp::Read { target: source.as_fd().into(), buf, offset: Some(0) };
                let refused = engine.submit(read).expect_err("the kernel would write it");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                drop((first, refused));
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// A view on the caller's word populates at map time, for reading
    /// only: a hole in the file gets its page, so later loads never fault
    /// for want of memory, and the file's modification time stays as it
    /// was (populating for writing would change it, and allocate blocks a
    /// failed map could not give back). Control: before the map the
    /// file's blocks cover only the written granule.
    #[test]
    fn vouched_views_fill_holes_at_map() {
        let stat = |file: &File| rustix::fs::fstat(file).expect("fstat");
        let granule_blocks = i64::try_from(GRANULE / 512).expect("blocks");
        for &backends in &ALL {
            let (reservation, file) = (read_write(), mappable());
            let before = stat(&file);
            assert_eq!(before.st_blocks, granule_blocks, "only the written granule {backends:?}");
            Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 1);
                let offset = u64::try_from(GRANULE).expect("offset");
                assert_eq!(
                    map_vouched(engine, &file, offset, range),
                    TerminalOutcome::Completed(0)
                );
                let after = stat(&file);
                let filled = granule_blocks.checked_mul(2).expect("blocks");
                assert_eq!(after.st_blocks, filled, "the hole got its pages {backends:?}");
                let times = |s: &rustix::fs::Stat| (s.st_mtime, s.st_mtime_nsec);
                assert_eq!(times(&after), times(&before), "nothing was written {backends:?}");
                assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// A view on the caller's word still needs a regular file that
    /// reaches the whole range; a file the system refuses to map writable
    /// (opened read-only) fails with no effect. The granules stay
    /// reserved either way.
    #[test]
    fn vouched_views_refuse_what_cannot_back_them() {
        let short = mappable();
        short.set_len(u64::try_from(GRANULE).expect("len")).expect("shrink");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let exe = std::env::current_exe().expect("exe");
        let read_only_file = File::open(&exe).expect("open");
        assert!(
            read_only_file.metadata().expect("stat").len()
                >= u64::try_from(2 * GRANULE).expect("len"),
            "the test binary covers the range"
        );
        for &backends in &ALL {
            let reservation = read_write();
            Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                for (case, target) in [short.as_fd(), socket.as_fd()].into_iter().enumerate() {
                    // SAFETY: the map is refused before anything is mapped.
                    let vouch = Some(unsafe { crate::vm::Vouch::new() });
                    let op = SyscallOp::MemMap { target: target.into(), offset: 0, range, vouch };
                    let refused = engine.submit(op).expect_err("refused");
                    assert_eq!(refused.error.kind(), ErrorKind::InvalidInput, "case {case}");
                }
                let outcome = map_vouched(engine, &read_only_file, 0, range);
                core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. },
                    "{outcome:?}"
                );
                assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
                assert_eq!(
                    map_vouched(engine, &mappable(), 0, range),
                    TerminalOutcome::Completed(0)
                );
            })
            .expect("engine");
        }
    }

    /// The kernel behaviour a read-only view's `MemorySource` rests on: a
    /// memfd sealed against writing refuses writes and writable shared
    /// mappings, and one sealed against shrinking keeps its size; a
    /// read-only shared mapping of it cannot be made writable; and the
    /// write seal cannot be added while a writable shared mapping exists.
    #[test]
    fn sealed_memfds_refuse_writes_and_shrinking() {
        use rustix::io::Errno;
        use rustix::mm::{MapFlags, MprotectFlags, ProtFlags};
        let file = sealed(SEALED);
        let len = 2 * GRANULE;
        let write = ProtFlags::READ | ProtFlags::WRITE;
        // SAFETY: a new mapping where the kernel chooses replaces nothing.
        let writable = unsafe {
            rustix::mm::mmap(core::ptr::null_mut(), len, write, MapFlags::SHARED, &file, 0)
        };
        assert_eq!(writable.expect_err("sealed"), Errno::PERM);
        assert_eq!(
            file.write_at(b"x", 0).expect_err("sealed").raw_os_error(),
            Some(Errno::PERM.raw_os_error())
        );
        let shorter = u64::try_from(GRANULE).expect("len");
        assert_eq!(
            file.set_len(shorter).expect_err("sealed").raw_os_error(),
            Some(Errno::PERM.raw_os_error())
        );
        // Punching a hole would take pages away as a shrink does.
        let punch = rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE;
        let punched = rustix::fs::fallocate(&file, punch, 0, shorter);
        assert_eq!(punched.expect_err("sealed"), Errno::PERM);
        let open = sealed(rustix::fs::SealFlags::empty());
        rustix::fs::fallocate(&open, punch, 0, shorter).expect("unsealed, it punches");
        let read = ProtFlags::READ;
        // SAFETY: as above.
        let view = unsafe {
            rustix::mm::mmap(core::ptr::null_mut(), len, read, MapFlags::SHARED, &file, 0)
        }
        .expect("a read-only view");
        // SAFETY: `view` is the mapping just made, which nothing refers to.
        let upgrade =
            unsafe { rustix::mm::mprotect(view, len, MprotectFlags::READ | MprotectFlags::WRITE) };
        assert_eq!(upgrade.expect_err("stays read-only"), Errno::ACCESS);
        // SAFETY: as above; nothing refers to it.
        unsafe { rustix::mm::munmap(view, len) }.expect("unmap");

        let open = sealed(rustix::fs::SealFlags::empty());
        // SAFETY: as above.
        let mapped = unsafe {
            rustix::mm::mmap(core::ptr::null_mut(), len, write, MapFlags::SHARED, &open, 0)
        }
        .expect("writable while unsealed");
        let busy = rustix::fs::fcntl_add_seals(&open, rustix::fs::SealFlags::WRITE);
        assert_eq!(busy.expect_err("mapped writable"), Errno::BUSY);
        // SAFETY: as above.
        unsafe { rustix::mm::munmap(mapped, len) }.expect("unmap");
        rustix::fs::fcntl_add_seals(&open, rustix::fs::SealFlags::WRITE).expect("unmapped");
    }

    /// A reservation user code reads and writes maps no file.
    #[test]
    fn read_write_reservations_refuse_files() {
        let (reservation, file) = (reservation(), mappable());
        Engine::<VmSlice<'_>>::scope(&PCB, &mapping(POOL), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let op =
                SyscallOp::MemMap { target: file.as_fd().into(), offset: 0, range, vouch: None };
            let refused = engine.submit(op).expect_err("refused");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }

    /// A file the system refuses to map (shared and writable, opened
    /// read-only: `EACCES`) fails with no effect, before anything moves:
    /// the granules are reserved and map the next file.
    #[test]
    fn refused_files_leave_granules_reserved() {
        for &backends in &ALL {
            let (reservation, file) = (kernel_only(), mappable());
            let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file));
            let read_only = File::open(path).expect("reopen read-only");
            Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                let TerminalOutcome::Failed { error, effect } = map(engine, &read_only, 0, range)
                else {
                    panic!("a read-only file maps only read-only");
                };
                assert_eq!(error.os_code(), rustix::io::Errno::ACCESS.raw_os_error());
                assert_eq!(effect, FailureEffect::NoEffect);
                assert!(!reservation.is_committed(0));
                assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
            })
            .expect("engine");
        }
    }

    /// Cancelling a map or unmap stops it only before it starts, leaving
    /// the granules as they were; either way they end as the outcome says.
    /// By default the pool maps only where a map refused at the limit of
    /// mappings can leave its granules reserved: where the reservation's
    /// mapping can be named. Elsewhere a map is refused at submit, the
    /// operation intact, unless Q7 accepts losing granules at the limit.
    #[test]
    fn maps_need_names_or_q7() {
        let names = crate::sys::os::names();
        for &backends in &ALL {
            for (quirks, maps) in [(Quirks::empty(), names), (Quirks::MAP_MAY_LOSE_GRANULES, true)]
            {
                let (reservation, file) = (kernel_only(), mappable());
                let config = config(backends).with_quirks(quirks);
                Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &config, |engine| {
                    assert_eq!(engine.supports(SyscallOpKind::MemMap), maps, "{quirks:?}");
                    let id = engine.register_reservation(&reservation).expect("register");
                    let range = granules(id, 0, 1);
                    if maps {
                        assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
                        return;
                    }
                    let op = SyscallOp::MemMap {
                        target: file.as_fd().into(),
                        offset: 0,
                        range,
                        vouch: None,
                    };
                    let refused = engine.submit(op).expect_err("no names");
                    assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
                    core::assert_matches!(refused.op, SyscallOp::MemMap { .. }, "handed back");
                    assert!(!reservation.is_committed(0), "untouched");
                })
                .expect("engine");
            }
        }
    }

    #[test]
    fn cancelled_maps_leave_granules_as_they_were() {
        for &backends in &ALL {
            let (reservation, file) = (kernel_only(), mappable());
            Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 2);
                for _ in 0..50 {
                    let op = SyscallOp::MemMap {
                        target: file.as_fd().into(),
                        offset: 0,
                        range,
                        vouch: None,
                    };
                    let ticket = engine.submit(op).expect("submit");
                    let _canceling = engine.cancel(ticket);
                    let outcome = only(engine).outcome;
                    let mapped = outcome == TerminalOutcome::Completed(0);
                    let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                    assert!(mapped || stopped, "{outcome:?}");
                    assert_eq!(reservation.is_committed(1), mapped);
                    if !mapped {
                        continue;
                    }
                    let ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("submit");
                    let _canceling = engine.cancel(ticket);
                    let outcome = only(engine).outcome;
                    let unmapped = outcome == TerminalOutcome::Completed(0);
                    let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                    assert!(unmapped || stopped, "{outcome:?}");
                    assert_eq!(reservation.is_committed(1), !unmapped);
                    if !unmapped {
                        let outcome = change(engine, range, Change::Unmap);
                        assert_eq!(outcome, TerminalOutcome::Completed(0));
                    }
                }
            })
            .expect("engine");
        }
    }

    #[test]
    fn kernel_errors_are_normalised() {
        each(&ALL, |engine| {
            // A regular file opened read-only: every backend reaches the
            // kernel (io_uring itself, epoll through the pool).
            let file = File::open("/proc/self/exe").expect("open");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: file.as_fd().into(),
                    buf: filled(b"x"),
                    offset: Some(0),
                })
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("not writable, yet {:?}", done.outcome)
            };
            assert_eq!(effect, FailureEffect::NoEffect);
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(error.os_code(), rustix::io::Errno::BADF.raw_os_error());
            core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"x");
        });
    }

    #[test]
    fn oversized_rings_are_rejected_not_shrunk() {
        let rejected = Engine::<Heap>::scope(
            &PCB,
            &config(URING).with_ring_entries(MAX_RING_ENTRIES + 1),
            |_| (),
        )
        .expect_err("io_uring takes at most 32768 entries");
        assert_eq!(rejected.kind(), ErrorKind::InvalidInput);
        // Without io_uring the setting is unused.
        Engine::<Heap>::scope(
            &PCB,
            &config(EPOLL).with_ring_entries(MAX_RING_ENTRIES + 1),
            |engine| {
                assert_eq!(engine.active_backends(), EPOLL);
            },
        )
        .expect("engine");
        // The largest ring is created as asked, its completion queue capped
        // at 65536 entries: (65536 - 2) / 3 operations.
        let largest = config(URING).with_ring_entries(MAX_RING_ENTRIES).with_capacity(1 << 16);
        Engine::<Heap>::scope(&PCB, &largest, |engine| {
            assert_eq!(engine.active_backends(), URING);
            assert_eq!(engine.capacity(), 21844);
        })
        .expect("engine");
    }

    #[test]
    fn admission_control_pushes_back() {
        each(&ALL, |engine| {
            let file = memfd();
            let capacity = engine.capacity();
            let op = |engine: &Engine<'_, Heap>| {
                if engine.active_backends() == POOL {
                    read_op(file.as_fd().into(), 8)
                } else {
                    SyscallOp::Timeout { duration: Duration::from_millis(1) }
                }
            };
            let (mut accepted, mut seen, mut rejections) = (Vec::new(), Vec::new(), 0);
            while accepted.len() < capacity * 8 {
                match engine.submit(op(engine)) {
                    Ok(ticket) => accepted.push(ticket.cookie()),
                    Err(rejected) => {
                        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                        assert_eq!(engine.in_flight(), capacity);
                        rejections += 1;
                        seen.push(only(engine).cookie);
                    }
                }
            }
            while let Some(done) = engine.wait().expect("wait") {
                seen.push(done.cookie);
            }
            assert!(rejections > 0);
            seen.sort_by_key(CompletionCookie::raw_value);
            accepted.sort_by_key(CompletionCookie::raw_value);
            assert_eq!(seen, accepted);
        });
    }

    /// A full engine still reports an operation no backend can take as
    /// unsupported, not as "retry later".
    #[test]
    fn unsupported_wins_over_busy() {
        let config = config(POOL).with_capacity(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = memfd();
            let _held = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
            let rejected = engine
                .submit(SyscallOp::Timeout { duration: Duration::ZERO })
                .expect_err("the pool has no timers");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        })
        .expect("engine");
    }

    #[test]
    fn rejected_operation_comes_back_intact() {
        let config = config(URING).with_capacity(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = memfd();
            let _first = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                .expect("submit");
            let rejected = engine
                .submit(SyscallOp::Write {
                    target: file.as_fd().into(),
                    buf: filled(b"acheron"),
                    offset: Some(3),
                })
                .expect_err("the engine is full");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            let SyscallOp::Write { buf, offset, .. } = rejected.op else {
                panic!("not the write that was submitted")
            };
            assert_eq!((buf.as_slice(), offset), (&b"acheron"[..], Some(3)));
            assert_eq!(engine.in_flight(), 1);
        })
        .expect("engine");
    }

    fn file_contents(file: &OwnedFd, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        let read = rustix::io::pread(file, &mut bytes, 0).expect("pread");
        bytes.truncate(read);
        bytes
    }

    #[test]
    fn queued_operations_run_on_every_primary() {
        each(&ALL, |engine| {
            let id = engine.register(memfd()).expect("register");
            let write =
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
            let ticket = engine.queue(write).expect("queue");
            assert_eq!(engine.in_flight(), 1, "accepted when queue returns");
            engine.flush().expect("flush");
            let done = only(engine);
            assert_eq!(
                (done.cookie, done.outcome),
                (ticket.cookie(), TerminalOutcome::Completed(4))
            );
        });
    }

    #[test]
    fn io_uring_stages_until_the_next_kernel_entry() {
        each(&[URING], |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let write =
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
            let _ticket = engine.queue(write).expect("queue");
            assert_eq!(file_contents(&file, 4), b"", "staged, not yet handed over");
            // No explicit flush: waiting hands staged entries over.
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(file_contents(&file, 4), b"obol");
        });
    }

    #[test]
    fn unregistering_hands_staged_operations_over_first() {
        each(&[URING], |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let write =
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
            let _ticket = engine.queue(write).expect("queue");
            // Closing the engine's descriptor must not strand the entry.
            drop(engine.unregister(id).expect("unregister"));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(file_contents(&file, 4), b"obol");
        });
    }

    #[test]
    fn chains_run_in_order() {
        each(&[URING], |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let tickets = engine
                .submit_chain([
                    SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(4)),
                        offset: Some(0),
                    },
                ])
                .expect("chain");
            let mut read = None;
            while let Some(done) = engine.wait().expect("wait") {
                assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{:?}", done.cookie);
                if let Done::Read(buf) = done.done {
                    assert_eq!(done.cookie, tickets[1].cookie());
                    read = Some(buf);
                }
            }
            // Without the link the read could have run first and seen nothing.
            assert_eq!(read.expect("read completed").as_slice(), b"styx");
        });
    }

    #[test]
    fn a_failed_link_cancels_the_rest() {
        each(&[URING], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let [write, timeout] = engine
                .submit_chain([
                    SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: None },
                    // Unlinked, it would run its course and complete.
                    SyscallOp::Timeout { duration: Duration::from_secs(2) },
                ])
                .expect("chain");
            let mut outcomes = [None, None];
            while let Some(done) = engine.wait().expect("wait") {
                let at = usize::from(done.cookie == timeout.cookie());
                outcomes[at] = Some(done.outcome);
            }
            core::assert_matches!(
                outcomes[0],
                Some(TerminalOutcome::Failed { .. }),
                "{:?} {write:?}",
                outcomes[0]
            );
            assert_eq!(outcomes[1], Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)));
        });
    }

    #[test]
    fn an_expired_timeout_ends_the_chain() {
        each(&[URING], |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let _tickets = engine
                .submit_chain([
                    SyscallOp::Timeout { duration: Duration::from_millis(1) },
                    SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                ])
                .expect("chain");
            let mut outcomes = Vec::new();
            while let Some(done) = engine.wait().expect("wait") {
                outcomes.push(done.outcome);
            }
            assert_eq!(
                outcomes,
                [TerminalOutcome::Completed(0), TerminalOutcome::Canceled(CancelEffect::NoEffect)]
            );
            assert!(file_contents(&file, 4).is_empty(), "the write never ran");
        });
    }

    /// Waits for every completion and returns the outcomes in ticket
    /// order.
    fn outcomes<const N: usize>(
        engine: &mut Engine<'_, Heap>,
        tickets: &[Ticket<'_, Running>; N],
    ) -> [Option<TerminalOutcome>; N] {
        let mut outcomes = [None; N];
        while let Some(done) = engine.wait().expect("wait") {
            let (_, slot) = tickets
                .iter()
                .zip(outcomes.iter_mut())
                .find(|(ticket, _)| ticket.cookie() == done.cookie)
                .expect("a ticket of the chain");
            *slot = Some(done.outcome);
        }
        outcomes
    }

    #[test]
    fn a_link_timeout_cancels_a_slow_operation() {
        each(&[URING], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let started = std::time::Instant::now();
            let tickets = engine
                .submit_chain([
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: None,
                    },
                    SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
                ])
                .expect("chain");
            assert_eq!(
                outcomes(engine, &tickets),
                [
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                    Some(TerminalOutcome::Completed(0)),
                ]
            );
            assert!(started.elapsed() >= Duration::from_millis(20), "not before the deadline");
        });
    }

    #[test]
    fn a_link_timeout_is_cancelled_when_its_operation_finishes_first() {
        each(&[URING], |engine| {
            let (reader, mut writer) = std::io::pipe().expect("pipe");
            std::io::Write::write_all(&mut writer, b"obol").expect("fill");
            let id = engine.register(reader).expect("register");
            let started = std::time::Instant::now();
            let tickets = engine
                .submit_chain([
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: None,
                    },
                    SyscallOp::LinkTimeout { duration: Duration::from_secs(10) },
                ])
                .expect("chain");
            assert_eq!(
                outcomes(engine, &tickets),
                [
                    Some(TerminalOutcome::Completed(4)),
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                ]
            );
            assert!(started.elapsed() < Duration::from_secs(5), "the deadline was not waited out");
        });
    }

    /// The kernel arms a link timeout only once its operation's first
    /// attempt returns. A splice makes that attempt in a worker and waits
    /// there on its empty pipe, so the deadline never fires. Driven below
    /// the engine, which refuses this chain, and ended by cancelling the
    /// splice.
    #[test]
    fn a_link_timeout_cannot_bound_a_worker() {
        each(&[URING], |engine| {
            let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
            let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
            let ops = [
                splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None),
                SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
            ];
            let requests = describe_all(
                &ops,
                &engine.files,
                &engine.reservations,
                &engine.primary,
                engine.pcb,
            )
            .expect("describe");
            let keys = engine.slots.next_keys::<2>().expect("room");
            let [splicing, deadline] = chain_cookies(&ops, keys).expect("cookies");
            let started =
                engine.primary.start_chain([splicing, deadline].into_iter().zip(&requests));
            core::assert_matches!(started, Start::Accepted);
            thread::sleep(Duration::from_millis(200));
            let mut events = VecDeque::new();
            engine.primary.poll(&mut events, Wait::No).expect("poll");
            assert!(events.is_empty(), "the deadline never fired: {events:?}");

            engine.primary.cancel(splicing);
            while events.len() < 2 {
                engine.primary.poll(&mut events, Wait::Yes).expect("poll");
            }
            let outcome = |cookie| {
                let event = events.iter().find(|event| event.cookie == cookie).expect("event");
                event.result.as_ref().map_err(Error::kind).copied()
            };
            // The splice was interrupted in its worker; the deadline never ran.
            assert_eq!(outcome(splicing), Err(ErrorKind::Interrupted));
            assert_eq!(outcome(deadline), Err(ErrorKind::Canceled));
        });
    }

    /// A link timeout right after an operation the kernel always runs in
    /// a worker is refused: its deadline would never fire.
    #[test]
    fn a_link_timeout_after_worker_only_work_is_refused() {
        each(&[URING], |engine| {
            let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
            let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
            let from = engine.register(a_reader).expect("register");
            let to = engine.register(b_writer).expect("register");
            let file = engine.register(memfd()).expect("register");
            let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_millis(1) };

            // fsync first: should the check be missing, it ends by itself.
            let rejected = engine
                .submit_chain([
                    SyscallOp::FsSync { target: file.into(), data_only: false },
                    timeout(),
                ])
                .expect_err("fsync");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let rejected = engine
                .submit_chain([splice(from.into(), None, to.into(), None), timeout()])
                .expect_err("splice");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.ops, [SyscallOp::Splice { .. }, _], "returned intact");
            let rejected = engine
                .submit_chain([
                    SyscallOp::Tee { from: from.into(), to: to.into(), len: 16 },
                    timeout(),
                ])
                .expect_err("tee");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(engine.reap().is_none(), "nothing reached the kernel");
            assert_eq!(engine.in_flight(), 0);

            // Unbounded, the same work runs.
            let _tickets = engine
                .submit_chain([SyscallOp::FsSync { target: file.into(), data_only: false }])
                .expect("fsync alone");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        });
    }

    #[test]
    fn the_chain_goes_on_after_a_bounded_operation_in_time() {
        each(&[URING], |engine| {
            let (reader, mut writer) = std::io::pipe().expect("pipe");
            // Enough to fill the read: a short read ends a chain by itself.
            std::io::Write::write_all(&mut writer, b"abcdefgh").expect("fill");
            let id = engine.register(reader).expect("register");
            let file = memfd();
            let out = engine.register(file.try_clone().expect("dup")).expect("register");
            let tickets = engine
                .submit_chain([
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: None,
                    },
                    SyscallOp::LinkTimeout { duration: Duration::from_secs(10) },
                    SyscallOp::Write { target: out.into(), buf: filled(b"obol"), offset: Some(0) },
                ])
                .expect("chain");
            assert_eq!(
                outcomes(engine, &tickets),
                [
                    Some(TerminalOutcome::Completed(8)),
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                    Some(TerminalOutcome::Completed(4)),
                ]
            );
            assert_eq!(file_contents(&file, 4), b"obol", "the write ran");
        });
    }

    #[test]
    fn an_expired_link_timeout_ends_the_chain() {
        each(&[URING], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let file = memfd();
            let out = engine.register(file.try_clone().expect("dup")).expect("register");
            let tickets = engine
                .submit_chain([
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: None,
                    },
                    SyscallOp::LinkTimeout { duration: Duration::from_millis(10) },
                    SyscallOp::Write { target: out.into(), buf: filled(b"obol"), offset: Some(0) },
                ])
                .expect("chain");
            assert_eq!(
                outcomes(engine, &tickets),
                [
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                    Some(TerminalOutcome::Completed(0)),
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                ]
            );
            assert!(file_contents(&file, 4).is_empty(), "the write never ran");
        });
    }

    /// A link timeout needs an operation directly before it in a chain;
    /// anything else comes back intact, before the kernel sees it.
    #[test]
    fn a_link_timeout_must_follow_an_operation() {
        each(&[URING], |engine| {
            let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_millis(1) };
            let alone = engine.submit(timeout()).expect_err("alone");
            assert_eq!(alone.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(alone.op, SyscallOp::LinkTimeout { .. });
            let staged = engine.queue(timeout()).expect_err("staged");
            assert_eq!(staged.error.kind(), ErrorKind::InvalidInput);

            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let read = || SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(Heap::new(8)),
                offset: None,
            };
            let first = engine.submit_chain([timeout(), read()]).expect_err("first");
            assert_eq!(first.error.kind(), ErrorKind::InvalidInput);
            let twice = engine.submit_chain([read(), timeout(), timeout()]).expect_err("twice");
            assert_eq!(twice.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(twice.ops, [SyscallOp::Read { .. }, _, _], "returned intact");
            assert!(engine.reap().is_none(), "nothing reached the kernel");
            assert_eq!(engine.in_flight(), 0);
        });
        // Without a linking primary there is no route at all.
        each(&[EPOLL, POOL], |engine| {
            let rejected = engine
                .submit(SyscallOp::LinkTimeout { duration: Duration::from_millis(1) })
                .expect_err("no route");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        });
    }

    #[test]
    fn cancelling_either_end_of_a_bounded_operation() {
        each(&[URING], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let read = || SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(Heap::new(8)),
                offset: None,
            };
            let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_secs(10) };

            // Cancelling the operation cancels its link timeout as well.
            let [operation, deadline] = engine.submit_chain([read(), timeout()]).expect("chain");
            let deadline_cookie = deadline.cookie();
            let operation = engine.cancel(operation);
            let found =
                outcomes(engine, &[Ticket::new(operation.cookie()), Ticket::new(deadline_cookie)]);
            assert_eq!(
                found,
                [
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                ]
            );

            // Cancelling the link timeout does nothing: the kernel cannot
            // find it by its ticket, so the deadline still ends the read.
            let started = Instant::now();
            let [operation, deadline] = engine
                .submit_chain([
                    read(),
                    SyscallOp::LinkTimeout { duration: Duration::from_millis(50) },
                ])
                .expect("chain");
            let deadline = engine.cancel(deadline);
            let found = outcomes(engine, &[operation, Ticket::new(deadline.cookie())]);
            assert_eq!(
                found,
                [
                    Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                    Some(TerminalOutcome::Completed(0)),
                ]
            );
            assert!(started.elapsed() >= Duration::from_millis(50), "only at the deadline");
        });
    }

    /// Without `MSG_WAITALL` a short receive is a success to the kernel,
    /// so it does not end the chain the way a short file transfer does.
    #[test]
    fn a_short_receive_does_not_end_the_chain() {
        each(&[URING], |engine| {
            let (mut left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            std::io::Write::write_all(&mut left, b"ab").expect("send");
            let socket = engine.register(right).expect("register socket");
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let _tickets = engine
                .submit_chain([
                    SyscallOp::Recv { target: socket.into(), buf: IoBuf::new(Heap::new(8)) },
                    SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                ])
                .expect("chain");
            let mut outcomes = Vec::new();
            while let Some(done) = engine.wait().expect("wait") {
                outcomes.push(done.outcome);
            }
            assert_eq!(outcomes, [TerminalOutcome::Completed(2), TerminalOutcome::Completed(4)]);
            assert_eq!(file_contents(&file, 4), b"obol", "the write ran");
        });
    }

    #[test]
    fn linked_targets_stay_registered_until_they_run() {
        each(&[URING], |engine| {
            let (reader, mut writer) = std::io::pipe().expect("pipe");
            let gate = engine.register(reader).expect("register gate");
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let _tickets = engine
                .submit_chain([
                    // Exactly one byte, so the read is not short.
                    SyscallOp::Read {
                        target: gate.into(),
                        buf: IoBuf::new(Heap::new(1)),
                        offset: None,
                    },
                    SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                ])
                .expect("chain");
            // The write has not started; its file must not be closed yet.
            assert_eq!(engine.unregister(id).expect_err("in use").kind(), ErrorKind::Busy);
            std::io::Write::write_all(&mut writer, b"!").expect("open the gate");
            let mut outcomes = Vec::new();
            while let Some(done) = engine.wait().expect("wait") {
                outcomes.push(done.outcome);
            }
            assert_eq!(outcomes, [TerminalOutcome::Completed(1), TerminalOutcome::Completed(4)]);
            assert_eq!(file_contents(&file, 4), b"obol");
            engine.unregister(id).expect("released once the chain finished");
        });
    }

    #[test]
    fn rejected_chains_come_back_intact() {
        // No kernel linking without io_uring.
        each(&[EPOLL, POOL], |engine| {
            let id = engine.register(memfd()).expect("register");
            let chain =
                [SyscallOp::Write { target: id.into(), buf: filled(b"abc"), offset: Some(0) }];
            let rejected = engine.submit_chain(chain).expect_err("cannot link");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let [SyscallOp::Write { buf, .. }] = rejected.ops else { panic!("changed") };
            assert_eq!(buf.as_slice(), b"abc");
            assert_eq!(engine.in_flight(), 0);
        });
        each(&[URING], |engine| {
            // More links than slots.
            let too_long: [SyscallOp<'_, 'static, Heap>; 9] =
                core::array::from_fn(|_| SyscallOp::Timeout { duration: Duration::ZERO });
            let rejected = engine.submit_chain(too_long).expect_err("8 slots");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            // A stale file anywhere rejects the whole chain.
            let id = engine.register(memfd()).expect("register");
            drop(engine.unregister(id).expect("unregister"));
            let rejected = engine
                .submit_chain([
                    SyscallOp::Timeout { duration: Duration::ZERO },
                    SyscallOp::FsSync { target: id.into(), data_only: false },
                ])
                .expect_err("stale");
            assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
            assert_eq!(engine.in_flight(), 0);
            // An empty chain is trivially accepted.
            let [] = engine.submit_chain::<0>([]).expect("empty");
        });
    }

    #[test]
    fn registered_files() {
        each(&ALL, |engine| {
            let id = engine.register(memfd()).expect("register");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: id.into(),
                    buf: filled(b"charon"),
                    offset: Some(0),
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
            let _ticket = engine
                .submit(SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(8)),
                    offset: Some(0),
                })
                .expect("submit");
            core::assert_matches!(only(engine).done, Done::Read(ref buf) if buf.as_slice() == b"charon"
            );

            let _file = engine.unregister(id).expect("unregister");
            assert_eq!(engine.unregister(id).expect_err("gone").kind(), ErrorKind::BadDescriptor);
            let stale = engine.submit(read_op(id.into(), 8)).expect_err("stale registration");
            assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
        });
    }

    /// Registration classifies what it is handed (decision 38), on every
    /// primary: the kind comes from the descriptor, not from the backend.
    #[test]
    fn registration_classifies_descriptors() {
        use std::net::{TcpListener, UdpSocket};
        use std::os::unix::net::UnixStream;

        use rustix::net::{AddressFamily, SocketFlags, SocketType};

        use crate::resource::ResourceKind;

        each(&ALL, |engine| {
            let scratch = Scratch::new("classify");
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let (stream, _peer) = UnixStream::pair().expect("socket pair");
            let (packets, _other) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("seqpacket pair");
            let events =
                rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC).expect("eventfd");
            let interest = rustix::event::epoll::create(rustix::event::epoll::CreateFlags::CLOEXEC)
                .expect("epoll");
            let cases: [(OwnedFd, ResourceKind); 10] = [
                (memfd(), ResourceKind::Seekable),
                (scratch.dir.try_clone().expect("dup"), ResourceKind::Directory),
                (reader.into(), ResourceKind::Sequential),
                (device("/dev/null").into(), ResourceKind::Sequential),
                (stream.into(), ResourceKind::Sequential),
                (packets, ResourceKind::Datagram),
                (UdpSocket::bind("127.0.0.1:0").expect("udp").into(), ResourceKind::Datagram),
                (TcpListener::bind("127.0.0.1:0").expect("tcp").into(), ResourceKind::Listener),
                // Anonymous inodes: `fstat` names no file type.
                (events, ResourceKind::Sequential),
                (interest, ResourceKind::Sequential),
            ];
            for (descriptor, kind) in cases {
                let resource = engine.register(descriptor).expect("register");
                assert_eq!(resource.kind(), kind);
                drop(engine.unregister(resource).expect("unregister"));
            }
        });
    }

    /// `register_as` hands a descriptor of another kind back, unchanged
    /// and unregistered; one of its kind gets the typed id.
    #[test]
    fn registering_as_the_wrong_kind_hands_the_descriptor_back() {
        use std::os::fd::AsRawFd as _;

        use crate::resource::{Directory, Seekable};

        each(&ALL, |engine| {
            let file = memfd();
            let number = file.as_raw_fd();
            let (error, back) = engine.register_as::<Directory>(file).expect_err("not a directory");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(back.as_raw_fd(), number, "the same descriptor comes back");
            assert!(engine.files.iter().next().is_none(), "nothing stays registered");

            let id = engine.register_as::<Seekable>(back).expect("a regular file");
            let _ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            drop(engine.unregister(id).expect("unregister"));
        });
    }

    fn nonblocking(fd: &OwnedFd) -> bool {
        rustix::fs::fcntl_getfl(fd).expect("flags").contains(rustix::fs::OFlags::NONBLOCK)
    }

    /// Registration sets the mode the primary needs and puts back the one
    /// it found (decision 38): a readiness driver gets blocking sockets
    /// non-blocking, so `Accept` and `Connect` run where they were
    /// refused before; io_uring and the pool leave the mode alone.
    /// `unregister` and the end of the scope restore it, as a duplicate
    /// the caller kept shows.
    #[test]
    fn registration_sets_and_restores_the_blocking_mode() {
        use std::net::{TcpListener, TcpStream};

        for backends in ALL {
            let readiness = backends == EPOLL;
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let address = listener.local_addr().expect("address");
                let listener: OwnedFd = listener.into();
                let kept = listener.try_clone().expect("dup");
                assert!(!nonblocking(&kept));
                let id = engine.register(listener).expect("register");
                assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                if engine.supports(SyscallOpKind::Accept) {
                    let _ticket = engine
                        .submit(SyscallOp::Accept { target: id.into(), setup: None })
                        .expect("submit");
                    let _client = TcpStream::connect(address).expect("connect");
                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                }
                drop(engine.unregister(id).expect("unregister"));
                assert!(!nonblocking(&kept), "unregister restores the mode");

                // Already non-blocking: nothing to undo.
                let socket = rustix::net::socket(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    None,
                )
                .expect("socket");
                rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
                let kept_socket = socket.try_clone().expect("dup");
                let id = engine.register(socket).expect("register");
                drop(engine.unregister(id).expect("unregister"));
                assert!(nonblocking(&kept_socket), "a mode it did not set stays");

                // Still registered when the scope ends.
                let server = TcpListener::bind("127.0.0.1:0").expect("bind");
                let socket = rustix::net::socket(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    None,
                )
                .expect("socket");
                let kept_socket = socket.try_clone().expect("dup");
                let id = engine.register(socket).expect("register");
                if engine.supports(SyscallOpKind::Connect) {
                    let address = server.local_addr().expect("address");
                    let _ticket = engine
                        .submit(SyscallOp::Connect { target: id.into(), address })
                        .expect("submit");
                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                }
                assert_eq!(nonblocking(&kept_socket), readiness);
                kept_socket
            })
            .map(|kept| assert!(!nonblocking(&kept), "the scope's end restores the mode"))
            .expect("engine");
        }
    }

    fn stream_socket() -> OwnedFd {
        use rustix::net::{AddressFamily, SocketType};
        rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("socket")
    }

    /// Registrations of one socket share its mode, which belongs to the
    /// open file description: duplicates in one engine, or in two
    /// engines on one block. It is restored only when the last of them
    /// lets go, by `unregister` or the end of a scope (journal
    /// `COMPLETION-ENGINE:0108`), and a mode charon did not set is never
    /// cleared.
    #[test]
    fn a_shared_socket_keeps_its_mode_until_the_last_registration_goes() {
        for backends in ALL {
            let readiness = backends == EPOLL;
            for first_goes_first in [true, false] {
                Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                    let socket = stream_socket();
                    let kept = socket.try_clone().expect("dup");
                    let other = socket.try_clone().expect("dup");
                    let first = engine.register(socket).expect("register");
                    let second = engine.register(other).expect("register");
                    assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                    let (early, late) =
                        if first_goes_first { (first, second) } else { (second, first) };
                    drop(engine.unregister(early).expect("unregister"));
                    assert_eq!(nonblocking(&kept), readiness, "another registration remains");
                    drop(engine.unregister(late).expect("unregister"));
                    assert!(!nonblocking(&kept), "the last one restores the mode");
                })
                .expect("engine");
            }

            Engine::<Heap>::scope(&PCB, &config(backends), |outer| {
                let socket = stream_socket();
                let kept = socket.try_clone().expect("dup");
                let [first, second] = [(); 2].map(|()| socket.try_clone().expect("dup"));
                let id = outer.register(socket).expect("register");
                Engine::<Heap>::scope(&PCB, &config(backends), |inner| {
                    let id = inner.register(first).expect("register");
                    drop(inner.unregister(id).expect("unregister"));
                    assert_eq!(nonblocking(&kept), readiness, "the other engine's remains");
                    // Still registered when the inner scope ends.
                    inner.register(second).expect("register");
                })
                .expect("engine");
                assert_eq!(nonblocking(&kept), readiness, "the inner scope's end leaves it");
                drop(outer.unregister(id).expect("unregister"));
                assert!(!nonblocking(&kept), "the last one restores the mode");
            })
            .expect("engine");

            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let socket = stream_socket();
                rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
                let kept = socket.try_clone().expect("dup");
                let other = socket.try_clone().expect("dup");
                let first = engine.register(socket).expect("register");
                let second = engine.register(other).expect("register");
                drop(engine.unregister(first).expect("unregister"));
                drop(engine.unregister(second).expect("unregister"));
                assert!(nonblocking(&kept), "a mode charon did not set stays");
            })
            .expect("engine");
        }
    }

    /// A borrowed `Accept` in flight on a readiness primary counts like
    /// a registration: letting go of the registration that made the
    /// socket non-blocking leaves it so until the accept ends, so `accept`
    /// never runs on a blocking socket. (On the registered id, the
    /// accept keeps `unregister` `Busy` instead.) io_uring changes no
    /// mode at all.
    #[test]
    fn an_accept_in_flight_keeps_its_socket_non_blocking() {
        for backends in [URING, EPOLL] {
            let readiness = backends == EPOLL;
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let kept = OwnedFd::from(listener.try_clone().expect("dup"));
                let id = engine.register(OwnedFd::from(listener)).expect("register");
                assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                let ticket = engine
                    .submit(SyscallOp::Accept { target: kept.as_fd().into(), setup: None })
                    .expect("submit");
                drop(engine.unregister(id).expect("unregister"));
                assert_eq!(nonblocking(&kept), readiness, "the accept still needs it");
                let _canceling = engine.cancel(ticket);
                core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
                assert!(!nonblocking(&kept), "the accept's end restores the mode");
            })
            .expect("engine");
        }
    }

    fn slab() -> Slab {
        use crate::slab::{GranuleOrder, PageSize};
        Slab::new(GranuleOrder::new(12).expect("order"), 4, PageSize::Base).expect("slab")
    }

    #[test]
    fn slab_slices_transfer_on_every_primary() {
        for &backends in &ALL {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let uring = backends.contains(BackendMask::LINUX_IO_URING);
                let pinning = engine.register_slab(&slab).expect("register");
                assert_eq!(pinning, if uring { Pinning::Pinned } else { Pinning::Unpinned });
                assert_eq!(engine.register_slab(&slab).expect("again"), pinning, "idempotent");

                let file = memfd();
                let mut buf = IoBuf::new(slab.take().expect("granule"));
                buf.fill_from(b"obol");
                let _ticket = engine
                    .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                    .expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
                let buf = IoBuf::new(slab.take().expect("granule"));
                let _ticket = engine
                    .submit(SyscallOp::Read { target: file.as_fd().into(), buf, offset: Some(0) })
                    .expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
                drop(done);
                assert_eq!(slab.available(), 4, "every granule came back");
                if uring {
                    assert_eq!(engine.fixed_transfers(), Some(2), "both went out fixed");
                }
            })
            .expect("engine");
        }
    }

    /// Negative control: only memory inside a pinned slab is lowered, and
    /// its index comes from the slab that holds it.
    #[test]
    fn unpinned_slabs_take_the_plain_path() {
        let (pinned, unpinned) = (slab(), slab());
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            engine.register_slab(&pinned).expect("register");
            let file = memfd();
            for (slab, fixed) in [(&unpinned, 0), (&pinned, 1)] {
                let mut buf = IoBuf::new(slab.take().expect("granule"));
                buf.fill_from(b"x");
                let _ticket = engine
                    .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                    .expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
                assert_eq!(engine.fixed_transfers(), Some(fixed));
            }
        })
        .expect("engine");
    }

    #[test]
    fn slabs_beyond_one_buffer_are_refused() {
        use crate::slab::{GranuleOrder, PageSize};
        // Two 1 GiB granules: mapped lazily, never touched.
        let order = GranuleOrder::new(GranuleOrder::MAX).expect("order");
        let big = Slab::new(order, 2, PageSize::Base).expect("slab");
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            let refused = engine.register_slab(&big).expect_err("larger than one buffer");
            assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }

    #[test]
    fn sockets_send_and_receive() {
        each(&POLLERS, |engine| {
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            // Waiting for data first exercises readiness, not just a
            // transfer that can happen at once.
            let recv = engine
                .submit(SyscallOp::Recv {
                    target: right.as_fd().into(),
                    buf: IoBuf::new(Heap::new(8)),
                })
                .expect("submit");
            let send = engine
                .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"styx") })
                .expect("submit");
            let mut received = None;
            while let Some(done) = engine.wait().expect("wait") {
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                match done.done {
                    Done::Recv(buf) => received = Some(buf.as_slice().to_vec()),
                    Done::Send(buf) => assert_eq!(buf.as_slice(), b"styx", "unchanged"),
                    other @ (Done::Read(_)
                    | Done::ReadDirect(_)
                    | Done::WriteDirect(_)
                    | Done::Transfer(_)
                    | Done::TransferBuffers { .. }
                    | Done::Handoff
                    | Done::Write(_)
                    | Done::SendZeroCopy(_)
                    | Done::MemAdvise(_)
                    | Done::VmCommit
                    | Done::VmDecommit
                    | Done::MemMap
                    | Done::MemUnmap
                    | Done::Socket(_)
                    | Done::Accept(_)
                    | Done::Connect
                    | Done::Bind
                    | Done::Listen
                    | Done::Shutdown
                    | Done::OpenAt { .. }
                    | Done::Close(_)
                    | Done::Statx { .. }
                    | Done::MkdirAt(_)
                    | Done::UnlinkAt(_)
                    | Done::RenameAt { .. }
                    | Done::FsSync
                    | Done::Fallocate
                    | Done::Splice
                    | Done::Tee
                    | Done::CopyFileRange
                    | Done::Timeout
                    | Done::LinkTimeout
                    | Done::SignalWait { .. }
                    | Done::ResolveDns { .. }
                    | Done::Readv(_)
                    | Done::Writev(_)
                    | Done::ReadvDirect(_)
                    | Done::WritevDirect(_)) => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(received.as_deref(), Some(&b"styx"[..]));
            drop((recv, send));
            // A closed peer ends a stream with zero bytes.
            drop(left);
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: right.as_fd().into(),
                    buf: IoBuf::new(Heap::new(8)),
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        });
    }

    /// `MSG_NOSIGNAL`: the result is an error, not a signal. (The test
    /// harness ignores `SIGPIPE`, so this checks the result only.)
    #[test]
    fn sending_to_a_closed_peer_is_a_broken_pipe() {
        each(&POLLERS, |engine| {
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            drop(right);
            let _ticket = engine
                .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"x") })
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("sent to nobody: {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            assert_eq!(effect, FailureEffect::NoEffect);
        });
    }

    /// Negative control: the pool takes no sockets, since they can block
    /// forever.
    #[test]
    fn the_pool_takes_no_sockets() {
        each(&[POOL], |engine| {
            let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let rejected = engine
                .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"x") })
                .expect_err("no backend");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Send { .. }, "comes back intact");
        });
    }

    /// A non-blocking, close-on-exec descriptor, as every created socket
    /// must be.
    fn assert_socket_flags(fd: &OwnedFd) {
        let status = rustix::fs::fcntl_getfl(fd).expect("getfl");
        assert!(status.contains(rustix::fs::OFlags::NONBLOCK), "non-blocking");
        let flags = rustix::io::fcntl_getfd(fd).expect("getfd");
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "close-on-exec");
    }

    /// The descriptor a `Socket`, `Accept` or `OpenAt` created, checked for a clean
    /// success that reports no byte count.
    fn created(completion: Completion<Heap>) -> OwnedFd {
        assert_eq!(completion.outcome, TerminalOutcome::Completed(0), "no fd number as a count");
        let fd = match completion.done {
            Done::Socket(fd) | Done::Accept(fd) | Done::OpenAt { file: fd, .. } => fd,
            Done::Read(_)
            | Done::ReadDirect(_)
            | Done::WriteDirect(_)
            | Done::Transfer(_)
            | Done::TransferBuffers { .. }
            | Done::Handoff
            | Done::MemAdvise(_)
            | Done::VmCommit
            | Done::VmDecommit
            | Done::MemMap
            | Done::MemUnmap
            | Done::Write(_)
            | Done::Recv(_)
            | Done::Send(_)
            | Done::SendZeroCopy(_)
            | Done::Connect
            | Done::Bind
            | Done::Listen
            | Done::Shutdown
            | Done::Close(_)
            | Done::Statx { .. }
            | Done::MkdirAt(_)
            | Done::UnlinkAt(_)
            | Done::RenameAt { .. }
            | Done::FsSync
            | Done::Fallocate
            | Done::Splice
            | Done::Tee
            | Done::CopyFileRange
            | Done::Timeout
            | Done::LinkTimeout
            | Done::SignalWait { .. }
            | Done::ResolveDns { .. }
            | Done::Readv(_)
            | Done::Writev(_)
            | Done::ReadvDirect(_)
            | Done::WritevDirect(_) => None,
        };
        let fd = fd.expect("a created descriptor");
        assert_socket_flags(&fd);
        fd
    }

    fn new_socket(engine: &mut Engine<'_, Heap>) -> OwnedFd {
        let _ticket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Ipv4,
                kind: SocketType::Stream,
                setup: None,
            })
            .expect("submit");
        created(only(engine))
    }

    fn listener() -> (std::net::TcpListener, core::net::SocketAddr) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        let address = listener.local_addr().expect("address");
        (listener, address)
    }

    /// A connected loopback TCP pair: the client and the server's end.
    fn tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let (listener, address) = listener();
        let client = std::net::TcpStream::connect(address).expect("connect");
        listener.set_nonblocking(false).expect("blocking");
        let (server, _) = listener.accept().expect("accept");
        (client, server)
    }

    #[test]
    fn zero_copy_sends_complete_after_the_release_notification() {
        each(&[URING], |engine| {
            let (client, server) = tcp_pair();
            let ticket = engine
                .submit(SyscallOp::SendZeroCopy {
                    target: client.as_fd().into(),
                    buf: filled(b"obol"),
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::SendZeroCopy(ref buf) if buf.as_slice() == b"obol");
            // The kernel posted the result flagged `F_MORE`, then the
            // notification; the engine saw one completion.
            assert_eq!(engine.held_back(), Some(1));
            assert_eq!(engine.in_flight(), 0);
            assert!(engine.wait().expect("wait").is_none());
            assert_eq!(take(&server), b"obol");
        });
    }

    /// A loopback pair whose server end holds little and reads nothing yet.
    fn stalled_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let (listener, address) = listener();
        // Inherited by the accepted socket, so the window starts small.
        // At 4 KiB, a reader that started late took over a minute under a
        // parallel test run, likely waiting on TCP's backed-off zero-window
        // probes (the loopback MSS is about 64 KiB); 256 KiB did not.
        rustix::net::sockopt::set_socket_recv_buffer_size(&listener, 256 << 10).expect("SO_RCVBUF");
        let client = std::net::TcpStream::connect(address).expect("connect");
        listener.set_nonblocking(false).expect("blocking");
        let (server, _) = listener.accept().expect("accept");
        (client, server)
    }

    /// Reads everything `server` receives until the client shuts down.
    fn drain_peer(server: &std::net::TcpStream) -> usize {
        let read = std::io::copy(&mut &*server, &mut std::io::sink()).expect("read");
        usize::try_from(read).expect("fits")
    }

    const STALLED_LEN: usize = 4 << 20;

    fn send_zero_copy<'e>(
        engine: &mut Engine<'e, Heap>,
        client: &std::net::TcpStream,
    ) -> Ticket<'e, Running> {
        engine
            .submit(SyscallOp::SendZeroCopy {
                target: client.as_fd().into(),
                buf: filled(&vec![7; STALLED_LEN]),
            })
            .expect("submit")
    }

    /// Waits until the send's result is in and only the release is owed.
    fn until_held(engine: &mut Engine<'_, Heap>) {
        let start = Instant::now();
        while engine.held_back() != Some(1) {
            let early = engine.reap().map(|done| done.outcome);
            assert!(early.is_none(), "completed while the peer reads nothing: {early:?}");
            assert!(start.elapsed() < Duration::from_secs(5), "the result never came");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn zero_copy_holds_the_buffer_until_a_stalled_peer_reads() {
        let _pinning = pinning();
        each(&[URING], |engine| {
            let (client, server) = stalled_pair();
            let ticket = send_zero_copy(engine, &client);
            until_held(engine);
            // Cancelling after the result changes nothing: the kernel still
            // reads the buffer, so the engine still owns it.
            let canceling = engine.cancel(ticket);
            thread::sleep(Duration::from_millis(100));
            assert!(engine.reap().is_none());
            assert_eq!(engine.in_flight(), 1);
            thread::scope(|s| {
                let reader = s.spawn(|| drain_peer(&server));
                let done = only(engine);
                assert_eq!(done.cookie, canceling.cookie());
                // A short send that went through, not a cancellation.
                let TerminalOutcome::Completed(sent) = done.outcome else {
                    panic!("released, yet {:?}", done.outcome)
                };
                assert!(sent > 0 && usize_from(sent) <= STALLED_LEN);
                core::assert_matches!(done.done, Done::SendZeroCopy(_));
                client.shutdown(std::net::Shutdown::Write).expect("shutdown");
                assert_eq!(reader.join().expect("reader"), usize_from(sent));
            });
        });
    }

    #[test]
    fn teardown_waits_for_zero_copy_release_by_default() {
        const DELAY: Duration = Duration::from_millis(300);
        let _pinning = pinning();
        // The sockets outlive the engine, so closing one cannot release
        // the buffer.
        let (client, server) = stalled_pair();
        thread::scope(|s| {
            let start = Instant::now();
            let reader = s.spawn(|| {
                thread::sleep(DELAY);
                drain_peer(&server)
            });
            Engine::scope(&PCB, &config(URING), |engine| {
                assert_eq!(engine.active_backends(), URING);
                let _ticket = send_zero_copy(engine, &client);
                until_held(engine);
            })
            .expect("engine");
            let took = start.elapsed();
            client.shutdown(std::net::Shutdown::Write).expect("shutdown");
            assert!(reader.join().expect("reader") > 0);
            assert!(took >= DELAY, "returned before the kernel let go: {took:?}");
        });
    }

    #[test]
    fn teardown_can_leak_unreleased_zero_copy_buffers() {
        const GRACE: Duration = Duration::from_millis(200);
        let _pinning = pinning();
        let (client, server) = stalled_pair();
        let leaky =
            config(URING).with_quirks(Quirks::LEAK_UNRELEASED_ZERO_COPY).with_release_grace(GRACE);
        let start = Instant::now();
        Engine::scope(&PCB, &leaky, |engine| {
            assert_eq!(engine.active_backends(), URING);
            let _ticket = send_zero_copy(engine, &client);
            until_held(engine);
        })
        .expect("engine");
        let took = start.elapsed();
        assert!(took >= GRACE, "gave up after {took:?}");
        assert!(took < Duration::from_secs(5), "waited for the peer: {took:?}");
        // The kernel still finishes the send from the leaked buffer.
        thread::scope(|s| {
            let reader = s.spawn(|| drain_peer(&server));
            thread::sleep(Duration::from_millis(100));
            client.shutdown(std::net::Shutdown::Write).expect("shutdown");
            assert!(reader.join().expect("reader") > 0);
        });
    }

    #[test]
    fn teardown_does_not_wait_out_the_grace_needlessly() {
        let (client, server) = tcp_pair();
        let leaky = config(URING)
            .with_quirks(Quirks::LEAK_UNRELEASED_ZERO_COPY)
            .with_release_grace(Duration::from_secs(30));
        let start = Instant::now();
        Engine::scope(&PCB, &leaky, |engine| {
            let _ticket = engine
                .submit(SyscallOp::SendZeroCopy {
                    target: client.as_fd().into(),
                    buf: filled(b"obol"),
                })
                .expect("submit");
        })
        .expect("engine");
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(take(&server), b"obol");
    }

    #[test]
    fn zero_copy_needs_a_capable_socket() {
        each(&[URING], |engine| {
            // Unix-domain sockets cannot send zero-copy.
            let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let _ticket = engine
                .submit(SyscallOp::SendZeroCopy { target: left.as_fd().into(), buf: filled(b"x") })
                .expect("submit");
            let done = only(engine);
            let TerminalOutcome::Failed { error, effect } = done.outcome else {
                panic!("not zero-copy capable, yet {:?}", done.outcome)
            };
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            assert_eq!(effect, FailureEffect::NoEffect);
            core::assert_matches!(done.done, Done::SendZeroCopy(ref buf) if buf.as_slice() == b"x");
            assert!(engine.wait().expect("wait").is_none());
        });
        each(&[EPOLL, POOL], |engine| {
            let (client, _server) = tcp_pair();
            let rejected = engine
                .submit(SyscallOp::SendZeroCopy {
                    target: client.as_fd().into(),
                    buf: filled(b"x"),
                })
                .expect_err("only io_uring sends zero-copy");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::SendZeroCopy { .. }, "comes back intact");
        });
    }

    #[test]
    fn sockets_connect_accept_send_and_shut_down() {
        each(&POLLERS, |engine| {
            let (listener, address) = listener();
            let client = new_socket(engine);
            let accept = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                .expect("accept");
            let _connect = engine
                .submit(SyscallOp::Connect { target: client.as_fd().into(), address })
                .expect("connect");
            let mut server = None;
            while let Some(done) = engine.wait().expect("wait") {
                if done.cookie == accept.cookie() {
                    server = Some(created(done));
                } else {
                    assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                    core::assert_matches!(done.done, Done::Connect);
                }
            }
            let server = server.expect("accepted");

            let _send = engine
                .submit(SyscallOp::Send { target: client.as_fd().into(), buf: filled(b"obol") })
                .expect("send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let _shutdown = engine
                .submit(SyscallOp::Shutdown {
                    target: client.as_fd().into(),
                    how: std::net::Shutdown::Write,
                })
                .expect("shutdown");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::Shutdown);
            // The data, then end of stream: the shutdown sent a FIN.
            for expected in [&b"obol"[..], b""] {
                let _recv = engine
                    .submit(SyscallOp::Recv {
                        target: server.as_fd().into(),
                        buf: IoBuf::new(Heap::new(8)),
                    })
                    .expect("recv");
                let Done::Recv(buf) = only(engine).done else { panic!("not a receive") };
                assert_eq!(buf.as_slice(), expected);
            }
        });
    }

    #[test]
    fn a_refused_connect_fails() {
        each(&POLLERS, |engine| {
            // A port that was just free: nothing listens on it any more.
            let address = listener().1;
            let client = new_socket(engine);
            let _connect = engine
                .submit(SyscallOp::Connect { target: client.as_fd().into(), address })
                .expect("connect");
            let outcome = only(engine).outcome;
            core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                        if error.kind() == ErrorKind::ConnectionRefused
                ,
                "{outcome:?}"
            );
        });
    }

    /// A staged connect is prepared at a later kernel entry, so its
    /// address must live in the engine, not on the caller's stack. Also
    /// covers registered targets for every new socket operation.
    #[test]
    fn staged_connects_on_registered_sockets() {
        each(&POLLERS, |engine| {
            let (listener, address) = listener();
            let listening = engine.register(listener).expect("register listener");
            let client = new_socket(engine);
            let client = engine.register(client).expect("register client");
            let _connect =
                engine.queue(SyscallOp::Connect { target: client.into(), address }).expect("queue");
            let accept = engine
                .submit(SyscallOp::Accept { target: listening.into(), setup: None })
                .expect("accept");
            let mut server = None;
            while let Some(done) = engine.wait().expect("wait") {
                if done.cookie == accept.cookie() {
                    server = Some(created(done));
                } else {
                    assert_eq!(done.outcome, TerminalOutcome::Completed(0), "connected");
                }
            }
            drop(server.expect("accepted"));
            let _shutdown = engine
                .submit(SyscallOp::Shutdown {
                    target: client.into(),
                    how: std::net::Shutdown::Both,
                })
                .expect("shutdown");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        });
    }

    /// A connect that fails at once (wrong address family) is a
    /// completion, not a rejection, on readiness backends too.
    #[test]
    fn an_immediately_failing_connect_completes() {
        each(&POLLERS, |engine| {
            let client = new_socket(engine);
            let address = core::net::SocketAddr::from((core::net::Ipv6Addr::LOCALHOST, 9));
            let _connect = engine
                .submit(SyscallOp::Connect { target: client.as_fd().into(), address })
                .expect("accepted, then failed");
            let outcome = only(engine).outcome;
            core::assert_matches!(outcome, TerminalOutcome::Failed { .. }, "{outcome:?}");
        });
    }

    #[test]
    fn a_cancelled_accept_leaves_the_listener_working() {
        each(&POLLERS, |engine| {
            let (listener, address) = listener();
            let ticket = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                .expect("accept");
            let _canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            core::assert_matches!(done.done, Done::Accept(None), "{:?}", done.done);

            let _client = std::net::TcpStream::connect(address).expect("connect");
            let _accept = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                .expect("accept");
            drop(created(only(engine)));
        });
    }

    /// Readiness backends cannot accept on a blocking listener without
    /// risking a blocked thread; io_uring can.
    #[test]
    fn blocking_listeners_are_refused_by_readiness_only() {
        let (listener, address) = listener();
        listener.set_nonblocking(false).expect("blocking");
        each(&[EPOLL], |engine| {
            let rejected = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                .expect_err("blocking listener");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(rejected.op, SyscallOp::Accept { .. }, "comes back intact");
        });
        each(&[URING], |engine| {
            let _client = std::net::TcpStream::connect(address).expect("connect");
            let _accept = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                .expect("accept");
            drop(created(only(engine)));
        });
    }

    #[test]
    fn the_pool_creates_and_shuts_down_sockets() {
        each(&[POOL], |engine| {
            drop(new_socket(engine));
            let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let _shutdown = engine
                .submit(SyscallOp::Shutdown {
                    target: left.as_fd().into(),
                    how: std::net::Shutdown::Write,
                })
                .expect("shutdown");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let mut rest = Vec::new();
            std::io::Read::read_to_end(&mut &right, &mut rest).expect("end of stream");
            assert_eq!(rest, b"");
            // Waiting for a connection could block a worker forever.
            let rejected = engine
                .submit(SyscallOp::Accept { target: left.as_fd().into(), setup: None })
                .expect_err("no backend");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        });
    }

    fn bind(engine: &mut Engine<'_, Heap>, fd: &OwnedFd, address: &str) -> TerminalOutcome {
        let address = address.parse().expect("address");
        let _ticket =
            engine.submit(SyscallOp::Bind { target: fd.as_fd().into(), address }).expect("bind");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Bind);
        done.outcome
    }

    fn listen(engine: &mut Engine<'_, Heap>, fd: &OwnedFd) -> TerminalOutcome {
        let _ticket = engine
            .submit(SyscallOp::Listen { target: fd.as_fd().into(), backlog: 16 })
            .expect("listen");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Listen);
        done.outcome
    }

    /// `Socket`, `Bind` and `Listen` build a listener inside the engine,
    /// which registers as one and accepts where the primary accepts.
    #[test]
    fn a_listener_is_built_inside_the_engine() {
        use crate::resource::Listener;
        each(&WITH_INLINE, |engine| {
            let fd = new_socket(engine);
            assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
            assert_eq!(listen(engine, &fd), TerminalOutcome::Completed(0));
            let address = rustix::net::getsockname(&fd).expect("address");
            let address = core::net::SocketAddr::try_from(address).expect("an IP address");
            assert_ne!(address.port(), 0, "the system picked a port");
            let accepts = engine.supports(SyscallOpKind::Accept);
            let id = engine.register_as::<Listener>(fd).expect("a listener");
            let client = std::net::TcpStream::connect(address).expect("connect");
            if !accepts {
                return;
            }
            let _accept = engine
                .submit(SyscallOp::Accept { target: id.into(), setup: None })
                .expect("accept");
            let server = created(only(engine));
            let peer = rustix::net::getpeername(&server).expect("peer").expect("named");
            let peer = core::net::SocketAddr::try_from(peer).expect("an IP address");
            assert_eq!(peer, client.local_addr().expect("client address"));
        });
    }

    /// An address another socket holds, or no interface has, fails the
    /// bind and leaves the socket unbound.
    #[test]
    fn a_taken_or_foreign_address_fails_the_bind() {
        each(&WITH_INLINE, |engine| {
            let (_holder, taken) = listener();
            let fd = new_socket(engine);
            let outcome = bind(engine, &fd, &taken.to_string());
            core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                        if error.kind() == ErrorKind::AddressInUse
                ,
                "{outcome:?}"
            );
            // TEST-NET-1 (RFC 5737): assigned to no interface.
            let outcome = bind(engine, &fd, "192.0.2.1:0");
            core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                        if error.kind() == ErrorKind::AddressNotAvailable
                ,
                "{outcome:?}"
            );
            // Still unbound: a bind to a free address succeeds.
            assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
        });
    }

    /// Only `Inline` binds and listens, and only on an IP socket:
    /// anything else is rejected, the operation intact.
    #[test]
    fn bind_and_listen_have_no_other_route() {
        each(&ALL, |engine| {
            let fd = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("socket");
            let address = "127.0.0.1:0".parse().expect("address");
            let rejected = engine
                .submit(SyscallOp::Bind { target: fd.as_fd().into(), address })
                .expect_err("no backend");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Bind { address: a, .. } if a == address);
        });
        each(&WITH_INLINE, |engine| {
            let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let rejected = engine
                .submit(SyscallOp::Listen { target: left.as_fd().into(), backlog: 1 })
                .expect_err("not an IP socket");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Listen { backlog: 1, .. });
        });
    }

    /// A registered socket binds like a borrowed one.
    #[test]
    fn a_registered_socket_binds() {
        use crate::resource::Sequential;
        each(&WITH_INLINE, |engine| {
            let fd = new_socket(engine);
            let kept = fd.try_clone().expect("dup");
            let id = engine.register_as::<Sequential>(fd).expect("register");
            let address = "127.0.0.1:0".parse().expect("address");
            let _ticket =
                engine.submit(SyscallOp::Bind { target: id.into(), address }).expect("bind");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Bind);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let bound = rustix::net::getsockname(&kept).expect("address");
            let bound = core::net::SocketAddr::try_from(bound).expect("an IP address");
            assert_ne!(bound.port(), 0, "bound");
        });
    }

    /// A registered socket keeps the kind it was registered as, so it is
    /// refused `Listen`, intact; the same socket borrowed listens.
    #[test]
    fn listen_refuses_a_registered_socket() {
        use crate::resource::Sequential;
        each(&WITH_INLINE, |engine| {
            let fd = new_socket(engine);
            assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
            let kept = fd.try_clone().expect("dup");
            let id = engine.register_as::<Sequential>(fd).expect("register");
            let rejected = engine
                .submit(SyscallOp::Listen { target: id.into(), backlog: 7 })
                .expect_err("registered");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Listen { backlog: 7, .. });
            // Control: the refusal is the registration's, not the socket's.
            assert_eq!(listen(engine, &kept), TerminalOutcome::Completed(0));
        });
    }

    fn set_up_socket(
        engine: &mut Engine<'_, Heap>,
        setup: &SocketSetup<'_>,
    ) -> Result<OwnedFd, ErrorKind> {
        let op = SyscallOp::Socket {
            domain: SocketDomain::Ipv4,
            kind: SocketType::Stream,
            setup: Some(setup),
        };
        match engine.submit(op) {
            Ok(_ticket) => Ok(created(only(engine))),
            Err(rejected) => {
                core::assert_matches!(rejected.op, SyscallOp::Socket { setup: Some(s), .. }
                        if core::ptr::eq(s, setup),
                    "handed back intact"
                );
                Err(rejected.error.kind())
            }
        }
    }

    const fn shared_port() -> SocketSetup<'static> {
        let mut setup = SocketSetup::new();
        setup.common.reuse = Some(ReuseMode::SharedPort);
        setup
    }

    /// A socket with a setup comes back with its options set, and the
    /// rest of the listener follows.
    #[test]
    fn a_socket_comes_set_up() {
        each(&WITH_INLINE, |engine| {
            let mut setup = SocketSetup::new();
            setup.common.reuse = Some(ReuseMode::RestartSafe);
            let fd = set_up_socket(engine, &setup).expect("set up");
            assert!(rustix::net::sockopt::socket_reuseaddr(&fd).expect("SO_REUSEADDR"));
            assert!(!rustix::net::sockopt::socket_reuseport(&fd).expect("SO_REUSEPORT"));
            assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
            assert_eq!(listen(engine, &fd), TerminalOutcome::Completed(0));
        });
    }

    /// `SharedPort` lets every shard's listener bind the same port; without
    /// it the second bind fails.
    #[test]
    fn shared_port_lets_listeners_share_a_port() {
        each(&WITH_INLINE, |engine| {
            let setup = shared_port();
            let first = set_up_socket(engine, &setup).expect("set up");
            assert_eq!(bind(engine, &first, "127.0.0.1:0"), TerminalOutcome::Completed(0));
            assert_eq!(listen(engine, &first), TerminalOutcome::Completed(0));
            let address = rustix::net::getsockname(&first).expect("address");
            let address = core::net::SocketAddr::try_from(address).expect("IP").to_string();

            let second = set_up_socket(engine, &setup).expect("set up");
            assert_eq!(bind(engine, &second, &address), TerminalOutcome::Completed(0));
            assert_eq!(listen(engine, &second), TerminalOutcome::Completed(0));

            let alone = new_socket(engine);
            let outcome = bind(engine, &alone, &address);
            core::assert_matches!(outcome, TerminalOutcome::Failed { error, .. }
                    if error.kind() == ErrorKind::AddressInUse,
                "{outcome:?}"
            );
        });
    }

    /// A setup the socket refuses rejects the operation, intact; so does
    /// eBPF steering with maps, before any socket exists.
    #[test]
    fn a_failing_setup_rejects_the_socket() {
        use crate::options::linux::{EbpfSteering, Steering};
        each(&WITH_INLINE, |engine| {
            // An IPv6 option on an IPv4 socket.
            let mut setup = SocketSetup::new();
            setup.common.ipv6_v6only = Some(true);
            let kind = set_up_socket(engine, &setup).expect_err("refused");
            core::assert_matches!(
                kind,
                ErrorKind::Unsupported | ErrorKind::InvalidInput,
                "{kind:?}"
            );

            let map = memfd();
            let mut setup = SocketSetup::new();
            setup.linux.steering = Some(Steering::Ebpf(EbpfSteering {
                prog: map.as_fd(),
                sockarray: Some(map.as_fd()),
                load_map: None,
                shard_index: 0,
            }));
            assert_eq!(set_up_socket(engine, &setup).expect_err("refused"), ErrorKind::Unsupported);
        });
    }

    /// A staged socket takes a `'static` setup: applied inline at `queue`,
    /// a refusal rejected there, intact, with nothing left to flush.
    #[test]
    fn a_staged_socket_is_set_up_or_rejected() {
        const fn v6_only() -> SocketSetup<'static> {
            let mut setup = SocketSetup::new();
            setup.common.ipv6_v6only = Some(true);
            setup
        }
        static SHARED: SocketSetup<'static> = shared_port();
        static REFUSED: SocketSetup<'static> = v6_only();
        fn socket<'env>(setup: &'static SocketSetup<'static>) -> SyscallOp<'env, 'static, Heap> {
            SyscallOp::Socket {
                domain: SocketDomain::Ipv4,
                kind: SocketType::Stream,
                setup: Some(setup),
            }
        }
        each(&WITH_INLINE, |engine| {
            let _ticket = engine.queue(socket(&SHARED)).expect("staged");
            engine.flush().expect("flush");
            let fd = created(only(engine));
            assert!(rustix::net::sockopt::socket_reuseport(&fd).expect("SO_REUSEPORT"));

            let rejected = engine.queue(socket(&REFUSED)).expect_err("refused");
            let kind = rejected.error.kind();
            core::assert_matches!(
                kind,
                ErrorKind::Unsupported | ErrorKind::InvalidInput,
                "{kind:?}"
            );
            core::assert_matches!(rejected.op, SyscallOp::Socket { setup: Some(s), .. }
                if core::ptr::eq(s, &raw const REFUSED));
            engine.flush().expect("nothing staged");
            assert!(engine.reap().is_none(), "no completion for a rejection");
        });
    }

    /// Only `Inline` sets a socket up; no other backend takes a setup.
    #[test]
    fn a_setup_needs_inline() {
        each(&ALL, |engine| {
            let setup = shared_port();
            assert_eq!(
                set_up_socket(engine, &setup).expect_err("no route"),
                ErrorKind::Unsupported
            );
            drop(new_socket(engine));
        });
    }

    #[test]
    fn socket_creation_falls_back_to_the_pool() {
        each(&[URING], |engine| {
            engine.decline_on_uring(SyscallOpKind::Socket);
            drop(new_socket(engine));
        });
    }

    #[test]
    fn io_uring_registers_files_in_its_fixed_table() {
        use crate::sys::Attachment;
        each(&ALL, |engine| {
            let id = engine.register(memfd()).expect("register");
            let expected = if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
                Attachment::Fixed(i32::try_from(id.id().index).expect("small index"))
            } else {
                Attachment::Plain
            };
            assert_eq!(engine.attachment_of(id), Some(expected));
        });
    }

    #[test]
    fn io_uring_without_a_fixed_table_uses_descriptor_numbers() {
        use crate::sys::Attachment;
        each(&[URING], |engine| {
            engine.forget_fixed_files_on_uring();
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            assert_eq!(engine.attachment_of(id), Some(Attachment::Plain));
            let _ticket = engine
                .submit(SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            assert_eq!(file_contents(&file, 1), b"x");
            drop(engine.unregister(id).expect("unregister"));
        });
    }

    /// A one-shot operation holds no registration, so its fixed-file entry
    /// may be emptied and reused while it is pending. The kernel keeps the
    /// file the operation started with (pins that claim).
    #[test]
    fn a_pending_operation_keeps_its_file_when_the_slot_is_reused() {
        each(&[URING], |engine| {
            let (reader, mut writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let _ticket = engine
                .submit(SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(1)),
                    offset: None,
                })
                .expect("submit");
            drop(engine.unregister(id).expect("one-shot operations hold nothing"));
            let other = memfd();
            let reused = engine.register(other.try_clone().expect("dup")).expect("register");
            assert_eq!(reused.id().index, id.id().index, "the slot is reused");
            std::io::Write::write_all(&mut writer, b"!").expect("write");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1));
            core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"!");
            assert_eq!(file_contents(&other, 1), b"", "the new file was not touched");
        });
    }

    /// Assumes the kernel drops a fixed-file entry's reference before the
    /// update returns, as it does here; older kernels may defer it.
    #[test]
    fn unregistering_releases_the_kernels_reference() {
        each(&ALL, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK).expect("nonblocking");
            let id = engine.register(writer).expect("register");
            let mut byte = [0_u8; 1];
            let open = rustix::io::read(&reader, &mut byte).expect_err("a writer is open");
            assert_eq!(open, rustix::io::Errno::AGAIN);
            // If a fixed-file entry still held the file, this would not be
            // the last writer and the read would not see end of file.
            drop(engine.unregister(id).expect("unregister"));
            assert_eq!(rustix::io::read(&reader, &mut byte), Ok(0));
        });
    }

    #[test]
    fn a_reused_file_slot_reaches_the_new_file() {
        each(&ALL, |engine| {
            let (old, new) = (memfd(), memfd());
            let first = engine.register(old.try_clone().expect("dup")).expect("register");
            drop(engine.unregister(first).expect("unregister"));
            let second = engine.register(new.try_clone().expect("dup")).expect("register");
            assert_eq!(second.id().index, first.id().index, "the slot is reused");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: second.into(),
                    buf: filled(b"x"),
                    offset: Some(0),
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            assert_eq!(file_contents(&new, 1), b"x");
            assert_eq!(file_contents(&old, 1), b"");
        });
    }

    /// Several operations may be in flight on one registered descriptor.
    #[test]
    fn concurrent_operations_on_one_registered_descriptor() {
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let first = engine.submit(read_op(id.into(), 4)).expect("first");
            let second = engine.submit(read_op(id.into(), 4)).expect("second");
            assert!(engine.reap().is_none());

            std::io::Write::write_all(&mut &writer, b"abcdefgh").expect("write");
            let mut cookies = vec![only(engine).cookie, only(engine).cookie];
            cookies.sort_by_key(CompletionCookie::raw_value);
            let mut expected = vec![first.cookie(), second.cookie()];
            expected.sort_by_key(CompletionCookie::raw_value);
            assert_eq!(cookies, expected);
        });
    }

    /// A descriptor opened in the wrong direction fails instead of waiting
    /// for a readiness that never comes.
    #[test]
    fn wrong_direction_fails() {
        each(&POLLERS, |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: reader.as_fd().into(),
                    buf: filled(b"x"),
                    offset: None,
                })
                .expect("submit");
            let error = only(engine).outcome.to_result().expect_err("read end is not writable");
            assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        });
    }

    #[test]
    fn unregister_waits_for_operations_holding_the_descriptor() {
        each(&[EPOLL], |engine| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let id = engine.register(reader).expect("register");
            let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
            assert_eq!(engine.unregister(id).expect_err("in use").kind(), ErrorKind::Busy);
            let _canceling = engine.cancel(ticket);
            let _ = only(engine);
            engine.unregister(id).expect("unregister");
        });
    }

    /// A detached descriptor moves to an engine on another thread, of any
    /// primary, keeps its kind, and works there; the blocking mode the
    /// sender set stays counted on the way and is restored by the
    /// receiver's last registration (decision 46, Q8).
    #[test]
    fn detached_descriptors_move_between_engines() {
        use crate::resource::Listener;
        use std::net::{TcpListener, TcpStream};
        // Let go by `unregister`, or by the receiving scope's end.
        for (from, to, unregister) in ALL
            .into_iter()
            .flat_map(|f| ALL.into_iter().flat_map(move |t| [(f, t, true), (f, t, false)]))
        {
            {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let address = listener.local_addr().expect("address");
                let listener: OwnedFd = listener.into();
                let kept = listener.try_clone().expect("dup");
                let parcel = Engine::<Heap>::scope(&PCB, &config(from), |engine| {
                    let id = engine.register_as::<Listener>(listener).expect("register");
                    engine.detach(&PCB, id).expect("detach")
                })
                .expect("engine");
                // Detached, the mode is as the sender left it.
                assert_eq!(nonblocking(&kept), from == EPOLL, "{from:?} -> {to:?}");
                thread::scope(|threads| {
                    threads
                        .spawn(move || {
                            Engine::<Heap>::scope(&PCB, &config(to), |engine| {
                                let id = engine.adopt(parcel).expect("adopt");
                                assert_eq!(
                                    nonblocking(&kept),
                                    from == EPOLL || to == EPOLL,
                                    "{from:?} -> {to:?}"
                                );
                                if engine.supports(SyscallOpKind::Accept) {
                                    let _ticket = engine
                                        .submit(SyscallOp::Accept {
                                            target: id.into(),
                                            setup: None,
                                        })
                                        .expect("submit");
                                    let _client = TcpStream::connect(address).expect("connect");
                                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                                }
                                if unregister {
                                    drop(engine.unregister(id).expect("unregister"));
                                    assert!(!nonblocking(&kept), "{from:?} -> {to:?}: restored");
                                }
                            })
                            .expect("engine");
                            assert!(!nonblocking(&kept), "{from:?} -> {to:?}: the scope's end");
                        })
                        .join()
                        .expect("thread");
                });
            }
        }
    }

    /// An unsubmitted operation, its buffer with it, moves to an engine
    /// on another thread, of any primary, and runs there; one naming a
    /// registered descriptor stays, handed back intact (decision 46).
    #[test]
    fn detached_operations_move_between_engines() {
        // A `'static` borrow, as a detached operation needs.
        let file: &'static OwnedFd = {
            static mut FILE: Option<OwnedFd> = None;
            let pointer = &raw mut FILE;
            // SAFETY: `pointer` is `FILE`'s, valid for `'static`, and the
            // harness runs this test function once, so this is the only
            // reference to `FILE` ever made.
            let slot = unsafe { &mut *pointer };
            slot.insert(memfd())
        };
        for from in ALL {
            for to in ALL {
                let parcel = Engine::<Heap>::scope(&PCB, &config(from), |engine| {
                    let mut buf = IoBuf::new(Heap::new(5));
                    buf.fill_from(b"moved");
                    let op = SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) };
                    let (reader, _writer) = std::io::pipe().expect("pipe");
                    let id = engine.register(reader).expect("register");
                    let named = read_op(id.into(), 8);
                    let refused = engine.detach_op(named).expect_err("names a registration");
                    assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                    let Some(TargetDescriptor::Registered(back)) = refused.op.target() else {
                        panic!("handed back changed");
                    };
                    assert_eq!(back, id.id());
                    engine.detach_op(op).expect("detach")
                })
                .expect("engine");
                thread::scope(|threads| {
                    threads
                        .spawn(move || {
                            Engine::<Heap>::scope(&PCB, &config(to), |engine| {
                                let op = engine.adopt_op(parcel);
                                let _ticket = engine.submit(op).expect("submit");
                                let done = only(engine);
                                assert_eq!(done.outcome, TerminalOutcome::Completed(5));
                            })
                            .expect("engine");
                        })
                        .join()
                        .expect("thread");
                });
                let mut bytes = [0_u8; 5];
                assert_eq!(rustix::io::pread(file, &mut bytes, 0).expect("pread"), 5);
                assert_eq!(&bytes, b"moved", "{from:?} -> {to:?}");
            }
        }
    }

    /// Detach refuses what `unregister` refuses, and a block that is not
    /// the engine's; the descriptor then stays registered.
    #[test]
    fn detach_refuses_and_leaves_the_registration() {
        use crate::resource::{Seekable, Sequential};
        static OTHER: ProcessControlBlock = ProcessControlBlock::new();
        for backends in ALL {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let (reader, _writer) = std::io::pipe().expect("pipe");
                let id = engine.register_as::<Sequential>(reader).expect("register");
                let wrong = engine.detach(&OTHER, id).expect_err("another block");
                assert_eq!(wrong.kind(), ErrorKind::InvalidInput);
                // Every primary refuses while an operation names it, also
                // io_uring, whose operations hold the kernel's reference
                // (which `unregister` does not wait for): running, ...
                if backends != POOL {
                    let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
                    let busy = engine.detach(&PCB, id).expect_err("in flight");
                    assert_eq!(busy.kind(), ErrorKind::Busy);
                    let _canceling = engine.cancel(ticket);
                    let _ = only(engine);
                }
                // ... or finished but not reaped. An operation on another
                // registration does not count.
                let file = engine.register_as::<Seekable>(memfd()).expect("register");
                let _ticket = engine.submit(read_op(file.into(), 8)).expect("submit");
                let busy = engine.detach(&PCB, file).expect_err("not reaped");
                assert_eq!(busy.kind(), ErrorKind::Busy);
                let _ = only(engine);
                drop(engine.detach(&PCB, file).expect("reaped"));
                let parcel = engine.detach(&PCB, id).expect("detach");
                let stale = engine.detach(&PCB, id).expect_err("gone");
                assert_eq!(stale.kind(), ErrorKind::BadDescriptor);
                drop(parcel);
            })
            .expect("engine");
        }
    }

    /// A refused adoption hands the parcel back intact, to be adopted
    /// later: from an engine on another block, or with a full table.
    #[test]
    fn a_refused_adoption_hands_the_parcel_back() {
        use crate::resource::Sequential;
        static OTHER: ProcessControlBlock = ProcessControlBlock::new();
        for backends in ALL {
            let socket = stream_socket();
            let kept = socket.try_clone().expect("dup");
            let parcel = Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_as::<Sequential>(socket).expect("register");
                engine.detach(&PCB, id).expect("detach")
            })
            .expect("engine");
            let parcel = Engine::<Heap>::scope(&OTHER, &config(backends), |engine| {
                let (error, parcel) = engine.adopt(parcel).expect_err("another block");
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                parcel
            })
            .expect("engine");
            let full = config(backends).with_registered_files(1);
            Engine::<Heap>::scope(&PCB, &full, |engine| {
                let other = engine.register(memfd()).expect("register");
                let (error, parcel) = engine.adopt(parcel).expect_err("full");
                assert_eq!(error.kind(), ErrorKind::Busy);
                assert_eq!(nonblocking(&kept), backends == EPOLL, "the count is still held");
                drop(engine.unregister(other).expect("unregister"));
                let id = engine.adopt(parcel).expect("adopt");
                drop(engine.unregister(id).expect("unregister"));
            })
            .expect("engine");
            assert!(!nonblocking(&kept), "{backends:?}");
        }
    }

    /// A parcel dropped unadopted lets go of its count, restoring the
    /// mode if no other registration needs it, and closes the descriptor.
    #[test]
    fn an_unadopted_parcel_restores_the_mode_and_closes() {
        use crate::resource::Sequential;
        Engine::<Heap>::scope(&PCB, &config(EPOLL), |engine| {
            let socket = stream_socket();
            let kept = socket.try_clone().expect("dup");
            let first = engine.register(socket.try_clone().expect("dup")).expect("register");
            let second = engine.register_as::<Sequential>(socket).expect("register");
            let parcel = engine.detach(&PCB, second).expect("detach");
            drop(engine.unregister(first).expect("unregister"));
            assert!(nonblocking(&kept), "the parcel still counts");
            drop(parcel);
            assert!(!nonblocking(&kept), "its drop restores the mode");

            let (ours, peer) = std::os::unix::net::UnixStream::pair().expect("pair");
            let id = engine.register_as::<Sequential>(ours).expect("register");
            drop(engine.detach(&PCB, id).expect("detach"));
            let mut byte = [0_u8; 1];
            assert_eq!(std::io::Read::read(&mut &peer, &mut byte).expect("read"), 0, "closed");
        })
        .expect("engine");
    }

    #[test]
    fn drop_with_operations_in_flight_does_not_hang() {
        for backends in ALL {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let file = memfd();
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                for _ in 0..2 {
                    // Some backends refuse some of these; only the accepted ones matter.
                    engine.submit(read_op(reader.as_fd().into(), 4096)).ok();
                    engine.submit(read_op(file.as_fd().into(), 4096)).ok();
                }
                engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) }).ok();
                assert!(engine.in_flight() >= 2);
            })
            .expect("engine");
        }
    }

    #[test]
    fn panic_inside_the_scope_does_not_hang() {
        for backends in ALL {
            let outcome = std::panic::catch_unwind(|| {
                let (reader, _writer) = std::io::pipe().expect("pipe");
                let file = memfd();
                Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                    engine.submit(read_op(reader.as_fd().into(), 64)).ok();
                    engine.submit(read_op(file.as_fd().into(), 64)).ok();
                    panic!("inside the scope");
                })
            });
            assert!(outcome.is_err(), "{backends:?}");
        }
    }

    /// A pool result posted while the engine is about to sleep must still
    /// wake it: many short pool jobs, each awaited with a blocking wait.
    #[test]
    fn pool_results_always_wake_the_engine() {
        let rounds = 500;
        each(&[EPOLL, URING, POOL], |engine| {
            // Push reads to the pool even when io_uring could serve them.
            engine.decline_on_uring(SyscallOpKind::Read);
            let file = memfd();
            for _ in 0..rounds {
                let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
                assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
                assert_eq!(only(engine).cookie, ticket.cookie());
            }
        });
    }

    /// Cancelling races workers picking jobs up: every job still completes
    /// exactly once, either cancelled or done, with its buffer.
    #[test]
    fn pool_cancellation_races_workers() {
        for backends in [EPOLL, POOL] {
            let config = config(backends).with_capacity(64).with_workers(2);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                let file = memfd();
                for _ in 0..20 {
                    let tickets: Vec<_> = (0..engine.capacity())
                        .map(|_| engine.submit(read_op(file.as_fd().into(), 8)).expect("submit"))
                        .collect();
                    for ticket in tickets {
                        let _canceling = engine.cancel(ticket);
                    }
                    let mut completed = 0;
                    while let Some(done) = engine.wait().expect("wait") {
                        core::assert_matches!(
                            done.outcome,
                            TerminalOutcome::Completed(_)
                                | TerminalOutcome::Canceled(CancelEffect::NoEffect)
                        );
                        core::assert_matches!(done.done, Done::Read(ref buf) if buf.capacity() == 8);
                        completed += 1;
                    }
                    assert_eq!(completed, engine.capacity());
                }
            })
            .expect("engine");
        }
    }

    /// A new, empty directory under the system's temporary directory, open
    /// as a descriptor, removed with everything in it when dropped.
    struct Scratch {
        path: std::path::PathBuf,
        dir: OwnedFd,
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            use portable_atomic::AtomicU32;
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let unique = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("charon-{tag}-{}-{unique}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir(&path).expect("scratch directory");
            let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC;
            let dir = rustix::fs::open(&path, flags, rustix::fs::Mode::empty()).expect("open");
            Self { path, dir }
        }

        fn has(&self, name: &str) -> bool {
            self.path.join(name).exists()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // Best effort; a leftover directory fails no test.
            std::fs::remove_dir_all(&self.path).ok();
        }
    }

    fn path(name: &str) -> KernelPath {
        KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"))
    }

    #[track_caller]
    fn assert_failed(outcome: TerminalOutcome, kind: ErrorKind) {
        core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == kind
            ,
            "expected {kind:?}, got {outcome:?}"
        );
    }

    #[test]
    fn directories_are_created_renamed_and_removed() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("paths");
            let id = engine
                .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
                .expect("register");
            let borrowed = Some(scratch.dir.as_fd().into());
            let registered = Some(id.into());
            let expected = if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
                Backend::LinuxIoUring
            } else {
                Backend::BlockingPool
            };

            let ticket = engine
                .submit(SyscallOp::MkdirAt { dir: borrowed, path: path("asphodel") })
                .expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(expected));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::MkdirAt(back) = done.done else { panic!("not a mkdir") };
            assert_eq!(back.as_c_str(), c"asphodel");
            assert!(scratch.has("asphodel"));

            // It exists now. Registered directories go by number, never by
            // fixed-file index, which io_uring refuses for paths.
            let _ticket =
                engine.submit(SyscallOp::MkdirAt { dir: registered, path: back }).expect("submit");
            assert_failed(only(engine).outcome, ErrorKind::AlreadyExists);

            let _ticket = engine
                .submit(SyscallOp::RenameAt {
                    from_dir: registered,
                    from: path("asphodel"),
                    to_dir: borrowed,
                    to: path("elysium"),
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::RenameAt { from, to } = done.done else { panic!("not a rename") };
            assert_eq!((from.as_c_str(), to.as_c_str()), (c"asphodel", c"elysium"));
            assert!(!scratch.has("asphodel") && scratch.has("elysium"));

            let unlink =
                |name, kind| SyscallOp::UnlinkAt { dir: registered, path: path(name), kind };
            let _ticket = engine.submit(unlink("elysium", UnlinkKind::File)).expect("submit");
            assert_failed(only(engine).outcome, ErrorKind::IsADirectory);
            assert!(scratch.has("elysium"), "unchanged after the failure");
            let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::UnlinkAt(ref back) if back.as_c_str() == c"elysium");
            assert!(!scratch.has("elysium"));
            let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
            assert_failed(only(engine).outcome, ErrorKind::NotFound);

            // Every hold on the directory ended with its operation.
            drop(engine.unregister(id).expect("unregister"));
        });
    }

    #[test]
    fn absolute_paths_need_no_directory() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("absolute");
            let absolute = scratch.path.join("tartarus");
            let absolute = absolute.to_str().expect("UTF-8 temporary directory");
            let _ticket = engine
                .submit(SyscallOp::MkdirAt { dir: None, path: path(absolute) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert!(scratch.has("tartarus"));
        });
    }

    /// io_uring looks a path operation's directory up by number in a worker
    /// thread, after `submit` returned; the driver's own reference keeps
    /// the number naming the same directory.
    #[test]
    fn a_borrowed_directory_may_be_closed_once_submitted() {
        each(&[URING], |engine| {
            let (target, decoy) = (Scratch::new("target"), Scratch::new("decoy"));
            for round in 0..20 {
                let name = format!("shade-{round}");
                let dir = target.dir.try_clone().expect("dup");
                let _ticket = engine
                    .submit(SyscallOp::MkdirAt { dir: Some(dir.as_fd().into()), path: path(&name) })
                    .expect("submit");
                drop(dir);
                // Most likely takes the number `dir` had.
                let reused = decoy.dir.try_clone().expect("dup");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                drop(reused);
                assert!(target.has(&name) && !decoy.has(&name), "{name}");
            }
        });
    }

    #[test]
    fn path_operations_link() {
        each(&[URING], |engine| {
            let scratch = Scratch::new("chain");
            let id = engine
                .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
                .expect("register");
            let dir = Some(id.into());
            let tickets = engine
                .submit_chain([
                    SyscallOp::MkdirAt { dir, path: path("lethe") },
                    SyscallOp::RenameAt {
                        from_dir: dir,
                        from: path("lethe"),
                        to_dir: dir,
                        to: path("mnemosyne"),
                    },
                    SyscallOp::UnlinkAt { dir, path: path("mnemosyne"), kind: UnlinkKind::File },
                ])
                .expect("chain");
            let mut outcomes = Vec::new();
            while let Some(done) = engine.wait().expect("wait") {
                outcomes.push((done.cookie, done.outcome));
            }
            outcomes.sort_by_key(|&(cookie, _)| {
                tickets.iter().position(|ticket| ticket.cookie() == cookie)
            });
            let outcomes: Vec<_> = outcomes.into_iter().map(|(_, outcome)| outcome).collect();
            // The unlink fails on a directory; the first two ran in order.
            assert_eq!(outcomes[..2], [TerminalOutcome::Completed(0); 2]);
            assert_failed(outcomes[2], ErrorKind::IsADirectory);
            assert!(scratch.has("mnemosyne") && !scratch.has("lethe"));
            drop(engine.unregister(id).expect("unregister"));
        });
    }

    fn open<'e>(
        name: &str,
        access: FileAccess,
        disposition: Disposition,
    ) -> SyscallOp<'e, 'static, Heap> {
        SyscallOp::OpenAt {
            dir: None,
            path: path(name),
            access,
            disposition,
            setup: crate::options::OpenSetup::cached(),
        }
    }

    #[test]
    fn files_are_opened_written_and_closed() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("open");
            let borrowed = Some(scratch.dir.as_fd().into());
            let create = |access| SyscallOp::OpenAt {
                dir: borrowed,
                path: path("obol"),
                access,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::cached(),
            };
            let _ticket = engine.submit(create(FileAccess::ReadWrite)).expect("submit");
            let file = created(only(engine));
            assert!(scratch.has("obol"));
            let _ticket = engine
                .submit(SyscallOp::Write {
                    target: file.as_fd().into(),
                    buf: filled(b"fare"),
                    offset: Some(0),
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            assert_eq!(file_contents(&file, 8), b"fare");

            let _ticket = engine.submit(SyscallOp::Close { descriptor: file }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::Close(None), "closed, not handed back");

            // Creating it again fails; a creating open may have had an
            // effect, so the failure is uncertain.
            let _ticket = engine.submit(create(FileAccess::Write)).expect("submit");
            let done = only(engine);
            core::assert_matches!(
                    done.outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                        if error.kind() == ErrorKind::AlreadyExists
                ,
                "{:?}",
                done.outcome
            );
            let Done::OpenAt { file: None, path: back } = done.done else { panic!("a file") };
            assert_eq!(back.as_c_str(), c"obol");

            // Opening a missing file has no effect.
            let missing = scratch.path.join("charybdis");
            let missing = missing.to_str().expect("UTF-8 temporary directory");
            let _ticket = engine
                .submit(open(missing, FileAccess::Read, Disposition::OpenExisting))
                .expect("submit");
            assert_failed(only(engine).outcome, ErrorKind::NotFound);

            // Truncating needs write access: refused, and handed back.
            let rejected = engine
                .submit(open(missing, FileAccess::Read, Disposition::CreateOrTruncate))
                .expect_err("read-only truncation");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::OpenAt { path: back, .. } = rejected.op else { panic!("changed") };
            assert_eq!(back.as_c_str().to_bytes(), missing.as_bytes());
            assert_eq!(engine.in_flight(), 0);
            assert!(!scratch.has("charybdis"));
        });
    }

    /// Opening is non-blocking, so a FIFO without a writer never holds a
    /// pool worker (the open would wait forever otherwise).
    #[test]
    fn opening_a_fifo_never_waits() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("fifo");
            rustix::fs::mknodat(
                &scratch.dir,
                "styx",
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                0,
            )
            .expect("mkfifo");
            let fifo = scratch.path.join("styx");
            let fifo = fifo.to_str().expect("UTF-8 temporary directory");
            let _ticket = engine
                .submit(open(fifo, FileAccess::Read, Disposition::OpenExisting))
                .expect("submit");
            drop(created(only(engine)));
        });
    }

    #[test]
    fn closing_a_pipe_end_reaches_the_other_end() {
        each(&ALL, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let _ticket =
                engine.submit(SyscallOp::Close { descriptor: writer.into() }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::Close(None));
            let mut rest = Vec::new();
            std::io::Read::read_to_end(&mut &reader, &mut rest).expect("end of stream");
            assert_eq!(rest, b"");
        });
    }

    /// A close the pool withdrew before running hands the descriptor back,
    /// still open; one that ran closed it.
    #[test]
    fn a_cancelled_close_hands_the_descriptor_back() {
        for backends in [EPOLL, POOL] {
            let config = config(backends).with_capacity(64).with_workers(1);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                let file = memfd();
                let mut returned = 0;
                for _ in 0..10 {
                    // Duplicated first, so each cancel follows its submit
                    // more closely than the worker can wake up.
                    let descriptors: Vec<_> =
                        (0..engine.capacity()).map(|_| file.try_clone().expect("dup")).collect();
                    for descriptor in descriptors {
                        let ticket =
                            engine.submit(SyscallOp::Close { descriptor }).expect("submit");
                        let _canceling = engine.cancel(ticket);
                    }
                    while let Some(done) = engine.wait().expect("wait") {
                        match (done.outcome, done.done) {
                            (TerminalOutcome::Completed(0), Done::Close(None)) => {}
                            (
                                TerminalOutcome::Canceled(CancelEffect::NoEffect),
                                Done::Close(Some(back)),
                            ) => {
                                rustix::io::fcntl_getfd(&back).expect("still open");
                                returned += 1;
                            }
                            other => panic!("unexpected {other:?}"),
                        }
                    }
                }
                assert!(returned > 0, "the worker started every close before its cancel");
            })
            .expect("engine");
        }
    }

    /// Describes `name` in `dir`, checking the operation succeeded, and
    /// hands the buffer back.
    fn describe_file<'e>(
        engine: &mut Engine<'e, Heap>,
        dir: Option<DirectoryDescriptor<'e, '_>>,
        name: &str,
        symlinks: Symlinks,
        buf: MetadataBuf,
    ) -> (Option<Metadata>, MetadataBuf, TerminalOutcome) {
        let _ticket = engine
            .submit(SyscallOp::Statx { dir, path: path(name), symlinks, buf })
            .expect("submit");
        let done = only(engine);
        let Done::Statx { metadata, path: back, buf } = done.done else {
            return (None, MetadataBuf::new(), done.outcome);
        };
        assert_eq!(back.as_c_str().to_bytes(), name.as_bytes());
        (metadata, buf, done.outcome)
    }

    #[test]
    fn files_are_described() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("statx");
            std::fs::write(scratch.path.join("lethe"), b"forget").expect("write");
            std::os::unix::fs::symlink("lethe", scratch.path.join("river")).expect("symlink");
            let id = engine
                .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
                .expect("register");
            let dir = Some(scratch.dir.as_fd().into());

            let (metadata, buf, outcome) =
                describe_file(engine, dir, "lethe", Symlinks::DoNotFollow, MetadataBuf::new());
            assert_eq!(outcome, TerminalOutcome::Completed(0));
            let file = metadata.expect("metadata");
            assert_eq!(file.kind, Some(FileKind::File));
            assert_eq!(file.size, Some(6));
            assert_eq!(file.links, Some(1));
            assert!(file.permissions.is_some_and(|bits| bits & 0o600 == 0o600), "{file:?}");
            assert!(file.inode.is_some() && file.modified.is_some());

            // The link itself, then what it points to; the buffer is reused.
            let (metadata, buf, _) =
                describe_file(engine, dir, "river", Symlinks::DoNotFollow, buf);
            assert_eq!(metadata.and_then(|link| link.kind), Some(FileKind::Symlink));
            let (metadata, buf, _) = describe_file(engine, dir, "river", Symlinks::Follow, buf);
            assert_eq!(
                metadata.map(|target| (target.kind, target.inode)),
                Some((file.kind, file.inode))
            );

            // An empty path describes the (registered) directory itself.
            let (metadata, buf, _) =
                describe_file(engine, Some(id.into()), "", Symlinks::Follow, buf);
            assert_eq!(metadata.and_then(|this| this.kind), Some(FileKind::Directory));

            let (metadata, _, outcome) =
                describe_file(engine, dir, "acheron", Symlinks::Follow, buf);
            assert_failed(outcome, ErrorKind::NotFound);
            assert_eq!(metadata, None);
            drop(engine.unregister(id).expect("unregister"));
        });
    }

    mod signals {
        use super::*;
        use crate::op::{RealtimeSignal, Signal, SignalSet};
        use crate::sys::signal::testing::{self, Thread};

        /// Sends `signal` to the calling thread from another thread, after
        /// `delay`, so that the engine is waiting when it arrives.
        fn send_later(signal: Signal, delay: Duration) -> thread::JoinHandle<()> {
            let target = Thread::current();
            thread::spawn(move || {
                thread::sleep(delay);
                target.send(signal);
            })
        }

        fn wait_op<'e>(signal: Signal) -> SyscallOp<'e, 'static, Heap> {
            let buf = SignalBuf::new(SignalSet::of(signal)).expect("signalfd");
            SyscallOp::SignalWait { buf }
        }

        fn signal_of(done: Done<Heap>) -> (Option<SignalInfo>, SignalBuf) {
            let signal =
                if let Done::SignalWait { info, buf } = done { Some((info, buf)) } else { None };
            signal.expect("a signal wait")
        }

        #[test]
        fn a_wait_takes_a_signal_sent_to_the_engine_thread() {
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
                assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
                let sender = send_later(Signal::User1, Duration::from_millis(20));
                let done = only(engine);
                sender.join().expect("sender");
                assert_eq!(done.outcome, TerminalOutcome::Completed(128));
                let (info, buf) = signal_of(done.done);
                let info = info.expect("a signal");
                assert_eq!(info.signal, Signal::User1.into());
                let origin = info.origin.expect("signalfd reports the sender");
                assert_eq!(origin.code, -6, "SI_TKILL: sent to one thread");
                assert_eq!(origin.sender_pid, std::process::id());
                assert!(!testing::pending(Signal::User1), "taken");

                // The buffer serves the next wait.
                assert_eq!(buf.signals(), SignalSet::of(Signal::User1));
                let _ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("again");
                let sender = send_later(Signal::User1, Duration::from_millis(20));
                let done = only(engine);
                sender.join().expect("sender");
                assert_eq!(
                    signal_of(done.done).0.map(|info| info.signal),
                    Some(Signal::User1.into())
                );
            });
        }

        /// The signal is checked on the submitting thread: one it does not
        /// block would be delivered, never read.
        #[test]
        fn a_signal_not_blocked_here_is_rejected() {
            each(&POLLERS, |engine| {
                // No test blocks `SIGWINCH`.
                let rejected = engine.submit(wait_op(Signal::WindowChange)).expect_err("unblocked");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                let SyscallOp::SignalWait { buf } = rejected.op else { panic!("returned intact") };
                assert_eq!(buf.signals(), SignalSet::of(Signal::WindowChange));
                assert!(engine.reap().is_none(), "nothing in flight");
            });
            assert_eq!(
                SignalBuf::new(SignalSet::EMPTY).expect_err("no signal").kind(),
                ErrorKind::InvalidInput
            );
        }

        #[test]
        fn the_pool_cannot_wait_for_a_signal() {
            each(&[POOL], |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                let rejected = engine.submit(wait_op(Signal::User1)).expect_err("no route");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            });
        }

        /// The driver submits a wait again when the kernel gives up, so a
        /// link could not follow it.
        #[test]
        fn a_wait_cannot_be_linked() {
            each(&[URING], |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                let rejected = engine
                    .submit_chain([
                        wait_op(Signal::User1),
                        SyscallOp::LinkTimeout { duration: Duration::from_millis(10) },
                    ])
                    .expect_err("not linked");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.ops, [SyscallOp::SignalWait { .. }, _], "intact");
                let rejected = engine
                    .submit_chain([
                        wait_op(Signal::User1),
                        SyscallOp::Timeout { duration: Duration::from_millis(10) },
                    ])
                    .expect_err("not linked");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                assert!(engine.reap().is_none(), "nothing in flight");
            });
        }

        #[test]
        fn a_cancelled_wait_leaves_the_signal_pending() {
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
                let _canceling = engine.cancel(ticket);
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                assert_eq!(signal_of(done.done).0, None);
                Thread::current().send(Signal::User1);
                assert!(testing::pending(Signal::User1), "nobody took it");
                testing::take(Signal::User1);

                // Ending the engine cancels a wait the same way.
                let _ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
            });
            Thread::current().send(Signal::User1);
            assert!(testing::pending(Signal::User1), "teardown took nothing");
            testing::take(Signal::User1);
        }

        #[test]
        fn one_signal_ends_one_wait() {
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                let first = engine.submit(wait_op(Signal::User1)).expect("first");
                let second = engine.submit(wait_op(Signal::User1)).expect("second");
                let waits = [first.cookie(), second.cookie()];
                let sender = send_later(Signal::User1, Duration::from_millis(20));
                let done = only(engine);
                sender.join().expect("sender");
                assert!(waits.contains(&done.cookie));
                assert_eq!(done.outcome, TerminalOutcome::Completed(128));
                // The other goes on waiting, past a timer.
                let _timer =
                    engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(50) });
                core::assert_matches!(only(engine).done, Done::Timeout, "still waiting");
                let sender = send_later(Signal::User1, Duration::from_millis(20));
                let done = only(engine);
                sender.join().expect("sender");
                assert!(waits.contains(&done.cookie));
                assert_eq!(done.outcome, TerminalOutcome::Completed(128));
            });
        }

        /// Every signal sent to the process wakes the wait; io_uring polls
        /// the signalfd again each time and gives up after 128 tries with
        /// `EAGAIN` (`APOLL_MAX_RETRY`). Without the driver's retry the
        /// wait fails.
        #[test]
        fn a_wait_outlasts_unwanted_signals() {
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                testing::block_realtime();
                let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
                let target = Thread::current();
                let sender = thread::spawn(move || {
                    for _ in 0..300 {
                        target.send_realtime();
                        thread::sleep(Duration::from_micros(200));
                    }
                    thread::sleep(Duration::from_millis(20));
                    target.send(Signal::User1);
                });
                let watchdog =
                    engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(10) });
                let done = only(engine);
                sender.join().expect("sender");
                assert_eq!(done.cookie, ticket.cookie(), "the wait ended first");
                assert_eq!(done.outcome, TerminalOutcome::Completed(128));
                assert_eq!(
                    signal_of(done.done).0.map(|info| info.signal),
                    Some(Signal::User1.into())
                );
                if let Some(retried) = engine.retried() {
                    assert!(retried > 0, "the kernel gave up at least once");
                }
                let _cancel = engine.cancel(Ticket::new(watchdog.expect("watchdog").cookie()));
                while engine.wait().expect("wait").is_some() {}
                testing::take_realtime();
            });
        }

        /// `SI_QUEUE`: sent with `sigqueue(3)`.
        const SI_QUEUE: i32 = -1;

        /// Real-time signals queue: each one sent ends its own wait, in
        /// the order sent, with the value it was sent with. The values
        /// reach past 32 bits, so the whole `sigval` is pinned.
        #[cfg(target_env = "gnu")]
        #[test]
        fn realtime_signals_queue_with_their_values() {
            // Not the noise signal (offset 5).
            let signal = RealtimeSignal::new(1).expect("offset");
            let values = [0x7_u64, 0x1_0000_0008, 0x9, 0x7fff_ffff_0000_000a];
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of_realtime(signal)).expect("block");
                for value in values {
                    Thread::current().queue(signal, value);
                }
                for (sent, value) in values.into_iter().enumerate() {
                    let buf = SignalBuf::new(signal.into()).expect("signalfd");
                    let _ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("submit");
                    let done = only(engine);
                    assert_eq!(done.outcome, TerminalOutcome::Completed(128));
                    let info = signal_of(done.done).0.expect("a signal");
                    assert_eq!(info.signal, signal.into());
                    let origin = info.origin.expect("signalfd reports the sender");
                    assert_eq!(origin.code, SI_QUEUE);
                    assert_eq!(origin.sender_pid, std::process::id());
                    assert_eq!(origin.value.ptr, value, "the whole sigval, signal {sent}");
                    #[cfg(target_endian = "little")]
                    assert_eq!(
                        i64::from(origin.value.int),
                        i64::try_from(value & 0xffff_ffff).expect("small"),
                        "the int half"
                    );
                }
                assert!(!testing::pending(signal), "each one taken once");
            });
        }

        /// Negative control for the queueing: a standard signal sent three
        /// times while blocked is pending once, and ends one wait.
        #[test]
        fn standard_signals_do_not_queue() {
            each(&POLLERS, |engine| {
                PCB.block_signals(SignalSet::of(Signal::User2)).expect("block");
                for _ in 0..3 {
                    Thread::current().send(Signal::User2);
                }
                let _first = engine.submit(wait_op(Signal::User2)).expect("first");
                let done = only(engine);
                assert_eq!(
                    signal_of(done.done).0.map(|info| info.signal),
                    Some(Signal::User2.into())
                );
                assert!(!testing::pending(Signal::User2), "one instance only");
                let second = engine.submit(wait_op(Signal::User2)).expect("second");
                let timeout = engine
                    .submit(SyscallOp::Timeout { duration: Duration::from_millis(50) })
                    .expect("timeout");
                let done = only(engine);
                assert_eq!(done.cookie, timeout.cookie(), "no second signal");
                let _canceling = engine.cancel(second);
                let done = only(engine);
                core::assert_matches!(done.done, Done::SignalWait { info: None, .. });
            });
        }

        /// A real-time signal past `SIGRTMAX` is refused by the buffer and
        /// by blocking, and one that is not blocked is refused by the
        /// engine, as a standard one is.
        #[test]
        fn the_realtime_range_and_mask_are_checked() {
            let range = crate::sys::signal::Realtime::current();
            let last = u8::try_from(range.max.checked_sub(range.min).expect("range")).expect("u8");
            let last = RealtimeSignal::new(last).expect("below the limit");
            drop(SignalBuf::new(last.into()).expect("SIGRTMAX is in range"));
            if let Some(past) = last.offset().checked_add(1).and_then(RealtimeSignal::new) {
                let set = SignalSet::of_realtime(past);
                assert_eq!(SignalBuf::new(set).expect_err("past").kind(), ErrorKind::InvalidInput);
                let refused = PCB.block_signals(set).expect_err("past");
                assert_eq!(refused.kind(), ErrorKind::InvalidInput);
            }
            // Not blocked by any test.
            let unblocked = RealtimeSignal::new(2).expect("offset");
            each(&POLLERS, |engine| {
                let buf = SignalBuf::new(unblocked.into()).expect("signalfd");
                let rejected = engine.submit(SyscallOp::SignalWait { buf }).expect_err("unblocked");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            });
        }

        /// A wait the kernel gave up on just before it was cancelled is
        /// not submitted again: it ends as cancelled.
        #[test]
        fn a_wait_given_up_on_and_then_cancelled_ends() {
            each(&[URING], |engine| {
                PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
                testing::block_realtime();
                let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
                let target = Thread::current();
                let sender = thread::spawn(move || {
                    for _ in 0..300 {
                        target.send_realtime();
                        thread::sleep(Duration::from_micros(200));
                    }
                });
                sender.join().expect("sender");
                // The kernel's retries run on this thread; give it time to
                // post `EAGAIN` before the cancel is asked for.
                thread::sleep(Duration::from_millis(50));
                let _canceling = engine.cancel(ticket);
                let watchdog =
                    engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(2) });
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                core::assert_matches!(done.done, Done::SignalWait { info: None, .. });
                assert_eq!(engine.retried(), Some(0), "not submitted again");
                let _cancel = engine.cancel(Ticket::new(watchdog.expect("watchdog").cookie()));
                while engine.wait().expect("wait").is_some() {}
                testing::take_realtime();
            });
        }
    }

    /// Waits for every completion and returns them in ticket order.
    fn graph_done<'e, S: KernelSource>(
        engine: &mut Engine<'e, S>,
        tickets: &[Ticket<'e, Running>],
    ) -> Vec<Completion<S>> {
        let mut done: Vec<Option<Completion<S>>> = tickets.iter().map(|_| None).collect();
        while let Some(completion) = engine.wait().expect("wait") {
            let at = tickets
                .iter()
                .position(|ticket| ticket.cookie() == completion.cookie)
                .and_then(|at| done.get_mut(at))
                .expect("a ticket of the graph");
            assert!(at.is_none(), "one completion per node");
            *at = Some(completion);
        }
        done.into_iter().map(|completion| completion.expect("every node completes")).collect()
    }

    fn outcomes_of<S: KernelSource>(done: &[Completion<S>]) -> Vec<TerminalOutcome> {
        done.iter().map(|completion| completion.outcome).collect()
    }

    const SKIPPED: TerminalOutcome = TerminalOutcome::Canceled(CancelEffect::NoEffect);

    /// `file`, opened again read-only: writes to it fail.
    fn reopened_read_only(file: &OwnedFd) -> OwnedFd {
        use std::os::fd::AsRawFd as _;
        File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).expect("reopen").into()
    }

    #[test]
    fn graphs_run_in_order() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let write = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(4)),
                        offset: Some(0),
                    },
                    &[write],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            assert_eq!(engine.in_flight(), 2, "the read waits in its slot");
            let done = graph_done(engine, &tickets);
            assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(4); 2]);
            let Done::Read(buf) = &done[1].done else { panic!("a read") };
            // Started before the write completed, the read would see nothing.
            assert_eq!(buf.as_slice(), b"styx");
            assert!(engine.graphs.is_empty(), "the graph is forgotten");
        });
    }

    #[test]
    fn a_join_waits_for_every_predecessor() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let first = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                    &[],
                )?;
                let second = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"lete"), offset: Some(4) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: Some(0),
                    },
                    &[first, second],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let done = graph_done(engine, &tickets);
            let Done::Read(buf) = &done[2].done else { panic!("a read") };
            assert_eq!(buf.as_slice(), b"styxlete");
        });
    }

    #[test]
    fn a_failure_cancels_every_descendant() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let sealed = engine.register(reopened_read_only(&file)).expect("register");
            let graph = OpGraph::build(|g| {
                let fails = g.add(
                    SyscallOp::Write { target: sealed.into(), buf: filled(b"x"), offset: Some(0) },
                    &[],
                )?;
                let child = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[fails],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(1) },
                    &[child],
                )?;
                // Waits on nothing that failed.
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"c"), offset: Some(2) },
                    &[],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let done = graph_done(engine, &tickets);
            let outcomes = outcomes_of(&done);
            core::assert_matches!(outcomes[0], TerminalOutcome::Failed { .. }, "{outcomes:?}");
            assert_eq!(outcomes[1..], [SKIPPED, SKIPPED, TerminalOutcome::Completed(1)]);
            // A skipped write hands its buffer back as it was.
            let Done::Write(buf) = &done[1].done else { panic!("a write") };
            assert_eq!(buf.as_slice(), b"a");
            assert_eq!(file_contents(&file, 4), b"\0\0c", "only the independent write ran");
        });
    }

    #[test]
    fn a_short_read_ends_its_dependents() {
        each(&ALL, |engine| {
            let file = memfd();
            rustix::io::pwrite(&file, b"ab", 0).expect("pwrite");
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let read = g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(4)),
                        offset: Some(0),
                    },
                    &[],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                    &[read],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let done = graph_done(engine, &tickets);
            assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(2), SKIPPED]);
            assert_eq!(file_contents(&file, 4), b"ab");
        });
    }

    #[test]
    fn an_expired_timeout_ends_its_dependents() {
        each(&POLLERS, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let descriptor: OwnedFd = memfd();
            let graph = OpGraph::build(|g| {
                let wait = g.add(SyscallOp::Timeout { duration: Duration::from_millis(1) }, &[])?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                    &[wait],
                )?;
                g.add(SyscallOp::Close { descriptor }, &[wait])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let mut done = graph_done(engine, &tickets);
            assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(0), SKIPPED, SKIPPED]);
            assert!(file_contents(&file, 4).is_empty(), "the write never ran");
            // A close that never ran hands its descriptor back, open.
            let Done::Close(Some(back)) = done.remove(2).done else { panic!("not closed") };
            rustix::fs::fstat(&back).expect("still open");
        });
    }

    #[test]
    fn cancelling_a_waiting_node_ends_it_and_its_descendants() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let write = |byte: &[u8], at| SyscallOp::Write {
                target: id.into(),
                buf: filled(byte),
                offset: Some(at),
            };
            let graph = OpGraph::build(|g| {
                let root_a = g.add(write(b"a", 0), &[])?;
                let root_b = g.add(write(b"d", 3), &[])?;
                let middle = g.add(write(b"b", 1), &[root_a, root_b])?;
                g.add(write(b"c", 2), &[middle])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let mut tickets = engine.submit_graph(graph).expect("graph");
            // `middle` waits on a join, so it stays pending before any reap.
            let middle = tickets.remove(2);
            let middle = engine.cancel(middle).cookie();
            let mut outcomes = Vec::new();
            while let Some(done) = engine.wait().expect("wait") {
                outcomes.push((done.cookie, done.outcome));
            }
            assert_eq!(outcomes.len(), 4);
            for (cookie, outcome) in outcomes {
                let expected = if cookie == tickets[0].cookie() || cookie == tickets[1].cookie() {
                    TerminalOutcome::Completed(1)
                } else {
                    assert!(cookie == middle || cookie == tickets[2].cookie());
                    SKIPPED
                };
                assert_eq!(outcome, expected);
            }
            assert_eq!(file_contents(&file, 4), b"a\0\0d");
        });
    }

    #[test]
    fn cancelling_a_running_node_ends_its_descendants() {
        each(&POLLERS, |engine| {
            let graph = OpGraph::build(|g| {
                let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
                g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[wait])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let mut tickets = engine.submit_graph(graph).expect("graph");
            let root_cookie = tickets[0].cookie();
            let dep_cookie = tickets[1].cookie();
            let started = Instant::now();
            let _canceling = engine.cancel(tickets.remove(0));
            if engine.linked_chains().is_none() {
                let first = only(engine);
                // The dependent ends at once, before the backend reports.
                assert_eq!((first.cookie, first.outcome), (dep_cookie, SKIPPED));
                let root = only(engine);
                assert_eq!(root.cookie, root_cookie);
                core::assert_matches!(
                    root.outcome,
                    TerminalOutcome::Canceled(_),
                    "{:?}",
                    root.outcome
                );
            } else {
                let first = only(engine);
                let second = only(engine);
                let (root, dep) =
                    if first.cookie == root_cookie { (first, second) } else { (second, first) };
                assert_eq!((root.cookie, dep.cookie), (root_cookie, dep_cookie));
                assert_eq!(dep.outcome, SKIPPED);
                core::assert_matches!(
                    root.outcome,
                    TerminalOutcome::Canceled(_),
                    "{:?}",
                    root.outcome
                );
            }
            assert!(started.elapsed() < Duration::from_secs(30));
            assert!(engine.wait().expect("wait").is_none());
        });
    }

    #[test]
    fn changes_of_granules_meet_the_state_their_predecessors_left() {
        for &backends in &ALL {
            let reservation = reservation();
            Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let graph = OpGraph::build(|g| {
                    let commit = g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[])?;
                    // Checked now, before the commit, it would be refused.
                    g.add(SyscallOp::VmDecommit { range: granules(id, 0, 1) }, &[commit])?;
                    Ok::<_, Rejected<'_, '_, VmSlice<'_>>>(())
                })
                .expect("graph");
                let tickets = engine.submit_graph(graph).expect("graph");
                let done = graph_done(engine, &tickets);
                assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(0); 2], "{backends:?}");
                assert!(!reservation.is_committed(0));
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_change_refused_at_start_ends_its_dependents() {
        for &backends in &ALL {
            let reservation = reservation();
            Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let graph = OpGraph::build(|g| {
                    let commit = g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[])?;
                    // Refused when it starts: the granule is committed.
                    let again =
                        g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[commit])?;
                    g.add(SyscallOp::VmDecommit { range: granules(id, 0, 1) }, &[again])?;
                    Ok::<_, Rejected<'_, '_, VmSlice<'_>>>(())
                })
                .expect("graph");
                let tickets = engine.submit_graph(graph).expect("graph");
                let done = graph_done(engine, &tickets);
                let outcomes = outcomes_of(&done);
                assert_eq!(outcomes[0], TerminalOutcome::Completed(0), "{backends:?}");
                let TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } =
                    outcomes[1]
                else {
                    panic!("refused without effect: {outcomes:?}")
                };
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                assert_eq!(outcomes[2], SKIPPED);
                assert!(reservation.is_committed(0), "the decommit never ran");
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_graph_no_backend_runs_comes_back_intact() {
        Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let write = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                    &[],
                )?;
                // The pool has no timers.
                g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[write])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let refused = engine.submit_graph(graph).expect_err("no timers");
            assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
            let [
                GraphOp::Syscall(SyscallOp::Write { buf, .. }),
                GraphOp::Syscall(SyscallOp::Timeout { .. }),
            ] = refused.graph.ops()
            else {
                panic!("the graph as built")
            };
            assert_eq!(buf.as_slice(), b"x");
            assert!(engine.graphs.is_empty() && engine.in_flight() == 0);
            assert!(file_contents(&file, 1).is_empty(), "nothing ran");
        })
        .expect("engine");
    }

    #[test]
    fn cancelling_a_running_write_ends_its_dependent() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let root = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(2) },
                    &[root],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let mut tickets = engine.submit_graph(graph).expect("graph");
            let root = engine.cancel(tickets.remove(0)).cookie();
            let mut root_outcome = None;
            let mut dependent = None;
            while let Some(done) = engine.wait().expect("wait") {
                let at = if done.cookie == root { &mut root_outcome } else { &mut dependent };
                assert!(at.replace(done.outcome).is_none(), "one completion per node");
            }
            let root_outcome = root_outcome.expect("root");
            core::assert_matches!(
                root_outcome,
                TerminalOutcome::Completed(1) | TerminalOutcome::Canceled(_),
                "{root_outcome:?}"
            );
            let contents = file_contents(&file, 4);
            if engine.linked_chains().is_some()
                && matches!(root_outcome, TerminalOutcome::Completed(1))
            {
                core::assert_matches!(
                    dependent,
                    Some(SKIPPED | TerminalOutcome::Completed(1)),
                    "{dependent:?}"
                );
                if dependent == Some(SKIPPED) {
                    assert_eq!(contents.get(2), None, "cancelled dependent wrote nothing");
                } else {
                    assert_eq!(contents.get(2).copied(), Some(b'b'));
                }
            } else {
                assert_eq!(dependent, Some(SKIPPED));
                assert_eq!(contents.get(2), None, "the dependent never ran");
            }
            assert!(engine.graphs.is_empty());
        });
    }

    /// Fails node A, whose dependent B the engine ends at once (unless linked
    /// on io_uring, where B ends with its own CQE), and reaps only A.
    fn reap_only_the_failure<'e>(
        engine: &mut Engine<'e, Heap>,
        file: &OwnedFd,
    ) -> Ticket<'e, Running> {
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let sealed = engine.register(reopened_read_only(file)).expect("register");
        let graph = OpGraph::build(|g| {
            let fails = g.add(
                SyscallOp::Write { target: sealed.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                &[fails],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("graph").into_iter();
        let failing = tickets.next().expect("the failing node");
        let dependent = tickets.next().expect("its dependent");
        let first = only(engine);
        assert_eq!(first.cookie, failing.cookie(), "the failure comes first");
        core::assert_matches!(first.outcome, TerminalOutcome::Failed { .. }, "{:?}", first.outcome);
        if engine.linked_chains().is_none() {
            assert!(engine.graphs.is_empty(), "every node ended");
        }
        dependent
    }

    #[test]
    fn a_dependent_ended_but_not_reaped_completes_once() {
        each(&ALL, |engine| {
            let file = memfd();
            let dependent = reap_only_the_failure(engine, &file);
            let cookie = engine.cancel(dependent).cookie();
            let done = only(engine);
            assert_eq!((done.cookie, done.outcome), (cookie, SKIPPED));
            assert!(engine.wait().expect("wait").is_none(), "exactly one completion");
            assert!(engine.graphs.is_empty(), "every node ended");
        });
        for backends in ALL {
            let file = memfd();
            // Leaving the scope ends the dependent once.
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                drop(reap_only_the_failure(engine, &file));
            })
            .expect("engine");
            assert!(file_contents(&file, 1).is_empty(), "{backends:?}");
        }
    }

    #[test]
    fn rejected_graphs_come_back_intact() {
        let sizes = [9, 1];
        for backends in ALL {
            let config = config(backends).with_graphs(1);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                let file = memfd();
                let id = engine.register(file.try_clone().expect("dup")).expect("register");
                let writes = |n| {
                    OpGraph::build(|g| {
                        for at in 0..n {
                            let op = SyscallOp::Write {
                                target: id.into(),
                                buf: filled(b"x"),
                                offset: Some(at),
                            };
                            g.add(op, &[])?;
                        }
                        Ok::<_, Rejected<'_, '_, Heap>>(())
                    })
                    .expect("graph")
                };
                // Nine nodes, eight slots.
                let refused = engine.submit_graph(writes(sizes[0])).expect_err("too many");
                assert_eq!(refused.error.kind(), ErrorKind::Busy);
                assert_eq!(refused.graph.len(), 9);
                assert_eq!(engine.in_flight(), 0);
                // One graph at a time.
                let tickets = engine.submit_graph(writes(sizes[1])).expect("room");
                let refused = engine.submit_graph(writes(sizes[1])).expect_err("one graph");
                assert_eq!(refused.error.kind(), ErrorKind::Busy);
                assert_eq!(engine.in_flight(), 1);
                drop(graph_done(engine, &tickets));
                // A stale registration.
                let stale = engine.register(memfd()).expect("register");
                drop(engine.unregister(stale).expect("unregister"));
                let graph = OpGraph::build(|g| {
                    let op = SyscallOp::Write {
                        target: stale.into(),
                        buf: filled(b"x"),
                        offset: Some(0),
                    };
                    g.add(op, &[])?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph");
                let refused = engine.submit_graph(graph).expect_err("stale");
                assert_eq!(refused.error.kind(), ErrorKind::BadDescriptor);
                let [GraphOp::Syscall(SyscallOp::Write { buf, .. })] = refused.graph.ops() else {
                    panic!("one write")
                };
                assert_eq!(buf.as_slice(), b"x");
                assert!(
                    engine
                        .submit_graph(OpGraph::build(|_| Ok::<_, ()>(())).expect("empty"))
                        .expect("empty")
                        .is_empty()
                );
                assert!(engine.graphs.is_empty() && engine.in_flight() == 0);
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_waiting_node_keeps_its_registration() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let other = engine.register(memfd()).expect("register");
            let graph = OpGraph::build(|g| {
                let root = g.add(
                    SyscallOp::Write { target: other.into(), buf: filled(b"x"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                    &[root],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            assert_eq!(engine.unregister(id).expect_err("waited on").kind(), ErrorKind::Busy);
            drop(graph_done(engine, &tickets));
            drop(engine.unregister(id).expect("let go"));
        });
    }

    #[test]
    fn teardown_ends_waiting_nodes() {
        for backends in ALL {
            let file = memfd();
            let started = Instant::now();
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register(file.try_clone().expect("dup")).expect("register");
                let graph = OpGraph::build(|g| {
                    let mut last = g.add(
                        SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                        &[],
                    )?;
                    for at in 1..4 {
                        let op = SyscallOp::Write {
                            target: id.into(),
                            buf: filled(b"b"),
                            offset: Some(at),
                        };
                        last = g.add(op, &[last])?;
                    }
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph");
                let _tickets = engine.submit_graph(graph).expect("graph");
            })
            .expect("engine");
            assert!(started.elapsed() < Duration::from_secs(10), "{backends:?}");
            let outcome = std::panic::catch_unwind(|| {
                Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                    let id = engine.register(file.try_clone().expect("dup")).expect("register");
                    let write = |at| SyscallOp::Write {
                        target: id.into(),
                        buf: filled(b"c"),
                        offset: Some(at),
                    };
                    let graph = OpGraph::build(|g| {
                        let first = g.add(write(0), &[])?;
                        g.add(write(1), &[first])?;
                        Ok::<_, Rejected<'_, '_, Heap>>(())
                    })
                    .expect("graph");
                    let _tickets = engine.submit_graph(graph).ok();
                    panic!("inside the scope");
                })
            });
            assert!(outcome.is_err(), "{backends:?}");
        }
    }

    fn fill_nonblocking(fd: impl AsFd) {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        let saved = fcntl_getfl(&fd).expect("getfl");
        fcntl_setfl(&fd, saved | OFlags::NONBLOCK).expect("nonblock");
        while rustix::io::write(&fd, &[0_u8; 4096]).is_ok() {}
        fcntl_setfl(&fd, saved).expect("restore flags");
    }

    fn drive_until_reap_idle<S: KernelSource>(engine: &mut Engine<'_, S>, settle: Duration) {
        for _ in 0..8 {
            assert!(engine.reap().is_none(), "expected operation to still be running");
            thread::sleep(settle);
        }
        assert!(engine.reap().is_none(), "expected Step 2 to still be blocked");
    }

    #[test]
    fn transfer_bounces_between_file_and_socket() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let file = memfd();
            put(&file, b"acheron");
            let file_kept = file.try_clone().expect("dup");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let (sock, peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("socket");
            let total = engine.handoff_buffers_total();

            let done = transfer(
                engine,
                Endpoint::Seekable { file, offset: 2 },
                Endpoint::Sequential(sock),
                5,
            );
            assert_eq!(done.outcome, TerminalOutcome::Completed(5));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(take(&peer), b"heron");
            assert_eq!(engine.handoff_buffers_available(), total);

            put(&peer, b"styx");
            let done = transfer(
                engine,
                Endpoint::Sequential(sock),
                Endpoint::Seekable { file, offset: 0 },
                4,
            );
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(file_contents(&file_kept, 7), b"styxron");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn transfer_bounces_between_sockets() {
        use crate::resource::Sequential;
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let (src, src_peer) = UnixStream::pair().expect("pair");
            let (dst, dst_peer) = UnixStream::pair().expect("pair");
            let src = engine.register_as::<Sequential>(OwnedFd::from(src)).expect("src");
            let dst = engine.register_as::<Sequential>(OwnedFd::from(dst)).expect("dst");
            let total = engine.handoff_buffers_total();

            put(&src_peer, b"charon");
            let done = transfer(engine, Endpoint::Sequential(src), Endpoint::Sequential(dst), 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(6));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(take(&dst_peer), b"charon");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn transfer_bounces_between_files_without_copy_file_range() {
        use crate::resource::Seekable;
        let cfg = config(URING).with_workers(0);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), BackendMask::LINUX_IO_URING);
            let src = memfd();
            put(&src, b"ferry");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");
            let total = engine.handoff_buffers_total();

            let done = transfer(
                engine,
                Endpoint::Seekable { file: src, offset: 1 },
                Endpoint::Seekable { file: dst, offset: 2 },
                4,
            );
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Transfer(None));
            assert_eq!(file_contents(&dst_kept, 6), b"\0\0erry");
            assert_eq!(engine.handoff_buffers_available(), total);
        })
        .expect("engine");
    }

    #[test]
    fn transfer_bounce_respects_budget_and_buffer_size() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        let bad = config(EPOLL).with_handoff_buffers(1).with_handoff_buffer_size(0);
        let invalid = Engine::<Heap>::scope(&PCB, &bad, |_| ()).expect_err("zero buf size");
        assert_eq!(invalid.kind(), ErrorKind::InvalidInput);

        for backends in POLLERS {
            Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
                let file = engine.register_as::<Seekable>(memfd()).expect("file");
                let (sock, _peer) = UnixStream::pair().expect("pair");
                let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
                let op = SyscallOp::Transfer {
                    from: Endpoint::Seekable { file, offset: 0 },
                    to: Endpoint::Sequential(sock),
                    len: 4,
                };
                let rejected = engine.submit(op).expect_err("zero handoff budget");
                assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                core::assert_matches!(rejected.op, SyscallOp::Transfer { len: 4, .. });
                assert_eq!(engine.in_flight(), 0);
            })
            .expect("engine");

            let cfg = config(backends).with_handoff_buffers(1).with_handoff_buffer_size(4);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                assert_eq!(engine.handoff_buffer_size(), 4);
                let file = memfd();
                put(&file, b"abcdefgh");
                let file = engine.register_as::<Seekable>(file).expect("file");
                let (a, a_peer) = UnixStream::pair().expect("pair");
                let (b, b_peer) = UnixStream::pair().expect("pair");
                let a = engine.register_as::<Sequential>(OwnedFd::from(a)).expect("a");
                let b = engine.register_as::<Sequential>(OwnedFd::from(b)).expect("b");

                let done = transfer(
                    engine,
                    Endpoint::Seekable { file, offset: 0 },
                    Endpoint::Sequential(a),
                    8,
                );
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                assert_eq!(take(&a_peer), b"abcd");
                assert_eq!(engine.handoff_buffers_available(), 1);

                // Exhaust the single buffer with an idle socket bounce, then recover.
                let _first = engine
                    .submit(SyscallOp::Transfer {
                        from: Endpoint::Sequential(a),
                        to: Endpoint::Sequential(b),
                        len: 4,
                    })
                    .expect("takes last buffer");
                assert_eq!(engine.handoff_buffers_available(), 0);
                let second = engine
                    .submit(SyscallOp::Transfer {
                        from: Endpoint::Sequential(b),
                        to: Endpoint::Sequential(a),
                        len: 4,
                    })
                    .expect_err("budget exhausted");
                assert_eq!(second.error.kind(), ErrorKind::Busy);
                put(&a_peer, b"xy");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
                assert_eq!(take(&b_peer), b"xy");
                assert_eq!(engine.handoff_buffers_available(), 1);

                put(&b_peer, b"z");
                let recovered =
                    transfer(engine, Endpoint::Sequential(b), Endpoint::Sequential(a), 4);
                assert_eq!(recovered.outcome, TerminalOutcome::Completed(1));
                assert_eq!(take(&a_peer), b"z");
            })
            .expect("engine");
        }
    }

    #[test]
    fn transfer_bounce_partial_loss_on_sequential_source() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let total = engine.handoff_buffers_total();
            let ro_backing = memfd();
            let ro_fd = reopened_read_only(&ro_backing);
            let ro_sink = engine.register_as::<Seekable>(ro_fd).expect("ro");
            let (sock, sock_peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

            // Sequential -> read-only Seekable fails in Step 2 with PartialLoss.
            put(&sock_peer, b"lostbytes");
            let done = transfer(
                engine,
                Endpoint::Sequential(sock),
                Endpoint::Seekable { file: ro_sink, offset: 0 },
                9,
            );
            core::assert_matches!(
                    done.outcome,
                    TerminalOutcome::Failed {
                        effect: FailureEffect::PartialLoss { transferred: 0, lost },
                        ..
                    } if lost.get() == 9
                ,
                "unexpected outcome: {:?}",
                done.outcome
            );
            assert_eq!(done.outcome.lost(), 9);
            assert_eq!(engine.handoff_buffers_available(), total);

            // Sequential -> closed socket fails with PartialLoss; Seekable -> closed has NoEffect.
            let (closed_sock, closed_peer) = UnixStream::pair().expect("pair");
            drop(closed_peer);
            let closed_sock =
                engine.register_as::<Sequential>(OwnedFd::from(closed_sock)).expect("closed");
            put(&sock_peer, b"gone");
            let seq_fail =
                transfer(engine, Endpoint::Sequential(sock), Endpoint::Sequential(closed_sock), 4);
            core::assert_matches!(
                    seq_fail.outcome,
                    TerminalOutcome::Failed {
                        effect: FailureEffect::PartialLoss { transferred: 0, lost },
                        ..
                    } if lost.get() == 4
                ,
                "unexpected seq->closed outcome: {:?}",
                seq_fail.outcome
            );

            let file = memfd();
            put(&file, b"kept");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let file_fail = transfer(
                engine,
                Endpoint::Seekable { file, offset: 0 },
                Endpoint::Sequential(closed_sock),
                4,
            );
            core::assert_matches!(
                file_fail.outcome,
                TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
            );
            assert_eq!(file_fail.outcome.lost(), 0);
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn transfer_bounce_holds_both_ends_and_cancels_step2_with_partial_loss() {
        use crate::resource::Sequential;
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let total = engine.handoff_buffers_total();
            let (src, src_peer) = UnixStream::pair().expect("pair");
            let (dst, dst_peer) = UnixStream::pair().expect("pair");
            fill_nonblocking(&dst);
            let src = engine.register_as::<Sequential>(OwnedFd::from(src)).expect("src");
            let dst = engine.register_as::<Sequential>(OwnedFd::from(dst)).expect("dst");

            // While Step 1 waits on `src`, both ends stay Busy for unregister and detach.
            let running = engine
                .submit(SyscallOp::Transfer {
                    from: Endpoint::Sequential(src),
                    to: Endpoint::Sequential(dst),
                    len: 4,
                })
                .expect("submit bounce");
            assert_eq!(engine.unregister(src).expect_err("from held").kind(), ErrorKind::Busy);
            assert_eq!(engine.unregister(dst).expect_err("to held").kind(), ErrorKind::Busy);
            assert_eq!(engine.detach(&PCB, src).expect_err("from held").kind(), ErrorKind::Busy);
            assert_eq!(engine.detach(&PCB, dst).expect_err("to held").kind(), ErrorKind::Busy);

            // Feed 4 bytes so Step 1 completes and Step 2 blocks on the full `dst` socket.
            put(&src_peer, b"abcd");
            drive_until_reap_idle(engine, Duration::from_millis(5));
            let _canceling = engine.cancel(running);
            let done = only(engine);
            core::assert_matches!(
                    done.outcome,
                    TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred: 0, lost })
                        if lost.get() == 4
                ,
                "expected Step 2 PartialLoss cancel, got {:?}",
                done.outcome
            );
            assert_eq!(done.outcome.lost(), 4);
            assert_eq!(engine.handoff_buffers_available(), total);
            drop(dst_peer);
        });
    }

    #[test]
    fn transfer_bounce_via_queue_and_graph() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let total = engine.handoff_buffers_total();
            let file = memfd();
            put(&file, b"queued");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let (sock, peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

            let ticket = engine
                .queue(SyscallOp::Transfer {
                    from: Endpoint::Seekable { file, offset: 0 },
                    to: Endpoint::Sequential(sock),
                    len: 6,
                })
                .expect("queue");
            assert_eq!(engine.in_flight(), 1);
            assert_eq!(engine.handoff_buffers_available(), total.saturating_sub(1));
            engine.flush().expect("flush");
            let done = only(engine);
            assert_eq!(
                (done.cookie, done.outcome),
                (ticket.cookie(), TerminalOutcome::Completed(6))
            );
            assert_eq!(take(&peer), b"queued");
            assert_eq!(engine.handoff_buffers_available(), total);

            // Bounce inside an OpGraph: completing normally and skipped on predecessor failure.
            let ok_graph = OpGraph::build(|g| {
                let w = g.add(
                    SyscallOp::Write {
                        target: file.into(),
                        buf: filled(b"graph"),
                        offset: Some(0),
                    },
                    &[],
                )?;
                g.add(
                    SyscallOp::Transfer {
                        from: Endpoint::Seekable { file, offset: 0 },
                        to: Endpoint::Sequential(sock),
                        len: 5,
                    },
                    &[w],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("ok graph");
            let tickets = engine.submit_graph(ok_graph).expect("submit ok");
            let completions = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&completions),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            assert_eq!(take(&peer), b"graph");
            assert_eq!(engine.handoff_buffers_available(), total);

            let ro_sink = memfd();
            let ro_id = engine.register(reopened_read_only(&ro_sink)).expect("ro");
            let skipped_graph = OpGraph::build(|g| {
                let fail = g.add(
                    SyscallOp::Write { target: ro_id.into(), buf: filled(b"x"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Transfer {
                        from: Endpoint::Seekable { file, offset: 0 },
                        to: Endpoint::Sequential(sock),
                        len: 5,
                    },
                    &[fail],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("skip graph");
            let tickets = engine.submit_graph(skipped_graph).expect("submit skip");
            let completions = graph_done(engine, &tickets);
            core::assert_matches!(
                completions.as_slice(),
                [
                    Completion { outcome: TerminalOutcome::Failed { .. }, .. },
                    Completion { outcome: SKIPPED, done: Done::Transfer(None), .. }
                ]
            );
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_file_to_file() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            let src = memfd();
            put(&src, b"acheron-lethe");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");
            let total = engine.handoff_buffers_total();

            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable(src, 3, 5, &[])?;
                g.write_seekable(dst, 2, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            assert_eq!(tickets.len(), 2);
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            assert!(done.iter().all(|c| matches!(c.done, Done::Handoff)));
            assert_eq!(file_contents(&dst_kept, 7), b"\0\0eron-");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_file_and_socket() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let file = memfd();
            put(&file, b"charon");
            let file_kept = file.try_clone().expect("dup");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let (sock, peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let total = engine.handoff_buffers_total();

            let out_graph = OpGraph::build(|g| {
                let buf = g.read_seekable(file, 0, 6, &[])?;
                g.send_sequential(sock, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("out graph");
            let tickets = engine.submit_graph(out_graph).expect("submit out");
            assert_eq!(
                outcomes_of(&graph_done(engine, &tickets)),
                vec![TerminalOutcome::Completed(6), TerminalOutcome::Completed(6)]
            );
            assert_eq!(take(&peer), b"charon");

            put(&peer, b"ferry");
            let in_graph = OpGraph::build(|g| {
                let buf = g.recv_sequential(sock, 5, &[])?;
                g.write_seekable(file, 6, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("in graph");
            let tickets = engine.submit_graph(in_graph).expect("submit in");
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            assert!(done.iter().all(|c| matches!(c.done, Done::Handoff)));
            assert_eq!(file_contents(&file_kept, 11), b"charonferry");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_short_sequential_recv_forwards_actual_bytes() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let total = engine.handoff_buffers_total();

            // Socket shorter than `len` forwards only what was received.
            let dst_sock = memfd();
            let dst_sock_kept = dst_sock.try_clone().expect("dup");
            let dst_sock = engine.register_as::<Seekable>(dst_sock).expect("dst_sock");
            let (sock, peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            put(&peer, b"styx");
            let sock_graph = OpGraph::build(|g| {
                let buf = g.recv_sequential(sock, 16, &[])?;
                g.write_seekable(dst_sock, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("sock graph");
            let sock_tickets = engine.submit_graph(sock_graph).expect("submit");
            let done = graph_done(engine, &sock_tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
            );
            assert_eq!(file_contents(&dst_sock_kept, 16), b"styx");

            // Pipe shorter than `len` uses `Expect::Success` so consumer still writes exact bytes.
            let dst_pipe = memfd();
            let dst_pipe_kept = dst_pipe.try_clone().expect("dup");
            let dst_pipe = engine.register_as::<Seekable>(dst_pipe).expect("dst_pipe");
            let (pipe_r, pipe_w) = std::io::pipe().expect("pipe");
            let pipe_r = engine.register_as::<Sequential>(OwnedFd::from(pipe_r)).expect("pipe_r");
            put(&pipe_w, b"obol");
            let pipe_graph = OpGraph::build(|g| {
                let buf = g.recv_sequential(pipe_r, 16, &[])?;
                g.write_seekable(dst_pipe, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("pipe graph");
            let pipe_tickets = engine.submit_graph(pipe_graph).expect("submit");
            let done = graph_done(engine, &pipe_tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
            );
            assert_eq!(file_contents(&dst_pipe_kept, 16), b"obol");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_short_file_read_cancels_consumer() {
        use crate::resource::Seekable;
        each(&ALL, |engine| {
            let src = memfd();
            put(&src, b"abc");
            let dst1 = memfd();
            let dst1_kept = dst1.try_clone().expect("dup");
            let dst2 = memfd();
            let dst2_kept = dst2.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst1 = engine.register_as::<Seekable>(dst1).expect("dst1");
            let dst2 = engine.register_as::<Seekable>(dst2).expect("dst2");
            let total = engine.handoff_buffers_total();

            // Two consumers keep `read_seekable` unfused so short-read cancellation runs.
            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable(src, 0, 8, &[])?;
                g.write_seekable(dst1, 0, buf, &[])?;
                g.write_seekable(dst2, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let done = graph_done(engine, &tickets);
            assert_eq!(outcomes_of(&done), vec![TerminalOutcome::Completed(3), SKIPPED, SKIPPED]);
            assert!(done.iter().all(|c| matches!(c.done, Done::Handoff)));
            assert_eq!(file_contents(&dst1_kept, 8), b"");
            assert_eq!(file_contents(&dst2_kept, 8), b"");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_fan_out_shares_buffer_until_all_consumers_end() {
        use crate::resource::{Seekable, Sequential};
        each(&ALL, |engine| {
            let src = memfd();
            put(&src, b"fanout");
            let dst1 = memfd();
            let dst1_kept = dst1.try_clone().expect("dup");
            let dst2 = memfd();
            let dst2_kept = dst2.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst1 = engine.register_as::<Seekable>(dst1).expect("dst1");
            let dst2 = engine.register_as::<Seekable>(dst2).expect("dst2");
            let total = engine.handoff_buffers_total();

            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable(src, 0, 6, &[])?;
                g.write_seekable(dst1, 0, buf, &[])?;
                g.write_seekable(dst2, 1, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![
                    TerminalOutcome::Completed(6),
                    TerminalOutcome::Completed(6),
                    TerminalOutcome::Completed(6),
                ]
            );
            assert_eq!(file_contents(&dst1_kept, 6), b"fanout");
            assert_eq!(file_contents(&dst2_kept, 7), b"\0fanout");
            assert_eq!(engine.handoff_buffers_available(), total);
        });

        each(&POLLERS, |engine| {
            let src = memfd();
            put(&src, b"hold");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");
            let (pipe_r, pipe_w) = std::io::pipe().expect("pipe");
            fill_nonblocking(&pipe_w);
            let pipe_w = engine.register_as::<Sequential>(OwnedFd::from(pipe_w)).expect("pipe_w");
            let total = engine.handoff_buffers_total();

            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable(src, 0, 4, &[])?;
                g.write_seekable(dst, 0, buf, &[])?;
                g.send_sequential(pipe_w, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let [t_read, t_write, t_pipe] = tickets.as_slice() else { panic!("three tickets") };

            // Producer and consumer 1 end, while consumer 2 still blocks on `pipe_w`.
            let c0 = only(engine);
            let c1 = only(engine);
            let ended_cookies = [c0.cookie, c1.cookie];
            assert!(ended_cookies.contains(&t_read.cookie()));
            assert!(ended_cookies.contains(&t_write.cookie()));
            assert_eq!(file_contents(&dst_kept, 4), b"hold");
            assert_eq!(
                engine.handoff_buffers_available(),
                total.saturating_sub(1),
                "buffer stays leased until second consumer finishes"
            );

            let mut drain = vec![0_u8; 1 << 20_u32];
            assert!(rustix::io::read(&pipe_r, &mut drain).expect("drain") > 0);
            let c2 = only(engine);
            assert_eq!(c2.cookie, t_pipe.cookie());
            assert_eq!(c2.outcome, TerminalOutcome::Completed(4));
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_stream_order_preserves_order() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let src = memfd();
            put(&src, b"alpha-beta");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");
            let (tx, rx) = UnixStream::pair().expect("pair");
            let tx = engine.register_as::<Sequential>(OwnedFd::from(tx)).expect("tx");
            let rx = engine.register_as::<Sequential>(OwnedFd::from(rx)).expect("rx");
            let total = engine.handoff_buffers_total();

            let send_graph = OpGraph::build(|g| {
                let r1 = g.read_seekable(src, 0, 6, &[])?;
                let r2 = g.read_seekable(src, 6, 4, &[])?;
                let s1 = g.send_sequential(tx, r1, &[])?;
                g.send_sequential_after_stream(tx, r2, s1, &[])?;
                Ok::<_, Error>(())
            })
            .expect("send graph");
            let send_tickets = engine.submit_graph(send_graph).expect("submit send");
            let done = graph_done(engine, &send_tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![
                    TerminalOutcome::Completed(6),
                    TerminalOutcome::Completed(4),
                    TerminalOutcome::Completed(6),
                    TerminalOutcome::Completed(4),
                ]
            );

            // Recv two ordered chunks in exact stream order into non-overlapping file ranges.
            let recv_graph = OpGraph::build(|g| {
                let r1 = g.recv_sequential(rx, 6, &[])?;
                let r2 = g.recv_sequential_after_stream(rx, 4, r1.as_dep(), &[])?;
                g.write_seekable(dst, 0, r1, &[])?;
                g.write_seekable(dst, 6, r2, &[])?;
                Ok::<_, Error>(())
            })
            .expect("recv graph");
            let recv_tickets = engine.submit_graph(recv_graph).expect("submit recv");
            let done = graph_done(engine, &recv_tickets);
            assert!(done.iter().all(|c| matches!(c.outcome, TerminalOutcome::Completed(_))));
            assert_eq!(file_contents(&dst_kept, 10), b"alpha-beta");
            assert_eq!(engine.handoff_buffers_available(), total);
        });
    }

    #[test]
    fn graph_handoff_budget_and_size_refusals_return_graph_intact() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        Engine::<Heap>::scope(&PCB, &config(EPOLL).with_handoff_buffers(0), |engine| {
            let src = engine.register_as::<Seekable>(memfd()).expect("src");
            let (sock, _peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let graph = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 4, &[])?;
                g.send_sequential(sock, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let refused = engine.submit_graph(graph).expect_err("zero handoff buffers");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            core::assert_matches!(
                refused.graph.into_ops().as_slice(),
                [GraphOp::ReadSeekable { len: 4, .. }, GraphOp::SendSequential { source: 0, .. }]
            );
        })
        .expect("engine");

        Engine::<Heap>::scope(&PCB, &config(POOL).with_handoff_buffers(0), |engine| {
            let (sock, _peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
            let graph = OpGraph::build(|g| {
                let r = g.recv_sequential(sock, 4, &[])?;
                g.write_seekable(dst, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let refused = engine.submit_graph(graph).expect_err("Unsupported before Busy");
            assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(
                refused.graph.into_ops().as_slice(),
                [GraphOp::RecvSequential { len: 4, .. }, GraphOp::WriteSeekable { .. }]
            );
        })
        .expect("engine");

        let cfg = config(EPOLL).with_handoff_buffers(1).with_handoff_buffer_size(8);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let src = engine.register_as::<Seekable>(memfd()).expect("src");
            let (sock, _peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let too_big = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 9, &[])?;
                g.send_sequential(sock, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("too_big");
            let refused = engine.submit_graph(too_big).expect_err("exceeds handoff_buffer_size");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(engine.handoff_buffers_available(), 1);

            let two_buffers = OpGraph::build(|g| {
                let r1 = g.read_seekable(src, 0, 4, &[])?;
                let r2 = g.read_seekable(src, 4, 4, &[r1.as_dep()])?;
                g.send_sequential(sock, r1, &[])?;
                g.send_sequential(sock, r2, &[])?;
                Ok::<_, Error>(())
            })
            .expect("two_buffers");
            let refused = engine.submit_graph(two_buffers).expect_err("needs 2, only 1");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(refused.graph.len(), 4);
            assert_eq!(engine.handoff_buffers_available(), 1);
        })
        .expect("engine");
    }

    #[test]
    fn graph_handoff_cancel_and_teardown_release_buffers() {
        use crate::resource::{Seekable, Sequential};
        use std::os::unix::net::UnixStream;
        each(&POLLERS, |engine| {
            let total = engine.handoff_buffers_total();
            let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
            let (sock, _peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

            // Cancel running producer: producer cancels, pending consumer becomes SKIPPED.
            let g1 = OpGraph::build(|g| {
                let r = g.recv_sequential(sock, 4, &[])?;
                g.write_seekable(dst, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g1");
            let t1 = engine.submit_graph(g1).expect("submit g1");
            let p1 = t1.into_iter().next().expect("p1");
            let _canceling = engine.cancel(p1);
            let done = engine.wait().expect("w0").expect("c");
            core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_));
            let done2 = engine.wait().expect("w1").expect("c");
            assert_eq!(done2.outcome, SKIPPED);
            assert!(engine.wait().expect("idle").is_none());
            assert_eq!(engine.handoff_buffers_available(), total);

            // Cancel pending producer gated behind another operation.
            let g2 = OpGraph::build(|g| {
                let gate = g
                    .add(
                        SyscallOp::Recv { target: sock.into(), buf: IoBuf::new(Heap::new(1)) },
                        &[],
                    )
                    .map_err(|rejected| rejected.error)?;
                let r = g.read_seekable(dst, 0, 4, &[gate])?;
                g.write_seekable(dst, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g2");
            let mut t2 = engine.submit_graph(g2).expect("submit g2").into_iter();
            let gate = t2.next().expect("gate");
            let producer = t2.next().expect("producer");
            let _consumer = t2.next().expect("consumer");
            let _c_prod = engine.cancel(producer);
            let _c_gate = engine.cancel(gate);
            while engine.wait().expect("wait").is_some() {}
            assert_eq!(engine.handoff_buffers_available(), total);

            // Cancel running consumer blocked on a full socket.
            let src = memfd();
            put(&src, b"wait");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let (full_sock, _full_peer) = UnixStream::pair().expect("pair");
            fill_nonblocking(&full_sock);
            let full_sock =
                engine.register_as::<Sequential>(OwnedFd::from(full_sock)).expect("full");
            let g3 = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 4, &[])?;
                g.send_sequential(full_sock, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g3");
            let mut t3 = engine.submit_graph(g3).expect("submit g3").into_iter();
            let _p3 = t3.next().expect("p3");
            let c3 = t3.next().expect("c3");
            let c_p3 = only(engine);
            assert_eq!(c_p3.outcome, TerminalOutcome::Completed(4));
            drive_until_reap_idle(engine, Duration::from_millis(5));
            let _canceling_c3 = engine.cancel(c3);
            let done_c3 = only(engine);
            core::assert_matches!(done_c3.outcome, TerminalOutcome::Canceled(_));
            assert_eq!(engine.handoff_buffers_available(), total);
        });

        for backends in POLLERS {
            let (sock_norm, _p1) = UnixStream::pair().expect("pair");
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let sock =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_norm)).expect("sock");
                let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
                let graph = OpGraph::build(|g| {
                    let r = g.recv_sequential(sock, 4, &[])?;
                    g.write_seekable(dst, 0, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("graph");
                let _t = engine.submit_graph(graph).expect("submit");
            })
            .expect("clean teardown");

            let (sock_panic, _p2) = UnixStream::pair().expect("pair");
            let unwound = std::panic::catch_unwind(|| {
                Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                    let sock =
                        engine.register_as::<Sequential>(OwnedFd::from(sock_panic)).expect("sock");
                    let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
                    let graph = OpGraph::build(|g| {
                        let r = g.recv_sequential(sock, 4, &[])?;
                        g.write_seekable(dst, 0, r, &[])?;
                        Ok::<_, Error>(())
                    })
                    .expect("graph");
                    let _t = engine.submit_graph(graph).ok();
                    panic!("inside scope with handoff graph");
                })
            });
            assert!(unwound.is_err(), "{backends:?}");
        }
    }

    #[test]
    fn graph_fuses_file_to_file_into_copy_file_range_without_handoff_buffers() {
        use crate::resource::Seekable;
        for &backends in &ALL {
            let cfg = config(backends).with_handoff_buffers(0).with_handoff_buffer_size(4);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                assert!(engine.plan_caps().has_copy_file_range);
                assert!(!engine.plan_caps().cpu_bound);
                let src = memfd();
                put(&src, b"xxsixteen-byte-msg");
                let dst = memfd();
                let dst_kept = dst.try_clone().expect("dup");
                let src = engine.register_as::<Seekable>(src).expect("src");
                let dst = engine.register_as::<Seekable>(dst).expect("dst");

                // Length 16 exceeds `handoff_buffer_size(4)` and uses 0 buffers via fusion.
                let graph = OpGraph::build(|g| {
                    let buf = g.read_seekable(src, 2, 16, &[])?;
                    g.write_seekable(dst, 3, buf, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("graph");
                let tickets = engine.submit_graph(graph).expect("submit fused copy_file_range");
                let done = graph_done(engine, &tickets);
                assert_eq!(
                    outcomes_of(&done),
                    vec![TerminalOutcome::Completed(16), TerminalOutcome::Completed(16)]
                );
                assert!(done.iter().all(|c| matches!(c.done, Done::Handoff)));
                assert_eq!(file_contents(&dst_kept, 20), b"\0\0\0sixteen-byte-msg");
                assert!(engine.graphs.is_empty());

                // Short EOF reports actual copied bytes for both partner and carrier.
                let short_src = memfd();
                put(&short_src, b"abc");
                let short_dst = memfd();
                let short_dst_kept = short_dst.try_clone().expect("dup");
                let short_src = engine.register_as::<Seekable>(short_src).expect("short_src");
                let short_dst = engine.register_as::<Seekable>(short_dst).expect("short_dst");
                let short_graph = OpGraph::build(|g| {
                    let buf = g.read_seekable(short_src, 0, 8, &[])?;
                    g.write_seekable(short_dst, 0, buf, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("short");
                let short_tickets = engine.submit_graph(short_graph).expect("submit short");
                let short_done = graph_done(engine, &short_tickets);
                assert_eq!(
                    outcomes_of(&short_done),
                    vec![TerminalOutcome::Completed(3), TerminalOutcome::Completed(3)]
                );
                assert_eq!(file_contents(&short_dst_kept, 8), b"abc");

                if backends != POOL {
                    // Cancelling the fused producer ticket forwards to the waiting carrier.
                    let cancel_graph = OpGraph::build(|g| {
                        let gate = g
                            .add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])
                            .map_err(|r| r.error)?;
                        let r = g.read_seekable(src, 0, 4, &[gate])?;
                        g.write_seekable(short_dst, 4, r, &[])?;
                        Ok::<_, Error>(())
                    })
                    .expect("cancel_graph");
                    let mut t = engine.submit_graph(cancel_graph).expect("submit").into_iter();
                    let gate = t.next().expect("gate");
                    let producer = t.next().expect("producer");
                    let consumer = t.next().expect("consumer");
                    let p_c = engine.cancel(producer).cookie();
                    let c_done = engine.wait().expect("w1").expect("c1");
                    let p_done = engine.wait().expect("w2").expect("c2");
                    let pair = [(c_done.cookie, c_done.outcome), (p_done.cookie, p_done.outcome)];
                    assert!(pair.contains(&(consumer.cookie(), SKIPPED)));
                    assert!(pair.contains(&(p_c, SKIPPED)));
                    let _cg = engine.cancel(gate);
                    let g_done = only(engine);
                    core::assert_matches!(g_done.outcome, TerminalOutcome::Canceled(_));
                    assert!(engine.graphs.is_empty());
                }
            })
            .expect("engine");
        }
    }

    fn assert_fused_pipe_pair(backends: BackendMask) {
        use crate::resource::{Seekable, Sequential};
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
            let (in_read, mut in_write) = std::io::pipe().expect("pipe3a");
            let (mut out_read, out_write) = std::io::pipe().expect("pipe3b");
            in_write.write_all(b"pipes").expect("write pipe3a");
            let in_read =
                engine.register_as::<Sequential>(OwnedFd::from(in_read)).expect("in_read");
            let out_write =
                engine.register_as::<Sequential>(OwnedFd::from(out_write)).expect("out_write");
            let g3 = OpGraph::build(|g| {
                let r = g.recv_sequential(in_read, 5, &[])?;
                g.send_sequential(out_write, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g3");
            let t3 = engine.submit_graph(g3).expect("submit g3");
            let done3 = graph_done(engine, &t3);
            assert_eq!(
                outcomes_of(&done3),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            let mut got3 = [0_u8; 5];
            out_read.read_exact(&mut got3).expect("read pipe3b");
            assert_eq!(&got3, b"pipes");

            let (read4, mut write4) = std::io::pipe().expect("pipe4");
            write4.write_all(b"sockp").expect("write pipe4");
            let read4 = engine.register_as::<Sequential>(OwnedFd::from(read4)).expect("read4");
            let (sock, mut peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let g4 = OpGraph::build(|g| {
                let r = g.recv_sequential(read4, 5, &[])?;
                g.send_sequential(sock, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g4");
            let t4 = engine.submit_graph(g4).expect("submit g4");
            let done4 = graph_done(engine, &t4);
            assert_eq!(
                outcomes_of(&done4),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            let mut got4 = [0_u8; 5];
            peer.read_exact(&mut got4).expect("read peer");
            assert_eq!(&got4, b"sockp");
            assert!(engine.graphs.is_empty());

            // Pipe -> Seekable.
            let (read2, mut write2) = std::io::pipe().expect("pipe2");
            write2.write_all(b"world").expect("write2");
            let read2 = engine.register_as::<Sequential>(OwnedFd::from(read2)).expect("read2");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");
            let g2 = OpGraph::build(|g| {
                let r = g.recv_sequential(read2, 5, &[])?;
                g.write_seekable(dst, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("g2");
            let t2 = engine.submit_graph(g2).expect("submit g2");
            let done2 = graph_done(engine, &t2);
            assert_eq!(
                outcomes_of(&done2),
                vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
            );
            assert_eq!(file_contents(&dst_kept, 8), b"world");
        })
        .expect("engine");
    }

    #[test]
    fn graph_fuses_pipe_transfers_into_splice_without_handoff_buffers() {
        use crate::resource::{Seekable, Sequential};
        use std::io::Read as _;
        Engine::<Heap>::scope(&PCB, &config(URING).with_handoff_buffers(0), |engine| {
            assert!(engine.plan_caps().has_splice);
            let initial_links = engine.linked_chains().unwrap_or(0);

            // Seekable -> pipe -> FsSync.
            let src = memfd();
            put(&src, b"hello");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let (mut read1, write1) = std::io::pipe().expect("pipe1");
            let write1 = engine.register_as::<Sequential>(OwnedFd::from(write1)).expect("write1");
            let g1 = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 5, &[])?;
                let s = g.send_sequential(write1, r, &[])?;
                g.add(SyscallOp::FsSync { target: src.into(), data_only: false }, &[s])
                    .map_err(|rej| rej.error)?;
                Ok::<_, Error>(())
            })
            .expect("g1");
            let t1 = engine.submit_graph(g1).expect("submit g1");
            let done1 = graph_done(engine, &t1);
            assert_eq!(
                outcomes_of(&done1),
                vec![
                    TerminalOutcome::Completed(5),
                    TerminalOutcome::Completed(5),
                    TerminalOutcome::Completed(0),
                ]
            );
            let mut got1 = [0_u8; 5];
            read1.read_exact(&mut got1).expect("read1");
            assert_eq!(&got1, b"hello");
            assert_eq!(engine.linked_chains(), Some(initial_links.saturating_add(1)));
        })
        .expect("uring splice");
        assert_fused_pipe_pair(URING);

        for backends in [EPOLL, POOL] {
            Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
                assert!(!engine.plan_caps().has_splice);
                let src = engine.register_as::<Seekable>(memfd()).expect("src");
                let (_r, write) = std::io::pipe().expect("pipe");
                let write = engine.register_as::<Sequential>(OwnedFd::from(write)).expect("write");
                let fallback = OpGraph::build(|g| {
                    let r = g.read_seekable(src, 0, 4, &[])?;
                    g.send_sequential(write, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("fallback");
                let expected_err =
                    if backends == EPOLL { ErrorKind::Busy } else { ErrorKind::Unsupported };
                assert_eq!(
                    engine.submit_graph(fallback).expect_err("unfused fallback").error.kind(),
                    expected_err
                );
            })
            .expect("fallback caps");
        }
    }

    #[test]
    fn graph_does_not_fuse_non_pipe_sequential_or_fanout() {
        use crate::resource::{Seekable, Sequential};
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        for &backends in &POLLERS {
            Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
                let src = engine.register_as::<Seekable>(memfd()).expect("src");
                let dst1 = engine.register_as::<Seekable>(memfd()).expect("dst1");
                let dst2 = engine.register_as::<Seekable>(memfd()).expect("dst2");
                let (sock_a, _peer_a) = UnixStream::pair().expect("pair_a");
                let sock_a =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_a)).expect("sock_a");
                let (sock_b, _peer_b) = UnixStream::pair().expect("pair_b");
                let sock_b =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_b)).expect("sock_b");

                let file_to_sock = OpGraph::build(|g| {
                    let r = g.read_seekable(src, 0, 4, &[])?;
                    g.send_sequential(sock_a, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("file_to_sock");
                assert_eq!(
                    engine.submit_graph(file_to_sock).expect_err("no fuse").error.kind(),
                    ErrorKind::Busy
                );

                let sock_to_file = OpGraph::build(|g| {
                    let r = g.recv_sequential(sock_a, 4, &[])?;
                    g.write_seekable(dst1, 0, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("sock_to_file");
                assert_eq!(
                    engine.submit_graph(sock_to_file).expect_err("no fuse").error.kind(),
                    ErrorKind::Busy
                );

                let sock_to_sock = OpGraph::build(|g| {
                    let r = g.recv_sequential(sock_a, 4, &[])?;
                    g.send_sequential(sock_b, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("sock_to_sock");
                assert_eq!(
                    engine.submit_graph(sock_to_sock).expect_err("no fuse").error.kind(),
                    ErrorKind::Busy
                );

                let fanout = OpGraph::build(|g| {
                    let r = g.read_seekable(src, 0, 4, &[])?;
                    g.write_seekable(dst1, 0, r, &[])?;
                    g.write_seekable(dst2, 0, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("fanout");
                assert_eq!(
                    engine.submit_graph(fanout).expect_err("fanout does not fuse").error.kind(),
                    ErrorKind::Busy
                );
            })
            .expect("engine 0 bufs");

            Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(2), |engine| {
                let total = engine.handoff_buffers_total();
                let (sock_a, mut peer_a) = UnixStream::pair().expect("pair_a");
                let sock_a =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_a)).expect("sock_a");
                let (sock_b, mut peer_b) = UnixStream::pair().expect("pair_b");
                let sock_b =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_b)).expect("sock_b");
                peer_a.write_all(b"ping").expect("write peer_a");
                let sock_to_sock = OpGraph::build(|g| {
                    let r = g.recv_sequential(sock_a, 4, &[])?;
                    g.send_sequential(sock_b, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("sock_to_sock");
                let t = engine.submit_graph(sock_to_sock).expect("submit");
                let done = graph_done(engine, &t);
                assert_eq!(
                    outcomes_of(&done),
                    vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
                );
                let mut got = [0_u8; 4];
                peer_b.read_exact(&mut got).expect("read peer_b");
                assert_eq!(&got, b"ping");
                assert_eq!(engine.handoff_buffers_available(), total);
            })
            .expect("engine with bufs");
        }
    }

    fn assert_linked_handoffs(engine: &mut Engine<'_, Heap>, baseline_links: u64) {
        use crate::resource::{Seekable, Sequential};
        use std::io::{ErrorKind as IoErrorKind, Read as _, Write as _};
        use std::os::unix::net::UnixStream;

        let full_src = memfd();
        put(&full_src, b"link");
        let full_src = engine.register_as::<Seekable>(full_src).expect("full_src");
        let (sock, mut peer) = UnixStream::pair().expect("pair");
        peer.set_nonblocking(true).expect("nonblock");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
        let g_full = OpGraph::build(|g| {
            let r = g.read_seekable(full_src, 0, 4, &[])?;
            g.send_sequential(sock, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g_full");
        let t_full = engine.submit_graph(g_full).expect("submit g_full");
        assert_eq!(engine.linked_chains(), Some(baseline_links.saturating_add(1)));
        let done_full = graph_done(engine, &t_full);
        assert_eq!(
            outcomes_of(&done_full),
            vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
        );
        let mut got = [0_u8; 4];
        peer.read_exact(&mut got).expect("read peer");
        assert_eq!(&got, b"link");

        // Short file ReadSeekable -> SendSequential(socket): kernel breaks link and cancels send.
        let short_src = memfd();
        put(&short_src, b"abc");
        let short_src = engine.register_as::<Seekable>(short_src).expect("short_src");
        let g_short = OpGraph::build(|g| {
            let r = g.read_seekable(short_src, 0, 8, &[])?;
            g.send_sequential(sock, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g_short");
        let t_short = engine.submit_graph(g_short).expect("submit g_short");
        assert_eq!(engine.linked_chains(), Some(baseline_links.saturating_add(2)));
        let done_short = graph_done(engine, &t_short);
        assert_eq!(outcomes_of(&done_short), vec![TerminalOutcome::Completed(3), SKIPPED]);
        let mut probe = [0_u8; 1];
        assert_eq!(peer.read(&mut probe).expect_err("empty").kind(), IoErrorKind::WouldBlock);
        assert_eq!(engine.handoff_buffers_available(), engine.handoff_buffers_total());

        // RecvSequential(socket) never links forward.
        peer.write_all(b"hi").expect("write hi");
        let dst = memfd();
        let dst_kept = dst.try_clone().expect("dup");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let g_recv = OpGraph::build(|g| {
            let r = g.recv_sequential(sock, 2, &[])?;
            g.write_seekable(dst, 0, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g_recv");
        let t_recv = engine.submit_graph(g_recv).expect("submit g_recv");
        assert_eq!(
            engine.linked_chains(),
            Some(baseline_links.saturating_add(2)),
            "recv never starts a link"
        );
        let done_recv = graph_done(engine, &t_recv);
        assert_eq!(
            outcomes_of(&done_recv),
            vec![TerminalOutcome::Completed(2), TerminalOutcome::Completed(2)]
        );
        assert_eq!(file_contents(&dst_kept, 4), b"hi");
    }

    #[test]
    fn graph_lowers_linear_chains_to_io_uring_links() {
        each(&[URING], |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let g1 = OpGraph::build(|g| {
                let w1 = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[],
                )?;
                let w2 = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(1) },
                    &[w1],
                )?;
                g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(2)),
                        offset: Some(0),
                    },
                    &[w2],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("g1");
            let t1 = engine.submit_graph(g1).expect("submit g1");
            assert_eq!(engine.linked_chains(), Some(1));
            let mut done1 = graph_done(engine, &t1);
            assert_eq!(
                outcomes_of(&done1),
                vec![
                    TerminalOutcome::Completed(1),
                    TerminalOutcome::Completed(1),
                    TerminalOutcome::Completed(2),
                ]
            );
            let Done::Read(rbuf) = done1.remove(2).done else { panic!("read") };
            assert_eq!(rbuf.as_slice(), b"ab");

            assert_linked_handoffs(engine, 1);

            // Blocking linked chain cancel.
            let g_block = OpGraph::build(|g| {
                let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"Z"), offset: Some(3) },
                    &[wait],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("g_block");
            let mut t_block = engine.submit_graph(g_block).expect("submit g_block").into_iter();
            assert_eq!(engine.linked_chains(), Some(4));
            let w_ticket = t_block.next().expect("wait");
            let _c_ticket = engine.cancel(w_ticket);
            let b0 = only(engine);
            let b1 = only(engine);
            assert!([b0.outcome, b1.outcome].contains(&SKIPPED));
            assert!(
                [b0.outcome, b1.outcome].iter().any(|o| matches!(o, TerminalOutcome::Canceled(_)))
            );
            assert_eq!(file_contents(&file, 4).get(3), None);
            assert!(engine.graphs.is_empty());
        });
    }

    #[test]
    fn graph_links_chunk_and_keep_inline_and_teardown() {
        // Long linear chain exceeding `sq_entries` (8) chunks across 2 links (`[0..8]`, `[8..10]`).
        let small_sq =
            Config::default().with_capacity(16).with_ring_entries(8).with_backends(URING);
        Engine::<Heap>::scope(&PCB, &small_sq, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let long = OpGraph::build(|g| {
                let mut prev = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"0"), offset: Some(0) },
                    &[],
                )?;
                for i in 1_u8..=9 {
                    let ch = [b'0'.saturating_add(i)];
                    prev = g.add(
                        SyscallOp::Write {
                            target: id.into(),
                            buf: filled(&ch),
                            offset: Some(u64::from(i) * 2),
                        },
                        &[prev],
                    )?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("long");
            let tickets = engine.submit_graph(long).expect("submit long");
            let done = graph_done(engine, &tickets);
            assert!(done.iter().all(|c| c.outcome == TerminalOutcome::Completed(1)));
            assert_eq!(engine.linked_chains(), Some(2), "chains chunk at sq_entries");
            assert_eq!(file_contents(&file, 20), b"0\x001\x002\x003\x004\x005\x006\x007\x008\x009");
        })
        .expect("small_sq");

        // `WITH_INLINE` preserves `Inline` priority instead of merging inline ops into links.
        let with_inline = config(URING.union(BackendMask::INLINE));
        Engine::<Heap>::scope(&PCB, &with_inline, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let dev_null = registered_device(engine, "/dev/null").id();
            let g_inline = OpGraph::build(|g| {
                let w1 = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[],
                )?;
                let inline_op = g.add(
                    SyscallOp::Write { target: dev_null.into(), buf: filled(b"i"), offset: None },
                    &[w1],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(1) },
                    &[inline_op],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("g_inline");
            let tickets = engine.submit_graph(g_inline).expect("submit g_inline");
            assert_eq!(
                engine.linked_chains(),
                Some(0),
                "inline device write must not be pulled into a link"
            );
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![
                    TerminalOutcome::Completed(1),
                    TerminalOutcome::Completed(1),
                    TerminalOutcome::Completed(1),
                ]
            );
            assert_eq!(file_contents(&file, 4), b"ab");
        })
        .expect("with_inline");
    }

    #[test]
    fn graph_linked_chain_teardown_drains_and_writes_nothing() {
        let clean_file = memfd();
        Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
            let id = engine.register(clean_file.try_clone().expect("dup")).expect("register");
            let g = OpGraph::build(|g| {
                let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                    &[wait],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("clean");
            let _t = engine.submit_graph(g).expect("submit");
        })
        .expect("clean scope");
        assert_eq!(file_contents(&clean_file, 1), b"");

        let panic_file = memfd();
        let panic_file_kept = panic_file.try_clone().expect("dup");
        let unwound = std::panic::catch_unwind(|| {
            Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
                let id = engine.register(panic_file).expect("register");
                let g = OpGraph::build(|g| {
                    let wait =
                        g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
                    g.add(
                        SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                        &[wait],
                    )?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("panic");
                let _t = engine.submit_graph(g).ok();
                panic!("unwind with linked chain");
            })
        });
        assert!(unwound.is_err());
        assert_eq!(file_contents(&panic_file_kept, 1), b"");
    }

    struct DirectScratch {
        path: std::path::PathBuf,
        dir: OwnedFd,
    }

    impl DirectScratch {
        fn new(name: &str) -> Self {
            static NEXT: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::path::PathBuf::from("/var/tmp")
                .join(format!("charon-direct-{name}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).expect("create /var/tmp direct scratch dir");
            let dir = File::open(&path).expect("open /var/tmp direct scratch dir").into();
            Self { path, dir }
        }
    }

    impl Drop for DirectScratch {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.path));
        }
    }

    fn alloc_unaligned_heap(capacity: usize, align: usize) -> IoBuf<Heap, Unsubmitted> {
        for extra in 0..16_usize {
            let candidate = IoBuf::new(Heap::new(capacity.saturating_add(extra)));
            if !candidate.raw_parts().0.addr().get().is_multiple_of(align) {
                return candidate;
            }
        }
        // Fallback guaranteed unaligned against any >= 2 alignment via tiny heap.
        IoBuf::new(Heap::new(0))
    }

    #[test]
    fn direct_io_open_write_read_on_all_primaries() {
        each(&ALL, |engine| {
            let scratch = DirectScratch::new("rw");
            let _ticket = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("obol-direct"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit OpenAt(Direct)");
            let fd = created(only(engine));

            let file_id = engine.register_as::<Seekable>(fd).expect("register Seekable").id();
            let align = engine
                .direct_align(file_id)
                .expect("direct_align lookup")
                .expect("descriptor opened with OpenSetup::direct must report DirectAlign");
            assert!(align.mem_align().is_power_of_two());
            assert!(align.offset_align().is_power_of_two());
            assert!(align.len_align().is_power_of_two());

            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let offset = u64::try_from(align.offset_align().get()).expect("usize fits u64");

            let mut wbuf =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
            let pattern: Vec<u8> =
                (0..chunk).map(|i| u8::try_from(i % 251).expect("mod fits u8")).collect();
            wbuf.fill_from(&pattern);

            let _wt = engine
                .submit(SyscallOp::WriteDirect { target: file_id.into(), buf: wbuf, offset })
                .expect("submit WriteDirect");
            let wdone = only(engine);
            let expected_u32 = u32::try_from(chunk).expect("chunk fits u32");
            assert_eq!(wdone.outcome, TerminalOutcome::Completed(expected_u32));
            let Done::WriteDirect(wbuf) = wdone.done else { panic!("expected Done::WriteDirect") };
            assert_eq!(wbuf.as_slice(), pattern);

            let rbuf =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
            let _rt = engine
                .submit(SyscallOp::ReadDirect { target: file_id.into(), buf: rbuf, offset })
                .expect("submit ReadDirect");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_u32));
            let Done::ReadDirect(rbuf) = rdone.done else { panic!("expected Done::ReadDirect") };
            assert_eq!(rbuf.as_slice(), pattern);

            // Aligned zero-length ReadDirect and WriteDirect succeed cleanly as 0 bytes.
            let empty_aligned =
                IoBuf::new(Heap::aligned(0, align.mem_align().get()).expect("empty aligned heap"));
            let _et = engine
                .submit(SyscallOp::WriteDirect {
                    target: file_id.into(),
                    buf: empty_aligned,
                    offset: 0,
                })
                .expect("submit empty aligned WriteDirect");
            let zero_write = only(engine);
            assert_eq!(zero_write.outcome, TerminalOutcome::Completed(0));
            let Done::WriteDirect(empty_aligned) = zero_write.done else {
                panic!("Done::WriteDirect")
            };

            let _ert = engine
                .submit(SyscallOp::ReadDirect {
                    target: file_id.into(),
                    buf: empty_aligned.reset(),
                    offset: 0,
                })
                .expect("submit empty aligned ReadDirect");
            let zero_read = only(engine);
            assert_eq!(zero_read.outcome, TerminalOutcome::Completed(0));
            let Done::ReadDirect(empty_aligned) = zero_read.done else {
                panic!("Done::ReadDirect")
            };
            assert_eq!(empty_aligned.as_slice(), []);

            // Borrowed direct descriptor also works when probed at submit time.
            let owned = engine.unregister(file_id).expect("unregister");
            assert_eq!(
                engine.direct_align(file_id).expect_err("stale id"),
                Error::new(ErrorKind::BadDescriptor)
            );
            let rbuf2 =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
            let _bt = engine
                .submit(SyscallOp::ReadDirect { target: owned.as_fd().into(), buf: rbuf2, offset })
                .expect("submit ReadDirect on borrowed O_DIRECT fd");
            let bdone = only(engine);
            assert_eq!(bdone.outcome, TerminalOutcome::Completed(expected_u32));
            let Done::ReadDirect(rbuf2) = bdone.done else { panic!("Done::ReadDirect") };
            assert_eq!(rbuf2.as_slice(), pattern);
        });
    }

    #[test]
    fn direct_io_open_handles_fs_support_and_failures_cleanly() {
        each(&ALL, |engine| {
            // 1. `/tmp` (tmpfs): older Linux returns EINVAL (`InvalidInput`) for
            // `O_DIRECT`; newer Linux supports `O_DIRECT` on tmpfs. Either way
            // the engine returns the path intact and enforces the mode.
            let tmp = Scratch::new("tmpfs-direct");
            let _ticket = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(tmp.dir.as_fd().into()),
                    path: path("tmpfs-nope"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit");
            let done = only(engine);
            match (done.outcome, done.done) {
                (
                    TerminalOutcome::Failed { error, .. },
                    Done::OpenAt { file: None, path: back },
                ) => {
                    assert_eq!(error.kind(), ErrorKind::InvalidInput);
                    assert_eq!(back.as_c_str(), c"tmpfs-nope");
                }
                (TerminalOutcome::Completed(0), Done::OpenAt { file: Some(fd), path: back }) => {
                    assert_eq!(back.as_c_str(), c"tmpfs-nope");
                    let reg = engine.register_as::<Seekable>(fd).expect("register");
                    assert!(engine.direct_align(reg).expect("direct_align").is_some());
                }
                (outcome, other) => panic!("unexpected tmpfs direct result: {outcome:?} {other:?}"),
            }

            // 2. Missing path with `OpenSetup::direct()` returns `NotFound`
            // and hands `path` back intact.
            let direct_dir = DirectScratch::new("missing");
            let _missing = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(direct_dir.dir.as_fd().into()),
                    path: path("does-not-exist"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::OpenExisting,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit missing");
            let done = only(engine);
            assert_failed(done.outcome, ErrorKind::NotFound);
            let Done::OpenAt { file: None, path: back } = done.done else {
                panic!("expected Done::OpenAt {{ file: None, .. }}");
            };
            assert_eq!(back.as_c_str(), c"does-not-exist");
        });
    }

    #[test]
    fn direct_io_slab_fixed_buffers_on_io_uring() {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            assert_eq!(engine.register_slab(&slab).expect("register_slab"), Pinning::Pinned);
            let scratch = DirectScratch::new("slab");
            let _ticket = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("slab-direct"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit OpenAt(Direct)");
            let Done::OpenAt { file: Some(fd), .. } = only(engine).done else {
                panic!("expected opened fd");
            };
            let id = engine.register_as::<Seekable>(fd).expect("register Seekable").id();
            let align = engine.direct_align(id).expect("direct_align").expect("direct mode");

            let mut wbuf = IoBuf::new(slab.take().expect("granule"));
            assert!(wbuf.capacity() >= align.len_align().get());
            let fill = vec![0xa5_u8; wbuf.capacity()];
            wbuf.fill_from(&fill);

            let expected_len = u32::try_from(fill.len()).expect("granule fits u32");
            let _wt = engine
                .submit(SyscallOp::WriteDirect { target: id.into(), buf: wbuf, offset: 0 })
                .expect("submit fixed WriteDirect");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected_len));

            let rbuf = IoBuf::new(slab.take().expect("second granule"));
            let _rt = engine
                .submit(SyscallOp::ReadDirect { target: id.into(), buf: rbuf, offset: 0 })
                .expect("submit fixed ReadDirect");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_len));
            assert_eq!(
                engine.fixed_transfers(),
                Some(2),
                "both direct transfers used fixed buffers"
            );
            let Done::ReadDirect(rbuf) = rdone.done else { panic!("Done::ReadDirect") };
            assert_eq!(rbuf.as_slice(), fill);
        })
        .expect("engine");
    }

    #[expect(clippy::panic, reason = "test helper fails if rejected operation variant changes")]
    fn assert_direct_invalid_ops<'e>(
        engine: &mut Engine<'e, Heap>,
        direct_id: Registered<'e, Seekable>,
        cached_id: Registered<'e, Seekable>,
        align: crate::direct::DirectAlign,
    ) {
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let aligned_heap = Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap");

        // 1. ReadDirect on a cached descriptor is rejected.
        let rej = engine
            .submit(SyscallOp::ReadDirect {
                target: cached_id.into(),
                buf: IoBuf::new(aligned_heap),
                offset: 0,
            })
            .expect_err("ReadDirect on cached fd must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::ReadDirect { buf: returned_buf, .. } = rej.op else { panic!("op") };

        // 2. Cached Read / Write on a direct descriptor are rejected.
        let rej = engine
            .submit(SyscallOp::Read {
                target: direct_id.into(),
                buf: returned_buf,
                offset: Some(0),
            })
            .expect_err("cached Read on direct fd must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Read { buf: returned_buf, .. } = rej.op else { panic!("op") };

        let mut wbuf = returned_buf;
        wbuf.fill_from(&vec![0x11_u8; chunk]);
        let rej = engine
            .submit(SyscallOp::Write { target: direct_id.into(), buf: wbuf, offset: Some(0) })
            .expect_err("cached Write on direct fd must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Write { buf: returned_buf, .. } = rej.op else { panic!("op") };

        // 3. Unaligned file offset is rejected without starting I/O.
        let rej = engine
            .submit(SyscallOp::WriteDirect {
                target: direct_id.into(),
                buf: returned_buf,
                offset: 1,
            })
            .expect_err("unaligned offset must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);

        // 4. Unaligned length and unaligned buffer pointer are rejected.
        if align.len_align().get() > 1 {
            let bad_len_buf = IoBuf::new(
                Heap::aligned(chunk.saturating_sub(1), align.mem_align().get())
                    .expect("aligned heap"),
            );
            let rej = engine
                .submit(SyscallOp::ReadDirect {
                    target: direct_id.into(),
                    buf: bad_len_buf,
                    offset: 0,
                })
                .expect_err("unaligned capacity must fail");
            assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        }
        if align.mem_align().get() > 1 {
            let unaligned = alloc_unaligned_heap(chunk, align.mem_align().get());
            let rej = engine
                .submit(SyscallOp::ReadDirect {
                    target: direct_id.into(),
                    buf: unaligned,
                    offset: 0,
                })
                .expect_err("unaligned pointer must fail");
            assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        }
        assert_eq!(engine.in_flight(), 0);
    }

    #[test]
    fn direct_io_rejects_misaligned_and_mode_mismatched_ops() {
        each(&ALL, |engine| {
            let scratch = DirectScratch::new("reject");
            let _t1 = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("direct"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit");
            let direct_file = created(only(engine));
            let direct_id = engine.register_as::<Seekable>(direct_file).expect("register direct");

            let _t2 = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("cached"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::cached(),
                })
                .expect("submit");
            let cached_file = created(only(engine));
            let cached_id = engine.register_as::<Seekable>(cached_file).expect("register cached");

            let align = engine.direct_align(direct_id).expect("ok").expect("direct");
            assert_eq!(engine.direct_align(cached_id).expect("ok"), None);
            assert_direct_invalid_ops(engine, direct_id, cached_id, align);

            // Borrowed cached fd is also rejected on ReadDirect.
            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let cached_owned = engine.unregister(cached_id).expect("unregister");
            let aligned_buf =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
            let rej = engine
                .submit(SyscallOp::ReadDirect {
                    target: cached_owned.as_fd().into(),
                    buf: aligned_buf,
                    offset: 0,
                })
                .expect_err("ReadDirect on borrowed cached fd must fail");
            assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        });
    }

    #[test]
    fn direct_io_detach_and_adopt_preserves_direct_align() {
        let scratch = DirectScratch::new("parcel");
        let (parcel, expected_align, chunk) = Engine::<Heap>::scope(&PCB, &config(URING), |e1| {
            let _t = e1
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("parcel-direct"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit");
            let fd = created(only(e1));
            let reg = e1.register_as::<Seekable>(fd).expect("register");
            let align = e1.direct_align(reg).expect("ok").expect("direct");
            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let mut wbuf =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned"));
            let payload = vec![0x3c_u8; chunk];
            wbuf.fill_from(&payload);
            let _w = e1
                .submit(SyscallOp::WriteDirect { target: reg.into(), buf: wbuf, offset: 0 })
                .expect("write");
            assert_eq!(
                only(e1).outcome,
                TerminalOutcome::Completed(u32::try_from(chunk).expect("u32"))
            );
            let parcel = e1.detach(&PCB, reg).expect("detach");
            (parcel, align, chunk)
        })
        .expect("e1");

        Engine::<Heap>::scope(&PCB, &config(POOL), |e2| {
            let reg2 = e2.adopt(parcel).expect("adopt");
            assert_eq!(e2.direct_align(reg2), Ok(Some(expected_align)));
            let rbuf = IoBuf::new(
                Heap::aligned(chunk, expected_align.mem_align().get()).expect("aligned"),
            );
            let _r = e2
                .submit(SyscallOp::ReadDirect { target: reg2.into(), buf: rbuf, offset: 0 })
                .expect("read");
            let done = only(e2);
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(chunk).expect("u32"))
            );
            let Done::ReadDirect(rbuf) = done.done else { panic!("Done::ReadDirect") };
            assert_eq!(rbuf.as_slice(), vec![0x3c_u8; chunk]);
        })
        .expect("e2");
    }

    fn vectored_vec<S: KernelSource>(
        items: impl IntoIterator<Item = IoBuf<S, Unsubmitted>>,
    ) -> heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV> {
        items.into_iter().collect()
    }

    #[test]
    fn vectored_readv_writev_across_all_backends() {
        each(&ALL, |engine| {
            let file = memfd();
            let target: TargetDescriptor<'_, '_> = file.as_fd().into();
            let wbufs = vectored_vec([filled(b"alpha-"), filled(b"beta-"), filled(b"gamma")]);
            let ticket = engine
                .submit(SyscallOp::Writev { target, bufs: wbufs, offset: Some(0) })
                .expect("writev");
            let wdone = only(engine);
            assert_eq!(wdone.cookie, ticket.cookie());
            assert_eq!(wdone.outcome, TerminalOutcome::Completed(16));
            let Done::Writev(returned_w) = wdone.done else { panic!("not writev") };
            assert_eq!(returned_w.len(), 3);
            assert_eq!(file_contents(&file, 16), b"alpha-beta-gamma");

            let rbufs = vectored_vec([
                IoBuf::new(Heap::new(4)),
                IoBuf::new(Heap::new(1)),
                IoBuf::new(Heap::new(16)),
            ]);
            let _rticket = engine
                .submit(SyscallOp::Readv { target, bufs: rbufs, offset: Some(6) })
                .expect("readv");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(10));
            let Done::Readv(returned_r) = rdone.done else { panic!("not readv") };
            assert_eq!(returned_r[0].as_slice(), b"beta");
            assert_eq!(returned_r[1].as_slice(), b"-");
            assert_eq!(returned_r[2].as_slice(), b"gamma");
        });

        // Streaming pipes with offset: None and EOF zero-trailing segments.
        each(&POLLERS, |engine| {
            let (reader, writer) = std::io::pipe().expect("pipe");
            let wbufs = vectored_vec([filled(b"hi-"), filled(b"pipe")]);
            let _wt = engine
                .submit(SyscallOp::Writev {
                    target: writer.as_fd().into(),
                    bufs: wbufs,
                    offset: None,
                })
                .expect("pipe writev");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(7));
            drop(writer);

            let rbufs = vectored_vec([
                IoBuf::new(Heap::new(3)),
                IoBuf::new(Heap::new(10)),
                IoBuf::new(Heap::new(4)),
            ]);
            let _rt = engine
                .submit(SyscallOp::Readv {
                    target: reader.as_fd().into(),
                    bufs: rbufs,
                    offset: None,
                })
                .expect("pipe readv");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(7));
            let Done::Readv(returned) = rdone.done else { panic!("not readv") };
            assert_eq!(returned[0].as_slice(), b"hi-");
            assert_eq!(returned[1].as_slice(), b"pipe");
            assert_eq!(returned[2].as_slice(), []);
        });
    }

    #[test]
    fn vectored_validation_rejects_and_returns_buffers() {
        struct FakeSource {
            cap: usize,
            prot: Protection,
        }
        // SAFETY: tests use this only for validation before submission; the
        // engine rejects it in `describe` and never sends its pointer to a driver.
        unsafe impl KernelSource for FakeSource {
            fn as_ptr(&self) -> NonNull<u8> {
                NonNull::dangling()
            }
            fn protection(&self) -> Protection {
                self.prot
            }
        }
        // SAFETY: tests inspect capacity only.
        unsafe impl OpaqueSource for FakeSource {
            fn capacity(&self) -> usize {
                self.cap
            }
        }

        each(&[URING], |engine| {
            let file = memfd();
            let target: TargetDescriptor<'_, '_> = file.as_fd().into();

            // Empty `bufs` rejected.
            let empty_r = engine
                .submit(SyscallOp::Readv { target, bufs: heapless::Vec::new(), offset: Some(0) })
                .expect_err("empty readv");
            assert_eq!(empty_r.error.kind(), ErrorKind::InvalidInput);
            let empty_w = engine
                .submit(SyscallOp::Writev { target, bufs: heapless::Vec::new(), offset: Some(0) })
                .expect_err("empty writev");
            assert_eq!(empty_w.error.kind(), ErrorKind::InvalidInput);

            // Zero-capacity segment in Readv rejected, both buffers returned.
            let r_zero = vectored_vec([IoBuf::new(Heap::new(4)), IoBuf::new(Heap::new(0))]);
            let rej_r = engine
                .submit(SyscallOp::Readv { target, bufs: r_zero, offset: Some(0) })
                .expect_err("zero seg readv");
            assert_eq!(rej_r.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::Readv { bufs, .. } = rej_r.op else { panic!("readv") };
            assert_eq!(bufs.len(), 2);

            // Zero-length filled buffer in Writev rejected, both returned.
            let w_zero = vectored_vec([filled(b"ok"), IoBuf::new(Heap::new(4))]);
            let rej_w = engine
                .submit(SyscallOp::Writev { target, bufs: w_zero, offset: Some(0) })
                .expect_err("zero seg writev");
            assert_eq!(rej_w.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::Writev { bufs, .. } = rej_w.op else { panic!("writev") };
            assert_eq!(bufs.len(), 2);
        });

        Engine::<FakeSource>::scope(&PCB, &config(URING), |engine| {
            let file = memfd();
            let target: TargetDescriptor<'_, '_> = file.as_fd().into();
            // Read-only buffer in Readv rejected.
            let ro = IoBuf::new(FakeSource { cap: 8, prot: Protection::ReadOnly });
            let rw = IoBuf::new(FakeSource { cap: 8, prot: Protection::ReadWrite });
            let rej_ro = engine
                .submit(SyscallOp::Readv { target, bufs: vectored_vec([rw, ro]), offset: Some(0) })
                .expect_err("read-only readv");
            assert_eq!(rej_ro.error.kind(), ErrorKind::InvalidInput);

            // Total byte sum exceeding `u32::MAX` rejected.
            let big1 =
                IoBuf::new(FakeSource { cap: usize_from(u32::MAX), prot: Protection::ReadWrite });
            let big2 = IoBuf::new(FakeSource { cap: 1, prot: Protection::ReadWrite });
            let rej_sum = engine
                .submit(SyscallOp::Readv {
                    target,
                    bufs: vectored_vec([big1, big2]),
                    offset: Some(0),
                })
                .expect_err("sum overflow");
            assert_eq!(rej_sum.error.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }

    #[test]
    fn vectored_multi_slab_fixed_and_fallback() {
        use crate::slab::{GranuleOrder, PageSize};
        type BufSet<'s> = crate::buffer_set![SlabSlice<'s>, Heap];

        let order = GranuleOrder::new(3).expect("8-byte granules");
        for &backends in &ALL {
            let slab1 = Slab::new(order, 6, PageSize::Base).expect("slab1");
            let slab2 = Slab::new(order, 4, PageSize::Base).expect("slab2");
            Engine::<BufSet<'_>>::scope(&PCB, &config(backends), |engine| {
                engine.register_slab(&slab1).expect("pin slab1");
                engine.register_slab(&slab2).expect("pin slab2");
                let file = memfd();
                let target: TargetDescriptor<'_, '_> = file.as_fd().into();
                let uring = matches!(backends, b if b == URING);

                // Single-slab segments trigger READV_FIXED / WRITEV_FIXED on io_uring.
                let mut s1_a = IoBuf::new(slab1.take().expect("s1_a"));
                s1_a.fill_from(b"slab1-a|");
                let mut s1_b = IoBuf::new(slab1.take().expect("s1_b"));
                s1_b.fill_from(b"slab1-b!");
                let _tw = engine
                    .submit(SyscallOp::Writev {
                        target,
                        bufs: vectored_vec([s1_a.widen(), s1_b.widen()]),
                        offset: Some(0),
                    })
                    .expect("single-slab writev");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(16));

                let r1_a = IoBuf::new(slab1.take().expect("r1_a")).widen::<BufSet<'_>, _>();
                let r1_b = IoBuf::new(slab1.take().expect("r1_b")).widen::<BufSet<'_>, _>();
                let _tr = engine
                    .submit(SyscallOp::Readv {
                        target,
                        bufs: vectored_vec([r1_a, r1_b]),
                        offset: Some(0),
                    })
                    .expect("single-slab readv");
                let rdone = only(engine);
                assert_eq!(rdone.outcome, TerminalOutcome::Completed(16));
                let Done::Readv(ret) = rdone.done else { panic!("not readv") };
                assert_eq!(ret[0].as_slice(), b"slab1-a|");
                assert_eq!(ret[1].as_slice(), b"slab1-b!");
                drop(ret);
                if uring {
                    assert_eq!(engine.fixed_vectored_transfers(), Some(2));
                }

                // Multi-slab (`slab1` + `slab2`) and mixed (`SlabSlice` + `Heap`) fall back to plain READV/WRITEV.
                let mut m_a = IoBuf::new(slab1.take().expect("m_a"));
                m_a.fill_from(b"multi-1:");
                let mut m_b = IoBuf::new(slab2.take().expect("m_b"));
                m_b.fill_from(b"multi-2!");
                let _mw = engine
                    .submit(SyscallOp::Writev {
                        target,
                        bufs: vectored_vec([m_a.widen(), m_b.widen()]),
                        offset: Some(16),
                    })
                    .expect("multi-slab writev");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(16));

                let mix_a = IoBuf::new(slab2.take().expect("mix_a")).widen::<BufSet<'_>, _>();
                let mix_b = IoBuf::new(Heap::new(8)).widen::<BufSet<'_>, _>();
                let _mr = engine
                    .submit(SyscallOp::Readv {
                        target,
                        bufs: vectored_vec([mix_a, mix_b]),
                        offset: Some(16),
                    })
                    .expect("mixed readv");
                let mix_done = only(engine);
                assert_eq!(mix_done.outcome, TerminalOutcome::Completed(16));
                let Done::Readv(mut mret) = mix_done.done else { panic!("not readv") };
                assert_eq!(mret.pop().expect("tail").as_slice(), b"multi-2!");
                assert_eq!(mret.pop().expect("head").as_slice(), b"multi-1:");
                if uring {
                    assert_eq!(
                        engine.fixed_vectored_transfers(),
                        Some(2),
                        "multi-slab and mixed must fall back to plain READV/WRITEV"
                    );
                }
            })
            .expect("engine");
        }
    }

    /// Fusion keeps Windows' page-list rule when a page size is given:
    /// members must be whole pages at a page boundary and a run at most
    /// `MAX_SCATTER_PAGES` pages; without one (every other target) only
    /// contiguity and `MAX_IOV` limit it.
    #[test]
    fn vectored_fusion_keeps_the_page_list_rule() {
        use crate::graph::NodeId;
        use crate::sys::MAX_SCATTER_PAGES;

        const PAGE: usize = 4096;
        fn reads(id: ResourceId<'_>, bufs: [IoBuf<Heap, Unsubmitted>; 3]) -> OpGraph<'_, Heap> {
            OpGraph::build(|g| {
                let mut prev: Option<NodeId> = None;
                let mut offset = 0_u64;
                for buf in bufs {
                    let len = u64::try_from(buf.raw_parts().1).expect("len");
                    let deps: &[NodeId] = match &prev {
                        Some(node) => core::slice::from_ref(node),
                        None => &[],
                    };
                    let node = g.add(
                        SyscallOp::Read { target: id.into(), buf, offset: Some(offset) },
                        deps,
                    )?;
                    prev = Some(node);
                    offset += len;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph")
        }
        let aligned = |len| IoBuf::new(Heap::aligned(len, PAGE).expect("aligned"));
        let both = steps::bit(1) | steps::bit(2);

        each(&[EPOLL], |engine| {
            let id = ResourceId::from(engine.register(memfd()).expect("register"));
            // Whole aligned pages fuse with or without the rule.
            let g = reads(id, [aligned(PAGE), aligned(2 * PAGE), aligned(PAGE)]);
            assert_eq!(graph_vectored_mask(&g, None), both);
            assert_eq!(graph_vectored_mask(&g, Some(PAGE)), both);

            // A partial page fuses only without the rule (negative control).
            let g = reads(id, [aligned(PAGE), aligned(512), aligned(PAGE)]);
            assert_eq!(graph_vectored_mask(&g, None), both);
            assert_eq!(graph_vectored_mask(&g, Some(PAGE)), 0);

            // 64 + 64 pages reach the limit; a third member starts anew.
            let half = MAX_SCATTER_PAGES / 2 * PAGE;
            let g = reads(id, [aligned(half), aligned(half), aligned(PAGE)]);
            assert_eq!(graph_vectored_mask(&g, None), both);
            assert_eq!(graph_vectored_mask(&g, Some(PAGE)), steps::bit(1));
        });
    }

    #[test]
    fn opgraph_merges_linear_contiguous_chains_and_splits_short_outcomes() {
        each(&ALL, |engine| {
            let file = memfd();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");

            // 1. Contiguous Write -> Write -> Write merges and writes full data.
            let wg = OpGraph::build(|g| {
                let w0 = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"char"), offset: Some(0) },
                    &[],
                )?;
                let w1 = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"on-"), offset: Some(4) },
                    &[w0],
                )?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"vec"), offset: Some(7) },
                    &[w1],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("wg");
            let wt = engine.submit_graph(wg).expect("submit wg");
            let wdone = graph_done(engine, &wt);
            assert_eq!(
                outcomes_of(&wdone),
                vec![
                    TerminalOutcome::Completed(4),
                    TerminalOutcome::Completed(3),
                    TerminalOutcome::Completed(3),
                ]
            );
            assert_eq!(file_contents(&file, 10), b"charon-vec");

            // 2. Contiguous Read -> Read -> Read with short EOF distributes bytes sequentially.
            let rg = OpGraph::build(|g| {
                let r0 = g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(5)),
                        offset: Some(0),
                    },
                    &[],
                )?;
                let r1 = g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(8)),
                        offset: Some(5),
                    },
                    &[r0],
                )?;
                g.add(
                    SyscallOp::Read {
                        target: id.into(),
                        buf: IoBuf::new(Heap::new(4)),
                        offset: Some(13),
                    },
                    &[r1],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("rg");
            let rt = engine.submit_graph(rg).expect("submit rg");
            let mut rdone = graph_done(engine, &rt);
            assert_eq!(
                outcomes_of(&rdone),
                vec![
                    TerminalOutcome::Completed(5),
                    TerminalOutcome::Completed(5),
                    TerminalOutcome::Completed(0),
                ]
            );
            let Done::Read(b2) = rdone.remove(2).done else { panic!("r2") };
            let Done::Read(b1) = rdone.remove(1).done else { panic!("r1") };
            let Done::Read(b0) = rdone.remove(0).done else { panic!("r0") };
            assert_eq!(b0.as_slice(), b"charo");
            assert_eq!(b1.as_slice(), b"n-vec");
            assert_eq!(b2.as_slice(), []);
        });
    }

    #[test]
    fn opgraph_merges_long_chains_and_cancel_returns_buffers() {
        for &backends in &ALL {
            let cfg = Config::default().with_capacity(32).with_backends(backends);
            Engine::scope(&PCB, &cfg, |engine| {
                // 3. Long contiguous chain > MAX_IOV (18 nodes) chunks cleanly (16 + 2).
                let file2 = memfd();
                let id2 = engine.register(file2.try_clone().expect("dup")).expect("register");
                let long_w = OpGraph::build(|g| {
                    let mut prev = g.add(
                        SyscallOp::Write {
                            target: id2.into(),
                            buf: filled(b"aa"),
                            offset: Some(0),
                        },
                        &[],
                    )?;
                    for idx in 1_u64..18 {
                        let ch = [b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0)); 2];
                        prev = g.add(
                            SyscallOp::Write {
                                target: id2.into(),
                                buf: filled(&ch),
                                offset: Some(idx * 2),
                            },
                            &[prev],
                        )?;
                    }
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("long_w");
                let lwt = engine.submit_graph(long_w).expect("submit long_w");
                let lwdone = graph_done(engine, &lwt);
                assert!(lwdone.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));

                let long_r = OpGraph::build(|g| {
                    let mut prev = g.add(
                        SyscallOp::Read {
                            target: id2.into(),
                            buf: IoBuf::new(Heap::new(2)),
                            offset: Some(0),
                        },
                        &[],
                    )?;
                    for idx in 1_u64..18 {
                        prev = g.add(
                            SyscallOp::Read {
                                target: id2.into(),
                                buf: IoBuf::new(Heap::new(2)),
                                offset: Some(idx * 2),
                            },
                            &[prev],
                        )?;
                    }
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("long_r");
                let lrt = engine.submit_graph(long_r).expect("submit long_r");
                let reads_done = graph_done(engine, &lrt);
                assert!(reads_done.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));
                for (idx, item) in reads_done.into_iter().enumerate() {
                    let Done::Read(buf) = item.done else { panic!("read") };
                    let ch = b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0));
                    assert_eq!(buf.as_slice(), &[ch, ch]);
                }

                // 4. Cancel on a merged vectored partner returns every buffer cleanly.
                let cancel_g = OpGraph::build(|g| {
                    let w0 = g.add(
                        SyscallOp::Write {
                            target: id2.into(),
                            buf: filled(b"xy"),
                            offset: Some(0),
                        },
                        &[],
                    )?;
                    g.add(
                        SyscallOp::Write {
                            target: id2.into(),
                            buf: filled(b"zw"),
                            offset: Some(2),
                        },
                        &[w0],
                    )?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("cancel_g");
                let mut ct = engine.submit_graph(cancel_g).expect("submit cancel_g");
                let _c = engine.cancel(ct.remove(0));
                let c1 = only(engine);
                let c2 = only(engine);
                core::assert_matches!(c1.done, Done::Write(_));
                core::assert_matches!(c2.done, Done::Write(_));
                assert!(engine.graphs.is_empty());
            })
            .expect("engine");
        }
    }

    #[test]
    fn opgraph_non_contiguous_offsets_stay_separate() {
        // 5. Non-contiguous offsets stay separate on io_uring (2 scalar fixed ops, 0 vectored).
        let slab_nc = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
            engine.register_slab(&slab_nc).expect("pin");
            let file = memfd();
            let id = engine.register(file).expect("register");
            let mut b0 = IoBuf::new(slab_nc.take().expect("b0"));
            b0.fill_from(b"aa");
            let mut b1 = IoBuf::new(slab_nc.take().expect("b1"));
            b1.fill_from(b"bb");
            let g = OpGraph::build(|g| {
                let w0 =
                    g.add(SyscallOp::Write { target: id.into(), buf: b0, offset: Some(0) }, &[])?;
                g.add(SyscallOp::Write { target: id.into(), buf: b1, offset: Some(4) }, &[w0])?;
                Ok::<_, Rejected<'_, '_, SlabSlice<'_>>>(())
            })
            .expect("non-contiguous");
            let t = engine.submit_graph(g).expect("submit");
            let done = graph_done(engine, &t);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(2), TerminalOutcome::Completed(2)]
            );
            assert_eq!(engine.fixed_transfers(), Some(2));
            assert_eq!(engine.fixed_vectored_transfers(), Some(0));
        })
        .expect("engine");
    }

    #[test]
    fn direct_vectored_io_on_btrfs() {
        each(&ALL, |engine| {
            let scratch = DirectScratch::new("vectored-direct");
            let _open = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("vd-heap"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("open direct");
            let Done::OpenAt { file: Some(fd), .. } = only(engine).done else {
                panic!("expected fd");
            };
            let id = engine.register_as::<Seekable>(fd).expect("register").id();
            let align = engine.direct_align(id).expect("direct_align").expect("direct");
            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let mem = align.mem_align().get();

            let mut w0 = IoBuf::new(Heap::aligned(chunk, mem).expect("w0"));
            w0.fill_from(&vec![0x41_u8; chunk]);
            let mut w1 = IoBuf::new(Heap::aligned(chunk, mem).expect("w1"));
            w1.fill_from(&vec![0x52_u8; chunk]);
            let wbufs = vectored_vec([w0, w1]);
            let _wt = engine
                .submit(SyscallOp::WritevDirect { target: id.into(), bufs: wbufs, offset: 0 })
                .expect("writev direct");
            let expected_total = u32::try_from(chunk * 2).expect("total u32");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected_total));

            let r0 = Heap::aligned(chunk, mem).expect("r0");
            let r1 = Heap::aligned(chunk, mem).expect("r1");
            let rbufs = vectored_vec([IoBuf::new(r0), IoBuf::new(r1)]);
            let _rt = engine
                .submit(SyscallOp::ReadvDirect { target: id.into(), bufs: rbufs, offset: 0 })
                .expect("readv direct");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_total));
            let Done::ReadvDirect(rbufs) = rdone.done else { panic!("Done::ReadvDirect") };
            assert!(rbufs[0].as_slice().iter().all(|&b| b == 0x41));
            assert!(rbufs[1].as_slice().iter().all(|&b| b == 0x52));

            let bad = alloc_unaligned_heap(chunk, mem);
            let ok_seg = IoBuf::new(Heap::aligned(chunk, mem).expect("ok_seg"));
            let rej = engine
                .submit(SyscallOp::ReadvDirect {
                    target: id.into(),
                    bufs: vectored_vec([ok_seg, bad]),
                    offset: 0,
                })
                .expect_err("unaligned segment must fail");
            assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::ReadvDirect { bufs: back, .. } = rej.op else { panic!("op") };
            assert_eq!(back.len(), 2);

            let cached = memfd();
            let cid = engine.register(cached).expect("register cached");
            let c_rej = engine
                .submit(SyscallOp::ReadvDirect { target: cid.into(), bufs: back, offset: 0 })
                .expect_err("ReadvDirect on cached fd must fail");
            assert_eq!(c_rej.error.kind(), ErrorKind::InvalidInput);
        });
    }

    #[test]
    fn direct_vectored_fixed_and_graph_merge_on_btrfs() {
        use crate::slab::{GranuleOrder, PageSize};
        type BufSet<'s> = crate::buffer_set![SlabSlice<'s>, Heap];

        let order = GranuleOrder::new(12).expect("4 KiB granules");
        let slab1 = Slab::new(order, 4, PageSize::Base).expect("slab1");
        let slab2 = Slab::new(order, 2, PageSize::Base).expect("slab2");
        Engine::<BufSet<'_>>::scope(&PCB, &config(URING), |engine| {
            engine.register_slab(&slab1).expect("pin slab1");
            engine.register_slab(&slab2).expect("pin slab2");
            let scratch = DirectScratch::new("vd-slab");
            let _open = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("vd-slab-file"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("open direct");
            let Done::OpenAt { file: Some(fd), .. } = only(engine).done else { panic!("fd") };
            let id = engine.register_as::<Seekable>(fd).expect("register").id();

            let mut s0 = IoBuf::new(slab1.take().expect("s0"));
            s0.fill_from(&vec![0x11_u8; 4096]);
            let mut s1 = IoBuf::new(slab1.take().expect("s1"));
            s1.fill_from(&vec![0x22_u8; 4096]);
            let graph = OpGraph::build(|g| {
                let w0 = g.add(
                    SyscallOp::WriteDirect { target: id.into(), buf: s0.widen(), offset: 0 },
                    &[],
                )?;
                g.add(
                    SyscallOp::WriteDirect { target: id.into(), buf: s1.widen(), offset: 4096 },
                    &[w0],
                )?;
                Ok::<_, Rejected<'_, '_, BufSet<'_>>>(())
            })
            .expect("direct write graph");
            let wt = engine.submit_graph(graph).expect("submit direct graph");
            let wdone = graph_done(engine, &wt);
            assert_eq!(
                outcomes_of(&wdone),
                vec![TerminalOutcome::Completed(4096), TerminalOutcome::Completed(4096)]
            );
            let before_mixed = engine.fixed_vectored_transfers().unwrap_or(0);

            let m0 = IoBuf::new(slab1.take().expect("m0")).widen::<BufSet<'_>, _>();
            let m1 = IoBuf::new(slab2.take().expect("m1")).widen::<BufSet<'_>, _>();
            let _mt = engine
                .submit(SyscallOp::ReadvDirect {
                    target: id.into(),
                    bufs: vectored_vec([m0, m1]),
                    offset: 0,
                })
                .expect("multi-slab ReadvDirect");
            let mdone = only(engine);
            assert_eq!(mdone.outcome, TerminalOutcome::Completed(8192));
            assert_eq!(engine.fixed_vectored_transfers(), Some(before_mixed));
            let Done::ReadvDirect(mbufs) = mdone.done else { panic!("ReadvDirect") };
            assert!(mbufs[0].as_slice().iter().all(|&b| b == 0x11));
            assert!(mbufs[1].as_slice().iter().all(|&b| b == 0x22));
        })
        .expect("engine");
    }

    #[test]
    fn supported_kinds_include_recv_multishot_when_stream_buffers_configured() {
        for backends in [URING, EPOLL] {
            let cfg = config(backends).with_stream_buffers(8);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                assert!(engine.supports(SyscallOpKind::AcceptMultishot));
                assert!(engine.supports(SyscallOpKind::RecvMultishot));
            })
            .expect("engine");
        }
        let pool_cfg = config(POOL).with_stream_buffers(8);
        Engine::<Heap>::scope(&PCB, &pool_cfg, |engine| {
            assert!(!engine.supports(SyscallOpKind::AcceptMultishot));
            assert!(!engine.supports(SyscallOpKind::RecvMultishot));
        })
        .expect("engine");
    }

    #[test]
    fn accept_setup_configures_single_shot_accepted_socket_and_rejects_bad_option() {
        use rustix::net::sockopt;

        use crate::options::AcceptFlags;

        let mut setup = AcceptSetup::new();
        setup.common.flags = AcceptFlags::NODELAY;

        each(&POLLERS, |engine| {
            let (listener, address) = listener();
            let _accept = engine
                .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: Some(&setup) })
                .expect("accept with setup");
            let _client = std::net::TcpStream::connect(address).expect("connect");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let accepted = created(done);
            assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));

            // Applying `TCP_NODELAY` on a Unix domain socket fails `apply_accept`,
            // drops the accepted fd, and turns the completion into `Failed`.
            let scratch = DirectScratch::new("accept-unix-err");
            let sock_path = scratch.path.join("listener.sock");
            let unix_listener =
                std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix");
            unix_listener.set_nonblocking(true).expect("nonblocking");
            let _bad_accept = engine
                .submit(SyscallOp::Accept {
                    target: unix_listener.as_fd().into(),
                    setup: Some(&setup),
                })
                .expect("submit unix accept");
            let _unix_client =
                std::os::unix::net::UnixStream::connect(&sock_path).expect("connect unix");
            let bad_done = only(engine);
            core::assert_matches!(
                bad_done.outcome,
                TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
            );
            core::assert_matches!(bad_done.done, Done::Accept(None));
        });
    }

    #[test]
    fn accept_stream_accepts_multiple_cancels_cleanly_and_falls_back() {
        use rustix::net::sockopt;

        use crate::options::AcceptFlags;

        let mut setup = AcceptSetup::new();
        setup.common.flags = AcceptFlags::NODELAY;

        for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::AcceptMultishot);
                }
                let (listener, address) = listener();
                let id = engine.register(listener).expect("register listener");
                let ticket =
                    engine.submit_accept_stream(id.into(), Some(setup)).expect("accept stream");
                assert_eq!(ticket.kind(), StreamKind::Accept);
                // `wait()` returns `Idle` because no single-shot ops are in flight.
                assert!(engine.wait().expect("wait single-shot").is_none());

                let mut clients = Vec::new();
                for _ in 0..3 {
                    let client = std::net::TcpStream::connect(address).expect("connect");
                    clients.push(client);
                    let ev = engine.wait_stream_event().expect("wait stream").expect("event");
                    assert_eq!(ev.id, ticket.id());
                    assert!(ev.more);
                    assert!(!ev.is_terminal());
                    let StreamItem::Accept(accepted) = ev.item else {
                        panic!("expected StreamItem::Accept");
                    };
                    assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));
                }

                // Cancelling ends the stream with a terminal event and frees the registration.
                let _canceling = engine.cancel_stream(ticket);
                {
                    let end =
                        engine.wait_stream_event().expect("wait cancel").expect("terminal event");
                    assert!(end.is_terminal());
                    assert!(!end.more);
                    core::assert_matches!(end.item, StreamItem::Ended);
                    core::assert_matches!(end.terminal, Some(TerminalOutcome::Canceled(_)));
                }
                drop(engine.unregister(id).expect("unregister after stream ended"));
            })
            .expect("engine");
        }

        each(&[POOL], |engine| {
            let (listener, _) = listener();
            let err = engine
                .submit_accept_stream(listener.as_fd().into(), None)
                .expect_err("pool cannot accept");
            assert_eq!(err.kind(), ErrorKind::Unsupported);
        });
    }

    /// A fallback accept stream whose next accept cannot start delivers the
    /// connection it accepted, then ends failed with that start's error
    /// rather than as if it had completed.
    #[test]
    fn accept_stream_reports_a_failed_restart() {
        let cfg = config(URING).with_stream_buffers(4);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            engine.decline_on_uring(SyscallOpKind::AcceptMultishot);
            let (listener, addr) = listener();
            let ticket =
                engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept stream");
            // The single-shot accept is in flight; the next one will be refused.
            engine.decline_on_uring(SyscallOpKind::Accept);
            let _client = std::net::TcpStream::connect(addr).expect("connect");
            {
                let ev = engine.wait_stream_event().expect("wait").expect("accepted");
                assert_eq!(ev.id, ticket.id());
                assert!(ev.more, "the accepted connection is not the end");
                core::assert_matches!(ev.item, StreamItem::Accept(_));
            }
            let end = engine.wait_stream_event().expect("wait").expect("end");
            assert!(end.is_terminal());
            core::assert_matches!(end.item, StreamItem::Ended);
            core::assert_matches!(
                end.terminal,
                Some(TerminalOutcome::Failed { error, .. }) if error.kind() == ErrorKind::Unsupported
            );
        })
        .expect("engine");
    }

    #[test]
    fn recv_stream_receives_chunks_wraps_and_handles_eof_or_cancel() {
        use std::io::Write as _;

        // Stream buffers must be configured for `submit_recv_stream`.
        each(&[URING], |engine| {
            let (left, _right) = tcp_pair();
            let err = engine
                .submit_recv_stream(left.as_fd().into())
                .expect_err("zero stream buffers rejected");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        });
        Engine::<Heap>::scope(&PCB, &config(POOL).with_stream_buffers(4), |engine| {
            let (left, _right) = tcp_pair();
            let err = engine.submit_recv_stream(left.as_fd().into()).expect_err("pool cannot recv");
            assert_eq!(err.kind(), ErrorKind::Unsupported);
        })
        .expect("engine");

        for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let rx_id = engine.register(rx).expect("register rx");
                let ticket = engine.submit_recv_stream(rx_id.into()).expect("recv stream");
                assert_eq!(ticket.kind(), StreamKind::Recv);

                // Send 10 distinct chunks through a 4-buffer ring/pool to verify wrap/recycle.
                let mut total = 0_usize;
                let mut chunks = 0_usize;
                for seq in 0_u8..10 {
                    let payload = [b'a' + seq; 17];
                    tx.write_all(&payload).expect("write");
                    while total < usize::from(seq + 1) * payload.len() {
                        let ev = engine.wait_stream_event().expect("wait recv").expect("event");
                        assert_eq!(ev.id, ticket.id());
                        assert!(ev.more);
                        let StreamItem::Recv(sbuf) = ev.item else {
                            panic!("expected StreamItem::Recv, got {:?}", ev.item);
                        };
                        assert!(!sbuf.is_empty());
                        total += sbuf.len();
                        chunks += 1;
                    }
                }
                assert_eq!(total, 170);
                assert!(chunks >= 10);

                // Closing the writer delivers EOF termination.
                drop(tx);
                loop {
                    let ev = engine.wait_stream_event().expect("wait eof").expect("eof event");
                    if ev.is_terminal() {
                        core::assert_matches!(ev.item, StreamItem::Ended);
                        assert_eq!(ev.terminal, Some(TerminalOutcome::Completed(0)));
                        break;
                    }
                }
                drop(engine.unregister(rx_id).expect("unregister after eof"));

                // Also test cancelling an active recv stream.
                let (_tx2, rx2) = tcp_pair();
                let ticket2 = engine.submit_recv_stream(rx2.as_fd().into()).expect("recv stream 2");
                let _canceling = engine.cancel_stream(ticket2);
                let end2 = engine.wait_stream_event().expect("wait cancel").expect("end event");
                assert!(end2.is_terminal());
                core::assert_matches!(end2.item, StreamItem::Ended);
                core::assert_matches!(end2.terminal, Some(TerminalOutcome::Canceled(_)));
            })
            .expect("engine");
        }
    }

    #[test]
    fn graph_receive_item_holds_buffer_until_last_consumer() {
        use crate::resource::Sequential;
        use std::io::Write as _;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(1).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let file = memfd();
                let kept = file.try_clone().expect("dup");
                let dst = engine.register_as::<Seekable>(file).expect("register file");
                let (reader, writer) = std::io::pipe().expect("pipe");
                fill_nonblocking(&writer);
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
                let graph = OpGraph::build(|g| {
                    let data = g.recv_stream_item(&stream, &[])?;
                    g.write_seekable(dst, 0, data, &[])?;
                    g.send_sequential(pipe, data, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("build");
                let tickets = engine.submit_graph(graph).expect("submit");
                tx.write_all(b"held").expect("send");
                for _ in 0..2 {
                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
                }
                assert_eq!(file_contents(&kept, 4), b"held");
                let _canceling = engine.cancel_stream(stream);
                let end = engine.wait_stream_event().expect("wait").expect("terminal");
                assert!(end.is_terminal());
                drop(end);
                let available = |engine: &Engine<'_, Heap>| {
                    engine.stream_pool_available().or_else(|| {
                        engine
                            .primary
                            .pbuf_ring()
                            .map(crate::sys::pbuf::KernelPbufRing::available_count)
                    })
                };
                assert_eq!(available(engine), Some(0));
                let mut drain = vec![0_u8; 1 << 20_u32];
                assert!(rustix::io::read(&reader, &mut drain).expect("drain") > 0);
                let done = only(engine);
                assert_eq!(Some(done.cookie), tickets.last().map(Ticket::cookie));
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                assert_eq!(available(engine), Some(1));
                let mut delivered = [0; 4];
                assert_eq!(
                    rustix::io::read(&reader, &mut delivered).expect("read consumer output"),
                    4
                );
                assert_eq!(&delivered, b"held");
            })
            .expect("engine");
        }
    }

    #[test]
    fn ordered_graph_items_consume_empty_and_nonempty_datagrams() {
        use std::os::unix::net::UnixDatagram;

        for (primary, fallback) in [(EPOLL, false), (URING, false), (URING, true)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (tx, rx) = UnixDatagram::pair().expect("pair");
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let file = memfd();
                let kept = file.try_clone().expect("dup");
                let dst = engine.register_as::<Seekable>(file).expect("register file");
                let graph = OpGraph::build(|g| {
                    let empty = g.recv_stream_item(&stream, &[])?;
                    let first = g.write_seekable(dst, 0, empty, &[])?;
                    let data = g.recv_stream_item(&stream, &[first])?;
                    g.write_seekable(dst, 0, data, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("build");
                let tickets = engine.submit_graph(graph).expect("submit");
                tx.send(b"").expect("empty");
                tx.send(b"next").expect("data");
                let completed = TerminalOutcome::Completed;
                assert_eq!(
                    outcomes_of(&graph_done(engine, &tickets)),
                    [completed(0), completed(0), completed(4), completed(4)]
                );
                assert_eq!(file_contents(&kept, 4), b"next");
            })
            .expect("engine");
        }
    }

    #[test]
    fn canceling_graph_waiter_preserves_stream_and_eof_skips_consumers() {
        for primary in [EPOLL, URING] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                let (tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let dst = engine.register_as::<Seekable>(memfd()).expect("register");
                let build = || {
                    OpGraph::build(|g| {
                        let data = g.recv_stream_item(&stream, &[])?;
                        g.write_seekable(dst, 0, data, &[])?;
                        Ok::<_, Error>(())
                    })
                    .expect("graph")
                };
                let mut tickets = engine.submit_graph(build()).expect("submit");
                let _canceling = engine.cancel(tickets.remove(0));
                for _ in 0..2 {
                    assert_eq!(only(engine).outcome, SKIPPED);
                }
                let tickets = engine.submit_graph(build()).expect("submit again");
                drop(tx);
                assert_eq!(
                    outcomes_of(&graph_done(engine, &tickets)),
                    [TerminalOutcome::Completed(0), SKIPPED]
                );
            })
            .expect("engine");
        }
    }

    /// What admitting a repeater holds and claims on `stream`: occupied
    /// slots, reserved slots, reserved graph records, repeater records,
    /// the claim and the waiter.
    fn repeat_holds(
        engine: &Engine<'_, Heap>,
        stream: StreamId,
    ) -> (usize, usize, usize, usize, Option<RepeaterKey>, Option<CompletionCookie>) {
        let state = engine
            .slots
            .get(stream.slot(), stream.generation())
            .and_then(|flight| {
                if let FlightPhase::Stream(state) = &flight.phase { Some(state) } else { None }
            })
            .expect("the stream is live");
        (
            engine.slots.len(),
            engine.slots.reserved(),
            engine.graphs.reserved(),
            engine.repeaters.as_ref().map_or(0, Slots::len),
            state.claim,
            state.waiter,
        )
    }

    #[test]
    fn repeat_admission_refuses_in_phases_and_changes_nothing() {
        use core::num::NonZero;

        use crate::graph::RepeatGraph;
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary)
                .with_stream_buffers(4)
                .with_stream_buffer_size(32)
                .with_graphs(2)
                .with_repeaters(1);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (_tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (_reader, writer) = std::io::pipe().expect("pipe");
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
                let lanes = |n| NonZero::new(n).expect("nonzero");
                let repeat = |n| {
                    RepeatGraph::build(&stream, lanes(n), |item, t| {
                        t.send_sequential(pipe, item, &[])?;
                        Ok::<_, Error>(())
                    })
                    .expect("template")
                };
                let id = stream.id();
                let before = repeat_holds(engine, id);
                macro_rules! refused {
                    ($graph:expr) => {{
                        let graph = $graph;
                        let nodes = graph.len();
                        let rejected = engine.admit_repeat(graph).expect_err("refused");
                        assert_eq!(rejected.graph.len(), nodes, "handed back whole");
                        assert_eq!(repeat_holds(engine, id), before, "a refusal changes nothing");
                        rejected.error.kind()
                    }};
                }
                // 1. More lanes than stream buffers could never all run.
                assert_eq!(refused!(repeat(5)), ErrorKind::InvalidInput);
                // 4. Three lanes need three graph records; two are configured.
                assert_eq!(refused!(repeat(3)), ErrorKind::Busy);

                let key = engine.admit_repeat(repeat(2)).expect("admitted");
                assert_eq!(
                    repeat_holds(engine, stream.id()),
                    (1, 4, 2, 1, Some(key), None),
                    "two lanes of two nodes: four slots and two records held, the stream claimed"
                );
                let held = repeat_holds(engine, stream.id());
                // 3. The stream is claimed: refused before capacity is looked at.
                let again = engine.admit_repeat(repeat(1)).expect_err("claimed");
                assert_eq!(again.error.kind(), ErrorKind::Busy);
                assert_eq!(repeat_holds(engine, stream.id()), held);
                // The claim is found at the stream item, before a stale sink.
                let (_r3, w3) = std::io::pipe().expect("pipe");
                let gone = engine.register_as::<Sequential>(OwnedFd::from(w3)).expect("pipe");
                let stale_sink = RepeatGraph::build(&stream, lanes(1), |item, t| {
                    t.send_sequential(gone, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                drop(engine.unregister(gone.id()).expect("unregister"));
                let claimed = engine.admit_repeat(stale_sink).expect_err("claimed first");
                assert_eq!(claimed.error.kind(), ErrorKind::Busy);
                assert_eq!(repeat_holds(engine, stream.id()), held);
                // A graph that waits on a claimed stream is handed back.
                let waiter = OpGraph::build(|g| {
                    let data = g.recv_stream_item(&stream, &[])?;
                    g.send_sequential(pipe, data, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("graph");
                let rejected = engine.submit_graph(waiter).expect_err("claimed");
                assert_eq!(rejected.error.kind(), ErrorKind::Busy);

                assert!(engine.retire_repeat(key));
                assert!(!engine.retire_repeat(key), "a retired key is stale");
                assert_eq!(repeat_holds(engine, stream.id()), before, "retiring gives all back");

                // 2. The template's own refusals: a stale descriptor, then a
                // stream being cancelled.
                let stale = repeat(1);
                drop(engine.unregister(pipe.id()).expect("unregister"));
                assert_eq!(refused!(stale), ErrorKind::BadDescriptor);
                let (_reader2, writer2) = std::io::pipe().expect("pipe");
                let pipe2 = engine.register_as::<Sequential>(OwnedFd::from(writer2)).expect("pipe");
                let canceled = RepeatGraph::build(&stream, lanes(1), |item, t| {
                    t.send_sequential(pipe2, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let _canceling = engine.cancel_stream(stream);
                assert_eq!(refused!(canceled), ErrorKind::InvalidInput);
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_claimed_stream_keeps_its_items_and_its_room() {
        use core::num::NonZero;
        use std::io::Write as _;

        use crate::graph::RepeatGraph;
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (_reader, writer) = std::io::pipe().expect("pipe");
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
                // A waiter behind a read has not started when the repeater
                // claims the stream; when it starts, it is refused.
                let (gate_reader, mut gate) = std::io::pipe().expect("pipe");
                let gate_reader =
                    engine.register_as::<Sequential>(OwnedFd::from(gate_reader)).expect("reg");
                let late = OpGraph::build(|g| {
                    let wait = read_op(gate_reader.id().into(), 1);
                    let first = g.add(wait, &[]).map_err(|rejected| rejected.error)?;
                    let data = g.recv_stream_item(&stream, &[first])?;
                    g.send_sequential(pipe, data, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("graph");
                let late_tickets = engine.submit_graph(late).expect("submit");
                let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let key = engine.admit_repeat(graph).expect("admitted");
                gate.write_all(b"!").expect("open the gate");
                let done = graph_done(engine, &late_tickets);
                let TerminalOutcome::Failed { error, .. } = done[1].outcome else {
                    panic!("the waiter is refused: {:?}", outcomes_of(&done));
                };
                assert_eq!(error.kind(), ErrorKind::Busy);
                assert_eq!(done[2].outcome, SKIPPED);

                // Of eight slots, the stream holds one and two lanes of two
                // nodes hold four: three are left to everything else.
                assert_eq!((engine.slots.len(), engine.slots.reserved()), (1, 4));
                let long = || SyscallOp::Timeout { duration: Duration::from_secs(3600) };
                let pending: Vec<_> =
                    (0..3).map(|_| engine.submit(long()).expect("an unreserved slot")).collect();
                assert_eq!(
                    engine.submit(long()).expect_err("reserved").error.kind(),
                    ErrorKind::Busy
                );
                let one = OpGraph::build(|g| {
                    g.add(long(), &[])?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("one");
                let rejected = engine.submit_graph(one).expect_err("reserved");
                assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                for ticket in pending {
                    drop(engine.cancel(ticket));
                }
                for _ in 0..3 {
                    assert_eq!(
                        only(engine).outcome,
                        TerminalOutcome::Canceled(CancelEffect::NoEffect)
                    );
                }

                // The claimed stream's item waits for its repeater.
                tx.write_all(b"held").expect("send");
                for _ in 0..50 {
                    assert!(
                        engine.next_stream_event().is_none(),
                        "a claimed item is not handed out"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                assert!(engine.wait_stream_event().expect("wait").is_none(), "no unclaimed stream");
                assert!(engine.retire_repeat(key));
                let event =
                    engine.wait_stream_event().expect("wait").expect("the item, once released");
                let StreamItem::Recv(buffer) = &event.item else {
                    panic!("expected the received bytes");
                };
                assert_eq!(buffer.as_slice(), b"held");
                drop(event);

                // A repeater still admitted at teardown does not hold it up.
                let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                engine.admit_repeat(graph).expect("admitted");
                tx.write_all(b"left").expect("send");
            })
            .expect("engine");
        }
    }

    #[test]
    fn no_repeaters_configured_refuses_every_repeater() {
        use core::num::NonZero;

        use crate::graph::RepeatGraph;

        let cfg =
            config(EPOLL).with_stream_buffers(4).with_stream_buffer_size(32).with_repeaters(0);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let (_tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let graph =
                RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |_, _| Ok::<_, Error>(()))
                    .expect("template");
            let rejected = engine.admit_repeat(graph).expect_err("disabled");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            assert!(engine.repeaters.is_none());
        })
        .expect("engine");
    }

    #[test]
    fn received_buffer_survives_graph_progress_and_stream_cancellation() {
        use std::io::Write as _;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
                tx.write_all(b"held").expect("send");
                let output = engine.wait_stream_output().expect("wait").expect("item");
                let PendingStreamItem::Recv(buffer) = output.item else {
                    panic!("expected received buffer");
                };
                let _canceling = engine.cancel_stream(stream);
                let graph = OpGraph::build(|g| {
                    g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[])?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("build graph");
                let tickets = engine.submit_graph(graph).expect("submit graph");
                assert_eq!(
                    outcomes_of(&graph_done(engine, &tickets)),
                    [TerminalOutcome::Completed(0)]
                );
                let end = engine.wait_stream_event().expect("wait").expect("end");
                assert!(end.is_terminal());
                drop(end);
                let leased = engine.lease_received_buffer(buffer).expect("buffer still held");
                assert_eq!(leased.as_slice(), b"held");
            })
            .expect("engine");
        }
    }

    #[test]
    fn recv_stream_single_buffer_pool_rearms_after_drop() {
        use std::io::Write as _;

        // Force software `StreamBufPool` fallback with capacity 1 on EPOLL and URING.
        for backends in [EPOLL, URING] {
            let cfg = config(backends).with_stream_buffers(1).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if backends == URING {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");

                tx.write_all(b"first").expect("write 1");
                {
                    let ev1 = engine.wait_stream_event().expect("wait 1").expect("ev 1");
                    assert!(ev1.more);
                    let StreamItem::Recv(buf1) = ev1.item else {
                        panic!("expected Recv");
                    };
                    assert_eq!(buf1.as_slice(), b"first");
                }

                tx.write_all(b"second").expect("write 2");
                {
                    let ev2 = engine.wait_stream_event().expect("wait 2").expect("ev 2");
                    assert!(ev2.more);
                    let StreamItem::Recv(buf2) = ev2.item else {
                        panic!("expected Recv");
                    };
                    assert_eq!(buf2.as_slice(), b"second");
                }
                drop(tx);
            })
            .expect("engine");
        }
    }

    /// Received bytes no caller collected go back to the stream pool at
    /// teardown, so the pool's slab is freed rather than kept for good.
    #[test]
    fn teardown_returns_undelivered_stream_buffers_to_the_pool() {
        use std::io::Write as _;

        for (backends, force_decline) in [(URING, true), (EPOLL, false)] {
            let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                // A first item, collected, re-arms the receive...
                let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
                tx.write_all(b"first").expect("write first");
                assert_eq!(next_recv(engine), (true, Some(b"first".to_vec()), None));
                // ...which completes with bytes nobody collects.
                tx.write_all(b"unread").expect("write unread");
                thread::sleep(Duration::from_millis(50));
                // Collect the completion into the stream queue (epoll reads
                // on readiness here), so the cancel in `drain` finds it done.
                assert!(engine.reap().is_none(), "no single-shot work");
                engine.drain().expect("drain");
                assert_eq!(engine.stream_pool_available(), Some(4), "every buffer returned");
            })
            .expect("engine");
        }
    }

    /// Waits for the next event of a receive stream and returns what it
    /// carried: `Some(bytes)` for a received item, `None` for `Ended`.
    fn next_recv(
        engine: &mut Engine<'_, Heap>,
    ) -> (bool, Option<Vec<u8>>, Option<TerminalOutcome>) {
        let ev = engine.wait_stream_event().expect("wait").expect("event");
        assert!(!matches!(ev.item, StreamItem::Accept(_)), "accept item on a receive stream");
        let bytes = match ev.item {
            StreamItem::Recv(buf) => {
                assert_eq!(
                    buf.is_empty(),
                    buf.buf_id().is_none(),
                    "only an empty item holds no buffer"
                );
                Some(buf.as_slice().to_vec())
            }
            StreamItem::Ended | StreamItem::Accept(_) => None,
        };
        (ev.more, bytes, ev.terminal)
    }

    /// An empty datagram is an item, not the end: the stream delivers it
    /// and the message after it, several times over (the native multishot,
    /// which the kernel ends at zero bytes, is started again each time).
    #[test]
    fn recv_stream_delivers_empty_datagrams_and_goes_on() {
        use std::os::unix::net::UnixDatagram;

        for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (tx, rx) = UnixDatagram::pair().expect("pair");
                let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
                for _ in 0..3 {
                    tx.send(b"").expect("send empty");
                    tx.send(b"next").expect("send next");
                    assert_eq!(next_recv(engine), (true, Some(Vec::new()), None));
                    assert_eq!(next_recv(engine), (true, Some(b"next".to_vec()), None));
                }
                let _canceling = engine.cancel_stream(ticket);
                let (more, item, terminal) = next_recv(engine);
                assert!(!more);
                assert_eq!(item, None);
                core::assert_matches!(terminal, Some(TerminalOutcome::Canceled(_)));
            })
            .expect("engine");
        }
    }

    /// The native multishot started again after an empty datagram falls
    /// back to single-shot receives when `io_uring` declines it.
    #[test]
    fn recv_stream_restart_after_empty_datagram_falls_back() {
        use std::os::unix::net::UnixDatagram;

        let cfg = config(URING).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let (tx, rx) = UnixDatagram::pair().expect("pair");
            let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            engine.decline_on_uring(SyscallOpKind::RecvMultishot);
            tx.send(b"").expect("send empty");
            tx.send(b"next").expect("send next");
            assert_eq!(next_recv(engine), (true, Some(Vec::new()), None));
            assert_eq!(next_recv(engine), (true, Some(b"next".to_vec()), None));
        })
        .expect("engine");
    }

    /// A cancel racing an empty datagram ends the stream exactly once,
    /// either cancelled or with the empty item as its last.
    #[test]
    fn recv_stream_cancel_racing_an_empty_datagram_ends_once() {
        use std::os::unix::net::UnixDatagram;

        for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (tx, rx) = UnixDatagram::pair().expect("pair");
                let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
                tx.send(b"").expect("send empty");
                let _canceling = engine.cancel_stream(ticket);
                loop {
                    let (more, item, terminal) = next_recv(engine);
                    if more {
                        assert_eq!(item, Some(Vec::new()));
                        continue;
                    }
                    core::assert_matches!(
                        (item, terminal),
                        (None, Some(TerminalOutcome::Canceled(_)))
                            | (Some(_), Some(TerminalOutcome::Completed(0)))
                    );
                    break;
                }
                assert!(engine.wait_stream_event().expect("wait").is_none(), "ended once");
            })
            .expect("engine");
        }
    }

    /// `SOCK_SEQPACKET` keeps zero bytes as the end: its closed peer reads
    /// exactly like an empty record, and only the end can be assumed
    /// without looping forever (negative control for the datagram rule).
    #[test]
    fn recv_stream_seqpacket_ends_at_zero_bytes() {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

        for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if force_decline {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (tx, rx) = socketpair(
                    AddressFamily::UNIX,
                    SocketType::SEQPACKET,
                    SocketFlags::CLOEXEC,
                    None,
                )
                .expect("seqpacket");
                let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
                rustix::net::send(&tx, b"rec", rustix::net::SendFlags::empty()).expect("send");
                assert_eq!(next_recv(engine), (true, Some(b"rec".to_vec()), None));
                drop(tx);
                assert_eq!(next_recv(engine), (false, None, Some(TerminalOutcome::Completed(0))));
            })
            .expect("engine");
        }
    }

    #[test]
    fn stream_cq_headroom_enforces_reserve_and_teardown_drains_active_streams() {
        // Reserve 30 of 32 CQ entries (ring_entries = 8 -> cq_entries = 32 -> reserve = 30
        // leaves room for only 0 single-shot ops once 1 stream is active).
        let cfg = Config::default()
            .with_capacity(8)
            .with_ring_entries(8)
            .with_backends(URING)
            .with_stream_buffers(4)
            .with_stream_buffer_size(64)
            .with_stream_cq_reserve(30);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let (listener, _) = listener();
            let _accept_stream =
                engine.submit_accept_stream(listener.as_fd().into(), None).expect("first stream");
            let (_tx, rx) = tcp_pair();
            let stream_full =
                engine.submit_recv_stream(rx.as_fd().into()).expect_err("second stream exceeds CQ");
            assert_eq!(stream_full.kind(), ErrorKind::Busy);

            let single_full = engine
                .submit(SyscallOp::Timeout { duration: Duration::ZERO })
                .expect_err("single-shot blocked by stream CQ reserve");
            assert_eq!(single_full.error.kind(), ErrorKind::Busy);
            // Exit scope with active uncancelled accept stream to verify `Engine::drain`.
        })
        .expect("engine drains active accept stream on drop");

        // Reserved slots count as in flight. 32 entries, 14 for the stream,
        // two for wakeups, three per single-shot operation: the repeater's
        // four reserved slots take 12, leaving room for one operation; not
        // counting them would leave room for five.
        let cfg = Config::default()
            .with_capacity(8)
            .with_ring_entries(8)
            .with_backends(URING)
            .with_stream_buffers(4)
            .with_stream_buffer_size(64)
            .with_stream_cq_reserve(14);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            use crate::graph::RepeatGraph;
            use crate::resource::Sequential;

            let (_tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (_reader, writer) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
            let timeout = || SyscallOp::Timeout { duration: Duration::from_secs(3600) };
            let graph =
                RepeatGraph::build(&stream, core::num::NonZero::new(2).expect("2"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
            engine.admit_repeat(graph).expect("four slots reserved");
            assert_eq!(engine.slots.available(), 3, "slots alone would take three more");
            let pending = engine.submit(timeout()).expect("room for one");
            let full = engine.submit(timeout()).expect_err("reserved entries count");
            assert_eq!(full.error.kind(), ErrorKind::Busy);
            drop(engine.cancel(pending));
        })
        .expect("engine");

        // Also verify teardown drains an uncancelled active recv stream on EPOLL and URING.
        for backends in [URING, EPOLL] {
            let cfg2 = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
            Engine::<Heap>::scope(&PCB, &cfg2, |engine| {
                let (listener, _) = listener();
                let (_tx, rx) = tcp_pair();
                let _a =
                    engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept");
                let _r = engine.submit_recv_stream(rx.as_fd().into()).expect("recv");
            })
            .expect("teardown drains active streams cleanly");
        }
    }

    /// The next event of a running repeater.
    fn next_repeat(engine: &mut Engine<'_, Heap>) -> RepeatEvent {
        engine.wait_repeat_event().expect("wait").expect("a repeater runs")
    }

    /// Whether an item of a repeater ended and its event waits.
    fn item_waiting(engine: &Engine<'_, Heap>) -> bool {
        engine
            .repeaters
            .as_ref()
            .is_some_and(|table| table.iter().any(|(_, _, record)| !record.reports.is_empty()))
    }

    /// Whether an instance has a sink the order gate holds back.
    fn sink_held(engine: &Engine<'_, Heap>) -> bool {
        engine.repeaters.as_ref().is_some_and(|table| {
            table.iter().any(|(_, _, record)| {
                record
                    .instances
                    .iter()
                    .any(|state| matches!(state, LaneState::Live(i) if i.held != 0))
            })
        })
    }

    /// Instances running.
    fn live_instances(engine: &Engine<'_, Heap>) -> usize {
        engine.repeaters.as_ref().map_or(0, |table| {
            table.iter().fold(0, |sum, (_, _, record)| {
                let live =
                    record.instances.iter().filter(|s| matches!(s, LaneState::Live(_))).count();
                sum.saturating_add(live)
            })
        })
    }

    /// Reaps (nothing is reported) until `ready` holds, or panics.
    fn pump_until(engine: &mut Engine<'_, Heap>, ready: impl Fn(&Engine<'_, Heap>) -> bool) {
        for _ in 0..5000 {
            if ready(engine) {
                return;
            }
            assert!(engine.reap().is_none(), "an instance's completion was reported");
            thread::sleep(Duration::from_millis(1));
        }
        assert!(ready(engine), "the repeater did not get there");
    }

    /// The next received bytes of `stream` on the public stream API.
    fn stream_bytes(engine: &mut Engine<'_, Heap>) -> Vec<u8> {
        let event = engine.wait_stream_event().expect("wait").expect("a stream event");
        // Anything else compares unequal to the bytes expected.
        if let StreamItem::Recv(buffer) = &event.item {
            buffer.as_slice().to_vec()
        } else {
            Vec::new()
        }
    }

    #[test]
    fn a_repeater_sends_each_item_in_order_and_reports_it() {
        use core::num::NonZero;
        use std::io::{Read as _, Write as _};

        use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (mut first_out, first) = std::io::pipe().expect("pipe");
                let (mut second_out, second) = std::io::pipe().expect("pipe");
                let first = engine.register_as::<Sequential>(OwnedFd::from(first)).expect("reg");
                let second = engine.register_as::<Sequential>(OwnedFd::from(second)).expect("reg");
                let chains = engine.linked_chains();
                let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                    let sent = t.send_sequential(first, item, &[])?;
                    t.send_sequential(second, item, &[sent])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let ticket = engine.submit_repeat(graph).expect("admitted");
                // One lane's instance waits on the stream; the other lane's
                // share stays reserved: occupied and reserved make what
                // admission held.
                assert_eq!((engine.slots.len(), engine.slots.reserved()), (4, 3));
                assert_eq!((engine.graphs.len(), engine.graphs.reserved()), (1, 1));
                assert_eq!(engine.wait().expect("wait").map(|c| c.cookie), None, "idle");
                let mut seq_next = 0_u64;
                for chunk in [b"one".as_slice(), b"two", b"three"] {
                    tx.write_all(chunk).expect("send");
                    let mut got = 0_usize;
                    while got < chunk.len() {
                        let RepeatEvent::Item { repeat, seq, outcome } = next_repeat(engine) else {
                            panic!("an item event");
                        };
                        assert_eq!((repeat, seq), (ticket.id(), seq_next), "receive order");
                        seq_next = seq_next.saturating_add(1);
                        let TerminalOutcome::Completed(len) = outcome else {
                            panic!("the item completed: {outcome:?}");
                        };
                        got = got.saturating_add(usize_from(len));
                    }
                }
                for out in [&mut first_out, &mut second_out] {
                    let mut sent = [0_u8; 11];
                    out.read_exact(&mut sent).expect("read");
                    assert_eq!(&sent, b"onetwothree", "each target in receive order");
                }
                drop(tx);
                let event = next_repeat(engine);
                assert_eq!(
                    event,
                    RepeatEvent::Ended {
                        repeat: ticket.id(),
                        end: RepeatEnd::Completed { items: seq_next },
                        error: None,
                    }
                );
                assert_eq!(engine.next_repeat_event(), None, "nothing follows the end");
                assert_eq!(engine.linked_chains(), chains, "no sink was linked in the kernel");
                assert_eq!(
                    (engine.slots.reserved(), engine.graphs.reserved(), engine.graphs.len()),
                    (0, 0, 0),
                    "retiring gives everything back"
                );
                // The repeater took the stream's end.
                assert!(engine.wait_stream_event().expect("wait").is_none());
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_lane_frees_only_when_its_event_is_taken() {
        use core::num::NonZero;
        use std::io::{Read as _, Write as _};

        use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (mut out, pipe) = std::io::pipe().expect("pipe");
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
                let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let ticket = engine.submit_repeat(graph).expect("admitted");
                tx.write_all(b"first").expect("send");
                pump_until(engine, item_waiting);
                tx.write_all(b"second").expect("send");
                for _ in 0..50 {
                    assert!(engine.reap().is_none());
                    thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(repeat_holds(engine, stream.id()).5, None, "no lane waits");
                let mut sent = [0_u8; 5];
                out.read_exact(&mut sent).expect("read");
                assert_eq!(&sent, b"first");
                let item = |seq, len| RepeatEvent::Item {
                    repeat: ticket.id(),
                    seq,
                    outcome: TerminalOutcome::Completed(len),
                };
                assert_eq!(next_repeat(engine), item(0, 5));
                assert_eq!(next_repeat(engine), item(1, 6), "taking it freed the lane");
                let id = ticket.id();
                engine.cancel_repeat(ticket);
                let ended =
                    RepeatEvent::Ended { repeat: id, end: RepeatEnd::Canceled, error: None };
                assert_eq!(next_repeat(engine), ended);
                // The stream stays armed, its items its ticket holder's again.
                tx.write_all(b"third").expect("send");
                assert_eq!(stream_bytes(engine), b"third");
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_failed_sink_stops_the_repeater_and_leaves_the_stream_armed() {
        use core::num::NonZero;
        use std::io::Write as _;

        use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (reader, pipe) = std::io::pipe().expect("pipe");
                drop(reader);
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
                let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let ticket = engine.submit_repeat(graph).expect("admitted");
                tx.write_all(b"lost").expect("send");
                let RepeatEvent::Item { seq: 0, outcome, .. } = next_repeat(engine) else {
                    panic!("the first item");
                };
                let TerminalOutcome::Failed { error, .. } = outcome else {
                    panic!("the item failed: {outcome:?}");
                };
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                let ended =
                    RepeatEvent::Ended { repeat: ticket.id(), end: RepeatEnd::Failed, error: None };
                assert_eq!(next_repeat(engine), ended);
                assert_eq!(engine.slots.reserved(), 0);
                tx.write_all(b"after").expect("send");
                assert_eq!(stream_bytes(engine), b"after", "the stream stays armed");
            })
            .expect("engine");
        }
    }

    #[test]
    fn a_sink_unregistered_between_items_fails_the_repeater() {
        use core::num::NonZero;
        use std::io::Write as _;

        use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (mut tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (_out, pipe) = std::io::pipe().expect("pipe");
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
                let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let ticket = engine.submit_repeat(graph).expect("admitted");
                tx.write_all(b"a").expect("send");
                pump_until(engine, item_waiting);
                // Between items nothing holds the sink's registration.
                drop(engine.unregister(pipe).expect("unregistered"));
                let item = RepeatEvent::Item {
                    repeat: ticket.id(),
                    seq: 0,
                    outcome: TerminalOutcome::Completed(1),
                };
                assert_eq!(next_repeat(engine), item);
                let ended =
                    RepeatEvent::Ended { repeat: ticket.id(), end: RepeatEnd::Failed, error: None };
                assert_eq!(next_repeat(engine), ended, "the next instance could not arm");
                assert_eq!((engine.slots.reserved(), engine.graphs.reserved()), (0, 0));
            })
            .expect("engine");
        }
    }

    #[test]
    fn teardown_ends_a_repeater_with_held_sinks() {
        use core::num::NonZero;
        use std::io::Write as _;

        use rustix::fs::{OFlags, fcntl_setfl};

        use crate::graph::RepeatGraph;
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            for panics in [false, true] {
                let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
                let (_reader, writer) = std::io::pipe().expect("pipe");
                // A full pipe: the first item's sink waits, the second's
                // is held back behind it.
                fcntl_setfl(&writer, OFlags::NONBLOCK).expect("non-blocking");
                while rustix::io::write(&writer, &[0_u8; 4096]).is_ok() {}
                fcntl_setfl(&writer, OFlags::empty()).expect("blocking");
                let run = || {
                    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                        if fallback {
                            engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                        }
                        let (mut tx, rx) = tcp_pair();
                        let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                        let pipe =
                            engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
                        let graph =
                            RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                                t.send_sequential(pipe, item, &[])?;
                                Ok::<_, Error>(())
                            })
                            .expect("template");
                        let _ticket = engine.submit_repeat(graph).expect("admitted");
                        tx.write_all(b"a").expect("send");
                        pump_until(engine, |engine| live_instances(engine) == 2);
                        tx.write_all(b"b").expect("send");
                        pump_until(engine, sink_held);
                        assert!(!panics, "inside the scope with a held sink");
                    })
                };
                if panics {
                    let unwound = std::panic::catch_unwind(run);
                    assert!(unwound.is_err(), "{primary:?}");
                } else {
                    run().expect("teardown ends the repeater");
                }
            }
        }
    }

    #[test]
    fn a_failed_stream_ends_the_repeater_with_its_error() {
        use core::num::NonZero;

        use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
        use crate::resource::Sequential;

        for (primary, fallback) in [(URING, false), (URING, true), (EPOLL, false)] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                if fallback {
                    engine.decline_on_uring(SyscallOpKind::RecvMultishot);
                }
                let (tx, rx) = tcp_pair();
                let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                let (_out, pipe) = std::io::pipe().expect("pipe");
                let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
                let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template");
                let ticket = engine.submit_repeat(graph).expect("admitted");
                // Closing with a zero linger resets the connection.
                rustix::net::sockopt::set_socket_linger(&tx, Some(Duration::ZERO)).expect("linger");
                drop(tx);
                let RepeatEvent::Ended { repeat, end, error } = next_repeat(engine) else {
                    panic!("the end");
                };
                assert_eq!((repeat, end), (ticket.id(), RepeatEnd::Failed));
                assert_eq!(error.map(|error| error.kind()), Some(ErrorKind::ConnectionReset));
            })
            .expect("engine");
        }
    }

    #[test]
    fn every_engine_reports_the_process_probe() {
        let probed = HardwareCaps::probe();
        each(&ALL, |engine| {
            assert_eq!(engine.hardware_caps(), probed);
            assert_eq!(engine.hardware_caps(), PCB.hardware_caps(), "kept by the block");
        });
    }
}
