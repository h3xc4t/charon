//! Branded operation DAGs, typed ports and one-pass topological planning
//! in `docs/architecture.md`: [`Shape`], a graph's
//! nodes and edges, which the planner rewrites; and [`OpGraph`], a shape
//! whose every node carries the operation the engine runs.
//!
//! [`Shape::build`] and [`Shape::build_with`] hand a closure a
//! [`GraphBuilder<'g>`] whose invariant lifetime `'g` brands every
//! [`NodeId<'g, P>`]. Because a handle can only be named by operations added
//! after it inside the same builder scope, every edge satisfies `src < dst`
//! (acyclicity and topological ordering) by construction:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview.md")]
//!
//! A branded handle cannot escape its builder closure either:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_2.md")]
//!
//! Or be returned directly from [`Shape::build_with`]:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_3.md")]
//!
//! Edges also carry a sealed [`PortKind`] marker (`NoData`, [`BufferPort`],
//! [`SeekablePort`], [`SequentialPort`]), so mismatched ports fail to compile:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_4.md")]
//!
//! An [`OpGraph`] carries one [`GraphOp`] per node (either a caller-supplied
//! [`SyscallOp`] or a graph-owned intermediate buffer handoff stage) and is built
//! through [`OpGraph::build`] and an [`OpBuilder<'g, 'e, S>`]: its handles are
//! branded alike, so one builder's node cannot order another's or pass a
//! buffer across graphs:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_5.md")]
//!
//! Passing a `BufferPort` handle across two [`OpGraph::build`] closures or
//! returning one from [`OpGraph::build_with`] fails to compile:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_6.md")]
//!
//! Port and resource kinds are checked at compile time on [`OpBuilder`] as
//! well:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_7.md")]
//!
//! A node may start long after it was added, so its target must be a
//! `'static` borrow or a registered file; a borrowed descriptor does not
//! compile:
//!
#![doc = include_str!("../tests/doctest/compile-fail/unix/graph/overview.md")]
//!
//! The [`PortKind`] trait itself is sealed and cannot be implemented downstream:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/graph/overview_8.md")]

use core::marker::PhantomData;
use core::num::NonZero;

pub(crate) mod repeat;
pub(crate) mod steps;

use crate::buf::{IoBuf, KernelSource};
use crate::engine::Rejected;
use crate::error::{Error, ErrorKind};
use crate::op::{
    CancelEffect, DirectoryDescriptor, Disposition, FailureEffect, FileAccess, FileOffset, MAX_IOV,
    SocketDomain, SocketType, SyscallOp, SyscallOpKind, TerminalOutcome,
};
use crate::options::OpenSetup;
use crate::path::KernelPath;
use crate::resource::{Registered, ResourceId, Seekable, Sequential};
use crate::state::Unsubmitted;

/// Maximum number of nodes in a single [`Shape`] or [`OpGraph`].
pub const MAX_NODES: usize = 64;

/// Maximum number of edges in a single [`Shape`].
pub const MAX_EDGES: usize = 256;

const _: () = assert!(MAX_NODES <= 65_535, "node indices must fit in u16");

mod sealed {
    // `pub` on purpose: `pub(crate)` here would put a private trait in the
    // public bounds of `PortKind` (`private_bounds` is denied).
    pub trait Sealed {}

    pub trait PortRule {
        const PORT: super::Port;
    }
}

/// Runtime representation of a [`PortKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Port {
    /// Execution-order dependency only; no data payload crosses the edge.
    NoData,
    /// A graph-owned intermediate or caller-provided byte buffer.
    Buffer,
    /// A seekable descriptor (regular file or block device).
    Seekable,
    /// A sequential stream descriptor (socket, pipe or FIFO).
    Sequential,
    /// A socket that is not connected yet.
    Socket,
    /// Both ends of a pipe.
    Pipe,
}

impl Port {
    /// Runtime [`Port`] corresponding to a compile-time [`PortKind`] marker `P`.
    #[must_use]
    pub const fn of<P: PortKind>() -> Self {
        P::PORT
    }
}

/// Sealed marker trait for typed graph ports ([`NoData`], [`BufferPort`],
/// [`SeekablePort`], [`SequentialPort`], [`SocketPort`], [`PipePort`]).
pub trait PortKind: sealed::Sealed + sealed::PortRule {}

/// Port marker for execution-order dependencies and sinks with no data output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NoData {}

/// Port marker for nodes that produce or consume a byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BufferPort {}

/// Port marker for nodes that provide or accept a seekable descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeekablePort {}

/// Port marker for nodes that provide or accept a sequential descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SequentialPort {}

/// Port marker for a new socket, which only [`OpBuilder::connect_created`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketPort {}

/// Port marker for a new pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PipePort {}

impl sealed::Sealed for NoData {}
impl sealed::Sealed for BufferPort {}
impl sealed::Sealed for SeekablePort {}
impl sealed::Sealed for SequentialPort {}
impl sealed::Sealed for SocketPort {}
impl sealed::Sealed for PipePort {}

impl sealed::PortRule for NoData {
    const PORT: Port = Port::NoData;
}
impl sealed::PortRule for BufferPort {
    const PORT: Port = Port::Buffer;
}
impl sealed::PortRule for SeekablePort {
    const PORT: Port = Port::Seekable;
}
impl sealed::PortRule for SequentialPort {
    const PORT: Port = Port::Sequential;
}
impl sealed::PortRule for SocketPort {
    const PORT: Port = Port::Socket;
}
impl sealed::PortRule for PipePort {
    const PORT: Port = Port::Pipe;
}

impl PortKind for NoData {}
impl PortKind for BufferPort {}
impl PortKind for SeekablePort {}
impl PortKind for SequentialPort {}
impl PortKind for SocketPort {}
impl PortKind for PipePort {}

// Lock in the marker trait contract, as in `state.rs`.
const _: () = {
    const fn assert_marker<T: core::fmt::Debug + Copy + Ord + core::hash::Hash + Send + Sync>() {}

    assert_marker::<NoData>();
    assert_marker::<BufferPort>();
    assert_marker::<SeekablePort>();
    assert_marker::<SequentialPort>();
    assert_marker::<SocketPort>();
    assert_marker::<PipePort>();
};

/// Whether a node's buffer output is observed by the caller upon completion
/// or stays internal to the graph as an intermediate handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ownership {
    /// Graph-owned intermediate buffer handed along an edge inside the engine;
    /// eligible for planner fusion when consumed by a single downstream node.
    Intermediate,
    /// Caller-observed buffer: the caller expects this buffer back in `Done`,
    /// so the planner never elides its output.
    Observed,
}

/// Whether kernel TLS (kTLS) protects TX, RX, or both directions on a
/// sequential descriptor: a property of that descriptor, probed independently
/// per direction on Linux (`SOL_TLS` `TLS_TX` / `TLS_RX`) and FreeBSD
/// (`TCP_TXTLS_MODE` / `TCP_RXTLS_MODE`), never of the whole plan.
///
/// The planner drops an `AeadEncrypt` before a send only where the send's
/// descriptor has TX kTLS ([`Tx`](Self::Tx) or [`TxRx`](Self::TxRx)), and
/// drops an `AeadDecrypt` after a receive only where the receive's descriptor
/// has RX kTLS ([`Rx`](Self::Rx) or [`TxRx`](Self::TxRx)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum KernelTls {
    /// No kernel TLS in either direction: bytes go out and arrive as given.
    #[default]
    Off,
    /// Kernel TLS transmit is active; receive stays in user space.
    Tx,
    /// Kernel TLS receive is active; transmit stays in user space.
    Rx,
    /// Kernel TLS is active in both transmit and receive directions.
    TxRx,
}

impl KernelTls {
    /// Builds a [`KernelTls`] state from independent TX and RX probe flags.
    #[must_use]
    pub const fn from_directions(tx: bool, rx: bool) -> Self {
        match (tx, rx) {
            (false, false) => Self::Off,
            (true, false) => Self::Tx,
            (false, true) => Self::Rx,
            (true, true) => Self::TxRx,
        }
    }

    /// Whether kernel TLS encrypts outbound records on this descriptor.
    #[must_use]
    pub const fn has_tx(self) -> bool {
        matches!(self, Self::Tx | Self::TxRx)
    }

    /// Whether kernel TLS authenticates and decrypts inbound records on this
    /// descriptor.
    #[must_use]
    pub const fn has_rx(self) -> bool {
        matches!(self, Self::Rx | Self::TxRx)
    }
}

impl Ownership {
    /// Whether the caller observes this node's buffer output (`Observed`).
    #[must_use]
    pub const fn is_observed(self) -> bool {
        matches!(self, Self::Observed)
    }
}

/// Kind of CPU/SIMD transform executed by [`NodeOp::CpuTransform`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransformKind {
    /// Copy bytes between buffers.
    Copy,
    /// Compress bytes.
    Compress,
    /// Decompress bytes.
    Decompress,
    /// Compute a cryptographic digest over bytes.
    Hash,
    /// Compute a non-cryptographic checksum over bytes.
    Checksum,
}

flat_enum! {
    /// Payload-free discriminator for [`NodeOp`], used by the `const` rewrite
    /// rule table.
    #[derive(PartialOrd, Ord)]
    pub enum NodeOpKind {
        /// Provides a seekable descriptor.
        SeekableSource,
        /// Provides a sequential descriptor.
        SequentialSource,
        /// Provides an initial buffer.
        BufferSource,
        /// Read from a seekable descriptor into a buffer.
        ReadSeekable,
        /// Write a buffer to a seekable descriptor.
        WriteSeekable,
        /// Send a buffer on a sequential descriptor.
        SendSequential,
        /// Receive from a sequential descriptor into a buffer.
        RecvSequential,
        /// Userspace AEAD encryption over a buffer.
        AeadEncrypt,
        /// Userspace AEAD decryption and authentication over a buffer.
        AeadDecrypt,
        /// Single CPU/SIMD buffer transform.
        CpuTransform,
        /// Kernel-space splice from a seekable source to a sequential sink.
        Splice,
        /// Kernel-space copy between two seekable files.
        CopyFileRange,
        /// Two adjacent CPU/SIMD buffer transforms fused into one task.
        FusedCpuTransform,
        /// Linear chain of contiguous reads merged into one vectored read.
        Readv,
        /// Linear chain of contiguous writes merged into one vectored write.
        Writev,
        /// Linear chain of contiguous direct reads merged into one vectored direct read.
        ReadvDirect,
        /// Linear chain of contiguous direct writes merged into one vectored direct write.
        WritevDirect,
        /// Pure ordering barrier.
        Barrier,
        /// An operation the engine submits as it is ([`OpGraph`]).
        Syscall,
    }
}

/// Operation descriptor stored on each [`GraphNode`] and [`PlannedNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeOp {
    /// Provides a seekable descriptor ([`Port::Seekable`]).
    SeekableSource,
    /// Provides a sequential descriptor ([`Port::Sequential`]).
    SequentialSource {
        /// Whether kernel TLS encrypts what is sent on this descriptor.
        tls: KernelTls,
    },
    /// Provides an initial buffer ([`Port::Buffer`]).
    BufferSource {
        /// Whether the caller receives this buffer back on completion.
        ownership: Ownership,
    },
    /// Read from a seekable file into a buffer ([`Port::Buffer`]).
    ReadSeekable {
        /// Whether the caller receives the read buffer back in `Done`.
        ownership: Ownership,
    },
    /// Write a buffer to a seekable file ([`Port::NoData`]).
    WriteSeekable {
        /// Whether the caller receives the written buffer back in `Done`.
        ownership: Ownership,
    },
    /// Send a buffer on a sequential descriptor ([`Port::NoData`]).
    SendSequential {
        /// Whether the caller receives the sent buffer back in `Done`.
        ownership: Ownership,
    },
    /// Receive from a sequential descriptor into a buffer ([`Port::Buffer`]).
    RecvSequential {
        /// Whether the caller receives the received buffer back in `Done`.
        ownership: Ownership,
    },
    /// Encrypt a buffer with userspace AEAD ([`Port::Buffer`]).
    AeadEncrypt {
        /// Whether the caller receives the encrypted buffer back in `Done`.
        ownership: Ownership,
    },
    /// Authenticate and decrypt a buffer with userspace AEAD ([`Port::Buffer`]).
    AeadDecrypt {
        /// Whether the caller receives the decrypted buffer back in `Done`.
        ownership: Ownership,
    },
    /// Run a CPU/SIMD buffer transform ([`Port::Buffer`]).
    CpuTransform {
        /// Which transform to run.
        kind: TransformKind,
        /// Whether the caller receives the transformed buffer back in `Done`.
        ownership: Ownership,
    },
    /// Kernel-space splice from a seekable file to a sequential descriptor
    /// ([`Port::NoData`]).
    Splice,
    /// Kernel-space file-range copy between seekable descriptors
    /// ([`Port::NoData`]).
    CopyFileRange,
    /// Two adjacent CPU/SIMD transforms fused into one task ([`Port::Buffer`]).
    FusedCpuTransform {
        /// First transform stage.
        first: TransformKind,
        /// Second transform stage, consuming the first stage's output.
        second: TransformKind,
        /// Ownership of the second stage's output buffer.
        ownership: Ownership,
    },
    /// Contiguous linear read chain merged into one vectored read ([`Port::NoData`]).
    Readv,
    /// Contiguous linear write chain merged into one vectored write ([`Port::NoData`]).
    Writev,
    /// Contiguous linear direct read chain merged into one vectored direct read ([`Port::NoData`]).
    ReadvDirect,
    /// Contiguous linear direct write chain merged into one vectored direct write ([`Port::NoData`]).
    WritevDirect,
    /// Execution-order barrier ([`Port::NoData`]).
    Barrier,
    /// An operation of an [`OpGraph`], submitted as it is: opaque to the
    /// planner, which neither fuses nor removes it ([`Port::NoData`]).
    Syscall(SyscallOpKind),
}

impl NodeOp {
    /// Payload-free discriminator of this operation.
    #[must_use]
    pub const fn kind(self) -> NodeOpKind {
        match self {
            Self::SeekableSource => NodeOpKind::SeekableSource,
            Self::SequentialSource { .. } => NodeOpKind::SequentialSource,
            Self::BufferSource { .. } => NodeOpKind::BufferSource,
            Self::ReadSeekable { .. } => NodeOpKind::ReadSeekable,
            Self::WriteSeekable { .. } => NodeOpKind::WriteSeekable,
            Self::SendSequential { .. } => NodeOpKind::SendSequential,
            Self::RecvSequential { .. } => NodeOpKind::RecvSequential,
            Self::AeadEncrypt { .. } => NodeOpKind::AeadEncrypt,
            Self::AeadDecrypt { .. } => NodeOpKind::AeadDecrypt,
            Self::CpuTransform { .. } => NodeOpKind::CpuTransform,
            Self::Splice => NodeOpKind::Splice,
            Self::CopyFileRange => NodeOpKind::CopyFileRange,
            Self::FusedCpuTransform { .. } => NodeOpKind::FusedCpuTransform,
            Self::Readv => NodeOpKind::Readv,
            Self::Writev => NodeOpKind::Writev,
            Self::ReadvDirect => NodeOpKind::ReadvDirect,
            Self::WritevDirect => NodeOpKind::WritevDirect,
            Self::Barrier => NodeOpKind::Barrier,
            Self::Syscall(_) => NodeOpKind::Syscall,
        }
    }

    /// Output [`Port`] produced by this operation.
    #[must_use]
    pub const fn output_port(self) -> Port {
        match self {
            Self::SeekableSource => Port::Seekable,
            Self::SequentialSource { .. } => Port::Sequential,
            Self::BufferSource { .. }
            | Self::ReadSeekable { .. }
            | Self::RecvSequential { .. }
            | Self::AeadEncrypt { .. }
            | Self::AeadDecrypt { .. }
            | Self::CpuTransform { .. }
            | Self::FusedCpuTransform { .. } => Port::Buffer,
            Self::WriteSeekable { .. }
            | Self::SendSequential { .. }
            | Self::Splice
            | Self::CopyFileRange
            | Self::Readv
            | Self::Writev
            | Self::ReadvDirect
            | Self::WritevDirect
            | Self::Barrier
            | Self::Syscall(_) => Port::NoData,
        }
    }

    /// Whether the caller observes this node's buffer (`Ownership::Observed`).
    #[must_use]
    pub const fn is_observed(self) -> bool {
        match self {
            Self::BufferSource { ownership }
            | Self::ReadSeekable { ownership }
            | Self::WriteSeekable { ownership }
            | Self::SendSequential { ownership }
            | Self::RecvSequential { ownership }
            | Self::AeadEncrypt { ownership }
            | Self::AeadDecrypt { ownership }
            | Self::CpuTransform { ownership, .. }
            | Self::FusedCpuTransform { ownership, .. } => ownership.is_observed(),
            Self::SeekableSource
            | Self::SequentialSource { .. }
            | Self::Splice
            | Self::CopyFileRange
            | Self::Readv
            | Self::Writev
            | Self::ReadvDirect
            | Self::WritevDirect
            | Self::Barrier
            | Self::Syscall(_) => false,
        }
    }
}

/// An invariant-branded node identifier inside a [`Shape::build`] scope.
///
/// The lifetime `'g` is invariant (`PhantomData<fn(&'g ()) -> &'g ()>`), so
/// a `NodeId` created by one [`GraphBuilder`] cannot be passed to another or
/// returned out of the closure. `P` tracks the node's output [`PortKind`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId<'g, P: PortKind = NoData> {
    index: u16,
    brand: PhantomData<fn(&'g ()) -> &'g ()>,
    port: PhantomData<fn() -> P>,
}

impl<P: PortKind> Clone for NodeId<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: PortKind> Copy for NodeId<'_, P> {}

impl<'g, P: PortKind> NodeId<'g, P> {
    /// Topological index of this node within the graph being built.
    #[must_use]
    pub const fn index(self) -> u16 {
        self.index
    }

    /// Converts this handle into an execution-order dependency handle
    /// ([`NoData`]), allowing downstream nodes to depend on completion without
    /// consuming a typed data port.
    #[must_use]
    pub const fn as_dep(self) -> NodeId<'g, NoData> {
        NodeId { index: self.index, brand: PhantomData, port: PhantomData }
    }
}

/// Semantic kind of a graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeKind {
    /// Execution-order dependency (`Port::NoData`).
    Dependency,
    /// Sequential stream-order dependency (`Port::NoData`): never reversed or
    /// collapsed across distinct planned nodes.
    StreamOrder,
    /// Graph-owned or caller-provided buffer handoff (`Port::Buffer`).
    DataHandoff,
    /// Descriptor handoff (every port but `Port::NoData` and `Port::Buffer`).
    DescriptorHandoff,
}

/// A node inside an unrewritten [`Shape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GraphNode {
    /// Operation performed by this node.
    pub op: NodeOp,
    /// Runtime output port kind of this node.
    pub output_port: Port,
}

/// A directed edge inside a [`Shape`] or [`PlannedGraph`], always satisfying
/// `src < dst`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GraphEdge {
    /// Source node index (`src < dst`).
    pub src: u16,
    /// Destination node index (`src < dst`).
    pub dst: u16,
    /// Runtime port kind carried across the edge.
    pub port: Port,
    /// Semantic role of the edge.
    pub kind: EdgeKind,
}

/// Branded builder passed to the closure of [`Shape::build`] and
/// [`Shape::build_with`].
#[derive(Debug)]
pub struct GraphBuilder<'g> {
    nodes: heapless::Vec<GraphNode, MAX_NODES>,
    edges: heapless::Vec<GraphEdge, MAX_EDGES>,
    brand: PhantomData<fn(&'g ()) -> &'g ()>,
}

impl<'g> GraphBuilder<'g> {
    const fn new() -> Self {
        Self { nodes: heapless::Vec::new(), edges: heapless::Vec::new(), brand: PhantomData }
    }

    /// Number of nodes added so far.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of edges added so far.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Adds a node and its incoming edges transactionally: if capacity is
    /// exceeded, neither `self.nodes` nor `self.edges` changes.
    fn push_node<P: PortKind>(
        &mut self,
        op: NodeOp,
        fixed_edges: &[(u16, Port, EdgeKind)],
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, P>, Error> {
        let dst = self.check(fixed_edges, after)?;
        Ok(self.commit(dst, op, P::PORT, fixed_edges, after))
    }

    /// The index the next node would get, if it and its incoming edges fit;
    /// changes nothing.
    fn check(
        &self,
        fixed_edges: &[(u16, Port, EdgeKind)],
        after: &[NodeId<'g, NoData>],
    ) -> Result<u16, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (self.nodes.len() < MAX_NODES).ok_or(Error::new(ErrorKind::Busy))?;
        let dst = u16::try_from(self.nodes.len()).map_err(|_| invalid())?;
        let new_edges = fixed_edges.len().checked_add(after.len()).ok_or_else(invalid)?;
        let total_edges = self.edges.len().checked_add(new_edges).ok_or_else(invalid)?;
        (total_edges <= MAX_EDGES).ok_or(Error::new(ErrorKind::Busy))?;
        for &(src, _, _) in fixed_edges {
            (src < dst).ok_or(invalid())?;
        }
        for &dep in after {
            (dep.index < dst).ok_or(invalid())?;
        }
        Ok(dst)
    }

    /// Adds the node [`check`](Self::check) admitted as `dst`; cannot fail.
    fn commit<P: PortKind>(
        &mut self,
        dst: u16,
        op: NodeOp,
        output_port: Port,
        fixed_edges: &[(u16, Port, EdgeKind)],
        after: &[NodeId<'g, NoData>],
    ) -> NodeId<'g, P> {
        // `check` saw room for the node and every edge.
        self.nodes.push(GraphNode { op, output_port }).ok();
        for &(src, port, kind) in fixed_edges {
            self.edges.push(GraphEdge { src, dst, port, kind }).ok();
        }
        for &dep in after {
            self.edges
                .push(GraphEdge {
                    src: dep.index,
                    dst,
                    port: Port::NoData,
                    kind: EdgeKind::Dependency,
                })
                .ok();
        }
        NodeId { index: dst, brand: PhantomData, port: PhantomData }
    }

    /// Adds a seekable descriptor source node (`SeekablePort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn seekable_source(
        &mut self,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SeekablePort>, Error> {
        self.push_node(NodeOp::SeekableSource, &[], after)
    }

    /// Adds a sequential descriptor source node (`SequentialPort`); `tls`
    /// says whether kernel TLS encrypts what is sent on it ([`KernelTls`]).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn sequential_source(
        &mut self,
        tls: KernelTls,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SequentialPort>, Error> {
        self.push_node(NodeOp::SequentialSource { tls }, &[], after)
    }

    /// Adds a caller-provided initial buffer source node (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn buffer_source(
        &mut self,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(NodeOp::BufferSource { ownership }, &[], after)
    }

    /// Adds a seekable read node over an external target (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn read_seekable(
        &mut self,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(NodeOp::ReadSeekable { ownership }, &[], after)
    }

    /// Adds a seekable read node bound to `target` (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn read_from_seekable(
        &mut self,
        target: NodeId<'g, SeekablePort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::ReadSeekable { ownership },
            &[(target.index, Port::Seekable, EdgeKind::DescriptorHandoff)],
            after,
        )
    }

    /// Adds a seekable write node consuming `data` (`NoData`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn write_seekable(
        &mut self,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::WriteSeekable { ownership },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Adds a seekable write node bound to `target` and consuming `data`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn write_to_seekable(
        &mut self,
        target: NodeId<'g, SeekablePort>,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::WriteSeekable { ownership },
            &[
                (target.index, Port::Seekable, EdgeKind::DescriptorHandoff),
                (data.index, Port::Buffer, EdgeKind::DataHandoff),
            ],
            after,
        )
    }

    /// Adds a sequential send node consuming `data`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn send_sequential(
        &mut self,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::SendSequential { ownership },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Adds a sequential send node consuming `data` and ordered strictly after
    /// `stream_prev` via [`EdgeKind::StreamOrder`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn send_sequential_after_stream(
        &mut self,
        data: NodeId<'g, BufferPort>,
        stream_prev: NodeId<'g, NoData>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::SendSequential { ownership },
            &[
                (data.index, Port::Buffer, EdgeKind::DataHandoff),
                (stream_prev.index, Port::NoData, EdgeKind::StreamOrder),
            ],
            after,
        )
    }

    /// Adds a sequential send node bound to `target` and consuming `data`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn send_to_sequential(
        &mut self,
        target: NodeId<'g, SequentialPort>,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::SendSequential { ownership },
            &[
                (target.index, Port::Sequential, EdgeKind::DescriptorHandoff),
                (data.index, Port::Buffer, EdgeKind::DataHandoff),
            ],
            after,
        )
    }

    /// Adds a sequential send node bound to `target`, consuming `data`, and
    /// ordered strictly after `stream_prev` via [`EdgeKind::StreamOrder`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn send_to_sequential_after_stream(
        &mut self,
        target: NodeId<'g, SequentialPort>,
        data: NodeId<'g, BufferPort>,
        stream_prev: NodeId<'g, NoData>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::SendSequential { ownership },
            &[
                (target.index, Port::Sequential, EdgeKind::DescriptorHandoff),
                (data.index, Port::Buffer, EdgeKind::DataHandoff),
                (stream_prev.index, Port::NoData, EdgeKind::StreamOrder),
            ],
            after,
        )
    }

    /// Adds a sequential receive node over an external target (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn recv_sequential(
        &mut self,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(NodeOp::RecvSequential { ownership }, &[], after)
    }

    /// Adds a sequential receive node bound to `target` (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn recv_from_sequential(
        &mut self,
        target: NodeId<'g, SequentialPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::RecvSequential { ownership },
            &[(target.index, Port::Sequential, EdgeKind::DescriptorHandoff)],
            after,
        )
    }

    /// Adds a sequential receive node ordered strictly after `stream_prev`
    /// via [`EdgeKind::StreamOrder`] (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn recv_sequential_after_stream(
        &mut self,
        stream_prev: NodeId<'g, NoData>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::RecvSequential { ownership },
            &[(stream_prev.index, Port::NoData, EdgeKind::StreamOrder)],
            after,
        )
    }

    /// Adds a userspace AEAD encryption node over `data` (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn aead_encrypt(
        &mut self,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::AeadEncrypt { ownership },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Adds a userspace AEAD decryption and authentication node over `data`
    /// (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn aead_decrypt(
        &mut self,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::AeadDecrypt { ownership },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Adds a CPU/SIMD buffer transform node over `data` (`BufferPort`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn cpu_transform(
        &mut self,
        kind: TransformKind,
        data: NodeId<'g, BufferPort>,
        ownership: Ownership,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_node(
            NodeOp::CpuTransform { kind, ownership },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Adds an explicit kernel splice node from `from` to `to`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn splice(
        &mut self,
        from: NodeId<'g, SeekablePort>,
        to: NodeId<'g, SequentialPort>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::Splice,
            &[
                (from.index, Port::Seekable, EdgeKind::DescriptorHandoff),
                (to.index, Port::Sequential, EdgeKind::DescriptorHandoff),
            ],
            after,
        )
    }

    /// Adds an explicit kernel `copy_file_range` node from `from` to `to`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn copy_file_range(
        &mut self,
        from: NodeId<'g, SeekablePort>,
        to: NodeId<'g, SeekablePort>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::CopyFileRange,
            &[
                (from.index, Port::Seekable, EdgeKind::DescriptorHandoff),
                (to.index, Port::Seekable, EdgeKind::DescriptorHandoff),
            ],
            after,
        )
    }

    /// Adds an execution-order barrier node depending on `after`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn barrier(&mut self, after: &[NodeId<'g, NoData>]) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(NodeOp::Barrier, &[], after)
    }

    /// Adds a stream-order barrier strictly after `stream_prev`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn stream_barrier(
        &mut self,
        stream_prev: NodeId<'g, NoData>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(
            NodeOp::Barrier,
            &[(stream_prev.index, Port::NoData, EdgeKind::StreamOrder)],
            after,
        )
    }
}

/// The shape of an operation graph: its nodes' kinds and its edges,
/// topologically ordered, without operands.
///
/// What the planner rewrites ([`Shape::plan`]). Built directly via
/// [`Shape::build`] or [`Shape::build_with`] as a model, or carried by an
/// [`OpGraph`], whose nodes are all [`NodeOp::Syscall`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    nodes: heapless::Vec<GraphNode, MAX_NODES>,
    edges: heapless::Vec<GraphEdge, MAX_EDGES>,
}

impl Shape {
    /// Builds a [`Shape`] inside an invariant-branded scope.
    ///
    /// Every [`NodeId`] created inside `f` is tied to the scope's invariant
    /// lifetime, proving `src < dst` and acyclicity at compile time.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f` (such as [`ErrorKind::Busy`] if
    /// [`MAX_NODES`] or [`MAX_EDGES`] is exceeded).
    pub fn build<F>(f: F) -> Result<Self, Error>
    where
        F: for<'g> FnOnce(&mut GraphBuilder<'g>) -> Result<(), Error>,
    {
        let (graph, ()) = Self::build_with(f)?;
        Ok(graph)
    }

    /// Builds a [`Shape`] and returns a user-supplied non-branded summary
    /// value `R` (such as raw node indices from [`NodeId::index`]).
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn build_with<R, F>(f: F) -> Result<(Self, R), Error>
    where
        F: for<'g> FnOnce(&mut GraphBuilder<'g>) -> Result<R, Error>,
    {
        let mut builder = GraphBuilder::new();
        let value = f(&mut builder)?;
        Ok((Self { nodes: builder.nodes, edges: builder.edges }, value))
    }

    /// Nodes in topological order (`0..self.len()`).
    #[must_use]
    pub fn nodes(&self) -> &[GraphNode] {
        self.nodes.as_slice()
    }

    /// Edges of the graph; every edge satisfies `src < dst`.
    #[must_use]
    pub fn edges(&self) -> &[GraphEdge] {
        self.edges.as_slice()
    }

    /// Number of nodes in the graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the graph contains zero nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Rewrites this graph in a single topological pass using `caps` and the
    /// `const` rewrite rule table.
    ///
    #[doc = include_str!("../tests/doctest/examples/portable/graph/plan.md")]
    #[must_use]
    pub fn plan(&self, caps: &PlanCaps) -> PlannedGraph {
        self.plan_for_engine(*caps, u64::MAX, u64::MAX, u64::MAX, KtlsMask::NONE)
    }

    /// Rewrites this graph for an engine submission whose active backends
    /// match `caps`, whose pipe / splice-capable endpoints are given by
    /// `pipe_nodes` and `splice_peers` bit masks, whose contiguous same-target
    /// read/write predecessor links are indicated by `vectored_cont`, and
    /// whose registered descriptors with active kTLS TX / RX directions are
    /// marked in `ktls`.
    #[must_use]
    pub(crate) fn plan_for_engine(
        &self,
        caps: PlanCaps,
        pipe_nodes: u64,
        splice_peers: u64,
        vectored_cont: u64,
        ktls: KtlsMask,
    ) -> PlannedGraph {
        let mask = SpliceMask { pipes: pipe_nodes, peers: splice_peers };
        let planned = plan_bounded::<MAX_NODES, MAX_EDGES>(
            &self.nodes,
            &self.edges,
            caps,
            mask,
            vectored_cont,
            ktls,
        );
        let mut nodes = heapless::Vec::new();
        nodes.extend_from_slice(planned.nodes.as_slice()).ok();
        let mut edges = heapless::Vec::new();
        edges.extend_from_slice(planned.edges.as_slice()).ok();
        let mut outcome_map = heapless::Vec::new();
        outcome_map.extend_from_slice(planned.outcome_map.as_slice()).ok();
        PlannedGraph { nodes, edges, outcome_map }
    }
}

/// One operation inside an [`OpGraph`]: either a caller-supplied
/// [`SyscallOp`] or a graph handoff stage added through [`OpBuilder`].
#[derive(Debug)]
pub enum GraphOp<'e, S: KernelSource> {
    /// A standalone operation submitted as it is, with any buffer owned by the
    /// operation itself.
    Syscall(SyscallOp<'e, 'static, S>),
    /// Takes the next item from a receive stream on this engine.
    StreamItem {
        /// Stream named by the branded ticket given to the builder.
        stream: crate::stream::StreamId,
    },
    /// Reads into the caller's buffer using the graph-owned descriptor.
    ReadOpened {
        /// Checked explicit byte offset.
        offset: FileOffset,
        /// Buffer returned on the read's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Receives into the caller's buffer on the graph-owned socket.
    RecvAccepted {
        /// Buffer returned on the receive's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Sends the caller's buffer on the graph-owned socket.
    SendAccepted {
        /// Buffer returned on the send's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Connects the graph-owned socket.
    ConnectCreated {
        /// Where to connect to.
        address: crate::net::SocketAddress<'static>,
    },
    /// Reads into the caller's buffer from the graph-owned pipe.
    ReadPiped {
        /// Buffer returned on the read's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Writes the caller's buffer to the graph-owned pipe.
    WritePiped {
        /// Buffer returned on the write's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Writes the caller's buffer using the graph-owned descriptor.
    WriteOpened {
        /// Checked explicit byte offset.
        offset: FileOffset,
        /// Buffer returned on the write's completion.
        buf: IoBuf<S, Unsubmitted>,
    },
    /// Reads up to `len` bytes from `file` at `offset` into a graph-owned
    /// intermediate buffer handed to downstream consumers.
    ReadSeekable {
        /// Seekable descriptor to read from.
        file: Registered<'e, Seekable>,
        /// File offset where reading begins.
        offset: u64,
        /// Requested byte count (`<= Config::handoff_buffer_size`).
        len: u32,
    },
    /// Receives or reads up to `len` bytes from `stream` into a graph-owned
    /// intermediate buffer handed to downstream consumers.
    RecvSequential {
        /// Sequential descriptor (socket, pipe or device) to read from.
        stream: Registered<'e, Sequential>,
        /// Requested byte count (`<= Config::handoff_buffer_size`).
        len: u32,
    },
    /// Writes the bytes produced by node `source` to `file` at `offset`.
    WriteSeekable {
        /// Seekable descriptor to write to.
        file: Registered<'e, Seekable>,
        /// File offset where writing begins.
        offset: u64,
        /// Index of the producer node providing the intermediate buffer.
        source: u16,
    },
    /// Sends or writes the bytes produced by node `source` to `stream`.
    SendSequential {
        /// Sequential descriptor (socket, pipe or device) to write to.
        stream: Registered<'e, Sequential>,
        /// Index of the producer node providing the intermediate buffer.
        source: u16,
    },
    /// Protects one TLS 1.3 record in software unless fused with a kTLS TX
    /// [`SendSequential`](Self::SendSequential).
    #[cfg(feature = "crypto")]
    TlsEncrypt {
        /// Plaintext source: either a caller-owned buffer or an intermediate
        /// handoff producer node index.
        input: TlsEncryptInput<S>,
        /// Directional TLS 1.3 software cipher used when kTLS TX is inactive.
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        /// Record content type (`ApplicationData`, `Alert`, `Handshake`, ...).
        content_type: crate::net::TlsContentType,
    },
    /// Authenticates and decrypts one TLS 1.3 record from an intermediate
    /// [`RecvSequential`](Self::RecvSequential) into `out`, unless fused with
    /// a kTLS RX receive.
    #[cfg(feature = "crypto")]
    TlsDecrypt {
        /// Index of the producer node receiving the TLS wire record.
        source: u16,
        /// Directional TLS 1.3 software cipher used when kTLS RX is inactive.
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        /// Caller-owned plaintext output buffer returned in `Done::TlsRecord`.
        out: IoBuf<S, Unsubmitted>,
    },
    /// Runs a CPU-bound compression, decompression, checksum, or crypto
    /// transform over an upstream intermediate buffer `source` (`BufferPort`).
    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    Transform {
        /// Index of the upstream `BufferPort` producer node.
        source: u16,
        /// Transform parameters / key material.
        op: HandoffTransform,
    },
}

/// CPU/SIMD or cryptographic operation performed by [`GraphOp::Transform`].
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[derive(Debug, Clone)]
// Keeping `HandoffTransform` uniformly non-`Copy` avoids feature-dependent `clone_on_copy` churn in callers.
#[cfg_attr(not(feature = "crypto"), allow(missing_copy_implementations))]
pub enum HandoffTransform {
    /// Compression into the node's own intermediate buffer.
    #[cfg(feature = "compression")]
    Compress(crate::compression::CompressionConfig),
    /// Decompression into the node's own intermediate buffer.
    #[cfg(feature = "compression")]
    Decompress(crate::compression::DecompressionConfig),
    /// Non-cryptographic checksum emitted in [`crate::op::Done::HandoffChecksum`].
    #[cfg(feature = "checksum")]
    Checksum(crate::checksum::ChecksumAlgorithm),
    /// Cryptographic digest emitted in [`crate::op::Done::HandoffDigest`].
    #[cfg(feature = "crypto")]
    Hash(crate::crypto::HashAlgorithm),
    /// Keyed MAC tag written into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    Mac(alloc::sync::Arc<crate::crypto::MacKey>),
    /// Asymmetric signature written into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    Sign(alloc::sync::Arc<crate::crypto::SigningKey>),
    /// Symmetric AEAD seal into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    AeadSeal {
        /// Bound AEAD key.
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        /// AEAD nonce.
        nonce: crate::crypto::AeadNonce,
        /// Additional authenticated data.
        aad: crate::crypto::AeadAad,
    },
    /// Symmetric AEAD open into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    AeadOpen {
        /// Bound AEAD key.
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        /// AEAD nonce.
        nonce: crate::crypto::AeadNonce,
        /// Additional authenticated data.
        aad: crate::crypto::AeadAad,
    },
    /// HPKE RFC 9180 Base-mode seal into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    AsymmetricSeal {
        /// Recipient public key.
        recipient: alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        /// Application info string.
        info: crate::crypto::HpkeInfo,
        /// Additional authenticated data.
        aad: crate::crypto::AeadAad,
    },
    /// HPKE RFC 9180 Base-mode open into the node's intermediate buffer.
    #[cfg(feature = "crypto")]
    AsymmetricOpen {
        /// Recipient private key.
        recipient: alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        /// Application info string.
        info: crate::crypto::HpkeInfo,
        /// Additional authenticated data.
        aad: crate::crypto::AeadAad,
    },
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
impl HandoffTransform {
    pub(crate) const fn kind(&self) -> SyscallOpKind {
        match self {
            #[cfg(feature = "compression")]
            Self::Compress(_) => SyscallOpKind::Compress,
            #[cfg(feature = "compression")]
            Self::Decompress(_) => SyscallOpKind::Decompress,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => SyscallOpKind::Checksum,
            #[cfg(feature = "crypto")]
            Self::Hash(_) => SyscallOpKind::Hash,
            #[cfg(feature = "crypto")]
            Self::Mac(_) => SyscallOpKind::Mac,
            #[cfg(feature = "crypto")]
            Self::Sign(_) => SyscallOpKind::Sign,
            #[cfg(feature = "crypto")]
            Self::AeadSeal { .. } => SyscallOpKind::AeadEncrypt,
            #[cfg(feature = "crypto")]
            Self::AeadOpen { .. } => SyscallOpKind::AeadDecrypt,
            #[cfg(feature = "crypto")]
            Self::AsymmetricSeal { .. } => SyscallOpKind::AsymmetricSeal,
            #[cfg(feature = "crypto")]
            Self::AsymmetricOpen { .. } => SyscallOpKind::AsymmetricOpen,
        }
    }

    pub(crate) const fn outputs_buffer(&self) -> bool {
        match self {
            #[cfg(feature = "compression")]
            Self::Compress(_) | Self::Decompress(_) => true,
            #[cfg(feature = "checksum")]
            Self::Checksum(_) => false,
            #[cfg(feature = "crypto")]
            Self::Hash(_) => false,
            #[cfg(feature = "crypto")]
            Self::Mac(_)
            | Self::Sign(_)
            | Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::AsymmetricSeal { .. }
            | Self::AsymmetricOpen { .. } => true,
        }
    }
}

/// Plaintext input to a graph TLS 1.3 encryption stage.
#[cfg(feature = "crypto")]
#[derive(Debug)]
pub enum TlsEncryptInput<S: KernelSource> {
    /// Caller-owned plaintext buffer returned in `Done::Buffer` after the
    /// encrypt stage (or its fused kTLS TX send) finishes.
    Buf(IoBuf<S, Unsubmitted>),
    /// Graph-owned intermediate buffer produced by an upstream node.
    Handoff(u16),
}

impl<'e, S: KernelSource> GraphOp<'e, S> {
    /// The kind stored in the operation's [`CompletionCookie`](crate::cookie::CompletionCookie).
    pub(crate) const fn cookie_kind(&self) -> SyscallOpKind {
        match self {
            Self::Syscall(op) => op.kind(),
            Self::ReadSeekable { .. } | Self::ReadOpened { .. } | Self::ReadPiped { .. } => {
                SyscallOpKind::Read
            }
            Self::ConnectCreated { .. } => SyscallOpKind::Connect,
            Self::RecvSequential { .. } | Self::StreamItem { .. } | Self::RecvAccepted { .. } => {
                SyscallOpKind::Recv
            }
            Self::WriteSeekable { .. } | Self::WriteOpened { .. } | Self::WritePiped { .. } => {
                SyscallOpKind::Write
            }
            Self::SendSequential { .. } | Self::SendAccepted { .. } => SyscallOpKind::Send,
            #[cfg(feature = "crypto")]
            Self::TlsEncrypt { .. } => SyscallOpKind::AeadEncrypt,
            #[cfg(feature = "crypto")]
            Self::TlsDecrypt { .. } => SyscallOpKind::AeadDecrypt,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform { op, .. } => op.kind(),
        }
    }

    /// The registered descriptors named by this node, for flight counting.
    pub(crate) const fn registrations(&self) -> [Option<ResourceId<'e>>; 2] {
        match self {
            Self::StreamItem { .. }
            | Self::ReadOpened { .. }
            | Self::WriteOpened { .. }
            | Self::RecvAccepted { .. }
            | Self::SendAccepted { .. }
            | Self::ConnectCreated { .. }
            | Self::ReadPiped { .. }
            | Self::WritePiped { .. } => [None, None],
            #[cfg(feature = "crypto")]
            Self::TlsEncrypt { .. } | Self::TlsDecrypt { .. } => [None, None],
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Self::Transform { .. } => [None, None],
            Self::Syscall(op) => op.registrations(),
            Self::ReadSeekable { file, .. } | Self::WriteSeekable { file, .. } => {
                [Some(file.id()), None]
            }
            Self::RecvSequential { stream, .. } | Self::SendSequential { stream, .. } => {
                [Some(stream.id()), None]
            }
        }
    }
}

/// An operation graph the engine runs ([`Engine::submit_graph`](crate::engine::Engine::submit_graph)): up to
/// [`MAX_NODES`] operations, each started once every operation it was
/// added after has succeeded.
///
/// Built via [`OpGraph::build`] or [`OpGraph::build_with`], whose
/// [`OpBuilder`] accepts standalone [`SyscallOp`]s ([`OpBuilder::add`]) as well
/// as graph-owned intermediate-buffer handoff stages (`read_seekable`,
/// `recv_sequential`, `write_seekable`, `send_sequential`) and one node that
/// produces a descriptor for others (`open_seekable`, `accept_sequential`,
/// `create_socket`, `create_pipe`). The operations stay
/// the caller's until the graph is submitted: dropping an unsubmitted graph
/// drops them, buffers included, as dropping an unsubmitted operation does.
///
#[doc = include_str!("../tests/doctest/examples/portable/graph/op_graph.md")]
#[derive(Debug)]
pub struct OpGraph<'e, S: KernelSource> {
    shape: Shape,
    /// One per node of `shape`, in the same order: at most [`MAX_NODES`].
    ops: Vec<GraphOp<'e, S>>,
}

/// Branded builder passed to the closure of [`OpGraph::build`] and
/// [`OpGraph::build_with`].
///
/// The operations are on the heap, so adding a node can also fail with
/// [`ErrorKind::OutOfMemory`]. The graph is then unchanged.
#[derive(Debug)]
pub struct OpBuilder<'g, 'e, S: KernelSource> {
    shape: GraphBuilder<'g>,
    ops: Vec<GraphOp<'e, S>>,
}

impl<'g, 'e, S: KernelSource> OpBuilder<'g, 'e, S> {
    /// Number of nodes added so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether no node has been added yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Makes room for one more operation, so that the next push neither fails
    /// nor allocates.
    fn room(&mut self) -> Result<(), Error> {
        (self.ops.len() < MAX_NODES).ok_or(Error::new(ErrorKind::Busy))?;
        self.ops.try_reserve(1)?;
        Ok(())
    }

    fn push_handoff<P: PortKind>(
        &mut self,
        node_op: NodeOp,
        op: GraphOp<'e, S>,
        fixed_edges: &[(u16, Port, EdgeKind)],
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, P>, Error> {
        let dst = self.shape.check(fixed_edges, after)?;
        self.room()?;
        self.ops.push(op);
        Ok(self.shape.commit(dst, node_op, P::PORT, fixed_edges, after))
    }

    /// Adds `op` as a node that starts once every node in `after` has
    /// completed. Its target is a `'static` borrow or a registered file:
    /// the operation may start long after this call, once its
    /// predecessors are done.
    ///
    /// # Errors
    ///
    /// Hands `op` back, and changes nothing, with [`ErrorKind::Busy`] if
    /// the graph already holds [`MAX_NODES`] nodes or the edges would
    /// exceed [`MAX_EDGES`], and with [`ErrorKind::InvalidInput`] for a
    /// [`LinkTimeout`](SyscallOp::LinkTimeout), which bounds the one
    /// operation before it in a chain and has none in a graph.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn add(
        &mut self,
        op: SyscallOp<'e, 'static, S>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Rejected<'e, 'static, S>> {
        self.add_syscall(op, after)
    }

    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    fn add_syscall<P: PortKind>(
        &mut self,
        op: SyscallOp<'e, 'static, S>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, P>, Rejected<'e, 'static, S>> {
        let kind = op.kind();
        if kind == SyscallOpKind::LinkTimeout {
            return Err(Rejected { error: Error::new(ErrorKind::InvalidInput), op });
        }
        if let Err(error) = self.room() {
            return Err(Rejected { error, op });
        }
        let dst = match self.shape.check(&[], after) {
            Ok(dst) => dst,
            Err(error) => return Err(Rejected { error, op }),
        };
        self.ops.push(GraphOp::Syscall(op));
        Ok(self.shape.commit(dst, NodeOp::Syscall(kind), P::PORT, &[], after))
    }

    /// Opens an existing path read-only with the normal page cache.
    ///
    /// A paired [`Self::read_opened`] consumes the open's descriptor output.
    /// The open completion returns the path with an empty descriptor field.
    /// The graph owns and closes the descriptor. The positional read reports
    /// a kernel error if the opened object cannot be read at an offset.
    ///
    /// # Errors
    ///
    /// As for [`Self::add`]. Graph admission requires one descriptor-producing
    /// node and at least one node that uses its descriptor.
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn open_seekable(
        &mut self,
        dir: Option<DirectoryDescriptor<'e, 'static>>,
        path: KernelPath,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SeekablePort>, Rejected<'e, 'static, S>> {
        self.add_syscall(
            SyscallOp::OpenAt {
                dir,
                path,
                access: FileAccess::Read,
                disposition: Disposition::OpenExisting,
                setup: OpenSetup::cached(),
            },
            after,
        )
    }

    /// Opens `path` with `access` and `disposition` and the normal page
    /// cache, as [`Self::open_seekable`] does for an existing file read-only.
    ///
    /// A paired [`Self::read_opened`] or [`Self::write_opened`] consumes the
    /// descriptor; the graph owns and closes it.
    ///
    /// # Errors
    ///
    /// As for [`Self::open_seekable`].
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn open_seekable_for(
        &mut self,
        dir: Option<DirectoryDescriptor<'e, 'static>>,
        path: KernelPath,
        access: FileAccess,
        disposition: Disposition,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SeekablePort>, Rejected<'e, 'static, S>> {
        self.add_syscall(
            SyscallOp::OpenAt { dir, path, access, disposition, setup: OpenSetup::cached() },
            after,
        )
    }

    /// Accepts one connection on `listener`. A paired
    /// [`Self::recv_accepted`] or [`Self::send_accepted`] uses the
    /// accepted socket; the graph owns it, and closes it once every such node
    /// has ended. The accept completion
    /// returns an empty descriptor field. Windows refuses the graph with
    /// [`ErrorKind::Unsupported`]: the accepted socket is not registered with
    /// the completion port.
    ///
    /// # Errors
    ///
    /// As for [`Self::add`].
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn accept_sequential(
        &mut self,
        listener: crate::op::TargetDescriptor<'e, 'static>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SequentialPort>, Rejected<'e, 'static, S>> {
        self.add_syscall(SyscallOp::Accept { target: listener, setup: None }, after)
    }

    /// Receives into `buf` after the graph's accept or connect succeeds.
    /// Nodes on one socket run at the same time unless `after` orders them.
    ///
    /// The completion returns the buffer even if the accept or connect failed or the
    /// receive was cancelled before it started.
    ///
    /// # Errors
    ///
    /// Hands back the buffer if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn recv_accepted(
        &mut self,
        socket: NodeId<'g, SequentialPort>,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let make = |buf| GraphOp::RecvAccepted { buf };
        self.buffer_consumer(socket, buf, make, SyscallOpKind::Recv, after)
    }

    /// Sends `buf` after the graph's accept or connect succeeds. Nodes on one
    /// socket run at the same time unless `after` orders them.
    ///
    /// The completion returns the buffer even if the accept or connect failed or the
    /// send was cancelled before it started.
    ///
    /// # Errors
    ///
    /// Hands back the buffer if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn send_accepted(
        &mut self,
        socket: NodeId<'g, SequentialPort>,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let make = |buf| GraphOp::SendAccepted { buf };
        self.buffer_consumer(socket, buf, make, SyscallOpKind::Send, after)
    }

    /// Creates a socket with the domain's default protocol. The graph owns it;
    /// [`Self::connect_created`] connects it. The completion returns an empty
    /// descriptor field. Windows refuses the graph with
    /// [`ErrorKind::Unsupported`], as for [`Self::accept_sequential`].
    ///
    /// Sending before connecting does not compile:
    #[doc = include_str!("../tests/doctest/compile-fail/portable/graph/unconnected.md")]
    ///
    /// # Errors
    ///
    /// As for [`Self::add`].
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn create_socket(
        &mut self,
        domain: SocketDomain,
        kind: SocketType,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SocketPort>, Rejected<'e, 'static, S>> {
        self.add_syscall(SyscallOp::Socket { domain, kind, setup: None }, after)
    }

    /// Connects the graph's new socket to `address`, then hands it on:
    /// [`Self::send_accepted`] and [`Self::recv_accepted`] take the connected
    /// socket. The graph closes it once every node that uses it has ended.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn connect_created(
        &mut self,
        socket: NodeId<'g, SocketPort>,
        address: crate::net::SocketAddress<'static>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, SequentialPort>, Error> {
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::Connect),
            GraphOp::ConnectCreated { address },
            &[(socket.index, Port::Socket, EdgeKind::DescriptorHandoff)],
            after,
        )
    }

    /// Creates a pipe that no child process inherits. The graph owns both ends
    /// and closes each once every node that uses it has ended, so a reader sees
    /// the end of the data after the last [`Self::write_piped`]. The completion
    /// returns no descriptors.
    ///
    /// Submission refuses the graph with [`ErrorKind::InvalidInput`] unless some
    /// node uses each end, and with [`ErrorKind::Unsupported`] on Windows or
    /// where only the blocking pool runs and may not wait
    /// ([`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT)).
    ///
    /// # Errors
    ///
    /// As for [`Self::add`].
    #[allow(
        clippy::result_large_err,
        reason = "return the operation intact without allocating on rejection; crosses 128 bytes on Windows and with crypto"
    )]
    pub fn create_pipe(
        &mut self,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, PipePort>, Rejected<'e, 'static, S>> {
        self.add_syscall(SyscallOp::Pipe { setup: crate::process::PipeSetup::default() }, after)
    }

    /// Reads from the graph's pipe into `buf`. A write that fills the pipe waits
    /// for a reader, so do not order such a write before every read.
    ///
    /// The completion returns the buffer even if the pipe was not created or the
    /// read was cancelled before it started.
    ///
    /// # Errors
    ///
    /// As for [`Self::recv_accepted`].
    pub fn read_piped(
        &mut self,
        pipe: NodeId<'g, PipePort>,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let make = |buf| GraphOp::ReadPiped { buf };
        self.buffer_consumer(pipe, buf, make, SyscallOpKind::Read, after)
    }

    /// Writes `buf` to the graph's pipe.
    ///
    /// The completion returns the buffer even if the pipe was not created or the
    /// write was cancelled before it started.
    ///
    /// # Errors
    ///
    /// As for [`Self::recv_accepted`].
    pub fn write_piped(
        &mut self,
        pipe: NodeId<'g, PipePort>,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let make = |buf| GraphOp::WritePiped { buf };
        self.buffer_consumer(pipe, buf, make, SyscallOpKind::Write, after)
    }

    fn buffer_consumer<P: PortKind>(
        &mut self,
        source: NodeId<'g, P>,
        buf: IoBuf<S, Unsubmitted>,
        make: fn(IoBuf<S, Unsubmitted>) -> GraphOp<'e, S>,
        kind: SyscallOpKind,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let edges = [(source.index, P::PORT, EdgeKind::DescriptorHandoff)];
        let dst = match self.shape.check(&edges, after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, buf)),
        };
        if let Err(error) = self.room() {
            return Err((error, buf));
        }
        self.ops.push(make(buf));
        Ok(self.shape.commit(dst, NodeOp::Syscall(kind), Port::NoData, &edges, after))
    }

    /// Writes `buf` at `offset` after the graph's open succeeds.
    ///
    /// The completion returns the buffer even if the open failed or the
    /// write was cancelled before it started.
    ///
    /// # Errors
    ///
    /// Hands back the buffer if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn write_opened(
        &mut self,
        file: NodeId<'g, SeekablePort>,
        offset: FileOffset,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let edges = [(file.index, Port::Seekable, EdgeKind::DescriptorHandoff)];
        let dst = match self.shape.check(&edges, after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, buf)),
        };
        if let Err(error) = self.room() {
            return Err((error, buf));
        }
        self.ops.push(GraphOp::WriteOpened { offset, buf });
        Ok(self.shape.commit(
            dst,
            NodeOp::Syscall(SyscallOpKind::Write),
            Port::NoData,
            &edges,
            after,
        ))
    }

    /// Reads at `offset` after the graph's [`Self::open_seekable`] succeeds.
    ///
    /// The completion returns the buffer even if the open failed or the
    /// read was cancelled before it started.
    ///
    /// # Errors
    ///
    /// Hands back the buffer if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    pub fn read_opened(
        &mut self,
        file: NodeId<'g, SeekablePort>,
        offset: FileOffset,
        buf: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let edges = [(file.index, Port::Seekable, EdgeKind::DescriptorHandoff)];
        let dst = match self.shape.check(&edges, after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, buf)),
        };
        if let Err(error) = self.room() {
            return Err((error, buf));
        }
        self.ops.push(GraphOp::ReadOpened { offset, buf });
        Ok(self.shape.commit(
            dst,
            NodeOp::Syscall(SyscallOpKind::Read),
            Port::NoData,
            &edges,
            after,
        ))
    }

    /// Reads up to `len` bytes from registered `file` at `offset` into an
    /// engine-owned intermediate buffer (`BufferPort`) handed to downstream
    /// consumers.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `offset` exceeds `i64::MAX`, or
    /// [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn read_seekable(
        &mut self,
        file: Registered<'e, Seekable>,
        offset: u64,
        len: u32,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        i64::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        self.push_handoff(
            NodeOp::ReadSeekable { ownership: Ownership::Intermediate },
            GraphOp::ReadSeekable { file, offset, len },
            &[],
            after,
        )
    }

    /// Claims one item when this node starts. The graph holds its bytes until
    /// every consumer finishes. A stream may have one waiting node at a time.
    /// The node consumes this event on behalf of the caller, including a
    /// terminal event if it arrives first. EOF completes the node with zero
    /// bytes and skips dependents. An empty datagram runs its consumers.
    /// Canceling a waiting node leaves the stream available to another node
    /// or to the stream event API. A second concurrent waiter fails with
    /// `Busy` when it starts.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an accept stream or `Busy` for a full graph.
    pub fn recv_stream_item(
        &mut self,
        stream: &crate::stream::StreamTicket<'e, crate::stream::StreamRunning>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        matches!(stream.kind(), crate::stream::StreamKind::Recv | crate::stream::StreamKind::Read)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        self.push_handoff(
            NodeOp::BufferSource { ownership: Ownership::Intermediate },
            GraphOp::StreamItem { stream: stream.id() },
            &[],
            after,
        )
    }

    /// Receives or reads up to `len` bytes from registered `stream` into an
    /// engine-owned intermediate buffer (`BufferPort`) handed to downstream
    /// consumers.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn recv_sequential(
        &mut self,
        stream: Registered<'e, Sequential>,
        len: u32,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::RecvSequential { ownership: Ownership::Intermediate },
            GraphOp::RecvSequential { stream, len },
            &[],
            after,
        )
    }

    /// Like [`recv_sequential`](Self::recv_sequential), additionally ordered
    /// strictly after `stream_prev` via [`EdgeKind::StreamOrder`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn recv_sequential_after_stream(
        &mut self,
        stream: Registered<'e, Sequential>,
        len: u32,
        stream_prev: NodeId<'g, NoData>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::RecvSequential { ownership: Ownership::Intermediate },
            GraphOp::RecvSequential { stream, len },
            &[(stream_prev.index, Port::NoData, EdgeKind::StreamOrder)],
            after,
        )
    }

    /// Writes the bytes produced by `data` into registered `file` at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `offset` exceeds `i64::MAX`, or
    /// [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn write_seekable(
        &mut self,
        file: Registered<'e, Seekable>,
        offset: u64,
        data: NodeId<'g, BufferPort>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        i64::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        self.push_handoff(
            NodeOp::WriteSeekable { ownership: Ownership::Intermediate },
            GraphOp::WriteSeekable { file, offset, source: data.index },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Sends or writes the bytes produced by `data` to registered `stream`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn send_sequential(
        &mut self,
        stream: Registered<'e, Sequential>,
        data: NodeId<'g, BufferPort>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_handoff(
            NodeOp::SendSequential { ownership: Ownership::Intermediate },
            GraphOp::SendSequential { stream, source: data.index },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Like [`send_sequential`](Self::send_sequential), additionally ordered
    /// strictly after `stream_prev` via [`EdgeKind::StreamOrder`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn send_sequential_after_stream(
        &mut self,
        stream: Registered<'e, Sequential>,
        data: NodeId<'g, BufferPort>,
        stream_prev: NodeId<'g, NoData>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_handoff(
            NodeOp::SendSequential { ownership: Ownership::Intermediate },
            GraphOp::SendSequential { stream, source: data.index },
            &[
                (data.index, Port::Buffer, EdgeKind::DataHandoff),
                (stream_prev.index, Port::NoData, EdgeKind::StreamOrder),
            ],
            after,
        )
    }

    /// Protects one TLS 1.3 record from caller-owned `buf` into an intermediate
    /// buffer (`BufferPort`), or fuses into a kTLS TX send when the downstream
    /// [`send_sequential`](Self::send_sequential) targets a socket with TX kTLS
    /// enabled.
    ///
    /// The buffer is returned in [`Done::Buffer`](crate::op::Done::Buffer)
    /// once this node (or its fused kTLS TX send) completes.
    ///
    /// # Errors
    ///
    /// Hands back `buf` if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    #[cfg(feature = "crypto")]
    pub fn tls_encrypt_buf(
        &mut self,
        buf: IoBuf<S, Unsubmitted>,
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        content_type: crate::net::TlsContentType,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, (Error, IoBuf<S, Unsubmitted>)> {
        let dst = match self.shape.check(&[], after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, buf)),
        };
        if let Err(error) = self.room() {
            return Err((error, buf));
        }
        self.ops.push(GraphOp::TlsEncrypt {
            input: TlsEncryptInput::Buf(buf),
            cipher,
            content_type,
        });
        Ok(self.shape.commit(
            dst,
            NodeOp::AeadEncrypt { ownership: Ownership::Intermediate },
            Port::Buffer,
            &[],
            after,
        ))
    }

    /// Protects one TLS 1.3 record from an upstream intermediate buffer `data`
    /// (`BufferPort`), or fuses into a kTLS TX send when the downstream
    /// [`send_sequential`](Self::send_sequential) targets a socket with TX kTLS
    /// enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    #[cfg(feature = "crypto")]
    pub fn tls_encrypt_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        content_type: crate::net::TlsContentType,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::AeadEncrypt { ownership: Ownership::Intermediate },
            GraphOp::TlsEncrypt {
                input: TlsEncryptInput::Handoff(data.index),
                cipher,
                content_type,
            },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Authenticates and decrypts one TLS 1.3 record received by `wire` into
    /// caller-owned `out`, or fuses into a kTLS RX receive when `wire` is a
    /// [`recv_sequential`](Self::recv_sequential) on a socket with RX kTLS
    /// enabled.
    ///
    /// Completes with [`Done::TlsRecord`](crate::op::Done::TlsRecord). On
    /// authentication failure `out` never exposes unauthenticated plaintext
    /// and downstream dependents are cancelled.
    ///
    /// # Errors
    ///
    /// Hands back `out` if adding the node or its edges would exceed
    /// [`MAX_NODES`] or [`MAX_EDGES`].
    #[cfg(feature = "crypto")]
    pub fn tls_decrypt(
        &mut self,
        wire: NodeId<'g, BufferPort>,
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        out: IoBuf<S, Unsubmitted>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, (Error, IoBuf<S, Unsubmitted>)> {
        let edges = [(wire.index, Port::Buffer, EdgeKind::DataHandoff)];
        let dst = match self.shape.check(&edges, after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, out)),
        };
        if let Err(error) = self.room() {
            return Err((error, out));
        }
        self.ops.push(GraphOp::TlsDecrypt { source: wire.index, cipher, out });
        Ok(self.shape.commit(
            dst,
            NodeOp::AeadDecrypt { ownership: Ownership::Observed },
            Port::Buffer,
            &edges,
            after,
        ))
    }

    /// Compresses bytes from an upstream intermediate buffer `data`
    /// (`BufferPort`) into an intermediate buffer for downstream stages
    /// (`compression` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `config` has an invalid level or
    /// [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "compression")]
    pub fn compress(
        &mut self,
        data: NodeId<'g, BufferPort>,
        config: crate::compression::CompressionConfig,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        config.validate()?;
        self.push_handoff(
            NodeOp::CpuTransform {
                kind: TransformKind::Compress,
                ownership: Ownership::Intermediate,
            },
            GraphOp::Transform { source: data.index, op: HandoffTransform::Compress(config) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Decompresses bytes from an upstream intermediate buffer `data`
    /// (`BufferPort`) with bomb limits into an intermediate buffer for
    /// downstream stages (`compression` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `config` fails validation or
    /// [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "compression")]
    pub fn decompress(
        &mut self,
        data: NodeId<'g, BufferPort>,
        config: crate::compression::DecompressionConfig,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        config.validate()?;
        self.push_handoff(
            NodeOp::CpuTransform {
                kind: TransformKind::Decompress,
                ownership: Ownership::Intermediate,
            },
            GraphOp::Transform { source: data.index, op: HandoffTransform::Decompress(config) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Computes a non-cryptographic checksum over an upstream intermediate
    /// buffer `data`, emitting [`Done::HandoffChecksum`](crate::op::Done::HandoffChecksum)
    /// (`checksum` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "checksum")]
    pub fn checksum(
        &mut self,
        data: NodeId<'g, BufferPort>,
        algorithm: crate::checksum::ChecksumAlgorithm,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_handoff(
            NodeOp::CpuTransform { kind: TransformKind::Checksum, ownership: Ownership::Observed },
            GraphOp::Transform { source: data.index, op: HandoffTransform::Checksum(algorithm) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Computes a cryptographic hash digest over an upstream intermediate buffer
    /// `data`, emitting [`Done::HandoffDigest`](crate::op::Done::HandoffDigest)
    /// (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if XOF output length exceeds `64`
    /// or `0`, or [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn hash(
        &mut self,
        data: NodeId<'g, BufferPort>,
        algorithm: crate::crypto::HashAlgorithm,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        algorithm.validate_digest()?;
        self.push_handoff(
            NodeOp::CpuTransform { kind: TransformKind::Hash, ownership: Ownership::Observed },
            GraphOp::Transform { source: data.index, op: HandoffTransform::Hash(algorithm) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Computes a cryptographic MAC tag over `data` into a downstream
    /// intermediate buffer (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn mac_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        key: alloc::sync::Arc<crate::crypto::MacKey>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::Mac),
            GraphOp::Transform { source: data.index, op: HandoffTransform::Mac(key) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Signs `data` with `key` into a downstream intermediate buffer
    /// (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn sign_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        key: alloc::sync::Arc<crate::crypto::SigningKey>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::Sign),
            GraphOp::Transform { source: data.index, op: HandoffTransform::Sign(key) },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Encrypts `data` with `key`, `nonce`, and `aad` into a downstream
    /// intermediate buffer (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `nonce.len() != key.algorithm().nonce_len()`
    /// or [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn aead_seal_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: crate::crypto::AeadAad,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::AeadEncrypt),
            GraphOp::Transform {
                source: data.index,
                op: HandoffTransform::AeadSeal { key, nonce, aad },
            },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Decrypts and authenticates `data` with `key`, `nonce`, and `aad` into a
    /// downstream intermediate buffer (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `nonce.len() != key.algorithm().nonce_len()`
    /// or [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn aead_open_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: crate::crypto::AeadAad,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::AeadDecrypt),
            GraphOp::Transform {
                source: data.index,
                op: HandoffTransform::AeadOpen { key, nonce, aad },
            },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Seals `data` under `recipient` via HPKE Base mode into a downstream
    /// intermediate buffer (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn asymmetric_seal_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        recipient: alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        info: crate::crypto::HpkeInfo,
        aad: crate::crypto::AeadAad,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::AsymmetricSeal),
            GraphOp::Transform {
                source: data.index,
                op: HandoffTransform::AsymmetricSeal { recipient, info, aad },
            },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }

    /// Opens HPKE-sealed `data` using `recipient` into a downstream
    /// intermediate buffer (`BufferPort`) (`crypto` feature).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if the graph is full.
    #[cfg(feature = "crypto")]
    pub fn asymmetric_open_handoff(
        &mut self,
        data: NodeId<'g, BufferPort>,
        recipient: alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        info: crate::crypto::HpkeInfo,
        aad: crate::crypto::AeadAad,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, BufferPort>, Error> {
        self.push_handoff(
            NodeOp::Syscall(SyscallOpKind::AsymmetricOpen),
            GraphOp::Transform {
                source: data.index,
                op: HandoffTransform::AsymmetricOpen { recipient, info, aad },
            },
            &[(data.index, Port::Buffer, EdgeKind::DataHandoff)],
            after,
        )
    }
}

impl<'e, S: KernelSource> OpGraph<'e, S> {
    /// Builds an [`OpGraph`] inside an invariant-branded scope, as
    /// [`Shape::build`] does.
    ///
    /// # Errors
    ///
    /// Propagates any error `f` returns; the operations it had added are
    /// dropped. A [`Rejected`] from [`OpBuilder::add`] carries the
    /// operation it refused.
    pub fn build<E, F>(f: F) -> Result<Self, E>
    where
        F: for<'g> FnOnce(&mut OpBuilder<'g, 'e, S>) -> Result<(), E>,
    {
        let (graph, ()) = Self::build_with(f)?;
        Ok(graph)
    }

    /// Builds an [`OpGraph`] and returns a value `R` computed inside the
    /// scope, which cannot be a branded [`NodeId`].
    ///
    /// # Errors
    ///
    /// As for [`build`](Self::build).
    pub fn build_with<R, E, F>(f: F) -> Result<(Self, R), E>
    where
        F: for<'g> FnOnce(&mut OpBuilder<'g, 'e, S>) -> Result<R, E>,
    {
        let mut builder = OpBuilder { shape: GraphBuilder::new(), ops: Vec::new() };
        let value = f(&mut builder)?;
        let OpBuilder { shape, ops } = builder;
        debug_assert_eq!(shape.nodes.len(), ops.len(), "one operation per node");
        Ok((Self { shape: Shape { nodes: shape.nodes, edges: shape.edges }, ops }, value))
    }

    /// The graph's nodes and edges, carrying [`NodeOp::ReadSeekable`],
    /// [`NodeOp::RecvSequential`], [`NodeOp::WriteSeekable`],
    /// [`NodeOp::SendSequential`] for buffer handoffs and [`NodeOp::Syscall`]
    /// for standalone operations.
    #[must_use]
    pub const fn shape(&self) -> &Shape {
        &self.shape
    }

    /// The operations, in node order.
    #[must_use]
    pub const fn ops(&self) -> &[GraphOp<'e, S>] {
        self.ops.as_slice()
    }

    /// Number of nodes in the graph.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the graph has no node.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The operations, in node order, taking the graph apart.
    #[must_use]
    pub fn into_ops(self) -> Vec<GraphOp<'e, S>> {
        self.ops
    }

    /// Takes the operations out and keeps their memory.
    pub(crate) fn drain_ops(&mut self) -> impl Iterator<Item = GraphOp<'e, S>> {
        self.ops.drain(..)
    }
}

/// Most items a [`RepeatGraph`] runs at once: each in-flight item is a
/// bit of the repeater's lane masks.
pub const MAX_REPEAT_IN_FLIGHT: usize = 64;

/// A template run once for each item of a receive stream, at most
/// [`in_flight`](Self::in_flight) items at a time.
///
/// [`RepeatGraph::build`] records one item's graph: the stream item, and
/// the [`RepeatBuilder::send_sequential`] sinks that send it on to
/// registered [`Sequential`] descriptors, ordered by `after` edges. The
/// builder offers no other node, so no caller buffer and no write at a
/// fixed offset (which every item would overwrite) can enter the
/// template. A template without sinks consumes each item and drops it.
///
/// [`Engine::submit_repeat`](crate::engine::Engine::submit_repeat) runs it;
/// each item's instance ends in a [`RepeatEvent::Item`], the run in one
/// [`RepeatEvent::Ended`].
#[derive(Debug)]
pub struct RepeatGraph<'e, S: KernelSource> {
    /// One item's nodes and edges; node 0 is the stream item, every other
    /// node a send of it.
    shape: Shape,
    /// The descriptor node `n` sends to, at `n - 1`. A template is kept
    /// this compact (no full [`GraphOp`] per node), since the engine holds
    /// one per running repeater; [`instance`](Self::instance) rebuilds it.
    sinks: heapless::Vec<Registered<'e, Sequential>, MAX_NODES>,
    stream: crate::stream::StreamId,
    in_flight: NonZero<usize>,
    /// For each node of `template`, the index in `targets` of the
    /// descriptor its sink sends to; `None` for the stream item.
    sink_targets: [Option<u8>; MAX_NODES],
    /// The distinct descriptors the sinks send to, in first-use order.
    targets: heapless::Vec<ResourceId<'e>, MAX_NODES>,
    source: PhantomData<fn() -> S>,
}

/// Branded builder passed to the closure of [`RepeatGraph::build`].
///
/// It offers only [`send_sequential`](Self::send_sequential); an
/// operation of the caller's own cannot enter a template:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/graph/repeat_builder.md")]
///
/// nor can a write at a fixed offset:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/graph/repeat_builder_2.md")]
///
/// A send of the item to a registered sequential descriptor is what it
/// takes:
///
#[doc = include_str!("../tests/doctest/examples/portable/graph/repeat_builder.md")]
#[derive(Debug)]
pub struct RepeatBuilder<'g, 'e, S: KernelSource> {
    inner: OpBuilder<'g, 'e, S>,
    sink_targets: [Option<u8>; MAX_NODES],
    targets: heapless::Vec<ResourceId<'e>, MAX_NODES>,
}

impl<'g, 'e, S: KernelSource> RepeatBuilder<'g, 'e, S> {
    /// Sends the item's bytes to registered `stream` once every node in
    /// `after` has succeeded. Item k's sends to a descriptor start only
    /// after item k − 1's sends to it ended.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Busy`] if adding the node or its edges would
    /// exceed [`MAX_NODES`] or [`MAX_EDGES`]. Nothing changes on error.
    pub fn send_sequential(
        &mut self,
        stream: Registered<'e, Sequential>,
        item: NodeId<'g, BufferPort>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        let id = stream.id();
        let known = self.targets.iter().position(|&target| target == id);
        let target = known.unwrap_or(self.targets.len());
        // Fewer targets than nodes, so this holds while the node fits.
        let index = u8::try_from(target).map_err(|_| Error::new(ErrorKind::Busy))?;
        if known.is_none() && self.targets.is_full() {
            return Err(Error::new(ErrorKind::Busy));
        }
        let node = self.inner.send_sequential(stream, item, after)?;
        if known.is_none() {
            // Checked not full above.
            self.targets.push(id).ok();
        }
        if let Some(slot) = self.sink_targets.get_mut(usize::from(node.index)) {
            *slot = Some(index);
        }
        Ok(node)
    }
}

impl<'e, S: KernelSource> RepeatGraph<'e, S> {
    /// Records the template run for each item of `stream`, at most
    /// `in_flight` items at a time. `f` gets the item, a [`BufferPort`]
    /// node, and a builder for its sinks.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an accept stream or `in_flight`
    /// above [`MAX_REPEAT_IN_FLIGHT`]; otherwise whatever `f` returns. The
    /// nodes it had added are dropped.
    pub fn build<E, F>(
        stream: &crate::stream::StreamTicket<'e, crate::stream::StreamRunning>,
        in_flight: NonZero<usize>,
        f: F,
    ) -> Result<Self, E>
    where
        E: From<Error>,
        F: for<'g> FnOnce(NodeId<'g, BufferPort>, &mut RepeatBuilder<'g, 'e, S>) -> Result<(), E>,
    {
        (in_flight.get() <= MAX_REPEAT_IN_FLIGHT).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut inner = OpBuilder { shape: GraphBuilder::new(), ops: Vec::new() };
        let item = inner.recv_stream_item(stream, &[])?;
        let mut builder =
            RepeatBuilder { inner, sink_targets: [None; MAX_NODES], targets: heapless::Vec::new() };
        f(item, &mut builder)?;
        let RepeatBuilder { inner: OpBuilder { shape, ops }, sink_targets, targets } = builder;
        let mut sinks = heapless::Vec::new();
        for op in &ops {
            if let GraphOp::SendSequential { stream: sink, .. } = *op {
                // One sink per node after the item, so it fits.
                sinks.push(sink).ok();
            }
        }
        Ok(Self {
            shape: Shape { nodes: shape.nodes, edges: shape.edges },
            sinks,
            stream: stream.id(),
            in_flight,
            sink_targets,
            targets,
            source: PhantomData,
        })
    }

    /// One item's nodes and edges; node 0 is the stream item.
    #[must_use]
    pub const fn shape(&self) -> &Shape {
        &self.shape
    }

    /// Nodes in one item's graph: the stream item and its sinks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sinks.len().saturating_add(1)
    }

    /// Always `false`: a template holds at least the stream item.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// One item's graph, as the engine checks and runs it, in the memory of
    /// `ops`. Allocates nothing if that has room for [`len`](Self::len)
    /// operations.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`].
    pub(crate) fn instance(&self, mut ops: Vec<GraphOp<'e, S>>) -> Result<OpGraph<'e, S>, Error> {
        ops.clear();
        ops.try_reserve_exact(self.len())?;
        ops.push(GraphOp::StreamItem { stream: self.stream });
        let sinks = self.sinks.iter();
        ops.extend(sinks.map(|&stream| GraphOp::SendSequential { stream, source: 0 }));
        Ok(OpGraph { shape: self.shape.clone(), ops })
    }

    /// The stream whose items the template runs on.
    #[must_use]
    pub const fn stream(&self) -> crate::stream::StreamId {
        self.stream
    }

    /// Most items in flight at once.
    #[must_use]
    pub const fn in_flight(&self) -> NonZero<usize> {
        self.in_flight
    }

    /// The bit set of the targets the template's sinks send to, as the
    /// repeater's order gate counts them (`graph::repeat`).
    pub(crate) fn target_mask(&self) -> u64 {
        (0..self.targets.len()).fold(0, |mask, target| mask | steps::bit(target))
    }

    /// The index of the target node `node`'s sink sends to.
    pub(crate) fn sink_target(&self, node: usize) -> Option<usize> {
        self.sink_targets.get(node).copied().flatten().map(usize::from)
    }

    /// The nodes whose sinks send to target `target`, one bit each.
    pub(crate) fn sinks_to(&self, target: usize) -> u64 {
        (0..self.len()).fold(0, |mask, node| {
            if self.sink_target(node) == Some(target) { mask | steps::bit(node) } else { mask }
        })
    }

    /// How many distinct targets the sinks send to.
    pub(crate) fn target_count(&self) -> usize {
        self.targets.len()
    }
}

pub use repeat::End as RepeatEnd;

/// Names a running repeated stream subgraph; equal to the
/// [`RepeatEvent::repeat`] of every event it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepeatId {
    index: u32,
    generation: u16,
}

impl RepeatId {
    pub(crate) const fn new(index: u32, generation: u16) -> Self {
        Self { index, generation }
    }

    pub(crate) const fn index(self) -> u32 {
        self.index
    }

    pub(crate) const fn generation(self) -> u16 {
        self.generation
    }
}

/// The authority to cancel one running [`RepeatGraph`], from
/// [`Engine::submit_repeat`](crate::engine::Engine::submit_repeat).
///
/// Not `Clone`: it authorises exactly one
/// [`cancel_repeat`](crate::engine::Engine::cancel_repeat).
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/graph/repeat_ticket.md")]
///
/// It is branded with its engine, so another engine cannot cancel it:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/graph/repeat_ticket_2.md")]
#[derive(Debug)]
#[must_use = "the ticket is the only way to cancel the repeater"]
pub struct RepeatTicket<'e> {
    id: RepeatId,
    /// Makes `'e` invariant, so no other engine's lifetime may stand in
    /// for it.
    brand: PhantomData<fn(&'e ()) -> &'e ()>,
}

impl RepeatTicket<'_> {
    pub(crate) const fn new(id: RepeatId) -> Self {
        Self { id, brand: PhantomData }
    }

    /// The id its events carry.
    #[must_use]
    pub const fn id(&self) -> RepeatId {
        self.id
    }

    pub(crate) const fn into_id(self) -> RepeatId {
        self.id
    }
}

/// What a running [`RepeatGraph`] reports, from
/// [`Engine::next_repeat_event`](crate::engine::Engine::next_repeat_event).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RepeatEvent {
    /// One item's instance ended, every node of it.
    ///
    /// `outcome` is [`TerminalOutcome::Completed`] with the item's length
    /// if every sink completed (or the template has none). Otherwise it is
    /// the first failed node's outcome, or else the first cancelled
    /// node's, with its error; if another sink of the item moved bytes,
    /// its effect is reported as `Uncertain` rather than understated.
    Item {
        /// The repeater.
        repeat: RepeatId,
        /// The item's number, in receive order from zero.
        seq: u64,
        /// How the item ended.
        outcome: TerminalOutcome,
    },
    /// The repeater ended; nothing follows. A stream that ended or failed
    /// while the repeater waited on it reported that to the repeater, not
    /// to its [`StreamTicket`](crate::stream::StreamTicket) holder; a
    /// repeater that stopped for any other reason leaves its stream armed.
    Ended {
        /// The repeater.
        repeat: RepeatId,
        /// How it ended.
        end: RepeatEnd,
        /// The stream's error, if the stream failed.
        error: Option<Error>,
    },
}

impl RepeatEvent {
    /// The repeater that reported it.
    #[must_use]
    pub const fn repeat(&self) -> RepeatId {
        match *self {
            Self::Item { repeat, .. } | Self::Ended { repeat, .. } => repeat,
        }
    }
}

const EMPTY_PLANNED_NODE: PlannedNode =
    PlannedNode { op: NodeOp::Barrier, output_port: Port::NoData };
const EMPTY_EDGE: GraphEdge =
    GraphEdge { src: 0, dst: 0, port: Port::NoData, kind: EdgeKind::Dependency };
const EMPTY_TARGET: OutcomeTarget = OutcomeTarget::Direct(0);
const EMPTY_OUTCOME: NodeOutcome = TerminalOutcome::Completed(0);

/// Fixed-capacity `Copy` list avoiding `MaybeUninit`/`Drop` loops during Kani
/// symbolic execution.
struct FixedList<T: Copy, const CAP: usize> {
    items: [T; CAP],
    len: usize,
}

impl<T: Copy, const CAP: usize> FixedList<T, CAP> {
    const fn new(fill: T) -> Self {
        Self { items: [fill; CAP], len: 0 }
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, value: T) -> bool {
        let Some(slot) = self.items.get_mut(self.len) else {
            return false;
        };
        *slot = value;
        self.len = self.len.saturating_add(1);
        true
    }

    fn get(&self, index: usize) -> Option<&T> {
        if index < self.len { self.items.get(index) } else { None }
    }

    fn as_slice(&self) -> &[T] {
        self.items.get(..self.len).unwrap_or(&[])
    }
}

struct BoundedPlan<const N: usize, const E: usize> {
    nodes: FixedList<PlannedNode, N>,
    edges: FixedList<GraphEdge, E>,
    outcome_map: FixedList<OutcomeTarget, N>,
}

#[derive(Debug, Clone, Copy)]
struct SpliceMask {
    pipes: u64,
    peers: u64,
}

impl SpliceMask {
    fn allows(self, producer: usize, consumer: usize) -> bool {
        let p = steps::bit(producer);
        let c = steps::bit(consumer);
        (self.pipes & (p | c)) != 0 && (self.peers & p) != 0 && (self.peers & c) != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct KtlsMask {
    pub(crate) tx: u64,
    pub(crate) rx: u64,
}

impl KtlsMask {
    pub(crate) const NONE: Self = Self { tx: 0, rx: 0 };
}

fn plan_bounded<const N: usize, const E: usize>(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    caps: PlanCaps,
    mask: SpliceMask,
    vectored_cont: u64,
    ktls: KtlsMask,
) -> BoundedPlan<N, E> {
    if nodes.is_empty() {
        return BoundedPlan {
            nodes: FixedList::new(EMPTY_PLANNED_NODE),
            edges: FixedList::new(EMPTY_EDGE),
            outcome_map: FixedList::new(EMPTY_TARGET),
        };
    }

    let stats = EdgeStats::<N>::collect::<E>(nodes, edges);
    let plan_state = lower_nodes::<N>(nodes, &stats, caps, mask, vectored_cont, ktls);
    let planned_edges = remap_edges::<N, E>(edges, &plan_state.orig_to_planned);

    BoundedPlan {
        nodes: plan_state.planned_nodes,
        edges: planned_edges,
        outcome_map: plan_state.outcome_map,
    }
}

/// Single topological pass `0..nodes.len()` applying `REWRITE_RULES` and
/// linear contiguous vectored read/write chain merging.
fn lower_nodes<const N: usize>(
    nodes: &[GraphNode],
    stats: &EdgeStats<N>,
    caps: PlanCaps,
    mask: SpliceMask,
    vectored_cont: u64,
    ktls: KtlsMask,
) -> PlanPassState<N> {
    let mut defer_from: [Option<(u16, NodeOp)>; N] = [None; N];
    let mut vectored_skip = [false; N];
    let mut orig_to_planned: [u16; N] = [0; N];
    let mut planned_nodes = FixedList::new(EMPTY_PLANNED_NODE);
    let mut outcome_buf: [OutcomeTarget; N] = [EMPTY_TARGET; N];

    for i in 0..N {
        let Some(&node) = nodes.get(i) else {
            break;
        };
        let Ok(i_u16) = u16::try_from(i) else {
            break;
        };
        if vectored_skip.get(i).copied().unwrap_or(false) {
            continue;
        }
        if let Some(Some((producer_u16, fused_op))) = defer_from.get(i).copied() {
            emit_fused(
                producer_u16,
                i_u16,
                fused_op,
                &mut planned_nodes,
                &mut orig_to_planned,
                &mut outcome_buf,
            );
            continue;
        }
        if try_emit_vectored(
            i,
            node.op,
            nodes,
            stats,
            caps,
            vectored_cont,
            &mut vectored_skip,
            &mut planned_nodes,
            &mut orig_to_planned,
            &mut outcome_buf,
        ) {
            continue;
        }
        if let Some((consumer_u16, fused_op)) =
            try_defer_forward(nodes, i, node.op, stats, &defer_from, caps, mask, ktls)
            && let Some(slot) = defer_from.get_mut(usize::from(consumer_u16))
        {
            *slot = Some((i_u16, fused_op));
            continue;
        }
        emit_direct(i_u16, node.op, &mut planned_nodes, &mut orig_to_planned, &mut outcome_buf);
    }

    let mut outcome_map = FixedList::new(EMPTY_TARGET);
    for i in 0..N {
        if i >= nodes.len() {
            break;
        }
        if let Some(&target) = outcome_buf.get(i) {
            outcome_map.push(target);
        }
    }

    PlanPassState { planned_nodes, orig_to_planned, outcome_map }
}

const fn vectored_merged_op(op: NodeOp, caps: PlanCaps) -> Option<(SyscallOpKind, NodeOp)> {
    match op {
        NodeOp::Syscall(SyscallOpKind::Read) if caps.contains(PlanCaps::VECTORED_READ) => {
            Some((SyscallOpKind::Read, NodeOp::Readv))
        }
        NodeOp::Syscall(SyscallOpKind::Write) if caps.contains(PlanCaps::VECTORED_WRITE) => {
            Some((SyscallOpKind::Write, NodeOp::Writev))
        }
        NodeOp::Syscall(SyscallOpKind::ReadDirect)
            if caps.contains(PlanCaps::VECTORED_READ_DIRECT) =>
        {
            Some((SyscallOpKind::ReadDirect, NodeOp::ReadvDirect))
        }
        NodeOp::Syscall(SyscallOpKind::WriteDirect)
            if caps.contains(PlanCaps::VECTORED_WRITE_DIRECT) =>
        {
            Some((SyscallOpKind::WriteDirect, NodeOp::WritevDirect))
        }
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
        | NodeOp::Readv
        | NodeOp::Writev
        | NodeOp::ReadvDirect
        | NodeOp::WritevDirect
        | NodeOp::Barrier
        | NodeOp::Syscall(_) => None,
    }
}

fn vectored_next<const N: usize>(
    cur: usize,
    kind: SyscallOpKind,
    nodes: &[GraphNode],
    stats: &EdgeStats<N>,
    vectored_cont: u64,
) -> Option<usize> {
    let next_u16 = stats.sole_out_dep.get(cur).copied().flatten()?;
    let next = usize::from(next_u16);
    if next <= cur || next >= nodes.len() {
        return None;
    }
    let cur_u16 = u16::try_from(cur).ok()?;
    if stats.sole_in_dep.get(next).copied().flatten() != Some(cur_u16) {
        return None;
    }
    if (vectored_cont & steps::bit(next)) == 0 {
        return None;
    }
    match nodes.get(next)?.op {
        NodeOp::Syscall(next_kind) if next_kind == kind => Some(next),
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
        | NodeOp::Readv
        | NodeOp::Writev
        | NodeOp::ReadvDirect
        | NodeOp::WritevDirect
        | NodeOp::Barrier
        | NodeOp::Syscall(_) => None,
    }
}

#[expect(clippy::too_many_arguments, reason = "bounded topological lowering pass state")]
fn try_emit_vectored<const N: usize>(
    start: usize,
    op: NodeOp,
    nodes: &[GraphNode],
    stats: &EdgeStats<N>,
    caps: PlanCaps,
    vectored_cont: u64,
    vectored_skip: &mut [bool; N],
    planned_nodes: &mut FixedList<PlannedNode, N>,
    orig_to_planned: &mut [u16; N],
    outcome_map: &mut [OutcomeTarget; N],
) -> bool {
    let Some((kind, merged_op)) = vectored_merged_op(op, caps) else {
        return false;
    };
    let Some(second) = vectored_next(start, kind, nodes, stats, vectored_cont) else {
        return false;
    };
    let (Ok(p_idx), Ok(first_u16), Ok(sec_u16)) =
        (u16::try_from(planned_nodes.len()), u16::try_from(start), u16::try_from(second))
    else {
        return false;
    };
    let mut members = [0_u16; MAX_IOV];
    if let Some(s0) = members.get_mut(0) {
        *s0 = first_u16;
    }
    if let Some(s1) = members.get_mut(1) {
        *s1 = sec_u16;
    }
    let mut count = 2_usize;
    let mut cur = second;
    while count < MAX_IOV {
        let Some(next) = vectored_next(cur, kind, nodes, stats, vectored_cont) else {
            break;
        };
        let Ok(next_u16) = u16::try_from(next) else {
            break;
        };
        if let Some(slot) = members.get_mut(count) {
            *slot = next_u16;
        }
        count = count.saturating_add(1);
        cur = next;
    }
    planned_nodes.push(PlannedNode { op: merged_op, output_port: Port::NoData });
    for (idx, &member) in members.iter().take(count).enumerate() {
        let m = usize::from(member);
        if idx > 0
            && let Some(skip) = vectored_skip.get_mut(m)
        {
            *skip = true;
        }
        if let Some(slot) = orig_to_planned.get_mut(m) {
            *slot = p_idx;
        }
        if let (Some(slot), Ok(member_index)) = (outcome_map.get_mut(m), u8::try_from(idx)) {
            *slot = OutcomeTarget::FromVectored { planned_node: p_idx, member_index };
        }
    }
    true
}

/// Checks whether node `i` can fuse into its unique buffer consumer `v`,
/// deferring emission until `v` is visited.
#[expect(clippy::too_many_arguments, reason = "bounded topological rewrite check")]
fn try_defer_forward<const N: usize>(
    nodes: &[GraphNode],
    i: usize,
    op_i: NodeOp,
    stats: &EdgeStats<N>,
    defer_from: &[Option<(u16, NodeOp)>],
    caps: PlanCaps,
    mask: SpliceMask,
    ktls: KtlsMask,
) -> Option<(u16, NodeOp)> {
    if stats.defer_blocked.get(i).copied().unwrap_or(true) {
        return None;
    }
    if stats.buf_out_count.get(i).copied().unwrap_or(0) != 1 {
        return None;
    }
    let consumer_u16 = stats.buf_out_target.get(i).copied().flatten()?;
    let consumer = usize::from(consumer_u16);
    if consumer <= i || consumer >= nodes.len() {
        return None;
    }
    if stats.buf_in_count.get(consumer).copied().unwrap_or(0) != 1 {
        return None;
    }
    if defer_from.get(consumer).copied().flatten().is_some() {
        return None;
    }
    let consumer_op = nodes.get(consumer)?.op;
    let tx_ok = stats.seq_in_tls.get(consumer).copied().unwrap_or(KernelTls::Off).has_tx()
        || (ktls.tx & steps::bit(consumer)) != 0;
    let rx_ok = stats.seq_in_tls.get(i).copied().unwrap_or(KernelTls::Off).has_rx()
        || (ktls.rx & steps::bit(i)) != 0;
    let tls_pair = KernelTls::from_directions(tx_ok, rx_ok);
    let splice_ok = mask.allows(i, consumer);
    let fused_op = match_rewrite(op_i, consumer_op, caps, tls_pair, splice_ok)?;
    Some((consumer_u16, fused_op))
}

bitflags::bitflags! {
    /// Capabilities inspected during [`Shape::plan`].
    ///
    /// Kernel TLS is not here: it belongs to each descriptor
    /// ([`KernelTls`] on [`NodeOp::SequentialSource`]), not to the plan.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct PlanCaps: u8 {
        /// Whether in-kernel `splice(2)` is active.
        const SPLICE = 1;
        /// Whether in-kernel `copy_file_range(2)` is active.
        const COPY_FILE_RANGE = 1 << 1;
        /// Whether `CpuBound` task fusion is enabled.
        const CPU_BOUND = 1 << 2;
        /// Whether linear contiguous reads may merge into [`NodeOp::Readv`].
        const VECTORED_READ = 1 << 3;
        /// Whether linear contiguous writes may merge into [`NodeOp::Writev`].
        const VECTORED_WRITE = 1 << 4;
        /// Whether linear contiguous direct reads may merge into [`NodeOp::ReadvDirect`].
        const VECTORED_READ_DIRECT = 1 << 5;
        /// Whether linear contiguous direct writes may merge into [`NodeOp::WritevDirect`].
        const VECTORED_WRITE_DIRECT = 1 << 6;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequiredCap {
    Splice,
    CopyFileRange,
    /// The consumer's own descriptor encrypts with kernel TLS (TX).
    KtlsTxSink,
    /// The producer's own descriptor decrypts with kernel TLS (RX).
    KtlsRxSource,
    CpuBound,
}

impl RequiredCap {
    /// `tls` carries the consumer's TX kTLS state and the producer's RX kTLS
    /// state independently.
    const fn is_available(self, caps: PlanCaps, tls: KernelTls, splice_ok: bool) -> bool {
        match self {
            Self::Splice => caps.contains(PlanCaps::SPLICE) && splice_ok,
            Self::CopyFileRange => caps.contains(PlanCaps::COPY_FILE_RANGE),
            Self::KtlsTxSink => tls.has_tx(),
            Self::KtlsRxSource => tls.has_rx(),
            Self::CpuBound => caps.contains(PlanCaps::CPU_BOUND),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FusedOpKind {
    Splice,
    CopyFileRange,
    SendSequential,
    RecvSequential,
    FusedCpuTransform,
}

impl FusedOpKind {
    const fn preserves_buffer_output(self) -> bool {
        match self {
            Self::FusedCpuTransform | Self::RecvSequential => true,
            Self::Splice | Self::CopyFileRange | Self::SendSequential => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RewriteRule {
    producer: NodeOpKind,
    consumer: NodeOpKind,
    cap: RequiredCap,
    allow_observed_consumer: bool,
    fused: FusedOpKind,
}

/// `const` rewrite rule table applied in one topological pass (`0..nodes.len()`).
const REWRITE_RULES: [RewriteRule; 7] = [
    RewriteRule {
        producer: NodeOpKind::ReadSeekable,
        consumer: NodeOpKind::SendSequential,
        cap: RequiredCap::Splice,
        allow_observed_consumer: false,
        fused: FusedOpKind::Splice,
    },
    RewriteRule {
        producer: NodeOpKind::RecvSequential,
        consumer: NodeOpKind::WriteSeekable,
        cap: RequiredCap::Splice,
        allow_observed_consumer: false,
        fused: FusedOpKind::Splice,
    },
    RewriteRule {
        producer: NodeOpKind::RecvSequential,
        consumer: NodeOpKind::SendSequential,
        cap: RequiredCap::Splice,
        allow_observed_consumer: false,
        fused: FusedOpKind::Splice,
    },
    RewriteRule {
        producer: NodeOpKind::ReadSeekable,
        consumer: NodeOpKind::WriteSeekable,
        cap: RequiredCap::CopyFileRange,
        allow_observed_consumer: false,
        fused: FusedOpKind::CopyFileRange,
    },
    RewriteRule {
        producer: NodeOpKind::AeadEncrypt,
        consumer: NodeOpKind::SendSequential,
        cap: RequiredCap::KtlsTxSink,
        allow_observed_consumer: false,
        fused: FusedOpKind::SendSequential,
    },
    RewriteRule {
        producer: NodeOpKind::RecvSequential,
        consumer: NodeOpKind::AeadDecrypt,
        cap: RequiredCap::KtlsRxSource,
        allow_observed_consumer: true,
        fused: FusedOpKind::RecvSequential,
    },
    RewriteRule {
        producer: NodeOpKind::CpuTransform,
        consumer: NodeOpKind::CpuTransform,
        cap: RequiredCap::CpuBound,
        allow_observed_consumer: true,
        fused: FusedOpKind::FusedCpuTransform,
    },
];

// Verify `REWRITE_RULES` invariants at compile time:
// 1. Every rule has a distinct `(producer, consumer)` pair.
// 2. Any rule allowing an observed consumer keeps a `Buffer` output.
const _: () = {
    let mut outer = REWRITE_RULES.as_slice();
    while let Some((&rule_i, rest)) = outer.split_first() {
        if rule_i.allow_observed_consumer {
            assert!(
                rule_i.fused.preserves_buffer_output(),
                "observed consumer cannot fuse into an op without a buffer output"
            );
        }
        let mut inner = rest;
        while let Some((&rule_j, inner_rest)) = inner.split_first() {
            let same_pair = rule_i.producer.discriminant() == rule_j.producer.discriminant()
                && rule_i.consumer.discriminant() == rule_j.consumer.discriminant();
            assert!(!same_pair, "duplicate (producer, consumer) pair in REWRITE_RULES");
            inner = inner_rest;
        }
        outer = rest;
    }
};

/// Matches `(producer, consumer)` against [`REWRITE_RULES`]; `sink` is the
/// kernel TLS state of the consumer's descriptor node.
const fn match_rewrite(
    producer: NodeOp,
    consumer: NodeOp,
    caps: PlanCaps,
    sink: KernelTls,
    splice_ok: bool,
) -> Option<NodeOp> {
    if producer.is_observed() {
        return None;
    }
    let prod_kind = producer.kind().discriminant();
    let cons_kind = consumer.kind().discriminant();
    let mut rules = REWRITE_RULES.as_slice();
    while let Some((&rule, rest)) = rules.split_first() {
        if rule.producer.discriminant() == prod_kind
            && rule.consumer.discriminant() == cons_kind
            && (rule.allow_observed_consumer || !consumer.is_observed())
            && rule.cap.is_available(caps, sink, splice_ok)
        {
            return build_fused_op(rule.fused, producer, consumer);
        }
        rules = rest;
    }
    None
}

const fn build_fused_op(fused: FusedOpKind, producer: NodeOp, consumer: NodeOp) -> Option<NodeOp> {
    match fused {
        FusedOpKind::Splice => Some(NodeOp::Splice),
        FusedOpKind::CopyFileRange => Some(NodeOp::CopyFileRange),
        FusedOpKind::SendSequential => match consumer {
            NodeOp::SendSequential { ownership } => Some(NodeOp::SendSequential { ownership }),
            NodeOp::SeekableSource
            | NodeOp::SequentialSource { .. }
            | NodeOp::BufferSource { .. }
            | NodeOp::ReadSeekable { .. }
            | NodeOp::WriteSeekable { .. }
            | NodeOp::RecvSequential { .. }
            | NodeOp::AeadEncrypt { .. }
            | NodeOp::AeadDecrypt { .. }
            | NodeOp::CpuTransform { .. }
            | NodeOp::Splice
            | NodeOp::CopyFileRange
            | NodeOp::FusedCpuTransform { .. }
            | NodeOp::Readv
            | NodeOp::Writev
            | NodeOp::ReadvDirect
            | NodeOp::WritevDirect
            | NodeOp::Barrier
            | NodeOp::Syscall(_) => None,
        },
        FusedOpKind::RecvSequential => match consumer {
            NodeOp::AeadDecrypt { ownership } => Some(NodeOp::RecvSequential { ownership }),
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
            | NodeOp::Readv
            | NodeOp::Writev
            | NodeOp::ReadvDirect
            | NodeOp::WritevDirect
            | NodeOp::Barrier
            | NodeOp::Syscall(_) => None,
        },
        FusedOpKind::FusedCpuTransform => match (producer, consumer) {
            (
                NodeOp::CpuTransform { kind: first, .. },
                NodeOp::CpuTransform { kind: second, ownership },
            ) => Some(NodeOp::FusedCpuTransform { first, second, ownership }),
            (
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
                | NodeOp::Readv
                | NodeOp::Writev
                | NodeOp::ReadvDirect
                | NodeOp::WritevDirect
                | NodeOp::Barrier
                | NodeOp::Syscall(_),
                _,
            ) => None,
        },
    }
}

/// Scratch statistics computed in `O(V + E)` before the lowering pass.
struct EdgeStats<const N: usize> {
    buf_out_count: [u16; N],
    buf_out_target: [Option<u16>; N],
    buf_in_count: [u16; N],
    defer_blocked: [bool; N],
    /// Per node, the kernel TLS state of the descriptor node its
    /// `Sequential` input comes from: `Tx` only if every such input is a
    /// [`NodeOp::SequentialSource`] with [`KernelTls::Tx`].
    seq_in_tls: [KernelTls; N],
    /// Sole outgoing `Dependency`/`NoData` edge target when `src` has out-degree 1.
    sole_out_dep: [Option<u16>; N],
    /// Sole incoming `Dependency`/`NoData` edge source when `dst` has in-degree 1.
    sole_in_dep: [Option<u16>; N],
}

const fn record_sole_edge(
    count: Option<&mut u16>,
    peer_slot: Option<&mut Option<u16>>,
    peer: u16,
    is_linear_dep: bool,
) {
    let Some(count) = count else {
        return;
    };
    *count = count.saturating_add(1);
    if let Some(slot) = peer_slot {
        *slot = if *count == 1 && is_linear_dep { Some(peer) } else { None };
    }
}

impl<const N: usize> EdgeStats<N> {
    fn collect<const E: usize>(nodes: &[GraphNode], edges: &[GraphEdge]) -> Self {
        let mut buf_out_count = [0_u16; N];
        let mut buf_out_target = [None; N];
        let mut buf_in_count = [0_u16; N];
        let mut defer_blocked = [false; N];
        let mut seq_in_any = [false; N];
        let mut seq_in_no_tx = [false; N];
        let mut seq_in_no_rx = [false; N];
        let mut total_out = [0_u16; N];
        let mut total_in = [0_u16; N];
        let mut sole_out_dep = [None; N];
        let mut sole_in_dep = [None; N];

        for idx in 0..E {
            let Some(edge) = edges.get(idx) else {
                break;
            };
            let linear_dep = edge.kind == EdgeKind::Dependency && edge.port == Port::NoData;
            record_sole_edge(
                total_out.get_mut(usize::from(edge.src)),
                sole_out_dep.get_mut(usize::from(edge.src)),
                edge.dst,
                linear_dep,
            );
            record_sole_edge(
                total_in.get_mut(usize::from(edge.dst)),
                sole_in_dep.get_mut(usize::from(edge.dst)),
                edge.src,
                linear_dep,
            );
            if edge.port == Port::Sequential
                && let (Some(any), Some(no_tx), Some(no_rx)) = (
                    seq_in_any.get_mut(usize::from(edge.dst)),
                    seq_in_no_tx.get_mut(usize::from(edge.dst)),
                    seq_in_no_rx.get_mut(usize::from(edge.dst)),
                )
            {
                *any = true;
                let src_tls = match nodes.get(usize::from(edge.src)).map(|node| node.op) {
                    Some(NodeOp::SequentialSource { tls }) => tls,
                    _ => KernelTls::Off,
                };
                *no_tx |= !src_tls.has_tx();
                *no_rx |= !src_tls.has_rx();
            }
            if edge.port != Port::Buffer {
                continue;
            }
            if let Some(count) = buf_out_count.get_mut(usize::from(edge.src)) {
                *count = count.saturating_add(1);
            }
            if let Some(target) = buf_out_target.get_mut(usize::from(edge.src)) {
                *target = Some(edge.dst);
            }
            if let Some(count) = buf_in_count.get_mut(usize::from(edge.dst)) {
                *count = count.saturating_add(1);
            }
        }

        // An outgoing edge from `src` to `dst < consumer` would invert order if
        // `src` were deferred to `consumer`; a `StreamOrder` edge directly to
        // `consumer` must never be elided.
        for idx in 0..E {
            let Some(edge) = edges.get(idx) else {
                break;
            };
            let Some(consumer) = buf_out_target.get(usize::from(edge.src)).copied().flatten()
            else {
                continue;
            };
            let blocks =
                edge.dst < consumer || (edge.dst == consumer && edge.kind == EdgeKind::StreamOrder);
            if blocks && let Some(blocked) = defer_blocked.get_mut(usize::from(edge.src)) {
                *blocked = true;
            }
        }

        let seq_in_tls = core::array::from_fn(|i| {
            let any = seq_in_any.get(i).copied().unwrap_or(false);
            if !any {
                return KernelTls::Off;
            }
            let no_tx = seq_in_no_tx.get(i).copied().unwrap_or(true);
            let no_rx = seq_in_no_rx.get(i).copied().unwrap_or(true);
            KernelTls::from_directions(!no_tx, !no_rx)
        });
        Self {
            buf_out_count,
            buf_out_target,
            buf_in_count,
            defer_blocked,
            seq_in_tls,
            sole_out_dep,
            sole_in_dep,
        }
    }
}

struct PlanPassState<const N: usize> {
    planned_nodes: FixedList<PlannedNode, N>,
    orig_to_planned: [u16; N],
    outcome_map: FixedList<OutcomeTarget, N>,
}

fn emit_direct<const N: usize>(
    orig_idx: u16,
    op: NodeOp,
    planned_nodes: &mut FixedList<PlannedNode, N>,
    orig_to_planned: &mut [u16; N],
    outcome_map: &mut [OutcomeTarget; N],
) {
    let Ok(p_idx) = u16::try_from(planned_nodes.len()) else {
        return;
    };
    planned_nodes.push(PlannedNode { op, output_port: op.output_port() });
    if let Some(slot) = orig_to_planned.get_mut(usize::from(orig_idx)) {
        *slot = p_idx;
    }
    if let Some(target) = outcome_map.get_mut(usize::from(orig_idx)) {
        *target = OutcomeTarget::Direct(p_idx);
    }
}

fn emit_fused<const N: usize>(
    producer_idx: u16,
    consumer_idx: u16,
    fused_op: NodeOp,
    planned_nodes: &mut FixedList<PlannedNode, N>,
    orig_to_planned: &mut [u16; N],
    outcome_map: &mut [OutcomeTarget; N],
) {
    let Ok(p_idx) = u16::try_from(planned_nodes.len()) else {
        return;
    };
    planned_nodes.push(PlannedNode { op: fused_op, output_port: fused_op.output_port() });
    if let Some(slot) = orig_to_planned.get_mut(usize::from(producer_idx)) {
        *slot = p_idx;
    }
    if let Some(slot) = orig_to_planned.get_mut(usize::from(consumer_idx)) {
        *slot = p_idx;
    }
    if let Some(target) = outcome_map.get_mut(usize::from(producer_idx)) {
        *target = OutcomeTarget::FromFused { planned_node: p_idx, role: FusedRole::Producer };
    }
    if let Some(target) = outcome_map.get_mut(usize::from(consumer_idx)) {
        *target = OutcomeTarget::FromFused { planned_node: p_idx, role: FusedRole::Consumer };
    }
}

fn remap_edges<const N: usize, const E: usize>(
    orig_edges: &[GraphEdge],
    orig_to_planned: &[u16; N],
) -> FixedList<GraphEdge, E> {
    let mut planned_edges = FixedList::new(EMPTY_EDGE);
    for idx in 0..E {
        let Some(edge) = orig_edges.get(idx) else {
            break;
        };
        let Some(&psrc) = orig_to_planned.get(usize::from(edge.src)) else {
            continue;
        };
        let Some(&pdst) = orig_to_planned.get(usize::from(edge.dst)) else {
            continue;
        };
        if psrc == pdst {
            continue;
        }
        let remapped = GraphEdge { src: psrc, dst: pdst, port: edge.port, kind: edge.kind };
        let mut duplicate = false;
        for prev in 0..idx {
            if planned_edges.get(prev) == Some(&remapped) {
                duplicate = true;
                break;
            }
        }
        if !duplicate {
            planned_edges.push(remapped);
        }
    }
    planned_edges
}

/// Role of an original node inside a fused [`PlannedNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FusedRole {
    /// Upstream producer whose intermediate output buffer was elided.
    Producer,
    /// Downstream consumer whose stage completed the fused operation.
    Consumer,
}

/// Maps one original [`Shape`] node back to its [`PlannedGraph`] completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutcomeTarget {
    /// Original node mapped directly without fusion to `planned_node`.
    Direct(u16),
    /// Original node fused with a neighbour into `planned_node`.
    FromFused {
        /// Index into [`PlannedGraph::nodes`].
        planned_node: u16,
        /// Whether this original node was the producer or consumer of the pair.
        role: FusedRole,
    },
    /// Original node merged into a vectored [`PlannedNode`] (`Readv` / `Writev`).
    FromVectored {
        /// Index into [`PlannedGraph::nodes`].
        planned_node: u16,
        /// Zero-based position inside the vectored segment array (`0..MAX_IOV`).
        member_index: u8,
    },
}

impl OutcomeTarget {
    /// Index of the [`PlannedNode`] carrying this original node's outcome.
    #[must_use]
    pub const fn planned_node(self) -> u16 {
        match self {
            Self::Direct(idx)
            | Self::FromFused { planned_node: idx, .. }
            | Self::FromVectored { planned_node: idx, .. } => idx,
        }
    }
}

/// Requested byte lengths of the sequential segments combined into one
/// vectored [`PlannedNode`] (`1..=MAX_IOV`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VectoredLinks {
    count: u8,
    lengths: [u32; MAX_IOV],
}

impl VectoredLinks {
    /// Builds segment metadata for `lengths` (`1..=MAX_IOV` non-zero lengths
    /// whose total fits in `u32`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `lengths` is empty, exceeds
    /// [`MAX_IOV`], contains a zero length, or sums past `u32::MAX`.
    pub fn new(lengths: &[u32]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (1..=MAX_IOV).contains(&lengths.len()).ok_or_else(invalid)?;
        let count = u8::try_from(lengths.len()).map_err(|_| invalid())?;
        let mut out = [0_u32; MAX_IOV];
        let mut total = 0_u32;
        for (dst, &len) in out.iter_mut().zip(lengths) {
            (len != 0).ok_or(Error::new(ErrorKind::InvalidInput))?;
            total = total.checked_add(len).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            *dst = len;
        }
        Ok(Self { count, lengths: out })
    }

    /// Number of merged segments.
    #[must_use]
    pub const fn len(&self) -> usize {
        crate::num::usize_from(crate::num::u32_from_u8(self.count))
    }

    /// Whether there are zero segments (always `false`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Requested byte length for each member segment in submission order.
    #[must_use]
    pub fn lengths(&self) -> &[u32] {
        self.lengths.get(..self.len()).unwrap_or(&[])
    }

    /// Distributes `outcome` sequentially across this vectored transfer's
    /// segments using [`split_vectored_outcome`].
    #[must_use]
    pub fn split_outcome(&self, outcome: TerminalOutcome) -> heapless::Vec<NodeOutcome, MAX_IOV> {
        split_vectored_outcome(outcome, self.lengths())
    }
}

/// Distributes a vectored transfer's [`TerminalOutcome`] sequentially across
/// member segments whose requested byte counts are `segments`
/// (`min(rem, seg_len)`), returning one [`NodeOutcome`] per segment.
///
/// Full segments transferred before a partial failure or cancellation report
/// `Completed(seg_len)`, the interrupted segment reports `Partial`, and trailing
/// untouched segments report `NoEffect`.
#[must_use]
pub fn split_vectored_outcome(
    outcome: TerminalOutcome,
    segments: &[u32],
) -> heapless::Vec<NodeOutcome, MAX_IOV> {
    let mut rem = outcome.transferred();
    let mut out = heapless::Vec::new();
    for (idx, &seg_len) in segments.iter().take(MAX_IOV).enumerate() {
        let take = rem.min(seg_len);
        rem = rem.saturating_sub(take);
        out.push(map_vectored_segment(outcome, idx, seg_len, take)).ok();
    }
    out
}

const fn map_vectored_segment(
    outcome: TerminalOutcome,
    idx: usize,
    seg_len: u32,
    take: u32,
) -> NodeOutcome {
    match outcome {
        TerminalOutcome::Completed(_) => TerminalOutcome::Completed(take),
        TerminalOutcome::Canceled(CancelEffect::NoEffect) => {
            TerminalOutcome::Canceled(CancelEffect::NoEffect)
        }
        TerminalOutcome::Canceled(CancelEffect::Committed) => {
            TerminalOutcome::Canceled(CancelEffect::Committed)
        }
        TerminalOutcome::Canceled(CancelEffect::Uncertain) => {
            TerminalOutcome::Canceled(CancelEffect::Uncertain)
        }
        TerminalOutcome::Canceled(CancelEffect::Partial(_)) => {
            if seg_len > 0 && take == seg_len {
                TerminalOutcome::Completed(take)
            } else if let Some(nz) = core::num::NonZeroU32::new(take) {
                TerminalOutcome::Canceled(CancelEffect::Partial(nz))
            } else {
                TerminalOutcome::Canceled(CancelEffect::NoEffect)
            }
        }
        TerminalOutcome::Canceled(CancelEffect::PartialLoss { lost, .. }) => {
            if idx == 0 {
                TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred: take, lost })
            } else if seg_len > 0 && take == seg_len {
                TerminalOutcome::Completed(take)
            } else if let Some(nz) = core::num::NonZeroU32::new(take) {
                TerminalOutcome::Canceled(CancelEffect::Partial(nz))
            } else {
                TerminalOutcome::Canceled(CancelEffect::NoEffect)
            }
        }
        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } => {
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
        }
        TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain } => {
            TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
        }
        TerminalOutcome::Failed { error, effect: FailureEffect::Partial(_) } => {
            if seg_len > 0 && take == seg_len {
                TerminalOutcome::Completed(take)
            } else if let Some(nz) = core::num::NonZeroU32::new(take) {
                TerminalOutcome::Failed { error, effect: FailureEffect::Partial(nz) }
            } else {
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
            }
        }
        TerminalOutcome::Failed { error, effect: FailureEffect::PartialLoss { lost, .. } } => {
            if idx == 0 {
                TerminalOutcome::Failed {
                    error,
                    effect: FailureEffect::PartialLoss { transferred: take, lost },
                }
            } else if seg_len > 0 && take == seg_len {
                TerminalOutcome::Completed(take)
            } else if let Some(nz) = core::num::NonZeroU32::new(take) {
                TerminalOutcome::Failed { error, effect: FailureEffect::Partial(nz) }
            } else {
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
            }
        }
    }
}

/// Completion outcome recorded for a single planned or original graph node.
pub type NodeOutcome = TerminalOutcome;

/// A lowered node inside a [`PlannedGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlannedNode {
    /// Lowered operation descriptor.
    pub op: NodeOp,
    /// Runtime output port kind of this node.
    pub output_port: Port,
}

/// Result of [`Shape::plan`]: topologically ordered lowered nodes, remapped
/// edges, and a 1-to-1 outcome map back to every original node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedGraph {
    nodes: heapless::Vec<PlannedNode, MAX_NODES>,
    edges: heapless::Vec<GraphEdge, MAX_EDGES>,
    outcome_map: heapless::Vec<OutcomeTarget, MAX_NODES>,
}

impl PlannedGraph {
    /// Planned nodes in topological order.
    #[must_use]
    pub fn nodes(&self) -> &[PlannedNode] {
        self.nodes.as_slice()
    }

    /// Remapped edges between planned nodes; every edge satisfies `src < dst`.
    #[must_use]
    pub fn edges(&self) -> &[GraphEdge] {
        self.edges.as_slice()
    }

    /// Per-original-node outcome mapping (`0..original_len()`).
    #[must_use]
    pub fn outcome_map(&self) -> &[OutcomeTarget] {
        self.outcome_map.as_slice()
    }

    /// Number of nodes in the planned graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the planned graph has zero nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Number of nodes in the original [`Shape`] before planning.
    #[must_use]
    pub fn original_len(&self) -> usize {
        self.outcome_map.len()
    }

    /// Outcome mapping for original node `orig_node`, if in bounds.
    #[must_use]
    pub fn outcome_target(&self, orig_node: usize) -> Option<OutcomeTarget> {
        self.outcome_map.get(orig_node).copied()
    }

    /// For each planned node, the planned nodes it waits on, one bit each
    /// ([`steps::bit`]).
    pub(crate) fn preds(&self) -> heapless::Vec<u64, MAX_NODES> {
        let mut preds = heapless::Vec::new();
        preds.resize(self.nodes.len(), 0).ok();
        for edge in &self.edges {
            if let Some(pred) = preds.get_mut(usize::from(edge.dst)) {
                *pred |= steps::bit(usize::from(edge.src));
            }
        }
        preds
    }

    /// Resolves the [`NodeOutcome`] for a single original node `orig_node` from
    /// `planned_outcomes`.
    #[must_use]
    pub fn resolve_outcome(
        &self,
        orig_node: usize,
        planned_outcomes: &[NodeOutcome],
    ) -> Option<NodeOutcome> {
        resolve_outcome_at(&self.outcome_map, self.nodes.len(), orig_node, planned_outcomes)
    }

    /// Maps one [`NodeOutcome`] per planned node back into one [`NodeOutcome`]
    /// per original node (`0..self.original_len()`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `planned_outcomes.len()` does not
    /// equal `self.len()`, or if an internal outcome target is out of bounds.
    pub fn resolve_outcomes(
        &self,
        planned_outcomes: &[NodeOutcome],
    ) -> Result<heapless::Vec<NodeOutcome, MAX_NODES>, Error> {
        let resolved = resolve_outcomes_into::<MAX_NODES>(
            &self.outcome_map,
            self.nodes.len(),
            planned_outcomes,
        )?;
        let mut out = heapless::Vec::new();
        out.extend_from_slice(resolved.as_slice())
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        Ok(out)
    }
}

fn resolve_outcome_at(
    outcome_map: &[OutcomeTarget],
    planned_len: usize,
    orig_node: usize,
    planned_outcomes: &[NodeOutcome],
) -> Option<NodeOutcome> {
    if planned_outcomes.len() != planned_len {
        return None;
    }
    let target = outcome_map.get(orig_node).copied()?;
    resolve_target(target, planned_outcomes)
}

fn resolve_outcomes_into<const N: usize>(
    outcome_map: &[OutcomeTarget],
    planned_len: usize,
    planned_outcomes: &[NodeOutcome],
) -> Result<FixedList<NodeOutcome, N>, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    (planned_outcomes.len() == planned_len && outcome_map.len() <= N).ok_or(invalid())?;
    let mut resolved = FixedList::new(EMPTY_OUTCOME);
    for idx in 0..N {
        let Some(&target) = outcome_map.get(idx) else {
            break;
        };
        let outcome = resolve_target(target, planned_outcomes).ok_or_else(invalid)?;
        resolved.push(outcome).ok_or(invalid())?;
    }
    Ok(resolved)
}

fn resolve_target(target: OutcomeTarget, planned_outcomes: &[NodeOutcome]) -> Option<NodeOutcome> {
    match target {
        OutcomeTarget::Direct(idx) => planned_outcomes.get(usize::from(idx)).copied(),
        OutcomeTarget::FromFused { planned_node, role } => {
            let outcome = planned_outcomes.get(usize::from(planned_node)).copied()?;
            Some(map_fused_outcome(outcome, role))
        }
        OutcomeTarget::FromVectored { planned_node, .. } => {
            planned_outcomes.get(usize::from(planned_node)).copied()
        }
    }
}

/// One outcome per original node of a fused pair.
///
/// The consumer's outcome is the fused operation's: what reached the sink
/// is what the fused operation did. The producer's is the handoff: how
/// many bytes it passed on. Bytes the fused operation moved were produced
/// and taken, so a `Partial(n)` (failed or canceled after `n` bytes) is
/// `Completed(n)` for the producer, the failure being the consumer's. With
/// nothing moved (`NoEffect`) or an unknown amount (`Uncertain`,
/// `Committed`), the producer reports the same as the fused operation:
/// a fused operation cannot say which half stopped.
pub(crate) const fn map_fused_outcome(outcome: NodeOutcome, role: FusedRole) -> NodeOutcome {
    match role {
        FusedRole::Consumer => outcome,
        FusedRole::Producer => match outcome {
            TerminalOutcome::Failed { effect: FailureEffect::Partial(n), .. }
            | TerminalOutcome::Canceled(CancelEffect::Partial(n)) => {
                TerminalOutcome::Completed(n.get())
            }
            TerminalOutcome::Failed {
                effect: FailureEffect::PartialLoss { transferred, lost },
                ..
            }
            | TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred, lost }) => {
                TerminalOutcome::Completed(transferred.saturating_add(lost.get()))
            }
            TerminalOutcome::Completed(_)
            | TerminalOutcome::Failed {
                effect: FailureEffect::NoEffect | FailureEffect::Uncertain,
                ..
            }
            | TerminalOutcome::Canceled(
                CancelEffect::NoEffect | CancelEffect::Committed | CancelEffect::Uncertain,
            ) => outcome,
        },
    }
}

#[cfg(test)]
#[expect(
    clippy::result_large_err,
    reason = "OpGraph::build test closures propagate Rejected intact without heap allocation"
)]
#[path = "../tests/unit/portable/graph.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/graph.rs"]
mod proofs;

#[cfg(test)]
#[path = "../tests/support/portable/graph.rs"]
mod test_support;
