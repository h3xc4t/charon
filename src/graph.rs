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
//! ```compile_fail,E0521
//! use charon::graph::{Shape, Ownership};
//!
//! let _ = Shape::build(|b1| {
//!     let read = b1.read_seekable(Ownership::Intermediate, &[])?;
//!     let _ = Shape::build(|b2| {
//!         let _ = b2.send_sequential(read, Ownership::Intermediate, &[])?;
//!         Ok(())
//!     });
//!     Ok(())
//! });
//! ```
//!
//! A branded handle cannot escape its builder closure either:
//!
//! ```compile_fail,E0521
//! use charon::graph::{Shape, Ownership};
//!
//! let mut escaped = None;
//! let _ = Shape::build(|b| {
//!     escaped = Some(b.read_seekable(Ownership::Intermediate, &[])?);
//!     Ok(())
//! });
//! ```
//!
//! Or be returned directly from [`Shape::build_with`]:
//!
//! ```compile_fail
//! use charon::graph::{Shape, Ownership};
//!
//! let _ = Shape::build_with(|b| b.read_seekable(Ownership::Intermediate, &[]));
//! ```
//!
//! Edges also carry a sealed [`PortKind`] marker (`NoData`, [`BufferPort`],
//! [`SeekablePort`], [`SequentialPort`]), so mismatched ports fail to compile:
//!
//! ```compile_fail,E0308
//! use charon::graph::{Shape, Ownership};
//!
//! let _ = Shape::build(|b| {
//!     let buf = b.read_seekable(Ownership::Intermediate, &[])?;
//!     let _ = b.read_from_seekable(buf, Ownership::Intermediate, &[])?;
//!     Ok(())
//! });
//! ```
//!
//! ```compile_fail,E0308
//! use charon::graph::{Shape, Ownership};
//!
//! let _ = Shape::build(|b| {
//!     let file = b.seekable_source(&[])?;
//!     let _ = b.send_sequential(file, Ownership::Intermediate, &[])?;
//!     Ok(())
//! });
//! ```
//!
//! An [`OpGraph`] carries one [`GraphOp`] per node (either a caller-supplied
//! [`SyscallOp`] or a graph-owned intermediate buffer handoff stage) and is built
//! through [`OpGraph::build`] and an [`OpBuilder<'g, 'e, S>`]: its handles are
//! branded alike, so one builder's node cannot order another's or pass a
//! buffer across graphs:
//!
//! ```compile_fail,E0521
//! use core::time::Duration;
//!
//! use charon::{buf::Heap, engine::Rejected, graph::OpGraph, op::SyscallOp};
//!
//! let wait = || SyscallOp::Timeout { duration: Duration::from_millis(1) };
//! let _ = OpGraph::<Heap>::build(|g1| {
//!     let first = g1.add(wait(), &[])?;
//!     let _ = OpGraph::<Heap>::build(|g2| {
//!         g2.add(wait(), &[first])?;
//!         Ok::<_, Rejected<'_, '_, Heap>>(())
//!     });
//!     Ok::<_, Rejected<'_, '_, Heap>>(())
//! });
//! ```
//!
//! Passing a `BufferPort` handle across two [`OpGraph::build`] closures or
//! returning one from [`OpGraph::build_with`] fails to compile:
//!
//! ```compile_fail,E0521
//! use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Seekable}};
//!
//! fn cross<'e>(file: Registered<'e, Seekable>) {
//!     let _ = OpGraph::<Heap>::build(|g1| {
//!         let buf = g1.read_seekable(file, 0, 16, &[])?;
//!         let _ = OpGraph::<Heap>::build(|g2| {
//!             let _ = g2.write_seekable(file, 0, buf, &[])?;
//!             Ok::<_, Error>(())
//!         });
//!         Ok::<_, Error>(())
//!     });
//! }
//! ```
//!
//! ```compile_fail
//! use charon::{buf::Heap, graph::OpGraph, resource::{Registered, Seekable}};
//!
//! fn escape<'e>(file: Registered<'e, Seekable>) {
//!     let _ = OpGraph::<Heap>::build_with(|g| g.read_seekable(file, 0, 16, &[]));
//! }
//! ```
//!
//! Port and resource kinds are checked at compile time on [`OpBuilder`] as
//! well:
//!
//! ```compile_fail,E0308
//! use core::time::Duration;
//! use charon::{
//!     buf::Heap,
//!     error::Error,
//!     graph::OpGraph,
//!     op::SyscallOp,
//!     resource::{Registered, Seekable},
//! };
//!
//! fn wrong_port<'e>(file: Registered<'e, Seekable>) {
//!     let _ = OpGraph::<Heap>::build(|g| {
//!         let dep = g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[])
//!             .map_err(|r| r.error)?;
//!         let _ = g.write_seekable(file, 0, dep, &[])?;
//!         Ok::<_, Error>(())
//!     });
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Sequential}};
//!
//! fn wrong_resource<'e>(stream: Registered<'e, Sequential>) {
//!     let _ = OpGraph::<Heap>::build(|g| {
//!         let _ = g.read_seekable(stream, 0, 16, &[])?;
//!         Ok::<_, Error>(())
//!     });
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Seekable}};
//!
//! fn wrong_sink_resource<'e>(file: Registered<'e, Seekable>) {
//!     let _ = OpGraph::<Heap>::build(|g| {
//!         let buf = g.read_seekable(file, 0, 16, &[])?;
//!         let _ = g.send_sequential(file, buf, &[])?;
//!         Ok::<_, Error>(())
//!     });
//! }
//! ```
//!
//! A node may start long after it was added, so its target must be a
//! `'static` borrow or a registered file; a borrowed descriptor does not
//! compile:
//!
//! ```compile_fail,E0597
//! # use std::os::fd::AsFd;
//! use charon::{buf::{Heap, IoBuf}, engine::Rejected, graph::OpGraph, op::SyscallOp};
//!
//! let (reader, _writer) = std::io::pipe().unwrap();
//! let _ = OpGraph::<Heap>::build(|g| {
//!     let buf = IoBuf::new(Heap::new(8));
//!     g.add(SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None }, &[])?;
//!     Ok::<_, Rejected<'_, '_, Heap>>(())
//! });
//! ```
//!
//! The [`PortKind`] trait itself is sealed and cannot be implemented downstream:
//!
//! ```compile_fail,E0277
//! enum CustomPort {}
//! impl charon::graph::PortKind for CustomPort {}
//! ```
//!
//! ```compile_fail,E0603
//! enum CustomPort {}
//! impl charon::graph::sealed::Sealed for CustomPort {}
//! ```

use core::marker::PhantomData;
use core::num::NonZero;

pub(crate) mod repeat;
pub(crate) mod steps;

use crate::buf::{IoBuf, KernelSource};
use crate::engine::Rejected;
use crate::error::{Error, ErrorKind};
use crate::op::{
    CancelEffect, DirectoryDescriptor, Disposition, FailureEffect, FileAccess, FileOffset, MAX_IOV,
    SyscallOp, SyscallOpKind, TerminalOutcome,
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
}

impl Port {
    /// Runtime [`Port`] corresponding to a compile-time [`PortKind`] marker `P`.
    #[must_use]
    pub const fn of<P: PortKind>() -> Self {
        P::PORT
    }
}

/// Sealed marker trait for typed graph ports ([`NoData`], [`BufferPort`],
/// [`SeekablePort`], [`SequentialPort`]).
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

impl sealed::Sealed for NoData {}
impl sealed::Sealed for BufferPort {}
impl sealed::Sealed for SeekablePort {}
impl sealed::Sealed for SequentialPort {}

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

impl PortKind for NoData {}
impl PortKind for BufferPort {}
impl PortKind for SeekablePort {}
impl PortKind for SequentialPort {}

// Lock in the marker trait contract, as in `state.rs`.
const _: () = {
    const fn assert_marker<T: core::fmt::Debug + Copy + Ord + core::hash::Hash + Send + Sync>() {}

    assert_marker::<NoData>();
    assert_marker::<BufferPort>();
    assert_marker::<SeekablePort>();
    assert_marker::<SequentialPort>();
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

/// Whether kernel TLS (kTLS) encrypts what is sent on a sequential
/// descriptor: a property of that descriptor, set by the caller's
/// `setsockopt(TCP_ULP, "tls")` and `TLS_TX`, never of the whole plan. The planner drops an
/// `AeadEncrypt` before a send only where the send's descriptor node says
/// [`Tx`](Self::Tx); a send with no descriptor node, or one on an
/// [`Off`](Self::Off) descriptor, keeps its encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum KernelTls {
    /// No kernel TLS: bytes sent go out as given.
    #[default]
    Off,
    /// Kernel TLS transmit is configured: the kernel encrypts what is sent.
    Tx,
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
    /// Compute a digest over bytes.
    Hash,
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
    /// Descriptor handoff (`Port::Seekable` or `Port::Sequential`).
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

    #[cfg(test)]
    pub(crate) fn add_syscall(
        &mut self,
        kind: SyscallOpKind,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(NodeOp::Syscall(kind), &[], after)
    }

    #[cfg(test)]
    pub(crate) fn add_syscall_after(
        &mut self,
        kind: SyscallOpKind,
        stream_deps: &[NodeId<'g, NoData>],
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        let mut edges: heapless::Vec<(u16, Port, EdgeKind), MAX_EDGES> = heapless::Vec::new();
        for &dep in stream_deps {
            edges
                .push((dep.index, Port::NoData, EdgeKind::StreamOrder))
                .map_err(|_| Error::new(ErrorKind::Busy))?;
        }
        self.push_node(NodeOp::Syscall(kind), &edges, after)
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
    /// ```
    /// use charon::graph::{NodeOp, Shape, Ownership, PlanCaps};
    ///
    /// let graph = Shape::build(|b| {
    ///     let r = b.read_seekable(Ownership::Intermediate, &[])?;
    ///     let _ = b.send_sequential(r, Ownership::Intermediate, &[])?;
    ///     Ok(())
    /// })
    /// .expect("valid graph");
    ///
    /// let planned = graph.plan(&PlanCaps { has_splice: true, ..PlanCaps::default() });
    /// assert_eq!(planned.len(), 1);
    /// assert_eq!(planned.nodes()[0].op, NodeOp::Splice);
    /// ```
    #[must_use]
    pub fn plan(&self, caps: &PlanCaps) -> PlannedGraph {
        self.plan_for_engine(*caps, u64::MAX, u64::MAX, u64::MAX)
    }

    /// Rewrites this graph for an engine submission whose active backends
    /// match `caps`, whose pipe / splice-capable endpoints are given by
    /// `pipe_nodes` and `splice_peers` bit masks, and whose contiguous same-target
    /// read/write predecessor links are indicated by `vectored_cont`.
    #[must_use]
    pub(crate) fn plan_for_engine(
        &self,
        caps: PlanCaps,
        pipe_nodes: u64,
        splice_peers: u64,
        vectored_cont: u64,
    ) -> PlannedGraph {
        let mask = SpliceMask { pipes: pipe_nodes, peers: splice_peers };
        let planned = plan_bounded::<MAX_NODES, MAX_EDGES>(
            &self.nodes,
            &self.edges,
            caps,
            mask,
            vectored_cont,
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
}

impl<'e, S: KernelSource> GraphOp<'e, S> {
    /// The kind stored in the operation's [`CompletionCookie`](crate::cookie::CompletionCookie).
    pub(crate) const fn cookie_kind(&self) -> SyscallOpKind {
        match self {
            Self::Syscall(op) => op.kind(),
            Self::ReadSeekable { .. } | Self::ReadOpened { .. } => SyscallOpKind::Read,
            Self::RecvSequential { .. } | Self::StreamItem { .. } => SyscallOpKind::Recv,
            Self::WriteSeekable { .. } => SyscallOpKind::Write,
            Self::SendSequential { .. } => SyscallOpKind::Send,
        }
    }

    /// The registered descriptors named by this node, for flight counting.
    pub(crate) const fn registrations(&self) -> [Option<ResourceId<'e>>; 2] {
        match self {
            Self::StreamItem { .. } | Self::ReadOpened { .. } => [None, None],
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
/// `recv_sequential`, `write_seekable`, `send_sequential`) and a single
/// descriptor handoff (`open_seekable`, `read_opened`). The operations stay
/// the caller's until the graph is submitted: dropping an unsubmitted graph
/// drops them, buffers included, as dropping an unsubmitted operation does.
///
/// ```
/// use core::time::Duration;
///
/// use charon::buf::Heap;
/// use charon::graph::OpGraph;
/// use charon::op::{SocketDomain, SocketType, SyscallOp};
///
/// let socket = || SyscallOp::Socket {
///     domain: SocketDomain::Ipv4,
///     kind: SocketType::Stream,
///     setup: None,
/// };
/// // a and b run together; c starts once both have succeeded. A timeout
/// // goes last: one that expires ends the operations after it.
/// let graph = OpGraph::<Heap>::build(|g| {
///     let a = g.add(socket(), &[])?;
///     let b = g.add(socket(), &[])?;
///     g.add(SyscallOp::Timeout { duration: Duration::from_millis(3) }, &[a, b])?;
///     Ok::<_, charon::engine::Rejected<'_, '_, Heap>>(())
/// })
/// .expect("three nodes fit");
/// assert_eq!(graph.len(), 3);
/// assert_eq!(graph.shape().edges().len(), 2);
/// ```
#[derive(Debug)]
pub struct OpGraph<'e, S: KernelSource> {
    shape: Shape,
    /// One per node of `shape`, in the same order.
    ops: heapless::Vec<GraphOp<'e, S>, MAX_NODES>,
}

/// Branded builder passed to the closure of [`OpGraph::build`] and
/// [`OpGraph::build_with`].
#[derive(Debug)]
pub struct OpBuilder<'g, 'e, S: KernelSource> {
    shape: GraphBuilder<'g>,
    ops: heapless::Vec<GraphOp<'e, S>, MAX_NODES>,
}

impl<'g, 'e, S: KernelSource> OpBuilder<'g, 'e, S> {
    /// Number of nodes added so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether no node has been added yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    fn push_handoff<P: PortKind>(
        &mut self,
        node_op: NodeOp,
        op: GraphOp<'e, S>,
        fixed_edges: &[(u16, Port, EdgeKind)],
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, P>, Error> {
        let dst = self.shape.check(fixed_edges, after)?;
        self.ops.push(op).map_err(|_| Error::new(ErrorKind::Busy))?;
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
    pub fn add(
        &mut self,
        op: SyscallOp<'e, 'static, S>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Rejected<'e, 'static, S>> {
        self.add_syscall(op, after)
    }

    fn add_syscall<P: PortKind>(
        &mut self,
        op: SyscallOp<'e, 'static, S>,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, P>, Rejected<'e, 'static, S>> {
        let kind = op.kind();
        if kind == SyscallOpKind::LinkTimeout {
            return Err(Rejected { error: Error::new(ErrorKind::InvalidInput), op });
        }
        if self.ops.is_full() {
            return Err(Rejected { error: Error::new(ErrorKind::Busy), op });
        }
        let dst = match self.shape.check(&[], after) {
            Ok(dst) => dst,
            Err(error) => return Err(Rejected { error, op }),
        };
        // `is_full()` was checked above, so the push cannot fail.
        self.ops.push(GraphOp::Syscall(op)).ok();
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
    /// As for [`Self::add`]. Graph admission requires exactly one open and
    /// one read for this handoff.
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
        let edges = [(file.index, Port::Seekable, EdgeKind::DataHandoff)];
        let dst = match self.shape.check(&edges, after) {
            Ok(dst) => dst,
            Err(error) => return Err((error, buf)),
        };
        self.ops.push(GraphOp::ReadOpened { offset, buf }).ok();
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
        (stream.kind() == crate::stream::StreamKind::Recv)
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
        let mut builder = OpBuilder { shape: GraphBuilder::new(), ops: heapless::Vec::new() };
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
    pub fn ops(&self) -> &[GraphOp<'e, S>] {
        self.ops.as_slice()
    }

    /// Number of nodes in the graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the graph has no node.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// For each node, the mask of nodes that hold its leased intermediate
    /// buffer: the producer itself plus every downstream consumer referencing it.
    #[cfg(test)]
    pub(crate) fn buffer_holders(&self) -> [u64; MAX_NODES] {
        let mut holders = [0_u64; MAX_NODES];
        for (node, op) in self.ops.iter().enumerate() {
            let producer = match *op {
                GraphOp::ReadSeekable { .. }
                | GraphOp::RecvSequential { .. }
                | GraphOp::StreamItem { .. } => node,
                GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. } => {
                    usize::from(source)
                }
                GraphOp::Syscall(_) | GraphOp::ReadOpened { .. } => continue,
            };
            if let Some(slot) = holders.get_mut(producer) {
                *slot |= steps::bit(node);
            }
        }
        holders
    }

    /// The operations, in node order, taking the graph apart.
    #[must_use]
    pub fn into_ops(self) -> heapless::Vec<GraphOp<'e, S>, MAX_NODES> {
        self.ops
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
/// ```compile_fail,E0599
/// # use charon::buf::Heap;
/// # use charon::graph::{BufferPort, NodeId, RepeatBuilder};
/// # use charon::op::SyscallOp;
/// # use core::time::Duration;
/// fn template<'g>(b: &mut RepeatBuilder<'g, '_, Heap>, _item: NodeId<'g, BufferPort>) {
///     b.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[]);
/// }
/// ```
///
/// nor can a write at a fixed offset:
///
/// ```compile_fail,E0599
/// # use charon::buf::Heap;
/// # use charon::graph::{BufferPort, NodeId, RepeatBuilder};
/// # use charon::resource::{Registered, Seekable};
/// fn template<'g, 'e>(
///     b: &mut RepeatBuilder<'g, 'e, Heap>,
///     item: NodeId<'g, BufferPort>,
///     out: Registered<'e, Seekable>,
/// ) {
///     b.write_seekable(out, 0, item, &[]);
/// }
/// ```
///
/// A send of the item to a registered sequential descriptor is what it
/// takes:
///
/// ```
/// # use charon::buf::Heap;
/// # use charon::error::Error;
/// # use charon::graph::{BufferPort, NodeId, RepeatBuilder};
/// # use charon::resource::{Registered, Sequential};
/// fn template<'g, 'e>(
///     b: &mut RepeatBuilder<'g, 'e, Heap>,
///     item: NodeId<'g, BufferPort>,
///     out: Registered<'e, Sequential>,
/// ) -> Result<(), Error> {
///     b.send_sequential(out, item, &[])?;
///     Ok(())
/// }
/// ```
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
        let mut inner = OpBuilder { shape: GraphBuilder::new(), ops: heapless::Vec::new() };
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

    /// One item's graph, as the engine checks and runs it.
    pub(crate) fn instance(&self) -> OpGraph<'e, S> {
        let mut ops = heapless::Vec::new();
        // At most `MAX_NODES` nodes: the item and one per sink.
        ops.push(GraphOp::StreamItem { stream: self.stream }).ok();
        for &sink in &self.sinks {
            ops.push(GraphOp::SendSequential { stream: sink, source: 0 }).ok();
        }
        OpGraph { shape: self.shape.clone(), ops }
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
/// ```compile_fail,E0599
/// fn twice(ticket: charon::graph::RepeatTicket<'_>) {
///     let _copy = ticket.clone();
/// }
/// ```
///
/// It is branded with its engine, so another engine cannot cancel it:
///
/// ```compile_fail
/// use charon::buf::Heap;
/// use charon::engine::{Config, Engine};
/// use charon::graph::RepeatTicket;
/// use charon::process::ProcessControlBlock;
/// static PCB: ProcessControlBlock = ProcessControlBlock::new();
/// fn mix(ticket: RepeatTicket<'_>) {
///     Engine::<Heap>::scope(&PCB, &Config::default(), |inner| {
///         inner.cancel_repeat(ticket);
///     })
///     .ok();
/// }
/// ```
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

fn plan_bounded<const N: usize, const E: usize>(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    caps: PlanCaps,
    mask: SpliceMask,
    vectored_cont: u64,
) -> BoundedPlan<N, E> {
    if nodes.is_empty() {
        return BoundedPlan {
            nodes: FixedList::new(EMPTY_PLANNED_NODE),
            edges: FixedList::new(EMPTY_EDGE),
            outcome_map: FixedList::new(EMPTY_TARGET),
        };
    }

    let stats = EdgeStats::<N>::collect::<E>(nodes, edges);
    let plan_state = lower_nodes::<N>(nodes, &stats, caps, mask, vectored_cont);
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
            try_defer_forward(nodes, i, node.op, stats, &defer_from, caps, mask)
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
        NodeOp::Syscall(SyscallOpKind::Read) if caps.vectored_read => {
            Some((SyscallOpKind::Read, NodeOp::Readv))
        }
        NodeOp::Syscall(SyscallOpKind::Write) if caps.vectored_write => {
            Some((SyscallOpKind::Write, NodeOp::Writev))
        }
        NodeOp::Syscall(SyscallOpKind::ReadDirect) if caps.vectored_read_direct => {
            Some((SyscallOpKind::ReadDirect, NodeOp::ReadvDirect))
        }
        NodeOp::Syscall(SyscallOpKind::WriteDirect) if caps.vectored_write_direct => {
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
fn try_defer_forward<const N: usize>(
    nodes: &[GraphNode],
    i: usize,
    op_i: NodeOp,
    stats: &EdgeStats<N>,
    defer_from: &[Option<(u16, NodeOp)>],
    caps: PlanCaps,
    mask: SpliceMask,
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
    let sink = stats.seq_in_tls.get(consumer).copied().unwrap_or(KernelTls::Off);
    let splice_ok = mask.allows(i, consumer);
    let fused_op = match_rewrite(op_i, consumer_op, caps, sink, splice_ok)?;
    Some((consumer_u16, fused_op))
}

/// Capabilities inspected during [`Shape::plan`].
///
/// Kernel TLS is not here: it belongs to each descriptor
/// ([`KernelTls`] on [`NodeOp::SequentialSource`]), not to the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent capability flags matching Engine::supports queries"
)]
pub struct PlanCaps {
    /// Whether in-kernel `splice(2)` is active.
    pub has_splice: bool,
    /// Whether in-kernel `copy_file_range(2)` is active.
    pub has_copy_file_range: bool,
    /// Whether `CpuBound` task fusion is enabled.
    pub cpu_bound: bool,
    /// Whether linear contiguous reads may merge into [`NodeOp::Readv`].
    pub vectored_read: bool,
    /// Whether linear contiguous writes may merge into [`NodeOp::Writev`].
    pub vectored_write: bool,
    /// Whether linear contiguous direct reads may merge into [`NodeOp::ReadvDirect`].
    pub vectored_read_direct: bool,
    /// Whether linear contiguous direct writes may merge into [`NodeOp::WritevDirect`].
    pub vectored_write_direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequiredCap {
    Splice,
    CopyFileRange,
    /// The consumer's own descriptor encrypts with kernel TLS.
    KtlsTxSink,
    CpuBound,
}

impl RequiredCap {
    /// `sink` is the kernel TLS state of the consumer's descriptor node
    /// ([`EdgeStats::seq_in_tls`]).
    const fn is_available(self, caps: PlanCaps, sink: KernelTls, splice_ok: bool) -> bool {
        match self {
            Self::Splice => caps.has_splice && splice_ok,
            Self::CopyFileRange => caps.has_copy_file_range,
            Self::KtlsTxSink => matches!(sink, KernelTls::Tx),
            Self::CpuBound => caps.cpu_bound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FusedOpKind {
    Splice,
    CopyFileRange,
    SendSequential,
    FusedCpuTransform,
}

impl FusedOpKind {
    const fn preserves_buffer_output(self) -> bool {
        match self {
            Self::FusedCpuTransform => true,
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
const REWRITE_RULES: [RewriteRule; 6] = [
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
        let mut seq_in_plain = [false; N];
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
                && let (Some(any), Some(plain)) = (
                    seq_in_any.get_mut(usize::from(edge.dst)),
                    seq_in_plain.get_mut(usize::from(edge.dst)),
                )
            {
                *any = true;
                *plain |= !matches!(
                    nodes.get(usize::from(edge.src)).map(|node| node.op),
                    Some(NodeOp::SequentialSource { tls: KernelTls::Tx })
                );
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
            let plain = seq_in_plain.get(i).copied().unwrap_or(true);
            if any && !plain { KernelTls::Tx } else { KernelTls::Off }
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
mod tests {
    use core::num::NonZeroU32;
    use core::time::Duration;

    use super::*;
    use crate::buf::Heap;

    fn wait(ms: u64) -> SyscallOp<'static, 'static, Heap> {
        SyscallOp::Timeout { duration: Duration::from_millis(ms) }
    }

    type Refusal = Rejected<'static, 'static, Heap>;

    #[test]
    fn a_full_graph_hands_the_operation_back() {
        let graph = OpGraph::build(|g| {
            for _ in 0..MAX_NODES {
                g.add(wait(1), &[])?;
            }
            let refused = g.add(wait(7), &[]).expect_err("full");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            core::assert_matches!(refused.op, SyscallOp::Timeout { duration } if duration.as_millis() == 7
            );
            assert_eq!(g.len(), MAX_NODES);
            Ok::<_, Refusal>(())
        })
        .expect("64 nodes fit");
        assert_eq!(graph.len(), MAX_NODES);
        assert_eq!(graph.shape().len(), MAX_NODES);
    }

    #[test]
    fn a_link_timeout_is_refused_and_returned() {
        let graph = OpGraph::build(|g| {
            let first = g.add(wait(1), &[])?;
            let link = SyscallOp::LinkTimeout { duration: Duration::from_millis(3) };
            let refused = g.add(link, &[first]).expect_err("no chain");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(refused.op, SyscallOp::LinkTimeout { .. });
            assert_eq!(g.len(), 1);
            Ok::<_, Refusal>(())
        })
        .expect("one node");
        assert_eq!(graph.shape().edges().len(), 0);
    }

    #[test]
    fn too_many_edges_change_nothing() {
        let graph = OpGraph::build(|g| {
            let mut nodes = heapless::Vec::<_, 9>::new();
            for _ in 0..9 {
                nodes.push(g.add(wait(1), &[])?).ok();
            }
            // Each node after all nine adds 9 edges: 28 fit in 256, a 29th
            // does not.
            for _ in 0..28 {
                g.add(wait(1), &nodes)?;
            }
            let (count, edges) = (g.len(), g.shape.edge_count());
            let refused = g.add(wait(2), &nodes).expect_err("too many edges");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!((g.len(), g.shape.edge_count()), (count, edges));
            // Room for a node with fewer edges remains.
            g.add(wait(3), &nodes[..1])?;
            Ok::<_, Refusal>(())
        })
        .expect("graph");
        assert_eq!(graph.len(), 9 + 28 + 1);
        assert_eq!(graph.shape().edges().len(), 28 * 9 + 1);
        assert_eq!(graph.ops().len(), graph.shape().len());
    }

    #[test]
    fn a_closure_error_is_propagated() {
        let failed = OpGraph::<Heap>::build(|g| {
            g.add(wait(1), &[]).map_err(|refused| refused.error)?;
            Err(Error::new(ErrorKind::TimedOut))
        });
        assert_eq!(
            failed.map(|graph| graph.len()).map_err(|error| error.kind()),
            Err(ErrorKind::TimedOut)
        );
    }

    #[test]
    fn empty_graph_plans_to_empty() {
        let graph = Shape::build(|_| Ok(())).expect("empty build");
        assert!(graph.is_empty());
        assert_eq!(graph.len(), 0);
        let planned = graph.plan(&PlanCaps {
            has_splice: true,
            has_copy_file_range: true,
            cpu_bound: true,
            ..PlanCaps::default()
        });
        assert!(planned.is_empty());
        assert_eq!(planned.original_len(), 0);
        assert!(planned.resolve_outcomes(&[]).expect("empty outcomes").is_empty());
    }

    #[test]
    fn fuse_read_send_into_splice_with_descriptors_and_stream_order() {
        let (graph, (r1_idx, s1_idx, r2_idx, s2_idx)) = Shape::build_with(|b| {
            let file = b.seekable_source(&[])?;
            let sock = b.sequential_source(KernelTls::Off, &[])?;
            let r1 = b.read_from_seekable(file, Ownership::Intermediate, &[])?;
            let r2 = b.read_from_seekable(file, Ownership::Intermediate, &[])?;
            let s1 = b.send_to_sequential(sock, r1, Ownership::Intermediate, &[])?;
            let s2 =
                b.send_to_sequential_after_stream(sock, r2, s1, Ownership::Intermediate, &[])?;
            Ok((r1.index(), s1.index(), r2.index(), s2.index()))
        })
        .expect("valid graph");

        let caps = PlanCaps { has_splice: true, ..PlanCaps::default() };
        let planned = graph.plan(&caps);

        // file(0), sock(1), splice1(2), splice2(3)
        assert_eq!(planned.len(), 4);
        assert_eq!(planned.nodes()[0].op, NodeOp::SeekableSource);
        assert_eq!(planned.nodes()[1].op, NodeOp::SequentialSource { tls: KernelTls::Off });
        assert_eq!(planned.nodes()[2].op, NodeOp::Splice);
        assert_eq!(planned.nodes()[3].op, NodeOp::Splice);

        assert_eq!(
            planned.outcome_target(usize::from(r1_idx)),
            Some(OutcomeTarget::FromFused { planned_node: 2, role: FusedRole::Producer })
        );
        assert_eq!(
            planned.outcome_target(usize::from(s1_idx)),
            Some(OutcomeTarget::FromFused { planned_node: 2, role: FusedRole::Consumer })
        );
        assert_eq!(
            planned.outcome_target(usize::from(r2_idx)),
            Some(OutcomeTarget::FromFused { planned_node: 3, role: FusedRole::Producer })
        );
        assert_eq!(
            planned.outcome_target(usize::from(s2_idx)),
            Some(OutcomeTarget::FromFused { planned_node: 3, role: FusedRole::Consumer })
        );

        assert!(planned.edges().iter().all(|e| e.src < e.dst));
        assert!(planned.edges().contains(&GraphEdge {
            src: 2,
            dst: 3,
            port: Port::NoData,
            kind: EdgeKind::StreamOrder,
        }));

        let outcomes = [
            TerminalOutcome::Completed(0),
            TerminalOutcome::Completed(0),
            TerminalOutcome::Completed(4096),
            TerminalOutcome::Canceled(CancelEffect::Partial(NonZeroU32::new(128).expect("nz"))),
        ];
        let resolved = planned.resolve_outcomes(&outcomes).expect("resolved");
        assert_eq!(resolved.len(), graph.len());
        assert_eq!(resolved[usize::from(r1_idx)], TerminalOutcome::Completed(4096));
        assert_eq!(resolved[usize::from(s1_idx)], TerminalOutcome::Completed(4096));
        // The producer handed on the 128 bytes the canceled splice moved.
        assert_eq!(resolved[usize::from(r2_idx)], TerminalOutcome::Completed(128));
        assert_eq!(
            resolved[usize::from(s2_idx)],
            TerminalOutcome::Canceled(CancelEffect::Partial(NonZeroU32::new(128).expect("nz")))
        );
    }

    #[test]
    fn all_four_rewrite_rules_and_disabled_controls() {
        let graph = Shape::build(|b| {
            // Rule 1: ReadSeekable -> SendSequential
            let r1 = b.read_seekable(Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(r1, Ownership::Intermediate, &[])?;
            // Rule 2: ReadSeekable -> WriteSeekable
            let r2 = b.read_seekable(Ownership::Intermediate, &[])?;
            let _ = b.write_seekable(r2, Ownership::Intermediate, &[])?;
            // Rule 3: AeadEncrypt -> SendSequential on a kTLS descriptor
            let src = b.buffer_source(Ownership::Observed, &[])?;
            let tls = b.sequential_source(KernelTls::Tx, &[])?;
            let enc = b.aead_encrypt(src, Ownership::Intermediate, &[])?;
            let _ = b.send_to_sequential(tls, enc, Ownership::Intermediate, &[])?;
            // Rule 4: CpuTransform -> CpuTransform (consumer observed!)
            let t1 = b.cpu_transform(TransformKind::Compress, src, Ownership::Intermediate, &[])?;
            let _ = b.cpu_transform(TransformKind::Hash, t1, Ownership::Observed, &[])?;
            Ok(())
        })
        .expect("graph");

        // Control: no plan capabilities -> only the kTLS rule, which rests
        // on the descriptor, fuses: 10 nodes lower to 9.
        let unoptimized = graph.plan(&PlanCaps::default());
        assert_eq!(unoptimized.len(), 9);

        // All capabilities enabled -> 4 fusions, 10 nodes lower to 6 nodes.
        let optimized = graph.plan(&PlanCaps {
            has_splice: true,
            has_copy_file_range: true,
            cpu_bound: true,
            ..PlanCaps::default()
        });
        assert_eq!(optimized.len(), 6);
        assert_eq!(optimized.nodes()[0].op, NodeOp::Splice);
        assert_eq!(optimized.nodes()[1].op, NodeOp::CopyFileRange);
        assert_eq!(
            optimized.nodes()[2].op,
            NodeOp::BufferSource { ownership: Ownership::Observed }
        );
        assert_eq!(optimized.nodes()[3].op, NodeOp::SequentialSource { tls: KernelTls::Tx });
        assert_eq!(
            optimized.nodes()[4].op,
            NodeOp::SendSequential { ownership: Ownership::Intermediate }
        );
        assert_eq!(
            optimized.nodes()[5].op,
            NodeOp::FusedCpuTransform {
                first: TransformKind::Compress,
                second: TransformKind::Hash,
                ownership: Ownership::Observed,
            }
        );
    }

    /// kTLS is the descriptor's, not the plan's: of two encrypted sends in
    /// one graph, only the one on a `KernelTls::Tx` descriptor drops its
    /// encryption; the one on a plain socket, and one with no descriptor
    /// node, keep it.
    #[test]
    fn ktls_rewrite_follows_each_descriptor() {
        let graph = Shape::build(|b| {
            let data = b.buffer_source(Ownership::Observed, &[])?;
            let tls = b.sequential_source(KernelTls::Tx, &[])?;
            let plain = b.sequential_source(KernelTls::Off, &[])?;
            let enc_tls = b.aead_encrypt(data, Ownership::Intermediate, &[])?;
            let _ = b.send_to_sequential(tls, enc_tls, Ownership::Intermediate, &[])?;
            let enc_plain = b.aead_encrypt(data, Ownership::Intermediate, &[])?;
            let _ = b.send_to_sequential(plain, enc_plain, Ownership::Intermediate, &[])?;
            let enc_bare = b.aead_encrypt(data, Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(enc_bare, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("graph");
        let caps = PlanCaps {
            has_splice: true,
            has_copy_file_range: true,
            cpu_bound: true,
            ..PlanCaps::default()
        };
        let planned = graph.plan(&caps);
        assert_eq!(planned.len(), graph.len() - 1, "only the kTLS send fuses");
        let encrypts = planned
            .nodes()
            .iter()
            .filter(|node| matches!(node.op, NodeOp::AeadEncrypt { .. }))
            .count();
        assert_eq!(encrypts, 2, "the plain and the bare send keep their encryption");
    }

    /// The consumer keeps the fused outcome; the producer
    /// reports the bytes it handed on, so a partial transfer completes for
    /// it, and an outcome with no known count is passed through.
    #[test]
    fn fused_outcome_is_mapped_per_role() {
        let n = NonZeroU32::new(7).expect("7");
        let error = Error::new(ErrorKind::BrokenPipe);
        let cases = [
            (TerminalOutcome::Completed(9), TerminalOutcome::Completed(9)),
            (
                TerminalOutcome::Failed { error, effect: FailureEffect::Partial(n) },
                TerminalOutcome::Completed(7),
            ),
            (TerminalOutcome::Canceled(CancelEffect::Partial(n)), TerminalOutcome::Completed(7)),
            (
                TerminalOutcome::Failed {
                    error,
                    effect: FailureEffect::PartialLoss { transferred: 3, lost: n },
                },
                TerminalOutcome::Completed(10),
            ),
            (
                TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred: 2, lost: n }),
                TerminalOutcome::Completed(9),
            ),
            (
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect },
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect },
            ),
            (
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain },
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain },
            ),
            (
                TerminalOutcome::Canceled(CancelEffect::NoEffect),
                TerminalOutcome::Canceled(CancelEffect::NoEffect),
            ),
            (
                TerminalOutcome::Canceled(CancelEffect::Committed),
                TerminalOutcome::Canceled(CancelEffect::Committed),
            ),
            (
                TerminalOutcome::Canceled(CancelEffect::Uncertain),
                TerminalOutcome::Canceled(CancelEffect::Uncertain),
            ),
        ];
        for (fused, producer) in cases {
            assert_eq!(map_fused_outcome(fused, FusedRole::Consumer), fused);
            assert_eq!(map_fused_outcome(fused, FusedRole::Producer), producer, "{fused:?}");
        }
    }

    #[test]
    fn observed_and_fanout_buffers_are_never_elided() {
        let graph = Shape::build(|b| {
            // Observed producer cannot fuse.
            let r_obs = b.read_seekable(Ownership::Observed, &[])?;
            let _ = b.send_sequential(r_obs, Ownership::Intermediate, &[])?;
            // Observed consumer cannot fuse into Splice/CopyFileRange/kTLS.
            let r_int = b.read_seekable(Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(r_int, Ownership::Observed, &[])?;
            // Fan-out intermediate buffer (2 consumers) cannot fuse.
            let r_fan = b.read_seekable(Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(r_fan, Ownership::Intermediate, &[])?;
            let _ = b.write_seekable(r_fan, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("graph");

        let planned = graph.plan(&PlanCaps {
            has_splice: true,
            has_copy_file_range: true,
            cpu_bound: true,
            ..PlanCaps::default()
        });
        assert_eq!(planned.len(), graph.len());
    }

    #[test]
    fn dependency_sandwich_blocks_unsafe_deferral_and_keeps_topological_order() {
        // Node 0 -> Node 1 (Dependency), Node 0 -> Node 2 (Buffer).
        // Deferring 0 to 2 would violate 0 -> 1, so planner must decline fusion.
        let graph = Shape::build(|b| {
            let r = b.read_seekable(Ownership::Intermediate, &[])?;
            let _mid = b.barrier(&[r.as_dep()])?;
            let _send = b.send_sequential(r, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("graph");

        let planned = graph.plan(&PlanCaps { has_splice: true, ..PlanCaps::default() });
        assert_eq!(planned.len(), 3);
        assert!(planned.edges().iter().all(|e| e.src < e.dst));
    }

    #[test]
    fn capacity_limits_reject_transactionally() {
        let err = Shape::build(|b| {
            for _ in 0..=MAX_NODES {
                b.barrier(&[])?;
            }
            Ok(())
        })
        .expect_err("exceeded MAX_NODES");
        assert_eq!(err.kind(), ErrorKind::Busy);

        // Edge limit check leaves builder state intact on failure.
        let graph = Shape::build(|b| {
            let root = b.barrier(&[])?;
            let deps = [root; 16];
            while b.barrier(&deps).is_ok() {}
            assert_eq!(b.barrier(&deps).expect_err("edge limit").kind(), ErrorKind::Busy);
            // Adding a zero-edge node still works if node_count < MAX_NODES.
            assert!(b.node_count() < MAX_NODES);
            assert!(b.edge_count() <= MAX_EDGES);
            Ok(())
        })
        .expect("recovered cleanly");
        assert!(graph.edges().len() <= MAX_EDGES);
    }

    #[test]
    fn resolve_outcomes_rejects_mismatched_lengths() {
        let graph = Shape::build(|b| {
            let r = b.read_seekable(Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(r, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("graph");
        let planned = graph.plan(&PlanCaps { has_splice: true, ..PlanCaps::default() });
        assert_eq!(planned.len(), 1);
        assert_eq!(planned.resolve_outcome(0, &[]), None);
        assert_eq!(
            planned.resolve_outcomes(&[]).expect_err("wrong len").kind(),
            ErrorKind::InvalidInput
        );
        let failed = TerminalOutcome::Failed {
            error: Error::new(ErrorKind::BrokenPipe),
            effect: FailureEffect::NoEffect,
        };
        assert_eq!(planned.resolve_outcomes(&[failed]).expect("ok").as_slice(), &[failed, failed]);
    }

    #[test]
    fn repeat_template_records_its_targets_and_refuses_what_cannot_run() {
        use crate::stream::{StreamKind, StreamRunning, StreamTicket};

        let recv = StreamTicket::<StreamRunning>::new(3, 1, StreamKind::Recv);
        let accept = StreamTicket::<StreamRunning>::new(4, 1, StreamKind::Accept);
        let a = Registered::<Sequential>::new(ResourceId::new(0, 1));
        let b = Registered::<Sequential>::new(ResourceId::new(1, 1));
        let two = NonZero::new(2).expect("nonzero");

        let graph = RepeatGraph::<Heap>::build(&recv, two, |item, t| {
            let first = t.send_sequential(a, item, &[])?;
            t.send_sequential(b, item, &[])?;
            t.send_sequential(a, item, &[first])?;
            Ok::<_, Error>(())
        })
        .expect("build");
        assert_eq!(graph.len(), 4);
        let instance = graph.instance();
        assert_eq!(instance.ops()[0].cookie_kind(), SyscallOpKind::Recv);
        assert!(
            matches!(instance.ops()[3], GraphOp::SendSequential { stream, source: 0 } if stream == a)
        );
        assert!(
            matches!(instance.ops()[2], GraphOp::SendSequential { stream, source: 0 } if stream == b)
        );
        assert_eq!(graph.stream(), recv.id());
        assert_eq!(graph.in_flight(), two);
        assert_eq!(graph.target_mask(), 0b11, "two distinct descriptors");
        let targets: Vec<_> = (0..5).map(|node| graph.sink_target(node)).collect();
        assert_eq!(targets, [None, Some(0), Some(1), Some(0), None], "a's sinks share one target");
        assert_eq!(graph.shape().edges().len(), 4, "three data edges, one order edge");
        assert_eq!(instance.shape(), graph.shape());

        let drain =
            RepeatGraph::<Heap>::build(&recv, two, |_, _| Ok::<_, Error>(())).expect("drain");
        assert_eq!((drain.len(), drain.target_mask()), (1, 0), "a template without sinks");

        let refused = |stream, in_flight| {
            RepeatGraph::<Heap>::build(stream, in_flight, |_, _| Ok::<_, Error>(())).map(|_| ())
        };
        let invalid = Err(Error::new(ErrorKind::InvalidInput));
        assert_eq!(refused(&accept, two), invalid, "an accept stream has no bytes to send");
        let above = NonZero::new(MAX_REPEAT_IN_FLIGHT + 1).expect("nonzero");
        assert_eq!(refused(&recv, above), invalid);
        let most = NonZero::new(MAX_REPEAT_IN_FLIGHT).expect("nonzero");
        assert_eq!(refused(&recv, most), Ok(()));

        let full = RepeatGraph::<Heap>::build(&recv, two, |item, t| {
            for _ in 1..MAX_NODES {
                t.send_sequential(a, item, &[])?;
            }
            assert_eq!(t.send_sequential(b, item, &[]), Err(Error::new(ErrorKind::Busy)));
            assert_eq!(t.targets.len(), 1, "a refused sink adds no target");
            Ok::<_, Error>(())
        })
        .expect("full");
        assert_eq!(full.len(), MAX_NODES);
        assert_eq!(full.instance().len(), MAX_NODES);
    }

    #[test]
    fn handoff_op_graph_shapes_match_planner_fusion_and_reject_bad_offsets() {
        let file = Registered::<Seekable>::new(ResourceId::new(0, 1));
        let other = Registered::<Seekable>::new(ResourceId::new(1, 1));
        let stream = Registered::<Sequential>::new(ResourceId::new(2, 1));

        // 1. ReadSeekable -> WriteSeekable fuses into CopyFileRange.
        let copy_graph = OpGraph::<Heap>::build(|g| {
            let buf = g.read_seekable(file, 0, 32, &[])?;
            let _ = g.write_seekable(other, 8, buf, &[])?;
            Ok::<_, Error>(())
        })
        .expect("copy graph");
        let planned_copy =
            copy_graph.shape().plan(&PlanCaps { has_copy_file_range: true, ..PlanCaps::default() });
        assert_eq!(planned_copy.len(), 1);
        assert_eq!(planned_copy.nodes()[0].op, NodeOp::CopyFileRange);
        assert_eq!(copy_graph.buffer_holders()[..2], [0b11, 0]);
        assert_eq!(copy_graph.into_ops().len(), 2);

        // 2. ReadSeekable -> SendSequential fuses into Splice, keeping StreamOrder.
        let splice_graph = OpGraph::<Heap>::build(|g| {
            let r1 = g.read_seekable(file, 0, 16, &[])?;
            let s1 = g.send_sequential(stream, r1, &[])?;
            let r2 = g.read_seekable(file, 16, 16, &[])?;
            let _ = g.send_sequential_after_stream(stream, r2, s1, &[])?;
            Ok::<_, Error>(())
        })
        .expect("splice graph");
        let planned_splice =
            splice_graph.shape().plan(&PlanCaps { has_splice: true, ..PlanCaps::default() });
        assert_eq!(planned_splice.len(), 2);
        assert_eq!(planned_splice.nodes()[0].op, NodeOp::Splice);
        assert_eq!(planned_splice.nodes()[1].op, NodeOp::Splice);
        assert!(planned_splice.edges().contains(&GraphEdge {
            src: 0,
            dst: 1,
            port: Port::NoData,
            kind: EdgeKind::StreamOrder,
        }));

        // 3. Fan-out holders and offset validation (transactionally unchanged on error).
        let graph = OpGraph::<Heap>::build(|g| {
            let err = g.read_seekable(file, u64::MAX, 4, &[]).expect_err("offset > i64::MAX");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(g.is_empty());
            let r = g.read_seekable(file, 0, 8, &[])?;
            let bad = g.write_seekable(other, 1_u64 << 63_u32, r, &[]).expect_err("past i64::MAX");
            assert_eq!(bad.kind(), ErrorKind::InvalidInput);
            assert_eq!(g.len(), 1);
            let _ = g.write_seekable(other, 0, r, &[])?;
            let _ = g.send_sequential(stream, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("fanout graph");
        assert_eq!(graph.len(), 3);
        assert_eq!(graph.buffer_holders()[..3], [0b111, 0, 0]);
        assert_eq!(graph.ops().len(), 3);
    }

    #[test]
    fn splice_rules_fuse_all_sequential_variants_only_with_eligible_pipe_mask() {
        let caps = PlanCaps { has_splice: true, ..PlanCaps::default() };

        // RecvSequential -> WriteSeekable and RecvSequential -> SendSequential fuse when eligible.
        let recv_to_file = Shape::build(|b| {
            let r = b.recv_sequential(Ownership::Intermediate, &[])?;
            let _ = b.write_seekable(r, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("shape");
        let fused_to_file = recv_to_file.plan_for_engine(caps, 0b01, 0b11, 0);
        assert_eq!(fused_to_file.len(), 1);
        assert_eq!(fused_to_file.nodes()[0].op, NodeOp::Splice);

        let recv_to_send = Shape::build(|b| {
            let r = b.recv_sequential(Ownership::Intermediate, &[])?;
            let _ = b.send_sequential(r, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("shape");
        let fused_to_stream = recv_to_send.plan_for_engine(caps, 0b10, 0b11, 0);
        assert_eq!(fused_to_stream.len(), 1);
        assert_eq!(fused_to_stream.nodes()[0].op, NodeOp::Splice);

        // Mixed graph:
        // - nodes 0->1: file -> socket (peers=0b11, pipes=0 -> no pipe, stays 2 nodes)
        // - nodes 2->3: file -> pipe (peers=0b1100, pipes=0b1000 -> fuses into Splice)
        // - nodes 4->5: pipe -> device (pipes=0b10000, node 5 missing from peers -> stays 2 nodes)
        let mixed = Shape::build(|b| {
            let r0 = b.read_seekable(Ownership::Intermediate, &[])?;
            let _s1 = b.send_sequential(r0, Ownership::Intermediate, &[])?;
            let r2 = b.read_seekable(Ownership::Intermediate, &[])?;
            let _s3 = b.send_sequential(r2, Ownership::Intermediate, &[])?;
            let r4 = b.recv_sequential(Ownership::Intermediate, &[])?;
            let _s5 = b.send_sequential(r4, Ownership::Intermediate, &[])?;
            Ok(())
        })
        .expect("mixed");
        let pipe_nodes = 0b01_1000;
        let splice_peers = 0b01_1111;
        let planned = mixed.plan_for_engine(caps, pipe_nodes, splice_peers, 0);
        assert_eq!(planned.len(), 5);
        core::assert_matches!(
            planned.nodes().iter().map(|n| n.op).collect::<Vec<_>>().as_slice(),
            [
                NodeOp::ReadSeekable { .. },
                NodeOp::SendSequential { .. },
                NodeOp::Splice,
                NodeOp::RecvSequential { .. },
                NodeOp::SendSequential { .. },
            ]
        );
    }

    #[test]
    fn linear_read_write_chains_merge_up_to_max_iov() {
        let linear_reads = Shape::build(|b| {
            let r0 = b.add_syscall(SyscallOpKind::Read, &[])?;
            let r1 = b.add_syscall(SyscallOpKind::Read, &[r0])?;
            let _r2 = b.add_syscall(SyscallOpKind::Read, &[r1])?;
            Ok(())
        })
        .expect("shape");

        let unmerged = linear_reads.plan(&PlanCaps::default());
        assert_eq!(unmerged.len(), 3);
        core::assert_matches!(unmerged.nodes()[0].op, NodeOp::Syscall(SyscallOpKind::Read));

        let caps = PlanCaps { vectored_read: true, vectored_write: true, ..PlanCaps::default() };
        let merged = linear_reads.plan(&caps);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.nodes()[0].op, NodeOp::Readv);
        assert_eq!(
            merged.outcome_map(),
            &[
                OutcomeTarget::FromVectored { planned_node: 0, member_index: 0 },
                OutcomeTarget::FromVectored { planned_node: 0, member_index: 1 },
                OutcomeTarget::FromVectored { planned_node: 0, member_index: 2 },
            ]
        );

        // Non-linear fan-out and mixed ops must never merge.
        let branching = Shape::build(|b| {
            let w0 = b.add_syscall(SyscallOpKind::Write, &[])?;
            let _w1 = b.add_syscall(SyscallOpKind::Write, &[w0])?;
            let _side = b.add_syscall(SyscallOpKind::Timeout, &[w0])?;
            Ok(())
        })
        .expect("branch");
        assert_eq!(branching.plan(&caps).len(), 3);

        // Stream-order dependency must never be collapsed.
        let stream_ordered = Shape::build(|b| {
            let r0 = b.add_syscall(SyscallOpKind::Read, &[])?;
            let _r1 = b.add_syscall_after(SyscallOpKind::Read, &[r0], &[r0])?;
            Ok(())
        })
        .expect("stream");
        assert_eq!(stream_ordered.plan(&caps).len(), 2);

        // Chains exceeding MAX_IOV chunk at MAX_IOV with edge 0 -> 1 preserved.
        let long = Shape::build(|b| {
            let mut prev = b.add_syscall(SyscallOpKind::Read, &[])?;
            for _ in 1..20 {
                prev = b.add_syscall(SyscallOpKind::Read, &[prev])?;
            }
            Ok(())
        })
        .expect("long");
        let chunked = long.plan(&caps);
        assert_eq!(chunked.len(), 2);
        assert_eq!(chunked.nodes()[0].op, NodeOp::Readv);
        assert_eq!(chunked.nodes()[1].op, NodeOp::Readv);
        assert_eq!(chunked.edges().len(), 1);
        assert_eq!(chunked.edges()[0].src, 0);
        assert_eq!(chunked.edges()[0].dst, 1);

        let direct_chain = Shape::build(|b| {
            let r0 = b.add_syscall(SyscallOpKind::ReadDirect, &[])?;
            let r1 = b.add_syscall(SyscallOpKind::ReadDirect, &[r0])?;
            let w0 = b.add_syscall(SyscallOpKind::WriteDirect, &[r1])?;
            let _w1 = b.add_syscall(SyscallOpKind::WriteDirect, &[w0])?;
            Ok(())
        })
        .expect("direct chain");
        let dcaps = PlanCaps {
            vectored_read_direct: true,
            vectored_write_direct: true,
            ..PlanCaps::default()
        };
        let dmerged = direct_chain.plan_for_engine(dcaps, u64::MAX, u64::MAX, 0b1010);
        assert_eq!(dmerged.len(), 2);
        assert_eq!(dmerged.nodes()[0].op, NodeOp::ReadvDirect);
        assert_eq!(dmerged.nodes()[1].op, NodeOp::WritevDirect);
    }

    #[test]
    fn split_vectored_outcome_distributes_and_validates() {
        assert_eq!(VectoredLinks::new(&[]).expect_err("empty").kind(), ErrorKind::InvalidInput);
        assert_eq!(
            VectoredLinks::new(&[1; MAX_IOV + 1]).expect_err("too long").kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            VectoredLinks::new(&[4, 0]).expect_err("zero seg").kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            VectoredLinks::new(&[u32::MAX, 1]).expect_err("sum overflow").kind(),
            ErrorKind::InvalidInput
        );

        let links = VectoredLinks::new(&[4, 3, 5]).expect("valid");
        assert_eq!(
            links.split_outcome(TerminalOutcome::Completed(12)).as_slice(),
            &[
                TerminalOutcome::Completed(4),
                TerminalOutcome::Completed(3),
                TerminalOutcome::Completed(5),
            ]
        );
        // Short EOF on segment 1 zeros segment 2.
        assert_eq!(
            links.split_outcome(TerminalOutcome::Completed(5)).as_slice(),
            &[
                TerminalOutcome::Completed(4),
                TerminalOutcome::Completed(1),
                TerminalOutcome::Completed(0),
            ]
        );
        // Partial failure finishes prefix, reports partial on middle, NoEffect on tail.
        let partial_err = TerminalOutcome::Failed {
            error: Error::new(ErrorKind::Other),
            effect: FailureEffect::Partial(NonZeroU32::new(6).expect("nz")),
        };
        assert_eq!(
            links.split_outcome(partial_err).as_slice(),
            &[
                TerminalOutcome::Completed(4),
                TerminalOutcome::Failed {
                    error: Error::new(ErrorKind::Other),
                    effect: FailureEffect::Partial(NonZeroU32::new(2).expect("nz")),
                },
                TerminalOutcome::Failed {
                    error: Error::new(ErrorKind::Other),
                    effect: FailureEffect::NoEffect,
                },
            ]
        );
        // Zero-effect cancel reports NoEffect on all members.
        assert_eq!(
            links.split_outcome(TerminalOutcome::Canceled(CancelEffect::NoEffect)).as_slice(),
            &[TerminalOutcome::Canceled(CancelEffect::NoEffect); 3]
        );
    }
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use core::num::NonZeroU32;

    use super::*;

    /// Maximum node count explored by Kani proofs: 3 nodes covers every 2-node
    /// fusion rule alongside a third node (producer, consumer, barrier,
    /// fan-out, fan-in, or sandwich), while keeping fixed stack arrays and CBMC
    /// bounds small (`plan_bounded` is parameterized over `<N, E>`).
    const KANI_MAX_NODES: usize = 3;

    /// Maximum edge count explored by Kani proofs: up to 4 arbitrary `src < dst`
    /// edges covers buffer handoffs alongside descriptor, fan-out/fan-in,
    /// dependency-sandwich, and stream-order edges.
    const KANI_MAX_EDGES: usize = 4;

    fn any_ownership() -> Ownership {
        if kani::any() { Ownership::Observed } else { Ownership::Intermediate }
    }

    fn any_transform() -> TransformKind {
        match kani::any::<u8>() {
            0 => TransformKind::Copy,
            1 => TransformKind::Compress,
            2 => TransformKind::Decompress,
            _ => TransformKind::Hash,
        }
    }

    fn any_caps() -> PlanCaps {
        PlanCaps {
            has_splice: kani::any(),
            has_copy_file_range: kani::any(),
            cpu_bound: kani::any(),
            vectored_read: kani::any(),
            vectored_write: kani::any(),
            vectored_read_direct: kani::any(),
            vectored_write_direct: kani::any(),
        }
    }

    fn any_vectored_mask() -> u64 {
        u64::from(kani::any::<u8>())
    }

    fn any_splice_mask() -> SpliceMask {
        SpliceMask { pipes: u64::from(kani::any::<u8>()), peers: u64::from(kani::any::<u8>()) }
    }

    fn any_error() -> Error {
        let kind = match kani::any::<u8>() {
            0 => ErrorKind::BrokenPipe,
            1 => ErrorKind::InvalidInput,
            2 => ErrorKind::Interrupted,
            _ => ErrorKind::Other,
        };
        Error::new(kind)
    }

    fn any_outcome() -> TerminalOutcome {
        let nonzero = NonZeroU32::new(kani::any()).unwrap_or(NonZeroU32::MIN);
        match kani::any::<u8>() {
            0 => TerminalOutcome::Completed(kani::any()),
            1 => TerminalOutcome::Canceled(CancelEffect::NoEffect),
            2 => TerminalOutcome::Canceled(CancelEffect::Partial(nonzero)),
            3 => TerminalOutcome::Canceled(CancelEffect::PartialLoss {
                transferred: kani::any(),
                lost: nonzero,
            }),
            4 => TerminalOutcome::Canceled(CancelEffect::Committed),
            5 => TerminalOutcome::Canceled(CancelEffect::Uncertain),
            6 => TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::NoEffect },
            7 => TerminalOutcome::Failed {
                error: any_error(),
                effect: FailureEffect::Partial(nonzero),
            },
            8 => TerminalOutcome::Failed {
                error: any_error(),
                effect: FailureEffect::PartialLoss { transferred: kani::any(), lost: nonzero },
            },
            _ => TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::Uncertain },
        }
    }

    fn any_non_fused_op() -> NodeOp {
        let ownership = any_ownership();
        match kani::any::<u8>() {
            0 => NodeOp::SeekableSource,
            1 => NodeOp::SequentialSource {
                tls: if kani::any() { KernelTls::Tx } else { KernelTls::Off },
            },
            2 => NodeOp::BufferSource { ownership },
            3 => NodeOp::ReadSeekable { ownership },
            4 => NodeOp::WriteSeekable { ownership },
            5 => NodeOp::SendSequential { ownership },
            6 => NodeOp::RecvSequential { ownership },
            7 => NodeOp::AeadEncrypt { ownership },
            8 => NodeOp::CpuTransform { kind: any_transform(), ownership },
            9 => NodeOp::Splice,
            10 => NodeOp::CopyFileRange,
            11 => {
                let index: usize = kani::any_where(|&i| i < SyscallOpKind::COUNT);
                NodeOp::Syscall(SyscallOpKind::ALL[index])
            }
            _ => NodeOp::Barrier,
        }
    }

    /// Constructs an arbitrary topologically ordered `(nodes, len, edges, edge_count)`
    /// tuple up to `KANI_MAX_NODES` and `KANI_MAX_EDGES`. Allowing arbitrary
    /// `src < dst` edges across all five `(Port, EdgeKind)` pairs produces a
    /// strict superset of graphs constructible via `GraphBuilder` (without
    /// dynamic allocation or drop loops).
    fn any_valid_graph() -> ([GraphNode; KANI_MAX_NODES], usize, [GraphEdge; KANI_MAX_EDGES], usize)
    {
        const _: () = assert!(KANI_MAX_NODES == 3);
        let len: usize = kani::any_where(|&l| l <= KANI_MAX_NODES);
        let edge_count: usize = kani::any_where(|&c| c <= KANI_MAX_EDGES && (len > 1 || c == 0));

        let nodes: [GraphNode; KANI_MAX_NODES] = core::array::from_fn(|_| {
            let op = any_non_fused_op();
            GraphNode { op, output_port: op.output_port() }
        });

        let edges: [GraphEdge; KANI_MAX_EDGES] = core::array::from_fn(|idx| {
            if idx < edge_count {
                let (src, dst): (u16, u16) = match kani::any::<u8>() {
                    0 => (0, 1),
                    1 => (0, 2),
                    _ => (1, 2),
                };
                kani::assume(usize::from(dst) < len);
                let (port, kind) = match kani::any::<u8>() {
                    0 => (Port::NoData, EdgeKind::Dependency),
                    1 => (Port::NoData, EdgeKind::StreamOrder),
                    2 => (Port::Buffer, EdgeKind::DataHandoff),
                    3 => (Port::Seekable, EdgeKind::DescriptorHandoff),
                    _ => (Port::Sequential, EdgeKind::DescriptorHandoff),
                };
                GraphEdge { src, dst, port, kind }
            } else {
                EMPTY_EDGE
            }
        });

        (nodes, len, edges, edge_count)
    }

    fn contains_edge(edges: &FixedList<GraphEdge, KANI_MAX_EDGES>, target: GraphEdge) -> bool {
        for i in 0..KANI_MAX_EDGES {
            if edges.get(i) == Some(&target) {
                return true;
            }
        }
        false
    }

    /// Any original node marked `Observed` (caller gets its buffer back) is
    /// never elided into a fused node that drops its output.
    #[kani::proof]
    #[kani::unwind(8)]
    fn rewrite_preserves_caller_observed_outputs() {
        let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
        let nodes = &node_buf[..len];
        let edges = &edge_buf[..edge_count];
        let caps = any_caps();
        let mask = any_splice_mask();
        let vectored = any_vectored_mask();
        let planned =
            plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored);

        for orig_idx in 0..KANI_MAX_NODES {
            let Some(&orig_node) = nodes.get(orig_idx) else {
                break;
            };
            if !orig_node.op.is_observed() {
                continue;
            }
            let target = planned.outcome_map.get(orig_idx).copied().expect("target exists");
            match target {
                OutcomeTarget::Direct(p_idx) => {
                    let p_node = planned.nodes.get(usize::from(p_idx)).copied().expect("p_node");
                    assert_eq!(p_node.op, orig_node.op);
                    assert!(p_node.op.is_observed());
                    assert_eq!(p_node.output_port, orig_node.output_port);
                }
                OutcomeTarget::FromFused { planned_node, role } => {
                    // The elided producer never has `Observed` ownership.
                    assert_eq!(role, FusedRole::Consumer);
                    let p_node =
                        planned.nodes.get(usize::from(planned_node)).copied().expect("p_node");
                    assert!(p_node.op.is_observed());
                    assert_eq!(p_node.output_port, Port::Buffer);
                    assert!(matches!(p_node.op, NodeOp::FusedCpuTransform { .. }));
                }
                OutcomeTarget::FromVectored { .. } => {
                    panic!("vectored merge never consumes an observed intermediate node");
                }
            }
        }
    }

    /// Every original node `0..orig_len` maps to a valid planned node index
    /// `< planned.nodes.len()`, every planned node comes from 1 direct, 2 fused,
    /// or `2..=MAX_IOV` vectored original nodes, and outcome resolution maps
    /// planned completions back 1-to-1.
    #[kani::proof]
    #[kani::unwind(8)]
    fn fused_outcomes_map_one_to_one() {
        let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
        let nodes = &node_buf[..len];
        let edges = &edge_buf[..edge_count];
        let caps = any_caps();
        let mask = any_splice_mask();
        let vectored = any_vectored_mask();
        let planned =
            plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored);

        let orig_len = nodes.len();
        let plan_len = planned.nodes.len();
        assert!(plan_len <= orig_len);
        assert_eq!(planned.outcome_map.len(), orig_len);

        let mut producer_count = [0_u8; KANI_MAX_NODES];
        let mut consumer_count = [0_u8; KANI_MAX_NODES];
        let mut direct_count = [0_u8; KANI_MAX_NODES];
        let mut vectored_count = [0_u8; KANI_MAX_NODES];
        let mut vectored_mask = [0_u16; KANI_MAX_NODES];

        for orig_idx in 0..KANI_MAX_NODES {
            if orig_idx >= orig_len {
                break;
            }
            let target = planned.outcome_map.get(orig_idx).copied().expect("in range");
            let p_idx = usize::from(target.planned_node());
            assert!(p_idx < plan_len);
            match target {
                OutcomeTarget::Direct(_) => {
                    direct_count[p_idx] = direct_count[p_idx].saturating_add(1);
                }
                OutcomeTarget::FromFused { role: FusedRole::Producer, .. } => {
                    producer_count[p_idx] = producer_count[p_idx].saturating_add(1);
                }
                OutcomeTarget::FromFused { role: FusedRole::Consumer, .. } => {
                    consumer_count[p_idx] = consumer_count[p_idx].saturating_add(1);
                }
                OutcomeTarget::FromVectored { member_index, .. } => {
                    assert!(usize::from(member_index) < KANI_MAX_NODES);
                    let bit = 1_u16 << member_index;
                    assert_eq!(vectored_mask[p_idx] & bit, 0);
                    vectored_mask[p_idx] |= bit;
                    vectored_count[p_idx] = vectored_count[p_idx].saturating_add(1);
                }
            }
        }

        for p_idx in 0..KANI_MAX_NODES {
            if p_idx >= plan_len {
                break;
            }
            let vc = vectored_count[p_idx];
            let is_direct = direct_count[p_idx] == 1
                && producer_count[p_idx] == 0
                && consumer_count[p_idx] == 0
                && vc == 0;
            let is_fused = direct_count[p_idx] == 0
                && producer_count[p_idx] == 1
                && consumer_count[p_idx] == 1
                && vc == 0;
            let is_vectored = direct_count[p_idx] == 0
                && producer_count[p_idx] == 0
                && consumer_count[p_idx] == 0
                && (2..=MAX_IOV).contains(&usize::from(vc))
                && vectored_mask[p_idx] == (1_u16 << vc) - 1
                && matches!(
                    planned.nodes.get(p_idx).map(|node| node.op),
                    Some(
                        NodeOp::Readv | NodeOp::Writev | NodeOp::ReadvDirect | NodeOp::WritevDirect
                    )
                );
            assert!(matches!(
                (is_direct, is_fused, is_vectored),
                (true, false, false) | (false, true, false) | (false, false, true)
            ));
        }

        let all_outcomes: [TerminalOutcome; KANI_MAX_NODES] =
            core::array::from_fn(|_| any_outcome());
        let outcome_slice = &all_outcomes[..plan_len];
        let resolved = resolve_outcomes_into::<KANI_MAX_NODES>(
            planned.outcome_map.as_slice(),
            plan_len,
            outcome_slice,
        )
        .expect("valid length");
        assert_eq!(resolved.len(), orig_len);

        for orig_idx in 0..KANI_MAX_NODES {
            if orig_idx >= orig_len {
                break;
            }
            let target = planned.outcome_map.get(orig_idx).copied().expect("in range");
            let fused = outcome_slice[usize::from(target.planned_node())];
            // Direct nodes and consumers keep the planned outcome; a
            // producer reports the bytes it handed on.
            let expected = match (target, fused) {
                (
                    OutcomeTarget::FromFused { role: FusedRole::Producer, .. },
                    TerminalOutcome::Failed { effect: FailureEffect::Partial(n), .. }
                    | TerminalOutcome::Canceled(CancelEffect::Partial(n)),
                ) => TerminalOutcome::Completed(n.get()),
                (
                    OutcomeTarget::FromFused { role: FusedRole::Producer, .. },
                    TerminalOutcome::Failed {
                        effect: FailureEffect::PartialLoss { transferred, lost },
                        ..
                    }
                    | TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred, lost }),
                ) => TerminalOutcome::Completed(transferred.saturating_add(lost.get())),
                _ => fused,
            };
            assert_eq!(resolved.get(orig_idx).copied(), Some(expected));
            assert_eq!(
                resolve_outcome_at(
                    planned.outcome_map.as_slice(),
                    plan_len,
                    orig_idx,
                    outcome_slice
                ),
                Some(expected)
            );
        }
    }

    /// Every edge in `planned` satisfies `src < dst`, and stream-order
    /// dependencies are never reversed or dropped.
    #[kani::proof]
    #[kani::unwind(8)]
    fn plan_preserves_topological_order() {
        let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
        let nodes = &node_buf[..len];
        let edges = &edge_buf[..edge_count];
        let caps = any_caps();
        let mask = any_splice_mask();
        let vectored = any_vectored_mask();
        let planned =
            plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored);

        for i in 0..KANI_MAX_EDGES {
            let Some(&edge) = planned.edges.get(i) else {
                break;
            };
            assert!(edge.src < edge.dst);
            assert!(usize::from(edge.dst) < planned.nodes.len());
        }

        for i in 0..KANI_MAX_EDGES {
            let Some(&orig_edge) = edges.get(i) else {
                break;
            };
            let psrc = planned
                .outcome_map
                .get(usize::from(orig_edge.src))
                .copied()
                .expect("src")
                .planned_node();
            let pdst = planned
                .outcome_map
                .get(usize::from(orig_edge.dst))
                .copied()
                .expect("dst")
                .planned_node();
            if orig_edge.kind == EdgeKind::StreamOrder {
                assert!(psrc < pdst);
                assert!(contains_edge(
                    &planned.edges,
                    GraphEdge {
                        src: psrc,
                        dst: pdst,
                        port: orig_edge.port,
                        kind: EdgeKind::StreamOrder,
                    },
                ));
            } else if psrc != pdst {
                assert!(psrc < pdst);
                assert!(contains_edge(
                    &planned.edges,
                    GraphEdge { src: psrc, dst: pdst, port: orig_edge.port, kind: orig_edge.kind },
                ));
            }
        }
    }

    /// kTLS is per descriptor: an `AeadEncrypt` is elided
    /// into a send only if every `Sequential` input of that send comes
    /// from a `SequentialSource` with `KernelTls::Tx`, and it has one.
    #[kani::proof]
    #[kani::unwind(8)]
    fn encryption_is_dropped_only_on_a_ktls_descriptor() {
        let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
        let nodes = &node_buf[..len];
        let edges = &edge_buf[..edge_count];
        let caps = any_caps();
        let mask = any_splice_mask();
        let vectored = any_vectored_mask();
        let planned =
            plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored);

        for producer in 0..KANI_MAX_NODES {
            let Some(&node) = nodes.get(producer) else {
                break;
            };
            if !matches!(node.op, NodeOp::AeadEncrypt { .. }) {
                continue;
            }
            let target = planned.outcome_map.get(producer).copied().expect("target");
            let OutcomeTarget::FromFused { planned_node, .. } = target else {
                continue;
            };
            // The consumer fused with it is the other original node mapped
            // to the same planned node.
            let mut tx_inputs = 0_u8;
            let mut plain_inputs = 0_u8;
            for consumer in 0..KANI_MAX_NODES {
                if consumer == producer || consumer >= len {
                    continue;
                }
                let other = planned.outcome_map.get(consumer).copied().expect("target");
                if other.planned_node() != planned_node {
                    continue;
                }
                for e in 0..KANI_MAX_EDGES {
                    let Some(&edge) = edges.get(e) else {
                        break;
                    };
                    if usize::from(edge.dst) != consumer || edge.port != Port::Sequential {
                        continue;
                    }
                    let source = nodes.get(usize::from(edge.src)).expect("src").op;
                    if source == (NodeOp::SequentialSource { tls: KernelTls::Tx }) {
                        tx_inputs = tx_inputs.saturating_add(1);
                    } else {
                        plain_inputs = plain_inputs.saturating_add(1);
                    }
                }
            }
            assert!(tx_inputs > 0 && plain_inputs == 0);
        }
    }

    /// Every fusion into `NodeOp::Splice` requires `caps.has_splice`, at least
    /// one pipe endpoint, and splice eligibility on both endpoints.
    #[kani::proof]
    #[kani::unwind(8)]
    fn splice_fusion_requires_eligible_endpoints() {
        let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
        let nodes = &node_buf[..len];
        let edges = &edge_buf[..edge_count];
        let caps = any_caps();
        let mask = any_splice_mask();
        let vectored = any_vectored_mask();
        let planned =
            plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored);

        for producer in 0..KANI_MAX_NODES {
            if producer >= len {
                break;
            }
            let OutcomeTarget::FromFused { planned_node, role: FusedRole::Producer } =
                planned.outcome_map.get(producer).copied().expect("target")
            else {
                continue;
            };
            let p_node = planned.nodes.get(usize::from(planned_node)).copied().expect("p_node");
            if p_node.op != NodeOp::Splice {
                continue;
            }
            let mut found_consumer = None;
            for c in 0..KANI_MAX_NODES {
                if c < len
                    && c != producer
                    && planned.outcome_map.get(c).copied()
                        == Some(OutcomeTarget::FromFused {
                            planned_node,
                            role: FusedRole::Consumer,
                        })
                {
                    found_consumer = Some(c);
                }
            }
            let consumer = found_consumer.expect("fused consumer");
            assert!(caps.has_splice);
            let p_bit = steps::bit(producer);
            let c_bit = steps::bit(consumer);
            assert_ne!(mask.pipes & (p_bit | c_bit), 0);
            assert_ne!(mask.peers & p_bit, 0);
            assert_ne!(mask.peers & c_bit, 0);
        }
    }

    /// Splitting a vectored outcome sequentially across segments conserves
    /// every transferred byte (and any loss), never exceeds a segment's
    /// requested length, and leaves trailing segments zeroed on short results.
    #[kani::proof]
    #[kani::unwind(8)]
    fn vectored_outcomes_conserve_bytes_and_bounds() {
        const KANI_MAX_VEC: usize = 4;
        let outcome = any_outcome();
        let count: usize = kani::any_where(|&n| (1..=KANI_MAX_VEC).contains(&n));
        let raw_lens: [u32; KANI_MAX_VEC] = core::array::from_fn(|_| kani::any());
        let mut total_req = 0_u32;
        for seg_len in raw_lens.iter().take(count) {
            kani::assume(*seg_len > 0);
            let Some(sum) = total_req.checked_add(*seg_len) else {
                return;
            };
            total_req = sum;
        }
        let segments = &raw_lens[..count];
        let links = VectoredLinks::new(segments).expect("valid segments");
        let split = links.split_outcome(outcome);
        assert_eq!(split.len(), count);
        assert_eq!(split, split_vectored_outcome(outcome, segments));

        let mut sum_transferred = 0_u32;
        let mut sum_lost = 0_u32;
        let mut ended_early = false;
        for (i, &seg_len) in segments.iter().enumerate() {
            let seg_out = split.get(i).copied().expect("segment outcome");
            let seg_t = seg_out.transferred();
            assert!(seg_t <= seg_len);
            if ended_early {
                assert_eq!(seg_t, 0);
            }
            if seg_t < seg_len {
                ended_early = true;
            }
            sum_transferred = sum_transferred.checked_add(seg_t).expect("bounded");
            sum_lost = sum_lost.checked_add(seg_out.lost()).expect("bounded");
        }
        assert_eq!(sum_transferred, outcome.transferred().min(total_req));
        assert_eq!(sum_lost, outcome.lost());
    }
}
