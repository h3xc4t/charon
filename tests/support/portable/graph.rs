use super::*;

impl<'g> GraphBuilder<'g> {
    pub(crate) fn add_syscall(
        &mut self,
        kind: SyscallOpKind,
        after: &[NodeId<'g, NoData>],
    ) -> Result<NodeId<'g, NoData>, Error> {
        self.push_node(NodeOp::Syscall(kind), &[], after)
    }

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

impl<S: KernelSource> OpGraph<'_, S> {
    /// For each node, the mask of nodes that hold its leased intermediate
    /// buffer: the producer itself plus every downstream consumer referencing it.
    pub(crate) fn buffer_holders(&self) -> [u64; MAX_NODES] {
        let mut holders = [0_u64; MAX_NODES];
        let mut mark = |idx: usize, node: usize| {
            if let Some(slot) = holders.get_mut(idx) {
                *slot |= steps::bit(node);
            }
        };
        for (node, op) in self.ops.iter().enumerate() {
            match op {
                GraphOp::ReadSeekable { .. }
                | GraphOp::RecvSequential { .. }
                | GraphOp::StreamItem { .. } => mark(node, node),
                GraphOp::WriteSeekable { source, .. } | GraphOp::SendSequential { source, .. } => {
                    mark(usize::from(*source), node);
                }
                #[cfg(feature = "crypto")]
                GraphOp::TlsEncrypt { input: TlsEncryptInput::Handoff(source), .. } => {
                    mark(node, node);
                    mark(usize::from(*source), node);
                }
                #[cfg(feature = "crypto")]
                GraphOp::TlsEncrypt { input: TlsEncryptInput::Buf(_), .. } => mark(node, node),
                #[cfg(feature = "crypto")]
                GraphOp::TlsDecrypt { source, .. } => mark(usize::from(*source), node),
                #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
                GraphOp::Transform { source, op } if op.outputs_buffer() => {
                    mark(usize::from(*source), node);
                    mark(node, node);
                }
                #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
                GraphOp::Transform { source, .. } => mark(usize::from(*source), node),
                GraphOp::Syscall(_)
                | GraphOp::ReadOpened { .. }
                | GraphOp::WriteOpened { .. }
                | GraphOp::RecvAccepted { .. }
                | GraphOp::SendAccepted { .. }
                | GraphOp::ConnectCreated { .. }
                | GraphOp::ReadPiped { .. }
                | GraphOp::WritePiped { .. } => {}
            }
        }
        holders
    }
}
