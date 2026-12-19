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
        3 => TransformKind::Hash,
        _ => TransformKind::Checksum,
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

fn any_ktls_mask() -> KtlsMask {
    KtlsMask { tx: u64::from(kani::any::<u8>()), rx: u64::from(kani::any::<u8>()) }
}

fn any_kernel_tls() -> KernelTls {
    match kani::any::<u8>() {
        0 => KernelTls::Off,
        1 => KernelTls::Tx,
        2 => KernelTls::Rx,
        _ => KernelTls::TxRx,
    }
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
        7 => {
            TerminalOutcome::Failed { error: any_error(), effect: FailureEffect::Partial(nonzero) }
        }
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
        1 => NodeOp::SequentialSource { tls: any_kernel_tls() },
        2 => NodeOp::BufferSource { ownership },
        3 => NodeOp::ReadSeekable { ownership },
        4 => NodeOp::WriteSeekable { ownership },
        5 => NodeOp::SendSequential { ownership },
        6 => NodeOp::RecvSequential { ownership },
        7 => NodeOp::AeadEncrypt { ownership },
        8 => NodeOp::AeadDecrypt { ownership },
        9 => NodeOp::CpuTransform { kind: any_transform(), ownership },
        10 => NodeOp::Splice,
        11 => NodeOp::CopyFileRange,
        12 => {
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
fn any_valid_graph() -> ([GraphNode; KANI_MAX_NODES], usize, [GraphEdge; KANI_MAX_EDGES], usize) {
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
    let ktls = any_ktls_mask();
    let planned =
        plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored, ktls);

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
                let p_node = planned.nodes.get(usize::from(planned_node)).copied().expect("p_node");
                assert!(p_node.op.is_observed());
                assert_eq!(p_node.output_port, Port::Buffer);
                assert!(matches!(
                    p_node.op,
                    NodeOp::FusedCpuTransform { .. } | NodeOp::RecvSequential { .. }
                ));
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
    let ktls = any_ktls_mask();
    let planned =
        plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored, ktls);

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
                Some(NodeOp::Readv | NodeOp::Writev | NodeOp::ReadvDirect | NodeOp::WritevDirect)
            );
        assert!(matches!(
            (is_direct, is_fused, is_vectored),
            (true, false, false) | (false, true, false) | (false, false, true)
        ));
    }

    let all_outcomes: [TerminalOutcome; KANI_MAX_NODES] = core::array::from_fn(|_| any_outcome());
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
            resolve_outcome_at(planned.outcome_map.as_slice(), plan_len, orig_idx, outcome_slice),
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
    let ktls = any_ktls_mask();
    let planned =
        plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored, ktls);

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

/// kTLS is per descriptor and direction: an `AeadEncrypt` is elided into a
/// send only if every `Sequential` input of that send comes from a
/// `SequentialSource` with TX kTLS (`KernelTls::Tx | KernelTls::TxRx`), and
/// it has one (when `KtlsMask::NONE` is passed).
#[kani::proof]
#[kani::unwind(8)]
fn encryption_is_dropped_only_on_a_ktls_descriptor() {
    let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
    let nodes = &node_buf[..len];
    let edges = &edge_buf[..edge_count];
    let caps = any_caps();
    let mask = any_splice_mask();
    let vectored = any_vectored_mask();
    let planned = plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(
        nodes,
        edges,
        caps,
        mask,
        vectored,
        KtlsMask::NONE,
    );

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
                if matches!(source, NodeOp::SequentialSource { tls } if tls.has_tx()) {
                    tx_inputs = tx_inputs.saturating_add(1);
                } else {
                    plain_inputs = plain_inputs.saturating_add(1);
                }
            }
        }
        assert!(tx_inputs > 0 && plain_inputs == 0);
    }
}

/// kTLS RX is independent of TX: an `AeadDecrypt` is elided into a receive
/// only if every `Sequential` input of that receive comes from a
/// `SequentialSource` with RX kTLS (`KernelTls::Rx | KernelTls::TxRx`), and
/// it has one (when `KtlsMask::NONE` is passed).
#[kani::proof]
#[kani::unwind(8)]
fn decryption_is_dropped_only_on_a_ktls_rx_descriptor() {
    let (node_buf, len, edge_buf, edge_count) = any_valid_graph();
    let nodes = &node_buf[..len];
    let edges = &edge_buf[..edge_count];
    let caps = any_caps();
    let mask = any_splice_mask();
    let vectored = any_vectored_mask();
    let planned = plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(
        nodes,
        edges,
        caps,
        mask,
        vectored,
        KtlsMask::NONE,
    );

    for consumer in 0..KANI_MAX_NODES {
        let Some(&node) = nodes.get(consumer) else {
            break;
        };
        if !matches!(node.op, NodeOp::AeadDecrypt { .. }) {
            continue;
        }
        let target = planned.outcome_map.get(consumer).copied().expect("target");
        let OutcomeTarget::FromFused { planned_node, .. } = target else {
            continue;
        };
        let mut rx_inputs = 0_u8;
        let mut plain_inputs = 0_u8;
        for producer in 0..KANI_MAX_NODES {
            if producer == consumer || producer >= len {
                continue;
            }
            let other = planned.outcome_map.get(producer).copied().expect("target");
            if other.planned_node() != planned_node {
                continue;
            }
            for e in 0..KANI_MAX_EDGES {
                let Some(&edge) = edges.get(e) else {
                    break;
                };
                if usize::from(edge.dst) != producer || edge.port != Port::Sequential {
                    continue;
                }
                let source = nodes.get(usize::from(edge.src)).expect("src").op;
                if matches!(source, NodeOp::SequentialSource { tls } if tls.has_rx()) {
                    rx_inputs = rx_inputs.saturating_add(1);
                } else {
                    plain_inputs = plain_inputs.saturating_add(1);
                }
            }
        }
        assert!(rx_inputs > 0 && plain_inputs == 0);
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
    let ktls = any_ktls_mask();
    let planned =
        plan_bounded::<KANI_MAX_NODES, KANI_MAX_EDGES>(nodes, edges, caps, mask, vectored, ktls);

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
                    == Some(OutcomeTarget::FromFused { planned_node, role: FusedRole::Consumer })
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
