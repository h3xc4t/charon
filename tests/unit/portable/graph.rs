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
        let s2 = b.send_to_sequential_after_stream(sock, r2, s1, Ownership::Intermediate, &[])?;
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
    assert_eq!(optimized.nodes()[2].op, NodeOp::BufferSource { ownership: Ownership::Observed });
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
    let encrypts =
        planned.nodes().iter().filter(|node| matches!(node.op, NodeOp::AeadEncrypt { .. })).count();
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

    let recv = StreamTicket::<StreamRunning>::new(arbitrary_int::u24::new(3), 1, StreamKind::Recv);
    let accept =
        StreamTicket::<StreamRunning>::new(arbitrary_int::u24::new(4), 1, StreamKind::Accept);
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

    let drain = RepeatGraph::<Heap>::build(&recv, two, |_, _| Ok::<_, Error>(())).expect("drain");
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
    let fused_to_file = recv_to_file.plan_for_engine(caps, 0b01, 0b11, 0, KtlsMask::NONE);
    assert_eq!(fused_to_file.len(), 1);
    assert_eq!(fused_to_file.nodes()[0].op, NodeOp::Splice);

    let recv_to_send = Shape::build(|b| {
        let r = b.recv_sequential(Ownership::Intermediate, &[])?;
        let _ = b.send_sequential(r, Ownership::Intermediate, &[])?;
        Ok(())
    })
    .expect("shape");
    let fused_to_stream = recv_to_send.plan_for_engine(caps, 0b10, 0b11, 0, KtlsMask::NONE);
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
    let planned = mixed.plan_for_engine(caps, pipe_nodes, splice_peers, 0, KtlsMask::NONE);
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
    let dcaps =
        PlanCaps { vectored_read_direct: true, vectored_write_direct: true, ..PlanCaps::default() };
    let dmerged = direct_chain.plan_for_engine(dcaps, u64::MAX, u64::MAX, 0b1010, KtlsMask::NONE);
    assert_eq!(dmerged.len(), 2);
    assert_eq!(dmerged.nodes()[0].op, NodeOp::ReadvDirect);
    assert_eq!(dmerged.nodes()[1].op, NodeOp::WritevDirect);
}

#[test]
fn ktls_tx_and_rx_lower_independently_per_descriptor() {
    let caps = PlanCaps::default();
    let build = |tls: KernelTls| {
        Shape::build(|b| {
            let sock = b.sequential_source(tls, &[])?;
            let plain = b.buffer_source(Ownership::Intermediate, &[])?;
            let enc = b.aead_encrypt(plain, Ownership::Intermediate, &[])?;
            let _send = b.send_to_sequential(sock, enc, Ownership::Intermediate, &[])?;
            let recv = b.recv_from_sequential(sock, Ownership::Intermediate, &[])?;
            let _dec = b.aead_decrypt(recv, Ownership::Observed, &[])?;
            Ok(())
        })
        .expect("tls shape")
    };

    // Off: neither direction fuses (6 nodes).
    let off = build(KernelTls::Off).plan(&caps);
    assert_eq!(off.len(), 6);
    assert!(off.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadEncrypt { .. })));
    assert!(off.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadDecrypt { .. })));

    // TX only: AeadEncrypt + SendSequential fuse, RX stays software (5 nodes).
    let tx_only = build(KernelTls::Tx).plan(&caps);
    assert_eq!(tx_only.len(), 5);
    assert!(!tx_only.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadEncrypt { .. })));
    assert!(tx_only.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadDecrypt { .. })));

    // RX only: RecvSequential + AeadDecrypt fuse, TX stays software (5 nodes).
    let rx_only = build(KernelTls::Rx).plan(&caps);
    assert_eq!(rx_only.len(), 5);
    assert!(rx_only.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadEncrypt { .. })));
    assert!(!rx_only.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadDecrypt { .. })));
    assert!(
        rx_only
            .nodes()
            .iter()
            .any(|n| matches!(n.op, NodeOp::RecvSequential { ownership: Ownership::Observed }))
    );

    // TX + RX: both directions fuse (4 nodes).
    let both = build(KernelTls::TxRx).plan(&caps);
    assert_eq!(both.len(), 4);
    assert!(!both.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadEncrypt { .. })));
    assert!(!both.nodes().iter().any(|n| matches!(n.op, NodeOp::AeadDecrypt { .. })));
}

#[test]
fn split_vectored_outcome_distributes_and_validates() {
    assert_eq!(VectoredLinks::new(&[]).expect_err("empty").kind(), ErrorKind::InvalidInput);
    assert_eq!(
        VectoredLinks::new(&[1; MAX_IOV + 1]).expect_err("too long").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(VectoredLinks::new(&[4, 0]).expect_err("zero seg").kind(), ErrorKind::InvalidInput);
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
