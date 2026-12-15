use super::*;

#[test]
fn graph_handoff_file_to_file() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        let src = scratch_file();
        put(&src, b"acheron-lethe");
        let dst = scratch_file();
        let dst_kept = dst.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let total = engine.handoff_pool.total();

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
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_short_sequential_recv_forwards_actual_bytes() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let total = engine.handoff_pool.total();

        // Socket shorter than `len` forwards only what was received.
        let dst_sock = scratch_file();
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
        let dst_pipe = scratch_file();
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
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_short_file_read_cancels_consumer() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        let src = scratch_file();
        put(&src, b"abc");
        let dst1 = scratch_file();
        let dst1_kept = dst1.try_clone().expect("dup");
        let dst2 = scratch_file();
        let dst2_kept = dst2.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst1 = engine.register_as::<Seekable>(dst1).expect("dst1");
        let dst2 = engine.register_as::<Seekable>(dst2).expect("dst2");
        let total = engine.handoff_pool.total();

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
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_fan_out_shares_buffer_until_all_consumers_end() {
    use crate::resource::{Seekable, Sequential};
    each(&ALL, |engine| {
        let src = scratch_file();
        put(&src, b"fanout");
        let dst1 = scratch_file();
        let dst1_kept = dst1.try_clone().expect("dup");
        let dst2 = scratch_file();
        let dst2_kept = dst2.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst1 = engine.register_as::<Seekable>(dst1).expect("dst1");
        let dst2 = engine.register_as::<Seekable>(dst2).expect("dst2");
        let total = engine.handoff_pool.total();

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
        assert_eq!(engine.handoff_pool.available(), total);
    });

    each(&POLLERS, |engine| {
        let src = scratch_file();
        put(&src, b"hold");
        let dst = scratch_file();
        let dst_kept = dst.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let (pipe_r, pipe_w) = std::io::pipe().expect("pipe");
        fill_nonblocking(&pipe_w);
        let pipe_w = engine.register_as::<Sequential>(OwnedFd::from(pipe_w)).expect("pipe_w");
        let total = engine.handoff_pool.total();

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
            engine.handoff_pool.available(),
            total.saturating_sub(1),
            "buffer stays leased until second consumer finishes"
        );

        let mut drain = vec![0_u8; 1 << 20_u32];
        assert!(rustix::io::read(&pipe_r, &mut drain).expect("drain") > 0);
        let c2 = only(engine);
        assert_eq!(c2.cookie, t_pipe.cookie());
        assert_eq!(c2.outcome, TerminalOutcome::Completed(4));
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_budget_and_size_refusals_return_graph_intact() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    Engine::<Heap>::scope(&PCB, &config(READINESS).with_handoff_buffers(0), |engine| {
        let src = engine.register_as::<Seekable>(scratch_file()).expect("src");
        let (_reader, writer) = std::io::pipe().expect("pipe");
        let pipe = engine.register_as::<Sequential>(writer).expect("pipe");
        let graph = OpGraph::build(|g| {
            let r = g.read_seekable(src, 0, 4, &[])?;
            g.send_sequential(pipe, r, &[])?;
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
        let sock = engine.register_as::<Sequential>(sock).expect("sock");
        let dst = engine.register_as::<Seekable>(scratch_file()).expect("dst");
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

    let cfg = config(READINESS).with_handoff_buffers(1).with_handoff_buffer_size(8);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let src = engine.register_as::<Seekable>(scratch_file()).expect("src");
        let (_reader, writer) = std::io::pipe().expect("pipe");
        let pipe = engine.register_as::<Sequential>(writer).expect("pipe");
        let too_big = OpGraph::build(|g| {
            let r = g.read_seekable(src, 0, 9, &[])?;
            g.send_sequential(pipe, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("too_big");
        let refused = engine.submit_graph(too_big).expect_err("exceeds handoff_buffer_size");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.handoff_pool.available(), 1);

        let two_buffers = OpGraph::build(|g| {
            let r1 = g.read_seekable(src, 0, 4, &[])?;
            let r2 = g.read_seekable(src, 4, 4, &[r1.as_dep()])?;
            g.send_sequential(pipe, r1, &[])?;
            g.send_sequential(pipe, r2, &[])?;
            Ok::<_, Error>(())
        })
        .expect("two_buffers");
        let refused = engine.submit_graph(two_buffers).expect_err("needs 2, only 1");
        assert_eq!(refused.error.kind(), ErrorKind::Busy);
        assert_eq!(refused.graph.len(), 4);
        assert_eq!(engine.handoff_pool.available(), 1);
    })
    .expect("engine");
}

#[test]
fn graph_receive_item_holds_buffer_until_last_consumer() {
    use crate::resource::Sequential;
    use std::io::Write as _;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(1).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let file = scratch_file();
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
                let fallback = engine.stream_pool_available();
                core::cfg_select! {
                    target_os = "linux" => fallback.or_else(|| {
                        engine.drivers.primary().pbuf_ring().map(crate::sys::pbuf::KernelPbufRing::available_count)
                    }),
                    _ => fallback,
                }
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

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (tx, rx) = UnixDatagram::pair().expect("pair");
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let file = scratch_file();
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
    for primary in POLLERS {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let (tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let dst = engine.register_as::<Seekable>(scratch_file()).expect("register");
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

#[test]
fn a_failure_cancels_every_descendant() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let read_only = engine.register(scratch_read_only()).expect("register");
        let graph = OpGraph::build(|g| {
            let fails = g.add(
                SyscallOp::Write { target: read_only.into(), buf: filled(b"x"), offset: Some(0) },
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
            g.add(SyscallOp::Write { target: id.into(), buf: filled(b"c"), offset: Some(2) }, &[])?;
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
fn a_graph_no_backend_runs_comes_back_intact() {
    Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let file = scratch_file();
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

/// Fails node A, whose dependent B the engine ends at once (unless linked
/// on io_uring, where B ends with its own CQE), and reaps only A.
fn reap_only_the_failure<'e>(engine: &mut Engine<'e, Heap>, file: &OwnedFd) -> Ticket<'e, Running> {
    let id = engine.register(file.try_clone().expect("dup")).expect("register");
    let read_only = engine.register(scratch_read_only()).expect("register");
    let graph = OpGraph::build(|g| {
        let fails = g.add(
            SyscallOp::Write { target: read_only.into(), buf: filled(b"x"), offset: Some(0) },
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
    let chains: Option<u64> = core::cfg_select! {
        target_os = "linux" => engine.linked_chains(),
        _ => None,
    };
    if chains.is_none() {
        assert!(engine.graphs.is_empty(), "every node ended");
    }
    dependent
}

#[test]
fn a_dependent_ended_but_not_reaped_completes_once() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let dependent = reap_only_the_failure(engine, &file);
        let cookie = engine.cancel(dependent).cookie();
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (cookie, SKIPPED));
        assert!(engine.wait().expect("wait").is_none(), "exactly one completion");
        assert!(engine.graphs.is_empty(), "every node ended");
    });
    for backends in ALL {
        let file = scratch_file();
        // Leaving the scope ends the dependent once.
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            drop(reap_only_the_failure(engine, &file));
        })
        .expect("engine");
        assert!(file_contents(&file, 1).is_empty(), "{backends:?}");
    }
}

/// With one handoff buffer every lease reuses it: a lease shorter than the
/// one before hands its consumers only the bytes it produced.
#[test]
fn a_reused_handoff_buffer_never_shows_an_earlier_lease() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    // Two consumers keep each read unfused, so the buffer carries it.
    macro_rules! lease {
        ($engine:expr, $src:expr, $a:expr, $b:expr) => {{
            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable($src, 0, 8, &[])?;
                g.write_seekable($a, 0, buf, &[])?;
                g.write_seekable($b, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = $engine.submit_graph(graph).expect("submit");
            outcomes_of(&graph_done($engine, &tickets))
        }};
    }
    for backends in ALL {
        let cfg = config(backends).with_handoff_buffers(1).with_handoff_buffer_size(8);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let kept: Vec<OwnedFd> = (0..5).map(|_| scratch_file()).collect();
            let [d1, d2, d3, d4, d5] = core::array::from_fn(|i| {
                let file = kept.get(i).expect("five").try_clone().expect("dup");
                engine.register_as::<Seekable>(file).expect("dst")
            });
            let full = scratch_file();
            put(&full, b"acheron!");
            let full = engine.register_as::<Seekable>(full).expect("full");
            let short = scratch_file();
            put(&short, b"abc");
            let short = engine.register_as::<Seekable>(short).expect("short");
            let (sock, peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

            let done = TerminalOutcome::Completed(8);
            assert_eq!(lease!(engine, full, d1, d2), [done, done, done]);
            let short_read = lease!(engine, short, d3, d4);
            assert_eq!(short_read, [TerminalOutcome::Completed(3), SKIPPED, SKIPPED]);

            let contents: Vec<Vec<u8>> = kept.iter().map(|f| file_contents(f, 16)).collect();
            assert_eq!(contents, [&b"acheron!"[..], b"acheron!", b"", b"", b""]);
            // The pool-only primary has no sequential receive.
            if !POLLERS.contains(&backends) {
                return;
            }
            put(&peer, b"hi");
            let graph = OpGraph::build(|g| {
                let buf = g.recv_sequential(sock, 8, &[])?;
                g.write_seekable(d5, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("recv graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let received = TerminalOutcome::Completed(2);
            assert_eq!(outcomes_of(&graph_done(engine, &tickets)), [received, received]);

            let contents: Vec<Vec<u8>> = kept.iter().map(|f| file_contents(f, 16)).collect();
            assert_eq!(contents, [&b"acheron!"[..], b"acheron!", b"", b"", b"hi"]);
            assert_eq!(engine.handoff_pool.available(), 1);
        })
        .expect("engine");
    }
}
