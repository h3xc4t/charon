use super::*;

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario: each send kind against the same pair")]
fn sockets_send_and_receive() {
    each(&POLLERS, |engine| {
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        // Waiting for data first exercises readiness, not just a
        // transfer that can happen at once.
        let recv = engine
            .submit(SyscallOp::Recv {
                target: right.as_fd().into(),
                buf: IoBuf::try_heap(8).expect("heap"),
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
                #[cfg(feature = "compression")]
                other @ Done::Transform { .. } => panic!("unexpected completion: {other:?}"),
                #[cfg(feature = "checksum")]
                other @ (Done::Checksum { .. } | Done::HandoffChecksum(_)) => {
                    panic!("unexpected completion: {other:?}")
                }
                #[cfg(feature = "crypto")]
                other @ (Done::Buffer(_)
                | Done::Aead { .. }
                | Done::Hash { .. }
                | Done::TlsRecord { .. }
                | Done::CryptoPair { .. }
                | Done::Kdf { .. }
                | Done::Verify { .. }
                | Done::HandoffDigest(_)) => panic!("unexpected completion: {other:?}"),
                other @ (Done::Read(_)
                | Done::ReadDirect(_)
                | Done::WriteDirect(_)
                | Done::Transfer(_)
                | Done::TransferBuffers { .. }
                | Done::Handoff
                | Done::Write(_)
                | Done::SendMsg(_)
                | Done::RecvMsg { .. }
                | Done::SendZeroCopy(_)
                | Done::SendMsgZeroCopy(_)
                | Done::RecvZeroCopy(_)
                | Done::SendHandles(_)
                | Done::RecvHandles(_)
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
                | Done::SetOption
                | Done::Shutdown
                | Done::WatchVnode(_)
                | Done::PollReady(_)
                | Done::FenceWait
                | Done::OpenAt { .. }
                | Done::Close(_)
                | Done::Statx { .. }
                | Done::MkdirAt(_)
                | Done::UnlinkAt(_)
                | Done::RenameAt { .. }
                | Done::FsSync
                | Done::RawFcntl
                | Done::RawIoctl
                | Done::RawUringCmd(_)
                | Done::Fallocate
                | Done::Truncate
                | Done::SymlinkAt { .. }
                | Done::LinkAt { .. }
                | Done::FileAdvise
                | Done::SyncFileRange
                | Done::GetXattr { .. }
                | Done::SetXattr { .. }
                | Done::FGetXattr { .. }
                | Done::FSetXattr { .. }
                | Done::Splice
                | Done::Tee
                | Done::CopyFileRange
                | Done::Timeout
                | Done::LinkTimeout
                | Done::SignalWait { .. }
                | Done::Pipe(_)
                | Done::WaitChild { .. }
                | Done::Spawn { .. }
                | Done::FutexWait
                | Done::FutexWake
                | Done::PipeConnect
                | Done::PipeDisconnect
                | Done::LockFile
                | Done::UnlockFile
                | Done::SerialControl
                | Done::SerialDrain
                | Done::SerialWait(_)
                | Done::Offload
                | Done::I2cControl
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
                buf: IoBuf::try_heap(8).expect("heap"),
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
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
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address: address.into() })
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
                    buf: IoBuf::try_heap(8).expect("heap"),
                })
                .expect("recv");
            let Done::Recv(buf) = only(engine).done else { panic!("not a receive") };
            assert_eq!(buf.as_slice(), expected);
        }
    });
}

/// A buffer and a stream trade bytes: `Send` and `Recv` on a socket,
/// `Write` and `Read` on a pipe.
#[test]
fn transfer_between_a_buffer_and_a_stream() {
    use crate::resource::Sequential;
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let reader = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
        let writer = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let left = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
        let right = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");
        for (from, to) in [(writer, reader), (left, right)] {
            let done =
                transfer(engine, Endpoint::Buffer(filled(b"obol")), Endpoint::Sequential(from), 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let into = Endpoint::Buffer(IoBuf::try_heap(16).expect("heap"));
            let done = transfer(engine, Endpoint::Sequential(to), into, 16);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            assert_eq!(transferred_bytes(done.done), b"obol");
        }
    });
}

/// A send that moved nothing fails with `NoEffect` and hands the
/// buffer back unchanged: a closed peer is `BrokenPipe`, not a signal.
#[test]
fn a_transfer_to_a_closed_peer_has_no_effect() {
    use crate::resource::Sequential;
    each(&POLLERS, |engine| {
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        // A child that another test forks holds a copy until it calls `exec`.
        right.shutdown(std::net::Shutdown::Both).expect("shutdown");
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

#[test]
fn transfer_bounces_between_file_and_socket() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let file = scratch_file();
        put(&file, b"acheron");
        let file_kept = file.try_clone().expect("dup");
        let file = engine.register_as::<Seekable>(file).expect("file");
        let (sock, peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("socket");
        let total = engine.handoff_pool.total();

        let done =
            transfer(engine, Endpoint::Seekable { file, offset: 2 }, Endpoint::Sequential(sock), 5);
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(take(&peer), b"heron");
        assert_eq!(engine.handoff_pool.available(), total);

        put(&peer, b"styx");
        let done =
            transfer(engine, Endpoint::Sequential(sock), Endpoint::Seekable { file, offset: 0 }, 4);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(file_contents(&file_kept, 7), b"styxron");
        assert_eq!(engine.handoff_pool.available(), total);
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
        let total = engine.handoff_pool.total();

        put(&src_peer, b"charon");
        let done = transfer(engine, Endpoint::Sequential(src), Endpoint::Sequential(dst), 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(6));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(take(&dst_peer), b"charon");
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_file_and_socket() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let file = scratch_file();
        put(&file, b"charon");
        let file_kept = file.try_clone().expect("dup");
        let file = engine.register_as::<Seekable>(file).expect("file");
        let (sock, peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
        let total = engine.handoff_pool.total();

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
        assert_eq!(engine.handoff_pool.available(), total);
    });
}

#[test]
fn graph_handoff_stream_order_preserves_order() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let src = scratch_file();
        put(&src, b"alpha-beta");
        let dst = scratch_file();
        let dst_kept = dst.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let (tx, rx) = UnixStream::pair().expect("pair");
        let tx = engine.register_as::<Sequential>(OwnedFd::from(tx)).expect("tx");
        let rx = engine.register_as::<Sequential>(OwnedFd::from(rx)).expect("rx");
        let total = engine.handoff_pool.total();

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
        assert_eq!(engine.handoff_pool.available(), total);
    });
}
