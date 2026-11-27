use super::*;

#[cfg(kqueue)]
#[test]
fn unsupported_advice_returns_the_buffer_intact() {
    for backends in ALL {
        let slab = advice_slab(rustix::param::page_size());
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"lethe");
            let error = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed })
                .expect_err("no zeroing advice");
            assert_eq!(error.error.kind(), ErrorKind::Unsupported);
            let SyscallOp::MemAdvise { buf, .. } = error.op else { panic!("operation changed") };
            assert_eq!(buf.as_slice(), b"lethe");
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }
}

#[cfg(kqueue)]
#[test]
fn supported_kinds_follow_the_kqueue_configuration() {
    use SyscallOpKind as K;

    let pool = [
        K::Read,
        K::Write,
        K::Readv,
        K::Writev,
        K::ReadDirect,
        K::WriteDirect,
        K::ReadvDirect,
        K::WritevDirect,
        K::FsSync,
        K::OpenAt,
        K::Close,
        K::Statx,
        K::UnlinkAt,
        K::RenameAt,
        K::MkdirAt,
        K::Socket,
        K::Bind,
        K::Shutdown,
        K::MemCopy,
        K::Transfer,
        K::MemAdvise,
        K::AsyncCancel,
        K::RawFcntl,
        #[cfg(target_os = "freebsd")]
        K::CopyFileRange,
    ];
    let kqueue = [K::Accept, K::AcceptMultishot, K::Connect, K::Recv, K::Timeout];
    let quirks = Quirks::DNS_MAY_BLOCK | Quirks::LAZY_COMMIT | Quirks::SIGNAL_WAIT_MAY_BLOCK;
    for (backends, buffers, quirks) in [
        (POOL, 0, Quirks::empty()),
        (KQUEUE, 0, Quirks::empty()),
        (POOL, 4, quirks),
        (KQUEUE, 4, quirks),
    ] {
        let cfg = config(backends).with_stream_buffers(buffers).with_quirks(quirks);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), backends);
            let readiness = backends == KQUEUE;
            for kind in K::ALL {
                let supported = pool.contains(&kind)
                    || (cfg!(target_vendor = "apple") && kind == K::Fallocate)
                    || (readiness && kqueue.contains(&kind))
                    || (readiness && buffers != 0 && kind == K::RecvMultishot)
                    || (readiness
                        && kind == K::Send
                        && cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal)))
                    || (readiness
                        && kind == K::SendMsg
                        && cfg!(any(target_os = "freebsd", darwin_msg_nosignal)))
                    || (readiness
                        && kind == K::RecvMsg
                        && cfg!(any(target_os = "freebsd", target_os = "macos")))
                    || (readiness
                        && kind == K::SendHandles
                        && cfg!(any(target_os = "freebsd", darwin_msg_nosignal)))
                    || (readiness && kind == K::RecvHandles && cfg!(target_os = "freebsd"))
                    || (readiness
                        && kind == K::SignalWait
                        && (!cfg!(target_vendor = "apple")
                            || quirks.contains(Quirks::SIGNAL_WAIT_MAY_BLOCK)))
                    || (readiness
                        && kind == K::WatchVnode
                        && cfg!(any(target_os = "freebsd", target_os = "macos")))
                    || (quirks.contains(Quirks::DNS_MAY_BLOCK) && kind == K::ResolveDns)
                    || (quirks.contains(Quirks::LAZY_COMMIT) && kind == K::VmCommit);
                assert_eq!(engine.supports(kind), supported, "{backends:?} {quirks:?} {kind:?}");
            }
        })
        .expect("engine");
    }
}

#[cfg(kqueue)]
#[test]
fn lazy_commit_requires_the_opt_in_and_cannot_decommit() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let op = SyscallOp::VmCommit { range: granules(id, 0, 1) };
            let rejected = engine.submit(op).expect_err("lazy commit needs the opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(!reservation.is_committed(0));
        })
        .expect("engine");

        let config = config(backends).with_quirks(Quirks::LAZY_COMMIT);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            let id = engine.register_reservation(&reservation).expect("register again");
            let range = granules(id, 0, 1);
            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            let rejected = engine.submit(SyscallOp::VmDecommit { range }).expect_err("no route");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(reservation.is_committed(0));
        })
        .expect("engine");
    }
}

#[cfg(kqueue)]
#[test]
fn a_socket_to_file_bounce_reports_loss_and_returns_its_buffer() {
    use crate::resource::Sequential;

    let cfg = config(KQUEUE).with_handoff_buffers(1).with_handoff_buffer_size(4);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let scratch = Scratch::new("bounce");
        let path = scratch.path.join("data");
        std::fs::write(&path, b"original").expect("create");
        let file = std::fs::File::open(&path).expect("open read-only");
        let id = engine.register_as::<Seekable>(file).expect("register");
        let (socket, peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let from = engine.register_as::<Sequential>(socket).expect("socket");

        // An empty socket holds the only bounce buffer. Refusal must leave
        // both registered endpoints available for the original transfer.
        let op = || SyscallOp::Transfer {
            from: Endpoint::Sequential(from),
            to: Endpoint::Seekable { file: id, offset: 0 },
            len: 8,
        };
        let _ticket = engine.submit(op()).expect("one bounce fits");
        let refused = engine.submit(op()).expect_err("no second handoff buffer");
        assert_eq!(refused.error.kind(), ErrorKind::Busy);
        assert_eq!(engine.in_flight(), 1);
        put(&peer, b"lost");
        let done = only(engine);
        let TerminalOutcome::Failed { error, .. } = done.outcome else {
            panic!("read-only target: {:?}", done.outcome);
        };
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!((done.outcome.transferred(), done.outcome.lost()), (0, 4));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(engine.handoff_pool.available(), 1);
        assert_eq!(std::fs::read(path).expect("read original"), b"original");
    })
    .expect("engine");
}
