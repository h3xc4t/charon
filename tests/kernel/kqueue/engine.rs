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
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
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
#[expect(clippy::too_many_lines, reason = "the table enumerates every kqueue-supported operation")]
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
        K::Truncate,
        K::SymlinkAt,
        K::LinkAt,
        K::Socket,
        K::Bind,
        K::Shutdown,
        K::MemCopy,
        K::Transfer,
        K::MemAdvise,
        K::RawFcntl,
        K::Pipe,
        K::Spawn,
        #[cfg(target_os = "freebsd")]
        K::CopyFileRange,
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        K::FileAdvise,
        #[cfg(target_os = "netbsd")]
        K::SyncFileRange,
        #[cfg(bsd_futex)]
        K::FutexWake,
        #[cfg(xattr)]
        K::GetXattr,
        #[cfg(xattr)]
        K::SetXattr,
        #[cfg(xattr)]
        K::FGetXattr,
        #[cfg(xattr)]
        K::FSetXattr,
        #[cfg(feature = "crypto")]
        K::AeadEncrypt,
        #[cfg(feature = "crypto")]
        K::AeadDecrypt,
        #[cfg(feature = "crypto")]
        K::Hash,
        #[cfg(feature = "compression")]
        K::Compress,
        #[cfg(feature = "compression")]
        K::Decompress,
        #[cfg(feature = "checksum")]
        K::Checksum,
        #[cfg(feature = "crypto")]
        K::Mac,
        #[cfg(feature = "crypto")]
        K::Kdf,
        #[cfg(feature = "crypto")]
        K::Sign,
        #[cfg(feature = "crypto")]
        K::Verify,
        #[cfg(feature = "crypto")]
        K::KeyExchange,
        #[cfg(feature = "crypto")]
        K::AsymmetricSeal,
        #[cfg(feature = "crypto")]
        K::AsymmetricOpen,
    ];
    let kqueue = [K::Accept, K::AcceptMultishot, K::Connect, K::Recv, K::Timeout, K::WaitChild];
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
                    || (readiness
                        && buffers != 0
                        && matches!(kind, K::RecvMultishot | K::ReadMultishot))
                    || (readiness
                        && kind == K::Send
                        && cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal)))
                    || (readiness
                        && kind == K::SendMsg
                        && cfg!(any(bsd_dstaddr, darwin_msg_nosignal)))
                    || (readiness
                        && kind == K::RecvMsg
                        && cfg!(any(bsd_dstaddr, target_os = "macos")))
                    || (readiness
                        && kind == K::SendHandles
                        && cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal)))
                    || (readiness && kind == K::RecvHandles && cfg!(not(target_vendor = "apple")))
                    || (readiness
                        && kind == K::SignalWait
                        && (!cfg!(any(target_vendor = "apple", target_os = "openbsd"))
                            || quirks.contains(Quirks::SIGNAL_WAIT_MAY_BLOCK)))
                    || (readiness && kind == K::WatchVnode)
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

#[cfg(kqueue)]
#[test]
fn lazy_commit_and_replacement_decommit_require_separate_opt_ins() {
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
            assert!(!engine.supports(SyscallOpKind::VmDecommit));
            let rejected =
                engine.submit(SyscallOp::VmDecommit { range }).expect_err("needs opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(reservation.is_committed(0));
        })
        .expect("engine");
    }
}

/// A fixed replacement releases only the requested granule. Recommit
/// gets fresh anonymous pages at the same address.
#[cfg(kqueue)]
#[test]
fn kqueue_decommit_replaces_one_granule_and_preserves_its_neighbour() {
    for backends in ALL {
        let reservation = reservation();
        let quirks = Quirks::LAZY_COMMIT | Quirks::DECOMMIT_MAY_LOSE_GRANULES;
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends).with_quirks(quirks), |engine| {
            assert!(engine.supports(SyscallOpKind::VmDecommit));
            let id = engine.register_reservation(&reservation).expect("register");
            assert_eq!(
                change(engine, granules(id, 0, 2), Change::Commit),
                TerminalOutcome::Completed(0),
            );
            let range = granules(id, 0, 1);
            let mut first = IoBuf::new(reservation.take(0).expect("committed"));
            let mut neighbour = IoBuf::new(reservation.take(1).expect("neighbour"));
            first.fill_from(b"old");
            neighbour.fill_from(b"keep");
            let refused = engine.submit(SyscallOp::VmDecommit { range }).expect_err("live slice");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(first.as_slice(), b"old");
            let old_address = first.raw_parts().0.as_ptr().addr();
            drop(first);

            let _ticket = engine.submit(refused.op).expect("decommit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::VmDecommit);
            assert!(reservation.take(0).is_none());
            assert_eq!(neighbour.as_slice(), b"keep");

            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            let first = reservation.take(0).expect("recommitted");
            assert_eq!(first.as_ptr().as_ptr().addr(), old_address);
            // SAFETY: recommit made this owned anonymous page accessible.
            // A fresh anonymous mapping starts with zero-initialized bytes.
            let byte = unsafe { first.as_ptr().as_ptr().read() };
            assert_eq!(byte, 0);
            assert_eq!(neighbour.as_slice(), b"keep");
        })
        .expect("engine");
    }
}

/// A regular file maps into the kernel-only reservation after the
/// caller opts in. Refused inputs preserve the reservation.
#[cfg(kqueue)]
#[test]
fn kqueue_file_mapping_round_trip() {
    use crate::state::KernelOnly;

    const GRANULE: u64 = 1 << 16;
    for backends in ALL {
        let order = crate::slab::GranuleOrder::new(16).expect("order");
        let reservation = Reservation::<KernelOnly>::with_access(order, 2).expect("reserve");
        let file = std::fs::File::from(scratch_file());
        file.set_len(2 * GRANULE).expect("length");
        assert_eq!(rustix::io::pwrite(&file, b"old", GRANULE).expect("seed"), 3);
        let sink = scratch_file();

        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            assert!(!engine.supports(SyscallOpKind::MemMap));
            assert!(!engine.supports(SyscallOpKind::MemUnmap));
            let range = granules(id, 0, 1);
            let op = SyscallOp::MemMap {
                target: file.as_fd().into(),
                offset: GRANULE,
                range,
                vouch: None,
            };
            let refused = engine.submit(op).expect_err("requires opt-in");
            assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        })
        .expect("default engine");

        let cfg = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &cfg, |engine| {
            assert!(engine.supports(SyscallOpKind::MemMap));
            assert!(engine.supports(SyscallOpKind::MemUnmap));
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let readonly = scratch_read_only();
            let socket = stream_socket();
            for (target, offset, expected) in [
                (readonly.as_fd(), 0, ErrorKind::PermissionDenied),
                (file.as_fd(), 1, ErrorKind::InvalidInput),
                (socket.as_fd(), 0, ErrorKind::Unsupported),
            ] {
                let op = SyscallOp::MemMap { target: target.into(), offset, range, vouch: None };
                assert_eq!(engine.submit(op).expect_err("unchecked input").error.kind(), expected);
                assert!(reservation.take(0).is_none());
            }

            let op = SyscallOp::MemMap {
                target: file.as_fd().into(),
                offset: GRANULE,
                range,
                vouch: None,
            };
            let _ticket = engine.submit(op).expect("map");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let mut buf = IoBuf::new(reservation.take(0).expect("mapped"));
            buf.set_len(3);
            let _ticket = engine
                .submit(SyscallOp::Write { target: sink.as_fd().into(), buf, offset: Some(0) })
                .expect("write mapped bytes to sink");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::Write(buf) = done.done else {
                panic!("write buffer");
            };
            let mut bytes = [0; 3];
            assert_eq!(rustix::io::pread(&sink, &mut bytes, 0).expect("read sink"), 3);
            assert_eq!(&bytes, b"old");
            let unmap = engine.submit(SyscallOp::MemUnmap { range }).expect_err("live slice");
            assert_eq!(unmap.error.kind(), ErrorKind::Busy);

            assert_eq!(rustix::io::pwrite(&sink, b"new", 0).expect("change sink"), 3);
            let _ticket = engine
                .submit(SyscallOp::Read {
                    target: sink.as_fd().into(),
                    buf: buf.reset(),
                    offset: Some(0),
                })
                .expect("write through mapping");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
            // OpenBSD has no unified buffer cache: `pread` sees bytes written
            // through a shared mapping only once it is unmapped.
            if !cfg!(target_os = "openbsd") {
                assert_eq!(rustix::io::pread(&file, &mut bytes, GRANULE).expect("read file"), 3);
                assert_eq!(&bytes, b"new");
            }

            let _ticket = engine.submit(unmap.op).expect("unmap");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(rustix::io::pread(&file, &mut bytes, GRANULE).expect("read file"), 3);
            assert_eq!(&bytes, b"new");
            assert!(reservation.take(0).is_none());
            assert!(reservation.take(1).is_none());
        })
        .expect("opted-in engine");
    }
}

#[cfg(kqueue)]
#[test]
fn kqueue_file_mapping_refuses_cpu_visible_reservations() {
    use crate::state::ReadOnly;

    let order = crate::slab::GranuleOrder::new(16).expect("order");
    let reservation = Reservation::<ReadOnly>::with_access(order, 1).expect("reserve");
    let file = scratch_file();
    let cfg = config(POOL).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
    Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &cfg, |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let op = SyscallOp::MemMap {
            target: file.as_fd().into(),
            offset: 0,
            range: granules(id, 0, 1),
            vouch: None,
        };
        assert_eq!(engine.submit(op).expect_err("CPU view").error.kind(), ErrorKind::Unsupported);
        // SAFETY: the map is refused at submit, so the file is never mapped.
        let vouch = Some(unsafe { crate::vm::Vouch::new() });
        let op = SyscallOp::MemMap {
            target: file.as_fd().into(),
            offset: 0,
            range: granules(id, 0, 1),
            vouch,
        };
        let refused = engine.submit(op).expect_err("vouched CPU view");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        assert!(reservation.take(0).is_none());
    })
    .expect("engine");
}

#[cfg(kqueue)]
#[test]
fn kqueue_read_stream_pipe_delivers_chunks_eof_and_cancels() {
    use crate::stream::{StreamItem, StreamKind};

    let cfg = config(KQUEUE).with_stream_buffers(4).with_stream_buffer_size(64);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.supports(SyscallOpKind::ReadMultishot));
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let ticket = engine.submit_read_stream(reader.as_fd().into()).expect("read stream");
        assert_eq!(ticket.kind(), StreamKind::Read);

        std::io::Write::write_all(&mut writer, b"alpha").expect("write 1");
        {
            let ev1 = engine.wait_stream_event().expect("wait 1").expect("ev 1");
            assert!(ev1.more);
            let StreamItem::Recv(buf1) = ev1.item else { panic!("expected chunk") };
            assert_eq!(buf1.as_slice(), b"alpha");
        }

        std::io::Write::write_all(&mut writer, b"beta").expect("write 2");
        {
            let ev2 = engine.wait_stream_event().expect("wait 2").expect("ev 2");
            assert!(ev2.more);
            let StreamItem::Recv(buf2) = ev2.item else { panic!("expected chunk") };
            assert_eq!(buf2.as_slice(), b"beta");
        }

        drop(writer);
        {
            let eof = engine.wait_stream_event().expect("wait eof").expect("eof");
            assert!(!eof.more);
            assert_eq!(eof.terminal, Some(TerminalOutcome::Completed(0)));
        }

        // Cancel a quiet pipe read stream cleanly.
        let (reader2, _writer2) = std::io::pipe().expect("pipe 2");
        let ticket2 = engine.submit_read_stream(reader2.as_fd().into()).expect("read stream 2");
        let _canceling = engine.cancel_stream(ticket2);
        {
            let canceled = engine.wait_stream_event().expect("wait cancel").expect("cancel");
            assert!(!canceled.more);
            core::assert_matches!(canceled.terminal, Some(TerminalOutcome::Canceled(_)));
        }
    })
    .expect("engine");
}

#[cfg(kqueue)]
#[test]
fn kqueue_pipe_and_wait_child_observe_reap_and_cancel() {
    use crate::process::{ChildHandle, ExitStatus, PipeSetup, WaitMode};

    each(&ALL, |engine| {
        // Pipe with default CLOEXEC and explicit inherit=true.
        for inherit in [false, true] {
            let _t = engine
                .submit(SyscallOp::Pipe { setup: PipeSetup::new().with_inherit(inherit) })
                .expect("submit Pipe");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::Pipe(Some((read_end, write_end))) = done.done else {
                panic!("expected Done::Pipe");
            };
            let flags = rustix::io::fcntl_getfd(&read_end).expect("getfd");
            assert_eq!(flags.contains(rustix::io::FdFlags::CLOEXEC), !inherit);
            drop(write_end);
        }
    });

    each(&[KQUEUE], |engine| {
        // Observe exit without reaping, then reap once, then reject duplicate reap.
        let child =
            std::process::Command::new("/bin/sh").args(["-c", "exit 7"]).spawn().expect("spawn sh");
        let handle = ChildHandle::from_child(child).expect("from_child");
        let _t = engine
            .submit(SyscallOp::WaitChild { child: handle, mode: WaitMode::Observe })
            .expect("submit Observe");
        let done = only(engine);
        let Done::WaitChild { child, status } = done.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(7)));
        assert!(!child.is_reaped());

        let _t2 = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect("submit Reap");
        let done2 = only(engine);
        let Done::WaitChild { child, status } = done2.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(7)));
        assert!(child.is_reaped());

        let dup = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect_err("duplicate reap refused");
        assert_eq!(dup.error.kind(), ErrorKind::InvalidInput);

        // Cancel a pending WaitChild cleanly.
        let sleeper =
            std::process::Command::new("/bin/sleep").arg("30").spawn().expect("spawn sleep");
        let pid = sleeper.id();
        let handle = ChildHandle::from_child(sleeper).expect("from_child");
        let t = engine
            .submit(SyscallOp::WaitChild { child: handle, mode: WaitMode::Observe })
            .expect("submit sleeper");
        let _c = engine.cancel(t);
        let done_c = only(engine);
        assert_eq!(done_c.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::WaitChild { mut child, status } = done_c.done else {
            panic!("expected Done::WaitChild");
        };
        assert!(status.is_none());
        // Clean up the sleeper process.
        std::process::Command::new("/bin/kill").args(["-9", &pid.to_string()]).status().ok();
        child.try_reap().ok();
    });
}

/// Restored blocking modes across duplicates of a non-IP (`AF_UNIX`) socket,
/// which works on all kqueue systems including NetBSD and OpenBSD.
#[cfg(kqueue)]
#[test]
fn unix_socket_duplicates_restore_blocking_mode_across_engines() {
    use std::os::unix::net::UnixStream;

    for backends in ALL {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        for first_goes_first in [true, false] {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let (socket, _peer) = UnixStream::pair().expect("pair");
                let socket: OwnedFd = socket.into();
                let kept = socket.try_clone().expect("dup kept");
                let other = socket.try_clone().expect("dup other");
                assert!(!nonblocking(&kept));
                let first = engine.register(socket).expect("register first");
                let second = engine.register(other).expect("register second");
                assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                let (early, late) =
                    if first_goes_first { (first, second) } else { (second, first) };
                drop(engine.unregister(early).expect("unregister early"));
                assert_eq!(nonblocking(&kept), readiness, "second registration keeps mode");
                drop(engine.unregister(late).expect("unregister late"));
                assert!(!nonblocking(&kept), "last unregister restores blocking mode");
            })
            .expect("engine");
        }

        Engine::<Heap>::scope(&PCB, &config(backends), |outer| {
            let (socket, _peer) = UnixStream::pair().expect("pair");
            let socket: OwnedFd = socket.into();
            let kept = socket.try_clone().expect("dup kept");
            let first = socket.try_clone().expect("dup first");
            let second = socket.try_clone().expect("dup second");
            let id = outer.register(socket).expect("register outer");
            Engine::<Heap>::scope(&PCB, &config(backends), |inner| {
                let inner_id = inner.register(first).expect("register inner");
                drop(inner.unregister(inner_id).expect("unregister inner"));
                assert_eq!(nonblocking(&kept), readiness, "outer registration keeps mode");
                inner.register(second).expect("register inner scope-owned");
            })
            .expect("inner engine");
            assert_eq!(nonblocking(&kept), readiness, "inner teardown leaves outer mode");
            drop(outer.unregister(id).expect("unregister outer"));
            assert!(!nonblocking(&kept), "last unregister restores blocking mode");
        })
        .expect("outer engine");
    }
}

/// Multiple kqueue engines sharing one process worker pool concurrently
/// interleave pool file I/O with kqueue readiness and timer wakeups.
#[cfg(kqueue)]
#[test]
fn shared_worker_traffic_wakes_every_kqueue_engine() {
    use core::num::NonZeroUsize;
    use std::io::Write as _;

    const ENGINES: usize = 4;
    const ROUNDS: usize = 8;

    let pcb = ProcessControlBlock::new()
        .with_shared_pool(NonZeroUsize::new(2).expect("nz"), NonZeroUsize::new(16).expect("nz"));
    thread::scope(|scope| {
        for idx in 0..ENGINES {
            let pcb = &pcb;
            scope.spawn(move || {
                Engine::<Heap>::scope(pcb, &config(KQUEUE), |engine| {
                    assert_eq!(engine.active_backends(), KQUEUE);
                    let file = engine.register(scratch_file()).expect("register file");
                    let (reader, mut writer) = std::io::pipe().expect("pipe");
                    for round in 0..ROUNDS {
                        let byte = u8::try_from((idx * ROUNDS + round) & 0x7f).expect("byte");
                        let payload = [byte; 4];
                        let write_t = engine
                            .submit(SyscallOp::Write {
                                target: file.into(),
                                buf: filled(&payload),
                                offset: Some(0),
                            })
                            .expect("submit file write");
                        let recv_t = engine
                            .submit(SyscallOp::Read {
                                target: reader.as_fd().into(),
                                buf: IoBuf::try_heap(4).expect("heap"),
                                offset: None,
                            })
                            .expect("submit pipe read");
                        let timer_t = engine
                            .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
                            .expect("submit timer");
                        writer.write_all(&payload).expect("write pipe");

                        let mut completed = 0_usize;
                        while completed < 3 {
                            let done = only(engine);
                            if done.cookie == write_t.cookie() {
                                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                            } else if done.cookie == recv_t.cookie() {
                                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                                core::assert_matches!(
                                    done.done,
                                    Done::Read(ref b) if b.as_slice() == payload
                                );
                            } else if done.cookie == timer_t.cookie() {
                                assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                            } else {
                                panic!("unexpected cookie: {:?}", done.cookie);
                            }
                            completed += 1;
                        }
                    }
                })
                .expect("engine");
            });
        }
    });
}

/// Counts open descriptors portably via `fcntl(F_GETFD)` across cancellation
/// and teardown in an isolated child process so parallel tests cannot perturb
/// the descriptor table.
#[cfg(kqueue)]
#[test]
fn descriptor_count_returns_to_baseline_across_cancellation_and_teardown() {
    use std::os::unix::net::UnixDatagram;

    fn open_fd_count() -> usize {
        (0_i32..1024)
            .filter(|&fd| {
                // SAFETY: F_GETFD with a raw integer probes whether the slot is open
                // without borrowing or modifying any descriptor.
                let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                rc != -1
            })
            .count()
    }

    const CHILD: &str = "CHARON_TEST_KQUEUE_FD_COUNT_CHILD";
    const NAME: &str = "engine::unix_tests::kqueue::descriptor_count_returns_to_baseline_across_cancellation_and_teardown";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().expect("test exe"))
            .args(["--exact", NAME])
            .env(CHILD, "1")
            .status()
            .expect("spawn isolated fd-count child");
        assert!(status.success());
        return;
    }

    let baseline = open_fd_count();
    let cfg = config(KQUEUE).with_quirks(Quirks::RECV_HANDLES_LATE_CLOEXEC);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
        let (dgram_a, _dgram_b) = UnixDatagram::pair().expect("dgram pair");
        let file = scratch_file();

        // Cancel a pending pipe read, timer, vnode watch, and (where supported) RecvHandles.
        let t_read = engine
            .submit(SyscallOp::Read {
                target: pipe_r.as_fd().into(),
                buf: IoBuf::try_heap(8).expect("heap"),
                offset: None,
            })
            .expect("submit read");
        let t_timer = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(30) })
            .expect("submit timer");
        let t_vnode = engine
            .submit(SyscallOp::WatchVnode {
                target: file.as_fd().into(),
                events: VnodeEvents::WRITE,
            })
            .expect("submit vnode");
        let mut expected = 3_usize;
        let _c1 = engine.cancel(t_read);
        let _c2 = engine.cancel(t_timer);
        let _c3 = engine.cancel(t_vnode);
        if engine.supports(SyscallOpKind::RecvHandles) {
            let t_handles = engine
                .submit(SyscallOp::RecvHandles {
                    target: dgram_a.as_fd().into(),
                    buf: crate::net::HandleBuf::try_new().expect("handle buf"),
                })
                .expect("submit recv handles");
            let _c4 = engine.cancel(t_handles);
            expected += 1;
        }
        for _ in 0..expected {
            let done = only(engine);
            core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_));
        }

        // Leave a read and a timer in flight across scope teardown.
        let _pending_read = engine
            .submit(SyscallOp::Read {
                target: pipe_r.as_fd().into(),
                buf: IoBuf::try_heap(8).expect("heap"),
                offset: None,
            })
            .expect("submit teardown read");
        let _pending_timer = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(30) })
            .expect("submit teardown timer");
    })
    .expect("engine");
    assert_eq!(open_fd_count(), baseline, "descriptors must not leak across cancel or teardown");
}

/// Stresses simultaneous kqueue engines on separate threads with mixed
/// readiness, cancellation, and teardown.
#[cfg(kqueue)]
#[test]
fn simultaneous_kqueue_engines_stress_completions_and_teardown() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    const THREADS: usize = 6;
    const ROUNDS: usize = 6;

    thread::scope(|scope| {
        for idx in 0..THREADS {
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    Engine::<Heap>::scope(&PCB, &config(KQUEUE), |engine| {
                        let (mut a, b) = UnixStream::pair().expect("pair");
                        let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
                        let reg_b = engine.register(OwnedFd::from(b)).expect("register socket");
                        let recv_t = engine
                            .submit(SyscallOp::Recv {
                                target: reg_b.into(),
                                buf: IoBuf::try_heap(16).expect("heap"),
                            })
                            .expect("submit recv");
                        let cancel_t = engine
                            .submit(SyscallOp::Read {
                                target: pipe_r.as_fd().into(),
                                buf: IoBuf::try_heap(8).expect("heap"),
                                offset: None,
                            })
                            .expect("submit cancelable read");
                        let _canceling = engine.cancel(cancel_t);
                        let msg = [u8::try_from((idx + round) & 0x7f).expect("byte"); 4];
                        a.write_all(&msg).expect("write socket");

                        let mut got_recv = false;
                        let mut got_cancel = false;
                        while !(got_recv && got_cancel) {
                            let done = only(engine);
                            if done.cookie == recv_t.cookie() {
                                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                                got_recv = true;
                            } else {
                                core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_));
                                got_cancel = true;
                            }
                        }
                        // Leave one timer pending for teardown to drain.
                        let _t = engine
                            .submit(SyscallOp::Timeout { duration: Duration::from_secs(10) })
                            .expect("submit teardown timer");
                    })
                    .expect("engine");
                }
            });
        }
    });
}
