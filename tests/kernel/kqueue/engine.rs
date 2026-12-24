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
                    || (readiness && matches!(kind, K::WatchVnode | K::PollReady))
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

/// A wakeup sent at any moment around the start of a wait ends it. The other thread
/// sends the next one a growing delay after the engine has seen the last, so wakeups land
/// before, during and after the engine goes to sleep.
#[cfg(kqueue)]
#[test]
fn no_wakeup_is_lost_when_it_races_the_wait() {
    use portable_atomic::{AtomicU32, Ordering};

    const ROUNDS: u32 = 20_000;

    Engine::<Heap>::scope(&PCB, &config(KQUEUE), |engine| {
        // Keeps the engine waiting, and ends the test if a wakeup is lost.
        let limit = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(120) })
            .expect("submit limit");
        let remote = engine.remote();
        let seen = AtomicU32::new(0);
        thread::scope(|scope| {
            scope.spawn(|| {
                for round in 0..ROUNDS {
                    while seen.load(Ordering::Acquire) < round {
                        core::hint::spin_loop();
                    }
                    for _ in 0..(round % 512) * 8 {
                        core::hint::spin_loop();
                    }
                    remote.wake();
                }
            });
            for round in 1..=ROUNDS {
                let wakeup = engine.wait_or_wake().expect("wait");
                // Lets the other thread end before the assertion can fail.
                let lost = !matches!(wakeup, Wakeup::Remote);
                seen.store(if lost { ROUNDS } else { round }, Ordering::Release);
                assert!(!lost, "wakeup {round} was lost: {wakeup:?}");
            }
        });
        let _canceling = engine.cancel(limit);
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
    })
    .expect("engine");
}

/// More descriptors become ready at once than one wait takes from the kernel (64), while
/// pool workers trigger the wakeup, first alone and then beside threads that do so all the
/// time. Every operation completes once, and a wakeup sent afterwards still arrives.
#[cfg(kqueue)]
#[test]
fn a_saturated_kqueue_loses_neither_events_nor_wakeups() {
    use core::num::NonZeroUsize;
    use portable_atomic::{AtomicBool, Ordering};
    use std::io::Write as _;

    const READERS: usize = 96;
    const WRITES: usize = 16;
    const ROUNDS: usize = 50;

    let pcb = ProcessControlBlock::new()
        .with_shared_pool(NonZeroUsize::new(2).expect("nz"), NonZeroUsize::new(32).expect("nz"));
    let config = config(KQUEUE).with_capacity(256);
    Engine::<Heap>::scope(&pcb, &config, |engine| {
        let limit = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(120) })
            .expect("submit limit");
        let file = engine.register(scratch_file()).expect("register file");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        // Each duplicate has its own registration, and one byte is there for each.
        let readers: Vec<_> =
            (0..READERS).map(|_| reader.try_clone().expect("duplicate")).collect();
        let remote = engine.remote();
        for wakers in [0, 3] {
            let storm = AtomicBool::new(true);
            thread::scope(|scope| {
                for _ in 0..wakers {
                    scope.spawn(|| {
                        while storm.load(Ordering::Relaxed) {
                            remote.wake();
                        }
                    });
                }
                for _ in 0..ROUNDS {
                    let mut waiting = Vec::new();
                    for reader in &readers {
                        let read = read_op(reader.as_fd().into(), 1);
                        waiting.push(engine.submit(read).expect("submit read").cookie());
                    }
                    writer.write_all(&[7; READERS]).expect("write pipe");
                    for _ in 0..WRITES {
                        let mut buf = IoBuf::try_heap(1).expect("heap");
                        buf.fill_from(b"w");
                        let write =
                            SyscallOp::Write { target: file.id().into(), buf, offset: Some(0) };
                        waiting.push(engine.submit(write).expect("submit write").cookie());
                    }
                    while !waiting.is_empty() {
                        let Wakeup::Completion(done) = engine.wait_or_wake().expect("wait") else {
                            continue;
                        };
                        let at = waiting.iter().position(|cookie| *cookie == done.cookie);
                        // The other threads must end before a failure can leave the scope.
                        if at.is_none() || done.outcome != TerminalOutcome::Completed(1) {
                            storm.store(false, Ordering::Relaxed);
                        }
                        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
                        let _cookie = waiting.swap_remove(at.expect("completes once"));
                    }
                }
                storm.store(false, Ordering::Relaxed);
            });
        }
        // At most one wakeup is left over from the storm. This takes it, and the next one
        // finds the engine asleep.
        remote.wake();
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                remote.wake();
            });
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        });
        let _canceling = engine.cancel(limit);
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
    })
    .expect("engine");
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

    // FreeBSD opens libgcc_s for a moment when the first thread of a process exits, which
    // a pool worker can still be doing during the last count.
    thread::scope(|scope| {
        let first = thread::Builder::new().spawn_scoped(scope, || {}).expect("thread");
        first.join().expect("join");
    });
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
