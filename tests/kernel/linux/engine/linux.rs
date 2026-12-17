use super::*;

/// Fixed-table entries are removed only after both registrations are
/// known to be idle. The pair can then run on the destination.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_detaches_two_io_uring_fixed_files() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let from = scratch_file();
        assert_eq!(rustix::io::pwrite(&from, b"x", 0).expect("seed source"), 1);
        let from = engine.register_as::<Seekable>(from).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return None;
        }
        assert!(matches!(engine.attachment_of(to), Some(Attachment::Fixed(_))));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let pair = engine.detach_pair(&PCB, from, to, op).expect("detach both");
        assert_eq!(engine.attachment_of(from), None);
        assert_eq!(engine.attachment_of(to), None);
        Some(pair)
    })
    .expect("io_uring engine");
    let Some(pair) = pair else { return };
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        let adopted = engine.adopt_pair(pair).expect("adopt both");
        let _ticket = engine.submit(adopted.op).expect("transfer");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read target");
        core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == b"x");
    })
    .expect("destination engine");
}

/// A real kernel error removing the second fixed slot leaves both
/// original registrations usable and allows the caller to retry.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_keeps_both_ids_after_second_fixed_file_update_fails() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let seed = |byte| {
            let file = scratch_file();
            assert_eq!(rustix::io::pwrite(&file, &[byte], 0).expect("seed file"), 1);
            file
        };
        let from = engine.register_as::<Seekable>(seed(b'a')).expect("source");
        let to = engine.register_as::<Seekable>(seed(b'b')).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return;
        }
        let id = to.id();
        let file = engine.files.get_mut(id.index, id.generation).expect("live target");
        let actual = core::mem::replace(&mut file.attachment, Attachment::Fixed(i32::MAX));
        assert!(matches!(actual, Attachment::Fixed(_)));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let rejected = engine.detach_pair(&PCB, from, to, op).expect_err("second update refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.attachment_of(from), Some(Attachment::Plain));
        // The rejected native update left the real fixed entry untouched.
        engine.files.get_mut(id.index, id.generation).expect("live target").attachment = actual;
        for (id, expected) in [(from, b'a'), (to, b'b')] {
            let ticket = engine.submit(read_op(id.into(), 1)).expect("read original ID");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
            core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == [expected]);
        }
        drop(engine.detach_pair(&PCB, from, to, rejected.op).expect("retry with original operands"));
    })
    .expect("io_uring engine");
}

/// Pair adoption uses ordinary descriptors even when io_uring has a fixed
/// table. Both registrations remain usable through a round trip.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_adopts_into_io_uring_as_ordinary_descriptors() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Seekable>(scratch_file()).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let adopted = engine.adopt_pair(pair).expect("adopt pair");
        assert_eq!(engine.attachment_of(adopted.first), Some(Attachment::Plain));
        assert_eq!(engine.attachment_of(adopted.second), Some(Attachment::Plain));
        let _ticket = engine.submit(read_op(adopted.first.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(adopted.second).expect("free second slot"));
        let replacement =
            engine.register_as::<Seekable>(scratch_file()).expect("fresh registration");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: adopted.first, offset: 0 },
            to: Endpoint::Seekable { file: replacement, offset: 0 },
            len: 1,
        };
        drop(
            engine
                .detach_pair(&PCB, adopted.first, replacement, op)
                .expect("detach with at most one fixed file"),
        );
    })
    .expect("io_uring engine");
}

/// Linux routes `WatchVnode` through `inotify(7)` on both `io_uring` and `epoll`,
/// supporting write/extend/delete/rename events, competing watches with cancellation
/// isolation, and intact refusal on pool-only or non-vnode descriptors.
#[cfg(target_os = "linux")]
#[test]
fn linux_vnode_watch_routes_through_inotify_on_both_primaries() {
    use std::io::Write as _;

    use crate::op::VnodeEvents;

    each(&[URING, EPOLL], |engine| {
        assert!(engine.supports(SyscallOpKind::WatchVnode));

        // Sockets have no vnode: refused intact with InvalidInput.
        let (sock, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let rejected = engine
            .submit(SyscallOp::WatchVnode {
                target: sock.as_fd().into(),
                events: VnodeEvents::WRITE,
            })
            .expect_err("socket has no vnode");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        // Two competing watches on the same file: cancelling one leaves the other active.
        let dir = std::env::temp_dir().join(format!("charon-inotify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("watched.txt");
        std::fs::write(&path, b"seed").expect("seed");
        let mut file =
            std::fs::OpenOptions::new().read(true).write(true).open(&path).expect("open");

        let keep = engine
            .submit(SyscallOp::WatchVnode {
                target: file.as_fd().into(),
                events: VnodeEvents::WRITE | VnodeEvents::EXTEND,
            })
            .expect("submit keep watch");
        let drop_watch = engine
            .submit(SyscallOp::WatchVnode {
                target: file.as_fd().into(),
                events: VnodeEvents::ATTRIB,
            })
            .expect("submit canceled watch");

        let canceling = engine.cancel(drop_watch);
        let canceled = only(engine);
        assert_eq!(canceled.cookie, canceling.cookie());
        assert_eq!(canceled.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

        file.write_all(b"more-bytes").expect("extend file");
        let done = only(engine);
        assert_eq!(done.cookie, keep.cookie());
        core::assert_matches!(
            done.done,
            Done::WatchVnode(Some(ev)) if ev.contains(VnodeEvents::WRITE) && ev.contains(VnodeEvents::EXTEND)
        );
        std::fs::remove_dir_all(&dir).ok();
    });

    each(&[POOL], |engine| {
        assert!(!engine.supports(SyscallOpKind::WatchVnode));
        let file = scratch_file();
        let op = SyscallOp::WatchVnode { target: file.as_fd().into(), events: VnodeEvents::all() };
        let rejected = engine.submit(op).expect_err("no route on pool-only");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { events, .. } if events.is_all());
    });
}

/// A portable chain still uses the native route for a link deadline.
#[cfg(target_os = "linux")]
#[test]
fn portable_chain_uses_native_deadline_on_io_uring() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let reader = engine.register(reader).expect("register pipe");
        let tickets = engine
            .submit_portable_chain([
                read_op(reader.into(), 1),
                SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
            ])
            .expect("native deadline");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [SKIPPED, TerminalOutcome::Completed(0)]);
    });
}

/// Uninitialised `Heap` buffers accept kernel reads and socket receives,
/// advance `initialized` to the bytes transferred, write back the initialised
/// prefix, and leave `initialized == 0` when an operation reads nothing.
#[cfg(target_os = "linux")]
#[test]
fn uninitialized_heap_read_recv_and_write_back_tracks_initialized_prefix() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    each(&ALL, |engine| {
        let src = scratch_file();
        let payload = b"charon-uninit-file";
        assert_eq!(rustix::io::pwrite(&src, payload, 0).expect("seed source"), payload.len());
        let src = engine.register(src).expect("register source");
        let dst = engine.register(scratch_file()).expect("register dest");

        let buf = IoBuf::try_heap(32).expect("uninit heap");
        assert_eq!((buf.len(), buf.initialized()), (0, 0));
        let _ticket = engine
            .submit(SyscallOp::Read { target: src.into(), buf, offset: Some(0) })
            .expect("read into uninit");
        let done = only(engine);
        assert_eq!(
            done.outcome,
            TerminalOutcome::Completed(u32::try_from(payload.len()).expect("len"))
        );
        let Done::Read(buf) = done.done else { panic!("expected read") };
        assert_eq!((buf.len(), buf.initialized()), (payload.len(), payload.len()));
        assert_eq!(buf.as_slice(), payload);

        // Write back the initialised prefix and verify the prefix stays tracked.
        let buf = buf.reset();
        let _ticket = engine
            .submit(SyscallOp::Write { target: dst.into(), buf, offset: Some(0) })
            .expect("write back");
        let done = only(engine);
        assert_eq!(
            done.outcome,
            TerminalOutcome::Completed(u32::try_from(payload.len()).expect("len"))
        );
        let Done::Write(buf) = done.done else { panic!("expected write") };
        assert_eq!((buf.len(), buf.initialized()), (payload.len(), payload.len()));
        assert_eq!(buf.as_slice(), payload);

        // Verify the destination file received the exact bytes.
        let verify = IoBuf::try_heap(32).expect("verify heap");
        let _ticket = engine
            .submit(SyscallOp::Read { target: dst.into(), buf: verify, offset: Some(0) })
            .expect("verify read");
        let Done::Read(verify) = only(engine).done else { panic!("expected verify read") };
        assert_eq!(verify.as_slice(), payload);
        assert_eq!(verify.initialized(), payload.len());

        // Reading at EOF into a fresh uninitialised buffer keeps `initialized == 0`.
        let eof_buf = IoBuf::try_heap(16).expect("eof heap");
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: src.into(),
                buf: eof_buf,
                offset: Some(u64::try_from(payload.len()).expect("offset")),
            })
            .expect("eof read");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::Read(eof_buf) = done.done else { panic!("expected eof read") };
        assert_eq!((eof_buf.len(), eof_buf.initialized()), (0, 0));
    });

    // Socket receive into an uninitialised buffer advances `initialized`, and
    // writing it back via `Send` preserves the initialised prefix.
    each(&POLLERS, |engine| {
        let (mut peer, local) = UnixStream::pair().expect("unix stream pair");
        let msg = b"recv-uninit";
        peer.write_all(msg).expect("send msg");
        let local = engine.register(local).expect("register socket");
        let recv_buf = IoBuf::try_heap(64).expect("recv heap");
        assert_eq!(recv_buf.initialized(), 0);
        let _ticket = engine
            .submit(SyscallOp::Recv { target: local.into(), buf: recv_buf })
            .expect("recv into uninit");
        let done = only(engine);
        assert_eq!(
            done.outcome,
            TerminalOutcome::Completed(u32::try_from(msg.len()).expect("len"))
        );
        let Done::Recv(recv_buf) = done.done else { panic!("expected recv") };
        assert_eq!((recv_buf.len(), recv_buf.initialized()), (msg.len(), msg.len()));
        assert_eq!(recv_buf.as_slice(), msg);

        let _ticket = engine
            .submit(SyscallOp::Send { target: local.into(), buf: recv_buf.reset() })
            .expect("send back");
        let done = only(engine);
        assert_eq!(
            done.outcome,
            TerminalOutcome::Completed(u32::try_from(msg.len()).expect("len"))
        );
        let Done::Send(sent) = done.done else { panic!("expected send") };
        assert_eq!((sent.len(), sent.initialized()), (msg.len(), msg.len()));
        let mut echoed = [0_u8; 11];
        std::io::Read::read_exact(&mut peer, &mut echoed).expect("read echoed");
        assert_eq!(&echoed, msg);
    });
}

/// Uninitialised aligned `Heap` buffers accept `O_DIRECT` reads, advance
/// `initialized` to the transferred block, and write the initialised prefix
/// back cleanly across primaries and Linux native AIO.
#[cfg(target_os = "linux")]
#[test]
fn uninitialized_aligned_heap_direct_io_tracks_initialized_prefix() {
    use crate::resource::Seekable;

    let masks = [URING, EPOLL, POOL, EPOLL | BackendMask::LINUX_LIBAIO];
    for backends in masks {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let scratch = DirectScratch::new("uninit-direct");
            let _open = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("direct-uninit"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("open direct file");
            let fd = created(only(engine));
            let file = engine.register_as::<Seekable>(fd).expect("register direct file").id();
            let align = engine.direct_align(file).expect("direct align").expect("O_DIRECT");
            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let mem_align = align.mem_align().get();
            let chunk_u32 = u32::try_from(chunk).expect("chunk fits u32");
            let pattern: Vec<u8> =
                (0..chunk).map(|i| u8::try_from((i * 13 + 7) % 251).expect("byte")).collect();

            let mut write =
                IoBuf::try_heap_aligned(chunk, mem_align).expect("aligned uninit write");
            assert_eq!(write.initialized(), 0);
            assert_eq!(write.fill_from(&pattern), chunk);
            assert_eq!((write.len(), write.initialized()), (chunk, chunk));
            let _ticket = engine
                .submit(SyscallOp::WriteDirect { target: file.into(), buf: write, offset: 0 })
                .expect("write direct");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(chunk_u32));

            let read = IoBuf::try_heap_aligned(chunk, mem_align).expect("aligned uninit read");
            assert_eq!((read.len(), read.initialized()), (0, 0));
            let _ticket = engine
                .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
                .expect("read direct into uninit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(chunk_u32));
            let Done::ReadDirect(read) = done.done else { panic!("expected ReadDirect") };
            assert_eq!((read.len(), read.initialized()), (chunk, chunk));
            assert_eq!(read.as_slice(), pattern);

            // Write back the read buffer at offset `chunk` and verify round-trip.
            let _ticket = engine
                .submit(SyscallOp::WriteDirect {
                    target: file.into(),
                    buf: read.reset(),
                    offset: u64::try_from(chunk).expect("offset"),
                })
                .expect("write back direct");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(chunk_u32));

            let verify = IoBuf::try_heap_aligned(chunk, mem_align).expect("aligned uninit verify");
            let _ticket = engine
                .submit(SyscallOp::ReadDirect {
                    target: file.into(),
                    buf: verify,
                    offset: u64::try_from(chunk).expect("offset"),
                })
                .expect("verify direct read");
            let Done::ReadDirect(verify) = only(engine).done else {
                panic!("expected verify ReadDirect")
            };
            assert_eq!((verify.len(), verify.initialized()), (chunk, chunk));
            assert_eq!(verify.as_slice(), pattern);
        })
        .expect("engine");
    }
}
