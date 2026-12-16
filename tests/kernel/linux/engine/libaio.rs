use super::*;
use crate::resource::Seekable;
use std::os::fd::AsFd;

#[test]
fn native_aio_runs_registered_direct_io_and_drains_on_cancel_and_drop() {
    let backends = EPOLL | BackendMask::LINUX_LIBAIO;
    let cfg = config(backends);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.active_backends().contains(BackendMask::LINUX_LIBAIO));
        let scratch = DirectScratch::new("libaio");
        let _open = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("native-aio"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct file");
        let fd = created(only(engine));
        let file = engine.register_as::<Seekable>(fd).expect("register direct file").id();
        let align = engine.direct_align(file).expect("direct alignment").expect("O_DIRECT file");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let bytes = u32::try_from(chunk).expect("chunk fits u32");
        let mem_align = align.mem_align().get();
        let pattern: Vec<_> =
            (0..chunk).map(|index| u8::try_from(index % 251).expect("value fits u8")).collect();

        let mut write = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned write"));
        write.fill_from(&pattern);
        let ticket = engine
            .submit(SyscallOp::WriteDirect { target: file.into(), buf: write, offset: 0 })
            .expect("submit direct write");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
        assert_eq!(
            engine
                .unregister(file)
                .expect_err("in-flight direct I/O retains its registration")
                .kind(),
            ErrorKind::Busy
        );
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(bytes));

        if align.offset_align().get() > 1 {
            let misaligned = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned buffer"));
            let rejected = engine
                .submit(SyscallOp::ReadDirect { target: file.into(), buf: misaligned, offset: 1 })
                .expect_err("unaligned direct offset");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        }

        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned read"));
        let ticket = engine
            .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
            .expect("submit direct read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(bytes));
        let Done::ReadDirect(read) = done.done else { panic!("expected direct read") };
        assert_eq!(read.as_slice(), pattern);

        let eof = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned EOF read"));
        let ticket = engine
            .submit(SyscallOp::ReadDirect {
                target: file.into(),
                buf: eof,
                offset: u64::try_from(chunk).expect("offset fits u64"),
            })
            .expect("submit EOF read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned cancel read"));
        let ticket = engine
            .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
            .expect("submit cancellable read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
        let canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, canceling.cookie());
        assert!(matches!(
            done.outcome,
            TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_)
        ));
        assert!(engine.reap().is_none(), "one terminal event per accepted operation");

        let fd = engine.unregister(file).expect("unregister");
        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned borrowed read"));
        let ticket = engine
            .submit(SyscallOp::ReadDirect { target: fd.as_fd().into(), buf: read, offset: 0 })
            .expect("submit borrowed direct read");
        assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(bytes));

        let file = engine.register_as::<Seekable>(fd).expect("register for teardown").id();
        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned teardown read"));
        let ticket = engine
            .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
            .expect("submit before teardown");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
    })
    .expect("engine");
}

#[test]
fn native_aio_stays_inactive_without_linux_primary() {
    for backends in [BackendMask::LINUX_LIBAIO | POOL, BackendMask::LINUX_LIBAIO] {
        let cfg = config(backends);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert!(!engine.active_backends().contains(BackendMask::LINUX_LIBAIO));
        })
        .expect("engine");
    }
}

#[test]
fn native_aio_coexists_with_io_uring_and_clamps_capacity() {
    let cfg = config(URING | BackendMask::LINUX_LIBAIO).with_ring_entries(8).with_capacity(1024);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        if !engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
            return;
        }
        assert!(engine.active_backends().contains(BackendMask::LINUX_LIBAIO));
        assert!(engine.supports(SyscallOpKind::AsyncCancel));

        let scratch = DirectScratch::new("libaio-uring");
        let _open = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("coexist"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct file");
        let fd = created(only(engine));
        let file = engine.register_as::<Seekable>(fd).expect("register direct file").id();
        let align = engine.direct_align(file).expect("direct alignment").expect("O_DIRECT file");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let bytes = u32::try_from(chunk).expect("chunk fits u32");
        let mem_align = align.mem_align().get();
        let pattern: Vec<_> = (0..chunk)
            .map(|index| u8::try_from((index * 7) % 251).expect("value fits u8"))
            .collect();

        // io_uring keeps priority over LinuxLibaio when both are active.
        let mut write = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned write"));
        write.fill_from(&pattern);
        let wt = engine
            .submit(SyscallOp::WriteDirect { target: file.into(), buf: write, offset: 0 })
            .expect("submit direct write");
        assert_eq!(engine.backend_of(wt.cookie()), Some(Backend::LinuxIoUring));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(bytes));

        // When io_uring declines ReadDirect, LinuxLibaio runs it and wakes io_uring via eventfd.
        engine.decline_on_uring(SyscallOpKind::ReadDirect);
        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned read"));
        let rt = engine
            .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
            .expect("submit direct read");
        assert_eq!(engine.backend_of(rt.cookie()), Some(Backend::LinuxLibaio));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(bytes));
        let Done::ReadDirect(read) = done.done else { panic!("expected direct read") };
        assert_eq!(read.as_slice(), pattern);
    })
    .expect("engine");
}

#[test]
fn native_aio_declines_buffered_and_non_regular_files_and_tracks_adoption() {
    let cfg = config(EPOLL | BackendMask::LINUX_LIBAIO);
    let scratch = DirectScratch::new("libaio-decline");
    let parcel = Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.active_backends().contains(BackendMask::LINUX_LIBAIO));

        // Buffered regular file: LinuxLibaio declines at registration; pool handles normal I/O.
        let _open_buf = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("buffered"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::default(),
            })
            .expect("open buffered file");
        let buf_fd = created(only(engine));
        let buf_file = engine.register_as::<Seekable>(buf_fd).expect("register buffered").id();
        let wt = engine
            .submit(SyscallOp::Write {
                target: buf_file.into(),
                buf: filled(b"buffered"),
                offset: Some(0),
            })
            .expect("write buffered");
        assert_eq!(engine.backend_of(wt.cookie()), Some(Backend::BlockingPool));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(8));

        // Non-regular descriptor (pipe): declined by LinuxLibaio; epoll handles readiness I/O.
        let (rx, tx) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("create pipe");
        let rx_id = engine.register(rx).expect("register pipe rx").id();
        let tx_id = engine.register(tx).expect("register pipe tx").id();
        let pt = engine
            .submit(SyscallOp::Write { target: tx_id.into(), buf: filled(b"pipe"), offset: None })
            .expect("write pipe");
        assert_eq!(engine.backend_of(pt.cookie()), Some(Backend::LinuxEpoll));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let pr = engine.submit(read_op(rx_id.into(), 4)).expect("read pipe");
        assert_eq!(engine.backend_of(pr.cookie()), Some(Backend::LinuxEpoll));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));

        // Direct regular file detached for adoption into another engine.
        let _open_dir = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("adopted"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct file");
        let dir_fd = created(only(engine));
        let dir_reg = engine.register_as::<Seekable>(dir_fd).expect("register direct");
        engine.detach(&PCB, dir_reg).expect("detach direct file")
    })
    .expect("first engine");

    // Adopting into a second engine registers the O_DIRECT regular file with LinuxLibaio.
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.active_backends().contains(BackendMask::LINUX_LIBAIO));
        let file = engine.adopt(parcel).expect("adopt direct file").id();
        let align = engine.direct_align(file).expect("direct alignment").expect("O_DIRECT file");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let bytes = u32::try_from(chunk).expect("chunk fits u32");
        let mem_align = align.mem_align().get();
        let pattern = vec![0xA5_u8; chunk];

        let mut write = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned write"));
        write.fill_from(&pattern);
        let wt = engine
            .submit(SyscallOp::WriteDirect { target: file.into(), buf: write, offset: 0 })
            .expect("submit adopted write");
        assert_eq!(engine.backend_of(wt.cookie()), Some(Backend::LinuxLibaio));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(bytes));

        let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned read"));
        let rt = engine
            .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset: 0 })
            .expect("submit adopted read");
        assert_eq!(engine.backend_of(rt.cookie()), Some(Backend::LinuxLibaio));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(bytes));
        let Done::ReadDirect(read) = done.done else { panic!("expected direct read") };
        assert_eq!(read.as_slice(), pattern);
    })
    .expect("second engine");
}

#[test]
fn native_aio_drains_multi_op_batch_and_saturates_without_spilling() {
    let cfg = config(EPOLL | BackendMask::LINUX_LIBAIO).with_capacity(4);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.active_backends().contains(BackendMask::LINUX_LIBAIO));
        let scratch = DirectScratch::new("libaio-batch");
        let _open = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("batch"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct file");
        let fd = created(only(engine));
        let file = engine.register_as::<Seekable>(fd).expect("register direct file").id();
        let align = engine.direct_align(file).expect("direct alignment").expect("O_DIRECT file");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let bytes = u32::try_from(chunk).expect("chunk fits u32");
        let chunk_u64 = u64::try_from(chunk).expect("chunk fits u64");
        let mem_align = align.mem_align().get();

        // Fill all 4 engine slots concurrently on LinuxLibaio.
        let mut cookies = Vec::new();
        for slot in 0_u64..4 {
            let fill_byte = u8::try_from(0x10 + slot).expect("fits u8");
            let mut write = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned write"));
            write.fill_from(&vec![fill_byte; chunk]);
            let offset = slot.checked_mul(chunk_u64).expect("offset fits u64");
            let ticket = engine
                .submit(SyscallOp::WriteDirect { target: file.into(), buf: write, offset })
                .expect("submit batch write");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
            cookies.push(ticket.cookie());
        }

        // A 5th submission returns Busy without spilling to BlockingPool.
        let extra = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned extra"));
        let busy = engine
            .submit(SyscallOp::WriteDirect { target: file.into(), buf: extra, offset: 0 })
            .expect_err("capacity exhaustion must be Busy");
        assert_eq!(busy.error.kind(), ErrorKind::Busy);

        let mut completed = 0_usize;
        while let Some(done) = engine.wait().expect("wait batch write") {
            assert!(cookies.contains(&done.cookie));
            assert_eq!(done.outcome, TerminalOutcome::Completed(bytes));
            completed = completed.checked_add(1).expect("count fits");
        }
        assert_eq!(completed, 4);

        // Read back all 4 offsets concurrently and verify each chunk's contents.
        let mut expected = Vec::new();
        for slot in 0_u64..4 {
            let fill_byte = u8::try_from(0x10 + slot).expect("fits u8");
            let read = IoBuf::new(Heap::aligned(chunk, mem_align).expect("aligned read"));
            let offset = slot.checked_mul(chunk_u64).expect("offset fits u64");
            let ticket = engine
                .submit(SyscallOp::ReadDirect { target: file.into(), buf: read, offset })
                .expect("submit batch read");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxLibaio));
            expected.push((ticket.cookie(), fill_byte));
        }

        let mut verified = 0_usize;
        while let Some(done) = engine.wait().expect("wait batch read") {
            assert_eq!(done.outcome, TerminalOutcome::Completed(bytes));
            let fill_byte = expected
                .iter()
                .find_map(|&(cookie, byte)| (cookie == done.cookie).then_some(byte))
                .expect("known read cookie");
            let Done::ReadDirect(read) = done.done else { panic!("expected direct read") };
            assert!(read.as_slice().iter().all(|&b| b == fill_byte));
            verified = verified.checked_add(1).expect("count fits");
        }
        assert_eq!(verified, 4);
    })
    .expect("engine");
}
