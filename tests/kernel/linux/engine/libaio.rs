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
