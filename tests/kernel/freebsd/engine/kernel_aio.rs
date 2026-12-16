//! `BsdKernelAio` on registered regular files of the file system `TMPDIR`
//! names (UFS or ZFS): positioned transfers, `fsync`, EOF, declines,
//! cancellation and teardown with requests in flight.

use super::*;

use std::os::unix::fs::FileExt as _;

const AIO: BackendMask = ALL[1];

fn read_at<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
    at: u64,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::new(Heap::new(len)), offset: Some(at) }
}

fn on_aio(engine: &Engine<'_, Heap>, ticket: &Ticket<'_, Running>) -> bool {
    engine.backend_of(ticket.cookie()) == Some(Backend::BsdKernelAio)
}

#[test]
fn registered_files_transfer_and_sync_through_kernel_aio() {
    each(&[AIO], |engine| {
        let file = engine.register(scratch_file()).expect("register");

        let ticket = engine
            .submit(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"hello, styx"),
                offset: Some(0),
            })
            .expect("submit write");
        assert!(on_aio(engine, &ticket));
        assert_eq!(
            engine.unregister(file).expect_err("in-flight AIO keeps its registration").kind(),
            ErrorKind::Busy
        );
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(11));
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

        for data_only in [true, false] {
            let ticket =
                engine.submit(SyscallOp::FsSync { target: file.into(), data_only }).expect("sync");
            assert!(on_aio(engine, &ticket));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::FsSync);
        }

        // Short at end of file, then empty past it.
        let ticket = engine.submit(read_at(file.into(), 64, 7)).expect("submit read");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"styx");
        let ticket = engine.submit(read_at(file.into(), 8, 4096)).expect("submit EOF read");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // Every slot at once, each with its own result.
        let tickets: Vec<_> = (0..8_u64)
            .map(|at| engine.submit(read_at(file.into(), 1, at)).expect("submit"))
            .collect();
        let mut seen = 0;
        for _ in &tickets {
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1));
            let index =
                tickets.iter().position(|t| t.cookie() == done.cookie).expect("known cookie");
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), &b"hello, styx"[index..=index]);
            seen += 1;
        }
        assert_eq!(seen, 8);
        assert!(engine.wait().expect("wait").is_none());
    });
}

#[test]
fn kernel_aio_declines_position_appends_and_unregistered_files() {
    each(&[AIO], |engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), b"abc");

        // The file position is the pool's.
        let ticket = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(Heap::new(3)),
                offset: None,
            })
            .expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));

        // A borrowed descriptor is not registered.
        let fd = engine.unregister(file).expect("unregister");
        let ticket = engine.submit(read_at(fd.as_fd().into(), 3, 0)).expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));

        // A positioned write to an append descriptor keeps its pool semantics.
        rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::APPEND).expect("set O_APPEND");
        let file = engine.register(fd).expect("register");
        let ticket = engine
            .submit(SyscallOp::Write { target: file.into(), buf: filled(b"d"), offset: Some(0) })
            .expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));

        // Reads on the append descriptor still use AIO.
        let ticket = engine.submit(read_at(file.into(), 8, 0)).expect("submit");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
    });
}

#[test]
fn kernel_aio_cancel_yields_one_terminal_outcome() {
    each(&[AIO], |engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), &[7; 4096]);
        for _ in 0..16 {
            let ticket = engine.submit(read_at(file.into(), 4096, 0)).expect("submit");
            assert!(on_aio(engine, &ticket));
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(matches!(
                done.outcome,
                TerminalOutcome::Completed(4096) | TerminalOutcome::Canceled(_)
            ));
            assert!(engine.reap().is_none(), "one terminal event per accepted operation");
        }
    });
}

#[test]
fn kernel_aio_teardown_drains_requests_in_flight() {
    each(&[AIO], |engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), &vec![1; 65536]);
        for _ in 0..8 {
            let ticket = engine.submit(read_at(file.into(), 65536, 0)).expect("submit");
            assert!(on_aio(engine, &ticket));
        }
    });
}

#[test]
fn kernel_aio_needs_the_kqueue_primary() {
    for backends in [BackendMask::BSD_KERNEL_AIO | POOL, BackendMask::BSD_KERNEL_AIO] {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert!(!engine.active_backends().contains(BackendMask::BSD_KERNEL_AIO));
        })
        .expect("engine");
    }
}

/// Writes `bytes` at offset 0 and checks it all landed.
fn put_at<'e>(engine: &mut Engine<'e, Heap>, target: TargetDescriptor<'e, '_>, bytes: &[u8]) {
    let mut buf = IoBuf::new(Heap::new(bytes.len()));
    buf.fill_from(bytes);
    let _ticket = engine.submit(SyscallOp::Write { target, buf, offset: Some(0) }).expect("submit");
    let expected = u32::try_from(bytes.len()).expect("fits u32");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected));
}

#[test]
fn kernel_aio_reads_what_other_writers_wrote() {
    each(&[AIO], |engine| {
        let fd = scratch_file();
        let mirror = std::fs::File::from(fd.try_clone().expect("dup"));
        mirror.write_all_at(b"from outside", 0).expect("write");
        let file = engine.register(fd).expect("register");
        let ticket = engine.submit(read_at(file.into(), 7, 5)).expect("submit");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"outside");
    });
}
