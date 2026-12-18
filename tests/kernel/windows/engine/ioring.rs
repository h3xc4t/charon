//! IoRing (`WinIoRing`) beside the completion port, on NTFS files
//! registered with `register_for_ioring`: positioned transfers, EOF, the
//! pool taking the rest, declines, cancellation and teardown with requests
//! in flight.

use super::*;

const IORING: BackendMask = IOCP.union(BackendMask::WIN_IORING);

/// Runs `test` on an IOCP + IoRing engine. Windows before 11 and Server
/// 2022 lacks IoRing, where the probe must fail and leave IOCP alone.
fn with_ioring(test: impl Fn(&mut Engine<'_, Heap>)) {
    Engine::scope(&PCB, &config(IORING), |engine| {
        if engine.active_backends() == IORING {
            test(engine);
        } else {
            assert_eq!(engine.active_backends(), IOCP, "only the IoRing probe may fail");
        }
    })
    .expect("engine");
}

fn read_at<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
    at: u64,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::try_heap(len).expect("heap"), offset: Some(at) }
}

fn on_ioring(engine: &Engine<'_, Heap>, ticket: &Ticket<'_, Running>) -> bool {
    engine.backend_of(ticket.cookie()) == Some(Backend::WinIoRing)
}

/// Writes `bytes` at offset 0 and checks it all landed.
fn put_at<'e>(engine: &mut Engine<'e, Heap>, target: TargetDescriptor<'e, 'static>, bytes: &[u8]) {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("heap");
    buf.fill_from(bytes);
    let _ticket = engine.submit(SyscallOp::Write { target, buf, offset: Some(0) }).expect("submit");
    let expected = u32::try_from(bytes.len()).expect("fits u32");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected));
}

#[test]
fn opted_in_files_transfer_through_ioring() {
    with_ioring(|engine| {
        let file = engine.register_for_ioring(scratch_file("ioring", 0)).expect("register").id();
        // Without IoRing writes (an early IoRing release), the pool takes them.
        let _write = engine
            .submit(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"hello, styx"),
                offset: Some(0),
            })
            .expect("submit write");
        assert_eq!(
            engine.unregister(file).expect_err("in-flight I/O keeps its registration").kind(),
            ErrorKind::Busy
        );
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(11));
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

        for data_only in [true, false] {
            let ticket =
                engine.submit(SyscallOp::FsSync { target: file.into(), data_only }).expect("sync");
            // A flush would block inside `SubmitIoRing`: the pool takes it.
            assert!(!on_ioring(engine, &ticket));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::FsSync);
        }

        // Short at end of file, then empty past it.
        let ticket = engine.submit(read_at(file.into(), 64, 7)).expect("submit read");
        assert!(on_ioring(engine, &ticket));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"styx");
        let ticket = engine.submit(read_at(file.into(), 8, 4096)).expect("submit EOF read");
        assert!(on_ioring(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // Many at once, each with its own result.
        let tickets: Vec<_> = (0..8_u64)
            .map(|at| engine.submit(read_at(file.into(), 1, at)).expect("submit"))
            .collect();
        for _ in &tickets {
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1));
            let index =
                tickets.iter().position(|t| t.cookie() == done.cookie).expect("known cookie");
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), &b"hello, styx"[index..=index]);
        }
        // No stray port packet or second event follows.
        assert!(engine.wait().expect("wait").is_none());
    });
}

#[test]
fn ioring_declines_stream_positions_and_unregistered_files() {
    with_ioring(|engine| {
        let file =
            engine.register_for_ioring(scratch_file("ioring-decline", 0)).expect("register").id();
        put_at(engine, file.into(), b"abc");

        // A disk transfer without an offset stays the pool's refusal.
        let rejected = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::try_heap(3).expect("heap"),
                offset: None,
            })
            .expect_err("needs an offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        // A borrowed handle is not registered.
        let handle = engine.unregister(file).expect("unregister");
        let ticket = engine.submit(read_at(handle.as_handle().into(), 3, 0)).expect("submit");
        assert!(!on_ioring(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
    });
}

#[test]
fn ordinary_registration_stays_on_the_port() {
    with_ioring(|engine| {
        let file = engine.register(scratch_file("ioring-plain", 0)).expect("register").id();
        put_at(engine, file.into(), b"abc");
        let ticket = engine.submit(read_at(file.into(), 3, 0)).expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIocp));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
    });
}

#[test]
fn ioring_cancel_yields_one_terminal_outcome() {
    with_ioring(|engine| {
        let file =
            engine.register_for_ioring(scratch_file("ioring-cancel", 0)).expect("register").id();
        put_at(engine, file.into(), &[7; 4096]);
        for _ in 0..16 {
            let ticket = engine.submit(read_at(file.into(), 4096, 0)).expect("submit");
            assert!(on_ioring(engine, &ticket));
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(
                matches!(
                    done.outcome,
                    TerminalOutcome::Completed(4096) | TerminalOutcome::Canceled(_)
                ),
                "{:?}",
                done.outcome
            );
            assert!(engine.reap().is_none(), "one terminal event per accepted operation");
        }
    });
}

#[test]
fn ioring_teardown_drains_requests_in_flight() {
    with_ioring(|engine| {
        let file =
            engine.register_for_ioring(scratch_file("ioring-teardown", 0)).expect("register").id();
        put_at(engine, file.into(), &vec![1; 65536]);
        for _ in 0..8 {
            let ticket = engine.submit(read_at(file.into(), 65536, 0)).expect("submit");
            assert!(on_ioring(engine, &ticket));
        }
    });
}

/// A task parked in `Readiness` wakes on IoRing completions, which reach
/// the port only through the thread-pool wait on the ring's event.
#[test]
fn a_task_awaits_ioring_reads() {
    with_ioring(|engine| {
        let file = engine.register_for_ioring(scratch_file("ioring-task", 0)).expect("register");
        let file = file.id();
        put_at(engine, file.into(), b"hello, styx");
        let ticket = engine.submit(read_at(file.into(), 4, 7)).expect("submit");
        assert!(on_ioring(engine, &ticket), "the same reads below take IoRing");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));

        let driver = crate::task::Driver::try_new(engine).expect("allocate");
        let mut readiness = driver.readiness().expect("readiness");
        let waker = crate::task::test_support::thread_waker();
        // Park first, so the completion has to wake the registered waiter.
        assert!(readiness.poll_turn(&mut core::task::Context::from_waker(&waker)).is_pending());
        let head = driver.submit(read_at(file.into(), 5, 0)).expect("head");
        let tail = driver.submit(read_at(file.into(), 4, 7)).expect("tail");
        let (head, tail) =
            crate::task::test_support::local(readiness.run(async { (head.await, tail.await) }))
                .expect("run");
        for (done, bytes) in [(head, &b"hello"[..]), (tail, b"styx")] {
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(bytes.len().try_into().expect("u32"))
            );
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), bytes);
        }
    });
}

#[test]
fn ioring_needs_the_port_primary() {
    for backends in [BackendMask::WIN_IORING | POOL, BackendMask::WIN_IORING] {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert!(!engine.active_backends().contains(BackendMask::WIN_IORING));
        })
        .expect("engine");
    }
}
