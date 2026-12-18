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

fn ioring_fixed_transfers<S: KernelSource>(engine: &Engine<'_, S>) -> u32 {
    engine.drivers.ioring().map_or(0, crate::sys::ioring::Driver::fixed_transfers)
}

fn test_slab() -> Slab {
    Slab::new(crate::slab::GranuleOrder::new(12).expect("order"), 8, crate::slab::PageSize::Base)
        .expect("slab")
}

#[test]
fn ioring_registered_buffers_lower_and_direct() {
    use crate::slab::{Pinning, SlabSlice};

    let slab = test_slab();
    let unregistered = test_slab();
    let cfg = config(IORING).with_registered_buffers(2);
    Engine::<SlabSlice<'_>>::scope(&PCB, &cfg, |engine| {
        if engine.active_backends() != IORING {
            assert_eq!(engine.active_backends(), IOCP, "only the IoRing probe may fail");
            return;
        }
        assert_eq!(engine.register_slab(&slab).expect("register slab"), Pinning::Pinned);
        // Re-registering the same slab is idempotent and does not consume a second slot.
        assert_eq!(engine.register_slab(&slab).expect("re-register slab"), Pinning::Pinned);

        let file =
            engine.register_for_ioring(scratch_file("ioring-fixed", 0)).expect("register").id();

        // Write, short EOF read, and past-EOF read lower to IORING_REF_REGISTERED.
        let before = ioring_fixed_transfers(engine);
        let mut wbuf = IoBuf::new(slab.take().expect("granule"));
        wbuf.fill_from(b"registered-one");
        let w = engine
            .submit(SyscallOp::Write { target: file.into(), buf: wbuf, offset: Some(0) })
            .expect("write slab");
        assert_eq!(engine.backend_of(w.cookie()), Some(Backend::WinIoRing));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(14));

        let r = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: Some(10),
            })
            .expect("read slab");
        assert_eq!(engine.backend_of(r.cookie()), Some(Backend::WinIoRing));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(rbuf) = done.done else { panic!("not a read") };
        assert_eq!(rbuf.as_slice(), b"-one");

        let eof = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: Some(4096),
            })
            .expect("eof read slab");
        assert_eq!(engine.backend_of(eof.cookie()), Some(Backend::WinIoRing));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_eq!(ioring_fixed_transfers(engine), before + 3);

        // Unregistered slab still succeeds via IORING_REF_RAW without incrementing fixed count.
        let raw_before = ioring_fixed_transfers(engine);
        let raw = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(unregistered.take().expect("granule")),
                offset: Some(0),
            })
            .expect("read raw");
        assert_eq!(engine.backend_of(raw.cookie()), Some(Backend::WinIoRing));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(14));
        assert_eq!(ioring_fixed_transfers(engine), raw_before);

        // Direct transfers (ReadDirect / WriteDirect) also lower to IORING_REF_REGISTERED.
        let direct = engine
            .register_for_ioring(scratch_file("ioring-fixed-direct", FILE_FLAG_NO_BUFFERING))
            .expect("register direct")
            .id();
        let direct_before = ioring_fixed_transfers(engine);
        let mut dw = IoBuf::new(slab.take().expect("granule"));
        dw.fill_from(&[0xA5; 4096]);
        let wt = engine
            .submit(SyscallOp::WriteDirect { target: direct.into(), buf: dw, offset: 0 })
            .expect("write direct");
        assert_eq!(engine.backend_of(wt.cookie()), Some(Backend::WinIoRing));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4096));

        let rt = engine
            .submit(SyscallOp::ReadDirect {
                target: direct.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: 0,
            })
            .expect("read direct");
        assert_eq!(engine.backend_of(rt.cookie()), Some(Backend::WinIoRing));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4096));
        let Done::ReadDirect(drbuf) = done.done else { panic!("not a direct read") };
        assert!(drbuf.as_slice().iter().all(|&b| b == 0xA5));
        assert_eq!(ioring_fixed_transfers(engine), direct_before + 2);
    })
    .expect("engine");
}

#[test]
fn ioring_registered_buffers_replace_and_refuse() {
    use crate::slab::{Pinning, SlabSlice};

    let slab1 = test_slab();
    let slab2 = test_slab();
    let slab3 = test_slab();
    let cfg = config(IORING).with_registered_buffers(2);
    Engine::<SlabSlice<'_>>::scope(&PCB, &cfg, |engine| {
        if engine.active_backends() != IORING {
            assert_eq!(engine.active_backends(), IOCP, "only the IoRing probe may fail");
            return;
        }
        assert_eq!(engine.register_slab(&slab1).expect("register slab1"), Pinning::Pinned);
        let file =
            engine.register_for_ioring(scratch_file("ioring-replace", 0)).expect("register").id();
        let mut init = IoBuf::new(slab1.take().expect("granule"));
        init.fill_from(b"registered-one");
        let _seed = engine
            .submit(SyscallOp::Write { target: file.into(), buf: init, offset: Some(0) })
            .expect("seed");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(14));

        // Refusal before submission: registering a second slab while an IoRing transfer is
        // in flight returns Busy so in-flight ops never observe a replaced table.
        let inflight = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab1.take().expect("granule")),
                offset: Some(0),
            })
            .expect("in-flight read");
        assert_eq!(engine.backend_of(inflight.cookie()), Some(Backend::WinIoRing));
        assert_eq!(
            engine.register_slab(&slab2).expect_err("refused while in flight").kind(),
            ErrorKind::Busy
        );
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(14));

        // Registration replacement: adding slab2 replaces the kernel table with [slab1, slab2].
        assert_eq!(engine.register_slab(&slab2).expect("register slab2"), Pinning::Pinned);

        // Refusal before submission: table is now full (capacity 2).
        assert_eq!(
            engine.register_slab(&slab3).expect_err("buffer table full").kind(),
            ErrorKind::Busy
        );

        // Both slab1 (index 0) and slab2 (index 1) transfer via IORING_REF_REGISTERED.
        let both_before = ioring_fixed_transfers(engine);
        let mut w2 = IoBuf::new(slab2.take().expect("granule"));
        w2.fill_from(b"registered-two");
        let t2 = engine
            .submit(SyscallOp::Write { target: file.into(), buf: w2, offset: Some(0) })
            .expect("write slab2");
        assert_eq!(engine.backend_of(t2.cookie()), Some(Backend::WinIoRing));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(14));

        let t1 = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab1.take().expect("granule")),
                offset: Some(0),
            })
            .expect("read slab1 after replacement");
        assert_eq!(engine.backend_of(t1.cookie()), Some(Backend::WinIoRing));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(14));
        let Done::Read(rbuf) = done.done else { panic!("not a read") };
        assert_eq!(rbuf.as_slice(), b"registered-two");
        assert_eq!(ioring_fixed_transfers(engine), both_before + 2);
    })
    .expect("engine");

    // Zero registered_buffers disables pinning cleanly without failing registration.
    let zero_cfg = config(IORING).with_registered_buffers(0);
    Engine::<SlabSlice<'_>>::scope(&PCB, &zero_cfg, |engine| {
        if engine.active_backends() != IORING {
            return;
        }
        assert_eq!(engine.register_slab(&slab1).expect("unpinned"), Pinning::Unpinned);
    })
    .expect("engine");
}

#[test]
fn ioring_queue_exhaustion_preserves_ownership_and_recovers() {
    let cfg = config(IORING).with_capacity(8).with_ring_entries(2);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        if engine.active_backends() != IORING {
            assert_eq!(engine.active_backends(), IOCP, "only the IoRing probe may fail");
            return;
        }
        let file =
            engine.register_for_ioring(scratch_file("ioring-exhaust", 0)).expect("register").id();
        put_at(engine, file.into(), &[0x5A; 4096]);

        let t1 = engine.submit(read_at(file.into(), 4096, 0)).expect("first");
        let t2 = engine.submit(read_at(file.into(), 4096, 0)).expect("second");
        assert!(on_ioring(engine, &t1));
        assert!(on_ioring(engine, &t2));

        // The 3rd submission hits the IoRing driver's limit (2), not the engine's (8),
        // and must reject with Busy without spilling or losing the buffer.
        let rejected =
            engine.submit(read_at(file.into(), 4096, 0)).expect_err("ring queue full must reject");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);

        // Drain the two in-flight reads, then re-submit the returned op.
        for _ in 0..2 {
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4096));
        }
        let t3 = engine.submit(rejected.op).expect("resubmit after drain");
        assert!(on_ioring(engine, &t3));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4096));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert!(buf.as_slice().iter().all(|&b| b == 0x5A));
    })
    .expect("engine");
}

#[test]
fn ioring_cancel_and_teardown_with_registered_buffers() {
    use crate::slab::{Pinning, SlabSlice};

    let slab1 = test_slab();
    let slab2 = test_slab();
    let cfg = config(IORING).with_registered_buffers(2);
    Engine::<SlabSlice<'_>>::scope(&PCB, &cfg, |engine| {
        if engine.active_backends() != IORING {
            return;
        }
        assert_eq!(engine.register_slab(&slab1).expect("register slab1"), Pinning::Pinned);
        let file = engine
            .register_for_ioring(scratch_file("ioring-fixed-cancel", 0))
            .expect("register")
            .id();
        let mut init = IoBuf::new(slab1.take().expect("granule"));
        init.fill_from(&[0x3C; 4096]);
        let _seed = engine
            .submit(SyscallOp::Write { target: file.into(), buf: init, offset: Some(0) })
            .expect("seed");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4096));

        for _ in 0..8 {
            let ticket = engine
                .submit(SyscallOp::Read {
                    target: file.into(),
                    buf: IoBuf::new(slab1.take().expect("granule")),
                    offset: Some(0),
                })
                .expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIoRing));
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(matches!(
                done.outcome,
                TerminalOutcome::Completed(4096) | TerminalOutcome::Canceled(_)
            ));
            assert!(engine.reap().is_none());
        }

        // Replacing the buffer table after cancelled ops succeeds even if a stale
        // internal cancel CQE was still in the completion queue.
        assert_eq!(engine.register_slab(&slab2).expect("register slab2"), Pinning::Pinned);

        // Leave registered-buffer reads in flight at scope exit to verify teardown drain.
        for _ in 0..4 {
            let ticket = engine
                .submit(SyscallOp::Read {
                    target: file.into(),
                    buf: IoBuf::new(slab2.take().expect("granule")),
                    offset: Some(0),
                })
                .expect("in-flight teardown read");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIoRing));
        }
    })
    .expect("engine");
}
