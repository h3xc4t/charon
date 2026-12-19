//! IoRing and registered I/O beside the completion port in one engine:
//! each secondary serves only the descriptors opted in to it, a wake for
//! one leaves the other's requests pending, one graph spans all three,
//! cancelling on one leaves the other alone, teardown drains both, and a
//! parked task wakes for both.

use core::cell::Cell;
use core::time::Duration;
use std::io::Write as _;

use super::rio::{new_slab, on_rio, peer_reads, peer_sees_close, rio_pair, slice};
use super::*;
use crate::graph::OpGraph;
use crate::slab::{Slab, SlabSlice};

const WINDOWS: BackendMask = IOCP.union(BackendMask::WIN_IORING).union(BackendMask::WIN_RIO);
const RIO: BackendMask = IOCP.union(BackendMask::WIN_RIO);

/// Whether `engine` runs every Windows backend. Windows before 11 and
/// Server 2022 lacks IoRing: the probe must fail and leave IOCP and RIO.
fn runs_all<S: KernelSource>(engine: &Engine<'_, S>) -> bool {
    if engine.active_backends() == WINDOWS {
        return true;
    }
    assert_eq!(engine.active_backends(), RIO, "only the IoRing probe may fail");
    false
}

/// Runs `test` on an IOCP + IoRing + RIO engine with a registered slab.
fn with_all(test: impl for<'s> Fn(&mut Engine<'_, SlabSlice<'s>>, &'s Slab)) {
    let slab = new_slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(WINDOWS), |engine| {
        if runs_all(engine) {
            engine.register_slab(&slab).expect("register slab");
            test(engine, &slab);
        }
    })
    .expect("engine");
}

fn on<S: KernelSource>(engine: &Engine<'_, S>, ticket: &Ticket<'_, Running>) -> Option<Backend> {
    engine.backend_of(ticket.cookie())
}

/// Fills an IoRing file with `bytes` at offset 0.
fn put<'e, 's>(
    engine: &mut Engine<'e, SlabSlice<'s>>,
    slab: &'s Slab,
    target: TargetDescriptor<'e, 'static>,
    bytes: &[u8],
) {
    let buf = slice(slab, bytes);
    let _ticket = engine.submit(SyscallOp::Write { target, buf, offset: Some(0) }).expect("put");
    let expected = u32::try_from(bytes.len()).expect("fits u32");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected));
}

/// A one-granule read at offset 0.
fn read_at<'e, 's>(
    target: TargetDescriptor<'e, 'static>,
    slab: &'s Slab,
) -> SyscallOp<'e, 'static, SlabSlice<'s>> {
    SyscallOp::Read { target, buf: IoBuf::new(slab.take().expect("granule")), offset: Some(0) }
}

/// Every completion collects a wake for both secondaries. A RIO receive
/// held across IoRing reads and port writes stays pending, re-armed, and
/// completes once the peer writes.
#[test]
fn each_secondary_serves_its_own_descriptors() {
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("coexist-ring", 0)).expect("ring");
        let file = file.id();
        let plain = engine.register(scratch_file("coexist-port", 0)).expect("port").id();
        put(engine, slab, file.into(), b"hello, styx");

        let held = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert!(on_rio(engine, &held));
        for round in 0..4_u64 {
            let read = engine
                .submit(SyscallOp::Read {
                    target: file.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                    offset: Some(round),
                })
                .expect("read");
            assert_eq!(on(engine, &read), Some(Backend::WinIoRing));
            let write = engine
                .submit(SyscallOp::Write {
                    target: plain.into(),
                    buf: slice(slab, b"obol"),
                    offset: Some(round * 4),
                })
                .expect("write");
            assert_eq!(on(engine, &write), Some(Backend::WinIocp));
            let write_cookie = write.cookie();
            let (first, second) = (only(engine), only(engine));
            let (read, write) =
                if first.cookie == read.cookie() { (first, second) } else { (second, first) };
            assert_eq!(write.cookie, write_cookie, "the peer has not written");
            let left = u32::try_from(11 - round).expect("fits u32");
            assert_eq!(read.outcome, TerminalOutcome::Completed(left));
            assert_eq!(write.outcome, TerminalOutcome::Completed(4));
        }
        peer.write_all(b"obol").expect("peer write");
        let done = only(engine);
        assert_eq!(done.cookie, held.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Recv(ref buf) if buf.as_slice() == b"obol");
        // No stray packet and no secondary error follow.
        assert!(engine.wait().expect("wait").is_none());
        engine.unregister_rio(socket).expect("unregister");
    });
}

/// One graph's nodes land on the port, IoRing and RIO: the send starts
/// only once the port write and the IoRing read have both completed.
#[test]
fn a_graph_spans_the_port_ioring_and_rio() {
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("graph-ring", 0)).expect("ring");
        let file = file.id();
        let plain = engine.register(scratch_file("graph-port", 0)).expect("port").id();
        // A graph releases successors only after a full read.
        put(engine, slab, file.into(), &[7; 4096]);

        let graph = OpGraph::build(|graph| {
            let write = SyscallOp::Write {
                target: plain.into(),
                buf: slice(slab, b"port"),
                offset: Some(0),
            };
            let port = graph.add(write, &[]).map_err(|rejected| rejected.error)?;
            let read = SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: Some(0),
            };
            let ring = graph.add(read, &[]).map_err(|rejected| rejected.error)?;
            let send = SyscallOp::Send { target: socket.into(), buf: slice(slab, b"obol") };
            graph.add(send, &[port, ring]).map_err(|rejected| rejected.error)?;
            Ok::<_, Error>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        assert_eq!(on(engine, &tickets[0]), Some(Backend::WinIocp));
        assert_eq!(on(engine, &tickets[1]), Some(Backend::WinIoRing));
        for _ in 0..2 {
            let done = only(engine);
            let expected = if done.cookie == tickets[1].cookie() { 4096 } else { 4 };
            assert_ne!(done.cookie, tickets[2].cookie(), "the send waits for both");
            assert_eq!(done.outcome, TerminalOutcome::Completed(expected));
        }
        assert_eq!(peer_reads(&mut peer, 4), b"obol");
        assert!(on_rio(engine, &tickets[2]));
        let done = only(engine);
        assert_eq!(done.cookie, tickets[2].cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        assert!(engine.graphs.is_empty());
    });
}

/// Cancelling an IoRing read leaves a RIO receive pending; cancelling the
/// receive closes its socket and leaves an IoRing read alone.
#[test]
fn cancelling_on_one_secondary_leaves_the_other() {
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("cancel-ring", 0)).expect("ring");
        let file = file.id();
        put(engine, slab, file.into(), b"hello, styx");
        let held = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let ring = engine.submit(read_at(file.into(), slab)).expect("read");
        assert_eq!(on(engine, &ring), Some(Backend::WinIoRing));
        let canceling = engine.cancel(ring);
        let done = only(engine);
        assert_eq!(done.cookie, canceling.cookie());
        // The read may finish before the cancel reaches the ring.
        assert!(
            matches!(done.outcome, TerminalOutcome::Canceled(_) | TerminalOutcome::Completed(11)),
            "{:?}",
            done.outcome
        );
        peer.write_all(b"obol").expect("peer write");
        let done = only(engine);
        assert_eq!(done.cookie, held.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));

        let held = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let ring = engine.submit(read_at(file.into(), slab)).expect("read");
        assert_eq!(on(engine, &ring), Some(Backend::WinIoRing));
        let canceling = engine.cancel(held);
        let mut outcomes = [None, None];
        for _ in 0..2 {
            let done = only(engine);
            let index = usize::from(done.cookie == ring.cookie());
            assert!(outcomes[index].replace(done.outcome).is_none(), "one event each");
            assert!(done.cookie == ring.cookie() || done.cookie == canceling.cookie());
        }
        assert!(matches!(outcomes[0], Some(TerminalOutcome::Canceled(_))), "{outcomes:?}");
        assert_eq!(outcomes[1], Some(TerminalOutcome::Completed(11)));
        peer_sees_close(&mut peer);
        assert!(engine.reap().is_none());
    });
}

/// The engine ends with IoRing reads and RIO receives in flight: teardown
/// drains both and closes the socket.
#[test]
fn teardown_drains_both_secondaries() {
    let slab = new_slab();
    let (socket, mut peer) = rio_pair();
    let socket = Cell::new(Some(socket));
    let ran = Cell::new(false);
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(WINDOWS), |engine| {
        if !runs_all(engine) {
            return;
        }
        ran.set(true);
        engine.register_slab(&slab).expect("register slab");
        let id = engine.register_for_rio(socket.take().expect("socket")).expect("register").id();
        let file = engine.register_for_ioring(scratch_file("teardown-ring", 0)).expect("ring");
        let file = file.id();
        put(engine, &slab, file.into(), &[1; 4096]);
        for _ in 0..2 {
            let ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            assert!(on_rio(engine, &ticket));
        }
        for _ in 0..4 {
            let ticket = engine
                .submit(SyscallOp::Read {
                    target: file.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                    offset: Some(0),
                })
                .expect("read");
            assert_eq!(on(engine, &ticket), Some(Backend::WinIoRing));
        }
    })
    .expect("engine");
    if ran.get() {
        peer_sees_close(&mut peer);
    }
}

/// A task parked in `Readiness` wakes for an IoRing read and, later, for a
/// RIO receive, whose notification reaches the port as its own packet.
#[test]
fn a_parked_task_wakes_for_both_secondaries() {
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("task-ring", 0)).expect("ring");
        let file = file.id();
        put(engine, slab, file.into(), b"styx");

        let driver = crate::task::Driver::try_new(engine).expect("allocate");
        let mut readiness = driver.readiness().expect("readiness");
        let waker = crate::task::test_support::thread_waker();
        assert!(readiness.poll_turn(&mut core::task::Context::from_waker(&waker)).is_pending());
        let recv = driver
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let read = driver
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: Some(0),
            })
            .expect("read");
        // The peer writes once the task is parked again after the read.
        let (read, recv) = thread::scope(|scope| {
            let writer = thread::Builder::new()
                .spawn_scoped(scope, || {
                    thread::sleep(Duration::from_millis(50));
                    peer.write_all(b"obol").expect("peer write");
                })
                .expect("spawn");
            let pair =
                crate::task::test_support::local(readiness.run(async { (read.await, recv.await) }))
                    .expect("run");
            writer.join().expect("writer");
            pair
        });
        assert_eq!(read.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(read.done, Done::Read(ref buf) if buf.as_slice() == b"styx");
        assert_eq!(recv.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(recv.done, Done::Recv(ref buf) if buf.as_slice() == b"obol");
    });
}

/// Without the port primary, neither secondary starts.
#[test]
fn both_secondaries_need_the_port_primary() {
    let secondaries = BackendMask::WIN_IORING.union(BackendMask::WIN_RIO);
    for backends in [secondaries | POOL, secondaries] {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert!(!engine.active_backends().intersects(secondaries));
        })
        .expect("engine");
    }
}

/// Asserts that dedicated IOCP keys prevent idle and single-secondary polls
/// and redundant `RIONotify` (`WSAEALREADY`) re-arms.
#[test]
fn dedicated_keys_isolate_idle_and_single_secondary_wakes() {
    const ROUNDS: u64 = 128;

    // 1. Idle secondaries: IOCP writes with both secondaries active but unused.
    with_all(|engine, slab| {
        let plain = engine.register(scratch_file("meas-idle", 0)).expect("port").id();
        for round in 0..ROUNDS {
            let ticket = engine
                .submit(SyscallOp::Write {
                    target: plain.into(),
                    buf: slice(slab, b"obol"),
                    offset: Some(round * 4),
                })
                .expect("write");
            assert_eq!(on(engine, &ticket), Some(Backend::WinIocp));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        }
        let (ir_polls, _, ir_arms) = engine.drivers.ioring().expect("ioring").wake_stats();
        let (rio_polls, _, rio_notify, _) = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(ir_polls, 0, "idle IoRing must not be polled on IOCP completions");
        assert_eq!(ir_arms, 0);
        assert_eq!(rio_polls, 0, "idle RIO must not be polled on IOCP completions");
        assert_eq!(rio_notify, 0);
    });

    // 2. Single-secondary IoRing with a held RIO recv in flight.
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("meas-ring", 0)).expect("ring").id();
        put(engine, slab, file.into(), b"hello, styx");
        let held = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert!(on_rio(engine, &held));
        let rio0 = engine.drivers.rio().expect("rio").wake_stats();
        for _ in 0..ROUNDS {
            let ticket = engine.submit(read_at(file.into(), slab)).expect("read");
            assert_eq!(on(engine, &ticket), Some(Backend::WinIoRing));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(11));
        }
        let rio1 = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(rio1.0 - rio0.0, 0, "IoRing wakes must not poll held RIO");
        assert_eq!(rio1.2 - rio0.2, 0, "IoRing wakes must not rearm RIONotify");
        assert_eq!(rio1.3 - rio0.3, 0, "no redundant WSAEALREADY RIONotify");
        peer.write_all(b"done").expect("peer write");
        assert_eq!(only(engine).cookie, held.cookie());
        engine.unregister_rio(socket).expect("unregister");
    });

    // 3. Single-secondary RIO recvs with IoRing active but idle.
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let ir0 = engine.drivers.ioring().expect("ioring").wake_stats();
        let rio0 = engine.drivers.rio().expect("rio").wake_stats();
        for _ in 0..ROUNDS {
            let recv = engine
                .submit(SyscallOp::Recv {
                    target: socket.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            assert!(on_rio(engine, &recv));
            peer.write_all(b"obol").expect("peer write");
            let done = only(engine);
            assert_eq!(done.cookie, recv.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        }
        let ir1 = engine.drivers.ioring().expect("ioring").wake_stats();
        let rio1 = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(ir1.0 - ir0.0, 0, "RIO wakes must not poll idle IoRing");
        assert_eq!(ir1.2 - ir0.2, 0, "RIO wakes must not arm idle IoRing");
        assert_eq!(rio1.3 - rio0.3, 0, "no redundant WSAEALREADY RIONotify");
        engine.unregister_rio(socket).expect("unregister");
    });
}

/// Asserts that mixed IOCP + IoRing + RIO traffic completes every round
/// without redundant `WSAEALREADY` `RIONotify` re-arms.
#[test]
fn dedicated_keys_isolate_mixed_secondary_wakes() {
    const ROUNDS: u64 = 128;

    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("meas-mix-ring", 0)).expect("ring").id();
        let plain = engine.register(scratch_file("meas-mix-port", 0)).expect("port").id();
        put(engine, slab, file.into(), b"hello, styx");
        let rio0 = engine.drivers.rio().expect("rio").wake_stats();
        for round in 0..ROUNDS {
            let recv = engine
                .submit(SyscallOp::Recv {
                    target: socket.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            let read = engine.submit(read_at(file.into(), slab)).expect("read");
            let write = engine
                .submit(SyscallOp::Write {
                    target: plain.into(),
                    buf: slice(slab, b"obol"),
                    offset: Some(round * 4),
                })
                .expect("write");
            peer.write_all(b"obol").expect("peer write");
            let mut seen = 0_u8;
            for _ in 0..3 {
                let done = only(engine);
                seen |= u8::from(done.cookie == recv.cookie())
                    | (u8::from(done.cookie == read.cookie()) << 1)
                    | (u8::from(done.cookie == write.cookie()) << 2);
            }
            assert_eq!(seen, 7);
        }
        let rio1 = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(rio1.3 - rio0.3, 0, "mixed workload must not redundantly rearm RIONotify");
        engine.unregister_rio(socket).expect("unregister");
    });
}

/// Late control packets on dedicated keys never produce user completions,
/// coalesce into a single drain, and do not re-arm an idle secondary.
#[test]
fn late_control_packets_and_coalescing_preserve_isolation() {
    with_all(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("late-pkt-ring", 0)).expect("ring").id();
        put(engine, slab, file.into(), b"styx");

        let crate::task::readiness::WaitSource::Port(port) =
            engine.drivers.primary().wait_source(&engine.wake).expect("dup port")
        else {
            panic!("expected IOCP wait source");
        };
        let ir0 = engine.drivers.ioring().expect("ioring").wake_stats();
        let rio0 = engine.drivers.rio().expect("rio").wake_stats();

        // Duplicate late packets while idle coalesce into one empty drain each
        // with zero re-arms and zero user completions.
        for _ in 0..4 {
            crate::sys::iocp::notify_with_key(&port, crate::sys::iocp::IORING_KEY);
            crate::sys::iocp::notify_with_key(&port, crate::sys::iocp::RIO_KEY);
            crate::sys::iocp::notify_with_key(&port, crate::sys::iocp::WAKE_KEY);
        }
        assert!(engine.reap().is_none());
        let ir1 = engine.drivers.ioring().expect("ioring").wake_stats();
        let rio1 = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(ir1.0 - ir0.0, 1, "coalesced late IoRing packets");
        assert_eq!(ir1.2 - ir0.2, 0, "idle late IoRing packet must not rearm");
        assert_eq!(rio1.0 - rio0.0, 1, "coalesced late RIO packets");
        assert_eq!(rio1.2 - rio0.2, 0, "idle late RIO packet must not call RIONotify");

        // Normal work on both secondaries still completes after late packets.
        let recv = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let read = engine.submit(read_at(file.into(), slab)).expect("read");
        peer.write_all(b"obol").expect("peer write");
        let mut seen = 0_u8;
        for _ in 0..2 {
            let done = only(engine);
            if done.cookie == recv.cookie() {
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                seen |= 1;
            } else if done.cookie == read.cookie() {
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                seen |= 2;
            }
        }
        assert_eq!(seen, 3);
        engine.unregister_rio(socket).expect("unregister");
    });
}

/// The parked task waiter isolates secondary wakes on `receive_packet`:
/// IoRing completions waking `Readiness` do not poll or rearm a held RIO recv,
/// and dropping `Readiness` mid-flight hands remaining work back to `Engine`.
#[test]
fn parked_task_waiter_isolates_secondary_wakes_and_handles_shutdown() {
    with_all(|engine, slab| {
        let (socket, peer) = rio_pair();
        let socket = engine.register_for_rio(socket).expect("register socket").id();
        let file = engine.register_for_ioring(scratch_file("task-iso-ring", 0)).expect("ring").id();
        put(engine, slab, file.into(), b"styx");

        // Hold a RIO recv while driving 16 IoRing reads through the parked waiter.
        let held = engine
            .submit(SyscallOp::Recv {
                target: socket.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert!(on_rio(engine, &held));
        let rio0 = engine.drivers.rio().expect("rio").wake_stats();

        {
            let driver = crate::task::Driver::try_new(engine).expect("allocate");
            let mut readiness = driver.readiness().expect("readiness");
            for _ in 0..16 {
                let read = driver.submit(read_at(file.into(), slab)).expect("read");
                let done = crate::task::test_support::local(readiness.run(read)).expect("run read");
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            }
            // Drop `Readiness` while `held` is still pending on RIO.
        }
        let rio1 = engine.drivers.rio().expect("rio").wake_stats();
        assert_eq!(rio1.0 - rio0.0, 0, "parked waiter IoRing wakes must not poll held RIO");
        assert_eq!(rio1.2 - rio0.2, 0, "parked waiter IoRing wakes must not rearm RIONotify");

        // After `Readiness` drops, direct `Engine::wait` still receives the RIO wake.
        let mut peer = peer;
        peer.write_all(b"obol").expect("peer write");
        let done = only(engine);
        assert_eq!(done.cookie, held.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        engine.unregister_rio(socket).expect("unregister");
    });
}

fn check_stress_completion<S: KernelSource>(
    done: &Completion<S>,
    read_cookie: CompletionCookie,
    write_cookie: CompletionCookie,
    recv_cookie: CompletionCookie,
) {
    if done.cookie == read_cookie {
        assert_eq!(done.outcome, TerminalOutcome::Completed(4096));
    } else if done.cookie == write_cookie || done.cookie == recv_cookie {
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
    }
}

/// Stresses simultaneous completion, alternating cancellation, and teardown
/// shutdown with IOCP, IoRing, and RIO all active together.
#[test]
fn stress_simultaneous_completion_cancel_and_shutdown() {
    let slab = new_slab();
    let (socket, mut peer) = rio_pair();
    let socket = Cell::new(Some(socket));
    let ran = Cell::new(false);
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(WINDOWS), |engine| {
        if !runs_all(engine) {
            return;
        }
        ran.set(true);
        engine.register_slab(&slab).expect("register slab");
        let sock = engine.register_for_rio(socket.take().expect("socket")).expect("register").id();
        let file = engine.register_for_ioring(scratch_file("stress-ring", 0)).expect("ring").id();
        let plain = engine.register(scratch_file("stress-port", 0)).expect("port").id();
        put(engine, &slab, file.into(), &[0x5a; 4096]);

        for round in 0..32_u64 {
            let r1 = engine.submit(read_at(file.into(), &slab)).expect("read 1");
            let r2 = engine.submit(read_at(file.into(), &slab)).expect("read 2");
            let w1 = engine
                .submit(SyscallOp::Write {
                    target: plain.into(),
                    buf: slice(&slab, b"obol"),
                    offset: Some(round * 4),
                })
                .expect("write");
            let recv = engine
                .submit(SyscallOp::Recv {
                    target: sock.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            let _canceled = if round % 2 == 0 { Some(engine.cancel(r2)) } else { None };
            peer.write_all(b"obol").expect("peer write");
            for _ in 0..4 {
                let done = only(engine);
                check_stress_completion(&done, r1.cookie(), w1.cookie(), recv.cookie());
            }
        }

        // Leave work in flight on both secondaries for teardown to cancel and drain.
        let _rio_left = engine
            .submit(SyscallOp::Recv {
                target: sock.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("teardown recv");
        let _ring_left = engine.submit(read_at(file.into(), &slab)).expect("teardown read");
    })
    .expect("engine");
    if ran.get() {
        peer_sees_close(&mut peer);
    }
}
