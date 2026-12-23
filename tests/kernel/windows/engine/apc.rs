//! Alertable I/O (`WinApc`) beside the completion port: transfers on
//! overlapped handles no port holds, and the application's own APCs with
//! and without the opt-in.

use std::os::windows::io::AsHandle as _;

use windows_sys::Win32::System::Threading::{GetCurrentThread, QueueUserAPC, SleepEx};

use super::*;

const APC: BackendMask = BackendMask::WIN_IOCP.union(BackendMask::WIN_APC);

fn with_apc(test: impl Fn(&mut Engine<'_, Heap>)) {
    let config = config(APC).with_quirks(Quirks::ALERTABLE_WAITS);
    Engine::scope(&PCB, &config, |engine| {
        assert_eq!(engine.active_backends(), APC);
        test(engine);
    })
    .expect("engine");
}

fn read<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
    offset: Option<u64>,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::try_heap(len).expect("heap"), offset }
}

/// Counts its calls in the `AtomicU32` its argument points at.
unsafe extern "system" fn count(calls: usize) {
    // SAFETY: the tests pass a counter that outlives the wait.
    let calls = unsafe { &*core::ptr::with_exposed_provenance::<AtomicU32>(calls) };
    calls.fetch_add(1, Ordering::Relaxed);
}

/// Queues an APC of the application's to this thread.
fn queue_apc(calls: &AtomicU32) {
    let argument = core::ptr::from_ref(calls).expose_provenance();
    // SAFETY: returns this thread's pseudo-handle.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: `calls` outlives this thread's alertable waits.
    assert_ne!(unsafe { QueueUserAPC(Some(count), thread, argument) }, 0);
}

#[test]
fn unassociated_handles_transfer_through_apcs() {
    with_apc(|engine| {
        let file = scratch_file("apc", 0);
        let write = engine
            .submit(SyscallOp::Write {
                target: file.as_handle().into(),
                buf: filled(b"obol"),
                offset: Some(4),
            })
            .expect("write");
        assert_eq!(engine.backend_of(write.cookie()), Some(Backend::WinApc));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let _read = engine.submit(read(file.as_handle().into(), 16, Some(0))).expect("read");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(8));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"\0\0\0\0obol");
        let _eof = engine.submit(read(file.as_handle().into(), 4, Some(8))).expect("read at end");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let (server, mut client) = pipe();
        let waiting = engine.submit(read(server.as_handle().into(), 8, None)).expect("pipe read");
        assert_eq!(engine.backend_of(waiting.cookie()), Some(Backend::WinApc));
        assert!(engine.reap().is_none(), "nothing was written to the pipe");
        std::io::Write::write_all(&mut client, b"styx").expect("client write");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"styx");

        drop(client);
        let _hung_up = engine.submit(read(server.as_handle().into(), 8, None)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

/// Port packets and routines end the same wait, whichever comes first.
#[test]
fn apcs_and_port_packets_share_one_wait() {
    with_apc(|engine| {
        let (plain, mut plain_client) = pipe();
        let (server, mut port_client) = pipe();
        let id = engine.register(server).expect("register").id();
        for _ in 0..50 {
            let by_apc = engine.submit(read(plain.as_handle().into(), 8, None)).expect("apc");
            let by_port = engine.submit(read_op(id.into(), 8)).expect("port");
            assert_eq!(engine.backend_of(by_apc.cookie()), Some(Backend::WinApc));
            assert_eq!(engine.backend_of(by_port.cookie()), Some(Backend::WinIocp));
            std::io::Write::write_all(&mut plain_client, b"apc").expect("write");
            std::io::Write::write_all(&mut port_client, b"port").expect("write");
            for _ in 0..2 {
                let done = engine.wait().expect("wait").expect("in flight");
                let expected = 3 + u32::from(done.cookie == by_port.cookie());
                assert_eq!(done.outcome, TerminalOutcome::Completed(expected));
            }
        }
    });
}

#[test]
fn batched_transfers_each_end_once() {
    with_apc(|engine| {
        let file = scratch_file("apc-order", 0);
        let tickets: Vec<_> = (0..4)
            .map(|at| {
                let op = SyscallOp::Write {
                    target: file.as_handle().into(),
                    buf: filled(b"x"),
                    offset: Some(at),
                };
                engine.submit(op).expect("write").cookie()
            })
            .collect();
        let mut done: Vec<_> =
            (0..4).map(|_| engine.wait().expect("wait").expect("in flight").cookie).collect();
        done.sort_by_key(|cookie| tickets.iter().position(|ticket| ticket == cookie));
        assert_eq!(done, tickets);
    });
}

#[test]
fn a_cancelled_transfer_returns_its_buffer() {
    with_apc(|engine| {
        let (server, _client) = pipe();
        let ticket = engine.submit(read(server.as_handle().into(), 32, None)).expect("read");
        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.capacity() == 32);
    });
}

/// The routine runs in the application's own alertable wait, outside the
/// engine, and the next wait still reports the transfer.
#[test]
fn a_routine_may_run_in_the_applications_wait() {
    with_apc(|engine| {
        let (server, mut client) = pipe();
        let _read = engine.submit(read(server.as_handle().into(), 8, None)).expect("read");
        std::io::Write::write_all(&mut client, b"styx").expect("write");
        // SAFETY: only this engine's routine is queued.
        unsafe { SleepEx(5000, 1) };
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
    });
}

#[test]
fn a_full_engine_refuses_another_transfer() {
    let config = config(APC).with_capacity(1).with_quirks(Quirks::ALERTABLE_WAITS);
    let (server, _client) = pipe();
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let _held = engine.submit(read(server.as_handle().into(), 8, None)).expect("read");
        let refused = engine.submit(read(server.as_handle().into(), 8, None)).expect_err("full");
        assert_eq!(refused.error.kind(), ErrorKind::Busy);
        core::assert_matches!(refused.op, SyscallOp::Read { .. });
        // Teardown cancels and drains the first.
    })
    .expect("teardown drains");
}

/// What the routine cannot serve is left to the next backend, here none.
#[test]
fn other_handles_are_declined() {
    with_apc(|engine| {
        let synchronous = scratch_file_with_flags("apc-sync", 0);
        let refused = engine
            .submit(read(synchronous.as_handle().into(), 8, Some(0)))
            .expect_err("a synchronous handle");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let file = scratch_file("apc-position", 0);
        let refused =
            engine.submit(read(file.as_handle().into(), 8, None)).expect_err("no position");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let id = engine.register(scratch_file("apc-port", 0)).expect("register").id();
        let ticket = engine.submit(read(id.into(), 8, Some(0))).expect("registered");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIocp));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

/// Q16, both sides: only the opted-in engine runs the application's APC.
#[test]
fn application_apcs_run_only_behind_the_opt_in() {
    let calls = AtomicU32::new(0);
    let expire = |engine: &mut Engine<'_, Heap>| {
        let _timer = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(5) })
            .expect("timer");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    };
    Engine::scope(&PCB, &config(APC), |engine| {
        assert_eq!(engine.active_backends(), BackendMask::WIN_IOCP, "needs the opt-in");
        let (server, _client) = pipe();
        let refused =
            engine.submit(read(server.as_handle().into(), 8, None)).expect_err("no route");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        queue_apc(&calls);
        expire(engine);
        assert_eq!(calls.load(Ordering::Relaxed), 0, "left queued");
    })
    .expect("engine");
    // SAFETY: runs the APC queued above.
    unsafe { SleepEx(0, 1) };
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    with_apc(|engine| {
        queue_apc(&calls);
        expire(engine);
        assert_eq!(calls.load(Ordering::Relaxed), 2, "ran during the wait");
    });
}

/// A readiness adapter waits on another thread, which no APC of this one
/// can wake: transfers are refused while it is registered.
#[test]
fn readiness_adapters_suspend_apc_transfers() {
    with_apc(|engine| {
        let (server, mut client) = pipe();
        let driver = crate::task::Driver::try_new(engine).expect("allocate");
        let waiting =
            driver.submit(read(server.as_handle().into(), 8, None)).expect("before readiness");
        assert_eq!(driver.readiness().expect_err("in flight").kind(), ErrorKind::Busy);
        std::io::Write::write_all(&mut client, b"styx").expect("write");
        let done = driver.block_on(waiting).expect("run");
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));

        let readiness = driver.readiness().expect("readiness");
        let refused =
            driver.submit(read(server.as_handle().into(), 8, None)).expect_err("suspended");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        drop(readiness);
        std::io::Write::write_all(&mut client, b"obol").expect("write");
        let resumed = driver.submit(read(server.as_handle().into(), 8, None)).expect("resumed");
        let done = driver.block_on(resumed).expect("run");
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
    });
}
