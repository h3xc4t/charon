//! A `ProcessControlBlock` built `with_shared_pool`: engines on several
//! threads share its workers, one ending leaves the others running, and
//! work that may wait without bound is declined. Each test builds its own
//! block, so the shared `PCB` keeps per-engine pools for every other test.

use super::*;

use core::num::NonZeroUsize;

/// Primaries that hand regular-file I/O to the pool.
#[cfg(target_os = "linux")]
const ROUTED: [BackendMask; 2] = [EPOLL, POOL];
#[cfg(kqueue)]
const ROUTED: [BackendMask; 2] = [KQUEUE, POOL];

const fn shared(workers: usize, jobs: usize) -> ProcessControlBlock {
    let workers = NonZeroUsize::new(workers).expect("non-zero");
    let jobs = NonZeroUsize::new(jobs).expect("non-zero");
    ProcessControlBlock::new().with_shared_pool(workers, jobs)
}

/// Writes `bytes` to a fresh file and reads them back, through the pool.
fn round_trip(engine: &mut Engine<'_, Heap>, bytes: &[u8]) {
    let target = engine.register(scratch_file()).expect("register").into();
    let ticket = engine
        .submit(SyscallOp::Write { target, buf: filled(bytes), offset: Some(0) })
        .expect("submit write");
    let done = only(engine);
    assert_eq!((done.cookie, done.outcome), (ticket.cookie(), TerminalOutcome::Completed(5)));
    let read = SyscallOp::Read { target, buf: IoBuf::try_heap(8).expect("heap"), offset: Some(0) };
    let _ticket = engine.submit(read).expect("submit read");
    core::assert_matches!(only(engine).done, Done::Read(ref buf) if buf.as_slice() == bytes);
}

/// Two engines on two threads use one worker; the first ends while the
/// second still has work, which the worker goes on serving.
#[test]
fn engines_share_the_workers() {
    for backends in ROUTED {
        let pcb = shared(1, 4);
        let (ended, end) = crossbeam_channel::bounded::<()>(1);
        thread::scope(|scope| {
            let pcb = &pcb;
            scope.spawn(move || {
                Engine::scope(pcb, &config(backends), |engine| round_trip(engine, b"first"))
                    .expect("engine");
                ended.send(()).expect("receiver alive");
            });
            Engine::scope(pcb, &config(backends), |engine| {
                assert_eq!(engine.active_backends(), backends);
                round_trip(engine, b"twice");
                end.recv().expect("first engine ended");
                round_trip(engine, b"after");
            })
            .expect("engine");
        });
        // Dropping the block joins its worker.
    }
}

/// Lookups (Q5) and raw controls that may wait (Q11) can hold a worker
/// without bound: on the process's workers the pool declines them even
/// with the opt-ins; the engine's own workers beside them, or an engine's
/// own pool, with the opt-ins, take them (negative control).
#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn work_that_may_wait_needs_local_workers() {
    let quirks = Quirks::DNS_MAY_BLOCK | Quirks::RAW_CONTROL_MAY_BLOCK;
    let config = config(POOL).with_quirks(quirks);
    let process = shared(1, 4);
    Engine::scope(&process, &config, |engine| {
        assert!(!engine.supports(SyscallOpKind::ResolveDns));
        assert!(!engine.supports(SyscallOpKind::RawIoctl));
        let rejected = engine.submit(lookup(c"127.0.0.1", None)).expect_err("declined");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
    Engine::<Heap>::scope(&process, &config.clone().with_local_workers(1), |engine| {
        assert!(engine.supports(SyscallOpKind::RawIoctl));
        let _ticket = engine.submit(lookup(c"127.0.0.1", None)).expect("local workers");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        // Bounded work still goes to the process's queue.
        round_trip(engine, b"local");
    })
    .expect("engine");
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        assert!(engine.supports(SyscallOpKind::ResolveDns));
        assert!(engine.supports(SyscallOpKind::RawIoctl));
    })
    .expect("engine");
}

/// Without the pool allowed, or with no workers, an engine on the block
/// starts nothing and routes nothing to the shared workers.
#[test]
fn engines_without_the_pool_stay_without() {
    let pcb = shared(1, 4);
    for config in [config(POOL).with_workers(0), config(BackendMask::empty())] {
        Engine::<Heap>::scope(&pcb, &config, |engine| {
            assert!(!engine.active_backends().contains(BackendMask::BLOCKING_POOL));
        })
        .expect("engine");
    }
}
