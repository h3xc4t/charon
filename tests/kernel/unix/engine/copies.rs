use super::*;

/// `len` bytes of a pattern, a buffer holding them and three more, and
/// a destination with room to spare, for a copy of `len`.
fn copy_op<'e>(len: usize) -> (Vec<u8>, SyscallOp<'e, 'static, Heap>) {
    let pattern: Vec<u8> =
        (0..len.saturating_add(3)).map(|i| u8::try_from(i % 251).expect("below 251")).collect();
    let op = SyscallOp::Transfer {
        from: Endpoint::Buffer(filled(&pattern)),
        to: Endpoint::Buffer(IoBuf::try_heap(len.saturating_add(8)).expect("heap")),
        len: u32::try_from(len).expect("small"),
    };
    (pattern, op)
}

/// What a copy of `len` from [`copy_op`] must come back as: exactly
/// `len` bytes copied, both buffers returned, the source unchanged.
fn copied(done: &Completion<Heap>, pattern: &[u8], len: usize) {
    assert_eq!(done.outcome, TerminalOutcome::Completed(u32::try_from(len).expect("small")));
    let within = pattern.get(..len).expect("within");
    core::assert_matches!(
        done.done,
        Done::TransferBuffers { ref from, ref to }
            if from.as_slice() == pattern && to.as_slice() == within
    );
}

/// Between two buffers the CPU copies: during `submit` up to
/// `INLINE_COPY_MAX`, on the blocking pool above where `CpuBound` is
/// not active (`cpu_bound_takes_the_large_copies`).
#[test]
fn transfer_copies_between_buffers() {
    let max = usize_from(crate::cpu::INLINE_COPY_MAX);
    each(&with_inline(), |engine| {
        for (len, backend) in
            [(0, Backend::Inline), (max, Backend::Inline), (max + 1, Backend::BlockingPool)]
        {
            let (pattern, op) = copy_op(len);
            let ticket = engine.submit(op).expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(backend), "{len} bytes");
            copied(&only(engine), &pattern, len);
        }
    });
    // Without `Inline`, the pool takes every copy.
    each(&ALL, |engine| {
        let (pattern, op) = copy_op(16);
        let ticket = engine.submit(op).expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        copied(&only(engine), &pattern, 16);
    });
}

/// `CpuBound` beside each primary, beside the pool alone, and with
/// neither, where the engine waits on its channel.
#[cfg(feature = "rayon")]
fn cpu_backends() -> impl Iterator<Item = BackendMask> {
    ALL.into_iter()
        .map(|backends| backends.union(BackendMask::CPU_BOUND))
        .chain([BackendMask::CPU_BOUND, BackendMask::CPU_BOUND.union(BackendMask::INLINE)])
}

/// Above `INLINE_COPY_MAX` rayon copies, in pieces on its threads for
/// a copy many chunks long; it declines smaller ones, so without
/// `Inline` nothing takes them.
#[cfg(feature = "rayon")]
#[test]
fn cpu_bound_takes_the_large_copies() {
    let max = usize_from(crate::cpu::INLINE_COPY_MAX);
    for backends in cpu_backends() {
        each(&[backends], |engine| {
            for len in [max + 1, (1 << 20) + 5] {
                let (pattern, op) = copy_op(len);
                let ticket = engine.submit(op).expect("submit");
                assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::CpuBound), "{len}");
                copied(&only(engine), &pattern, len);
            }
            let (pattern, op) = copy_op(max);
            match engine.submit(op) {
                Ok(ticket) => {
                    assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::CpuBound));
                    copied(&only(engine), &pattern, max);
                }
                Err(rejected) => {
                    assert!(!engine.active_backends().contains(BackendMask::BLOCKING_POOL));
                    assert!(!engine.active_backends().contains(BackendMask::INLINE));
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                }
            }
        });
    }
}

/// Copies on rayon and on the pool at once, with no primary: the
/// engine waits on both channels and takes both, in any order.
#[cfg(feature = "rayon")]
#[test]
fn cpu_bound_and_the_pool_finish_side_by_side() {
    let max = usize_from(crate::cpu::INLINE_COPY_MAX);
    let config = config(POOL.union(BackendMask::CPU_BOUND));
    Engine::scope(&PCB, &config, |engine| {
        let (rayon_pattern, op) = copy_op(1 << 20);
        let on_rayon = engine.submit(op).expect("rayon").cookie();
        // A copy only the pool takes: `Inline`'s size, `Inline` absent.
        let (pool_pattern, op) = copy_op(max);
        let on_pool = engine.submit(op).expect("pool").cookie();
        assert_eq!(engine.backend_of(on_pool), Some(Backend::BlockingPool));
        for _ in 0..2 {
            let done = engine.wait().expect("wait").expect("one in flight");
            if done.cookie == on_rayon {
                copied(&done, &rayon_pattern, 1 << 20);
            } else {
                copied(&done, &pool_pattern, max);
            }
        }
        assert_eq!(engine.in_flight(), 0);
    })
    .expect("engine");
}

/// Teardown waits for a copy rayon still runs: the scope returns once
/// it has posted, and nothing touches the buffers after.
#[cfg(feature = "rayon")]
#[test]
fn teardown_waits_for_rayon_copies() {
    for backends in cpu_backends() {
        Engine::scope(&PCB, &config(backends), |engine| {
            let (_, op) = copy_op(8 << 20);
            let _ticket = engine.submit(op).expect("submit");
        })
        .expect("engine");
    }
}

/// The barrier itself: a `CpuPool` dropped with a copy whose event
/// nobody took (a failed drain) waits for it, so the buffers are
/// written in full before anything may free them.
#[cfg(feature = "rayon")]
#[test]
fn a_dropped_cpu_side_waits_for_its_copies() {
    use crate::sys::Driver as _;
    PCB.cpu_pool().expect("rayon");
    let (wake, _woken) = crossbeam_channel::bounded(1);
    let remote =
        RemoteShared { requested: AtomicBool::new(false), notifier: Notifier::None, pool: wake };
    let (done, results) = crossbeam_channel::bounded(1);
    let len = 8 << 20;
    let (pattern, op) = copy_op(len);
    let SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), .. } = op
    else {
        panic!("a copy")
    };
    let copy = MemCopy::new(&from, &to, u32::try_from(len).expect("small")).expect("valid");
    rayon::in_place_scope(|scope| {
        let spawner = crate::cpu::CpuSpawner::new(scope, &done, &remote, None, &[]);
        let mut cpu = CpuPool::new(&spawner, results);
        let cookie = CompletionCookie::for_slot(SyscallOpKind::MemCopy, u24::new(0), 0);
        assert!(matches!(cpu.start(cookie, &Request::MemCopy { copy }), Start::Accepted));
        drop(cpu);
    });
    let mut to = to;
    // SAFETY: `drop(cpu)` joined the Rayon copy that wrote all `len` bytes.
    unsafe { to.assume_init_to(len) };
    to.set_len(len);
    assert_eq!(to.as_slice(), pattern.get(..len).expect("within"));
}

/// A cancel has no effect on a copy rayon took: it completes, both
/// buffers returned.
#[cfg(feature = "rayon")]
#[test]
fn a_cancelled_rayon_copy_completes() {
    for backends in cpu_backends() {
        each(&[backends], |engine| {
            let len = 1 << 20_u32;
            let (pattern, op) = copy_op(len);
            let ticket = engine.submit(op).expect("submit");
            let _canceling = engine.cancel(ticket);
            copied(&only(engine), &pattern, len);
        });
    }
}

/// A `Remote` wakes an engine whose only backend is `CpuBound`.
#[cfg(feature = "rayon")]
#[test]
fn a_remote_wakes_a_cpu_bound_engine() {
    Engine::scope(&PCB, &config(BackendMask::CPU_BOUND), |engine| {
        engine.remote().wake();
        assert!(matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote));
        let (pattern, op) = copy_op(1 << 16);
        let _ticket = engine.submit(op).expect("submit");
        engine.remote().wake();
        let mut woken = false;
        loop {
            match engine.wait_or_wake().expect("wait") {
                Wakeup::Completion(done) => {
                    copied(&done, &pattern, 1 << 16);
                    break;
                }
                Wakeup::Remote => woken = true,
                Wakeup::Idle => panic!("a copy is in flight"),
            }
        }
        // Reported before the completion, after it, or with it pending.
        woken |= matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        assert!(woken);
    })
    .expect("engine");
}

/// A copy too large for `Inline` never spills into it: without the
/// pool it is refused, both buffers intact.
#[test]
fn a_large_copy_without_the_pool_is_refused() {
    let backends = READINESS.difference(POOL).union(BackendMask::INLINE);
    Engine::scope(&PCB, &config(backends), |engine| {
        assert_eq!(engine.active_backends(), backends);
        let (pattern, op) = copy_op(usize_from(crate::cpu::INLINE_COPY_MAX) + 1);
        let rejected = engine.submit(op).expect_err("no backend takes it");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::Transfer { from: Endpoint::Buffer(from), .. } = rejected.op else {
            panic!("changed")
        };
        assert_eq!(from.as_slice(), pattern);
        let (pattern, op) = copy_op(8);
        let _ticket = engine.submit(op).expect("small copies run inline");
        copied(&only(engine), &pattern, 8);
    })
    .expect("engine");
}

/// Cancelling a copy changes nothing it did: it finished, or the
/// pool never started it; either way both buffers come back.
#[test]
fn a_cancelled_copy_returns_both_buffers() {
    each(&ALL, |engine| {
        let len = 1 << 20_u32;
        let (pattern, op) = copy_op(len);
        let ticket = engine.submit(op).expect("submit");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        match done.outcome {
            TerminalOutcome::Completed(_) => copied(&done, &pattern, len),
            TerminalOutcome::Canceled(effect) => {
                assert_eq!(effect, CancelEffect::NoEffect);
                let Done::TransferBuffers { from, to } = done.done else { panic!("both") };
                assert_eq!(from.as_slice(), pattern);
                assert_eq!(to.len(), 0);
            }
            TerminalOutcome::Failed { .. } => panic!("a copy cannot fail: {:?}", done.outcome),
        }
    });
}

/// A copy in a graph runs after its predecessor, and one whose
/// predecessor failed ends without effect, both buffers returned.
#[test]
fn a_copy_runs_as_a_graph_node() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("copy-node");
        let path = scratch.path.join("data");
        let file = std::fs::File::create(&path).expect("create");
        let read_only = std::fs::File::open(path).expect("read-only open");
        let id = engine.register(file).expect("register");
        let read_only = engine.register(read_only).expect("register");
        let graph = OpGraph::build(|g| {
            let writes = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                &[],
            )?;
            g.add(copy_op(4).1, &[writes])?;
            let fails = g.add(
                SyscallOp::Write { target: read_only.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            g.add(copy_op(4).1, &[fails])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let mut done = graph_done(engine, &tickets).into_iter();
        let (_, ran, _, skipped) = (
            done.next().expect("write"),
            done.next().expect("copy"),
            done.next().expect("failed write"),
            done.next().expect("skipped copy"),
        );
        copied(&ran, &copy_op(4).0, 4);
        assert!(!matches!(skipped.outcome, TerminalOutcome::Completed(_)), "{:?}", skipped.outcome);
        let Done::TransferBuffers { from, to } = skipped.done else { panic!("both buffers") };
        assert_eq!(from.as_slice(), copy_op(4).0);
        assert_eq!(to.len(), 0);
    });
}

/// A copy is not a kernel operation, so no chain links it: refused,
/// both buffers intact (transfers in chains are later work).
#[test]
fn a_copy_in_a_chain_is_refused_intact() {
    each(&ALL, |engine| {
        let (pattern, op) = copy_op(8);
        let rejected = engine.submit_chain([op]).expect_err("no link takes a copy");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let [SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), .. }] =
            rejected.ops
        else {
            panic!("changed")
        };
        assert_eq!(from.as_slice(), pattern);
        assert_eq!(to.len(), 0);
        assert_eq!(engine.in_flight(), 0);
    });
}
