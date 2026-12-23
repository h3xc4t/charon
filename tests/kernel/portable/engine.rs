//! Engine contracts that need no descriptor, exercised against each
//! applicable primary on Linux, kqueue systems and Windows, and the
//! helpers the platform test modules share.
#![expect(
    clippy::expect_used,
    clippy::result_large_err,
    reason = "test helpers panic and per-backend graph builders propagate rejected operations intact"
)]

use super::*;
use crate::buf::Heap;
use crate::offload::OffloadPlaces;
use crate::state::Unsubmitted;

pub(super) const SKIPPED: TerminalOutcome = TerminalOutcome::Canceled(CancelEffect::NoEffect);

/// The process's state, shared by every test engine as the
/// documentation asks (`ProcessControlBlock`); a `static`, since
/// blocking signals needs `&'static`.
pub(super) static PCB: ProcessControlBlock = ProcessControlBlock::new();

pub(super) const POOL: BackendMask = BackendMask::BLOCKING_POOL;
/// The primary every Unix but Redox has beside its own.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(super) const POLL: BackendMask = BackendMask::POSIX_POLL.union(POOL);
#[cfg(target_os = "linux")]
pub(super) const URING: BackendMask = BackendMask::LINUX_IO_URING.union(POOL);
#[cfg(target_os = "linux")]
pub(super) const EPOLL: BackendMask = BackendMask::LINUX_EPOLL.union(POOL);
#[cfg(target_os = "linux")]
pub(super) const ALL: [BackendMask; 4] = [URING, EPOLL, POLL, POOL];
#[cfg(target_os = "linux")]
pub(super) const POLLERS: [BackendMask; 3] = [URING, EPOLL, POLL];

#[cfg(kqueue)]
pub(super) const KQUEUE: BackendMask = if cfg!(target_vendor = "apple") {
    BackendMask::DARWIN_KQUEUE.union(POOL)
} else {
    BackendMask::BSD_KQUEUE.union(POOL)
};
#[cfg(kqueue)]
pub(super) const POLLERS: [BackendMask; 2] = [KQUEUE, POLL];
#[cfg(all(kqueue, not(target_os = "freebsd")))]
pub(super) const ALL: [BackendMask; 3] = [KQUEUE, POLL, POOL];
/// FreeBSD also runs every shared test with kernel AIO taking registered files.
#[cfg(target_os = "freebsd")]
pub(super) const ALL: [BackendMask; 4] =
    [KQUEUE, KQUEUE.union(BackendMask::BSD_KERNEL_AIO), POLL, POOL];

#[cfg(event_ports)]
pub(super) const EVENT_PORTS: BackendMask = BackendMask::SOLARIS_EVENT_PORTS.union(POOL);
#[cfg(event_ports)]
pub(super) const DEVPOLL: BackendMask = BackendMask::SOLARIS_DEVPOLL.union(POOL);
#[cfg(event_ports)]
pub(super) const POLLERS: [BackendMask; 3] = [EVENT_PORTS, DEVPOLL, POLL];
#[cfg(event_ports)]
pub(super) const ALL: [BackendMask; 4] = [EVENT_PORTS, DEVPOLL, POLL, POOL];

#[cfg(target_os = "redox")]
pub(super) const REDOX_EVENT: BackendMask = BackendMask::REDOX_EVENT.union(POOL);
#[cfg(target_os = "redox")]
pub(super) const POLLERS: [BackendMask; 1] = [REDOX_EVENT];
#[cfg(target_os = "redox")]
pub(super) const ALL: [BackendMask; 2] = [REDOX_EVENT, POOL];

#[cfg(windows)]
pub(super) const IOCP: BackendMask = BackendMask::WIN_IOCP.union(POOL);
#[cfg(windows)]
pub(super) const POLLERS: [BackendMask; 1] = [IOCP];
#[cfg(windows)]
pub(super) const ALL: [BackendMask; 2] = [IOCP, POOL];

/// The primaries that wait through `poll(2)` or `/dev/poll`, which need a
/// non-blocking descriptor and have none that stands for their wait.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(super) const POLL_LIKE: BackendMask =
    BackendMask::POSIX_POLL.union(BackendMask::SOLARIS_DEVPOLL);

pub(super) fn config(backends: BackendMask) -> Config {
    // Run every open disposition here. The default refusal is pinned in limits.rs.
    let quirks = if cfg!(target_os = "freebsd") {
        Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT
    } else {
        Quirks::empty()
    };
    Config::default().with_capacity(8).with_backends(backends).with_quirks(quirks)
}

/// Runs `test` with an engine on each of `backends`, checking that
/// exactly those backends passed their probes.
pub(super) fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    for &backends in backends {
        Engine::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

pub(super) fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("heap");
    buf.fill_from(bytes);
    buf
}

pub(super) fn only<S: KernelSource>(engine: &mut Engine<'_, S>) -> Completion<S> {
    engine.wait().expect("wait").expect("an operation is in flight")
}

#[cfg(any(feature = "quic", not(target_os = "redox")))]
pub(super) fn read_op<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::try_heap(len).expect("heap"), offset: None }
}

/// The bytes of a transfer's buffer end.
#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
#[cfg(not(target_os = "redox"))]
#[cfg(not(target_os = "redox"))]
pub(super) fn transferred_bytes(done: Done<Heap>) -> Vec<u8> {
    let Done::Transfer(Some(buf)) = done else { panic!("a buffer end, got {done:?}") };
    buf.as_slice().to_vec()
}

#[cfg(not(target_os = "redox"))]
pub(super) fn vectored_vec<S: KernelSource>(
    items: impl IntoIterator<Item = IoBuf<S, Unsubmitted>>,
) -> heapless::Vec<IoBuf<S, Unsubmitted>, MAX_IOV> {
    items.into_iter().collect()
}

#[cfg(not(target_os = "redox"))]
pub(super) fn transfer<'e>(
    engine: &mut Engine<'e, Heap>,
    from: Endpoint<'e, Heap>,
    to: Endpoint<'e, Heap>,
    len: u32,
) -> Completion<Heap> {
    let _ticket = engine.submit(SyscallOp::Transfer { from, to, len }).expect("transfer");
    only(engine)
}

#[test]
fn pending_wakeup_comes_before_idle() {
    each(&ALL, |engine| {
        // Negative control: nothing in flight and nobody woke it.
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
        let remote = engine.remote();
        remote.wake();
        remote.wake(); // wakeups do not queue
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
    });
}

#[test]
fn plain_wait_ignores_wakeups() {
    each(&ALL, |engine| {
        engine.remote().wake();
        assert!(engine.wait().expect("wait").is_none());
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle, "consumed");
    });
}

#[test]
fn remote_interrupts_a_blocked_wait() {
    each(&POLLERS, |engine| {
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let remote = engine.remote();
        let started = Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                remote.wake();
            });
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        });
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(engine.in_flight(), 1, "the timeout is still running");
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    });
}

#[test]
fn waiting_pool_uses_only_engine_local_workers() {
    let pcb = ProcessControlBlock::new()
        .with_shared_pool(core::num::NonZeroUsize::MIN, core::num::NonZeroUsize::MIN);
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&pcb, &config, |engine| {
        assert!(!engine.supports(SyscallOpKind::Timeout));
        let rejected = engine
            .submit(SyscallOp::Timeout { duration: Duration::ZERO })
            .expect_err("shared workers cannot wait");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
    Engine::<Heap>::scope(&pcb, &config.with_local_workers(1), |engine| {
        let started = Instant::now();
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(20) })
            .expect("timeout");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert!(started.elapsed() >= Duration::from_millis(20));
    })
    .expect("engine");
}

fn offloading(backends: BackendMask) -> Config {
    config(backends).with_quirks(Quirks::OFFLOAD_MAY_BLOCK)
}

/// A wakeup that arrives during the join is reported after it.
#[test]
fn an_offload_scope_keeps_a_remote_wakeup() {
    for backends in ALL {
        Engine::<Heap>::scope(&PCB, &offloading(backends), |engine| {
            let remote = engine.remote();
            let value = engine.scoped_offload(|scope| {
                let wakes = scope.spawn(OffloadPlaces::LOCAL, || remote.wake()).expect("spawn");
                scope.join(wakes).expect("join");
                let after = scope.spawn(OffloadPlaces::LOCAL, || 7).expect("spawn");
                scope.join(after).expect("join")
            });
            assert_eq!(value, 7);
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
        })
        .expect("engine");
    }
}

/// The closure reads what the engine can only send once the closure has made
/// room for it, so the join has to drive the engine.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[test]
fn an_offload_scope_drives_the_engine() {
    use std::{
        io::{Read as _, Write as _},
        os::fd::AsFd as _,
    };
    for backends in POLLERS {
        Engine::<Heap>::scope(&PCB, &offloading(backends), |engine| {
            let (mut near, mut far) = std::os::unix::net::UnixStream::pair().expect("pair");
            near.set_nonblocking(true).expect("nonblocking");
            far.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
            let mut filler = 0;
            while let Ok(sent) = near.write(&[0; 4096]) {
                filler += sent;
            }
            let ticket = engine
                .submit(SyscallOp::Send { target: near.as_fd().into(), buf: filled(b"last") })
                .expect("send");
            let read = || {
                let mut bytes = std::vec![0; filler];
                far.read_exact(&mut bytes).expect("filler");
                let mut last = [0; 4];
                far.read_exact(&mut last).expect("the engine sends");
                last
            };
            let last = engine.scoped_offload(|scope| {
                let read = scope.spawn(OffloadPlaces::LOCAL, read).expect("spawn");
                scope.join(read).expect("join")
            });
            assert_eq!(&last, b"last");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        })
        .expect("engine");
    }
}

/// Closures run on the engine's own workers only, and only with the opt-in.
#[test]
fn an_offload_scope_needs_its_opt_in_and_local_workers() {
    let refused = |engine: &mut Engine<'_, Heap>| {
        engine.scoped_offload(|scope| {
            let rejected = scope.spawn(OffloadPlaces::LOCAL, || 5).expect_err("refused");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert_eq!((rejected.closure)(), 5);
        });
    };
    each(&ALL, refused);
    let pcb = ProcessControlBlock::new()
        .with_shared_pool(core::num::NonZeroUsize::MIN, core::num::NonZeroUsize::MIN);
    let config = offloading(POOL);
    Engine::scope(&pcb, &config, refused).expect("engine");
    Engine::<Heap>::scope(&pcb, &config.with_local_workers(1), |engine| {
        let value = engine.scoped_offload(|scope| {
            let handle = scope.spawn(OffloadPlaces::LOCAL, || 5).expect("spawn");
            scope.join(handle)
        });
        assert_eq!(value, Ok(5));
    })
    .expect("engine");
}

/// Two closures that wait for each other end only with a second worker,
/// which the limit alone allows, also with no fixed worker of the engine's.
#[test]
fn an_elastic_limit_adds_local_workers() {
    let shared = ProcessControlBlock::new()
        .with_shared_pool(core::num::NonZeroUsize::MIN, core::num::NonZeroUsize::MIN);
    let idle = Config::default().elastic_idle;
    for (pcb, elastic) in [(&PCB, 1), (&shared, 2)] {
        let config = offloading(POOL).with_workers(1).with_elastic_workers(elastic, idle);
        Engine::<Heap>::scope(pcb, &config, |engine| {
            let met = std::sync::Barrier::new(2);
            engine.scoped_offload(|scope| {
                let first = scope.spawn(OffloadPlaces::LOCAL, || met.wait()).expect("spawn");
                let second = scope.spawn(OffloadPlaces::LOCAL, || met.wait()).expect("spawn");
                let first = scope.join(first).expect("join").is_leader();
                assert_ne!(first, scope.join(second).expect("join").is_leader());
            });
        })
        .expect("engine");
    }
}

/// Rayon takes closures only with the block's opt-in, `CpuBound` allowed and
/// the engine on a thread of its own, also without a pool.
#[cfg(feature = "rayon")]
#[test]
fn rayon_offload_needs_its_opt_in() {
    fn attempt(pcb: &ProcessControlBlock, backends: BackendMask) -> Result<bool, ErrorKind> {
        Engine::<Heap>::scope(pcb, &config(backends), |engine| {
            engine.scoped_offload(|scope| {
                let on_rayon = || rayon::current_thread_index().is_some();
                let handle = scope
                    .spawn(OffloadPlaces::RAYON, on_rayon)
                    .map_err(|refused| refused.error.kind())?;
                scope.join(handle).map_err(|error| error.kind())
            })
        })
        .expect("engine")
    }
    let pcb = ProcessControlBlock::new().with_rayon_offload();
    let taken = if rayon::current_num_threads() > 1 { Ok(true) } else { Err(ErrorKind::Busy) };
    for backends in ALL {
        let cpu = backends | BackendMask::CPU_BOUND;
        assert_eq!(attempt(&pcb, cpu), taken);
        assert_eq!(attempt(&PCB, cpu), Err(ErrorKind::Unsupported));
        let without = backends.difference(BackendMask::CPU_BOUND);
        assert_eq!(attempt(&pcb, without), Err(ErrorKind::Unsupported));
    }
    assert_eq!(attempt(&pcb, BackendMask::CPU_BOUND), taken);
    let (nested, ()) = rayon::join(|| attempt(&pcb, BackendMask::CPU_BOUND), || {});
    assert_eq!(nested, Err(ErrorKind::Unsupported), "on a rayon thread");
}

#[test]
fn timeout_completes_without_a_descriptor() {
    each(&POLLERS, |engine| {
        let started = Instant::now();
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(30) })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(started.elapsed() >= Duration::from_millis(30));
    });
}

#[test]
fn cancelled_timeout_completes_cancelled() {
    each(&POLLERS, |engine| {
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    });
}

#[test]
fn cancelling_a_running_node_ends_its_descendants() {
    each(&POLLERS, |engine| {
        let graph = OpGraph::build(|g| {
            let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
            g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[wait])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("graph");
        let root_cookie = tickets[0].cookie();
        let dep_cookie = tickets[1].cookie();
        let started = Instant::now();
        let _canceling = engine.cancel(tickets.remove(0));
        let chains: Option<u64> = core::cfg_select! {
            target_os = "linux" => engine.linked_chains(),
            _ => None,
        };
        if chains.is_none() {
            let first = only(engine);
            // The dependent ends at once, before the backend reports.
            assert_eq!((first.cookie, first.outcome), (dep_cookie, SKIPPED));
            let root = only(engine);
            assert_eq!(root.cookie, root_cookie);
            core::assert_matches!(root.outcome, TerminalOutcome::Canceled(_), "{:?}", root.outcome);
        } else {
            let first = only(engine);
            let second = only(engine);
            let (root, dep) =
                if first.cookie == root_cookie { (first, second) } else { (second, first) };
            assert_eq!((root.cookie, dep.cookie), (root_cookie, dep_cookie));
            assert_eq!(dep.outcome, SKIPPED);
            core::assert_matches!(root.outcome, TerminalOutcome::Canceled(_), "{:?}", root.outcome);
        }
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(engine.wait().expect("wait").is_none());
    });
}

/// A full engine refuses more work as `Busy` and returns it intact; a
/// freed slot takes the next operation.
#[test]
fn a_full_engine_is_busy() {
    each(&POLLERS, |engine| {
        let hour = || SyscallOp::Timeout { duration: Duration::from_secs(3600) };
        let mut tickets = Vec::new();
        for _ in 0..8 {
            tickets.push(engine.submit(hour()).expect("room"));
        }
        let rejected = engine.submit(hour()).expect_err("full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        core::assert_matches!(rejected.op, SyscallOp::Timeout { .. });
        let _canceling = engine.cancel(tickets.pop().expect("eight"));
        assert_eq!(only(engine).outcome, SKIPPED);
        tickets.push(engine.submit(hour()).expect("a slot freed"));
        for ticket in tickets {
            let _canceling = engine.cancel(ticket);
            assert_eq!(only(engine).outcome, SKIPPED);
        }
    });
}

fn portable_copy<'e>(bytes: &[u8]) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::Transfer {
        from: Endpoint::Buffer(filled(bytes)),
        to: Endpoint::Buffer(IoBuf::try_heap(bytes.len()).expect("heap")),
        len: u32::try_from(bytes.len()).expect("small test copy"),
    }
}

/// The linear API keeps input order and admits every member, including
/// an empty chain. A timer's expiry prevents later members from starting.
#[test]
fn portable_chain_orders_members_and_stops_after_timeout() {
    each(&ALL, |engine| {
        let [] = engine.submit_portable_chain([]).expect("empty chain");
        let tickets = engine
            .submit_portable_chain([portable_copy(b"first"), portable_copy(b"last")])
            .expect("chain");
        assert_eq!(engine.in_flight(), 2);
        for (ticket, expected) in tickets.into_iter().zip([b"first".as_slice(), b"last"]) {
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(expected.len()).expect("small"))
            );
            core::assert_matches!(done.done, Done::TransferBuffers { to, .. } if to.as_slice() == expected);
        }

        assert!(engine.reap().is_none());
    });

    each(&POLLERS, |engine| {
        let tickets = engine
            .submit_portable_chain([
                SyscallOp::Timeout { duration: Duration::ZERO },
                portable_copy(b"untouched"),
            ])
            .expect("timeout chain");
        let head = only(engine);
        assert_eq!(head.cookie, tickets[0].cookie());
        assert_eq!(head.outcome, TerminalOutcome::Completed(0));
        let tail = only(engine);
        assert_eq!(tail.cookie, tickets[1].cookie());
        assert_eq!(tail.outcome, SKIPPED);
        core::assert_matches!(tail.done, Done::TransferBuffers { from, to } if from.as_slice() == b"untouched" && to.is_empty());
        assert!(engine.reap().is_none());
    });
}

/// Admission refuses the whole array if even one member has no slot.
/// The buffers remain available for retry in their original order.
#[test]
fn portable_chain_refuses_capacity_and_preserves_all_operands() {
    Engine::<Heap>::scope(&PCB, &config(POOL).with_capacity(1), |engine| {
        let rejected = engine.submit_portable_chain([portable_copy(b"first"), portable_copy(b"last")])
            .expect_err("need two slots");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        assert_eq!(engine.in_flight(), 0);
        for (op, expected) in rejected.ops.into_iter().zip([b"first".as_slice(), b"last"]) {
            core::assert_matches!(
                op, SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), .. }
                if from.as_slice() == expected && to.is_empty()
            );
        }

        let rejected = engine.submit_portable_chain([
            portable_copy(b"first"),
            SyscallOp::LinkTimeout { duration: Duration::from_secs(1) },
        ]).expect_err("pool cannot enforce a native link deadline");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.ops, [SyscallOp::Transfer { .. }, SyscallOp::LinkTimeout { .. }]);
        assert!(engine.reap().is_none());
    }).expect("pool");
}

/// Cancelling a pending member cancels all of its successors without
/// releasing the earlier task's own ticket.
#[test]
fn portable_chain_cancels_pending_suffix() {
    each(&POLLERS, |engine| {
        let [head, middle, last] = engine
            .submit_portable_chain([
                SyscallOp::Timeout { duration: Duration::from_secs(3600) },
                portable_copy(b"middle"),
                portable_copy(b"last"),
            ])
            .expect("chain");
        let middle_cookie = middle.cookie();
        let _request = engine.cancel(middle);
        for expected in [middle_cookie, last.cookie()] {
            let done = only(engine);
            assert_eq!(done.cookie, expected);
            assert_eq!(done.outcome, SKIPPED);
        }
        assert_eq!(engine.in_flight(), 1);
        let head_cookie = head.cookie();
        let _request = engine.cancel(head);
        assert_eq!(only(engine).cookie, head_cookie);
        assert!(engine.reap().is_none());
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal, windows))]
#[path = "net_ops.rs"]
mod net_ops;
#[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
#[path = "read_only_views.rs"]
mod read_only_views;

#[cfg(all(
    feature = "quic",
    any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "redox",
        darwin_msg_nosignal,
        windows
    )
))]
#[path = "quic.rs"]
pub(super) mod quic;
