//! The scope and its join, on a pool without an engine, so that Miri checks
//! the borrows of the closures.

use alloc::vec::Vec;
use core::time::Duration;
use std::{
    sync::{Barrier, mpsc},
    thread,
};

use portable_atomic::{AtomicUsize, Ordering};

use super::*;
use crate::{
    engine::RemoteShared,
    pool::{ProcessPool, Spawner, Threads, Worker},
    quirks::Quirks,
    sys,
};

/// A pool without an engine around it, whose wait can be made to fail.
struct Bare<'run> {
    pool: Pool<'run>,
    ends: Ends,
    #[cfg(feature = "rayon")]
    cpu: Option<CpuPool<'run>>,
    drives: bool,
}

impl Host for Bare<'_> {
    fn ends(&self) -> Option<&Ends> {
        Some(&self.ends)
    }

    #[cfg(feature = "rayon")]
    fn cpu(&self) -> Option<&CpuPool<'_>> {
        self.cpu.as_ref()
    }

    fn pool(&self) -> Option<&Pool<'_>> {
        Some(&self.pool)
    }

    fn drive(&mut self) -> bool {
        thread::yield_now();
        self.drives
    }
}

/// Room for four closures.
fn bare<'run>(
    spawner: &'run dyn Spawner,
    process: &ProcessPool,
    threads: Threads,
    quirks: Quirks,
) -> Bare<'run> {
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
    let ends = Ends::new(4, Arc::clone(&remote));
    let pool = Pool::start(spawner, process, threads, 4, remote, quirks).expect("pool");
    Bare {
        pool,
        ends,
        #[cfg(feature = "rayon")]
        cpu: None,
        drives: true,
    }
}

const ONE: Threads = Threads { workers: 1, local: 0, elastic: 0, idle: Duration::ZERO };

/// Runs `test` with one worker and room for four closures, once with a wait
/// that works and once with one that fails.
fn each(test: impl Fn(&mut Bare<'_>)) {
    for drives in [true, false] {
        thread::scope(|scope| {
            let mut host = bare(&scope, &ProcessPool::new(), ONE, Quirks::OFFLOAD_MAY_BLOCK);
            host.drives = drives;
            test(&mut host);
        });
    }
}

/// Counts its drops.
struct Counted<'a>(&'a AtomicUsize);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Panics with `payload`, without the panic hook's message.
fn unwind<T: Send + 'static>(payload: T) -> ! {
    std::panic::resume_unwind(fallible::boxed(payload).expect("payload"))
}

const LOCAL: OffloadPlaces = OffloadPlaces::LOCAL;

#[test]
fn closures_borrow_and_return() {
    each(|host| {
        let words = Vec::from(["a", "bc"]);
        let mut total = 0_usize;
        let longest = scoped(host, |scope| {
            let sum = scope.spawn(LOCAL, || total = words.iter().map(|word| word.len()).sum());
            let longest = scope.spawn(LOCAL, || words.iter().max_by_key(|word| word.len()));
            let longest = scope.join(longest.expect("spawn")).expect("longest");
            scope.join(sum.expect("spawn")).expect("sum");
            longest
        });
        assert_eq!((longest, total), (Some(&"bc"), 3));
    });
}

#[test]
fn an_unjoined_closure_ends_and_drops_its_result_in_the_scope() {
    each(|host| {
        let drops = AtomicUsize::new(0);
        let captured = Counted(&drops);
        scoped(host, |scope| {
            let handle = scope.spawn(LOCAL, || {
                thread::sleep(Duration::from_millis(5));
                (captured, Counted(&drops))
            });
            drop(handle.expect("spawn"));
        });
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    });
}

#[test]
fn a_panic_is_an_error_and_the_worker_goes_on() {
    each(|host| {
        let drops = AtomicUsize::new(0);
        let captured = Counted(&drops);
        scoped(host, |scope| {
            let panics = scope.spawn(LOCAL, || {
                let _captured = captured;
                unwind(0_u8);
            });
            let error = scope.join::<()>(panics.expect("spawn")).expect_err("panicked");
            assert_eq!(error.kind(), ErrorKind::Other);
            let next = scope.spawn(LOCAL, || 7).expect("spawn");
            assert_eq!(scope.join(next), Ok(7));
        });
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    });
}

/// The room is for closures that have not ended, however the caller learns
/// of the end: from a result that was there before the join, or not at all.
#[test]
fn an_ended_closure_frees_its_room() {
    fn done<R>(handle: &OffloadHandle<'_, R>) {
        while !matches!(*handle.packet.lock(), Progress::Done(_)) {
            thread::yield_now();
        }
    }
    fn dropped(scope: &mut OffloadScope<'_, '_>) {
        while let Err(rejected) = scope.spawn(LOCAL, || ()) {
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            thread::yield_now();
        }
    }
    each(|host| {
        scoped(host, |scope| {
            for round in 0..10 {
                let handle = scope.spawn(LOCAL, move || round).expect("room after a join");
                done(&handle);
                assert_eq!(scope.join(handle), Ok(round));
            }
            (0..10).for_each(|_| dropped(scope));
        });
    });
}

/// A result and a panic's payload whose own drops panic leave the worker and
/// the count of closures intact.
#[test]
fn a_panicking_drop_does_not_hold_the_join() {
    struct Bomb;
    impl Drop for Bomb {
        fn drop(&mut self) {
            unwind(0_u8);
        }
    }
    each(|host| {
        scoped(host, |scope| {
            let (go, wait) = mpsc::channel::<()>();
            let result = scope.spawn(LOCAL, move || {
                wait.recv().ok();
                Bomb
            });
            drop(result.expect("spawn"));
            go.send(()).expect("the worker waits");
            let payload = scope.spawn(LOCAL, || unwind(Bomb));
            let error = scope.join::<()>(payload.expect("spawn")).expect_err("panicked");
            assert_eq!(error.kind(), ErrorKind::Other);
        });
        assert_eq!(
            scoped(host, |scope| {
                let next = scope.spawn(LOCAL, || 7).expect("spawn");
                scope.join(next)
            }),
            Ok(7)
        );
    });
}

#[test]
fn an_unwinding_scope_joins_a_running_closure() {
    each(|host| {
        let mut wrote = 0;
        let (started, running) = mpsc::channel();
        let sleep_and_write = || {
            started.send(()).expect("the test waits");
            thread::sleep(Duration::from_millis(5));
            wrote = 1;
        };
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            scoped(host, |scope| {
                let _handle = scope.spawn(LOCAL, sleep_and_write);
                running.recv().expect("started");
                unwind(0_u8);
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(wrote, 1, "the closure ended before the borrow did");
    });
}

#[test]
fn a_queued_closure_can_be_withdrawn() {
    each(|host| {
        let drops = AtomicUsize::new(0);
        let captured = Counted(&drops);
        let (go, wait) = mpsc::channel::<()>();
        let (started, running) = mpsc::channel();
        scoped(host, |scope| {
            let first = scope
                .spawn(LOCAL, move || {
                    started.send(()).expect("the test waits");
                    wait.recv().ok();
                    1
                })
                .expect("spawn");
            running.recv().expect("started");
            let second = scope
                .spawn(LOCAL, || {
                    let _captured = captured;
                    panic!("withdrawn");
                })
                .expect("spawn");
            assert!(!scope.withdraw(&first), "it has started");
            assert!(scope.withdraw(&second));
            assert!(scope.withdraw(&second), "still withdrawn");
            let error = scope.join::<()>(second).expect_err("withdrawn");
            assert_eq!(error.kind(), ErrorKind::Canceled);
            go.send(()).expect("the worker waits");
            assert_eq!(scope.join(first), Ok(1));
        });
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn refusals_return_the_closure() {
    let refused = |host: &mut Bare<'_>, places, kind| {
        scoped(host, |scope| {
            let rejected = scope.spawn(places, || 5).expect_err("refused");
            assert_eq!(rejected.error.kind(), kind);
            assert_eq!((rejected.closure)(), 5);
        });
    };
    each(|host| {
        refused(host, OffloadPlaces::empty(), ErrorKind::InvalidInput);
        let unknown = OffloadPlaces::from_bits_retain(1 << 7);
        refused(host, unknown, ErrorKind::Unsupported);
        refused(host, unknown | LOCAL, ErrorKind::Unsupported);

        let (go, wait) = mpsc::channel::<()>();
        scoped(host, |scope| {
            let first = scope.spawn(LOCAL, move || wait.recv().is_ok()).expect("spawn");
            for _ in 1..4 {
                drop(scope.spawn(LOCAL, || ()).expect("room for four"));
            }
            let rejected = scope.spawn(LOCAL, || 5).expect_err("a fifth");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            assert_eq!((rejected.closure)(), 5);
            go.send(()).expect("the worker waits");
            assert_eq!(scope.join(first), Ok(true));
        });
    });
    thread::scope(|scope| {
        let mut host = bare(&scope, &ProcessPool::new(), ONE, Quirks::empty());
        refused(&mut host, LOCAL, ErrorKind::Unsupported);
    });
}

/// Runs `test` with one fixed worker and `elastic` more, each for `idle`.
fn spiking(elastic: usize, idle: Duration, test: impl Fn(&mut Bare<'_>)) {
    thread::scope(|scope| {
        let threads = Threads { elastic, idle, ..ONE };
        test(&mut bare(&scope, &ProcessPool::new(), threads, Quirks::OFFLOAD_MAY_BLOCK));
    });
}

/// Closures that all wait for each other need a thread each. One more is
/// queued.
#[test]
fn a_spike_starts_elastic_workers_up_to_the_limit() {
    spiking(2, Duration::from_secs(10), |host| {
        let (met, over) = (Barrier::new(4), Barrier::new(4));
        let wait = || (met.wait(), over.wait());
        scoped(host, |scope| {
            for _ in 0..3 {
                drop(scope.spawn(LOCAL, wait).expect("spawn"));
            }
            let queued = scope.spawn(LOCAL, || 7).expect("queued");
            met.wait();
            assert!(scope.withdraw(&queued), "every worker is taken");
            over.wait();
        });
        assert_eq!(host.pool.crew(), (3, 0));
    });
}

/// An elastic worker ends after its idle time and the fixed one stays; a
/// later spike starts another.
#[test]
fn an_idle_elastic_worker_ends() {
    spiking(1, Duration::from_millis(1), |host| {
        for _ in 0..3 {
            let met = Barrier::new(2);
            scoped(host, |scope| {
                drop(scope.spawn(LOCAL, || met.wait()).expect("spawn"));
                drop(scope.spawn(LOCAL, || met.wait()).expect("spawn"));
            });
            while host.pool.crew() != (1, 0) {
                thread::yield_now();
            }
        }
    });
}

/// Starts fixed workers only, as if the system had no thread left.
#[derive(Debug)]
struct Exhausted<'run>(&'run dyn Spawner);

impl Spawner for Exhausted<'_> {
    fn spawn(&self, builder: thread::Builder, worker: Worker) -> std::io::Result<()> {
        if worker.is_elastic() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.0.spawn(builder, worker)
    }
}

/// Without a thread for it, a closure waits for a fixed worker. With none
/// of those either it is returned.
#[test]
fn a_refused_thread_queues_or_returns_the_closure() {
    let threads = Threads { elastic: 1, idle: Duration::from_secs(10), ..ONE };
    let mut shared = ProcessPool::new();
    shared.share(core::num::NonZeroUsize::MIN, core::num::NonZeroUsize::MIN);
    thread::scope(|scope| {
        let spawner = Exhausted(&scope);
        let mut host = bare(&spawner, &ProcessPool::new(), threads, Quirks::OFFLOAD_MAY_BLOCK);
        let (go, wait) = mpsc::channel::<()>();
        scoped(&mut host, |scope| {
            let first = scope.spawn(LOCAL, move || wait.recv().is_ok()).expect("spawn");
            let queued = scope.spawn(LOCAL, || 7).expect("queued");
            go.send(()).expect("the worker waits");
            assert_eq!((scope.join(first), scope.join(queued)), (Ok(true), Ok(7)));
        });
        assert_eq!(host.pool.crew(), (1, 0));

        let mut host = bare(&spawner, &shared, threads, Quirks::OFFLOAD_MAY_BLOCK);
        scoped(&mut host, |scope| {
            let rejected = scope.spawn(LOCAL, || 5).expect_err("no worker");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            assert_eq!((rejected.closure)(), 5);
        });
        assert_eq!(host.pool.crew(), (0, 0));
    });
}

/// Rayon comes first, up to its limit; the engine's own workers take the
/// next if the caller allows them.
#[cfg(feature = "rayon")]
#[test]
fn rayon_takes_closures_up_to_its_limit() {
    use crate::cpu::{Closures, CpuSpawner};
    const RAYON: OffloadPlaces = OffloadPlaces::RAYON;
    fn on_rayon() -> bool {
        rayon::current_thread_index().is_some()
    }
    fn again(scope: &mut OffloadScope<'_, '_>) {
        let handle = scope.spawn(RAYON, on_rayon).expect("free again");
        assert_eq!(scope.join(handle), Ok(true));
    }
    let unfinished = AtomicUsize::new(0);
    let (done, results) = crossbeam_channel::bounded(1);
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = RemoteShared::new(sys::Notifier::None, wake);
    let process = ProcessPool::new();
    let threads = Some(Closures::with_most(&unfinished, 1));
    thread::scope(|workers| {
        rayon::in_place_scope(|scope| {
            let spawner = CpuSpawner::new(scope, &done, &remote, threads, &[]);
            let mut host = bare(&workers, &process, ONE, Quirks::OFFLOAD_MAY_BLOCK);
            host.cpu = Some(CpuPool::new(&spawner, results));
            let (go, wait) = mpsc::channel::<()>();
            scoped(&mut host, |scope| {
                let first = scope.spawn(RAYON | LOCAL, move || (wait.recv().is_ok(), on_rayon()));
                let next = scope.spawn(RAYON | LOCAL, on_rayon).expect("a local worker");
                assert_eq!(scope.join(next), Ok(false));
                let rejected = scope.spawn(RAYON, || 5).expect_err("rayon has its most");
                assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                assert_eq!((rejected.closure)(), 5);
                go.send(()).expect("the closure waits");
                assert_eq!(scope.join(first.expect("rayon")), Ok((true, true)));
                (0..20).for_each(|_| again(scope));
            });
            assert_eq!(unfinished.load(Ordering::Relaxed), 0);
        });
    });
}

/// Operations of the engine that crowd rayon send a closure to a free worker of its own,
/// if the call allows that. They take none of rayon's room for closures.
#[cfg(feature = "rayon")]
#[test]
fn a_crowded_rayon_comes_after_a_free_worker() {
    use crate::{
        buf::{Heap, IoBuf},
        cpu::{Closures, CpuSpawner, INLINE_COPY_MAX, MemCopy},
        num::usize_from,
        op::SyscallOpKind,
        sys::{Driver as _, Request, Start},
    };
    use arbitrary_int::u24;
    const BOTH: OffloadPlaces = OffloadPlaces::all();
    fn runs_on_rayon(host: &mut Bare<'_>, places: OffloadPlaces) -> bool {
        let on_rayon = || rayon::current_thread_index().is_some();
        scoped(host, |scope| {
            let handle = scope.spawn(places, on_rayon).expect("room");
            scope.join(handle).expect("joined")
        })
    }
    const LEN: u32 = INLINE_COPY_MAX + 1;
    let mut from = IoBuf::<Heap, _>::try_heap(usize_from(LEN)).expect("heap");
    from.fill_from(&[7; usize_from(LEN)]);
    let to = IoBuf::<Heap, _>::try_heap(usize_from(LEN)).expect("heap");
    let copy = MemCopy::new(&from, &to, LEN).expect("valid");
    let unfinished = AtomicUsize::new(0);
    let (done, results) = crossbeam_channel::bounded(1);
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = RemoteShared::new(sys::Notifier::None, wake);
    let process = ProcessPool::new();
    let threads = Some(Closures::with_most(&unfinished, 1));
    thread::scope(|workers| {
        rayon::in_place_scope(|scope| {
            let spawner = CpuSpawner::new(scope, &done, &remote, threads, &[]);
            let mut host = bare(&workers, &process, ONE, Quirks::OFFLOAD_MAY_BLOCK);
            let mut cpu = CpuPool::new(&spawner, results);
            let cookie = CompletionCookie::for_slot(SyscallOpKind::MemCopy, u24::new(0), 0);
            assert!(matches!(cpu.start(cookie, &Request::MemCopy { copy }), Start::Accepted));
            host.cpu = Some(cpu);
            assert!(!runs_on_rayon(&mut host, BOTH));
            assert!(runs_on_rayon(&mut host, OffloadPlaces::RAYON));
            let cpu = host.cpu.as_mut().expect("rayon");
            let event = cpu.results().recv().expect("the copy ends");
            cpu.received(event, &mut alloc::collections::VecDeque::new());
            assert!(runs_on_rayon(&mut host, BOTH));
        });
    });
}

/// With rayon's one thread held, a queued closure that is an operation can be withdrawn.
/// It is dropped unrun, and every place is free after the events.
#[cfg(feature = "rayon")]
#[expect(unsafe_code, reason = "the engine that erases the closures' borrows is not there")]
#[test]
fn rayon_drops_a_withdrawn_operation() {
    use crate::{
        cpu::{Closures, CpuSpawner},
        op::SyscallOpKind,
        sys::Driver as _,
    };
    use arbitrary_int::u24;
    let cookie = |slot| CompletionCookie::for_slot(SyscallOpKind::Offload, u24::new(slot), 0);
    let states = [const { portable_atomic::AtomicU8::new(0) }; 2];
    let (unfinished, dropped, ran) =
        (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    let (done, results) = crossbeam_channel::bounded(2);
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = RemoteShared::new(sys::Notifier::None, wake);
    let (go, wait) = crossbeam_channel::bounded::<()>(0);
    let (hold, never) = (Counted(&dropped), Counted(&dropped));
    let threads = rayon::ThreadPoolBuilder::new().num_threads(1).build().expect("rayon");
    threads.in_place_scope(|scope| {
        let most = Some(Closures::with_most(&unfinished, 2));
        let spawner = CpuSpawner::new(scope, &done, &remote, most, &states);
        let mut cpu = CpuPool::new(&spawner, results);
        let first = move || {
            let _hold = hold;
            wait.recv().ok();
        };
        let second = || {
            drop(never);
            ran.fetch_add(1, Ordering::Relaxed);
        };
        let rooms = (fallible::uninit_box().expect("room"), fallible::uninit_box().expect("room"));
        // SAFETY: rayon's scope joins it before anything it borrows ends.
        let first = unsafe { erase(rooms.0, first) };
        // SAFETY: as above.
        let second = unsafe { erase(rooms.1, second) };
        let both = [first, second];
        for (slot, closure) in (0..).zip(both) {
            assert!(cpu.claim_closure());
            assert!(cpu.offload_operation(cookie(slot), closure));
        }
        cpu.cancel(cookie(1));
        drop(go);
        let events = [(); 2].map(|()| cpu.results().recv().expect("event"));
        assert_eq!(events.map(|event| event.cookie), [cookie(0), cookie(1)]);
        assert_eq!(
            events.map(|event| event.result.map_err(|error| error.kind())),
            [Ok(0), Err(ErrorKind::Canceled)]
        );
        let mut out = alloc::collections::VecDeque::new();
        for event in events {
            cpu.received(event, &mut out);
        }
    });
    let counts = [&unfinished, &dropped, &ran].map(|count| count.load(Ordering::Relaxed));
    assert_eq!(counts, [0, 2, 0]);
}
