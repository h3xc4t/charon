//! The scope and its join, on a pool without an engine, so that Miri checks
//! the borrows of the closures.

use alloc::vec::Vec;
use core::time::Duration;
use std::{
    sync::mpsc,
    thread::{self, Scope},
};

use portable_atomic::{AtomicUsize, Ordering};

use super::*;
use crate::{engine::RemoteShared, pool::ProcessPool, quirks::Quirks, sys};

/// A pool without an engine around it, whose wait can be made to fail.
struct Bare {
    pool: Pool,
    drives: bool,
}

impl Host for Bare {
    fn pool(&mut self) -> Option<&mut Pool> {
        Some(&mut self.pool)
    }

    fn drive(&mut self) -> bool {
        thread::yield_now();
        self.drives
    }
}

fn bare<'scope>(
    scope: &'scope Scope<'scope, '_>,
    workers: usize,
    capacity: usize,
    quirks: Quirks,
) -> Bare {
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
    let pool = Pool::start(scope, &ProcessPool::new(), (workers, 0), capacity, remote, quirks)
        .expect("pool");
    Bare { pool, drives: true }
}

/// Runs `test` with one worker and room for four closures, once with a wait
/// that works and once with one that fails.
fn each(test: impl Fn(&mut Bare)) {
    for drives in [true, false] {
        thread::scope(|scope| {
            let mut host = bare(scope, 1, 4, Quirks::OFFLOAD_MAY_BLOCK);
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
    let refused = |host: &mut Bare, places, kind| {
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
        let mut host = bare(scope, 1, 4, Quirks::empty());
        refused(&mut host, LOCAL, ErrorKind::Unsupported);
    });
}
