//! `FutexWait` and `FutexWake` between engines, and `FutexWake` beside other
//! primaries. A wait on the pool holds its worker, so each waiter here is an
//! engine on a thread of its own.
#![cfg(all(any(unix, windows), not(miri)))]

use core::sync::atomic::Ordering;
use core::time::Duration;
use std::thread;

use charon::backend::BackendMask;
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::error::ErrorKind;
use charon::op::{SyscallOp, SyscallOpKind, TerminalOutcome};
use charon::process::{FutexWord, ProcessControlBlock};
use charon::quirks::Quirks;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const POOL: BackendMask = BackendMask::BLOCKING_POOL;

/// One pool worker that may wait, and room for two operations.
fn waiting() -> Config {
    Config::default()
        .with_capacity(2)
        .with_workers(1)
        .with_backends(POOL)
        .with_quirks(Quirks::POOL_MAY_WAIT)
}

fn wait_op<'e, 'fd>(word: &FutexWord, expected: u32) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::FutexWait { word: word.clone(), expected }
}

/// Runs one operation to its end.
fn run<'e>(engine: &mut Engine<'e, Heap>, op: SyscallOp<'e, '_, Heap>) -> TerminalOutcome {
    let ticket = engine.submit(op).expect("submit");
    let done = engine.wait().expect("wait").expect("completion");
    assert_eq!(done.cookie, ticket.cookie());
    done.outcome
}

fn wake(engine: &mut Engine<'_, Heap>, word: &FutexWord, max_waiters: u32) -> u32 {
    let outcome = run(engine, SyscallOp::FutexWake { word: word.clone(), max_waiters });
    let TerminalOutcome::Completed(count) = outcome else { panic!("a wake never fails") };
    count
}

/// Wakes one waiter, giving it time to sleep first.
fn wake_one(word: &FutexWord) {
    Engine::<Heap>::scope(&PCB, &waiting(), |engine| {
        while wake(engine, word, 1) == 0 {
            thread::yield_now();
        }
    })
    .expect("engine");
}

const WAITERS: u32 = 4;

/// Every backend that wakes.
#[cfg(target_os = "linux")]
const WAKERS: [BackendMask; 3] = [BackendMask::INLINE, BackendMask::LINUX_IO_URING, POOL];
#[cfg(not(target_os = "linux"))]
const WAKERS: [BackendMask; 2] = [BackendMask::INLINE, POOL];

/// Waits once on `word`, on an engine of its own.
fn sleep(word: &FutexWord) {
    Engine::<Heap>::scope(&PCB, &waiting(), |engine| {
        assert_eq!(run(engine, wait_op(word, 1)), TerminalOutcome::Completed(0));
    })
    .expect("engine");
}

/// Wakes at most two at a time until all have been counted. A waiter counted
/// but not woken would hang the test.
fn wake_all(engine: &mut Engine<'_, Heap>, word: &FutexWord) {
    assert!(engine.supports(SyscallOpKind::FutexWake));
    // Linux's `FUTEX_WAKE` wakes one of the sleepers when asked for none.
    thread::sleep(Duration::from_millis(50));
    assert_eq!(wake(engine, word, 0), 0);
    let mut woken = 0;
    while woken < WAITERS {
        let count = wake(engine, word, 2);
        assert!(count <= 2);
        woken = count.saturating_add(woken);
        thread::yield_now();
    }
    assert_eq!(woken, WAITERS);
    assert_eq!(wake(engine, word, u32::MAX), 0);
}

#[test]
fn each_waiter_is_counted_once() {
    for backends in WAKERS {
        let word = FutexWord::new(1);
        let config = Config::default().with_capacity(1).with_workers(1).with_backends(backends);
        thread::scope(|scope| {
            for _ in 0..WAITERS {
                thread::Builder::new().spawn_scoped(scope, || sleep(&word)).expect("waiter");
            }
            Engine::<Heap>::scope(&PCB, &config, |engine| wake_all(engine, &word)).expect("engine");
        });
    }
}

#[test]
fn a_wait_needs_the_opt_in_and_an_equal_word() {
    let word = FutexWord::new(1);
    let config = Config::default().with_capacity(1).with_workers(1).with_backends(POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let rejected = engine.submit(wait_op(&word, 1)).expect_err("default refuses");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::FutexWait { expected: 1, .. });
    })
    .expect("engine");
    Engine::<Heap>::scope(&PCB, &waiting(), |engine| {
        word.store(2, Ordering::Release);
        core::assert_matches!(
            run(engine, wait_op(&word, 1)),
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::WouldBlock
        );
    })
    .expect("engine");
}

/// The first wait runs and cannot be interrupted, the second is still queued
/// and is withdrawn. The third is left to teardown.
#[test]
fn a_wait_cancels_only_while_queued_and_teardown_waits() {
    let word = FutexWord::new(1);
    thread::scope(|scope| {
        let waker = || wake_one(&word);
        Engine::<Heap>::scope(&PCB, &waiting(), |engine| {
            let running = engine.submit(wait_op(&word, 1)).expect("running");
            let queued = engine.submit(wait_op(&word, 1)).expect("queued");
            let cookie = running.cookie();
            thread::sleep(Duration::from_millis(50));
            let _running = engine.cancel(running);
            let _queued = engine.cancel(queued);
            thread::Builder::new().spawn_scoped(scope, waker).expect("waker");
            let mut outcomes = [None; 2];
            while let Some(done) = engine.wait().expect("wait") {
                outcomes[usize::from(done.cookie != cookie)] = Some(done.outcome);
            }
            assert_eq!(outcomes[0], Some(TerminalOutcome::Completed(0)));
            core::assert_matches!(outcomes[1], Some(TerminalOutcome::Canceled(_)));
            let _pending = engine.submit(wait_op(&word, 1)).expect("pending");
            thread::sleep(Duration::from_millis(50));
            thread::Builder::new().spawn_scoped(scope, waker).expect("waker");
        })
        .expect("teardown");
    });
}
