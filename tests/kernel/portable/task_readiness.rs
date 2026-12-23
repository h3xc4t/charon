use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::thread;

use super::shared_tests::{ALL, POLLERS, each as each_backend};
use super::{BackendMask, Config, Engine, ErrorKind, SyscallOp, TerminalOutcome};
use crate::buf::{Heap, IoBuf};
use crate::process::ProcessControlBlock;
use crate::task::Driver;
use crate::task::test_support::{local, thread_waker};

/// Runs `test` on the backends an executor can wait on. `poll(2)` and
/// `/dev/poll` have no descriptor that stands for all they wait on, so their
/// engines have no readiness.
#[expect(clippy::expect_used, reason = "test helper fails by panicking")]
fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    each_backend(backends, |engine| {
        if !engine
            .active_backends()
            .intersects(BackendMask::POSIX_POLL.union(BackendMask::SOLARIS_DEVPOLL))
        {
            return test(engine);
        }
        let driver = Driver::try_new(engine).expect("allocate");
        assert_eq!(driver.readiness().expect_err("refused").kind(), ErrorKind::Unsupported);
    });
}

#[test]
fn completion_survives_slot_reuse_before_first_poll() {
    static PCB: ProcessControlBlock = ProcessControlBlock::new();
    let config = Config::default().with_capacity(1).with_backends(BackendMask::INLINE);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let driver = Driver::try_new(engine).expect("allocate");
        let first = driver.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect("first");
        assert_eq!(driver.turn(false).expect("turn"), 1);
        let second =
            driver.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect("second");
        let mut readiness = driver.readiness().expect("readiness");
        let (first, second) =
            local(readiness.run(async { (first.await, second.await) })).expect("run");
        assert_eq!(first.outcome, TerminalOutcome::Completed(0));
        assert_eq!(second.outcome, TerminalOutcome::Completed(0));
        assert_eq!(first.cookie.slot(), second.cookie.slot());
        assert_ne!(first.cookie.generation(), second.cookie.generation());
    })
    .expect("engine");
}

#[test]
fn wake_before_and_after_registration() {
    each(&ALL, |engine| {
        let remote = engine.remote();
        let driver = Driver::try_new(engine).expect("allocate");
        let mut readiness = driver.readiness().expect("readiness");
        let conflict = driver.clone().readiness().expect_err("one waiter");
        assert_eq!(conflict.kind(), ErrorKind::Busy);
        assert_eq!(driver.turn(false).expect_err("one collector").kind(), ErrorKind::Busy);

        remote.wake();
        assert_eq!(local(poll_fn(|cx| readiness.poll_turn(cx))).expect("pending wake"), 0);
        let waker = thread_waker();
        let mut context = Context::from_waker(&waker);
        // Consume any native counterpart of the first wake before exercising
        // the empty-source registration.
        while let Poll::Ready(result) = readiness.poll_turn(&mut context) {
            assert_eq!(result.expect("drain wake"), 0);
        }
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, || remote.wake())
                .expect("spawn")
                .join()
                .expect("remote");
        });
        assert_eq!(local(poll_fn(|cx| readiness.poll_turn(cx))).expect("registered wake"), 0);
        drop(readiness);
        assert_eq!(driver.turn(false).expect("direct turn restored"), 0);
    });
}

#[test]
fn earlier_timer_interrupts_an_armed_wait() {
    each(&POLLERS, |engine| {
        let driver = Driver::try_new(engine).expect("allocate");
        let slow =
            driver.submit(SyscallOp::Timeout { duration: Duration::from_secs(60) }).expect("slow");
        let mut readiness = driver.readiness().expect("readiness");
        let waker = thread_waker();
        let mut context = Context::from_waker(&waker);
        assert!(readiness.poll_turn(&mut context).is_pending());
        let fast = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(10) })
            .expect("fast");
        assert_eq!(local(readiness.run(fast)).expect("run").outcome, TerminalOutcome::Completed(0));
        drop(slow);
        drop(readiness);
        assert_eq!(driver.turn(true).expect("drain cancellation"), 1);
    });
}

#[test]
fn dropped_run_leaves_a_usable_registration() {
    each(&POLLERS, |engine| {
        let driver = Driver::try_new(engine).expect("allocate");
        let slow =
            driver.submit(SyscallOp::Timeout { duration: Duration::from_secs(60) }).expect("slow");
        let mut readiness = driver.readiness().expect("readiness");
        let waker = thread_waker();
        {
            let mut run = pin!(readiness.run(slow));
            assert!(run.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        }
        let fast =
            driver.submit(SyscallOp::Timeout { duration: Duration::from_millis(1) }).expect("fast");
        assert_eq!(
            local(readiness.run(fast)).expect("reuse").outcome,
            TerminalOutcome::Completed(0)
        );
    });
}

#[test]
fn pool_result_and_foreign_task_share_the_local_executor() {
    each(&[BackendMask::BLOCKING_POOL], |engine| {
        let path = std::env::current_exe().expect("executable path");
        let file = std::fs::File::open(path).expect("open executable");
        let id = engine.register(file).expect("register").id();
        let driver = Driver::try_new(engine).expect("allocate");
        let mut readiness = driver.readiness().expect("readiness");
        let waker = thread_waker();
        assert!(readiness.poll_turn(&mut Context::from_waker(&waker)).is_pending());
        let read = driver
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::try_heap(4).expect("heap"),
                offset: Some(0),
            })
            .expect("read");

        let (wake_thread, signal) = crossbeam_channel::bounded::<Waker>(1);
        let (publish, result) = crossbeam_channel::bounded(1);
        let mut wake_thread = Some(wake_thread);
        let external = poll_fn(|context| {
            if let Some(sender) = wake_thread.take() {
                sender.send(context.waker().clone()).expect("schedule external task");
            }
            if result.try_recv().is_ok() { Poll::Ready(()) } else { Poll::Pending }
        });
        let completed = thread::scope(|scope| {
            let foreign = thread::Builder::new()
                .spawn_scoped(scope, || {
                    let waker = signal.recv().expect("waker");
                    publish.send(()).expect("result");
                    waker.wake();
                })
                .expect("spawn");
            let completed = local(readiness.run(async {
                external.await;
                read.await
            }))
            .expect("run");
            foreign.join().expect("foreign task");
            completed
        });
        assert_eq!(completed.outcome, TerminalOutcome::Completed(4));
    });
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_current_thread_drives_local_engine_work() {
    each(&POLLERS, |engine| {
        let driver = Driver::try_new(engine).expect("allocate");
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let timeout = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
            .expect("submit");
        let done = driver
            .block_on_tokio(&runtime, async {
                tokio::task::yield_now().await;
                timeout.await
            })
            .expect("run on Tokio");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    });
}

#[cfg(feature = "async-io")]
#[test]
fn async_io_drives_a_timer_and_local_engine_work() {
    each(&POLLERS, |engine| {
        let driver = Driver::try_new(engine).expect("allocate");
        let timeout = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
            .expect("submit");
        let done = driver
            .block_on_async_io(async {
                async_io::Timer::after(Duration::from_millis(2)).await;
                timeout.await
            })
            .expect("run on async-io");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn uring_submits_the_replacement_wake_before_parking() {
    each(&[super::shared_tests::URING], |engine| {
        let remote = engine.remote();
        let driver = Driver::try_new(engine).expect("allocate");
        // The watchdog still releases the native wait if the replacement
        // wake is missing, so the test can fail without hanging in teardown.
        let watchdog = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(2) })
            .expect("watchdog");
        let mut first = driver.readiness().expect("first registration");
        let mut context = Context::from_waker(Waker::noop());
        assert!(first.poll_turn(&mut context).is_pending());
        drop(first); // leaves a completed wake request in the ring

        let mut second = driver.readiness().expect("second registration");
        assert!(second.poll_turn(&mut context).is_pending());
        remote.wake();
        assert_eq!(local(poll_fn(|cx| second.poll_turn(cx))).expect("remote wake"), 0);
        drop(watchdog);
    });
}
