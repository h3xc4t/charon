use super::*;
use crate::op::{RealtimeSignal, Signal, SignalSet};
use crate::sys::signal::testing::{self, Thread};

/// Sends `signal` to the calling thread from another thread, after
/// `delay`, so that the engine is waiting when it arrives.
fn send_later<'scope>(
    scope: &'scope Scope<'scope, '_>,
    signal: Signal,
    delay: Duration,
) -> thread::ScopedJoinHandle<'scope, ()> {
    let target = Thread::current();
    thread::Builder::new()
        .spawn_scoped(scope, move || {
            thread::sleep(delay);
            target.send(signal);
        })
        .expect("spawn")
}

fn wait_op<'e>(signal: Signal) -> SyscallOp<'e, 'static, Heap> {
    let buf = SignalBuf::new(SignalSet::of(signal)).expect("signalfd");
    SyscallOp::SignalWait { buf }
}

fn signal_of(done: Done<Heap>) -> (Option<SignalInfo>, SignalBuf) {
    let signal = if let Done::SignalWait { info, buf } = done { Some((info, buf)) } else { None };
    signal.expect("a signal wait")
}

#[test]
fn a_wait_takes_a_signal_sent_to_the_engine_thread() {
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
        assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        let done = thread::scope(|scope| {
            let sender = send_later(scope, Signal::User1, Duration::from_millis(20));
            let done = only(engine);
            sender.join().expect("sender");
            done
        });
        assert_eq!(done.outcome, TerminalOutcome::Completed(128));
        let (info, buf) = signal_of(done.done);
        let info = info.expect("a signal");
        assert_eq!(info.signal, Signal::User1.into());
        let origin = info.origin.expect("signalfd reports the sender");
        assert_eq!(origin.code, -6, "SI_TKILL: sent to one thread");
        assert_eq!(origin.sender_pid, std::process::id());
        assert!(!testing::pending(Signal::User1), "taken");

        // The buffer serves the next wait.
        assert_eq!(buf.signals(), SignalSet::of(Signal::User1));
        let _ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("again");
        let done = thread::scope(|scope| {
            let sender = send_later(scope, Signal::User1, Duration::from_millis(20));
            let done = only(engine);
            sender.join().expect("sender");
            done
        });
        assert_eq!(signal_of(done.done).0.map(|info| info.signal), Some(Signal::User1.into()));
    });
}

/// The signal is checked on the submitting thread: one it does not
/// block would be delivered, never read.
#[test]
fn a_signal_not_blocked_here_is_rejected() {
    each(&[URING, EPOLL], |engine| {
        // No test blocks `SIGWINCH`.
        let rejected = engine.submit(wait_op(Signal::WindowChange)).expect_err("unblocked");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::SignalWait { buf } = rejected.op else { panic!("returned intact") };
        assert_eq!(buf.signals(), SignalSet::of(Signal::WindowChange));
        assert!(engine.reap().is_none(), "nothing in flight");
    });
    assert_eq!(
        SignalBuf::new(SignalSet::EMPTY).expect_err("no signal").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn the_pool_cannot_wait_for_a_signal() {
    each(&[POOL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let rejected = engine.submit(wait_op(Signal::User1)).expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// The driver submits a wait again when the kernel gives up, so a
/// link could not follow it.
#[test]
fn a_wait_cannot_be_linked() {
    each(&[URING], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let rejected = engine
            .submit_chain([
                wait_op(Signal::User1),
                SyscallOp::LinkTimeout { duration: Duration::from_millis(10) },
            ])
            .expect_err("not linked");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.ops, [SyscallOp::SignalWait { .. }, _], "intact");
        let rejected = engine
            .submit_chain([
                wait_op(Signal::User1),
                SyscallOp::Timeout { duration: Duration::from_millis(10) },
            ])
            .expect_err("not linked");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(engine.reap().is_none(), "nothing in flight");
    });
}

#[test]
fn a_cancelled_wait_leaves_the_signal_pending() {
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        assert_eq!(signal_of(done.done).0, None);
        Thread::current().send(Signal::User1);
        assert!(testing::pending(Signal::User1), "nobody took it");
        testing::take(Signal::User1);

        // Ending the engine cancels a wait the same way.
        let _ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
    });
    Thread::current().send(Signal::User1);
    assert!(testing::pending(Signal::User1), "teardown took nothing");
    testing::take(Signal::User1);
}

#[test]
fn one_signal_ends_one_wait() {
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let first = engine.submit(wait_op(Signal::User1)).expect("first");
        let second = engine.submit(wait_op(Signal::User1)).expect("second");
        let waits = [first.cookie(), second.cookie()];
        let done = thread::scope(|scope| {
            let sender = send_later(scope, Signal::User1, Duration::from_millis(20));
            let done = only(engine);
            sender.join().expect("sender");
            done
        });
        assert!(waits.contains(&done.cookie));
        assert_eq!(done.outcome, TerminalOutcome::Completed(128));
        // The other goes on waiting, past a timer.
        let _timer = engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(50) });
        core::assert_matches!(only(engine).done, Done::Timeout, "still waiting");
        let done = thread::scope(|scope| {
            let sender = send_later(scope, Signal::User1, Duration::from_millis(20));
            let done = only(engine);
            sender.join().expect("sender");
            done
        });
        assert!(waits.contains(&done.cookie));
        assert_eq!(done.outcome, TerminalOutcome::Completed(128));
    });
}

/// Every signal sent to the process wakes the wait; io_uring polls
/// the signalfd again each time and gives up after 128 tries with
/// `EAGAIN` (`APOLL_MAX_RETRY`). Without the driver's retry the
/// wait fails.
#[test]
fn a_wait_outlasts_unwanted_signals() {
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        testing::block_realtime();
        let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
        let target = Thread::current();
        let (watchdog, done) = thread::scope(|scope| {
            let sender = thread::Builder::new()
                .spawn_scoped(scope, || {
                    for _ in 0..300 {
                        target.send_realtime();
                        thread::sleep(Duration::from_micros(200));
                    }
                    thread::sleep(Duration::from_millis(20));
                    target.send(Signal::User1);
                })
                .expect("spawn");
            let watchdog = engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(10) });
            let done = only(engine);
            sender.join().expect("sender");
            (watchdog, done)
        });
        assert_eq!(done.cookie, ticket.cookie(), "the wait ended first");
        assert_eq!(done.outcome, TerminalOutcome::Completed(128));
        assert_eq!(signal_of(done.done).0.map(|info| info.signal), Some(Signal::User1.into()));
        if let Some(retried) = engine.retried() {
            assert!(retried > 0, "the kernel gave up at least once");
        }
        let _cancel = engine.cancel(Ticket::new(watchdog.expect("watchdog").cookie()));
        while engine.wait().expect("wait").is_some() {}
        testing::take_realtime();
    });
}

/// `SI_QUEUE`: sent with `sigqueue(3)`.
#[cfg(target_env = "gnu")]
const SI_QUEUE: i32 = -1;

/// Real-time signals queue: each one sent ends its own wait, in
/// the order sent, with the value it was sent with. The values
/// reach past 32 bits, so the whole `sigval` is pinned.
#[cfg(target_env = "gnu")]
#[test]
fn realtime_signals_queue_with_their_values() {
    // Not the noise signal (offset 5).
    let signal = RealtimeSignal::new(1).expect("offset");
    let values = [0x7_u64, 0x1_0000_0008, 0x9, 0x7fff_ffff_0000_000a];
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of_realtime(signal)).expect("block");
        for value in values {
            Thread::current().queue(signal, value);
        }
        for (sent, value) in values.into_iter().enumerate() {
            let buf = SignalBuf::new(signal.into()).expect("signalfd");
            let _ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(128));
            let info = signal_of(done.done).0.expect("a signal");
            assert_eq!(info.signal, signal.into());
            let origin = info.origin.expect("signalfd reports the sender");
            assert_eq!(origin.code, SI_QUEUE);
            assert_eq!(origin.sender_pid, std::process::id());
            assert_eq!(origin.value.ptr, value, "the whole sigval, signal {sent}");
            #[cfg(target_endian = "little")]
            assert_eq!(
                i64::from(origin.value.int),
                i64::try_from(value & 0xffff_ffff).expect("small"),
                "the int half"
            );
        }
        assert!(!testing::pending(signal), "each one taken once");
    });
}

/// Negative control for the queueing: a standard signal sent three
/// times while blocked is pending once, and ends one wait.
#[test]
fn standard_signals_do_not_queue() {
    each(&[URING, EPOLL], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User2)).expect("block");
        for _ in 0..3 {
            Thread::current().send(Signal::User2);
        }
        let _first = engine.submit(wait_op(Signal::User2)).expect("first");
        let done = only(engine);
        assert_eq!(signal_of(done.done).0.map(|info| info.signal), Some(Signal::User2.into()));
        assert!(!testing::pending(Signal::User2), "one instance only");
        let second = engine.submit(wait_op(Signal::User2)).expect("second");
        let timeout = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(50) })
            .expect("timeout");
        let done = only(engine);
        assert_eq!(done.cookie, timeout.cookie(), "no second signal");
        let _canceling = engine.cancel(second);
        let done = only(engine);
        core::assert_matches!(done.done, Done::SignalWait { info: None, .. });
    });
}

/// A real-time signal past `SIGRTMAX` is refused by the buffer and
/// by blocking, and one that is not blocked is refused by the
/// engine, as a standard one is.
#[test]
fn the_realtime_range_and_mask_are_checked() {
    let range = crate::sys::signal::Realtime::current();
    let last = u8::try_from(range.max.checked_sub(range.min).expect("range")).expect("u8");
    let last = RealtimeSignal::new(last).expect("below the limit");
    drop(SignalBuf::new(last.into()).expect("SIGRTMAX is in range"));
    if let Some(past) = last.offset().checked_add(1).and_then(RealtimeSignal::new) {
        let set = SignalSet::of_realtime(past);
        assert_eq!(SignalBuf::new(set).expect_err("past").kind(), ErrorKind::InvalidInput);
        let refused = PCB.block_signals(set).expect_err("past");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    }
    // Not blocked by any test.
    let unblocked = RealtimeSignal::new(2).expect("offset");
    each(&[URING, EPOLL], |engine| {
        let buf = SignalBuf::new(unblocked.into()).expect("signalfd");
        let rejected = engine.submit(SyscallOp::SignalWait { buf }).expect_err("unblocked");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
    });
}

/// A wait the kernel gave up on just before it was cancelled is
/// not submitted again: it ends as cancelled.
#[test]
fn a_wait_given_up_on_and_then_cancelled_ends() {
    each(&[URING], |engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        testing::block_realtime();
        let ticket = engine.submit(wait_op(Signal::User1)).expect("submit");
        let target = Thread::current();
        thread::scope(|scope| {
            let sender = thread::Builder::new()
                .spawn_scoped(scope, || {
                    for _ in 0..300 {
                        target.send_realtime();
                        thread::sleep(Duration::from_micros(200));
                    }
                })
                .expect("spawn");
            sender.join().expect("sender");
        });
        // The kernel's retries run on this thread; give it time to
        // post `EAGAIN` before the cancel is asked for.
        thread::sleep(Duration::from_millis(50));
        let _canceling = engine.cancel(ticket);
        let watchdog = engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(2) });
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::SignalWait { info: None, .. });
        assert_eq!(engine.retried(), Some(0), "not submitted again");
        let _cancel = engine.cancel(Ticket::new(watchdog.expect("watchdog").cookie()));
        while engine.wait().expect("wait").is_some() {}
        testing::take_realtime();
    });
}
