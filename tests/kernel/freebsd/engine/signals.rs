//! FreeBSD signal waits on kqueue beyond the process-directed baseline:
//! which thread a signal is pending for, real-time queueing, and
//! cancellation while a signal is pending.

use super::*;

use crate::op::{CancelEffect, RealtimeSignal, Signal, SignalInfo, SignalSet};
use crate::path::SignalBuf;
use crate::sys::signal::testing::{self, Thread};

/// FreeBSD's `si_code` values (`sys/signal.h`).
const SI_QUEUE: i32 = 0x10002;
const SI_LWP: i32 = 0x10007;

fn record_len() -> TerminalOutcome {
    TerminalOutcome::Completed(u32::try_from(size_of::<SignalInfo>()).expect("record length"))
}

fn wait_op<'e>(signals: SignalSet) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::SignalWait { buf: SignalBuf::new(signals).expect("buffer") }
}

const fn info_of(done: &Done<Heap>) -> Option<SignalInfo> {
    let info = if let Done::SignalWait { info, .. } = *done { Some(info) } else { None };
    info.expect("a signal wait")
}

fn each_kqueue(test: impl Fn(&mut Engine<'_, Heap>)) {
    each(&[KQUEUE], test);
}

#[test]
fn a_signal_sent_to_the_engine_thread_ends_its_wait() {
    each_kqueue(|engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let _ticket = engine.submit(wait_op(SignalSet::of(Signal::User1))).expect("submit");
        let target = Thread::current();
        let done = thread::scope(|scope| {
            let sender = thread::Builder::new()
                .spawn_scoped(scope, || {
                    thread::sleep(Duration::from_millis(20));
                    target.send(Signal::User1);
                })
                .expect("spawn");
            let done = only(engine);
            sender.join().expect("sender");
            done
        });
        assert_eq!(done.outcome, record_len());
        let info = info_of(&done.done).expect("a signal");
        assert_eq!(info.signal, Signal::User1.into());
        let origin = info.origin.expect("sigtimedwait reports the sender");
        assert_eq!(origin.code, SI_LWP, "sent to one thread");
        assert_eq!(origin.sender_pid, std::process::id());
        assert!(!testing::pending(Signal::User1), "taken once");
    });
}

/// A signal pending for another thread is not the engine thread's to take,
/// even though `EVFILT_SIGNAL` may report it: the wait goes on, and the
/// other thread still has it.
#[test]
fn a_signal_sent_to_another_thread_is_left_to_it() {
    each_kqueue(|engine| {
        PCB.block_signals(SignalSet::of(Signal::User2)).expect("block");
        let wait = engine.submit(wait_op(SignalSet::of(Signal::User2))).expect("submit");
        let (sent, keep) = std::sync::mpsc::channel();
        let (checked, done) = std::sync::mpsc::channel();
        let pending = thread::scope(|scope| {
            let sent = &sent;
            let other = thread::Builder::new()
                .spawn_scoped(scope, move || {
                    PCB.block_signals(SignalSet::of(Signal::User2)).expect("block there");
                    Thread::current().send(Signal::User2);
                    sent.send(()).expect("sent");
                    done.recv().expect("engine checked");
                    let pending = testing::pending(Signal::User2);
                    testing::take(Signal::User2);
                    pending
                })
                .expect("spawn");
            keep.recv().expect("sent");
            let timeout = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_millis(50) })
                .expect("timer");
            let first = only(engine);
            assert_eq!(first.cookie, timeout.cookie(), "the wait did not take it");
            assert!(!testing::pending(Signal::User2), "not pending here");
            checked.send(()).expect("other alive");
            other.join().expect("other thread")
        });
        assert!(pending, "still pending there");
        let _canceling = engine.cancel(wait);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    });
}

/// Real-time signals queue per thread: each ends its own wait with the
/// value it was sent with, in the order sent, and the lowest-numbered
/// pending one is taken first.
#[test]
fn realtime_signals_queue_with_their_values_and_lowest_first() {
    let low = RealtimeSignal::new(1).expect("offset");
    let high = RealtimeSignal::new(3).expect("offset");
    let set = SignalSet::of_realtime(low).with_realtime(high);
    let queued = [(high, 0x5_u64), (low, 0x7), (high, 0x1_0000_0006), (low, 0x7fff_ffff_0000_0008)];
    let expected = [queued[1], queued[3], queued[0], queued[2]];
    each_kqueue(|engine| {
        PCB.block_signals(set).expect("block");
        for (signal, value) in queued {
            testing::queue_here(signal, value);
        }
        for (signal, value) in expected {
            let _ticket = engine.submit(wait_op(set)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, record_len());
            let info = info_of(&done.done).expect("a signal");
            assert_eq!(info.signal, signal.into());
            let origin = info.origin.expect("sigtimedwait reports the sender");
            assert_eq!(origin.code, SI_QUEUE);
            assert_eq!(origin.sender_pid, std::process::id());
            assert_eq!(origin.value.ptr, value, "the whole sigval");
            assert_eq!(
                i64::from(origin.value.int),
                i64::try_from(value & 0xffff_ffff).expect("small"),
                "the int half (little-endian)"
            );
        }
        assert!(!testing::pending(low) && !testing::pending(high), "each taken once");
    });
}

/// A wait canceled while its signal is pending ends exactly once: either
/// it took the signal first, or it was canceled and the signal is still
/// pending. A signal pending at submission ends the wait at once.
#[test]
fn a_wait_canceled_with_its_signal_pending_ends_once() {
    each_kqueue(|engine| {
        PCB.block_signals(SignalSet::of(Signal::User1)).expect("block");
        let ticket = engine.submit(wait_op(SignalSet::of(Signal::User1))).expect("submit");
        Thread::current().send(Signal::User1);
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert!(engine.reap().is_none(), "one terminal outcome");
        if done.outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect) {
            assert_eq!(info_of(&done.done), None);
            assert!(testing::pending(Signal::User1), "left pending");
            // A wait submitted now takes the pending signal at once.
            let _ticket = engine.submit(wait_op(SignalSet::of(Signal::User1))).expect("again");
            assert_eq!(only(engine).outcome, record_len());
        } else {
            assert_eq!(done.outcome, record_len());
            assert!(info_of(&done.done).is_some());
        }
        assert!(!testing::pending(Signal::User1), "taken exactly once");
    });
}
