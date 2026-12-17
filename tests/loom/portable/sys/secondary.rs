use alloc::sync::Arc;

use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::sync::{Mutex, Notify};
use loom::thread;

use super::{DrainGate, DrainState};

/// Shared state of one model: the gate, the completion queue, the OS notifier
/// (`Notify` keeps one permit, like an `eventfd` or a posted IOCP packet), and
/// how many times producers rang it.
struct Rig {
    gate: DrainGate,
    queue: Mutex<usize>,
    notifier: Notify,
    rings: AtomicUsize,
}

impl Rig {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            gate: DrainGate::new(),
            queue: Mutex::new(0),
            notifier: Notify::new(),
            rings: AtomicUsize::new(0),
        })
    }

    /// Producer side: publish one completion, then notify.
    fn post(&self) {
        *self.queue.lock().expect("queue lock") += 1;
        if self.gate.notify_ready() {
            self.rings.fetch_add(1, Ordering::Relaxed);
            self.notifier.notify();
        }
    }

    fn take(&self) -> usize {
        core::mem::take(&mut *self.queue.lock().expect("queue lock"))
    }

    /// One engine poll: reset, drain until clean, rearm while `expected`
    /// completions are outstanding. Returns how many arm cycles it opened.
    fn poll(&self, drained: &mut usize, expected: usize) -> usize {
        self.gate.begin_drain();
        loop {
            *drained += self.take();
            if !self.gate.finish_drain(*drained < expected) {
                return usize::from(*drained < expected);
            }
        }
    }

    /// Negative control: drains once and ignores `finish_drain`'s request to
    /// drain again, so a completion posted during the drain is never rung.
    fn poll_without_retry(&self, drained: &mut usize, expected: usize) -> usize {
        self.gate.begin_drain();
        *drained += self.take();
        self.gate.finish_drain(*drained < expected);
        usize::from(*drained < expected)
    }

    /// Consumer loop. It sleeps on the notifier whenever work is outstanding,
    /// so a lost ring deadlocks the model.
    fn consume(&self, expected: usize, arms: usize) {
        self.consume_with(expected, arms, Self::poll);
    }

    fn consume_with(
        &self,
        expected: usize,
        mut arms: usize,
        poll: impl Fn(&Self, &mut usize, usize) -> usize,
    ) {
        let mut drained = 0;
        loop {
            arms += poll(self, &mut drained, expected);
            if drained == expected {
                break;
            }
            self.notifier.wait();
        }
        assert!(self.rings.load(Ordering::Relaxed) <= arms, "at most one ring per arm cycle");
        assert_eq!(self.gate.state(), DrainState::Idle);
    }
}

/// Bounds preemption depth for three-thread models so exhaustive checking stays
/// fast in CI while still covering every two-preemption interleaving.
fn three_thread_model(f: impl Fn() + Send + Sync + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(f);
}

/// One producer posts two completions for two admitted operations.
#[test]
fn producer_and_consumer_never_lose_a_wakeup() {
    loom::model(|| {
        let rig = Rig::new();
        rig.gate.arm();
        let producer = {
            let rig = Arc::clone(&rig);
            thread::spawn(move || {
                rig.post();
                rig.post();
            })
        };
        rig.consume(2, 1);
        producer.join().expect("producer join");
    });
}

/// Two producers post one completion each.
#[test]
fn concurrent_producers_coalesce_without_losing_completions() {
    three_thread_model(|| {
        let rig = Rig::new();
        rig.gate.arm();
        let spawn = || {
            let rig = Arc::clone(&rig);
            thread::spawn(move || rig.post())
        };
        let p1 = spawn();
        let p2 = spawn();
        rig.consume(2, 1);
        p1.join().expect("p1");
        p2.join().expect("p2");
    });
}

/// The engine admits a second operation while the first one's producer is
/// live: arming must not discard the first producer's notify.
#[test]
fn arming_a_second_operation_keeps_the_first_wakeup() {
    three_thread_model(|| {
        let rig = Rig::new();
        rig.gate.arm();
        let first = {
            let rig = Arc::clone(&rig);
            thread::spawn(move || rig.post())
        };
        rig.gate.arm();
        let second = {
            let rig = Arc::clone(&rig);
            thread::spawn(move || rig.post())
        };
        rig.consume(2, 1);
        first.join().expect("first");
        second.join().expect("second");
    });
}

/// Negative control: without the drain retry the model must fail. Loom's
/// first failing schedule leaves the gate `Draining`: a completion posted
/// during the drain was neither taken nor rung.
#[test]
#[should_panic(expected = "left: Draining")]
fn skipping_the_drain_retry_loses_a_wakeup() {
    loom::model(|| {
        let rig = Rig::new();
        rig.gate.arm();
        let producer = {
            let rig = Arc::clone(&rig);
            thread::spawn(move || {
                rig.post();
                rig.post();
            })
        };
        rig.consume_with(2, 1, Rig::poll_without_retry);
        producer.join().expect("producer join");
    });
}
