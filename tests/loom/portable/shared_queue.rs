use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;

use loom::sync::Notify;
use loom::thread;

use super::*;

/// One word of payload keeps the state space small.
type Small = Queues<Memory, 2>;

#[derive(Clone, Debug)]
struct Memory(Arc<Vec<AtomicU32>>);

impl Deref for Memory {
    type Target = [AtomicU32];
    fn deref(&self) -> &[AtomicU32] {
        &self.0
    }
}

/// Queues of `slots` packets, and a doorbell for each end.
fn pair(slots: usize) -> (Small, Small, [Arc<Notify>; 2]) {
    let words = (0..HEADER + 4 * slots).map(|_| AtomicU32::new(0)).collect();
    let memory = Memory(Arc::new(words));
    let first = Small::new(memory.clone(), End::First).expect("first");
    let second = Small::new(memory, End::Second).expect("second");
    (first, second, [Arc::new(Notify::new()), Arc::new(Notify::new())])
}

fn blocked<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(error) if error.kind() == ErrorKind::WouldBlock)
}

/// `count` packets through `slots` slots, each end sleeping whenever it may.
/// `trust` false is the negative control: it rings no doorbell for a reader.
fn transfer(slots: usize, count: u32, trust: bool) {
    let (mut tx, mut rx, [writer, reader]) = pair(slots);
    let bells = (Arc::clone(&writer), Arc::clone(&reader));
    let thread = thread::spawn(move || {
        for value in 0..count {
            loop {
                match tx.send(&value.to_ne_bytes()) {
                    Ok(wake) => {
                        if wake == Wake::Needed && trust {
                            bells.1.notify();
                        }
                        break;
                    }
                    blocked_send => {
                        assert!(blocked(&blocked_send));
                        bells.0.wait();
                    }
                }
            }
        }
        tx.close();
        if trust {
            bells.1.notify();
        }
    });
    let mut next = 0_u32;
    loop {
        let mut buffer = [0; 4];
        match rx.recv(&mut buffer) {
            Ok((packet, wake)) => {
                assert_eq!(packet, next.to_ne_bytes(), "in order, whole and once");
                next += 1;
                if wake == Wake::Needed {
                    writer.notify();
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => reader.wait(),
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                break;
            }
        }
    }
    assert_eq!(next, count, "the close loses no packet");
    thread.join().expect("writer");
}

/// Every interleaving of up to three preemptions. All of them take hours.
fn bounded(run: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(3);
    model.check(run);
}

#[test]
fn packets_cross_and_no_wake_is_lost() {
    bounded(|| transfer(1, 2, true));
}

#[test]
fn two_slots_wrap() {
    bounded(|| transfer(2, 3, true));
}

/// Without the doorbell the reader sleeps on, so the model does see sleep.
#[test]
#[should_panic(expected = "deadlock")]
fn a_doorbell_nobody_rings_is_a_deadlock() {
    loom::model(|| transfer(1, 1, false));
}

/// A writer that sleeps on a full queue learns that the reader left.
#[test]
fn a_leaving_reader_wakes_the_writer() {
    loom::model(|| {
        let (mut tx, rx, [writer, _]) = pair(1);
        let bell = Arc::clone(&writer);
        assert_eq!(tx.send(&[1]), Ok(Wake::NotNeeded));
        let thread = thread::spawn(move || {
            rx.close();
            bell.notify();
        });
        loop {
            let sent = tx.send(&[2]);
            if !blocked(&sent) {
                assert_eq!(sent.expect_err("full").kind(), ErrorKind::BrokenPipe);
                break;
            }
            writer.wait();
        }
        thread.join().expect("reader");
    });
}
