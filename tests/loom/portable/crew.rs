use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use loom::{
    sync::{Mutex, atomic::AtomicUsize},
    thread,
};

use super::*;

struct Queue {
    crew: Crew,
    tasks: Mutex<VecDeque<()>>,
    ran: AtomicUsize,
}

/// An elastic worker whose wait times out whenever the queue is empty.
/// `careful` false is the negative control: it leaves without looking.
fn work(queue: &Queue, careful: bool) {
    loop {
        let task = queue.tasks.lock().expect("unpoisoned").pop_front();
        if task.is_some() {
            queue.ran.fetch_add(1, Ordering::Relaxed);
            queue.crew.finish();
        } else if !careful {
            queue.crew.0.fetch_sub(MEMBER, Ordering::Relaxed);
            return;
        } else if queue.crew.leave() {
            return;
        } else {
            thread::yield_now();
        }
    }
}

/// `count` tasks for a pool of no fixed and at most `most` elastic workers.
fn submit(count: usize, most: u64, careful: bool) {
    let queue = Arc::new(Queue {
        crew: Crew::new(),
        tasks: Mutex::new(VecDeque::new()),
        ran: AtomicUsize::new(0),
    });
    let mut workers = Vec::new();
    for _ in 0..count {
        if !queue.crew.claim_idle() {
            if queue.crew.recruit(most) {
                let queue = Arc::clone(&queue);
                workers.push(thread::spawn(move || work(&queue, careful)));
            } else if !queue.crew.claim() {
                // The last worker left in between: the submit is `Busy`.
                queue.ran.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }
        queue.tasks.lock().expect("unpoisoned").push_back(());
    }
    for worker in workers {
        worker.join().expect("worker");
    }
    assert_eq!(queue.ran.load(Ordering::Relaxed), count, "a task was left without a worker");
    assert_eq!(queue.crew.count(), (0, 0));
}

#[test]
fn a_leaving_worker_strands_no_task() {
    loom::model(|| submit(2, 1, true));
}

#[test]
fn two_elastic_workers_share_the_tasks() {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(3);
    model.check(|| submit(3, 2, true));
}

#[test]
#[should_panic(expected = "a task was left without a worker")]
fn a_worker_that_leaves_without_looking_strands_one() {
    loom::model(|| submit(2, 1, false));
}
