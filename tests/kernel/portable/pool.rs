use core::time::Duration;

use super::*;

#[test]
fn wait_returns_when_woken_from_another_thread() {
    let (wake, woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake.clone()));
    let process = ProcessPool::new();
    thread::scope(|scope| {
        // An idle worker and no jobs: only the wakeup can arrive. (The
        // engine never starts a pool without workers.)
        let mut pool =
            Pool::start(scope, &process, (1, 0), 1, remote, Quirks::empty()).expect("pool");
        scope.spawn(move || {
            thread::sleep(Duration::from_millis(20));
            wake.send(()).expect("waiter alive");
        });
        let mut out = VecDeque::new();
        pool.wait(&mut out, &woken).expect("wait");
        assert!(out.is_empty(), "woken, not completed");
        // Dropping the pool disconnects the worker, so the scope joins.
        drop(pool);
    });
}

/// With the process's queue full, the job goes to the engine's own
/// workers beside it, which run it while the queue still holds the
/// other.
#[test]
fn a_full_process_queue_retries_on_local_workers() {
    use crate::buf::IoBuf;
    use arbitrary_int::u24;
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
    let mut process = ProcessPool::new();
    process.share(NonZeroUsize::MIN, NonZeroUsize::MIN);
    // No shared worker runs yet: the test holds the queue's receiver.
    let (jobs, queue) = crossbeam_channel::bounded::<Job>(1);
    *process.running.get_mut().expect("unpoisoned") = Some(Running { jobs, threads: Vec::new() });
    let mut from = IoBuf::try_heap(4).expect("heap");
    from.fill_from(b"styx");
    let to = IoBuf::try_heap(4).expect("heap");
    let copy = || Work::MemCopy(cpu::MemCopy::new(&from, &to, 4).expect("valid"));
    thread::scope(|scope| {
        let mut pool =
            Pool::start(scope, &process, (0, 1), 2, remote, Quirks::empty()).expect("pool");
        let cookie = |slot| CompletionCookie::for_slot(SyscallOpKind::Transfer, u24::new(slot), 0);
        let (shared, local) = (cookie(0), cookie(1));
        assert!(matches!(pool.enqueue(shared, copy()), Start::Accepted));
        assert_eq!(queue.len(), 1, "the process's queue is full");
        assert!(matches!(pool.enqueue(local, copy()), Start::Accepted));
        let event = pool.results().recv().expect("reported");
        assert_eq!((event.cookie, event.result.map_err(|error| error.kind())), (local, Ok(4)));
        assert_eq!(queue.len(), 1, "the other job still waits there");
        let mut out = VecDeque::new();
        pool.received(event, &mut out);
        // Run the queued one, so the drop below returns.
        let spawn = |builder: thread::Builder, worker: Worker| {
            builder.spawn_scoped(scope, move || worker.run()).map(drop)
        };
        start_workers(1, &queue, spawn).expect("worker");
        drop(pool);
        drop(process);
    });
}

#[cfg(unix)]
#[path = "../unix/pool.rs"]
mod unix;
