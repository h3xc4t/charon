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
        let mut pool = Pool::start(
            &scope,
            &process,
            Threads { workers: 1, ..Threads::default() },
            1,
            remote,
            Quirks::empty(),
        )
        .expect("pool");
        scope.spawn(|| {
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

/// A process pool with room for one job, whose only worker is the test: it
/// holds the queue's receiving end.
fn held(process: &mut ProcessPool) -> (Queue, Receiver<Task>) {
    process.share(NonZeroUsize::MIN, NonZeroUsize::MIN);
    let (queue, tasks) = Queue::new(1);
    queue.crew.join();
    *process.running.get_mut().expect("unpoisoned") =
        Some(Running { queue: queue.clone(), threads: Vec::new() });
    (queue, tasks)
}

/// With the process's workers busy, the job goes to the engine's own beside
/// them, fixed or elastic, while the process's queue still holds the other.
#[test]
fn a_busy_process_pool_leaves_jobs_to_local_workers() {
    use crate::buf::IoBuf;
    use arbitrary_int::u24;
    let idle = Duration::from_secs(10);
    let fixed = Threads { local: 1, ..Threads::default() };
    let elastic = Threads { elastic: 1, idle, ..Threads::default() };
    for threads in [fixed, elastic] {
        let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
        let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
        let mut process = ProcessPool::new();
        let (queue, tasks) = held(&mut process);
        let mut from = IoBuf::try_heap(4).expect("heap");
        from.fill_from(b"styx");
        let to = IoBuf::try_heap(4).expect("heap");
        let copy = || Work::MemCopy(cpu::MemCopy::new(&from, &to, 4).expect("valid"));
        thread::scope(|scope| {
            let mut pool =
                Pool::start(&scope, &process, threads, 2, remote, Quirks::empty()).expect("pool");
            let cookie =
                |slot| CompletionCookie::for_slot(SyscallOpKind::Transfer, u24::new(slot), 0);
            let (shared, local) = (cookie(0), cookie(1));
            assert!(matches!(pool.enqueue(shared, copy()), Start::Accepted));
            assert_eq!(tasks.len(), 1, "the process's worker was idle");
            assert!(matches!(pool.enqueue(local, copy()), Start::Accepted));
            let event = pool.results().recv().expect("reported");
            assert_eq!((event.cookie, event.result.map_err(|error| error.kind())), (local, Ok(4)));
            assert_eq!(tasks.len(), 1, "the other job still waits there");
            assert_eq!(pool.crew(), (1, 0));
            let mut out = VecDeque::new();
            pool.received(event, &mut out);
            // Run the queued one, so the drop below returns.
            start_workers(1, &queue, &tasks, |builder, worker| (&scope).spawn(builder, worker))
                .expect("worker");
            drop(pool);
            drop(queue);
            drop(process);
        });
    }
}

#[cfg(unix)]
#[path = "../unix/pool.rs"]
mod unix;
