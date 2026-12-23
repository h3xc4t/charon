use super::*;

/// A process queue full of other jobs rejects with `Busy`; a queued
/// job withdrawn is reported cancelled; dropping the engine's side
/// waits for the result it has not received.
#[cfg(unix)]
#[test]
fn a_full_process_queue_is_busy() {
    use arbitrary_int::u24;
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
    let one = NonZeroUsize::MIN;
    let mut process = ProcessPool::new();
    process.share(one, one);
    // No worker runs yet: the test holds the queue's receiver.
    let (jobs, queue) = crossbeam_channel::bounded::<Task>(1);
    *process.running.get_mut().expect("unpoisoned") = Some(Running { jobs, threads: Vec::new() });
    thread::scope(|scope| {
        let mut pool =
            Pool::start(scope, &process, (0, 0), 2, remote, Quirks::empty()).expect("pool");
        assert!(pool.local.is_none());
        let socket = || Work::Socket { domain: SocketDomain::Ipv4, kind: SocketType::Datagram };
        let cookie = |slot| CompletionCookie::for_slot(SyscallOpKind::Socket, u24::new(slot), 0);
        let (first, second) = (cookie(0), cookie(1));
        assert!(matches!(pool.enqueue(first, socket()), Start::Accepted));
        let busy = pool.enqueue(second, socket());
        assert!(matches!(busy, Start::Rejected(ref error) if error.kind() == ErrorKind::Busy));
        pool.cancel(first);
        start_workers(1, &queue, |builder, worker| {
            builder.spawn_scoped(scope, move || worker.run()).map(drop)
        })
        .expect("worker");
        let event = pool.results().recv().expect("reported");
        assert_eq!(event.cookie, first);
        assert_eq!(event.result.map_err(|error| error.kind()), Err(ErrorKind::Canceled));
        let mut out = VecDeque::new();
        pool.received(event, &mut out);
        assert_eq!(pool.outstanding, 0);
        // Nothing outstanding: dropping returns at once.
        drop(pool);
        drop(process);
    });
}

/// Dropping the engine's side waits for a job a worker has not yet
/// reported: without that barrier the queue would still hold it.
#[cfg(unix)]
#[test]
fn dropping_waits_for_outstanding_jobs() {
    use arbitrary_int::u24;
    let (wake, _woken) = crossbeam_channel::bounded::<()>(1);
    let remote = Arc::new(RemoteShared::new(sys::Notifier::None, wake));
    let mut process = ProcessPool::new();
    process.share(NonZeroUsize::MIN, NonZeroUsize::MIN);
    let (jobs, queue) = crossbeam_channel::bounded::<Task>(1);
    *process.running.get_mut().expect("unpoisoned") = Some(Running { jobs, threads: Vec::new() });
    let spawn = |builder: thread::Builder, worker: Worker| {
        #[expect(
            clippy::disallowed_methods,
            reason = "tests ProcessPool's unscoped start_workers path"
        )]
        builder.spawn(move || worker.run()).map(drop)
    };
    thread::scope(|scope| {
        let mut pool =
            Pool::start(scope, &process, (0, 0), 1, remote, Quirks::empty()).expect("pool");
        let cookie = CompletionCookie::for_slot(SyscallOpKind::Socket, u24::new(0), 0);
        let work = Work::Socket { domain: SocketDomain::Ipv4, kind: SocketType::Datagram };
        assert!(matches!(pool.enqueue(cookie, work), Start::Accepted));
        pool.cancel(cookie);
        scope.spawn(|| {
            thread::sleep(Duration::from_millis(50));
            start_workers(1, &queue, spawn).expect("worker");
        });
        drop(pool);
        assert!(queue.is_empty(), "the job ran before the drop returned");
    });
    drop(process);
}
