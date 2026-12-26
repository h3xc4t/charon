//! One host used by several threads at once.

extern crate alloc;

use alloc::collections::BTreeSet;
use core::time::Duration;
use std::sync::mpsc::{TryRecvError, sync_channel};

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::offload::OffloadPlaces;
use charon::op::{CancelEffect, TerminalOutcome};
use charon::quirks::Quirks;
use charon_c::host::{Host, HostError, Operation, OperationId};

const SUBMITTERS: usize = 4;
const EACH: usize = 500;

/// Start short timers and cancel every other one, which may have ended already.
fn submit(host: &Host) -> Vec<OperationId> {
    let mut accepted = Vec::new();
    while accepted.len() < EACH {
        match host.submit(Operation::Sleep(Duration::from_micros(50)), 0) {
            Ok(id) => accepted.push(id),
            Err(HostError::Engine(error)) if error.kind() == ErrorKind::Busy => {
                std::thread::yield_now();
                continue;
            }
            Err(error) => panic!("{error:?}"),
        }
        if let (true, Some(&id)) = (accepted.len() % 2 == 0, accepted.last()) {
            let canceled = host.cancel(id);
            assert!(
                matches!(canceled, Ok(()))
                    || matches!(canceled, Err(HostError::Engine(e)) if e.kind() == ErrorKind::NotFound),
                "{canceled:?}"
            );
        }
    }
    accepted
}

/// Take completions until the host is closed.
fn drain(host: &Host) -> Vec<OperationId> {
    let mut taken = Vec::new();
    loop {
        match host.wait(None) {
            Ok(finished) => {
                assert!(!matches!(finished.outcome, TerminalOutcome::Failed { .. }));
                taken.push(finished.id);
            }
            Err(HostError::Closed) => return taken,
            Err(error) => panic!("{error:?}"),
        }
    }
}

#[test]
fn each_accepted_operation_completes_once_whatever_thread_waits() {
    let host = Host::start(&Config::default().with_capacity(16)).expect("an engine");
    let (accepted, taken) = std::thread::scope(|scope| {
        let waiters: Vec<_> = (0..2).map(|_| scope.spawn(|| drain(&host))).collect();
        let submitters: Vec<_> = (0..SUBMITTERS).map(|_| scope.spawn(|| submit(&host))).collect();
        let join =
            |handle: std::thread::ScopedJoinHandle<'_, Vec<_>>| handle.join().expect("no panic");
        let accepted: Vec<_> = submitters.into_iter().flat_map(join).collect();
        host.shutdown();
        let taken: Vec<_> = waiters.into_iter().flat_map(join).collect();
        (accepted, taken)
    });
    assert_eq!(accepted.len(), SUBMITTERS * EACH);
    assert_eq!(taken.len(), accepted.len());
    let (accepted, taken): (BTreeSet<_>, BTreeSet<_>) =
        (accepted.into_iter().map(|id| id.0).collect(), taken.into_iter().map(|id| id.0).collect());
    assert_eq!(accepted, taken);
    assert_eq!(host.wait(None).err(), Some(HostError::Closed));
}

/// Canceled before it starts, a closure never runs. One that runs goes on to its end.
#[test]
#[expect(clippy::disallowed_methods, reason = "a test may run out of memory")]
fn cancel_stops_a_queued_closure_and_not_a_running_one() {
    let config = Config::default().with_workers(1).with_quirks(Quirks::OFFLOAD_MAY_BLOCK);
    let host = Host::start(&config).expect("an engine");
    let (started, start) = sync_channel(1);
    let (release, released) = sync_channel::<()>(1);
    let running = Operation::Offload(
        OffloadPlaces::LOCAL,
        Box::new(move || {
            started.send(()).expect("the test waits");
            released.recv().expect("the test releases it");
            7
        }),
    );
    let running = host.submit(running, 1).expect("accepted");
    start.recv().expect("it runs");
    let (ran, runs) = sync_channel(1);
    let queued = Operation::Offload(
        OffloadPlaces::LOCAL,
        Box::new(move || {
            ran.send(()).ok();
            0
        }),
    );
    let queued = host.submit(queued, 2).expect("accepted");
    host.cancel(queued).expect("not ended");
    host.cancel(running).expect("not ended");
    release.send(()).expect("it still runs");
    for _ in 0..2 {
        let finished = host.wait(Some(Duration::from_secs(20))).expect("a completion");
        if finished.tag == 2 {
            assert_eq!(finished.id, queued);
            assert_eq!(finished.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            assert_eq!(finished.output.value(), None);
        } else {
            assert_eq!(finished.id, running);
            assert_eq!(finished.output.value(), Some(7), "its result is not lost");
            assert_eq!(finished.outcome, TerminalOutcome::Completed(0));
        }
    }
    assert_eq!(runs.try_recv(), Err(TryRecvError::Disconnected), "dropped without a call");
}

/// Start timers without a pause until the host closes.
fn insist(host: &Host) {
    let sleep = || host.submit(Operation::Sleep(Duration::ZERO), 0);
    while sleep() != Err(HostError::Closed) {}
}

/// Callers that retry at once on a full engine must not keep it from its completions.
#[test]
fn retries_on_a_full_host_do_not_starve_it() {
    let host = Host::start(&Config::default().with_capacity(1)).expect("an engine");
    let done = std::thread::scope(|scope| {
        let _insisting: [_; 8] = core::array::from_fn(|_| scope.spawn(|| insist(&host)));
        let done = (0..200).filter(|_| host.wait(Some(Duration::from_secs(10))).is_ok()).count();
        host.shutdown();
        while host.wait(None).is_ok() {}
        done
    });
    assert_eq!(done, 200);
}

#[test]
fn a_refused_open_leaves_the_file_alone() {
    let directory = std::env::temp_dir().join(format!("charon-host-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("a new directory");
    let (kept, new) = (directory.join("kept"), directory.join("new"));
    std::fs::write(&kept, "kept").expect("a file");
    let mut reading = std::fs::OpenOptions::new();
    reading.read(true);
    let mut emptying = std::fs::OpenOptions::new();
    emptying.write(true).create(true).truncate(true);

    let host = Host::start(&Config::default().with_capacity(1)).expect("an engine");
    // A failure gives the place back.
    for _ in 0..3 {
        let missing = host.open(&new, &mut reading).expect_err("no such file");
        assert!(matches!(missing, HostError::Engine(error) if error.kind() == ErrorKind::NotFound));
    }
    let file = host.open(&kept, &mut reading).expect("a place");
    for path in [&kept, &new] {
        let full = host.open(path, &mut emptying).expect_err("a full host");
        assert!(matches!(full, HostError::Engine(error) if error.kind() == ErrorKind::Busy));
    }
    host.detach(file).expect("an idle file");
    host.shutdown();
    for path in [&kept, &new] {
        let _: HostError = host.open(path, &mut emptying).expect_err("a stopped host");
    }
    assert_eq!(std::fs::read_to_string(&kept).expect("the file"), "kept");
    assert!(!new.exists());
    std::fs::remove_dir_all(&directory).expect("a directory of this test");
}

/// A closure without a completion takes a place of the engine only while it runs, and one that a
/// shutdown withdraws is dropped.
#[test]
fn a_closure_without_a_completion_ends_with_its_drop() {
    let config = Config::default().with_workers(1).with_quirks(Quirks::OFFLOAD_MAY_BLOCK);
    let host = Host::start(&config).expect("an engine");
    let (started, start) = sync_channel(1);
    let (release, released) = sync_channel::<()>(1);
    let (done, ended) = sync_channel::<()>(1);
    let end = done.clone();
    host.run(OffloadPlaces::LOCAL, move || {
        started.send(()).expect("the test waits");
        released.recv().expect("the test releases it");
        drop(end);
        0
    })
    .expect("accepted");
    start.recv().expect("it runs");
    host.run(OffloadPlaces::LOCAL, move || {
        done.send(()).expect("the test waits");
        0
    })
    .expect("accepted");
    host.shutdown();
    let refused = host.run(OffloadPlaces::LOCAL, || 0);
    assert!(
        matches!(&refused, Err(HostError::Engine(error)) if error.kind() == ErrorKind::Canceled),
        "{refused:?}"
    );
    release.send(()).expect("it still runs");
    assert!(ended.recv().is_err(), "the second one ran");
    assert!(matches!(host.wait(None), Err(HostError::Closed)), "there is a completion");
}

/// Rayon's threads take a closure only from a caller that names them.
#[test]
#[cfg(feature = "rayon")]
fn rayon_runs_a_closure() {
    let host = Host::start(&Config::default()).expect("an engine");
    let refused = host.run(OffloadPlaces::LOCAL, || 0);
    assert!(matches!(refused, Err(HostError::Engine(_))), "{refused:?}");
    let (done, ended) = sync_channel(1);
    host.run(OffloadPlaces::RAYON, move || {
        done.send(std::thread::current().name().map(str::to_owned)).ok();
        0
    })
    .expect("rayon has more than one thread");
    let name = ended.recv().expect("it ran");
    assert_ne!(name.as_deref(), std::thread::current().name());
}
