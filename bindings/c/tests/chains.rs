//! Operations that a host starts one after another.

use core::time::Duration;
use std::path::PathBuf;

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::{SyscallOpKind, TerminalOutcome};
use charon_c::host::{FileId, FileOperation, Finished, Host, HostError, Operation, Step};

const LIMIT: Option<Duration> = Some(Duration::from_secs(20));

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let name = format!("charon-chains-{name}-{}", std::process::id());
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

fn open(host: &Host, scratch: &Scratch) -> FileId {
    let mut options = std::fs::File::options();
    let file = options.read(true).write(true).create(true).truncate(true).open(&scratch.0).unwrap();
    host.attach(file).unwrap()
}

fn write(file: FileId, offset: u64, data: &[u8]) -> Operation {
    let data = charon_c::host::copy(data).unwrap();
    Operation::Write { file, offset: Some(offset), data }
}

fn numbered(operations: impl IntoIterator<Item = Operation>) -> Vec<Step> {
    operations.into_iter().zip(1..).collect()
}

/// The next completions, by their tags.
fn ended(host: &Host, count: usize) -> Vec<Finished> {
    let mut all: Vec<_> = (0..count).map(|_| host.wait(LIMIT).unwrap()).collect();
    all.sort_by_key(|finished| finished.tag);
    all
}

fn canceled(finished: &Finished) -> bool {
    matches!(finished.outcome, TerminalOutcome::Canceled { .. })
}

fn refused(host: &Host, steps: Vec<Step>) -> ErrorKind {
    match host.submit_chain(steps) {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_chain_runs_in_order() {
    let (host, scratch) = (Host::start(&Config::default()).unwrap(), Scratch::new("order"));
    let file = open(&host, &scratch);
    let steps = numbered([
        write(file, 0, b"first"),
        write(file, 0, b"later"),
        Operation::File(FileOperation::Sync { file, data_only: true }),
        Operation::File(FileOperation::Truncate { file, len: 4 }),
    ]);
    let ids = host.submit_chain(steps).unwrap();
    let all = ended(&host, 4);
    assert!(all.iter().map(|finished| finished.id).eq(ids), "{all:?}");
    assert!(all.iter().all(|one| matches!(one.outcome, TerminalOutcome::Completed(_))), "{all:?}");
    assert_eq!(std::fs::read(&scratch.0).unwrap(), b"late");
}

#[test]
fn a_failure_ends_the_later_operations_without_effect() {
    let (host, scratch) = (Host::start(&Config::default()).unwrap(), Scratch::new("failure"));
    let file = open(&host, &scratch);
    let closed = open(&host, &scratch);
    host.detach(closed).unwrap();
    // An unknown file refuses all, and nothing is written.
    let steps = numbered([write(file, 0, b"no"), write(closed, 0, b"no")]);
    assert_eq!(refused(&host, steps), ErrorKind::BadDescriptor);
    let read = std::fs::File::open(&scratch.0).unwrap();
    let read = host.attach(read).unwrap();
    let steps = numbered([write(file, 0, b"a"), write(read, 0, b"b"), write(file, 1, b"c")]);
    host.submit_chain(steps).unwrap();
    let all = ended(&host, 3);
    assert!(matches!(all[0].outcome, TerminalOutcome::Completed(_)), "{all:?}");
    assert!(matches!(all[1].outcome, TerminalOutcome::Failed { .. }), "{all:?}");
    assert!(canceled(&all[2]), "{all:?}");
    assert_eq!(std::fs::read(&scratch.0).unwrap(), b"a");
}

#[test]
fn a_chain_is_refused_as_a_whole() {
    let config = Config::default().with_capacity(4);
    let (host, scratch) = (Host::start(&config).unwrap(), Scratch::new("refusal"));
    let file = open(&host, &scratch);
    let second = Duration::from_secs(1);
    assert_eq!(refused(&host, Vec::new()), ErrorKind::InvalidInput);
    let many = (0..5).map(|_| write(file, 0, b"no"));
    assert_eq!(refused(&host, numbered(many)), ErrorKind::Busy);
    // More often than the host has places for files, so none may leak.
    for _ in 0..8 {
        let steps = numbered([write(file, 0, b"no"), Operation::Pipe]);
        assert_eq!(refused(&host, steps), ErrorKind::Unsupported);
        let steps = numbered([write(file, 0, b"no"), Operation::File(FileOperation::Close(file))]);
        assert_eq!(refused(&host, steps), ErrorKind::Unsupported);
    }
    let steps = numbered([Operation::Deadline(second), write(file, 0, b"no")]);
    assert_eq!(refused(&host, steps), ErrorKind::InvalidInput);
    let steps = numbered([Operation::Deadline(second)]);
    assert_eq!(refused(&host, steps), ErrorKind::InvalidInput);
    assert!(host.submit(Operation::Deadline(second), 0).is_err());
    assert_eq!(std::fs::read(&scratch.0).unwrap(), b"");
    host.submit_chain(numbered((0..4).map(|_| write(file, 0, b"yes")))).unwrap();
    ended(&host, 4);
    host.detach(file).unwrap();
}

#[test]
fn cancellation_and_shutdown_end_what_waits() {
    let (host, scratch) = (Host::start(&Config::default()).unwrap(), Scratch::new("cancel"));
    let file = open(&host, &scratch);
    let long = || Operation::Sleep(Duration::from_secs(600));
    let ids = host.submit_chain(numbered([long(), write(file, 0, b"no")])).unwrap();
    // The waiting operation holds the file.
    assert!(host.detach(file).is_err());
    // With io_uring the waiting one ends only after the one before it.
    host.cancel(ids[1]).unwrap();
    host.cancel(ids[0]).unwrap();
    assert!(ended(&host, 2).iter().all(canceled));
    host.submit_chain(numbered([long(), write(file, 0, b"no")])).unwrap();
    host.shutdown();
    assert!(ended(&host, 2).iter().all(canceled));
    assert_eq!(std::fs::read(&scratch.0).unwrap(), b"");
}

#[test]
fn a_deadline_bounds_one_operation() {
    let host = Host::start(&Config::default()).unwrap();
    let pair = |first: Duration, limit: Duration| {
        numbered([Operation::Sleep(first), Operation::Deadline(limit)])
    };
    let (short, long) = (Duration::from_millis(20), Duration::from_secs(600));
    if !host.supports(SyscallOpKind::LinkTimeout) {
        assert_eq!(refused(&host, pair(short, long)), ErrorKind::Unsupported);
        return;
    }
    host.submit_chain(pair(long, short)).unwrap();
    let all = ended(&host, 2);
    assert!(canceled(&all[0]), "{all:?}");
    assert!(matches!(all[1].outcome, TerminalOutcome::Completed(_)), "{all:?}");
    host.submit_chain(pair(short, long)).unwrap();
    let all = ended(&host, 2);
    assert!(matches!(all[0].outcome, TerminalOutcome::Completed(_)), "{all:?}");
    assert!(canceled(&all[1]), "{all:?}");
}

#[test]
fn a_thread_collects_what_it_submits() {
    let (host, other) =
        (Host::start(&Config::default()).unwrap(), Host::start(&Config::default()).unwrap());
    let brief = || Operation::Sleep(Duration::from_millis(1));
    host.collect().unwrap();
    assert!(host.collect().is_err());
    assert_eq!(host.submit(brief(), 1).unwrap().0, 0);
    // Another host, and another thread, start theirs.
    assert_ne!(other.submit(brief(), 2).unwrap().0, 0);
    std::thread::scope(|scope| {
        scope.spawn(|| assert_ne!(host.submit(brief(), 3).unwrap().0, 0)).join().unwrap();
    });
    let steps = host.collection();
    assert_eq!(steps.iter().map(|&(_, tag)| tag).collect::<Vec<_>>(), [1]);
    assert_eq!(ended(&other, 1)[0].tag, 2);
    assert_eq!(ended(&host, 1)[0].tag, 3);
    host.submit_chain(steps).unwrap();
    assert_eq!(ended(&host, 1)[0].tag, 1);
    assert!(host.collection().is_empty());
}
