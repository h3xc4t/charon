//! `LockFile` and `UnlockFile` on Unix: locks that cannot wait, run inline.

use super::*;
use crate::op::{LockMode, LockRange, LockWait};
use core::num::NonZeroU64;
use std::os::fd::AsFd;

/// Two independent opens of one scratch file: separate open file
/// descriptions, so their locks conflict.
/// Every primary, with `Inline` active as it is by default: it runs these
/// operations.
fn with_inline() -> Vec<BackendMask> {
    ALL.iter().map(|backends| backends.union(BackendMask::INLINE)).collect()
}

fn two_opens() -> (std::fs::File, std::fs::File) {
    let scratch = Scratch::new("lock");
    let path = scratch.path.join("data");
    std::fs::write(&path, [0; 32]).expect("create");
    let open = || std::fs::File::options().read(true).write(true).open(&path).expect("open");
    (open(), open())
}

fn lock(
    engine: &mut Engine<'_, Heap>,
    file: &std::fs::File,
    mode: LockMode,
    range: LockRange,
) -> TerminalOutcome {
    let op = SyscallOp::LockFile { target: file.as_fd().into(), mode, range, wait: LockWait::Fail };
    let _ticket = engine.submit(op).expect("submit lock");
    let done = only(engine);
    assert!(matches!(done.done, Done::LockFile), "{:?}", done.done);
    done.outcome
}

fn unlock(engine: &mut Engine<'_, Heap>, file: &std::fs::File, range: LockRange) {
    let _ticket = engine
        .submit(SyscallOp::UnlockFile { target: file.as_fd().into(), range })
        .expect("unlock");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
}

#[test]
fn whole_file_locks_conflict_until_released() {
    each(&with_inline(), |engine| {
        let (first, second) = two_opens();
        let whole = LockRange::WholeFile;
        assert_eq!(lock(engine, &first, LockMode::Exclusive, whole), TerminalOutcome::Completed(0));
        assert_failed(lock(engine, &second, LockMode::Shared, whole), ErrorKind::WouldBlock);
        unlock(engine, &first, whole);
        assert_eq!(lock(engine, &second, LockMode::Shared, whole), TerminalOutcome::Completed(0));
        // Shared holders coexist.
        assert_eq!(lock(engine, &first, LockMode::Shared, whole), TerminalOutcome::Completed(0));
    });
}

/// Waiting for a lock would block a thread, which needs an opt-in this
/// release does not offer: refused at submission, intact.
#[test]
fn a_waiting_lock_is_refused_intact() {
    each(&with_inline(), |engine| {
        let (file, _) = two_opens();
        let rejected = engine
            .submit(SyscallOp::LockFile {
                target: file.as_fd().into(),
                mode: LockMode::Exclusive,
                range: LockRange::WholeFile,
                wait: LockWait::Wait,
            })
            .expect_err("no thread-free wait");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(matches!(rejected.op, SyscallOp::LockFile { wait: LockWait::Wait, .. }));
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn waiting_pool_locks_a_registered_file_after_the_holder_releases_it() {
    use rustix::fs::{FlockOperation, flock};
    let (first, second) = two_opens();
    flock(&first, FlockOperation::LockExclusive).expect("hold lock");
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let id = engine.register(second).expect("register").id();
        let ticket = engine
            .submit(SyscallOp::LockFile {
                target: id.into(),
                mode: LockMode::Exclusive,
                range: LockRange::WholeFile,
                wait: LockWait::Wait,
            })
            .expect("wait for lock");
        // Release before assertions so teardown cannot deadlock on a test failure.
        flock(&first, FlockOperation::NonBlockingUnlock).expect("release lock");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_eq!(
            flock(&first, FlockOperation::NonBlockingLockExclusive),
            Err(rustix::io::Errno::AGAIN)
        );
        drop(engine.unregister(id).expect("unregister"));
    })
    .expect("engine");
    // Waits: a child that another test forks holds a copy of the closed
    // descriptor, and so the lock, until it calls `exec`.
    flock(&first, FlockOperation::LockExclusive).expect("lock released on close");
}

const fn bytes(offset: u64, len: u64) -> LockRange {
    match NonZeroU64::new(len) {
        Some(len) => LockRange::Bytes { offset, len },
        None => LockRange::WholeFile,
    }
}

/// Linux open file description locks cover byte ranges.
#[cfg(target_os = "linux")]
#[test]
fn byte_ranges_conflict_only_where_they_overlap() {
    each(&with_inline(), |engine| {
        let (first, second) = two_opens();
        let ex = LockMode::Exclusive;
        assert_eq!(lock(engine, &first, ex, bytes(0, 10)), TerminalOutcome::Completed(0));
        assert_eq!(lock(engine, &second, ex, bytes(10, 10)), TerminalOutcome::Completed(0));
        assert_failed(lock(engine, &second, ex, bytes(5, 10)), ErrorKind::WouldBlock);
        unlock(engine, &first, bytes(0, 10));
        assert_eq!(lock(engine, &second, ex, bytes(5, 10)), TerminalOutcome::Completed(0));
        // A range past `off_t` is refused before any call.
        let rejected = engine
            .submit(SyscallOp::LockFile {
                target: first.as_fd().into(),
                mode: ex,
                range: bytes(u64::MAX - 1, 1),
                wait: LockWait::Fail,
            })
            .expect_err("past off_t");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
    });
}

/// `flock(2)` has no ranges outside Linux.
#[cfg(not(target_os = "linux"))]
#[test]
fn byte_ranges_are_refused_intact() {
    each(&with_inline(), |engine| {
        let (file, _) = two_opens();
        let rejected = engine
            .submit(SyscallOp::LockFile {
                target: file.as_fd().into(),
                mode: LockMode::Shared,
                range: bytes(0, 1),
                wait: LockWait::Fail,
            })
            .expect_err("no byte-range lock");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// Named pipes are Windows objects.
#[test]
fn pipe_connect_has_no_unix_route() {
    each(&with_inline(), |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let rejected = engine
            .submit(SyscallOp::PipeConnect { target: reader.as_fd().into() })
            .expect_err("no named pipes");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// A registered file locks through its id as a borrowed one does.
#[test]
fn registered_targets_lock() {
    each(&with_inline(), |engine| {
        let (first, second) = two_opens();
        let id = engine.register(OwnedFd::from(first)).expect("register").id();
        let op = SyscallOp::LockFile {
            target: id.into(),
            mode: LockMode::Exclusive,
            range: LockRange::WholeFile,
            wait: LockWait::Fail,
        };
        let _ticket = engine.submit(op).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_failed(
            lock(engine, &second, LockMode::Shared, LockRange::WholeFile),
            ErrorKind::WouldBlock,
        );
        let _ticket = engine
            .submit(SyscallOp::UnlockFile { target: id.into(), range: LockRange::WholeFile })
            .expect("unlock");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit(SyscallOp::UnlockFile { target: id.into(), range: LockRange::WholeFile })
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
    });
}
