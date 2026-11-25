//! `RawFcntl`: commands from the table run `Inline`, during `submit`, on
//! every primary; refused commands come back intact; a command that can
//! wait runs only on the pool, behind Q11.

use super::*;

use crate::op::{FcntlAccess, FcntlCall};
use core::ptr::NonNull;

/// A write lock on the whole file, for `F_GETLK` and the `F_*SETLK*` family.
fn write_lock() -> libc::flock {
    // SAFETY: `flock` is plain integers, for which zero is valid.
    let mut lock: libc::flock = unsafe { core::mem::zeroed() };
    lock.l_type = libc::c_short::try_from(libc::F_WRLCK).expect("fits");
    lock.l_whence = libc::c_short::try_from(libc::SEEK_SET).expect("fits");
    lock
}

/// `cmd` on `lock`, which the kernel reads and writes.
fn on_lock(cmd: libc::c_int, lock: &mut libc::flock, len: usize) -> FcntlCall {
    // SAFETY: every caller keeps `lock` alive, and reads it only after
    // the operation's terminal completion.
    unsafe { FcntlCall::pointer(cmd, NonNull::from(lock).cast(), len, FcntlAccess::ReadWrite) }
}

fn rejected_with<'e>(
    engine: &mut Engine<'e, Heap>,
    call: FcntlCall,
    target: TargetDescriptor<'e, '_>,
) -> ErrorKind {
    let cmd = call.cmd();
    let rejected = engine.submit(SyscallOp::RawFcntl { target, call }).expect_err("refused");
    core::assert_matches!(
        rejected.op,
        SyscallOp::RawFcntl { ref call, .. } if call.cmd() == cmd,
        "returned intact"
    );
    rejected.error.kind()
}

/// `F_GETFL` and `F_GETLK` (memory the kernel reads and writes), on a
/// registered and a borrowed target.
fn run_non_blocking<'e>(
    engine: &mut Engine<'e, Heap>,
    target: TargetDescriptor<'e, '_>,
    flags: Option<u32>,
) {
    let ticket = engine
        .submit(SyscallOp::RawFcntl { target, call: FcntlCall::void(libc::F_GETFL) })
        .expect("submit");
    let done = only(engine);
    assert_eq!(done.cookie, ticket.cookie());
    core::assert_matches!(done.done, Done::RawFcntl);
    if let Some(flags) = flags {
        assert_eq!(done.outcome, TerminalOutcome::Completed(flags));
    }
    // No lock is held, so the kernel reports the whole file unlocked.
    let mut lock = write_lock();
    let call = on_lock(libc::F_GETLK, &mut lock, size_of::<libc::flock>());
    let _ticket = engine.submit(SyscallOp::RawFcntl { target, call }).expect("submit");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    assert_eq!(libc::c_int::from(lock.l_type), libc::c_int::from(libc::F_UNLCK));
}

/// With `Inline` active, on any target, finished inside `submit`.
#[test]
fn commands_that_cannot_wait_run_inline() {
    each(&ALL.map(|backends| backends.union(BackendMask::INLINE)), |engine| {
        assert!(engine.supports(SyscallOpKind::RawFcntl));
        let file = scratch_file();
        let flags = rustix::fs::fcntl_getfl(&file).expect("getfl").bits();
        let id = engine.register(file).expect("register");
        let borrowed = scratch_file();
        for target in [id.into(), TargetDescriptor::Borrowed(borrowed.as_fd())] {
            let flags = matches!(target, TargetDescriptor::Registered(_)).then_some(flags);
            let ticket = engine
                .submit(SyscallOp::RawFcntl { target, call: FcntlCall::void(libc::F_GETFL) })
                .expect("submit");
            let done = engine.reap().expect("finished during submit");
            assert_eq!(done.cookie, ticket.cookie());
            run_non_blocking(engine, target, flags);
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

/// Without `Inline`, the pool runs them on a registered target, whose
/// own descriptor it holds; a borrowed one it would duplicate, and the
/// duplicate's close would release the process's record locks.
#[test]
fn the_pool_runs_them_on_registered_targets_only() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let flags = rustix::fs::fcntl_getfl(&file).expect("getfl").bits();
        let id = engine.register(file).expect("register");
        run_non_blocking(engine, id.into(), Some(flags));
        let borrowed = scratch_file();
        let call = FcntlCall::void(libc::F_GETFL);
        let target = TargetDescriptor::Borrowed(borrowed.as_fd());
        assert_eq!(rejected_with(engine, call, target), ErrorKind::Unsupported);
    });
}

#[test]
fn refused_commands_come_back_intact() {
    each(&ALL, |engine| {
        let target = engine.register(scratch_file()).expect("register").into();
        let mut lock = write_lock();
        let full = size_of::<libc::flock>();
        let refusals = [
            // Clears `O_NONBLOCK`, which the engine relies on.
            (FcntlCall::int(libc::F_SETFL, 0), ErrorKind::InvalidInput),
            // Close-on-exec is the engine's.
            (FcntlCall::int(libc::F_SETFD, 0), ErrorKind::InvalidInput),
            // Has the kernel signal the process.
            (FcntlCall::int(libc::F_SETOWN, 1), ErrorKind::InvalidInput),
            // An integer where the command takes memory.
            (FcntlCall::int(libc::F_GETLK, 0), ErrorKind::InvalidInput),
            // Memory shorter than the command's structure.
            (on_lock(libc::F_GETLK, &mut lock, full - 1), ErrorKind::InvalidInput),
            // Not in the table (T3).
            (FcntlCall::void(0x7fff_0000), ErrorKind::Unsupported),
        ];
        for (call, kind) in refusals {
            assert_eq!(rejected_with(engine, call, target), kind);
        }
        assert!(engine.reap().is_none(), "nothing in flight");
        // Negative control: the table's own `F_SETFL` keeps `O_NONBLOCK`.
        let nonblock = rustix::fs::OFlags::NONBLOCK.bits().cast_signed();
        let _ticket = engine
            .submit(SyscallOp::RawFcntl { target, call: FcntlCall::int(libc::F_SETFL, nonblock) })
            .expect("allowed");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

/// `F_OFD_SETLKW` waits for a lock another open file description holds:
/// refused by default (P8), run by the pool with Q11, on a registered
/// target only.
#[cfg(target_os = "linux")]
#[test]
fn commands_that_can_wait_need_the_opt_in() {
    use std::os::fd::AsRawFd;
    let full = size_of::<libc::flock>();
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        let mut lock = write_lock();
        let call = on_lock(libc::F_OFD_SETLKW, &mut lock, full);
        assert_eq!(rejected_with(engine, call, id.into()), ErrorKind::Unsupported);
    });
    for backends in ALL {
        let config = config(backends).with_quirks(Quirks::RAW_CONTROL_MAY_BLOCK);
        Engine::scope(&PCB, &config, |engine| {
            let file = scratch_file();
            // A second open file description of the same file.
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            let other = std::fs::File::options().read(true).write(true).open(path).expect("reopen");
            let mut held = write_lock();
            // SAFETY: `other` is open, and `held` lives across the call.
            let taken = unsafe { libc::fcntl(other.as_raw_fd(), libc::F_OFD_SETLK, &raw mut held) };
            assert_eq!(taken, 0, "lock taken");

            // A borrowed target would be duplicated, and closing the
            // duplicate releases record locks: the pool declines it.
            let mut lock = write_lock();
            let call = on_lock(libc::F_OFD_SETLKW, &mut lock, full);
            let borrowed = TargetDescriptor::Borrowed(file.as_fd());
            assert_eq!(rejected_with(engine, call, borrowed), ErrorKind::Unsupported);

            let id = engine.register(file).expect("register");
            let mut lock = write_lock();
            let call = on_lock(libc::F_OFD_SETLKW, &mut lock, full);
            let ticket =
                engine.submit(SyscallOp::RawFcntl { target: id.into(), call }).expect("submit");
            thread::sleep(Duration::from_millis(50));
            assert!(engine.reap().is_none(), "{backends:?}: waits for the lock");
            drop(other);
            let done = only(engine);
            assert_eq!(
                (done.cookie, done.outcome),
                (ticket.cookie(), TerminalOutcome::Completed(0))
            );
        })
        .expect("engine");
    }
}

/// On kqueue targets, the pool advertises safe queries independently of
/// Q11. A potentially blocking command still needs the opt-in.
#[cfg(kqueue)]
#[test]
fn kqueue_pool_admits_blocking_commands_only_with_the_opt_in() {
    for backends in ALL {
        for quirks in [Quirks::empty(), Quirks::RAW_CONTROL_MAY_BLOCK] {
            let config = config(backends).with_quirks(quirks);
            Engine::scope(&PCB, &config, |engine| {
                assert!(engine.supports(SyscallOpKind::RawFcntl));
                let target = engine.register(scratch_file()).expect("register").into();
                let mut lock = write_lock();
                let call = on_lock(libc::F_SETLKW, &mut lock, size_of::<libc::flock>());
                if quirks.is_empty() {
                    assert_eq!(rejected_with(engine, call, target), ErrorKind::Unsupported);
                    assert!(engine.reap().is_none());
                    return;
                }

                // The file is uncontended, so this command can finish immediately.
                let ticket = engine.submit(SyscallOp::RawFcntl { target, call }).expect("submit");
                let done = only(engine);
                assert_eq!(done.cookie, ticket.cookie());
                assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                core::assert_matches!(done.done, Done::RawFcntl);
            })
            .expect("engine");
        }
    }
}
