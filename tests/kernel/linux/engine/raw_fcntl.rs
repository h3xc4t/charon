use super::*;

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
