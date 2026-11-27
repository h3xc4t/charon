use super::*;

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
