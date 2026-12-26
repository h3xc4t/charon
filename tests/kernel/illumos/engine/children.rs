//! `WaitChild` on event ports, through `/proc`.

use super::*;
use crate::process::{ChildHandle, ExitStatus, WaitMode};
use std::process::Command;

fn shell(script: &str) -> ChildHandle {
    let child = Command::new("/bin/sh").args(["-c", script]).spawn().expect("child");
    ChildHandle::from_child(child).expect("handle")
}

#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
fn wait(
    engine: &mut Engine<'_, Heap>,
    child: ChildHandle,
    mode: WaitMode,
) -> (ChildHandle, Option<ExitStatus>) {
    let _ticket = engine.submit(SyscallOp::WaitChild { child, mode }).expect("submitted");
    let Done::WaitChild { child, status } = only(engine).done else { panic!("a wait") };
    (child, status)
}

#[test]
fn a_child_is_observed_and_reaped_once() {
    each(&[EVENT_PORTS], |engine| {
        let (child, status) = wait(engine, shell("sleep 0.1; exit 7"), WaitMode::Observe);
        assert_eq!(status, Some(ExitStatus::Exited(7)));
        assert!(!child.is_reaped());
        // It is a zombie by now.
        let (child, status) = wait(engine, child, WaitMode::Reap);
        assert_eq!(status, Some(ExitStatus::Exited(7)));
        assert!(child.is_reaped());
        let again = SyscallOp::WaitChild { child, mode: WaitMode::Reap };
        let refused = engine.submit(again).expect_err("reaped");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);

        let (_, status) = wait(engine, shell("kill -9 $$"), WaitMode::Reap);
        assert_eq!(status, Some(ExitStatus::Signaled(libc::SIGKILL)));
    });
}

/// The kernel reports a hangup when a process executes a set-user-ID
/// program, and a stop is an event for readers of its files.
#[test]
fn only_the_end_of_a_child_ends_the_wait() {
    each(&[EVENT_PORTS], |engine| {
        let start = Instant::now();
        let script = "exec /usr/sbin/ping -s 127.0.0.1 56 2 >/dev/null";
        let (_, status) = wait(engine, shell(script), WaitMode::Reap);
        assert_eq!(status, Some(ExitStatus::Exited(0)));
        assert!(start.elapsed() >= Duration::from_millis(900), "two packets, a second apart");

        let (_, status) = wait(
            engine,
            shell("(sleep 0.2; kill -CONT $$) & kill -STOP $$; exit 4"),
            WaitMode::Reap,
        );
        assert_eq!(status, Some(ExitStatus::Exited(4)));
    });
}

#[test]
fn a_canceled_wait_returns_the_child() {
    each(&[EVENT_PORTS], |engine| {
        let op = SyscallOp::WaitChild { child: shell("exec sleep 60"), mode: WaitMode::Reap };
        let ticket = engine.submit(op).expect("submitted");
        let _requested = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::WaitChild { child, status: None } = done.done else { panic!("no status") };
        child.kill().expect("killed");
        let (_, status) = wait(engine, child, WaitMode::Reap);
        assert_eq!(status, Some(ExitStatus::Signaled(libc::SIGKILL)));
    });
}

/// A child reaped elsewhere has no file left.
#[test]
fn a_child_of_nobody_is_refused() {
    each(&[EVENT_PORTS], |engine| {
        let child = shell("exit 0");
        let pid = child.id().cast_signed();
        // SAFETY: a null status is allowed.
        let reaped = unsafe { libc::waitpid(pid, core::ptr::null_mut(), 0) };
        assert_eq!(reaped, pid);
        let op = SyscallOp::WaitChild { child, mode: WaitMode::Reap };
        let refused = engine.submit(op).expect_err("no such child");
        assert_eq!(refused.error.os_code(), libc::ECHILD);
    });
}
