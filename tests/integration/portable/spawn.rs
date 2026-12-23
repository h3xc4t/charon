//! `Spawn` on each primary. The children are this test program, running
//! [`child_role`].
//!
//! It is a program of its own because a forked child briefly holds a copy of
//! every descriptor, which would delay the end of file that other engine
//! tests expect at once.
#![cfg(all(any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]

extern crate alloc;

use alloc::ffi::CString;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::thread;
#[cfg(unix)]
use std::time::Instant;

use charon::backend::BackendMask;
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::error::ErrorKind;
use charon::op::{
    CancelEffect, Completion, Done, FailureEffect, OwnedDescriptor, SyscallOp, SyscallOpKind,
    TerminalOutcome,
};
use charon::path::KernelPath;
use charon::process::{
    ChildCommand, ChildHandle, ExitStatus, PipeSetup, ProcessControlBlock, WaitMode,
};
use charon::quirks::Quirks;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const POOL: BackendMask = BackendMask::BLOCKING_POOL;
#[cfg(target_os = "linux")]
const ALL: [BackendMask; 3] =
    [BackendMask::LINUX_IO_URING.union(POOL), BackendMask::LINUX_EPOLL.union(POOL), POOL];
#[cfg(target_vendor = "apple")]
const ALL: [BackendMask; 2] = [BackendMask::DARWIN_KQUEUE.union(POOL), POOL];
#[cfg(all(kqueue, not(target_vendor = "apple")))]
const ALL: [BackendMask; 2] = [BackendMask::BSD_KQUEUE.union(POOL), POOL];
#[cfg(event_ports)]
const ALL: [BackendMask; 2] = [BackendMask::SOLARIS_EVENT_PORTS.union(POOL), POOL];
#[cfg(windows)]
const ALL: [BackendMask; 2] = [BackendMask::WIN_IOCP.union(POOL), POOL];

fn config(backends: BackendMask) -> Config {
    Config::default().with_capacity(8).with_backends(backends)
}

/// Runs `test` with an engine on each of `backends`, all of them active.
fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    each_with(backends, Quirks::empty(), test);
}

/// As [`each`], with the opt-ins `quirks`.
fn each_with(backends: &[BackendMask], quirks: Quirks, test: impl Fn(&mut Engine<'_, Heap>)) {
    for &backends in backends {
        Engine::scope(&PCB, &config(backends).with_quirks(quirks), |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

fn only(engine: &mut Engine<'_, Heap>) -> Completion<Heap> {
    engine.wait().expect("wait").expect("an operation is in flight")
}

const ROLE: &str = "CHARON_SPAWN_ROLE";

/// An exit code with the top bit set, as Windows reports a crash. Unix
/// keeps the low byte.
const CRASH: i32 = i32::MIN + 5;

/// This test program, set to play `role`.
fn role(role: &str) -> ChildCommand {
    let program = std::env::current_exe().expect("own path").into_os_string();
    let mut command = command(program.to_str().expect("UTF-8 path"));
    for arg in ["--exact", "child_role", "--nocapture"] {
        command.arg(arg).expect("argument");
    }
    command.env(ROLE, role).expect("variable");
    command
}

fn path(path: &str) -> KernelPath {
    CString::new(path).expect("no NUL").into()
}

fn command(program: &str) -> ChildCommand {
    ChildCommand::try_new(path(program)).expect("command")
}

fn take(completion: Completion<Heap>) -> (Option<ChildHandle>, ChildCommand) {
    let Done::Spawn { child, command } = completion.done else { panic!("a spawn's result") };
    (child, command)
}

/// Starts `command` and drops it, so the parent keeps no child's end open.
fn start(engine: &mut Engine<'_, Heap>, command: ChildCommand) -> ChildHandle {
    let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
    let done = only(engine);
    assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    let child = take(done).0.expect("a child");
    assert_ne!(child.id(), 0);
    child
}

fn wait(
    engine: &mut Engine<'_, Heap>,
    child: ChildHandle,
    mode: WaitMode,
) -> (ChildHandle, ExitStatus) {
    let _ticket = engine.submit(SyscallOp::WaitChild { child, mode }).expect("submit");
    let done = only(engine);
    assert!(matches!(done.outcome, TerminalOutcome::Completed(_)), "{done:?}");
    let Done::WaitChild { child, status } = done.done else { panic!("a wait") };
    (child, status.expect("a status"))
}

/// Reaps `child` through `WaitChild` where the primary has it.
fn reap(engine: &mut Engine<'_, Heap>, mut child: ChildHandle) -> ExitStatus {
    if engine.supports(SyscallOpKind::WaitChild) {
        let (child, seen) = wait(engine, child, WaitMode::Observe);
        assert!(!child.is_reaped());
        let (child, status) = wait(engine, child, WaitMode::Reap);
        assert!(child.is_reaped());
        assert_eq!(child.kill().expect_err("reaped").kind(), ErrorKind::InvalidInput);
        assert_eq!(seen, status);
        return status;
    }
    poll(&mut child)
}

/// Reaps `child` without an engine.
fn poll(child: &mut ChildHandle) -> ExitStatus {
    loop {
        if let Some(status) = child.try_reap().expect("own child") {
            return status;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn end(mut child: ChildHandle) {
    child.kill().expect("kill");
    poll(&mut child);
}

/// Not a test: what a spawned copy of this program does.
#[test]
#[expect(clippy::exit, clippy::disallowed_methods, reason = "the child chooses its exit code")]
fn child_role() {
    let Some(role) = std::env::var_os(ROLE) else { return };
    let mut report = std::io::stderr();
    match role.to_str().expect("a role") {
        "report" => {
            let args: Vec<_> = std::env::args_os().skip(4).collect();
            // macOS and Windows add variables of their own.
            let vars: Vec<_> = std::env::vars_os()
                .filter(|(name, _)| name.to_string_lossy().starts_with("CHARON"))
                .collect();
            let directory = std::env::current_dir().expect("a directory");
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).expect("standard input");
            writeln!(report, "{args:?}\n{vars:?}\n{directory:?}\n{input}").expect("report");
            std::process::exit(7);
        }
        "sleep" => {
            report.write_all(b"r").expect("report");
            thread::sleep(Duration::from_secs(120));
        }
        "crash" => std::process::exit(CRASH),
        #[cfg(target_os = "linux")]
        "group" => {
            let group = std::fs::read("/proc/self/cgroup").expect("own control group");
            report.write_all(&group).expect("report");
        }
        "parent" => parent(),
        role => panic!("unknown role {role}"),
    }
}

#[test]
fn a_child_gets_exactly_what_the_command_names() {
    let directory = std::env::temp_dir().canonicalize().expect("temporary directory");
    each(&ALL, |engine| {
        let (stdin, mut input) = std::io::pipe().expect("pipe");
        let (mut output, stderr) = std::io::pipe().expect("pipe");
        let mut command = role("report");
        let args = ["", "a b", r#"q"\"#, r"c:\d e\", "é"];
        for arg in args {
            command.arg(arg).expect("argument");
        }
        command.env("CHARON_EMPTY", "").expect("variable");
        command.current_dir(path(directory.to_str().expect("UTF-8 path")));
        command.stdin(owned(stdin));
        command.stderr(owned(stderr));
        let child = start(engine, command);
        input.write_all(b"cocytus").expect("write");
        drop(input);
        let mut report = String::new();
        output.read_to_string(&mut report).expect("read");
        let lines: Vec<_> = report.lines().collect();
        let vars = [("CHARON_EMPTY", ""), (ROLE, "report")];
        assert_eq!(
            lines,
            [
                format!("{args:?}"),
                format!("{vars:?}"),
                format!("{directory:?}"),
                "cocytus".to_owned()
            ]
        );
        assert_eq!(reap(engine, child), ExitStatus::Exited(7));
    });
}

#[test]
fn exit_codes_are_whole() {
    each(&ALL, |engine| {
        let child = start(engine, role("crash"));
        let code = if cfg!(windows) { CRASH } else { 5 };
        assert_eq!(reap(engine, child), ExitStatus::Exited(code));
    });
}

#[test]
fn a_program_that_cannot_run_is_one_error() {
    let missing = std::env::temp_dir().join("charon-no-such-program");
    each(&ALL, |engine| {
        let command = command(missing.to_str().expect("UTF-8 path"));
        let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("a failure, got {done:?}");
        };
        assert_eq!((error.kind(), effect), (ErrorKind::NotFound, FailureEffect::NoEffect));
        let (child, mut command) = take(done);
        assert!(child.is_none());

        // The command comes back whole: with a directory that is missing it
        // fails the same way, and the engine still works.
        command.current_dir(path(missing.to_str().expect("UTF-8 path")));
        let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
        let done = only(engine);
        assert!(matches!(done.outcome, TerminalOutcome::Failed { .. }), "{done:?}");
        assert!(take(done).0.is_none());
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn refused_commands_come_back() {
    each(&ALL, |engine| {
        let mut commands = Vec::new();
        let mut relative = command("tool");
        relative.current_dir(path("/"));
        commands.push(relative);
        #[cfg(windows)]
        {
            commands.push(command(r"C:\x.bat"));
            commands.push(command("C:\\x\".exe"));
            let mut socket = role("sleep");
            socket.stdin(std::net::UdpSocket::bind("127.0.0.1:0").expect("socket"));
            commands.push(socket);
        }
        for command in commands {
            let rejected = engine.submit(SyscallOp::Spawn { command }).expect_err("refused");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            assert!(matches!(rejected.op, SyscallOp::Spawn { .. }));
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

/// An inheritable pipe the command does not name closes with the parent's
/// end, while the child still runs.
#[test]
fn unnamed_descriptors_are_not_inherited() {
    each(&ALL, |engine| {
        let setup = PipeSetup::new().with_inherit(true);
        let _ticket = engine.submit(SyscallOp::Pipe { setup }).expect("submit");
        let Done::Pipe(Some((read, write))) = only(engine).done else { panic!("a pipe") };
        let mut child = start(engine, role("sleep"));
        drop(write);
        let mut bytes = Vec::new();
        file(read).read_to_end(&mut bytes).expect("read");
        assert_eq!(bytes, []);
        assert_eq!(child.try_reap().expect("own child"), None, "the child still runs");
        child.kill().expect("kill");
        #[cfg(unix)]
        let killed = ExitStatus::Signaled(libc::SIGKILL);
        #[cfg(windows)]
        let killed = ExitStatus::Exited(1);
        assert_eq!(reap(engine, child), killed);
    });
}

/// The child's signals start unblocked with their default action, though
/// the worker that starts it blocks them.
#[cfg(any(target_os = "linux", kqueue))]
#[test]
#[expect(unsafe_code, reason = "changes this test thread's signal mask")]
fn a_child_starts_with_default_signals() {
    // SAFETY: all-zero is valid storage for a set, filled in below.
    let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
    // SAFETY: `set` is live.
    unsafe { libc::sigemptyset(&raw mut set) };
    // SAFETY: `set` is initialised.
    unsafe { libc::sigaddset(&raw mut set, libc::SIGTERM) };
    // SAFETY: changes only this thread, whose workers inherit the mask.
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut()) };
    each(&ALL, |engine| {
        for (signal, number) in [
            (charon::op::Signal::Terminate, libc::SIGTERM),
            (charon::op::Signal::User1, libc::SIGUSR1),
        ] {
            let child = start(engine, role("sleep"));
            child.signal(signal).expect("signal");
            assert_eq!(reap(engine, child), ExitStatus::Signaled(number));
        }
    });
}

#[test]
fn a_cancel_starts_nothing_or_hands_the_child_over() {
    for &backends in &ALL {
        let config = config(backends).with_workers(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let spawn = || SyscallOp::Spawn { command: role("sleep") };
            // Fill the engine: the one worker has started at most a few.
            let mut tickets = Vec::new();
            for _ in 0..engine.capacity() {
                tickets.push(engine.submit(spawn()).expect("room"));
            }
            assert_eq!(engine.submit(spawn()).expect_err("full").error.kind(), ErrorKind::Busy);
            for ticket in tickets {
                let _ticket = engine.cancel(ticket);
            }
            let mut canceled = 0;
            while engine.in_flight() > 0 {
                let done = only(engine);
                match (done.outcome, take(done).0) {
                    (TerminalOutcome::Canceled(CancelEffect::NoEffect), None) => canceled += 1,
                    (TerminalOutcome::Completed(0), Some(child)) => end(child),
                    other => panic!("neither cancelled nor handed over: {other:?}"),
                }
            }
            assert!(canceled > 0, "the queue was withdrawn");

            // A worker has long finished this one.
            let ticket = engine.submit(spawn()).expect("room");
            thread::sleep(Duration::from_millis(300));
            let _ticket = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            end(take(done).0.expect("a child"));
        })
        .expect("engine");
    }
}

/// A wait that reaps leaves no zombie, even when it hears of the exit
/// before the system lets anyone reap the child.
#[cfg(unix)]
#[test]
#[expect(unsafe_code, reason = "asks for one child")]
fn a_reaped_child_is_gone() {
    each(&ALL, |engine| {
        if !engine.supports(SyscallOpKind::WaitChild) {
            return;
        }
        for _ in 0..64 {
            let child = start(engine, command("/bin/sh"));
            let (child, status) = wait(engine, child, WaitMode::Reap);
            assert_eq!(status, ExitStatus::Exited(0));
            let pid = child.id().cast_signed();
            // SAFETY: a null status is allowed.
            let left = unsafe { libc::waitpid(pid, core::ptr::null_mut(), libc::WNOHANG) };
            assert_eq!(left, -1, "still a child");
        }
    });
}

/// A process of its own, where every child is one the engine started.
#[test]
fn dropped_and_failed_spawns_leave_no_child() {
    each(&[POOL], |engine| {
        let (mut output, stderr) = std::io::pipe().expect("pipe");
        let mut command = role("parent");
        command.inherit_env().expect("environment");
        command.env(ROLE, "parent").expect("variable");
        command.stderr(owned(stderr));
        let child = start(engine, command);
        let mut report = String::new();
        output.read_to_string(&mut report).expect("read");
        assert_eq!(reap(engine, child), ExitStatus::Exited(0), "{report}");
    });
}

/// This process's version 2 control group, as `/proc` names it.
#[cfg(target_os = "linux")]
fn own_group() -> String {
    let groups = std::fs::read_to_string("/proc/self/cgroup").expect("own control group");
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"));
    group.expect("a version 2 control group").to_owned()
}

/// The child runs in the group from its first instruction, and a program
/// that cannot run leaves no process there: a group in use cannot be removed.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs a delegated control group: systemd-run --user --scope -p Delegate=yes"]
fn a_child_starts_in_its_control_group() {
    let name = format!("{}/charon-spawn-{}", own_group(), std::process::id());
    let directory = format!("/sys/fs/cgroup{name}");
    std::fs::create_dir(&directory).expect("a delegated control group");
    each_with(&ALL, Quirks::POOL_MAY_WAIT, |engine| {
        let group = || std::fs::File::open(&directory).expect("control group");
        let (mut output, stderr) = std::io::pipe().expect("pipe");
        let mut command = role("group");
        command.stderr(owned(stderr));
        command.cgroup(group());
        let child = start(engine, command);
        let mut report = String::new();
        output.read_to_string(&mut report).expect("read");
        assert!(report.lines().any(|line| line == format!("0::{name}")), "{report}");
        assert_eq!(reap(engine, child), ExitStatus::Exited(0));

        let mut command = self::command("/charon-no-such-program");
        command.cgroup(group());
        let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, .. } = done.outcome else {
            panic!("a failure, got {done:?}");
        };
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert!(take(done).0.is_none());

        // A frozen group holds the spawn until it thaws.
        let freeze = |state| std::fs::write(format!("{directory}/cgroup.freeze"), state);
        let pause = Duration::from_millis(200);
        freeze("1").expect("freeze");
        let mut command = role("crash");
        command.cgroup(group());
        let begin = Instant::now();
        let child = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(pause);
                freeze("0").expect("thaw");
            });
            start(engine, command)
        });
        assert!(begin.elapsed() >= pause);
        assert_eq!(reap(engine, child), ExitStatus::Exited(5));
    });
    std::fs::remove_dir(&directory).expect("no process is left in the group");
}

/// The group may be frozen, so the pool takes the command only with the
/// opt-in for work that waits.
#[cfg(target_os = "linux")]
#[test]
fn a_control_group_needs_the_opt_in() {
    each(&ALL, |engine| {
        let mut command = role("sleep");
        command.cgroup(std::fs::File::open("/").expect("directory"));
        let rejected = engine.submit(SyscallOp::Spawn { command }).expect_err("refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(matches!(rejected.op, SyscallOp::Spawn { .. }));
        assert_eq!(engine.in_flight(), 0);
    });
}

/// A descriptor that is no control group starts nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_is_not_a_control_group() {
    each_with(&ALL, Quirks::POOL_MAY_WAIT, |engine| {
        let mut command = role("sleep");
        command.cgroup(std::fs::File::open("/").expect("directory"));
        let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("a failure, got {done:?}");
        };
        assert_eq!((error.os_code(), effect), (libc::EBADF, FailureEffect::NoEffect));
        assert!(take(done).0.is_none());
    });
}

/// Ending the job ends the child, so the child is in it.
#[cfg(windows)]
#[test]
#[expect(unsafe_code, reason = "makes and ends a job object")]
fn a_child_starts_in_its_job() {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

    use windows_sys::Win32::System::JobObjects::{CreateJobObjectW, TerminateJobObject};

    each(&ALL, |engine| {
        // SAFETY: both arguments may be null.
        let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        assert!(!job.is_null(), "{}", std::io::Error::last_os_error());
        // SAFETY: the call returned a new handle.
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let (mut command, mut output) = sleeper();
        command.job(job.try_clone().expect("duplicate"));
        let child = start(engine, command);
        started(&mut output);
        // SAFETY: `job` is a live job object.
        assert_ne!(unsafe { TerminateJobObject(job.as_raw_handle(), 9) }, 0);
        assert_eq!(reap(engine, child), ExitStatus::Exited(9));
        ended(output);
    });
}

/// A handle that is no job starts nothing.
#[cfg(windows)]
#[test]
fn a_file_is_not_a_job() {
    use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;

    each(&ALL, |engine| {
        let (mut command, output) = sleeper();
        command.job(std::fs::File::open("NUL").expect("null device"));
        let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("a failure, got {done:?}");
        };
        let code = ERROR_INVALID_HANDLE.cast_signed();
        assert_eq!((error.os_code(), effect), (code, FailureEffect::NoEffect));
        let (child, command) = take(done);
        assert!(child.is_none());
        drop(command);
        ended(output);
    });
}

/// A sleeping child's command, and the pipe that ends with it.
fn sleeper() -> (ChildCommand, std::io::PipeReader) {
    let (output, stderr) = std::io::pipe().expect("pipe");
    let mut command = role("sleep");
    command.stderr(owned(stderr));
    (command, output)
}

fn started(output: &mut std::io::PipeReader) {
    let mut ready = [0];
    output.read_exact(&mut ready).expect("the child runs");
}

fn ended(mut output: std::io::PipeReader) {
    assert_eq!(output.read(&mut [0]).expect("read"), 0, "the child ended");
    #[cfg(unix)]
    no_children();
}

/// Every child has been reaped, as far as the system tells.
#[cfg(unix)]
#[expect(unsafe_code, reason = "asks for any child")]
fn no_children() {
    let any = || {
        // SAFETY: a null status is allowed.
        unsafe { libc::waitpid(-1, core::ptr::null_mut(), libc::WNOHANG) }
    };
    let mut pid = any();
    // The Darwin kernel reaps a child whose `posix_spawn` failed, just
    // after the call returns.
    let start = Instant::now();
    while cfg!(target_vendor = "apple") && pid == 0 && start.elapsed() < Duration::from_secs(5) {
        thread::yield_now();
        pid = any();
    }
    let error = std::io::Error::last_os_error();
    assert_eq!((pid, error.raw_os_error()), (-1, Some(libc::ECHILD)));
}

/// Drops the future of a running child's `Spawn` before or after its
/// completion arrives.
fn dropped_future(backends: BackendMask, arrived: bool) {
    let (command, mut output) = sleeper();
    Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
        let driver = charon::task::Driver::try_new(engine).expect("driver");
        let operation = driver.submit(SyscallOp::Spawn { command }).expect("submit");
        started(&mut output);
        if arrived {
            driver.turn(true).expect("turn");
        }
        drop(operation);
        if !arrived {
            driver.turn(true).expect("turn");
        }
        ended(output);
    })
    .expect("engine");
}

fn parent() {
    for backends in ALL {
        // Failures.
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            for _ in 0..4 {
                let command = command("/charon-no-such-program");
                let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
                assert!(take(only(engine)).0.is_none());
                #[cfg(unix)]
                no_children();
            }
        })
        .expect("engine");

        // An engine that ends before its child was taken.
        let (command, mut output) = sleeper();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let _ticket = engine.submit(SyscallOp::Spawn { command }).expect("submit");
            started(&mut output);
        })
        .expect("engine");
        ended(output);

        // Futures dropped before and after their completion arrives.
        dropped_future(backends, false);
        dropped_future(backends, true);
    }
}

/// The end of a `std` pipe as a command takes it.
#[cfg(unix)]
fn owned(end: impl Into<std::os::fd::OwnedFd>) -> std::os::fd::OwnedFd {
    end.into()
}

/// The end of a `std` pipe as a command takes it.
#[cfg(windows)]
fn owned(end: impl Into<std::os::windows::io::OwnedHandle>) -> std::os::windows::io::OwnedHandle {
    end.into()
}

/// The end of an engine's pipe as a file.
fn file(end: OwnedDescriptor) -> std::fs::File {
    #[cfg(unix)]
    return end.into();
    #[cfg(windows)]
    match end {
        OwnedDescriptor::Handle(handle) => handle.into(),
        OwnedDescriptor::Socket(_) => panic!("a pipe"),
    }
}
