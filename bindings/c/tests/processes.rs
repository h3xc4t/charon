//! Child processes. The children are this test program, running [`child_role`].

use core::time::Duration;
use std::io::{Read as _, Write as _};

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::{Signal, SyscallOpKind, TerminalOutcome};
use charon::process::{ExitStatus, WaitMode};
use charon::quirks::Quirks;
use charon_c::host::{
    ChildId, FileId, Finished, Host, HostError, Operation, Output, ProcessOperation, command,
};

const LIMIT: Option<Duration> = Some(Duration::from_secs(20));

fn host() -> Host {
    // These read and write a blocking pipe only with this quirk.
    let pool = cfg!(any(windows, target_os = "illumos", target_os = "solaris"));
    let quirks = if pool { Quirks::POOL_MAY_WAIT } else { Quirks::empty() };
    Host::start(&Config::default().with_capacity(8).with_quirks(quirks)).expect("an engine")
}

fn run(host: &Host, operation: Operation) -> Finished {
    host.submit(operation, 7).expect("it starts");
    host.wait(LIMIT).expect("a completion")
}

fn kind<T: core::fmt::Debug>(refused: Result<T, HostError>) -> ErrorKind {
    match refused {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

/// This program in `role`, with more arguments.
fn role(role: &str, arguments: &str, files: [Option<FileId>; 3]) -> Operation {
    let program = std::env::current_exe().expect("its path").into_os_string();
    let arguments = format!("--exact\0child_role\0--nocapture\0{arguments}");
    let environment = format!("CHARON_ROLE=other\0CHARON_ROLE={role}\0CHARON_EMPTY=\0");
    let directory = std::env::temp_dir().canonicalize().expect("a directory");
    let command = command(
        program.to_str().expect("UTF-8").as_bytes(),
        arguments.as_bytes(),
        environment.as_bytes(),
        directory.to_str().expect("UTF-8").as_bytes(),
        false,
    );
    Operation::Process(ProcessOperation::Spawn { command: command.expect("a command"), files })
}

fn pipe(host: &Host) -> (FileId, FileId) {
    let Output::Pipe(reader, writer) = run(host, Operation::Pipe).output else { panic!("no pipe") };
    (reader, writer)
}

fn child(started: &Finished) -> ChildId {
    let Output::Child(child, pid) = started.output else { panic!("{started:?}") };
    assert_ne!(pid, 0);
    child
}

fn wait(child: ChildId, mode: WaitMode) -> Operation {
    Operation::Process(ProcessOperation::Wait(child, mode))
}

fn status(host: &Host, child: ChildId, mode: WaitMode) -> ExitStatus {
    let ended = run(host, wait(child, mode));
    let Output::Exit(status) = ended.output else { panic!("{ended:?}") };
    status
}

/// Not a test: what a child does.
#[test]
#[expect(clippy::exit, clippy::disallowed_methods, reason = "the child chooses its exit code")]
fn child_role() {
    let Some(role) = std::env::var_os("CHARON_ROLE") else { return };
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("standard input that waits");
    if role == "report" {
        let arguments: Vec<_> = std::env::args().skip(4).collect();
        let directory = std::env::current_dir().expect("a directory");
        let empty = std::env::var("CHARON_EMPTY");
        let mut output = std::io::stderr();
        writeln!(output, "{arguments:?} {empty:?} {directory:?} {input}").expect("a report");
    }
    std::process::exit(7);
}

#[test]
fn a_child_gets_its_command_and_files() {
    let host = host();
    let ((input, to_child), (from_child, error)) = (pipe(&host), pipe(&host));
    let started = run(&host, role("report", "\0a b\0", [Some(input), None, Some(error)]));
    let child = child(&started);
    assert_eq!(kind(host.detach(input)), ErrorKind::BadDescriptor, "the child has it now");
    // The child waits for its input, and does not see it as empty or not ready.
    std::thread::sleep(Duration::from_millis(100));
    let data = charon_c::host::copy(b"hello").expect("memory");
    run(&host, Operation::Write { file: to_child, offset: None, data });
    host.detach(to_child).expect("it is open");
    let mut report = Vec::new();
    loop {
        let part = run(&host, Operation::Read { file: from_child, offset: None, len: 4096 });
        match part.output.bytes() {
            Some(bytes) if !bytes.is_empty() => report.extend_from_slice(bytes),
            _ => break,
        }
    }
    let directory = std::env::temp_dir().canonicalize().expect("a directory");
    let expected = format!("[\"\", \"a b\"] Ok(\"\") {directory:?} hello\n");
    assert_eq!(String::from_utf8(report).expect("UTF-8"), expected);
    if host.supports(SyscallOpKind::WaitChild) {
        assert_eq!(status(&host, child, WaitMode::Observe), ExitStatus::Exited(7));
        assert_eq!(status(&host, child, WaitMode::Reap), ExitStatus::Exited(7));
        assert_eq!(kind(host.submit(wait(child, WaitMode::Reap), 0)), ErrorKind::BadDescriptor);
    }
}

#[test]
fn a_wait_holds_the_child_until_it_is_canceled() {
    let host = host();
    let (input, to_child) = pipe(&host);
    let child = child(&run(&host, role("wait", "", [Some(input), None, None])));
    assert_eq!(kind(host.detach(FileId(child.0))), ErrorKind::BadDescriptor, "it is no file");
    let waiting = host.submit(wait(child, WaitMode::Reap), 1).expect("it starts");
    assert_eq!(kind(host.signal(child, None)), ErrorKind::Busy);
    assert_eq!(kind(host.release(child)), ErrorKind::Busy);
    assert_eq!(kind(host.submit(wait(child, WaitMode::Reap), 2)), ErrorKind::Busy);
    host.cancel(waiting).expect("it runs");
    for tag in 2..50 {
        // This waits for the end of the canceled wait.
        let next = host.submit(wait(child, WaitMode::Reap), tag).expect("the child is back");
        let canceled = host.wait(LIMIT).expect("a completion");
        assert!(matches!(canceled.outcome, TerminalOutcome::Canceled(_)), "{canceled:?}");
        assert_eq!(kind(host.signal(child, None)), ErrorKind::Busy);
        host.cancel(next).expect("it runs");
    }
    if cfg!(any(windows, target_os = "illumos", target_os = "solaris")) {
        assert_eq!(kind(host.signal(child, Some(Signal::Terminate))), ErrorKind::Unsupported);
        host.signal(child, None).expect("it runs");
        host.wait(LIMIT).expect("the canceled wait");
        assert_eq!(status(&host, child, WaitMode::Reap), killed());
    } else {
        host.signal(child, Some(Signal::Terminate)).expect("it runs");
        host.wait(LIMIT).expect("the canceled wait");
        let ended = run(&host, wait(child, WaitMode::Reap));
        assert_eq!(ended.output.child(), Some((0, 15)));
    }
    assert_eq!(kind(host.signal(child, None)), ErrorKind::BadDescriptor);
    host.detach(to_child).expect("it is open");
}

#[cfg(unix)]
const fn killed() -> ExitStatus {
    ExitStatus::Signaled(9)
}

#[cfg(windows)]
const fn killed() -> ExitStatus {
    ExitStatus::Exited(1)
}

#[test]
fn both_outputs_may_be_one_file_and_a_release_forgets_the_child() {
    let host = host();
    let (reader, writer) = pipe(&host);
    let started = run(&host, role("report", "", [None, Some(writer), Some(writer)]));
    let child = child(&started);
    let read = run(&host, Operation::Read { file: reader, offset: None, len: 4096 });
    assert!(read.output.bytes().is_some_and(|bytes| !bytes.is_empty()), "{read:?}");
    host.release(child).expect("no wait runs");
    assert_eq!(kind(host.release(child)), ErrorKind::BadDescriptor);
}

#[test]
fn a_refused_command_leaves_the_files_open() {
    let host = host();
    let (reader, writer) = pipe(&host);
    let stale = FileId(u64::MAX);
    assert_eq!(
        kind(host.submit(role("wait", "", [Some(reader), Some(writer), Some(stale)]), 0)),
        ErrorKind::BadDescriptor
    );
    let data = charon_c::host::copy(b"hello").expect("memory");
    run(&host, Operation::Write { file: writer, offset: None, data });
    let read = run(&host, Operation::Read { file: reader, offset: None, len: 9 });
    assert_eq!(read.output.bytes(), Some(&b"hello"[..]));

    // A program that is not there fails after the start, which closes the files.
    let missing = std::env::temp_dir().join("charon-no-such-program");
    let missing = missing.to_str().expect("UTF-8").as_bytes();
    let command = command(missing, b"", b"", b"", true).expect("a command");
    let files = [None, Some(writer), None];
    let failed = run(&host, Operation::Process(ProcessOperation::Spawn { command, files }));
    let TerminalOutcome::Failed { error, .. } = failed.outcome else { panic!("{failed:?}") };
    assert_eq!(error.kind(), ErrorKind::NotFound);
    let end = run(&host, Operation::Read { file: reader, offset: None, len: 9 });
    assert!(end.output.bytes().is_none_or(<[u8]>::is_empty), "{end:?}");
}

#[test]
fn blocks_of_text_are_checked() {
    for (arguments, environment) in
        [(&b"no end"[..], &b""[..]), (b"", b"no end=1"), (b"", b"no value\0"), (b"", b"=\0")]
    {
        let refused = command(b"program", arguments, environment, b"", false);
        assert_eq!(kind(refused), ErrorKind::InvalidInput);
    }
}

#[test]
fn a_shutdown_ends_a_wait() {
    let host = host();
    let (input, _to_child) = pipe(&host);
    let child = child(&run(&host, role("wait", "", [Some(input), None, None])));
    host.submit(wait(child, WaitMode::Reap), 1).expect("it starts");
    // The engine closes the pipe, after which the child ends by itself.
    host.shutdown();
    let ended = host.wait(LIMIT).expect("a completion");
    assert!(!matches!(ended.outcome, TerminalOutcome::Failed { .. }), "{ended:?}");
}
