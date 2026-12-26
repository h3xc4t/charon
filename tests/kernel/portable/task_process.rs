#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use core::time::Duration;
use std::process::Command;
use std::time::Instant;

use super::Child;
use crate::engine::Config;
use crate::error::ErrorKind;
use crate::process::{ChildHandle, ExitStatus, ProcessControlBlock};
use crate::task::EngineThread;
use crate::task::test_support::local;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

fn start() -> EngineThread {
    EngineThread::start(&PCB, &Config::default()).expect("engine")
}

fn command(unix: &str, windows: &str) -> Command {
    if cfg!(windows) {
        let mut command = Command::new("cmd");
        command.args(["/c", windows]);
        command
    } else {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", unix]);
        command
    }
}

fn adopt(engine: &EngineThread, mut command: Command) -> Child {
    let child = ChildHandle::from_child(command.spawn().expect("child")).expect("handle");
    Child::from_handle(&engine.handle(), child)
}

#[test]
fn a_child_tells_its_status_again() {
    let engine = start();
    let mut child = adopt(&engine, command("exit 7", "exit 7"));
    assert_eq!(local(child.wait()).expect("ended"), ExitStatus::Exited(7));
    assert_eq!(local(child.wait()).expect("known"), ExitStatus::Exited(7));
    local(child.kill()).expect("nothing to do");
}

/// The end that `std` keeps is overlapped on Windows.
#[test]
fn the_output_of_a_child_of_std_is_read() {
    use crate::buf::IoBuf;
    use crate::task::io::ByteSource as _;
    use crate::task::process::PipeReader;

    let engine = start();
    let mut command = command("echo obol", "echo obol");
    let mut child = command.stdout(std::process::Stdio::piped()).spawn().expect("child");
    let output = child.stdout.take().expect("piped");
    #[cfg(unix)]
    let output = std::os::fd::OwnedFd::from(output);
    #[cfg(windows)]
    let output = std::os::windows::io::OwnedHandle::from(output);
    local(async {
        let reader = PipeReader::from_descriptor(&engine.handle(), output).await.expect("pipe");
        let room = IoBuf::try_heap(9).expect("buffer");
        let (_, read) = reader.read_from(0, room).await.expect("read");
        assert!(read.as_slice().starts_with(b"obol"), "{read:?}");
    });
    assert!(child.wait().expect("ended").success());
}

#[test]
fn a_child_can_be_killed_after_an_abandoned_wait() {
    let engine = start();
    let handle = engine.handle();
    let long = command("exec sleep 60", "ping -n 60 127.0.0.1 >nul");
    let mut child = adopt(&engine, long);
    local(async {
        for _ in 0..2 {
            let waited = handle.timeout(Duration::from_millis(5), child.wait()).await;
            assert_eq!(waited.expect_err("it sleeps").kind(), ErrorKind::TimedOut);
        }
        let killed = Instant::now();
        child.kill().await.expect("killed");
        assert_ne!(child.wait().await.expect("ended"), ExitStatus::Exited(0));
        assert!(killed.elapsed() < Duration::from_secs(30));
    });
}

#[test]
fn timers_tick() {
    let engine = start();
    let handle = engine.handle();
    local(async {
        let period = Duration::from_millis(10);
        let refused = handle.interval(Duration::ZERO).expect_err("no period");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        let begun = Instant::now();
        let mut interval = handle.interval(period).expect("interval");
        let first = interval.tick().await.expect("tick");
        assert!(first.duration_since(begun) >= period);
        // An abandoned wait keeps its tick.
        handle.timeout(Duration::ZERO, interval.tick()).await.ok();
        let second = interval.tick().await.expect("tick");
        assert!(second >= first);
        assert!(Instant::now() >= second);
        handle.sleep_until(begun).await.expect("over");
        assert_eq!(handle.timeout(period, async { 7 }).await.expect("in time"), 7);
    });
}

#[test]
fn a_pipe_ends_with_its_last_writer() {
    use super::{PipeReader, PipeWriter, pipe};
    use crate::buf::IoBuf;
    use crate::task::io::ByteSource as _;

    let engine = start();
    let handle = engine.handle();
    local(async {
        let (reader, writer): (PipeReader, PipeWriter) = pipe(&handle).await.expect("pipe");
        // It does not look like the end to the reader.
        let empty = IoBuf::try_heap(1).expect("buffer");
        assert_eq!(writer.write(empty).await.expect("nothing written").0, 0);
        let mut buf = IoBuf::try_heap(5).expect("buffer");
        buf.put_slice(b"ferry");
        writer.write_all(buf).await.expect("written");
        let mut chunks = reader.chunks(9);
        let chunk = chunks.next().await.expect("a chunk").expect("read");
        assert_eq!(chunk.as_slice(), b"ferry");
        drop(writer);
        assert!(chunks.next().await.is_none());
    });
}

#[cfg(unix)]
mod unix {
    use alloc::ffi::CString;

    use super::super::PipeReader;
    use super::{Child, ErrorKind, ExitStatus, local, start};
    use crate::path::KernelPath;
    use crate::process::ChildCommand;
    use crate::task::io::ByteSource as _;

    fn shell(script: &str) -> ChildCommand {
        let program = CString::new("/bin/sh").expect("path");
        let mut command = ChildCommand::try_new(KernelPath::from(program)).expect("command");
        command.arg("-c").expect("argument");
        command.arg(script).expect("argument");
        command
    }

    #[test]
    fn the_output_of_a_child_is_read() {
        let engine = start();
        let handle = engine.handle();
        let (reader, writer) = std::io::pipe().expect("pipe");
        local(async {
            let mut command = shell("printf ferry; exit 3");
            command.stdout(writer);
            let mut child = Child::spawn(&handle, command).await.expect("spawned");
            assert_ne!(child.id(), 0);
            let output = PipeReader::from_descriptor(&handle, reader).await.expect("registered");
            let mut found = Vec::new();
            let mut chunks = output.chunks(64);
            while let Some(chunk) = chunks.next().await {
                found.extend_from_slice(chunk.expect("chunk").as_slice());
            }
            assert_eq!(found, b"ferry");
            assert_eq!(child.wait().await.expect("ended"), ExitStatus::Exited(3));
        });
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let engine = start();
        let program = CString::new("/nonexistent/charon").expect("path");
        let command = ChildCommand::try_new(KernelPath::from(program)).expect("command");
        let refused = local(Child::spawn(&engine.handle(), command)).expect_err("missing");
        assert_eq!(refused.error.kind(), ErrorKind::NotFound);
    }

    #[cfg(any(target_os = "linux", kqueue))]
    #[test]
    fn a_child_gets_a_signal() {
        let engine = start();
        let handle = engine.handle();
        local(async {
            // Not through a shell: that of OpenBSD exits with 143 instead if
            // the signal finds it before its `exec`.
            let program = CString::new("/bin/sleep").expect("path");
            let mut command = ChildCommand::try_new(KernelPath::from(program)).expect("command");
            command.arg("60").expect("argument");
            let mut child = Child::spawn(&handle, command).await.expect("spawned");
            child.signal(crate::op::Signal::Terminate).await.expect("sent");
            let ended = child.wait().await.expect("ended");
            assert_eq!(ended, ExitStatus::Signaled(libc::SIGTERM));
        });
    }
}
