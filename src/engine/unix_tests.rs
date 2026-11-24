//! Engine contracts exercised against each applicable Unix primary.
#![expect(clippy::expect_used, reason = "test helpers fail by panicking")]

use super::*;
use crate::buf::Heap;
use crate::state::Unsubmitted;
use std::os::fd::AsFd;

/// The process's state, shared by every test engine as the
/// documentation asks (`ProcessControlBlock`); a `static`, since
/// blocking signals needs `&'static`.
pub(super) static PCB: ProcessControlBlock = ProcessControlBlock::new();

#[cfg(target_os = "linux")]
pub(super) const URING: BackendMask = BackendMask::LINUX_IO_URING.union(BackendMask::BLOCKING_POOL);
#[cfg(target_os = "linux")]
pub(super) const EPOLL: BackendMask = BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL);
pub(super) const POOL: BackendMask = BackendMask::BLOCKING_POOL;
#[cfg(target_os = "linux")]
pub(super) const ALL: [BackendMask; 3] = [URING, EPOLL, POOL];
#[cfg(target_os = "linux")]
pub(super) const POLLERS: [BackendMask; 2] = [URING, EPOLL];

pub(super) fn config(backends: BackendMask) -> Config {
    Config::default().with_capacity(8).with_backends(backends)
}

/// Runs `test` with an engine on each of `backends`, checking that
/// exactly those backends passed their probes.
pub(super) fn each(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    for &backends in backends {
        Engine::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

pub(super) fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::new(Heap::new(bytes.len()));
    buf.fill_from(bytes);
    buf
}

pub(super) fn only<S: KernelSource>(engine: &mut Engine<'_, S>) -> Completion<S> {
    engine.wait().expect("wait").expect("an operation is in flight")
}

pub(super) fn read_op<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::new(Heap::new(len)), offset: None }
}

#[cfg(kqueue)]
const KQUEUE: BackendMask = if cfg!(target_vendor = "apple") {
    BackendMask::DARWIN_KQUEUE.union(POOL)
} else {
    BackendMask::BSD_KQUEUE.union(POOL)
};
#[cfg(kqueue)]
const POLLERS: [BackendMask; 1] = [KQUEUE];
#[cfg(kqueue)]
const ALL: [BackendMask; 2] = [KQUEUE, POOL];
#[test]
fn pending_wakeup_comes_before_idle() {
    each(&ALL, |engine| {
        // Negative control: nothing in flight and nobody woke it.
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
        let remote = engine.remote();
        remote.wake();
        remote.wake(); // wakeups do not queue
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle);
    });
}

#[test]
fn plain_wait_ignores_wakeups() {
    each(&ALL, |engine| {
        engine.remote().wake();
        assert!(engine.wait().expect("wait").is_none());
        core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Idle, "consumed");
    });
}

#[test]
fn remote_interrupts_a_blocked_wait() {
    each(&POLLERS, |engine| {
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let remote = engine.remote();
        let started = Instant::now();
        thread::scope(|scope| {
            scope.spawn(move || {
                thread::sleep(Duration::from_millis(20));
                remote.wake();
            });
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        });
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(engine.in_flight(), 1, "the timeout is still running");
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    });
}

#[test]
fn pipe_round_trip() {
    each(&POLLERS, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(b"obol"),
                offset: None,
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 16)).expect("submit");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
    });
}

/// A readiness backend must never block the engine thread: a write
/// larger than the pipe completes short instead of waiting for a
/// reader.
#[test]
fn large_pipe_write_completes_short() {
    each(&POLLERS, |engine| {
        let (_reader, writer) = std::io::pipe().expect("pipe");
        let started = Instant::now();
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(&vec![7; 1 << 20]),
                offset: None,
            })
            .expect("submit");
        let written = only(engine).outcome.to_result().expect("write");
        assert!(written > 0 && written < 1 << 20, "{written}");
        assert!(started.elapsed() < Duration::from_secs(5));
    });
}

#[test]
fn timeout_completes_without_a_descriptor() {
    each(&POLLERS, |engine| {
        let started = Instant::now();
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(30) })
            .expect("submit");
        assert!(engine.reap().is_none());
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(started.elapsed() >= Duration::from_millis(30));
    });
}

#[test]
fn cancelled_read_returns_its_buffer() {
    each(&POLLERS, |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let ticket = engine.submit(read_op(reader.as_fd().into(), 32)).expect("submit");
        assert!(engine.reap().is_none(), "nothing was written to the pipe");
        assert_eq!((engine.in_flight(), engine.in_limbo()), (1, 0));

        let ticket = engine.cancel(ticket);
        assert_eq!(engine.in_limbo(), 1);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
    });
}

#[test]
fn cancelled_timeout_completes_cancelled() {
    each(&POLLERS, |engine| {
        let ticket = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    });
}

#[test]
fn cancel_after_completion_is_harmless() {
    each(&POLLERS, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(b"obol"),
                offset: None,
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));

        let read = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        // Reaped already: cancelling is a no-op.
        let _canceling = engine.cancel(read);
        assert_eq!(engine.in_flight(), 0);
        assert!(engine.wait().expect("wait").is_none());
    });
}

/// The claim eager submission rests on: once `submit` returns, the
/// backend holds its own reference to the file, so the borrow may end.
#[test]
fn target_may_be_closed_once_submitted() {
    each(&POLLERS, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
        drop(reader);

        std::io::Write::write_all(&mut &writer, b"lethe").expect("write");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"lethe");
    });
}
