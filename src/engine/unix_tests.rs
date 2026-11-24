//! Engine contracts exercised against each applicable Unix primary.
#![expect(clippy::expect_used, reason = "test helpers fail by panicking")]

use super::*;
use crate::buf::Heap;
use crate::op::{FileKind, Metadata, Symlinks, UnlinkKind};
use crate::path::MetadataBuf;
use crate::resource::Directory;
use crate::state::Unsubmitted;
use std::os::fd::{AsFd, OwnedFd};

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

/// A new, empty directory under the system's temporary directory, open
/// as a descriptor, removed with everything in it when dropped.
pub(super) struct Scratch {
    pub(super) path: std::path::PathBuf,
    pub(super) dir: OwnedFd,
}

impl Scratch {
    pub(super) fn new(tag: &str) -> Self {
        use portable_atomic::AtomicU32;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("charon-{tag}-{}-{unique}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).expect("scratch directory");
        let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC;
        let dir = rustix::fs::open(&path, flags, rustix::fs::Mode::empty()).expect("open");
        Self { path, dir }
    }

    pub(super) fn has(&self, name: &str) -> bool {
        self.path.join(name).exists()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Best effort; a leftover directory fails no test.
        std::fs::remove_dir_all(&self.path).ok();
    }
}

pub(super) fn path(name: &str) -> KernelPath {
    KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"))
}

#[track_caller]
pub(super) fn assert_failed(outcome: TerminalOutcome, kind: ErrorKind) {
    core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == kind
        ,
        "expected {kind:?}, got {outcome:?}"
    );
}

#[test]
fn directories_are_created_renamed_and_removed() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("paths");
        let id = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register");
        let borrowed = Some(scratch.dir.as_fd().into());
        let registered = Some(id.into());
        let expected = if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
            Backend::LinuxIoUring
        } else {
            Backend::BlockingPool
        };

        let ticket = engine
            .submit(SyscallOp::MkdirAt { dir: borrowed, path: path("asphodel") })
            .expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(expected));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::MkdirAt(back) = done.done else { panic!("not a mkdir") };
        assert_eq!(back.as_c_str(), c"asphodel");
        assert!(scratch.has("asphodel"));

        // It exists now. Registered directories go by number, never by
        // fixed-file index, which io_uring refuses for paths.
        let _ticket =
            engine.submit(SyscallOp::MkdirAt { dir: registered, path: back }).expect("submit");
        assert_failed(only(engine).outcome, ErrorKind::AlreadyExists);

        let _ticket = engine
            .submit(SyscallOp::RenameAt {
                from_dir: registered,
                from: path("asphodel"),
                to_dir: borrowed,
                to: path("elysium"),
            })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::RenameAt { from, to } = done.done else { panic!("not a rename") };
        assert_eq!((from.as_c_str(), to.as_c_str()), (c"asphodel", c"elysium"));
        assert!(!scratch.has("asphodel") && scratch.has("elysium"));

        let unlink = |name, kind| SyscallOp::UnlinkAt { dir: registered, path: path(name), kind };
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::File)).expect("submit");
        // Linux reports EISDIR. Darwin reports EPERM.
        let expected = if cfg!(target_os = "linux") {
            ErrorKind::IsADirectory
        } else {
            ErrorKind::PermissionDenied
        };
        assert_failed(only(engine).outcome, expected);
        assert!(scratch.has("elysium"), "unchanged after the failure");
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::UnlinkAt(ref back) if back.as_c_str() == c"elysium");
        assert!(!scratch.has("elysium"));
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
        assert_failed(only(engine).outcome, ErrorKind::NotFound);

        // Every hold on the directory ended with its operation.
        drop(engine.unregister(id).expect("unregister"));
    });
}

#[test]
fn absolute_paths_need_no_directory() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("absolute");
        let absolute = scratch.path.join("tartarus");
        let absolute = absolute.to_str().expect("UTF-8 temporary directory");
        let _ticket =
            engine.submit(SyscallOp::MkdirAt { dir: None, path: path(absolute) }).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert!(scratch.has("tartarus"));
    });
}

/// Describes `name` in `dir`, checking the operation succeeded, and
/// hands the buffer back.
fn describe_file<'e>(
    engine: &mut Engine<'e, Heap>,
    dir: Option<DirectoryDescriptor<'e, '_>>,
    name: &str,
    symlinks: Symlinks,
    buf: MetadataBuf,
) -> (Option<Metadata>, MetadataBuf, TerminalOutcome) {
    let _ticket =
        engine.submit(SyscallOp::Statx { dir, path: path(name), symlinks, buf }).expect("submit");
    let done = only(engine);
    let Done::Statx { metadata, path: back, buf } = done.done else {
        return (None, MetadataBuf::new(), done.outcome);
    };
    assert_eq!(back.as_c_str().to_bytes(), name.as_bytes());
    (metadata, buf, done.outcome)
}

#[test]
fn files_are_described() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("statx");
        std::fs::write(scratch.path.join("lethe"), b"forget").expect("write");
        std::os::unix::fs::symlink("lethe", scratch.path.join("river")).expect("symlink");
        let id = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register");
        let dir = Some(scratch.dir.as_fd().into());

        let (metadata, buf, outcome) =
            describe_file(engine, dir, "lethe", Symlinks::DoNotFollow, MetadataBuf::new());
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        let file = metadata.expect("metadata");
        assert_eq!(file.kind, Some(FileKind::File));
        assert_eq!(file.size, Some(6));
        assert_eq!(file.links, Some(1));
        assert!(file.permissions.is_some_and(|bits| bits & 0o600 == 0o600), "{file:?}");
        assert!(file.inode.is_some() && file.modified.is_some());

        // The link itself, then what it points to; the buffer is reused.
        let (metadata, buf, _) = describe_file(engine, dir, "river", Symlinks::DoNotFollow, buf);
        assert_eq!(metadata.and_then(|link| link.kind), Some(FileKind::Symlink));
        let (metadata, buf, _) = describe_file(engine, dir, "river", Symlinks::Follow, buf);
        assert_eq!(
            metadata.map(|target| (target.kind, target.inode)),
            Some((file.kind, file.inode))
        );

        // An empty path describes the (registered) directory itself.
        let (metadata, buf, _) = describe_file(engine, Some(id.into()), "", Symlinks::Follow, buf);
        assert_eq!(metadata.and_then(|this| this.kind), Some(FileKind::Directory));

        let (metadata, buf, outcome) = describe_file(engine, None, "", Symlinks::DoNotFollow, buf);
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        assert_eq!(metadata.and_then(|this| this.kind), Some(FileKind::Directory));

        let (metadata, _, outcome) = describe_file(engine, dir, "acheron", Symlinks::Follow, buf);
        assert_failed(outcome, ErrorKind::NotFound);
        assert_eq!(metadata, None);
        drop(engine.unregister(id).expect("unregister"));
    });
}
