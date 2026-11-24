//! Engine contracts exercised against each applicable Unix primary.
#![expect(
    clippy::expect_used,
    clippy::result_large_err,
    clippy::excessive_nesting,
    reason = "test helpers panic and per-backend graph builders propagate rejected operations intact"
)]

use super::*;

pub(super) const SKIPPED: TerminalOutcome = TerminalOutcome::Canceled(CancelEffect::NoEffect);

/// The scratch directory unlinks the file on return; the open descriptor keeps it alive.
fn scratch_file() -> OwnedFd {
    let scratch = Scratch::new("file");
    std::fs::File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(scratch.path.join("data"))
        .expect("scratch file")
        .into()
}

use crate::buf::Heap;
use crate::op::{FileKind, Metadata, SocketDomain, SocketType, Symlinks, UnlinkKind};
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

pub(super) fn file_contents(file: &OwnedFd, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let read = rustix::io::pread(file, &mut bytes, 0).expect("pread");
    bytes.truncate(read);
    bytes
}

/// Waits for every completion and returns them in ticket order.
pub(super) fn graph_done<'e, S: KernelSource>(
    engine: &mut Engine<'e, S>,
    tickets: &[Ticket<'e, Running>],
) -> Vec<Completion<S>> {
    let mut done: Vec<Option<Completion<S>>> = tickets.iter().map(|_| None).collect();
    while let Some(completion) = engine.wait().expect("wait") {
        let at = tickets
            .iter()
            .position(|ticket| ticket.cookie() == completion.cookie)
            .and_then(|at| done.get_mut(at))
            .expect("a ticket of the graph");
        assert!(at.is_none(), "one completion per node");
        *at = Some(completion);
    }
    done.into_iter().map(|completion| completion.expect("every node completes")).collect()
}

pub(super) fn outcomes_of<S: KernelSource>(done: &[Completion<S>]) -> Vec<TerminalOutcome> {
    done.iter().map(|completion| completion.outcome).collect()
}

#[test]
fn file_write_sync_read() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let target = TargetDescriptor::Borrowed(file.as_fd());

        let ticket = engine
            .submit(SyscallOp::Write { target, buf: filled(b"hello, styx"), offset: Some(0) })
            .expect("submit write");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(11));
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

        let _ticket = engine.submit(SyscallOp::FsSync { target, data_only: true }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::FsSync);

        let _ticket = engine
            .submit(SyscallOp::Read { target, buf: IoBuf::new(Heap::new(64)), offset: Some(7) })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"styx");

        assert_eq!(engine.in_flight(), 0);
        assert!(engine.wait().expect("wait").is_none());
    });
}

#[test]
fn admission_control_pushes_back() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let capacity = engine.capacity();
        let op = |engine: &Engine<'_, Heap>| {
            if engine.active_backends() == POOL {
                read_op(file.as_fd().into(), 8)
            } else {
                SyscallOp::Timeout { duration: Duration::from_millis(1) }
            }
        };
        let (mut accepted, mut seen, mut rejections) = (Vec::new(), Vec::new(), 0);
        while accepted.len() < capacity * 8 {
            match engine.submit(op(engine)) {
                Ok(ticket) => accepted.push(ticket.cookie()),
                Err(rejected) => {
                    assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                    assert_eq!(engine.in_flight(), capacity);
                    rejections += 1;
                    seen.push(only(engine).cookie);
                }
            }
        }
        while let Some(done) = engine.wait().expect("wait") {
            seen.push(done.cookie);
        }
        assert!(rejections > 0);
        seen.sort_by_key(CompletionCookie::raw_value);
        accepted.sort_by_key(CompletionCookie::raw_value);
        assert_eq!(seen, accepted);
    });
}

/// A full engine still reports an operation no backend can take as
/// unsupported, not as "retry later".
#[test]
fn unsupported_wins_over_busy() {
    let config = config(POOL).with_capacity(1);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let file = scratch_file();
        let _held = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
        let rejected = engine
            .submit(SyscallOp::Timeout { duration: Duration::ZERO })
            .expect_err("the pool has no timers");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

#[test]
fn queued_operations_run_on_every_primary() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        let write = SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
        let ticket = engine.queue(write).expect("queue");
        assert_eq!(engine.in_flight(), 1, "accepted when queue returns");
        engine.flush().expect("flush");
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (ticket.cookie(), TerminalOutcome::Completed(4)));
    });
}

#[test]
fn registered_files() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        let _ticket = engine
            .submit(SyscallOp::Write { target: id.into(), buf: filled(b"charon"), offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(Heap::new(8)),
                offset: Some(0),
            })
            .expect("submit");
        core::assert_matches!(only(engine).done, Done::Read(ref buf) if buf.as_slice() == b"charon"
        );

        let _file = engine.unregister(id).expect("unregister");
        assert_eq!(engine.unregister(id).expect_err("gone").kind(), ErrorKind::BadDescriptor);
        let stale = engine.submit(read_op(id.into(), 8)).expect_err("stale registration");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// `register_as` hands a descriptor of another kind back, unchanged
/// and unregistered; one of its kind gets the typed id.
#[test]
fn registering_as_the_wrong_kind_hands_the_descriptor_back() {
    use std::os::fd::AsRawFd as _;

    use crate::resource::{Directory, Seekable};

    each(&ALL, |engine| {
        let file = scratch_file();
        let number = file.as_raw_fd();
        let (error, back) = engine.register_as::<Directory>(file).expect_err("not a directory");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(back.as_raw_fd(), number, "the same descriptor comes back");
        assert!(engine.files.iter().next().is_none(), "nothing stays registered");

        let id = engine.register_as::<Seekable>(back).expect("a regular file");
        let _ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(id).expect("unregister"));
    });
}

#[test]
fn a_reused_file_slot_reaches_the_new_file() {
    each(&ALL, |engine| {
        let (old, new) = (scratch_file(), scratch_file());
        let first = engine.register(old.try_clone().expect("dup")).expect("register");
        drop(engine.unregister(first).expect("unregister"));
        let second = engine.register(new.try_clone().expect("dup")).expect("register");
        assert_eq!(second.id().index, first.id().index, "the slot is reused");
        let _ticket = engine
            .submit(SyscallOp::Write { target: second.into(), buf: filled(b"x"), offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        assert_eq!(file_contents(&new, 1), b"x");
        assert_eq!(file_contents(&old, 1), b"");
    });
}

/// Several operations may be in flight on one registered descriptor.
#[test]
fn concurrent_operations_on_one_registered_descriptor() {
    each(&POLLERS, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let first = engine.submit(read_op(id.into(), 4)).expect("first");
        let second = engine.submit(read_op(id.into(), 4)).expect("second");
        assert!(engine.reap().is_none());

        std::io::Write::write_all(&mut &writer, b"abcdefgh").expect("write");
        let mut cookies = vec![only(engine).cookie, only(engine).cookie];
        cookies.sort_by_key(CompletionCookie::raw_value);
        let mut expected = vec![first.cookie(), second.cookie()];
        expected.sort_by_key(CompletionCookie::raw_value);
        assert_eq!(cookies, expected);
    });
}

/// A descriptor opened in the wrong direction fails instead of waiting
/// for a readiness that never comes.
#[test]
fn wrong_direction_fails() {
    each(&POLLERS, |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: reader.as_fd().into(),
                buf: filled(b"x"),
                offset: None,
            })
            .expect("submit");
        let error = only(engine).outcome.to_result().expect_err("read end is not writable");
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
    });
}

#[test]
fn drop_with_operations_in_flight_does_not_hang() {
    for backends in ALL {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let file = scratch_file();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            for _ in 0..2 {
                // Some backends refuse some of these; only the accepted ones matter.
                engine.submit(read_op(reader.as_fd().into(), 4096)).ok();
                engine.submit(read_op(file.as_fd().into(), 4096)).ok();
            }
            engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) }).ok();
            assert!(engine.in_flight() >= 2);
        })
        .expect("engine");
    }
}

#[test]
fn panic_inside_the_scope_does_not_hang() {
    for backends in ALL {
        let outcome = std::panic::catch_unwind(|| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let file = scratch_file();
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                engine.submit(read_op(reader.as_fd().into(), 64)).ok();
                engine.submit(read_op(file.as_fd().into(), 64)).ok();
                panic!("inside the scope");
            })
        });
        assert!(outcome.is_err(), "{backends:?}");
    }
}

#[test]
fn closing_a_pipe_end_reaches_the_other_end() {
    each(&ALL, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let _ticket =
            engine.submit(SyscallOp::Close { descriptor: writer.into() }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Close(None));
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut &reader, &mut rest).expect("end of stream");
        assert_eq!(rest, b"");
    });
}

#[test]
fn graphs_run_in_order() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let write = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(4)),
                    offset: Some(0),
                },
                &[write],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        assert_eq!(engine.in_flight(), 2, "the read waits in its slot");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(4); 2]);
        let Done::Read(buf) = &done[1].done else { panic!("a read") };
        // Started before the write completed, the read would see nothing.
        assert_eq!(buf.as_slice(), b"styx");
        assert!(engine.graphs.is_empty(), "the graph is forgotten");
    });
}

#[test]
fn a_join_waits_for_every_predecessor() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let first = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                &[],
            )?;
            let second = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"lete"), offset: Some(4) },
                &[],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(8)),
                    offset: Some(0),
                },
                &[first, second],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let done = graph_done(engine, &tickets);
        let Done::Read(buf) = &done[2].done else { panic!("a read") };
        assert_eq!(buf.as_slice(), b"styxlete");
    });
}

#[test]
fn a_short_read_ends_its_dependents() {
    each(&ALL, |engine| {
        let file = scratch_file();
        rustix::io::pwrite(&file, b"ab", 0).expect("pwrite");
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let read = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(4)),
                    offset: Some(0),
                },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                &[read],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(2), SKIPPED]);
        assert_eq!(file_contents(&file, 4), b"ab");
    });
}

#[test]
fn an_expired_timeout_ends_its_dependents() {
    each(&POLLERS, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let descriptor: OwnedFd = scratch_file();
        let graph = OpGraph::build(|g| {
            let wait = g.add(SyscallOp::Timeout { duration: Duration::from_millis(1) }, &[])?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                &[wait],
            )?;
            g.add(SyscallOp::Close { descriptor }, &[wait])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let mut done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(0), SKIPPED, SKIPPED]);
        assert!(file_contents(&file, 4).is_empty(), "the write never ran");
        // A close that never ran hands its descriptor back, open.
        let Done::Close(Some(back)) = done.remove(2).done else { panic!("not closed") };
        rustix::fs::fstat(&back).expect("still open");
    });
}

#[test]
fn cancelling_a_waiting_node_ends_it_and_its_descendants() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let write = |byte: &[u8], at| SyscallOp::Write {
            target: id.into(),
            buf: filled(byte),
            offset: Some(at),
        };
        let graph = OpGraph::build(|g| {
            let root_a = g.add(write(b"a", 0), &[])?;
            let root_b = g.add(write(b"d", 3), &[])?;
            let middle = g.add(write(b"b", 1), &[root_a, root_b])?;
            g.add(write(b"c", 2), &[middle])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("graph");
        // `middle` waits on a join, so it stays pending before any reap.
        let middle = tickets.remove(2);
        let middle = engine.cancel(middle).cookie();
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push((done.cookie, done.outcome));
        }
        assert_eq!(outcomes.len(), 4);
        for (cookie, outcome) in outcomes {
            let expected = if cookie == tickets[0].cookie() || cookie == tickets[1].cookie() {
                TerminalOutcome::Completed(1)
            } else {
                assert!(cookie == middle || cookie == tickets[2].cookie());
                SKIPPED
            };
            assert_eq!(outcome, expected);
        }
        assert_eq!(file_contents(&file, 4), b"a\0\0d");
    });
}

#[test]
fn rejected_graphs_come_back_intact() {
    let sizes = [9, 1];
    for backends in ALL {
        let config = config(backends).with_graphs(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = scratch_file();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let writes = |n| {
                OpGraph::build(|g| {
                    for at in 0..n {
                        let op = SyscallOp::Write {
                            target: id.into(),
                            buf: filled(b"x"),
                            offset: Some(at),
                        };
                        g.add(op, &[])?;
                    }
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph")
            };
            // Nine nodes, eight slots.
            let refused = engine.submit_graph(writes(sizes[0])).expect_err("too many");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(refused.graph.len(), 9);
            assert_eq!(engine.in_flight(), 0);
            // One graph at a time.
            let tickets = engine.submit_graph(writes(sizes[1])).expect("room");
            let refused = engine.submit_graph(writes(sizes[1])).expect_err("one graph");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(engine.in_flight(), 1);
            drop(graph_done(engine, &tickets));
            // A stale registration.
            let stale = engine.register(scratch_file()).expect("register");
            drop(engine.unregister(stale).expect("unregister"));
            let graph = OpGraph::build(|g| {
                let op =
                    SyscallOp::Write { target: stale.into(), buf: filled(b"x"), offset: Some(0) };
                g.add(op, &[])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let refused = engine.submit_graph(graph).expect_err("stale");
            assert_eq!(refused.error.kind(), ErrorKind::BadDescriptor);
            let [GraphOp::Syscall(SyscallOp::Write { buf, .. })] = refused.graph.ops() else {
                panic!("one write")
            };
            assert_eq!(buf.as_slice(), b"x");
            assert!(
                engine
                    .submit_graph(OpGraph::build(|_| Ok::<_, ()>(())).expect("empty"))
                    .expect("empty")
                    .is_empty()
            );
            assert!(engine.graphs.is_empty() && engine.in_flight() == 0);
        })
        .expect("engine");
    }
}

#[test]
fn a_waiting_node_keeps_its_registration() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let other = engine.register(scratch_file()).expect("register");
        let graph = OpGraph::build(|g| {
            let root = g.add(
                SyscallOp::Write { target: other.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                &[root],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        assert_eq!(engine.unregister(id).expect_err("waited on").kind(), ErrorKind::Busy);
        drop(graph_done(engine, &tickets));
        drop(engine.unregister(id).expect("let go"));
    });
}

#[test]
fn teardown_ends_waiting_nodes() {
    for backends in ALL {
        let file = scratch_file();
        let started = Instant::now();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let mut last = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[],
                )?;
                for at in 1..4 {
                    let op =
                        SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(at) };
                    last = g.add(op, &[last])?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let _tickets = engine.submit_graph(graph).expect("graph");
        })
        .expect("engine");
        assert!(started.elapsed() < Duration::from_secs(10), "{backends:?}");
        let outcome = std::panic::catch_unwind(|| {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register(file.try_clone().expect("dup")).expect("register");
                let write = |at| SyscallOp::Write {
                    target: id.into(),
                    buf: filled(b"c"),
                    offset: Some(at),
                };
                let graph = OpGraph::build(|g| {
                    let first = g.add(write(0), &[])?;
                    g.add(write(1), &[first])?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph");
                let _tickets = engine.submit_graph(graph).ok();
                panic!("inside the scope");
            })
        });
        assert!(outcome.is_err(), "{backends:?}");
    }
}

#[test]
fn opgraph_merges_linear_contiguous_chains_and_splits_short_outcomes() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");

        // 1. Contiguous Write -> Write -> Write merges and writes full data.
        let wg = OpGraph::build(|g| {
            let w0 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"char"), offset: Some(0) },
                &[],
            )?;
            let w1 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"on-"), offset: Some(4) },
                &[w0],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"vec"), offset: Some(7) },
                &[w1],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("wg");
        let wt = engine.submit_graph(wg).expect("submit wg");
        let wdone = graph_done(engine, &wt);
        assert_eq!(
            outcomes_of(&wdone),
            vec![
                TerminalOutcome::Completed(4),
                TerminalOutcome::Completed(3),
                TerminalOutcome::Completed(3),
            ]
        );
        assert_eq!(file_contents(&file, 10), b"charon-vec");

        // 2. Contiguous Read -> Read -> Read with short EOF distributes bytes sequentially.
        let rg = OpGraph::build(|g| {
            let r0 = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(5)),
                    offset: Some(0),
                },
                &[],
            )?;
            let r1 = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(8)),
                    offset: Some(5),
                },
                &[r0],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::new(Heap::new(4)),
                    offset: Some(13),
                },
                &[r1],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("rg");
        let rt = engine.submit_graph(rg).expect("submit rg");
        let mut rdone = graph_done(engine, &rt);
        assert_eq!(
            outcomes_of(&rdone),
            vec![
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(0),
            ]
        );
        let Done::Read(b2) = rdone.remove(2).done else { panic!("r2") };
        let Done::Read(b1) = rdone.remove(1).done else { panic!("r1") };
        let Done::Read(b0) = rdone.remove(0).done else { panic!("r0") };
        assert_eq!(b0.as_slice(), b"charo");
        assert_eq!(b1.as_slice(), b"n-vec");
        assert_eq!(b2.as_slice(), []);
    });
}

#[test]
fn opgraph_merges_long_chains_and_cancel_returns_buffers() {
    for &backends in &ALL {
        let cfg = Config::default().with_capacity(32).with_backends(backends);
        Engine::scope(&PCB, &cfg, |engine| {
            // 3. Long contiguous chain > MAX_IOV (18 nodes) chunks cleanly (16 + 2).
            let file2 = scratch_file();
            let id2 = engine.register(file2.try_clone().expect("dup")).expect("register");
            let long_w = OpGraph::build(|g| {
                let mut prev = g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"aa"), offset: Some(0) },
                    &[],
                )?;
                for idx in 1_u64..18 {
                    let ch = [b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0)); 2];
                    prev = g.add(
                        SyscallOp::Write {
                            target: id2.into(),
                            buf: filled(&ch),
                            offset: Some(idx * 2),
                        },
                        &[prev],
                    )?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("long_w");
            let lwt = engine.submit_graph(long_w).expect("submit long_w");
            let lwdone = graph_done(engine, &lwt);
            assert!(lwdone.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));

            let long_r = OpGraph::build(|g| {
                let mut prev = g.add(
                    SyscallOp::Read {
                        target: id2.into(),
                        buf: IoBuf::new(Heap::new(2)),
                        offset: Some(0),
                    },
                    &[],
                )?;
                for idx in 1_u64..18 {
                    prev = g.add(
                        SyscallOp::Read {
                            target: id2.into(),
                            buf: IoBuf::new(Heap::new(2)),
                            offset: Some(idx * 2),
                        },
                        &[prev],
                    )?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("long_r");
            let lrt = engine.submit_graph(long_r).expect("submit long_r");
            let reads_done = graph_done(engine, &lrt);
            assert!(reads_done.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));
            for (idx, item) in reads_done.into_iter().enumerate() {
                let Done::Read(buf) = item.done else { panic!("read") };
                let ch = b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0));
                assert_eq!(buf.as_slice(), &[ch, ch]);
            }

            // 4. Cancel on a merged vectored partner returns every buffer cleanly.
            let cancel_g = OpGraph::build(|g| {
                let w0 = g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"xy"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"zw"), offset: Some(2) },
                    &[w0],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("cancel_g");
            let mut ct = engine.submit_graph(cancel_g).expect("submit cancel_g");
            let _c = engine.cancel(ct.remove(0));
            let c1 = only(engine);
            let c2 = only(engine);
            core::assert_matches!(c1.done, Done::Write(_));
            core::assert_matches!(c2.done, Done::Write(_));
            assert!(engine.graphs.is_empty());
        })
        .expect("engine");
    }
}

/// A non-blocking, close-on-exec descriptor, as every created socket
/// must be.
pub(super) fn assert_socket_flags(fd: &OwnedFd) {
    let status = rustix::fs::fcntl_getfl(fd).expect("getfl");
    assert!(status.contains(rustix::fs::OFlags::NONBLOCK), "non-blocking");
    let flags = rustix::io::fcntl_getfd(fd).expect("getfd");
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "close-on-exec");
}

/// The descriptor a `Socket`, `Accept` or `OpenAt` created, checked for a clean
/// success that reports no byte count.
pub(super) fn created(completion: Completion<Heap>) -> OwnedFd {
    assert_eq!(completion.outcome, TerminalOutcome::Completed(0), "no fd number as a count");
    let fd = match completion.done {
        Done::Socket(fd) | Done::Accept(fd) | Done::OpenAt { file: fd, .. } => fd,
        Done::Read(_)
        | Done::ReadDirect(_)
        | Done::WriteDirect(_)
        | Done::Transfer(_)
        | Done::TransferBuffers { .. }
        | Done::Handoff
        | Done::MemAdvise(_)
        | Done::VmCommit
        | Done::VmDecommit
        | Done::MemMap
        | Done::MemUnmap
        | Done::Write(_)
        | Done::Recv(_)
        | Done::Send(_)
        | Done::SendZeroCopy(_)
        | Done::Connect
        | Done::Bind
        | Done::Listen
        | Done::Shutdown
        | Done::Close(_)
        | Done::Statx { .. }
        | Done::MkdirAt(_)
        | Done::UnlinkAt(_)
        | Done::RenameAt { .. }
        | Done::FsSync
        | Done::Fallocate
        | Done::Splice
        | Done::Tee
        | Done::CopyFileRange
        | Done::Timeout
        | Done::LinkTimeout
        | Done::SignalWait { .. }
        | Done::ResolveDns { .. }
        | Done::Readv(_)
        | Done::Writev(_)
        | Done::ReadvDirect(_)
        | Done::WritevDirect(_) => None,
    };
    let fd = fd.expect("a created descriptor");
    assert_socket_flags(&fd);
    fd
}

pub(super) fn new_socket(engine: &mut Engine<'_, Heap>) -> OwnedFd {
    let _ticket = engine
        .submit(SyscallOp::Socket {
            domain: SocketDomain::Ipv4,
            kind: SocketType::Stream,
            setup: None,
        })
        .expect("submit");
    created(only(engine))
}

pub(super) fn listener() -> (std::net::TcpListener, core::net::SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let address = listener.local_addr().expect("address");
    (listener, address)
}

pub(super) fn nonblocking(fd: &OwnedFd) -> bool {
    rustix::fs::fcntl_getfl(fd).expect("flags").contains(rustix::fs::OFlags::NONBLOCK)
}

pub(super) fn stream_socket() -> OwnedFd {
    use rustix::net::{AddressFamily, SocketType};
    rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("socket")
}

/// Registration sets the mode the primary needs and puts back the one
/// it found (decision 38): a readiness driver gets blocking sockets
/// non-blocking, so `Accept` and `Connect` run where they were
/// refused before; io_uring and the pool leave the mode alone.
/// `unregister` and the end of the scope restore it, as a duplicate
/// the caller kept shows.
#[test]
fn registration_sets_and_restores_the_blocking_mode() {
    use std::net::{TcpListener, TcpStream};

    for backends in ALL {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("address");
            let listener: OwnedFd = listener.into();
            let kept = listener.try_clone().expect("dup");
            assert!(!nonblocking(&kept));
            let id = engine.register(listener).expect("register");
            assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
            if engine.supports(SyscallOpKind::Accept) {
                let _ticket = engine
                    .submit(SyscallOp::Accept { target: id.into(), setup: None })
                    .expect("submit");
                let _client = TcpStream::connect(address).expect("connect");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
            drop(engine.unregister(id).expect("unregister"));
            assert!(!nonblocking(&kept), "unregister restores the mode");

            // Already non-blocking: nothing to undo.
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("socket");
            rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
            let kept_socket = socket.try_clone().expect("dup");
            let id = engine.register(socket).expect("register");
            drop(engine.unregister(id).expect("unregister"));
            assert!(nonblocking(&kept_socket), "a mode it did not set stays");

            // Still registered when the scope ends.
            let server = TcpListener::bind("127.0.0.1:0").expect("bind");
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("socket");
            let kept_socket = socket.try_clone().expect("dup");
            let id = engine.register(socket).expect("register");
            if engine.supports(SyscallOpKind::Connect) {
                let address = server.local_addr().expect("address");
                let _ticket = engine
                    .submit(SyscallOp::Connect { target: id.into(), address })
                    .expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
            assert_eq!(nonblocking(&kept_socket), readiness);
            kept_socket
        })
        .map(|kept| assert!(!nonblocking(&kept), "the scope's end restores the mode"))
        .expect("engine");
    }
}

/// Registrations of one socket share its mode, which belongs to the
/// open file description: duplicates in one engine, or in two
/// engines on one block. It is restored only when the last of them
/// lets go, by `unregister` or the end of a scope (journal
/// `COMPLETION-ENGINE:0108`), and a mode charon did not set is never
/// cleared.
#[test]
fn a_shared_socket_keeps_its_mode_until_the_last_registration_goes() {
    for backends in ALL {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        for first_goes_first in [true, false] {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let socket = stream_socket();
                let kept = socket.try_clone().expect("dup");
                let other = socket.try_clone().expect("dup");
                let first = engine.register(socket).expect("register");
                let second = engine.register(other).expect("register");
                assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                let (early, late) =
                    if first_goes_first { (first, second) } else { (second, first) };
                drop(engine.unregister(early).expect("unregister"));
                assert_eq!(nonblocking(&kept), readiness, "another registration remains");
                drop(engine.unregister(late).expect("unregister"));
                assert!(!nonblocking(&kept), "the last one restores the mode");
            })
            .expect("engine");
        }

        Engine::<Heap>::scope(&PCB, &config(backends), |outer| {
            let socket = stream_socket();
            let kept = socket.try_clone().expect("dup");
            let [first, second] = [(); 2].map(|()| socket.try_clone().expect("dup"));
            let id = outer.register(socket).expect("register");
            Engine::<Heap>::scope(&PCB, &config(backends), |inner| {
                let id = inner.register(first).expect("register");
                drop(inner.unregister(id).expect("unregister"));
                assert_eq!(nonblocking(&kept), readiness, "the other engine's remains");
                // Still registered when the inner scope ends.
                inner.register(second).expect("register");
            })
            .expect("engine");
            assert_eq!(nonblocking(&kept), readiness, "the inner scope's end leaves it");
            drop(outer.unregister(id).expect("unregister"));
            assert!(!nonblocking(&kept), "the last one restores the mode");
        })
        .expect("engine");

        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let socket = stream_socket();
            rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
            let kept = socket.try_clone().expect("dup");
            let other = socket.try_clone().expect("dup");
            let first = engine.register(socket).expect("register");
            let second = engine.register(other).expect("register");
            drop(engine.unregister(first).expect("unregister"));
            drop(engine.unregister(second).expect("unregister"));
            assert!(nonblocking(&kept), "a mode charon did not set stays");
        })
        .expect("engine");
    }
}

/// A borrowed `Accept` in flight on a readiness primary counts like
/// a registration: letting go of the registration that made the
/// socket non-blocking leaves it so until the accept ends, so `accept`
/// never runs on a blocking socket. (On the registered id, the
/// accept keeps `unregister` `Busy` instead.) io_uring changes no
/// mode at all.
#[test]
fn an_accept_in_flight_keeps_its_socket_non_blocking() {
    for backends in POLLERS {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let kept = OwnedFd::from(listener.try_clone().expect("dup"));
            let id = engine.register(OwnedFd::from(listener)).expect("register");
            assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
            let ticket = engine
                .submit(SyscallOp::Accept { target: kept.as_fd().into(), setup: None })
                .expect("submit");
            drop(engine.unregister(id).expect("unregister"));
            assert_eq!(nonblocking(&kept), readiness, "the accept still needs it");
            let _canceling = engine.cancel(ticket);
            core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
            assert!(!nonblocking(&kept), "the accept's end restores the mode");
        })
        .expect("engine");
    }
}

#[test]
fn a_refused_connect_fails() {
    each(&POLLERS, |engine| {
        // A port that was just free: nothing listens on it any more.
        let address = listener().1;
        let client = new_socket(engine);
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address })
            .expect("connect");
        let outcome = only(engine).outcome;
        core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::ConnectionRefused
            ,
            "{outcome:?}"
        );
    });
}

/// A staged connect is prepared at a later kernel entry, so its
/// address must live in the engine, not on the caller's stack. Also
/// covers registered targets for every new socket operation.
#[test]
fn staged_connects_on_registered_sockets() {
    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let listening = engine.register(listener).expect("register listener");
        let client = new_socket(engine);
        let client = engine.register(client).expect("register client");
        let _connect =
            engine.queue(SyscallOp::Connect { target: client.into(), address }).expect("queue");
        let accept = engine
            .submit(SyscallOp::Accept { target: listening.into(), setup: None })
            .expect("accept");
        let mut server = None;
        while let Some(done) = engine.wait().expect("wait") {
            if done.cookie == accept.cookie() {
                server = Some(created(done));
            } else {
                assert_eq!(done.outcome, TerminalOutcome::Completed(0), "connected");
            }
        }
        let server = server.expect("accepted");
        let _shutdown = engine
            .submit(SyscallOp::Shutdown { target: client.into(), how: std::net::Shutdown::Both })
            .expect("shutdown");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(server);
    });
}

/// A connect that fails at once (wrong address family) is a
/// completion, not a rejection, on readiness backends too.
#[test]
fn an_immediately_failing_connect_completes() {
    each(&POLLERS, |engine| {
        let client = new_socket(engine);
        let address = core::net::SocketAddr::from((core::net::Ipv6Addr::LOCALHOST, 9));
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address })
            .expect("accepted, then failed");
        let outcome = only(engine).outcome;
        core::assert_matches!(outcome, TerminalOutcome::Failed { .. }, "{outcome:?}");
    });
}

#[test]
fn a_cancelled_accept_leaves_the_listener_working() {
    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::Accept(None), "{:?}", done.done);

        let _client = std::net::TcpStream::connect(address).expect("connect");
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        drop(created(only(engine)));
    });
}

#[test]
fn the_pool_creates_and_shuts_down_sockets() {
    each(&[POOL], |engine| {
        drop(new_socket(engine));
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let _shutdown = engine
            .submit(SyscallOp::Shutdown {
                target: left.as_fd().into(),
                how: std::net::Shutdown::Write,
            })
            .expect("shutdown");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut &right, &mut rest).expect("end of stream");
        assert_eq!(rest, b"");
        // Waiting for a connection could block a worker forever.
        let rejected = engine
            .submit(SyscallOp::Accept { target: left.as_fd().into(), setup: None })
            .expect_err("no backend");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// Negative control: the pool takes no sockets, since they can block
/// forever.
#[test]
fn the_pool_takes_no_sockets() {
    each(&[POOL], |engine| {
        let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let rejected = engine
            .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"x") })
            .expect_err("no backend");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Send { .. }, "comes back intact");
    });
}
