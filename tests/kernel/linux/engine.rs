use core::time::Duration;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Instant;

use super::*;
use crate::buf::{Heap, OpaqueSource};
use crate::resource::Directory;
use core::num::NonZeroU64;
use std::fs::File;
use std::os::unix::fs::FileExt;

use crate::op::{Allocation, Disposition, FileAccess, SocketDomain, SocketType, UnlinkKind};
use crate::options::SocketSetup;
use crate::state::{KernelOnly, ReadOnly, Unsubmitted};
use crate::sys::{Start, Wait};

use super::unix_tests::*;

/// Held by each test that pins a `STALLED_LEN` zero-copy buffer.
/// The pages count against `RLIMIT_MEMLOCK`, 8 MiB on GitHub's hosted
/// runners: two such tests at once already meet it, and the send
/// fails with `LimitReached` instead of stalling.
static PINNING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the other tests that pin a stalled zero-copy buffer.
fn pinning() -> std::sync::MutexGuard<'static, ()> {
    // A test that panicked while holding it released its pages all
    // the same.
    PINNING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn memfd() -> OwnedFd {
    rustix::fs::memfd_create("charon-test", rustix::fs::MemfdFlags::CLOEXEC).expect("memfd")
}

fn device(path: &str) -> File {
    File::options().read(true).write(true).open(path).expect(path)
}

/// `path`, registered: only registered devices are classified inline.
fn registered_device<'e, S: KernelSource>(engine: &mut Engine<'e, S>, path: &str) -> Resource<'e> {
    engine.register(device(path)).expect("register")
}

#[test]
fn proven_devices_run_inline() {
    each(&with_inline(), |engine| {
        let null = registered_device(engine, "/dev/null");
        let ticket = engine
            .submit(SyscallOp::Write { target: null.into(), buf: filled(b"lethe"), offset: None })
            .expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
        // Finished already; cancelling reports the real result.
        let _canceling = engine.cancel(ticket);
        let done = engine.reap().expect("finished during submit");
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));

        let zero = registered_device(engine, "/dev/zero");
        let ticket = engine.submit(read_op(zero.into(), 16)).expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
        let done = engine.reap().expect("finished during submit");
        assert_eq!(done.outcome, TerminalOutcome::Completed(16));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), [0; 16]);

        let timeout =
            engine.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect("submit");
        assert_eq!(engine.backend_of(timeout.cookie()), Some(Backend::Inline));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn inline_failures_are_completions() {
    each(&with_inline(), |engine| {
        let full = registered_device(engine, "/dev/full");
        let ticket = engine
            .submit(SyscallOp::Write { target: full.into(), buf: filled(b"x"), offset: None })
            .expect("accepted: the failure is the operation's result");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
        let done = engine.reap().expect("finished during submit");
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("/dev/full accepted a write: {:?}", done.outcome)
        };
        assert_eq!(error.os_code(), rustix::io::Errno::NOSPC.raw_os_error());
        assert_eq!(effect, FailureEffect::NoEffect);
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"x");
    });
}

/// Negative controls: what is not proven bounded is offered onwards.
#[test]
fn unproven_work_is_not_inline() {
    each(&with_inline(), |engine| {
        let not_inline = |engine: &Engine<'_, Heap>, ticket: &Ticket<'_, Running>| {
            assert_ne!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
        };
        // A pipe can block.
        let (_reader, writer) = std::io::pipe().expect("pipe");
        if let Ok(ticket) = engine.submit(SyscallOp::Write {
            target: writer.as_fd().into(),
            buf: filled(b"x"),
            offset: None,
        }) {
            not_inline(engine, &ticket);
        }
        // An unknown character device declines, even a harmless one.
        let urandom = File::open("/dev/urandom").expect("/dev/urandom");
        let urandom = engine.register(urandom).expect("register");
        if let Ok(ticket) = engine.submit(read_op(urandom.into(), 8)) {
            not_inline(engine, &ticket);
        }
        // A proven device, but borrowed: never probed, so not proven.
        let null = device("/dev/null");
        if let Ok(ticket) = engine.submit(SyscallOp::Write {
            target: null.as_fd().into(),
            buf: filled(b"x"),
            offset: None,
        }) {
            not_inline(engine, &ticket);
        }
        // A regular file is storage, not a proven device.
        let file = memfd();
        let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("pool or ring");
        not_inline(engine, &ticket);
        // Too large to copy on the engine's thread.
        let zero = registered_device(engine, "/dev/zero");
        let big = usize_from(crate::inline::MAX_BYTES) + 1;
        if let Ok(ticket) = engine.submit(read_op(zero.into(), big)) {
            not_inline(engine, &ticket);
        }
        // A timeout that has to wait.
        if let Ok(ticket) = engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
        {
            not_inline(engine, &ticket);
        }
        while engine.wait().expect("wait").is_some() {}
    });
}

#[test]
fn inline_is_used_only_when_allowed() {
    each(&[URING], |engine| {
        let null = registered_device(engine, "/dev/null");
        let ticket = engine
            .submit(SyscallOp::Write { target: null.into(), buf: filled(b"x"), offset: None })
            .expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
    });
}

#[test]
fn remote_outlives_its_engine() {
    let remote =
        Engine::<Heap>::scope(&PCB, &config(URING), |engine| engine.remote()).expect("engine");
    remote.wake(); // reaches a notifier nobody waits on
}

/// Maps only where the kernel names mappings, by default
/// (`maps_need_names_or_q7`).
#[test]
#[expect(clippy::too_many_lines, reason = "one expected kind list per primary")]
fn supported_kinds_follow_the_active_backends() {
    use SyscallOpKind as K;
    // Everything each primary routes, so a stranded or newly routed
    // kind fails here.
    let expected: [(BackendMask, &[SyscallOpKind]); 3] = [
        (
            URING,
            &[
                K::Read,
                K::Write,
                K::Readv,
                K::Writev,
                K::ReadDirect,
                K::WriteDirect,
                K::ReadvDirect,
                K::WritevDirect,
                K::FsSync,
                K::Fallocate,
                K::OpenAt,
                K::Close,
                K::Statx,
                K::UnlinkAt,
                K::RenameAt,
                K::MkdirAt,
                K::Truncate,
                K::SymlinkAt,
                K::LinkAt,
                K::FileAdvise,
                K::SyncFileRange,
                K::GetXattr,
                K::SetXattr,
                K::FGetXattr,
                K::FSetXattr,
                K::I2cControl,
                K::WatchVnode,
                K::PollReady,
                K::FenceWait,
                K::Socket,
                K::Accept,
                K::AcceptMultishot,
                K::Connect,
                K::Bind,
                K::Listen,
                K::Send,
                K::SendMsg,
                K::Recv,
                K::RecvMsg,
                K::SendZeroCopy,
                K::SendMsgZeroCopy,
                K::SendHandles,
                K::RecvHandles,
                K::Shutdown,
                K::Splice,
                K::Tee,
                K::CopyFileRange,
                K::MemCopy,
                K::Transfer,
                K::MemAdvise,
                K::VmCommit,
                K::VmDecommit,
                K::MemMap,
                K::MemUnmap,
                K::Timeout,
                K::LinkTimeout,
                K::SignalWait,
                K::Pipe,
                K::WaitChild,
                K::Spawn,
                K::FutexWait,
                K::FutexWake,
                K::RawFcntl,
                K::RawUringCmd,
                #[cfg(feature = "crypto")]
                K::AeadEncrypt,
                #[cfg(feature = "crypto")]
                K::AeadDecrypt,
                #[cfg(feature = "crypto")]
                K::Hash,
                #[cfg(feature = "compression")]
                K::Compress,
                #[cfg(feature = "compression")]
                K::Decompress,
                #[cfg(feature = "checksum")]
                K::Checksum,
                #[cfg(feature = "crypto")]
                K::Mac,
                #[cfg(feature = "crypto")]
                K::Kdf,
                #[cfg(feature = "crypto")]
                K::Sign,
                #[cfg(feature = "crypto")]
                K::Verify,
                #[cfg(feature = "crypto")]
                K::KeyExchange,
                #[cfg(feature = "crypto")]
                K::AsymmetricSeal,
                #[cfg(feature = "crypto")]
                K::AsymmetricOpen,
            ],
        ),
        // fsync and fallocate are not readiness operations; the pool
        // provides them, the path operations and file-range copies.
        (
            EPOLL,
            &[
                K::Read,
                K::Write,
                K::Readv,
                K::Writev,
                K::ReadDirect,
                K::WriteDirect,
                K::ReadvDirect,
                K::WritevDirect,
                K::FsSync,
                K::Fallocate,
                K::OpenAt,
                K::Close,
                K::Statx,
                K::UnlinkAt,
                K::RenameAt,
                K::MkdirAt,
                K::Truncate,
                K::SymlinkAt,
                K::LinkAt,
                K::FileAdvise,
                K::SyncFileRange,
                K::GetXattr,
                K::SetXattr,
                K::FGetXattr,
                K::FSetXattr,
                K::I2cControl,
                K::WatchVnode,
                K::PollReady,
                K::FenceWait,
                K::Socket,
                K::Accept,
                K::AcceptMultishot,
                K::Connect,
                K::Bind,
                K::Send,
                K::SendMsg,
                K::Recv,
                K::RecvMsg,
                K::SendHandles,
                K::RecvHandles,
                K::Shutdown,
                K::Splice,
                K::Tee,
                K::CopyFileRange,
                K::MemCopy,
                K::Transfer,
                K::MemAdvise,
                K::VmCommit,
                K::VmDecommit,
                K::MemMap,
                K::MemUnmap,
                K::Timeout,
                K::SignalWait,
                K::Pipe,
                K::WaitChild,
                K::Spawn,
                K::FutexWake,
                K::RawFcntl,
                #[cfg(feature = "crypto")]
                K::AeadEncrypt,
                #[cfg(feature = "crypto")]
                K::AeadDecrypt,
                #[cfg(feature = "crypto")]
                K::Hash,
                #[cfg(feature = "compression")]
                K::Compress,
                #[cfg(feature = "compression")]
                K::Decompress,
                #[cfg(feature = "checksum")]
                K::Checksum,
                #[cfg(feature = "crypto")]
                K::Mac,
                #[cfg(feature = "crypto")]
                K::Kdf,
                #[cfg(feature = "crypto")]
                K::Sign,
                #[cfg(feature = "crypto")]
                K::Verify,
                #[cfg(feature = "crypto")]
                K::KeyExchange,
                #[cfg(feature = "crypto")]
                K::AsymmetricSeal,
                #[cfg(feature = "crypto")]
                K::AsymmetricOpen,
            ],
        ),
        (
            POOL,
            &[
                K::Read,
                K::Write,
                K::Readv,
                K::Writev,
                K::ReadDirect,
                K::WriteDirect,
                K::ReadvDirect,
                K::WritevDirect,
                K::FsSync,
                K::Fallocate,
                K::OpenAt,
                K::Close,
                K::Statx,
                K::UnlinkAt,
                K::RenameAt,
                K::MkdirAt,
                K::Truncate,
                K::SymlinkAt,
                K::LinkAt,
                K::FileAdvise,
                K::SyncFileRange,
                K::GetXattr,
                K::SetXattr,
                K::FGetXattr,
                K::FSetXattr,
                K::I2cControl,
                K::Socket,
                K::Bind,
                K::Shutdown,
                K::CopyFileRange,
                K::MemCopy,
                K::Transfer,
                K::MemAdvise,
                K::VmCommit,
                K::VmDecommit,
                K::MemMap,
                K::MemUnmap,
                K::Pipe,
                K::Spawn,
                K::FutexWake,
                K::RawFcntl,
                #[cfg(feature = "crypto")]
                K::AeadEncrypt,
                #[cfg(feature = "crypto")]
                K::AeadDecrypt,
                #[cfg(feature = "crypto")]
                K::Hash,
                #[cfg(feature = "compression")]
                K::Compress,
                #[cfg(feature = "compression")]
                K::Decompress,
                #[cfg(feature = "checksum")]
                K::Checksum,
                #[cfg(feature = "crypto")]
                K::Mac,
                #[cfg(feature = "crypto")]
                K::Kdf,
                #[cfg(feature = "crypto")]
                K::Sign,
                #[cfg(feature = "crypto")]
                K::Verify,
                #[cfg(feature = "crypto")]
                K::KeyExchange,
                #[cfg(feature = "crypto")]
                K::AsymmetricSeal,
                #[cfg(feature = "crypto")]
                K::AsymmetricOpen,
            ],
        ),
    ];
    for (backends, kinds) in expected {
        each(&[backends], |engine| {
            // `Listen` needs Linux 6.11, and the pool does not listen.
            let names = |kind: &K| {
                (*kind != K::MemMap || crate::sys::os::names())
                    && (*kind != K::Listen || engine.uring_runs(K::Listen))
            };
            let supported: heapless::Vec<_, { K::COUNT }> =
                K::ALL.into_iter().filter(|&kind| engine.supports(kind)).collect();
            let kinds = kinds.iter().copied().filter(names);
            assert!(supported.iter().copied().eq(kinds), "{backends:?}: {supported:?}");
        });
    }
}

const fn allocate<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    offset: u64,
    len: u64,
    mode: Allocation,
) -> SyscallOp<'e, 'fd, Heap> {
    let len = NonZeroU64::new(len).expect("non-zero");
    SyscallOp::Fallocate { target, offset, len, mode }
}

const fn splice<'e, 'fd>(
    from: TargetDescriptor<'e, 'fd>,
    from_offset: Option<u64>,
    to: TargetDescriptor<'e, 'fd>,
    to_offset: Option<u64>,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Splice { from, from_offset, to, to_offset, len: 16 }
}

#[test]
fn fallocate_reserves_and_punches_holes() {
    each(&ALL, |engine| {
        let file = File::from(memfd());
        put(&file, b"hello, styx");
        let target = TargetDescriptor::Borrowed(file.as_fd());
        let size = || file.metadata().expect("metadata").len();

        let _ticket =
            engine.submit(allocate(target, 0, 4096, Allocation::Reserve)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Fallocate);
        assert_eq!(size(), 4096, "grown to cover the range");

        let _ticket = engine
            .submit(allocate(target, 4096, 4096, Allocation::ReserveKeepSize))
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert_eq!(size(), 4096, "size kept");

        let _ticket = engine.submit(allocate(target, 0, 5, Allocation::PunchHole)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let mut start = [0xff_u8; 11];
        file.read_exact_at(&mut start, 0).expect("read");
        assert_eq!(&start, b"\0\0\0\0\0, styx");
        assert_eq!(size(), 4096, "size kept");
    });
}

#[test]
fn fallocate_failures_are_uncertain() {
    each(&ALL, |engine| {
        // Read-only: every backend reaches the kernel, which refuses.
        let file = File::open("/proc/self/exe").expect("open");
        let _ticket = engine
            .submit(allocate(file.as_fd().into(), 0, 1, Allocation::Reserve))
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("read-only, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(effect, FailureEffect::Uncertain);
    });
}

#[test]
fn fallocate_rejects_ranges_past_i64() {
    each(&ALL, |engine| {
        let file = memfd();
        let at_limit = 0_u64.wrapping_sub(1) >> 1_u32;
        for (offset, len) in [(at_limit, 1), (1, at_limit), (u64::MAX, 1)] {
            let rejected = engine
                .submit(allocate(file.as_fd().into(), offset, len, Allocation::Reserve))
                .expect_err("past i64::MAX");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(
                rejected.op,
                SyscallOp::Fallocate { offset: o, len: l, .. } if o == offset && l.get() == len
            );
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn splice_moves_between_files_and_pipes() {
    each(&[URING], |engine| {
        let source = File::from(memfd());
        put(&source, b"hello, styx");
        let sink = File::from(memfd());
        let (reader, writer) = std::io::pipe().expect("pipe");

        // From a file at an offset into a pipe.
        let _ticket = engine
            .submit(splice(source.as_fd().into(), Some(7), writer.as_fd().into(), None))
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Splice);

        // From the pipe into a file at an offset.
        let _ticket = engine
            .submit(splice(reader.as_fd().into(), None, sink.as_fd().into(), Some(2)))
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let mut moved = [0xff_u8; 6];
        sink.read_exact_at(&mut moved, 0).expect("read");
        assert_eq!(&moved, b"\0\0styx");

        // Neither end a pipe: the kernel refuses, and nothing moved.
        let _ticket = engine
            .submit(splice(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0)))
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("no pipe, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(effect, FailureEffect::NoEffect);
    });
}

#[test]
fn tee_copies_without_consuming() {
    each(&[URING], |engine| {
        let (a_reader, a_writer) = std::io::pipe().expect("pipe");
        let (b_reader, b_writer) = std::io::pipe().expect("pipe");
        let (c_reader, c_writer) = std::io::pipe().expect("pipe");
        put(&a_writer, b"obol");

        let _ticket = engine
            .submit(SyscallOp::Tee {
                from: a_reader.as_fd().into(),
                to: b_writer.as_fd().into(),
                len: 16,
            })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Tee);

        // The bytes are still in the first pipe: a splice from pipe to
        // pipe takes them.
        let _ticket = engine
            .submit(splice(a_reader.as_fd().into(), None, c_writer.as_fd().into(), None))
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(take(&b_reader), b"obol");
        assert_eq!(take(&c_reader), b"obol");
    });
}

/// The kernel looks a splice's input up only when the splice runs,
/// after `submit` has returned; the driver's own reference keeps it.
#[test]
fn splice_input_may_be_closed_once_submitted() {
    each(&[URING], |engine| {
        let (a_reader, a_writer) = std::io::pipe().expect("pipe");
        let (b_reader, b_writer) = std::io::pipe().expect("pipe");
        let ticket = engine
            .submit(splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None))
            .expect("submit");
        drop(a_reader);

        put(&a_writer, b"lethe");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        assert_eq!(take(&b_reader), b"lethe");
    });
}

#[test]
fn splice_between_registered_files() {
    each(&[URING], |engine| {
        let source = memfd();
        put(&source, b"charon");
        let (reader, writer) = std::io::pipe().expect("pipe");
        let source = engine.register(source).expect("register");
        let writer = engine.register(writer).expect("register");
        let _ticket =
            engine.submit(splice(source.into(), Some(0), writer.into(), None)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        assert_eq!(take(&reader), b"charon");
    });
}

#[test]
fn cancelled_splice_moves_nothing() {
    // Cancelled at once, and after a worker thread has blocked in it,
    // which the kernel ends with `EINTR`.
    for wait in [Duration::ZERO, Duration::from_millis(50)] {
        each(&[URING], |engine| {
            let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
            let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
            let ticket = engine
                .submit(splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None))
                .expect("submit");
            thread::sleep(wait);
            assert!(engine.reap().is_none());
            let _canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            core::assert_matches!(done.done, Done::Splice);
        });
    }
}

const fn copy<'e, 'fd>(
    from: TargetDescriptor<'e, 'fd>,
    from_offset: Option<u64>,
    to: TargetDescriptor<'e, 'fd>,
    to_offset: Option<u64>,
    len: u32,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::CopyFileRange { from, from_offset, to, to_offset, len }
}

/// A file's current position.
fn position(fd: impl AsFd) -> u64 {
    rustix::fs::seek(fd, rustix::fs::SeekFrom::Current(0)).expect("seek")
}

#[test]
fn copy_file_range_copies_at_offsets_and_positions() {
    each(&ALL, |engine| {
        let source = File::from(memfd());
        put(&source, b"hello, styx");
        rustix::fs::seek(&source, rustix::fs::SeekFrom::Start(0)).expect("seek");
        let sink = File::from(memfd());
        let (from, to) = (source.as_fd().into(), sink.as_fd().into());

        // At offsets: neither position moves.
        let _ticket = engine.submit(copy(from, Some(7), to, Some(2), 64)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "up to end of input");
        core::assert_matches!(done.done, Done::CopyFileRange);
        assert_eq!((position(&source), position(&sink)), (0, 0));

        // At each file's position, which advances.
        let _ticket = engine.submit(copy(from, None, to, None, 2)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
        assert_eq!((position(&source), position(&sink)), (2, 2));
        let mut copied = [0_u8; 6];
        sink.read_exact_at(&mut copied, 0).expect("read");
        assert_eq!(&copied, b"hestyx");

        // At end of input.
        let _ticket = engine.submit(copy(from, Some(11), to, None, 8)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn copy_file_range_between_registered_files() {
    each(&ALL, |engine| {
        let source = memfd();
        put(&source, b"charon");
        let sink = File::from(memfd());
        let from = engine.register(source).expect("register");
        let to = engine.register(OwnedFd::from(sink.try_clone().expect("dup"))).expect("register");
        let _ticket =
            engine.submit(copy(from.into(), Some(0), to.into(), Some(0), 6)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        let mut copied = [0_u8; 6];
        sink.read_exact_at(&mut copied, 0).expect("read");
        assert_eq!(&copied, b"charon");
    });
}

#[test]
fn copy_file_range_failures_are_uncertain() {
    each(&ALL, |engine| {
        let source = memfd();
        put(&source, b"x");
        // Read-only: the pool reaches the kernel, which refuses.
        let sink = File::open("/proc/self/exe").expect("open");
        let _ticket = engine
            .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 1))
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("read-only, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(effect, FailureEffect::Uncertain);
    });
}

#[test]
fn copy_file_range_reports_crossing_file_systems() {
    each(&ALL, |engine| {
        // A memfd lives on the kernel's internal shmem mount; `/dev/shm`
        // is a tmpfs of its own, which has no cross-device copy.
        let source = memfd();
        put(&source, b"x");
        let path = format!("/dev/shm/charon-copy-{}", std::process::id());
        let sink = File::create_new(&path).expect("create");
        std::fs::remove_file(&path).expect("unlink");
        let _ticket = engine
            .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 1))
            .expect("submit");
        let TerminalOutcome::Failed { error, .. } = only(engine).outcome else {
            panic!("copied across file systems")
        };
        assert_eq!(error.kind(), ErrorKind::CrossesDevices);
    });
}

#[test]
fn copying_across_filesystems_is_positional_and_can_complete_short() {
    let config = config(POOL).with_quirks(Quirks::COPY_ACROSS_FILESYSTEMS);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let source = memfd();
        let input = vec![b'x'; 32 * 1024];
        put(&source, &input);
        let path = format!("/dev/shm/charon-copy-opt-in-{}", std::process::id());
        let sink = File::options().read(true).write(true).create_new(true).open(&path).expect("create");
        std::fs::remove_file(&path).expect("unlink");
        let before = rustix::fs::seek(&source, rustix::fs::SeekFrom::Start(3)).expect("position");
        let _ticket = engine.submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 32 * 1024)).expect("copy");
        let TerminalOutcome::Completed(n) = only(engine).outcome else { panic!("copy failed") };
        assert_eq!(n, 16 * 1024);
        let mut copied = vec![0; usize_from(n)];
        sink.read_exact_at(&mut copied, 0).expect("read copied range");
        assert_eq!(copied, input.get(..usize_from(n)).expect("copied range"));
        assert_eq!(rustix::fs::seek(&source, rustix::fs::SeekFrom::Current(0)), Ok(before));
        assert_eq!(rustix::fs::seek(&sink, rustix::fs::SeekFrom::Current(0)), Ok(0));
        let _ticket = engine.submit(copy(source.as_fd().into(), None, sink.as_fd().into(), Some(0), 1)).expect("copy");
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::CrossesDevices);
        assert!(engine.wait().expect("wait").is_none());
    }).expect("engine");
}

#[test]
fn copy_file_range_takes_no_pipe() {
    each(&ALL, |engine| {
        // A pipe could wait forever, so the pool declines it and no
        // other backend copies file ranges.
        let file = memfd();
        let (reader, writer) = std::io::pipe().expect("pipe");
        let (file, reader, writer) =
            (file.as_fd().into(), reader.as_fd().into(), writer.as_fd().into());
        for (from, to) in [(reader, file), (file, writer)] {
            let rejected = engine
                .submit(copy(from, Some(0), to, Some(0), 16))
                .expect_err("no backend takes it");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::CopyFileRange { len: 16, .. });
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn copy_file_range_rejects_offsets_past_i64() {
    each(&ALL, |engine| {
        let file = memfd();
        let past = 1_u64 << 63_u32;
        for (from_offset, to_offset) in [(Some(past), Some(0)), (None, Some(u64::MAX))] {
            let fd = file.as_fd().into();
            let rejected =
                engine.submit(copy(fd, from_offset, fd, to_offset, 1)).expect_err("past i64::MAX");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(
                rejected.op,
                SyscallOp::CopyFileRange { from_offset: f, to_offset: t, .. }
                    if f == from_offset && t == to_offset
            );
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

/// Each cell lowers to its endpoint operation (either one direct
/// request or a two-step bounce plan), by the endpoints' kinds, what
/// carries a stream's bytes, and active kernel copy/splice support.
#[test]
fn transfer_lowers_by_kind_and_medium() {
    use crate::resource::{Seekable, Sequential};
    use SyscallOpKind as K;
    each(&[EPOLL], |engine| {
        let file = engine.register_as::<Seekable>(memfd()).expect("file");
        let other = engine.register_as::<Seekable>(memfd()).expect("file");
        let (reader, writer) = std::io::pipe().expect("pipe");
        let pipe_in = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
        let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
        let peer = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");
        let null = File::open("/dev/null").expect("/dev/null");
        let device = engine.register_as::<Sequential>(OwnedFd::from(null)).expect("reg");

        let buffer = || Endpoint::<Heap>::Buffer(IoBuf::try_heap(8).expect("heap"));
        let at = |file, offset| Endpoint::<Heap>::Seekable { file, offset };
        let lower = |from: &Endpoint<'_, Heap>, to: &Endpoint<'_, Heap>, caps: PlanCaps| {
            transfer_route(&engine.files, from, to, 5, caps).map(|route| match route {
                TransferRoute::Direct(req) => Ok(req.kind()),
                TransferRoute::Bounce(plan) => Err(plan.source),
            })
        };
        let stream = Endpoint::<Heap>::Sequential;
        let cells = [
            (buffer(), at(file, 3), true, true, Ok(Ok(K::Write))),
            (buffer(), stream(socket), true, true, Ok(Ok(K::Send))),
            (buffer(), stream(pipe_in), true, true, Ok(Ok(K::Write))),
            (buffer(), stream(device), true, true, Ok(Ok(K::Write))),
            (at(file, 0), buffer(), true, true, Ok(Ok(K::Read))),
            (stream(socket), buffer(), true, true, Ok(Ok(K::Recv))),
            (stream(pipe_out), buffer(), true, true, Ok(Ok(K::Read))),
            (at(file, 0), at(other, 0), true, true, Ok(Ok(K::CopyFileRange))),
            (at(file, 0), at(other, 0), false, true, Ok(Err(BounceSource::Seekable))),
            (at(file, 0), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
            (at(file, 0), stream(pipe_in), true, false, Ok(Err(BounceSource::Seekable))),
            (stream(pipe_out), at(file, 0), true, true, Ok(Ok(K::Splice))),
            (stream(pipe_out), at(file, 0), true, false, Ok(Err(BounceSource::Sequential))),
            (stream(pipe_out), stream(socket), true, true, Ok(Ok(K::Splice))),
            (stream(socket), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
            (stream(pipe_out), stream(pipe_in), true, true, Ok(Ok(K::Splice))),
            (at(file, 0), stream(socket), true, true, Ok(Err(BounceSource::Seekable))),
            (stream(socket), at(file, 0), true, true, Ok(Err(BounceSource::Sequential))),
            (stream(socket), stream(peer), true, true, Ok(Err(BounceSource::Sequential))),
            (stream(pipe_out), stream(device), true, true, Ok(Err(BounceSource::Sequential))),
            (stream(device), stream(pipe_in), true, true, Ok(Err(BounceSource::Sequential))),
            (Endpoint::Buffer(filled(b"charon")), buffer(), true, true, Ok(Ok(K::MemCopy))),
            // An empty source holds fewer than `len` bytes.
            (buffer(), buffer(), true, true, Err(ErrorKind::InvalidInput)),
            (at(file, 1 << 63_u32), buffer(), true, true, Err(ErrorKind::InvalidInput)),
        ];
        for (from, to, has_copy, has_splice, expected) in cells {
            let mut caps = PlanCaps::empty();
            caps.set(PlanCaps::COPY_FILE_RANGE, has_copy);
            caps.set(PlanCaps::SPLICE, has_splice);
            let lowered = lower(&from, &to, caps).map_err(|error| error.kind());
            assert_eq!(lowered, expected, "{from:?} -> {to:?}");
        }
        // `len` bounds a buffer end.
        let full = Endpoint::Buffer(filled(b"charon!!"));
        let Ok(TransferRoute::Direct(Request::Write { buf, .. })) = transfer_route(
            &engine.files,
            &full,
            &at(file, 0),
            5,
            PlanCaps::SPLICE | PlanCaps::COPY_FILE_RANGE,
        ) else {
            panic!("a write")
        };
        assert_eq!(buf.len, 5);
    });
}

/// Where a pipe is one end, io_uring splices without taking a bounce
/// buffer; epoll lowers the cell through a bounce buffer; pool-only
/// still refuses pipes.
#[test]
fn transfer_splices_where_a_pipe_is_an_end() {
    use crate::resource::{Seekable, Sequential};
    each(&ALL, |engine| {
        let file = memfd();
        put(&file, b"styx");
        let kept = file.try_clone().expect("dup");
        let file = engine.register_as::<Seekable>(file).expect("file");
        let (reader, writer) = std::io::pipe().expect("pipe");
        if engine.active_backends().contains(BackendMask::POSIX_POLL) {
            // Its driver declines a blocking pipe.
            rustix::io::ioctl_fionbio(&reader, true).expect("nonblocking");
            rustix::io::ioctl_fionbio(&writer, true).expect("nonblocking");
        }
        let reader_kept = reader.try_clone().expect("dup");
        let writer_kept = writer.try_clone().expect("dup");
        let pipe_in = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
        let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");

        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file, offset: 1 },
            to: Endpoint::Sequential(pipe_in),
            len: 16,
        };
        if engine.active_backends() == POOL {
            let rejected = engine.submit(op).expect_err("no splice or pipe route on pool");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(
                rejected.op,
                SyscallOp::Transfer { from: Endpoint::Seekable { offset: 1, .. }, len: 16, .. }
            );
            return;
        }
        let total = engine.handoff_buffers_total();
        let _ticket = engine.submit(op).expect("transfer");
        if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
            assert_eq!(engine.handoff_buffers_available(), total, "splice takes no buffer");
        }
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(3));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(take(&reader_kept), b"tyx");

        put(&writer_kept, b"obol");
        let to = Endpoint::Seekable { file, offset: 4 };
        let done = transfer(engine, Endpoint::Sequential(pipe_out), to, 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        assert_eq!(file_contents(&kept, 8), b"styxobol");
        assert_eq!(engine.handoff_buffers_available(), total);
    });
}

/// The stream cells the lowering splices run on io_uring: pipe to
/// socket, socket to pipe, pipe to pipe.
#[test]
fn transfer_splices_between_streams() {
    use crate::resource::Sequential;
    each(&[URING], |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let writer_kept = writer.try_clone().expect("dup");
        let pipe_out = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
        let (second_reader, second_writer) = std::io::pipe().expect("pipe");
        let second_kept = second_reader.try_clone().expect("dup");
        let pipe_in = engine.register_as::<Sequential>(OwnedFd::from(second_writer)).expect("reg");
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let (left_kept, right_kept) =
            (left.try_clone().expect("dup"), right.try_clone().expect("dup"));
        let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
        let peer = engine.register_as::<Sequential>(OwnedFd::from(right)).expect("reg");

        put(&writer_kept, b"obol");
        let done =
            transfer(engine, Endpoint::Sequential(pipe_out), Endpoint::Sequential(socket), 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "pipe to socket");
        assert_eq!(take(&right_kept), b"obol");

        put(&left_kept, b"styx");
        let done = transfer(engine, Endpoint::Sequential(peer), Endpoint::Sequential(pipe_in), 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "socket to pipe");
        assert_eq!(take(&second_kept), b"styx");

        put(&writer_kept, b"lethe");
        let done =
            transfer(engine, Endpoint::Sequential(pipe_out), Endpoint::Sequential(pipe_in), 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(5), "pipe to pipe");
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(take(&second_kept), b"lethe");
    });
}

/// Between two registered files, the transfer copies in the kernel.
#[test]
fn transfer_copies_between_files() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        let source = memfd();
        put(&source, b"acheron");
        let sink = memfd();
        let kept = sink.try_clone().expect("dup");
        let source = engine.register_as::<Seekable>(source).expect("file");
        let sink = engine.register_as::<Seekable>(sink).expect("file");
        let done = transfer(
            engine,
            Endpoint::Seekable { file: source, offset: 1 },
            Endpoint::Seekable { file: sink, offset: 0 },
            4,
        );
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(file_contents(&kept, 4), b"cher");
    });
}

/// A transfer fails as the operation it lowered to: a copy between
/// files is `Uncertain`, as `CopyFileRange` is.
#[test]
fn a_failed_copy_between_files_is_uncertain() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        let source = memfd();
        put(&source, b"x");
        let source = engine.register_as::<Seekable>(source).expect("file");
        // Read-only: the kernel refuses the copy into it.
        let sink = File::open("/proc/self/exe").expect("open");
        let sink = engine.register_as::<Seekable>(OwnedFd::from(sink)).expect("file");
        let done = transfer(
            engine,
            Endpoint::Seekable { file: source, offset: 0 },
            Endpoint::Seekable { file: sink, offset: 0 },
            1,
        );
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("read-only, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(effect, FailureEffect::Uncertain);
        core::assert_matches!(done.done, Done::Transfer(None));
    });
}

/// Whether the page holding `address` is mapped in this process: bit 63
/// of its `/proc/self/pagemap` entry, which unprivileged readers see.
fn resident(address: *const u8) -> bool {
    let page = rustix::param::page_size();
    let entry = address.addr().checked_div(page).and_then(|index| index.checked_mul(8));
    let entry = u64::try_from(entry.expect("in range")).expect("offset");
    let pagemap = File::open("/proc/self/pagemap").expect("pagemap");
    let mut bytes = [0_u8; 8];
    pagemap.read_exact_at(&mut bytes, entry).expect("entry");
    u64::from_ne_bytes(bytes) >> 63 == 1
}

#[test]
fn mem_advise_dont_need_empties_the_buffer() {
    for &backends in &ALL {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"lethe");
            let buf = advise(engine, buf, Advice::DontNeed);
            assert_eq!(buf.len(), 5, "len unchanged");
            assert_eq!(buf.as_slice(), [0; 5], "private anonymous memory reads as zero");
        })
        .expect("engine");
    }
}

#[test]
fn mem_advise_populates_pages() {
    for &backends in &ALL {
        for advice in [Advice::PopulateRead, Advice::PopulateWrite] {
            let slab = slab();
            Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
                let buf = IoBuf::new(slab.take().expect("granule"));
                let address = buf.raw_parts().0.as_ptr().cast_const();
                assert!(!resident(address), "a fresh mapping is not populated yet");
                let buf = advise(engine, buf, advice);
                assert!(resident(address), "{advice:?} mapped the page");
                drop(buf);
            })
            .expect("engine");
        }
    }
}

/// `DontNeed` would give the buffer fresh pages while io_uring's
/// buffer table keeps the pinned ones, so fixed transfers would see
/// other bytes than the buffer: it is refused on pinned memory, and
/// advice that keeps the pages is not.
#[test]
fn mem_advise_refuses_dont_need_on_pinned_slabs() {
    let slab = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.register_slab(&slab).expect("register"), Pinning::Pinned);
        let mut buf = IoBuf::new(slab.take().expect("granule"));
        buf.fill_from(b"obol");
        let rejected = engine
            .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
            .expect_err("pinned");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::MemAdvise { buf, .. } = rejected.op else { panic!("not the operation") };
        let buf = advise(engine, buf, Advice::Cold);
        assert_eq!(buf.as_slice(), b"obol");
    })
    .expect("engine");
}

/// Pins the kernel behaviour the refusal above rests on: after
/// `MADV_DONTNEED`, a pinned page stays in io_uring's buffer table
/// while the process maps a fresh one, so a fixed write sends the old
/// bytes. Should a kernel stop doing so, this fails and the refusal
/// can go.
#[test]
fn dont_need_splits_a_pinned_page_from_its_mapping() {
    let slab = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        engine.register_slab(&slab).expect("register");
        let mut buf = IoBuf::new(slab.take().expect("granule"));
        buf.fill_from(b"aaaa");
        let (address, capacity, _) = buf.raw_parts();
        // SAFETY: the buffer is not submitted, the test owns it alone,
        // and it is one whole page of the slab's mapping.
        unsafe {
            crate::sys::os::madvise(
                RawBuf::new(address, capacity),
                rustix::mm::Advice::LinuxDontNeed,
            )
        }
        .expect("madvise");
        assert_eq!(buf.as_slice(), [0; 4], "the process sees a fresh page");
        buf.fill_from(b"obol");
        let file = memfd();
        let _ticket = engine
            .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(engine.fixed_transfers(), Some(1), "went out fixed");
        let mut sent = [0_u8; 4];
        File::from(file).read_exact_at(&mut sent, 0).expect("read back");
        assert_eq!(&sent, b"aaaa", "the pinned page still held the old bytes");
    })
    .expect("engine");
}

/// The refusal above is checked when the advice is described, so a
/// slab registered while the advice is in flight would be pinned with
/// the old page and fixed writes would send its bytes (seen: "aaaa"
/// for "obol"). `register_slab` waits it out with `Busy` instead.
#[test]
fn register_slab_refuses_while_dont_need_is_in_flight() {
    let pinned = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        let mut buf = IoBuf::new(pinned.take().expect("granule"));
        buf.fill_from(b"aaaa");
        let _ticket = engine
            .queue(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
            .expect("queue");
        let refused = engine.register_slab(&pinned).expect_err("advice in flight");
        assert_eq!(refused.kind(), ErrorKind::Busy);
        engine.flush().expect("flush");
        let Done::MemAdvise(buf) = only(engine).done else { panic!("not the operation") };
        assert_eq!(engine.register_slab(&pinned).expect("register"), Pinning::Pinned);
        let mut buf = buf.reset();
        buf.fill_from(b"obol");
        let file = memfd();
        let _ticket = engine
            .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(engine.fixed_transfers(), Some(1), "went out fixed");
        let mut sent = [0_u8; 4];
        File::from(file).read_exact_at(&mut sent, 0).expect("read back");
        assert_eq!(&sent, b"obol", "the pinned page is the buffer's");
    })
    .expect("engine");
    // Other advice keeps the pages, and other primaries do not pin.
    for &backends in &ALL {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let buf = IoBuf::new(slab.take().expect("granule"));
            let advice = if backends == URING { Advice::Cold } else { Advice::DontNeed };
            let _ticket =
                engine.queue(SyscallOp::MemAdvise { buf, advice, vouch: None }).expect("queue");
            engine.register_slab(&slab).expect("nothing to wait for");
            engine.flush().expect("flush");
            drop(only(engine));
        })
        .expect("engine");
    }
}

/// On the caller's word, `DontNeed` on half a page empties the whole
/// page, its neighbour included; without it the advice is refused and
/// both halves keep their bytes.
#[test]
fn vouched_dont_need_empties_the_whole_page() {
    for &backends in &ALL {
        let slab = advice_slab(rustix::param::page_size() / 2);
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut first = IoBuf::new(slab.take().expect("granule"));
            let mut second = IoBuf::new(slab.take().expect("granule"));
            first.fill_from(b"charon");
            second.fill_from(b"styx");
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf: second, advice: Advice::DontNeed, vouch: None })
                .expect_err("half a page");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::MemAdvise { buf: second, .. } = rejected.op else {
                panic!("not the operation")
            };
            assert_eq!(second.as_slice(), b"styx", "returned intact");
            // SAFETY: nothing reads `first` until it is checked below, and
            // the slab is not pinned.
            let vouch = Some(unsafe { crate::op::AdviseVouch::new() });
            let _ticket = engine
                .submit(SyscallOp::MemAdvise { buf: second, advice: Advice::DontNeed, vouch })
                .expect("vouched");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::MemAdvise(second) = done.done else { panic!("not the operation") };
            assert_eq!(second.as_slice(), [0; 4], "the buffer reads as zero");
            assert_eq!(first.as_slice(), [0; 6], "so does its neighbour");
        })
        .expect("engine");
    }
}

/// On the caller's word, `DontNeed` runs on a pinned slab, and
/// `register_slab` does not wait for one in flight: fixed transfers then
/// use the pinned page, not the fresh one the buffer shows.
#[test]
fn vouched_dont_need_runs_on_pinned_slabs() {
    let slab = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        let mut buf = IoBuf::new(slab.take().expect("granule"));
        buf.fill_from(b"aaaa");
        // SAFETY: the test makes no fixed transfer from this granule.
        let vouch = Some(unsafe { crate::op::AdviseVouch::new() });
        let _ticket = engine
            .queue(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch })
            .expect("queue");
        assert_eq!(engine.register_slab(&slab).expect("not Busy"), Pinning::Pinned);
        engine.flush().expect("flush");
        let Done::MemAdvise(buf) = only(engine).done else { panic!("not the operation") };
        let mut buf = buf.reset();
        buf.fill_from(b"obol");
        // SAFETY: as above.
        let vouch = Some(unsafe { crate::op::AdviseVouch::new() });
        let _ticket = engine
            .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch })
            .expect("pinned, vouched");
        let Done::MemAdvise(buf) = only(engine).done else { panic!("not the operation") };
        assert_eq!(buf.as_slice(), [0; 4], "the process sees a fresh page");
    })
    .expect("engine");
}

/// A base-page granule that claims huge pages, standing in for a
/// hugetlb slab, which needs a reserved pool this machine may lack.
#[derive(Debug)]
struct ClaimsHuge<'s>(SlabSlice<'s>);

// SAFETY: address, capacity and access are the inner slice's, which
// upholds the contract; `page_size` is not part of it.
unsafe impl KernelSource for ClaimsHuge<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.as_ptr()
    }

    fn page_size(&self) -> crate::slab::PageSize {
        crate::slab::PageSize::Huge
    }
}

// SAFETY: as for `KernelSource` above.
unsafe impl OpaqueSource for ClaimsHuge<'_> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn initially_initialized(&self) -> usize {
        self.0.initially_initialized()
    }
}

// SAFETY: the facts above cover this contract too: the memory is
// mapped, initialised, and reached only through this value.
unsafe impl crate::buf::MemorySource for ClaimsHuge<'_> {}

/// On huge pages the kernel fails `DontNeed` from an unaligned start
/// and rounds the end down to a whole huge page (`mm/madvise.c`), so a
/// 4 KiB granule would complete having advised nothing: it is rejected
/// like part of a base page.
#[test]
fn mem_advise_rejects_parts_of_huge_pages() {
    use crate::slab::{GranuleOrder, PageSize};
    for &backends in &ALL {
        let slab = slab();
        Engine::<ClaimsHuge<'_>>::scope(&PCB, &config(backends), |engine| {
            for advice in [Advice::DontNeed, Advice::WillNeed] {
                let buf = IoBuf::new(ClaimsHuge(slab.take().expect("granule")));
                let rejected = engine
                    .submit(SyscallOp::MemAdvise { buf, advice, vouch: None })
                    .expect_err("a base page of a huge page");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput, "{advice:?}");
            }
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }
    // Slices report their slab's pages (huge ones only where a pool is
    // reserved; none is needed for the base case).
    let base = slab();
    assert_eq!(base.take().expect("granule").page_size(), PageSize::Base);
    let order = GranuleOrder::new(21).expect("order");
    if let Ok(huge) = Slab::new(order, 1, PageSize::Huge) {
        assert_eq!(huge.take().expect("granule").page_size(), PageSize::Huge);
    }
}

/// On a real hugetlb slab, `Quirks::MEM_ADVISE_ROUNDS_OUT` advises the
/// whole huge page a 4 KiB granule lies in and every granule keeps its
/// bytes; on the caller's word, `DontNeed` empties the whole huge page.
/// Needs a reserved pool (`vm.nr_hugepages`); without one it says so and
/// returns.
#[test]
#[expect(clippy::print_stderr, reason = "a skipped fixture says so in the test log")]
fn rounded_advice_covers_the_whole_huge_page() {
    use crate::slab::{GranuleOrder, PageSize};
    let order = GranuleOrder::new(12).expect("order");
    for &backends in &ALL {
        let Ok(slab) = Slab::new(order, 512, PageSize::Huge) else {
            eprintln!("rounded_advice_covers_the_whole_huge_page: no hugetlb pool, skipped");
            return;
        };
        let config = config(backends).with_quirks(Quirks::MEM_ADVISE_ROUNDS_OUT);
        Engine::<SlabSlice<'_>>::scope(&PCB, &config, |engine| {
            let mut first = IoBuf::new(slab.take().expect("granule"));
            let mut second = IoBuf::new(slab.take().expect("granule"));
            first.fill_from(b"charon");
            second.fill_from(b"styx");
            assert_eq!(second.page_size(), PageSize::Huge);
            let mut second = advise(engine, second, Advice::WillNeed).reset();
            second.fill_from(b"styx");
            assert_eq!(first.as_slice(), b"charon", "the neighbour keeps its bytes");
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf: second, advice: Advice::DontNeed, vouch: None })
                .expect_err("emptying the huge page needs the word");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::MemAdvise { buf: second, .. } = rejected.op else {
                panic!("not the operation")
            };
            // SAFETY: nothing reads the slab's other granules until `first`
            // is checked below, and the slab is not pinned.
            let vouch = Some(unsafe { crate::op::AdviseVouch::new() });
            let _ticket = engine
                .submit(SyscallOp::MemAdvise { buf: second, advice: Advice::DontNeed, vouch })
                .expect("vouched");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::MemAdvise(second) = done.done else { panic!("not the operation") };
            assert_eq!(second.as_slice(), [0; 4]);
            assert_eq!(first.as_slice(), [0; 6], "the whole huge page was emptied");
        })
        .expect("engine");
    }
}

/// A fresh anonymous mapping of `len` bytes, never touched.
#[derive(Debug)]
struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

impl Mapping {
    /// Readable and writable address space charged no memory
    /// (`MAP_NORESERVE`), so a guest smaller than `len` maps it.
    fn new(len: usize) -> Self {
        use rustix::mm::{MapFlags, ProtFlags};
        let flags = MapFlags::PRIVATE | MapFlags::NORESERVE;
        // SAFETY: a new mapping where the kernel chooses replaces nothing.
        let base = unsafe {
            rustix::mm::mmap_anonymous(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                flags,
            )
        }
        .expect("map");
        Self { base: NonNull::new(base.cast()).expect("mapped"), len }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this value mapped the range and is its only user.
        unsafe { crate::sys::os::unmap(self.base, self.len) }.expect("unmap");
    }
}

// SAFETY: the private anonymous mapping is readable, writable and
// zeroed for `len` bytes, used only through this value, and stays put
// until `drop` unmaps it.
unsafe impl KernelSource for Mapping {
    fn as_ptr(&self) -> NonNull<u8> {
        self.base
    }
}

// SAFETY: as for `KernelSource` above; anonymous mapping starts zeroed.
unsafe impl OpaqueSource for Mapping {
    fn capacity(&self) -> usize {
        self.len
    }

    fn initially_initialized(&self) -> usize {
        self.len
    }
}

// SAFETY: the facts above cover this contract too: the memory is
// mapped, initialised, and reached only through this value.
unsafe impl crate::buf::MemorySource for Mapping {}

/// A shared mapping of a file: memory another descriptor can change
/// or truncate away, so only a [`KernelSource`].
#[derive(Debug)]
struct FileWindow {
    base: NonNull<u8>,
    len: usize,
}

impl FileWindow {
    fn new(file: &OwnedFd, len: usize) -> Self {
        use rustix::mm::{MapFlags, ProtFlags};
        let access = ProtFlags::READ | ProtFlags::WRITE;
        // SAFETY: a new mapping at an address the kernel chooses
        // replaces nothing that exists.
        let base = unsafe {
            rustix::mm::mmap(core::ptr::null_mut(), len, access, MapFlags::SHARED, file, 0)
        }
        .expect("map");
        Self { base: NonNull::new(base.cast()).expect("mapped"), len }
    }
}

impl Drop for FileWindow {
    fn drop(&mut self) {
        // SAFETY: this value mapped the range and is its only user.
        unsafe { crate::sys::os::unmap(self.base, self.len) }.expect("unmap");
    }
}

/// The whole of a [`FileWindow`], as a buffer.
#[derive(Debug)]
struct View<'w>(&'w FileWindow);

// SAFETY: the window holds the mapping while the view borrows it, and
// no Rust reference into the mapping is formed.
unsafe impl KernelSource for View<'_> {
    fn as_ptr(&self) -> NonNull<u8> {
        self.0.base
    }
}

// SAFETY: as for `KernelSource` above; the shared file mapping is externally
// backed and never exposed to CPU slices.
unsafe impl OpaqueSource for View<'_> {
    fn capacity(&self) -> usize {
        self.0.len
    }

    fn initially_initialized(&self) -> usize {
        self.0.len
    }
}

/// Reads into (`read`) or writes from the whole of `window`, at the
/// start of `target`.
fn window_transfer<'w>(
    engine: &mut Engine<'_, View<'w>>,
    window: &'w FileWindow,
    target: std::os::fd::BorrowedFd<'_>,
    read: bool,
) -> TerminalOutcome {
    let mut buf = IoBuf::new(View(window));
    buf.set_len(window.len);
    let target = target.into();
    let op = if read {
        SyscallOp::Read { target, buf, offset: Some(0) }
    } else {
        SyscallOp::Write { target, buf, offset: Some(0) }
    };
    let _ticket = engine.submit(op).expect("submit");
    only(engine).outcome
}

/// The Native row for file mappings rests on this: a transfer through
/// a shared mapping whose file was truncated under it fails with
/// `EFAULT` instead of raising `SIGBUS`, both ways and on every
/// primary (control: before the truncation the same transfers move the
/// bytes).
#[test]
fn truncated_mappings_fail_transfers() {
    let len = rustix::param::page_size().checked_mul(2).expect("len");
    let size = u64::try_from(len).expect("size");
    for &backends in &ALL {
        let (file, other) = (memfd(), memfd());
        rustix::fs::ftruncate(&file, size).expect("size");
        rustix::fs::ftruncate(&other, size).expect("size");
        let window = FileWindow::new(&file, len);
        Engine::<View<'_>>::scope(&PCB, &config(backends), |engine| {
            for read in [false, true] {
                let outcome = window_transfer(engine, &window, other.as_fd(), read);
                assert_eq!(outcome, TerminalOutcome::Completed(u32::try_from(len).expect("len")));
            }
            // Half the window still backed: the transfer stops at the
            // fault and reports what it moved.
            rustix::fs::ftruncate(&file, size.checked_div(2).expect("half")).expect("half");
            for read in [false, true] {
                let outcome = window_transfer(engine, &window, other.as_fd(), read);
                let half = u32::try_from(len.checked_div(2).expect("half")).expect("len");
                assert_eq!(outcome, TerminalOutcome::Completed(half), "read {read} {backends:?}");
            }
            rustix::fs::ftruncate(&file, 0).expect("truncate");
            for read in [false, true] {
                let outcome = window_transfer(engine, &window, other.as_fd(), read);
                let TerminalOutcome::Failed { error, effect } = outcome else {
                    panic!("read {read} through a truncated mapping: {outcome:?} ({backends:?})");
                };
                assert_eq!(error.kind(), ErrorKind::BadAddress, "read {read} {backends:?}");
                assert_eq!(
                    error.os_code(),
                    rustix::io::Errno::FAULT.raw_os_error(),
                    "read {read} {backends:?}"
                );
                assert_eq!(effect, FailureEffect::Uncertain, "read {read} {backends:?}");
            }
        })
        .expect("engine");
    }
}

/// A fault while copying a datagram out loses it: the kernel took it
/// off the queue before copying (`udp_recvmsg`). So a `BadAddress`
/// failure is uncertain even for `Recv`, whose other failures do
/// nothing (control: the same datagram into a backed window arrives).
#[test]
fn faulted_receives_lose_the_datagram() {
    let len = rustix::param::page_size();
    for &backends in &POLLERS {
        let file = memfd();
        rustix::fs::ftruncate(&file, u64::try_from(len).expect("size")).expect("size");
        let window = FileWindow::new(&file, len);
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        sender.connect(receiver.local_addr().expect("addr")).expect("connect");
        Engine::<View<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut receive = || {
                let buf = IoBuf::new(View(&window));
                let op = SyscallOp::Recv { target: receiver.as_fd().into(), buf };
                let _ticket = engine.submit(op).expect("submit");
                only(engine).outcome
            };
            assert_eq!(sender.send(b"styx").expect("send"), 4);
            assert_eq!(receive(), TerminalOutcome::Completed(4), "{backends:?}");

            rustix::fs::ftruncate(&file, 0).expect("truncate");
            assert_eq!(sender.send(b"styx").expect("send"), 4);
            let outcome = receive();
            let TerminalOutcome::Failed { error, effect } = outcome else {
                panic!("receive into a truncated mapping: {outcome:?} ({backends:?})");
            };
            assert_eq!(error.kind(), ErrorKind::BadAddress, "{backends:?}");
            assert_eq!(effect, FailureEffect::Uncertain, "{backends:?}");
        })
        .expect("engine");
        receiver.set_nonblocking(true).expect("nonblocking");
        let gone = receiver.recv(&mut [0_u8; 8]).expect_err("the datagram is gone");
        assert_eq!(gone.kind(), std::io::ErrorKind::WouldBlock, "{backends:?}");
    }
}

/// One engine carries heap memory and a file window as one buffer set:
/// each member transfers through its own address, comes back as its
/// own type, and only the `Heap` regains the byte accessors (control:
/// narrowing to the other member hands the buffer back unchanged).
#[test]
fn buffer_sets_carry_every_member() {
    type Buffers<'w> = crate::buffer_set![Heap, View<'w>];
    let len = rustix::param::page_size();
    let size = u64::try_from(len).expect("size");
    for &backends in &ALL {
        let (file, other) = (memfd(), memfd());
        rustix::fs::ftruncate(&file, size).expect("size");
        let window = FileWindow::new(&file, len);
        Engine::<Buffers<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut buf = IoBuf::try_heap(8).expect("heap");
            buf.fill_from(b"obol");
            let buf = buf.widen::<Buffers<'_>, _>();
            let op = SyscallOp::Write { target: other.as_fd().into(), buf, offset: Some(0) };
            let _ticket = engine.submit(op).expect("submit");
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(4), "{backends:?}");
            let Done::Write(buf) = completion.done else { panic!("{:?}", completion.done) };
            let Err(buf) = buf.narrow::<View<'_>, _>() else { panic!("a `Heap` is no view") };
            let Ok(buf) = buf.narrow::<Heap, _>() else { panic!("a `Heap` is a `Heap`") };
            assert_eq!(buf.as_slice(), b"obol");

            let mut buf = IoBuf::new(View(&window));
            buf.set_len(4);
            let buf = buf.widen::<Buffers<'_>, _>();
            let op = SyscallOp::Read { target: other.as_fd().into(), buf, offset: Some(0) };
            let _ticket = engine.submit(op).expect("submit");
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(4), "{backends:?}");
            let Done::Read(buf) = completion.done else { panic!("{:?}", completion.done) };
            let Err(buf) = buf.narrow::<Heap, _>() else { panic!("a view is no `Heap`") };
            assert_eq!(buf.len(), 4);
            let Ok(buf) = buf.narrow::<View<'_>, _>() else { panic!("a view is a view") };
            assert_eq!(buf.into_source().0.base, window.base);
        })
        .expect("engine");
        let mut bytes = [0_u8; 4];
        assert_eq!(rustix::io::pread(&file, &mut bytes, 0).expect("pread"), 4);
        assert_eq!(&bytes, b"obol", "{backends:?}");
    }
}

/// io_uring takes a 32-bit length, so advice for more is rejected
/// rather than cut short (4 GiB and a page would become one page).
#[test]
fn mem_advise_rejects_more_than_u32_bytes() {
    let len = usize::try_from(1_u64 << 32_u32)
        .ok()
        .and_then(|len| len.checked_add(rustix::param::page_size()))
        .expect("64-bit");
    for &backends in &ALL {
        Engine::<Mapping>::scope(&PCB, &config(backends), |engine| {
            let buf = IoBuf::new(Mapping::new(len));
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
                .expect_err("past u32::MAX");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }
}

/// A cancelled `DontNeed` never ran and leaves the bytes; one that
/// completed first emptied them. Either way the buffer comes back.
#[test]
fn mem_advise_cancel_returns_the_buffer() {
    for &backends in &ALL {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            for _ in 0..50 {
                let mut buf = IoBuf::new(slab.take().expect("granule"));
                buf.fill_from(b"obol");
                let advice = Advice::DontNeed;
                let ticket = engine
                    .submit(SyscallOp::MemAdvise { buf, advice, vouch: None })
                    .expect("submit");
                let _canceling = engine.cancel(ticket);
                let done = only(engine);
                let Done::MemAdvise(buf) = done.done else { panic!("not the operation") };
                if done.outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect) {
                    assert_eq!(buf.as_slice(), b"obol", "a cancelled advice never ran");
                } else {
                    assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                    assert_eq!(buf.as_slice(), [0; 4]);
                }
                assert_eq!(engine.in_flight(), 0);
            }
        })
        .expect("engine");
    }
}

use core::num::NonZeroU32;

#[test]
fn reservations_commit_and_decommit_granules() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            assert!(reservation.take(0).is_none(), "reserved only");
            let commit = granules(id, 0, 2);
            assert_eq!(change(engine, commit, Change::Commit), TerminalOutcome::Completed(0));
            assert!(reservation.is_committed(1) && !reservation.is_committed(2));

            let mut slice = IoBuf::new(reservation.take(0).expect("committed"));
            assert!(slice.as_slice().is_empty() && slice.capacity() == 1 << 16);
            slice.fill_from(&vec![7; 1 << 16]);
            assert!(reservation.take(0).is_none(), "taken");
            // A held granule cannot lose its memory.
            let held = SyscallOp::VmDecommit { range: granules(id, 0, 2) };
            let refused = engine.submit(held).expect_err("held by a slice");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            drop(slice);

            let decommit = granules(id, 0, 2);
            assert_eq!(change(engine, decommit, Change::Decommit), TerminalOutcome::Completed(0));
            assert!(reservation.take(0).is_none(), "decommitted");
            let commit = granules(id, 0, 1);
            assert_eq!(change(engine, commit, Change::Commit), TerminalOutcome::Completed(0));
            let mut slice = IoBuf::new(reservation.take(0).expect("committed again"));
            slice.fill_from(&[]);
            let address = slice.raw_parts().0.as_ptr().cast_const();
            // SAFETY: the granule is committed and held by `slice`.
            let first = unsafe { address.read() };
            assert_eq!(first, 0, "the old bytes are gone");
        })
        .expect("engine");
    }
}

#[test]
fn reservations_refuse_changes_that_cannot_start() {
    for &backends in &ALL {
        refuses_changes_that_cannot_start(backends);
    }
    // Without workers nothing commits; the pool is then off, so only
    // the pollers remain.
    for &backends in &POLLERS {
        let idle = reservation();
        let config = config(backends).with_workers(0);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            let id = engine.register_reservation(&idle).expect("register");
            let op = SyscallOp::VmCommit { range: granules(id, 0, 1) };
            assert_eq!(
                engine.submit(op).expect_err("no pool").error.kind(),
                ErrorKind::Unsupported
            );
            assert!(!idle.is_committed(0), "a rejected commit changes nothing");
        })
        .expect("engine");
    }
}

fn refuses_changes_that_cannot_start(backends: BackendMask) {
    let reservation = reservation();
    Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let cases = [
            (SyscallOp::VmDecommit { range: granules(id, 0, 1) }, ErrorKind::InvalidInput),
            (SyscallOp::VmCommit { range: granules(id, 3, 2) }, ErrorKind::InvalidInput),
            (SyscallOp::VmCommit { range: granules(id, u32::MAX, 1) }, ErrorKind::InvalidInput),
            (
                SyscallOp::VmCommit { range: granules(VmId::new(1, 0), 0, 1) },
                ErrorKind::BadDescriptor,
            ),
        ];
        for (op, kind) in cases {
            let refused = engine.submit(op).expect_err("refused");
            assert_eq!(refused.error.kind(), kind);
        }
        // While one commit is in flight, an overlapping one waits.
        let _ticket =
            engine.submit(SyscallOp::VmCommit { range: granules(id, 0, 2) }).expect("submit");
        let overlapping = SyscallOp::VmCommit { range: granules(id, 1, 1) };
        assert_eq!(engine.submit(overlapping).expect_err("changing").error.kind(), ErrorKind::Busy);
        assert!(reservation.take(0).is_none(), "changing");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let again = SyscallOp::VmCommit { range: granules(id, 0, 1) };
        assert_eq!(
            engine.submit(again).expect_err("committed").error.kind(),
            ErrorKind::InvalidInput
        );
    })
    .expect("engine");
}

/// Q6, both sides against the kernel: by default a commit maps every
/// page before it completes; with `LAZY_COMMIT` it only allows access.
#[test]
fn commits_populate_unless_lazy() {
    for (quirks, populated) in [(Quirks::empty(), true), (Quirks::LAZY_COMMIT, false)] {
        for &backends in &ALL {
            let reservation = reservation();
            let config = config(backends).with_quirks(quirks);
            Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let commit = granules(id, 2, 2);
                assert_eq!(change(engine, commit, Change::Commit), TerminalOutcome::Completed(0));
                for index in [2, 3] {
                    let slice = IoBuf::new(reservation.take(index).expect("committed"));
                    let address = slice.raw_parts().0.as_ptr().cast_const();
                    assert_eq!(resident(address), populated, "{quirks:?}");
                }
            })
            .expect("engine");
        }
    }
}

/// Leaving the scope with changes in flight cancels them and waits for
/// each to end: no granule stays changing.
#[test]
fn teardown_ends_changes_in_flight() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let outcome = change(engine, granules(id, 2, 2), Change::Commit);
            assert_eq!(outcome, TerminalOutcome::Completed(0));
            let commit = SyscallOp::VmCommit { range: granules(id, 0, 2) };
            let decommit = SyscallOp::VmDecommit { range: granules(id, 2, 2) };
            let _first = engine.submit(commit).expect("submit");
            let _second = engine.submit(decommit).expect("submit");
            assert_eq!(engine.in_flight(), 2);
        })
        .expect("engine");
        let two = NonZeroU32::new(2).expect("two");
        for change in [Change::Commit, Change::Decommit] {
            for first in [0, 2] {
                let state = reservation.core().check(first, two, change);
                let busy = state.as_ref().is_err_and(|error| error.kind() == ErrorKind::Busy);
                assert!(!busy, "granules {first}.. still changing ({backends:?})");
            }
        }
        // Teardown cancels both, so each either ran or not, as a whole.
        for first in [0, 2] {
            let second = first + 1;
            assert_eq!(reservation.is_committed(first), reservation.is_committed(second));
        }
    }
}

#[test]
fn cancelled_changes_leave_granules_as_they_were() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            for _ in 0..50 {
                let range = granules(id, 0, 4);
                let ticket = engine.submit(SyscallOp::VmCommit { range }).expect("submit");
                let _canceling = engine.cancel(ticket);
                let outcome = only(engine).outcome;
                let committed = outcome == TerminalOutcome::Completed(0);
                let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                assert!(committed || stopped, "{outcome:?}");
                assert_eq!(reservation.is_committed(3), committed);
                if !committed {
                    continue;
                }
                let ticket = engine.submit(SyscallOp::VmDecommit { range }).expect("submit");
                let _canceling = engine.cancel(ticket);
                let outcome = only(engine).outcome;
                let decommitted = outcome == TerminalOutcome::Completed(0);
                let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                assert!(decommitted || stopped, "{outcome:?}");
                assert_eq!(reservation.is_committed(3), !decommitted);
                if !decommitted {
                    let outcome = change(engine, range, Change::Decommit);
                    assert_eq!(outcome, TerminalOutcome::Completed(0));
                }
            }
        })
        .expect("engine");
    }
}

const GRANULE: usize = 1 << 16;

/// A reservation of four 64 KiB granules that may map files.
/// [`config`] for maps: with Q7, which changes nothing where the
/// kernel names mappings, and lets this one map where it does not
/// (`maps_need_names_or_q7` checks the default).
fn mapping(backends: BackendMask) -> Config {
    config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES)
}

fn kernel_only() -> Reservation<KernelOnly> {
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    Reservation::with_access(order, 4).expect("reserve")
}

/// A memfd of two granules: the first all `0x5a`, the second zero.
fn mappable() -> File {
    let file = File::from(memfd());
    let len = u64::try_from(2 * GRANULE).expect("len");
    file.set_len(len).expect("size");
    file.write_all_at(&vec![0x5a; GRANULE], 0).expect("fill");
    file
}

/// Maps `file` from `offset` into `range` and returns the outcome.
fn map<'e, A: crate::state::Access>(
    engine: &mut Engine<'e, VmSlice<'_, A>>,
    file: &impl AsFd,
    offset: u64,
    range: VmRange<'e>,
) -> TerminalOutcome {
    let op = SyscallOp::MemMap { target: file.as_fd().into(), offset, range, vouch: None };
    let _ticket = engine.submit(op).expect("submit");
    let done = only(engine);
    core::assert_matches!(done.done, Done::MemMap, "a map completes as one");
    done.outcome
}

/// A mapped file's granules carry transfers both ways: the kernel
/// reads the file through them and writes it through them. A taken
/// granule is not unmapped; unmapping reserves the granules again.
#[test]
fn files_map_into_kernel_only_granules() {
    for &backends in &ALL {
        let (reservation, file, sink) = (kernel_only(), mappable(), File::from(memfd()));
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
            assert!(reservation.is_committed(1) && !reservation.is_committed(2));
            let whole = u32::try_from(GRANULE).expect("granule");

            let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
            first.set_len(GRANULE);
            let target = sink.as_fd().into();
            let write = SyscallOp::Write { target, buf: first, offset: Some(0) };
            let _ticket = engine.submit(write).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
            let Done::Write(held) = done.done else { panic!("a write") };
            let mut copied = vec![0; GRANULE];
            sink.read_exact_at(&mut copied, 0).expect("read");
            assert!(copied.iter().all(|&byte| byte == 0x5a), "read through the mapping");

            let second = IoBuf::new(reservation.take(1).expect("mapped"));
            let read = SyscallOp::Read { target, buf: second, offset: Some(0) };
            let _ticket = engine.submit(read).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(whole));
            let at = u64::try_from(GRANULE).expect("offset");
            file.read_exact_at(&mut copied, at).expect("read");
            assert!(copied.iter().all(|&byte| byte == 0x5a), "written through the mapping");

            let busy = engine.submit(SyscallOp::MemUnmap { range }).expect_err("taken");
            assert_eq!(busy.error.kind(), ErrorKind::Busy);
            drop(held);
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            // Reserved again, as a commit sees.
            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// What a map cannot start on is refused with the operation back, and
/// the granules stay as they were.
#[test]
fn maps_refuse_what_cannot_start() {
    for &backends in &ALL {
        let (reservation, file) = (kernel_only(), mappable());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let page = u64::try_from(crate::sys::os::page_size()).expect("page");
            let cases = [
                (file.as_fd(), 1, range, ErrorKind::InvalidInput),
                (file.as_fd(), u64::MAX - page + 1, range, ErrorKind::InvalidInput),
                (file.as_fd(), 0, granules(id, 3, 2), ErrorKind::InvalidInput),
                // A socket's mapping may wait on its driver: no backend
                // takes it.
                (socket.as_fd(), 0, range, ErrorKind::Unsupported),
            ];
            for (target, offset, range, kind) in cases {
                let op = SyscallOp::MemMap { target: target.into(), offset, range, vouch: None };
                let refused = engine.submit(op).expect_err("refused");
                assert_eq!(refused.error.kind(), kind, "{:?}", refused.op);
            }
            let reserved =
                engine.submit(SyscallOp::MemUnmap { range }).expect_err("nothing mapped");
            assert_eq!(reserved.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
            let decommit = SyscallOp::VmDecommit { range };
            let mapped = engine.submit(decommit).expect_err("a file, not committed memory");
            assert_eq!(mapped.error.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }
}

#[test]
fn dax_reservation_refuses_a_non_dax_file_without_losing_granules() {
    let reservation =
        Reservation::<KernelOnly>::with_dax(crate::slab::GranuleOrder::new(16).unwrap(), 1)
            .expect("reserve");
    let file = mappable();
    Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(POOL), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let range = granules(id, 0, 1);
        let outcome = map(engine, &file, 0, range);
        core::assert_matches!(outcome, TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
            if error.kind() == ErrorKind::Unsupported);
        assert!(reservation.take(0).is_none());
        assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
    }).expect("engine");
}

#[test]
#[ignore = "requires CHARON_DAX_DIR on a MAP_SYNC-capable DAX filesystem"]
fn dax_reservation_maps_and_unmaps_persistent_memory() {
    let dir = std::env::var_os("CHARON_DAX_DIR").expect("DAX fixture directory");
    let path = std::path::PathBuf::from(dir).join(format!("charon-dax-{}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("create DAX test file");
    std::fs::remove_file(path).expect("unlink scratch file");
    file.write_all_at(&vec![0x5a; GRANULE], 0).expect("populate DAX file");
    file.sync_all().expect("sync");
    let reservation =
        Reservation::<KernelOnly>::with_dax(crate::slab::GranuleOrder::new(16).unwrap(), 1)
            .expect("reserve");
    let sink = File::from(memfd());
    Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(POOL), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let range = granules(id, 0, 1);
        assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
        let mut buffer = IoBuf::new(reservation.take(0).expect("DAX mapping"));
        buffer.set_len(16);
        let _ticket = engine
            .submit(SyscallOp::Write { target: sink.as_fd().into(), buf: buffer, offset: Some(0) })
            .expect("copy from DAX");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(16));
        drop(done);
        let mut latest = [0; 16];
        sink.read_exact_at(&mut latest, 0).expect("read sink");
        assert_eq!(latest, [0x5a; 16]);
        assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
    })
    .expect("engine");
}

/// Write and shrink seals: what a read-only view needs.
const SEALED: rustix::fs::SealFlags =
    rustix::fs::SealFlags::WRITE.union(rustix::fs::SealFlags::SHRINK);

/// A memfd of two granules, the first all `0x5a`, then sealed with
/// `seals`.
fn sealed(seals: rustix::fs::SealFlags) -> File {
    let flags = rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING;
    let file = File::from(rustix::fs::memfd_create("charon-test", flags).expect("memfd"));
    file.set_len(u64::try_from(2 * GRANULE).expect("len")).expect("size");
    file.write_all_at(&vec![0x5a; GRANULE], 0).expect("fill");
    rustix::fs::fcntl_add_seals(&file, seals).expect("seal");
    file
}

/// A reservation of four 64 KiB granules that maps sealed memfds
/// read-only.
fn read_only() -> Reservation<ReadOnly> {
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    Reservation::with_access(order, 4).expect("reserve")
}

/// A read-only view maps a sealed memfd: user code reads it and the
/// kernel sends from it, but nothing that would write it starts: a
/// read or receive into it, submitted, staged or chained, or a commit
/// of anonymous memory. Each comes back intact.
#[test]
fn read_only_views_map_sealed_memfds() {
    for &backends in &ALL {
        let (reservation, file, sink) = (read_only(), sealed(SEALED), memfd());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
            let target = engine.register(sink.try_clone().expect("dup")).expect("register");

            let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
            first.set_len(GRANULE);
            assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
            let write = SyscallOp::Write { target: target.into(), buf: first, offset: Some(0) };
            let _ticket = engine.submit(write).expect("submit");
            let done = only(engine);
            let whole = u32::try_from(GRANULE).expect("granule");
            assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
            assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));
            let Done::Write(first) = done.done else { panic!("a write") };

            // Advice that would make the view writable is refused;
            // dropping the pages only drops the mapping.
            let advise = SyscallOp::MemAdvise {
                buf: first.reset(),
                advice: Advice::PopulateWrite,
                vouch: None,
            };
            let refused = engine.submit(advise).expect_err("a read-only view");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::MemAdvise { buf, .. } = refused.op else { panic!("the advice") };
            let ticket = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::MemAdvise(first) = done.done else { panic!("the advice") };
            drop(ticket);
            let first = first.reset();
            assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file keeps them");

            let buf = IoBuf::new(reservation.take(1).expect("mapped"));
            let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
            let refused = engine.submit(read).expect_err("the kernel would write it");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::Read { buf, .. } = refused.op else { panic!("the read") };
            let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
            let refused = engine.queue(read).expect_err("staged too");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::Read { buf, .. } = refused.op else { panic!("the read") };
            let buf = if backends == URING {
                let read = SyscallOp::Read { target: target.into(), buf, offset: Some(0) };
                let refused = engine.submit_chain([read]).expect_err("chained too");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                let [SyscallOp::Read { buf, .. }] = refused.ops else { panic!("the read") };
                buf
            } else {
                buf
            };
            let recv = SyscallOp::Recv { target: socket.as_fd().into(), buf };
            let received = engine.submit(recv).expect_err("a receive writes it too");
            // The pool takes no socket, which routing finds first.
            let kind =
                if backends == POOL { ErrorKind::Unsupported } else { ErrorKind::InvalidInput };
            assert_eq!(received.error.kind(), kind);
            assert_eq!(engine.in_flight(), 0);
            assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));

            let commit = SyscallOp::VmCommit { range: granules(id, 2, 1) };
            let refused = engine.submit(commit).expect_err("no anonymous memory");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            assert!(!reservation.is_committed(2));
            drop((first, received));
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
        })
        .expect("engine");
    }
}

/// A read-only view populates at map time: a hole in the file gets its
/// page then, so later loads never fault for want of memory (`MemorySource`
/// on `VmSlice` rests on it). The file's allocated blocks grow by the
/// hole's size during the map (control: before it they cover only the
/// written granule).
#[test]
fn read_only_views_fill_holes_at_map() {
    let blocks = |file: &File| rustix::fs::fstat(file).expect("fstat").st_blocks;
    let granule_blocks = i64::try_from(GRANULE / 512).expect("blocks");
    for &backends in &ALL {
        let (reservation, file) = (read_only(), sealed(SEALED));
        assert_eq!(blocks(&file), granule_blocks, "only the written granule {backends:?}");
        Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let offset = u64::try_from(GRANULE).expect("offset");
            assert_eq!(map(engine, &file, offset, range), TerminalOutcome::Completed(0));
            let filled = granule_blocks.checked_mul(2).expect("blocks");
            assert_eq!(blocks(&file), filled, "the hole got its pages {backends:?}");
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// A read-only view maps only a memfd sealed against writing and
/// shrinking that reaches the whole range; anything else is refused
/// with the operation back, and the granules stay reserved.
#[test]
fn read_only_views_refuse_unsealed_files() {
    use rustix::fs::SealFlags;
    let short = sealed(SealFlags::empty());
    short.set_len(u64::try_from(GRANULE).expect("len")).expect("shrink");
    rustix::fs::fcntl_add_seals(&short, SEALED).expect("seal");
    // Not a memfd: `F_GET_SEALS` is `EINVAL`.
    let regular = File::open(std::env::current_exe().expect("exe")).expect("open");
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let files = [
        sealed(SealFlags::empty()),
        sealed(SealFlags::WRITE),
        sealed(SealFlags::SHRINK),
        // Writable mappings made before it stay writable.
        sealed(SealFlags::FUTURE_WRITE | SealFlags::SHRINK),
        short,
        regular,
    ];
    for &backends in &ALL {
        let reservation = read_only();
        Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            let targets = files.iter().map(AsFd::as_fd).chain([socket.as_fd()]);
            for (case, target) in targets.enumerate() {
                let op = SyscallOp::MemMap { target: target.into(), offset: 0, range, vouch: None };
                let refused = engine.submit(op).expect_err("refused");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput, "case {case}");
                core::assert_matches!(refused.op, SyscallOp::MemMap { .. });
            }
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            let ok = sealed(SEALED);
            assert_eq!(map(engine, &ok, 0, range), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// A peer process sends a sealed memfd and an unsealed one. The
/// sealed one maps into a read-only view whose bytes user code reads;
/// the unsealed one, which the peer could still write, never becomes
/// a safe CPU view and comes back intact.
#[test]
fn a_peer_memfd_maps_read_only_only_when_sealed() {
    use crate::net::{HandleBuf, HandleReceipt};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    const NAME: &str = "engine::tests::a_peer_memfd_maps_read_only_only_when_sealed";
    const CHILD: &str = "CHARON_TEST_PEER_MEMFD_CHILD";
    let routes = [URING, EPOLL];
    if std::env::var_os(CHILD).is_some() {
        let transport = std::io::stdin();
        for _ in routes {
            Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
                let handles = [OwnedFd::from(sealed(SEALED)), OwnedFd::from(mappable())];
                let send = SyscallOp::SendHandles {
                    target: transport.as_fd().into(),
                    marker: b'm',
                    transfer: crate::op::HandleTransfer::Copy,
                    handles: handles.into_iter().collect(),
                };
                let _ticket = engine.submit(send).expect("send to parent");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            })
            .expect("engine");
        }
        return;
    }

    let (transport, child_transport) = UnixStream::pair().expect("stream pair");
    let status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", NAME])
        .env(CHILD, "1")
        .stdin(Stdio::from(OwnedFd::from(child_transport)))
        .status()
        .expect("sender process");
    assert!(status.success());
    for backends in routes {
        let reservation = read_only();
        Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let recv = SyscallOp::RecvHandles {
                target: transport.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            };
            let _ticket = engine.submit(recv).expect("receive");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = done.done else { panic!("receive buffer") };
            let Some(HandleReceipt::Message { marker: b'm', handles }) = buf.take() else {
                panic!("two memfds");
            };
            let [sealed_file, open_file] = handles.into_array().expect("two handles");

            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            let op = SyscallOp::MemMap {
                target: open_file.as_fd().into(),
                offset: 0,
                range,
                vouch: None,
            };
            let refused = engine.submit(op).expect_err("the peer could still write it");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(refused.op, SyscallOp::MemMap { .. });

            assert_eq!(map(engine, &sealed_file, 0, range), TerminalOutcome::Completed(0));
            let mut view = IoBuf::new(reservation.take(0).expect("mapped"));
            view.set_len(GRANULE);
            assert!(view.as_slice().iter().all(|&byte| byte == 0x5a), "the peer's bytes");
            drop(view);
            let _ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("unmap");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// Maps `file` from `offset` into `range` on the caller's word and
/// returns the outcome.
fn map_vouched<'e, A: crate::state::Access>(
    engine: &mut Engine<'e, VmSlice<'_, A>>,
    file: &impl AsFd,
    offset: u64,
    range: VmRange<'e>,
) -> TerminalOutcome {
    // SAFETY: each test's file is its own; nothing but the
    // reservation's slices reads, writes or shrinks it while the
    // granules map it.
    let vouch = Some(unsafe { crate::vm::Vouch::new() });
    let op = SyscallOp::MemMap { target: file.as_fd().into(), offset, range, vouch };
    let _ticket = engine.submit(op).expect("submit");
    let done = only(engine);
    core::assert_matches!(done.done, Done::MemMap, "a map completes as one");
    done.outcome
}

/// A reservation of four 64 KiB granules of anonymous memory, which
/// maps a file only on the caller's word.
fn read_write() -> Reservation {
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    Reservation::new(order, 4).expect("reserve")
}

/// On the caller's word, a `ReadWrite` reservation maps any regular
/// file readable and writable: user code reads the file's bytes and
/// its stores reach the file; the kernel sends from the view. Without
/// the word the map is refused, the operation back intact. Unmapping
/// reserves the granules again, so they commit anonymous memory.
#[test]
fn vouched_views_read_and_write_files() {
    for &backends in &ALL {
        let (reservation, file, sink) = (read_write(), mappable(), memfd());
        Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            let op =
                SyscallOp::MemMap { target: file.as_fd().into(), offset: 0, range, vouch: None };
            let refused = engine.submit(op).expect_err("no word");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(refused.op, SyscallOp::MemMap { vouch: None, .. });
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            // An unmap of anonymous memory: busy while a slice holds
            // it, invalid once given back.
            let third = granules(id, 2, 1);
            assert_eq!(change(engine, third, Change::Commit), TerminalOutcome::Completed(0));
            let held = reservation.take(2).expect("committed");
            let unmap = SyscallOp::MemUnmap { range: third };
            assert_eq!(engine.submit(unmap).expect_err("taken").error.kind(), ErrorKind::Busy);
            drop(held);
            let unmap = SyscallOp::MemUnmap { range: third };
            let anonymous = engine.submit(unmap).expect_err("no file");
            assert_eq!(anonymous.error.kind(), ErrorKind::InvalidInput);

            assert_eq!(map_vouched(engine, &file, 0, range), TerminalOutcome::Completed(0));
            let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
            first.set_len(GRANULE);
            assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
            let mut second = IoBuf::new(reservation.take(1).expect("mapped"));
            second.set_len(GRANULE);
            second.as_mut_slice().fill(0xa5);

            let target = engine.register(sink.try_clone().expect("dup")).expect("register");
            let write = SyscallOp::Write { target: target.into(), buf: first, offset: Some(0) };
            let _ticket = engine.submit(write).expect("submit");
            let done = only(engine);
            let whole = u32::try_from(GRANULE).expect("granule");
            assert_eq!(done.outcome, TerminalOutcome::Completed(whole));
            assert!(file_contents(&sink, GRANULE).iter().all(|&byte| byte == 0x5a));

            let busy = engine.submit(SyscallOp::MemUnmap { range }).expect_err("taken");
            assert_eq!(busy.error.kind(), ErrorKind::Busy);
            drop((done, second));
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            let mut stored = vec![0; GRANULE];
            let at = u64::try_from(GRANULE).expect("offset");
            file.read_exact_at(&mut stored, at).expect("read");
            assert!(stored.iter().all(|&byte| byte == 0xa5), "stores reach the file");
            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// On the caller's word, a `ReadOnly` reservation maps a file that is
/// not sealed, read-only: user code reads it, and nothing that would
/// write it starts.
#[test]
fn vouched_read_only_views_map_unsealed_files() {
    for &backends in &ALL {
        let (reservation, file, source) = (read_only(), mappable(), memfd());
        Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            assert_eq!(map_vouched(engine, &file, 0, range), TerminalOutcome::Completed(0));
            let mut first = IoBuf::new(reservation.take(0).expect("mapped"));
            first.set_len(GRANULE);
            assert!(first.as_slice().iter().all(|&byte| byte == 0x5a), "the file's bytes");
            assert_eq!(first.protection(), Protection::ReadOnly);
            let buf = IoBuf::new(reservation.take(1).expect("mapped"));
            let read = SyscallOp::Read { target: source.as_fd().into(), buf, offset: Some(0) };
            let refused = engine.submit(read).expect_err("the kernel would write it");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            drop((first, refused));
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// A view on the caller's word populates at map time, for reading
/// only: a hole in the file gets its page, so later loads never fault
/// for want of memory, and the file's modification time stays as it
/// was (populating for writing would change it, and allocate blocks a
/// failed map could not give back). Control: before the map the
/// file's blocks cover only the written granule.
#[test]
fn vouched_views_fill_holes_at_map() {
    let stat = |file: &File| rustix::fs::fstat(file).expect("fstat");
    let granule_blocks = i64::try_from(GRANULE / 512).expect("blocks");
    for &backends in &ALL {
        let (reservation, file) = (read_write(), mappable());
        let before = stat(&file);
        assert_eq!(before.st_blocks, granule_blocks, "only the written granule {backends:?}");
        Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let offset = u64::try_from(GRANULE).expect("offset");
            assert_eq!(map_vouched(engine, &file, offset, range), TerminalOutcome::Completed(0));
            let after = stat(&file);
            let filled = granule_blocks.checked_mul(2).expect("blocks");
            assert_eq!(after.st_blocks, filled, "the hole got its pages {backends:?}");
            let times = |s: &rustix::fs::Stat| (s.st_mtime, s.st_mtime_nsec);
            assert_eq!(times(&after), times(&before), "nothing was written {backends:?}");
            assert_eq!(change(engine, range, Change::Unmap), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// A view on the caller's word still needs a regular file that
/// reaches the whole range; a file the system refuses to map writable
/// (opened read-only) fails with no effect. The granules stay
/// reserved either way.
#[test]
fn vouched_views_refuse_what_cannot_back_them() {
    let short = mappable();
    short.set_len(u64::try_from(GRANULE).expect("len")).expect("shrink");
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let exe = std::env::current_exe().expect("exe");
    let read_only_file = File::open(&exe).expect("open");
    assert!(
        read_only_file.metadata().expect("stat").len() >= u64::try_from(2 * GRANULE).expect("len"),
        "the test binary covers the range"
    );
    for &backends in &ALL {
        let reservation = read_write();
        Engine::<VmSlice<'_>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            for (case, target) in [short.as_fd(), socket.as_fd()].into_iter().enumerate() {
                // SAFETY: the map is refused before anything is mapped.
                let vouch = Some(unsafe { crate::vm::Vouch::new() });
                let op = SyscallOp::MemMap { target: target.into(), offset: 0, range, vouch };
                let refused = engine.submit(op).expect_err("refused");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput, "case {case}");
            }
            let outcome = map_vouched(engine, &read_only_file, 0, range);
            core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. },
                "{outcome:?}"
            );
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
            assert_eq!(map_vouched(engine, &mappable(), 0, range), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// The kernel behaviour a read-only view's `MemorySource` rests on: a
/// memfd sealed against writing refuses writes and writable shared
/// mappings, and one sealed against shrinking keeps its size; a
/// read-only shared mapping of it cannot be made writable; and the
/// write seal cannot be added while a writable shared mapping exists.
#[test]
fn sealed_memfds_refuse_writes_and_shrinking() {
    use rustix::io::Errno;
    use rustix::mm::{MapFlags, MprotectFlags, ProtFlags};
    let file = sealed(SEALED);
    let len = 2 * GRANULE;
    let write = ProtFlags::READ | ProtFlags::WRITE;
    // SAFETY: a new mapping where the kernel chooses replaces nothing.
    let writable =
        unsafe { rustix::mm::mmap(core::ptr::null_mut(), len, write, MapFlags::SHARED, &file, 0) };
    assert_eq!(writable.expect_err("sealed"), Errno::PERM);
    assert_eq!(
        file.write_at(b"x", 0).expect_err("sealed").raw_os_error(),
        Some(Errno::PERM.raw_os_error())
    );
    let shorter = u64::try_from(GRANULE).expect("len");
    assert_eq!(
        file.set_len(shorter).expect_err("sealed").raw_os_error(),
        Some(Errno::PERM.raw_os_error())
    );
    // Punching a hole would take pages away as a shrink does.
    let punch = rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE;
    let punched = rustix::fs::fallocate(&file, punch, 0, shorter);
    assert_eq!(punched.expect_err("sealed"), Errno::PERM);
    let open = sealed(rustix::fs::SealFlags::empty());
    rustix::fs::fallocate(&open, punch, 0, shorter).expect("unsealed, it punches");
    let read = ProtFlags::READ;
    // SAFETY: as above.
    let view =
        unsafe { rustix::mm::mmap(core::ptr::null_mut(), len, read, MapFlags::SHARED, &file, 0) }
            .expect("a read-only view");
    // SAFETY: `view` is the mapping just made, which nothing refers to.
    let upgrade =
        unsafe { rustix::mm::mprotect(view, len, MprotectFlags::READ | MprotectFlags::WRITE) };
    assert_eq!(upgrade.expect_err("stays read-only"), Errno::ACCESS);
    // SAFETY: as above; nothing refers to it.
    unsafe { rustix::mm::munmap(view, len) }.expect("unmap");

    let open = sealed(rustix::fs::SealFlags::empty());
    // SAFETY: as above.
    let mapped =
        unsafe { rustix::mm::mmap(core::ptr::null_mut(), len, write, MapFlags::SHARED, &open, 0) }
            .expect("writable while unsealed");
    let busy = rustix::fs::fcntl_add_seals(&open, rustix::fs::SealFlags::WRITE);
    assert_eq!(busy.expect_err("mapped writable"), Errno::BUSY);
    // SAFETY: as above.
    unsafe { rustix::mm::munmap(mapped, len) }.expect("unmap");
    rustix::fs::fcntl_add_seals(&open, rustix::fs::SealFlags::WRITE).expect("unmapped");
}

/// A reservation user code reads and writes maps no file.
#[test]
fn read_write_reservations_refuse_files() {
    let (reservation, file) = (reservation(), mappable());
    Engine::<VmSlice<'_>>::scope(&PCB, &mapping(POOL), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let range = granules(id, 0, 1);
        let op = SyscallOp::MemMap { target: file.as_fd().into(), offset: 0, range, vouch: None };
        let refused = engine.submit(op).expect_err("refused");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
    })
    .expect("engine");
}

/// A file the system refuses to map (shared and writable, opened
/// read-only: `EACCES`) fails with no effect, before anything moves:
/// the granules are reserved and map the next file.
#[test]
fn refused_files_leave_granules_reserved() {
    for &backends in &ALL {
        let (reservation, file) = (kernel_only(), mappable());
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file));
        let read_only = File::open(path).expect("reopen read-only");
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            let TerminalOutcome::Failed { error, effect } = map(engine, &read_only, 0, range)
            else {
                panic!("a read-only file maps only read-only");
            };
            assert_eq!(error.os_code(), rustix::io::Errno::ACCESS.raw_os_error());
            assert_eq!(effect, FailureEffect::NoEffect);
            assert!(!reservation.is_committed(0));
            assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
        })
        .expect("engine");
    }
}

/// Cancelling a map or unmap stops it only before it starts, leaving
/// the granules as they were; either way they end as the outcome says.
/// By default the pool maps only where a map refused at the limit of
/// mappings can leave its granules reserved: where the reservation's
/// mapping can be named. Elsewhere a map is refused at submit, the
/// operation intact, unless Q7 accepts losing granules at the limit.
#[test]
fn maps_need_names_or_q7() {
    let names = crate::sys::os::names();
    for &backends in &ALL {
        for (quirks, maps) in [(Quirks::empty(), names), (Quirks::MAP_MAY_LOSE_GRANULES, true)] {
            let (reservation, file) = (kernel_only(), mappable());
            let config = config(backends).with_quirks(quirks);
            Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &config, |engine| {
                assert_eq!(engine.supports(SyscallOpKind::MemMap), maps, "{quirks:?}");
                let id = engine.register_reservation(&reservation).expect("register");
                let range = granules(id, 0, 1);
                if maps {
                    assert_eq!(map(engine, &file, 0, range), TerminalOutcome::Completed(0));
                    return;
                }
                let op = SyscallOp::MemMap {
                    target: file.as_fd().into(),
                    offset: 0,
                    range,
                    vouch: None,
                };
                let refused = engine.submit(op).expect_err("no names");
                assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(refused.op, SyscallOp::MemMap { .. }, "handed back");
                assert!(!reservation.is_committed(0), "untouched");
            })
            .expect("engine");
        }
    }
}

#[test]
fn cancelled_maps_leave_granules_as_they_were() {
    for &backends in &ALL {
        let (reservation, file) = (kernel_only(), mappable());
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &mapping(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 2);
            for _ in 0..50 {
                let op = SyscallOp::MemMap {
                    target: file.as_fd().into(),
                    offset: 0,
                    range,
                    vouch: None,
                };
                let ticket = engine.submit(op).expect("submit");
                let _canceling = engine.cancel(ticket);
                let outcome = only(engine).outcome;
                let mapped = outcome == TerminalOutcome::Completed(0);
                let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                assert!(mapped || stopped, "{outcome:?}");
                assert_eq!(reservation.is_committed(1), mapped);
                if !mapped {
                    continue;
                }
                let ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("submit");
                let _canceling = engine.cancel(ticket);
                let outcome = only(engine).outcome;
                let unmapped = outcome == TerminalOutcome::Completed(0);
                let stopped = outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                assert!(unmapped || stopped, "{outcome:?}");
                assert_eq!(reservation.is_committed(1), !unmapped);
                if !unmapped {
                    let outcome = change(engine, range, Change::Unmap);
                    assert_eq!(outcome, TerminalOutcome::Completed(0));
                }
            }
        })
        .expect("engine");
    }
}

#[test]
fn oversized_rings_are_rejected_not_shrunk() {
    let rejected =
        Engine::<Heap>::scope(&PCB, &config(URING).with_ring_entries(MAX_RING_ENTRIES + 1), |_| ())
            .expect_err("io_uring takes at most 32768 entries");
    assert_eq!(rejected.kind(), ErrorKind::InvalidInput);
    // Without io_uring the setting is unused.
    Engine::<Heap>::scope(&PCB, &config(EPOLL).with_ring_entries(MAX_RING_ENTRIES + 1), |engine| {
        assert_eq!(engine.active_backends(), EPOLL);
    })
    .expect("engine");
    // The largest ring is created as asked, its completion queue capped
    // at 65536 entries: (65536 - 2) / 3 operations.
    let largest = config(URING).with_ring_entries(MAX_RING_ENTRIES).with_capacity(1 << 16);
    Engine::<Heap>::scope(&PCB, &largest, |engine| {
        assert_eq!(engine.active_backends(), URING);
        assert_eq!(engine.capacity(), 21844);
    })
    .expect("engine");
}

#[test]
fn oversized_rings_can_be_clamped_explicitly() {
    let config = config(URING)
        .with_ring_entries(u32::MAX)
        .with_capacity(1 << 16)
        .with_quirks(Quirks::CLAMP_RING_ENTRIES);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        assert_eq!(engine.active_backends(), URING);
        assert_eq!(engine.drivers.primary().max_chain_len(), usize_from(MAX_RING_ENTRIES));
        assert_eq!(engine.drivers.primary().cq_entries(), Some(65536));
        assert_eq!(engine.capacity(), 21844);
    })
    .expect("engine");
}

#[test]
fn copying_send_opt_in_handles_unsupported_socket_families() {
    for backend in [URING, EPOLL] {
        let config = config(backend).with_quirks(Quirks::COPY_ZERO_COPY_SEND);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let (left, mut right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            right.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            assert!(engine.supports(SyscallOpKind::SendZeroCopy));
            let ticket = engine.submit(SyscallOp::SendZeroCopy { target: left.as_fd().into(), buf: filled(b"copy") }).expect("send");
            drop(left);
            let completion = only(engine);
            assert_eq!(completion.cookie, ticket.cookie());
            assert_eq!(completion.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(completion.done, Done::SendZeroCopy(buf) if buf.as_slice() == b"copy");
            let mut out = [0; 4];
            std::io::Read::read_exact(&mut right, &mut out).expect("receive");
            assert_eq!(&out, b"copy");
            assert!(engine.wait().expect("wait").is_none());
        }).expect("engine");
    }
}

#[test]
fn rejected_operation_comes_back_intact() {
    let config = config(URING).with_capacity(1);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let file = memfd();
        let _first = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let rejected = engine
            .submit(SyscallOp::Write {
                target: file.as_fd().into(),
                buf: filled(b"acheron"),
                offset: Some(3),
            })
            .expect_err("the engine is full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        let SyscallOp::Write { buf, offset, .. } = rejected.op else {
            panic!("not the write that was submitted")
        };
        assert_eq!((buf.as_slice(), offset), (&b"acheron"[..], Some(3)));
        assert_eq!(engine.in_flight(), 1);
    })
    .expect("engine");
}

#[test]
fn io_uring_stages_until_the_next_kernel_entry() {
    each(&[URING], |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let write = SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
        let _ticket = engine.queue(write).expect("queue");
        assert_eq!(file_contents(&file, 4), b"", "staged, not yet handed over");
        // No explicit flush: waiting hands staged entries over.
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(file_contents(&file, 4), b"obol");
    });
}

#[test]
fn unregistering_hands_staged_operations_over_first() {
    each(&[URING], |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let write = SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
        let _ticket = engine.queue(write).expect("queue");
        // Closing the engine's descriptor must not strand the entry.
        drop(engine.unregister(id).expect("unregister"));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(file_contents(&file, 4), b"obol");
    });
}

#[test]
fn chains_run_in_order() {
    each(&[URING], |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let tickets = engine
            .submit_chain([
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(4).expect("heap"),
                    offset: Some(0),
                },
            ])
            .expect("chain");
        let mut read = None;
        while let Some(done) = engine.wait().expect("wait") {
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{:?}", done.cookie);
            if let Done::Read(buf) = done.done {
                assert_eq!(done.cookie, tickets[1].cookie());
                read = Some(buf);
            }
        }
        // Without the link the read could have run first and seen nothing.
        assert_eq!(read.expect("read completed").as_slice(), b"styx");
    });
}

#[test]
fn a_failed_link_cancels_the_rest() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let [write, timeout] = engine
            .submit_chain([
                SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: None },
                // Unlinked, it would run its course and complete.
                SyscallOp::Timeout { duration: Duration::from_secs(2) },
            ])
            .expect("chain");
        let mut outcomes = [None, None];
        while let Some(done) = engine.wait().expect("wait") {
            let at = usize::from(done.cookie == timeout.cookie());
            outcomes[at] = Some(done.outcome);
        }
        core::assert_matches!(
            outcomes[0],
            Some(TerminalOutcome::Failed { .. }),
            "{:?} {write:?}",
            outcomes[0]
        );
        assert_eq!(outcomes[1], Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)));
    });
}

#[test]
fn an_expired_timeout_ends_the_chain() {
    each(&[URING], |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let _tickets = engine
            .submit_chain([
                SyscallOp::Timeout { duration: Duration::from_millis(1) },
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
            ])
            .expect("chain");
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push(done.outcome);
        }
        assert_eq!(
            outcomes,
            [TerminalOutcome::Completed(0), TerminalOutcome::Canceled(CancelEffect::NoEffect)]
        );
        assert!(file_contents(&file, 4).is_empty(), "the write never ran");
    });
}

/// Waits for every completion and returns the outcomes in ticket
/// order.
fn outcomes<const N: usize>(
    engine: &mut Engine<'_, Heap>,
    tickets: &[Ticket<'_, Running>; N],
) -> [Option<TerminalOutcome>; N] {
    let mut outcomes = [None; N];
    while let Some(done) = engine.wait().expect("wait") {
        let (_, slot) = tickets
            .iter()
            .zip(outcomes.iter_mut())
            .find(|(ticket, _)| ticket.cookie() == done.cookie)
            .expect("a ticket of the chain");
        *slot = Some(done.outcome);
    }
    outcomes
}

#[test]
fn a_link_timeout_cancels_a_slow_operation() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let started = Instant::now();
        let tickets = engine
            .submit_chain([
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: None,
                },
                SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
            ])
            .expect("chain");
        assert_eq!(
            outcomes(engine, &tickets),
            [
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                Some(TerminalOutcome::Completed(0)),
            ]
        );
        assert!(started.elapsed() >= Duration::from_millis(20), "not before the deadline");
    });
}

#[test]
fn a_link_timeout_is_cancelled_when_its_operation_finishes_first() {
    each(&[URING], |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        std::io::Write::write_all(&mut writer, b"obol").expect("fill");
        let id = engine.register(reader).expect("register");
        let started = Instant::now();
        let tickets = engine
            .submit_chain([
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: None,
                },
                SyscallOp::LinkTimeout { duration: Duration::from_secs(10) },
            ])
            .expect("chain");
        assert_eq!(
            outcomes(engine, &tickets),
            [
                Some(TerminalOutcome::Completed(4)),
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
            ]
        );
        assert!(started.elapsed() < Duration::from_secs(5), "the deadline was not waited out");
    });
}

/// The kernel arms a link timeout only once its operation's first
/// attempt returns. A splice makes that attempt in a worker and waits
/// there on its empty pipe, so the deadline never fires. Driven below
/// the engine, which refuses this chain, and ended by cancelling the
/// splice.
#[test]
fn a_link_timeout_cannot_bound_a_worker() {
    each(&[URING], |engine| {
        let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
        let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
        let ops = [
            splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None),
            SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
        ];
        let requests = describe_all(
            &ops,
            &engine.files,
            &engine.reservations,
            engine.drivers.primary(),
            engine.pcb,
            engine.quirks,
        )
        .expect("describe");
        let keys = engine.slots.next_keys::<2>().expect("room");
        let [splicing, deadline] = chain_cookies(&ops, keys).expect("cookies");
        let started = engine
            .drivers
            .primary_mut()
            .start_chain([splicing, deadline].into_iter().zip(&requests));
        core::assert_matches!(started, Start::Accepted);
        thread::sleep(Duration::from_millis(200));
        let mut events = VecDeque::new();
        engine.drivers.primary_mut().poll(&mut events, Wait::No).expect("poll");
        assert!(events.is_empty(), "the deadline never fired: {events:?}");

        engine.drivers.primary_mut().cancel(splicing);
        while events.len() < 2 {
            engine.drivers.primary_mut().poll(&mut events, Wait::Yes).expect("poll");
        }
        let outcome = |cookie| {
            let event = events.iter().find(|event| event.cookie == cookie).expect("event");
            event.result.as_ref().map_err(Error::kind).copied()
        };
        // The splice was interrupted in its worker; the deadline never ran.
        assert_eq!(outcome(splicing), Err(ErrorKind::Interrupted));
        assert_eq!(outcome(deadline), Err(ErrorKind::Canceled));
    });
}

/// A link timeout right after an operation the kernel always runs in
/// a worker is refused: its deadline would never fire.
#[test]
fn a_link_timeout_after_worker_only_work_is_refused() {
    each(&[URING], |engine| {
        let (a_reader, _a_writer) = std::io::pipe().expect("pipe");
        let (_b_reader, b_writer) = std::io::pipe().expect("pipe");
        let from = engine.register(a_reader).expect("register");
        let to = engine.register(b_writer).expect("register");
        let file = engine.register(memfd()).expect("register");
        let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_millis(1) };

        // fsync first: should the check be missing, it ends by itself.
        let rejected = engine
            .submit_chain([SyscallOp::FsSync { target: file.into(), data_only: false }, timeout()])
            .expect_err("fsync");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let rejected = engine
            .submit_chain([splice(from.into(), None, to.into(), None), timeout()])
            .expect_err("splice");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.ops, [SyscallOp::Splice { .. }, _], "returned intact");
        let rejected = engine
            .submit_chain([SyscallOp::Tee { from: from.into(), to: to.into(), len: 16 }, timeout()])
            .expect_err("tee");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(engine.reap().is_none(), "nothing reached the kernel");
        assert_eq!(engine.in_flight(), 0);

        // Unbounded, the same work runs.
        let _tickets = engine
            .submit_chain([SyscallOp::FsSync { target: file.into(), data_only: false }])
            .expect("fsync alone");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn the_chain_goes_on_after_a_bounded_operation_in_time() {
    each(&[URING], |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        // Enough to fill the read: a short read ends a chain by itself.
        std::io::Write::write_all(&mut writer, b"abcdefgh").expect("fill");
        let id = engine.register(reader).expect("register");
        let file = memfd();
        let out = engine.register(file.try_clone().expect("dup")).expect("register");
        let tickets = engine
            .submit_chain([
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: None,
                },
                SyscallOp::LinkTimeout { duration: Duration::from_secs(10) },
                SyscallOp::Write { target: out.into(), buf: filled(b"obol"), offset: Some(0) },
            ])
            .expect("chain");
        assert_eq!(
            outcomes(engine, &tickets),
            [
                Some(TerminalOutcome::Completed(8)),
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                Some(TerminalOutcome::Completed(4)),
            ]
        );
        assert_eq!(file_contents(&file, 4), b"obol", "the write ran");
    });
}

#[test]
fn an_expired_link_timeout_ends_the_chain() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let file = memfd();
        let out = engine.register(file.try_clone().expect("dup")).expect("register");
        let tickets = engine
            .submit_chain([
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: None,
                },
                SyscallOp::LinkTimeout { duration: Duration::from_millis(10) },
                SyscallOp::Write { target: out.into(), buf: filled(b"obol"), offset: Some(0) },
            ])
            .expect("chain");
        assert_eq!(
            outcomes(engine, &tickets),
            [
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                Some(TerminalOutcome::Completed(0)),
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
            ]
        );
        assert!(file_contents(&file, 4).is_empty(), "the write never ran");
    });
}

/// A link timeout needs an operation directly before it in a chain;
/// anything else comes back intact, before the kernel sees it.
#[test]
fn a_link_timeout_must_follow_an_operation() {
    each(&[URING], |engine| {
        let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_millis(1) };
        let alone = engine.submit(timeout()).expect_err("alone");
        assert_eq!(alone.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(alone.op, SyscallOp::LinkTimeout { .. });
        let staged = engine.queue(timeout()).expect_err("staged");
        assert_eq!(staged.error.kind(), ErrorKind::InvalidInput);

        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let read = || SyscallOp::Read {
            target: id.into(),
            buf: IoBuf::try_heap(8).expect("heap"),
            offset: None,
        };
        let first = engine.submit_chain([timeout(), read()]).expect_err("first");
        assert_eq!(first.error.kind(), ErrorKind::InvalidInput);
        let twice = engine.submit_chain([read(), timeout(), timeout()]).expect_err("twice");
        assert_eq!(twice.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(twice.ops, [SyscallOp::Read { .. }, _, _], "returned intact");
        assert!(engine.reap().is_none(), "nothing reached the kernel");
        assert_eq!(engine.in_flight(), 0);
    });
    // Without a linking primary there is no route at all.
    each(&[EPOLL, POOL], |engine| {
        let rejected = engine
            .submit(SyscallOp::LinkTimeout { duration: Duration::from_millis(1) })
            .expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

#[test]
fn cancelling_either_end_of_a_bounded_operation() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let read = || SyscallOp::Read {
            target: id.into(),
            buf: IoBuf::try_heap(8).expect("heap"),
            offset: None,
        };
        let timeout = || SyscallOp::LinkTimeout { duration: Duration::from_secs(10) };

        // Cancelling the operation cancels its link timeout as well.
        let [operation, deadline] = engine.submit_chain([read(), timeout()]).expect("chain");
        let deadline_cookie = deadline.cookie();
        let operation = engine.cancel(operation);
        let found =
            outcomes(engine, &[Ticket::new(operation.cookie()), Ticket::new(deadline_cookie)]);
        assert_eq!(
            found,
            [
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
            ]
        );

        // Cancelling the link timeout does nothing: the kernel cannot
        // find it by its ticket, so the deadline still ends the read.
        let started = Instant::now();
        let [operation, deadline] = engine
            .submit_chain([read(), SyscallOp::LinkTimeout { duration: Duration::from_millis(50) }])
            .expect("chain");
        let deadline = engine.cancel(deadline);
        let found = outcomes(engine, &[operation, Ticket::new(deadline.cookie())]);
        assert_eq!(
            found,
            [
                Some(TerminalOutcome::Canceled(CancelEffect::NoEffect)),
                Some(TerminalOutcome::Completed(0)),
            ]
        );
        assert!(started.elapsed() >= Duration::from_millis(50), "only at the deadline");
    });
}

/// Without `MSG_WAITALL` a short receive is a success to the kernel,
/// so it does not end the chain the way a short file transfer does.
#[test]
fn a_short_receive_does_not_end_the_chain() {
    each(&[URING], |engine| {
        let (mut left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        std::io::Write::write_all(&mut left, b"ab").expect("send");
        let socket = engine.register(right).expect("register socket");
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let _tickets = engine
            .submit_chain([
                SyscallOp::Recv { target: socket.into(), buf: IoBuf::try_heap(8).expect("heap") },
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
            ])
            .expect("chain");
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push(done.outcome);
        }
        assert_eq!(outcomes, [TerminalOutcome::Completed(2), TerminalOutcome::Completed(4)]);
        assert_eq!(file_contents(&file, 4), b"obol", "the write ran");
    });
}

#[test]
fn linked_targets_stay_registered_until_they_run() {
    each(&[URING], |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let gate = engine.register(reader).expect("register gate");
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let _tickets = engine
            .submit_chain([
                // Exactly one byte, so the read is not short.
                SyscallOp::Read {
                    target: gate.into(),
                    buf: IoBuf::try_heap(1).expect("heap"),
                    offset: None,
                },
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
            ])
            .expect("chain");
        // The write has not started; its file must not be closed yet.
        assert_eq!(engine.unregister(id).expect_err("in use").kind(), ErrorKind::Busy);
        std::io::Write::write_all(&mut writer, b"!").expect("open the gate");
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push(done.outcome);
        }
        assert_eq!(outcomes, [TerminalOutcome::Completed(1), TerminalOutcome::Completed(4)]);
        assert_eq!(file_contents(&file, 4), b"obol");
        engine.unregister(id).expect("released once the chain finished");
    });
}

#[test]
fn rejected_chains_come_back_intact() {
    // No kernel linking without io_uring.
    each(&[EPOLL, POOL], |engine| {
        let id = engine.register(memfd()).expect("register");
        let chain = [SyscallOp::Write { target: id.into(), buf: filled(b"abc"), offset: Some(0) }];
        let rejected = engine.submit_chain(chain).expect_err("cannot link");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let [SyscallOp::Write { buf, .. }] = rejected.ops else { panic!("changed") };
        assert_eq!(buf.as_slice(), b"abc");
        assert_eq!(engine.in_flight(), 0);
    });
    each(&[URING], |engine| {
        // More links than slots.
        let too_long: [SyscallOp<'_, 'static, Heap>; 9] =
            core::array::from_fn(|_| SyscallOp::Timeout { duration: Duration::ZERO });
        let rejected = engine.submit_chain(too_long).expect_err("8 slots");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        // A stale file anywhere rejects the whole chain.
        let id = engine.register(memfd()).expect("register");
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit_chain([
                SyscallOp::Timeout { duration: Duration::ZERO },
                SyscallOp::FsSync { target: id.into(), data_only: false },
            ])
            .expect_err("stale");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(engine.in_flight(), 0);
        // An empty chain is trivially accepted.
        let [] = engine.submit_chain::<0>([]).expect("empty");
    });
}

/// Negative control: only memory inside a pinned slab is lowered, and
/// its index comes from the slab that holds it.
#[test]
fn unpinned_slabs_take_the_plain_path() {
    let (pinned, unpinned) = (slab(), slab());
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        engine.register_slab(&pinned).expect("register");
        let file = memfd();
        for (slab, fixed) in [(&unpinned, 0), (&pinned, 1)] {
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"x");
            let _ticket = engine
                .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            assert_eq!(engine.fixed_transfers(), Some(fixed));
        }
    })
    .expect("engine");
}

#[test]
fn slabs_beyond_one_buffer_are_refused() {
    use crate::slab::{GranuleOrder, PageSize};
    // Two 1 GiB granules: mapped lazily, never touched.
    let order = GranuleOrder::new(GranuleOrder::MAX).expect("order");
    let big = Slab::new(order, 2, PageSize::Base).expect("slab");
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        let refused = engine.register_slab(&big).expect_err("larger than one buffer");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    })
    .expect("engine");
}

/// `MSG_NOSIGNAL`: the result is an error, not a signal. (The test
/// harness ignores `SIGPIPE`, so this checks the result only.)
#[test]
fn sending_to_a_closed_peer_is_a_broken_pipe() {
    each(&POLLERS, |engine| {
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        // A child that another test forks holds a copy until it calls `exec`.
        right.shutdown(std::net::Shutdown::Both).expect("shutdown");
        drop(right);
        let _ticket = engine
            .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"x") })
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("sent to nobody: {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert_eq!(effect, FailureEffect::NoEffect);
    });
}

#[test]
fn zero_copy_sends_complete_after_the_release_notification() {
    each(&[URING], |engine| {
        let (client, server) = tcp_pair();
        let ticket = engine
            .submit(SyscallOp::SendZeroCopy { target: client.as_fd().into(), buf: filled(b"obol") })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::SendZeroCopy(ref buf) if buf.as_slice() == b"obol");
        // The kernel posted the result flagged `F_MORE`, then the
        // notification; the engine saw one completion.
        assert_eq!(engine.held_back(), Some(1));
        assert_eq!(engine.in_flight(), 0);
        assert!(engine.wait().expect("wait").is_none());
        assert_eq!(take(&server), b"obol");
    });
}

/// A loopback pair whose server end holds little and reads nothing yet.
fn stalled_pair() -> (std::net::TcpStream, std::net::TcpStream) {
    let (listener, address) = listener();
    // Inherited by the accepted socket, so the window starts small.
    // At 4 KiB, a reader that started late took over a minute under a
    // parallel test run, likely waiting on TCP's backed-off zero-window
    // probes (the loopback MSS is about 64 KiB); 256 KiB did not.
    rustix::net::sockopt::set_socket_recv_buffer_size(&listener, 256 << 10).expect("SO_RCVBUF");
    let client = std::net::TcpStream::connect(address).expect("connect");
    listener.set_nonblocking(false).expect("blocking");
    let (server, _) = listener.accept().expect("accept");
    (client, server)
}

/// Reads everything `server` receives until the client shuts down.
fn drain_peer(server: &std::net::TcpStream) -> usize {
    let read = std::io::copy(&mut &*server, &mut std::io::sink()).expect("read");
    usize::try_from(read).expect("fits")
}

const STALLED_LEN: usize = 4 << 20;

fn send_zero_copy<'e>(
    engine: &mut Engine<'e, Heap>,
    client: &std::net::TcpStream,
) -> Ticket<'e, Running> {
    engine
        .submit(SyscallOp::SendZeroCopy {
            target: client.as_fd().into(),
            buf: filled(&vec![7; STALLED_LEN]),
        })
        .expect("submit")
}

#[test]
#[ignore = "requires enabled Linux memfd_secret and io_uring"]
fn secret_buffer_refuses_pinning_operations_before_submission() {
    use crate::buf::SecretMemory;
    Engine::<SecretMemory>::scope(&PCB, &config(URING), |engine| {
        let (client, _server) = stalled_pair();
        let mut buffer = IoBuf::new(SecretMemory::try_new(4096).expect("secret memory"));
        buffer.fill_from(b"secret");
        let rejected = engine
            .submit(SyscallOp::SendZeroCopy { target: client.as_fd().into(), buf: buffer })
            .expect_err("pinning refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::SendZeroCopy { buf, .. } = rejected.op else { panic!("lost operation") };
        assert_eq!(buf.as_slice(), b"secret");
        let scratch = DirectScratch::new("no-pin");
        let fd = rustix::fs::openat(
            &scratch.dir,
            "direct",
            rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::DIRECT
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("direct file");
        let rejected = engine
            .submit(SyscallOp::ReadDirect { target: fd.as_fd().into(), buf, offset: 0 })
            .expect_err("direct pinning refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::ReadDirect { buf, .. } = rejected.op else { panic!("lost operation") };
        let rejected = engine
            .submit(SyscallOp::Read { target: fd.as_fd().into(), buf, offset: Some(0) })
            .expect_err("borrowed direct file pinning refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Read { buf, .. } = rejected.op else { panic!("lost operation") };
        let mut bufs = heapless::Vec::new();
        bufs.push(buf).expect("segment");
        let rejected = engine
            .submit(SyscallOp::ReadvDirect { target: fd.as_fd().into(), bufs, offset: 0 })
            .expect_err("vectored pinning refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::ReadvDirect { bufs, .. } = rejected.op else { panic!("lost operation") };
        assert_eq!(bufs.first().expect("buffer returned").as_slice(), b"secret");
        assert_eq!(engine.in_flight(), 0);
    })
    .expect("engine");
}

/// Waits until the send's result is in and only the release is owed.
fn until_held(engine: &mut Engine<'_, Heap>) {
    let start = Instant::now();
    while engine.held_back() != Some(1) {
        let early = engine.reap().map(|done| done.outcome);
        assert!(early.is_none(), "completed while the peer reads nothing: {early:?}");
        assert!(start.elapsed() < Duration::from_secs(5), "the result never came");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn zero_copy_holds_the_buffer_until_a_stalled_peer_reads() {
    let _pinning = pinning();
    each(&[URING], |engine| {
        let (client, server) = stalled_pair();
        let ticket = send_zero_copy(engine, &client);
        until_held(engine);
        // Cancelling after the result changes nothing: the kernel still
        // reads the buffer, so the engine still owns it.
        let canceling = engine.cancel(ticket);
        thread::sleep(Duration::from_millis(100));
        assert!(engine.reap().is_none());
        assert_eq!(engine.in_flight(), 1);
        thread::scope(|s| {
            let reader = s.spawn(|| drain_peer(&server));
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            // A short send that went through, not a cancellation.
            let TerminalOutcome::Completed(sent) = done.outcome else {
                panic!("released, yet {:?}", done.outcome)
            };
            assert!(sent > 0 && usize_from(sent) <= STALLED_LEN);
            core::assert_matches!(done.done, Done::SendZeroCopy(_));
            client.shutdown(std::net::Shutdown::Write).expect("shutdown");
            assert_eq!(reader.join().expect("reader"), usize_from(sent));
        });
    });
}

#[test]
fn teardown_waits_for_zero_copy_release_by_default() {
    const DELAY: Duration = Duration::from_millis(300);
    let _pinning = pinning();
    // The sockets outlive the engine, so closing one cannot release
    // the buffer.
    let (client, server) = stalled_pair();
    thread::scope(|s| {
        let start = Instant::now();
        let reader = s.spawn(|| {
            thread::sleep(DELAY);
            drain_peer(&server)
        });
        Engine::scope(&PCB, &config(URING), |engine| {
            assert_eq!(engine.active_backends(), URING);
            let _ticket = send_zero_copy(engine, &client);
            until_held(engine);
        })
        .expect("engine");
        let took = start.elapsed();
        client.shutdown(std::net::Shutdown::Write).expect("shutdown");
        assert!(reader.join().expect("reader") > 0);
        assert!(took >= DELAY, "returned before the kernel let go: {took:?}");
    });
}

#[test]
fn teardown_can_leak_unreleased_zero_copy_buffers() {
    const GRACE: Duration = Duration::from_millis(200);
    let _pinning = pinning();
    let (client, server) = stalled_pair();
    let leaky =
        config(URING).with_quirks(Quirks::LEAK_UNRELEASED_ZERO_COPY).with_release_grace(GRACE);
    let start = Instant::now();
    Engine::scope(&PCB, &leaky, |engine| {
        assert_eq!(engine.active_backends(), URING);
        let _ticket = send_zero_copy(engine, &client);
        until_held(engine);
    })
    .expect("engine");
    let took = start.elapsed();
    assert!(took >= GRACE, "gave up after {took:?}");
    assert!(took < Duration::from_secs(5), "waited for the peer: {took:?}");
    // The kernel still finishes the send from the leaked buffer.
    thread::scope(|s| {
        let reader = s.spawn(|| drain_peer(&server));
        thread::sleep(Duration::from_millis(100));
        client.shutdown(std::net::Shutdown::Write).expect("shutdown");
        assert!(reader.join().expect("reader") > 0);
    });
}

#[test]
fn teardown_does_not_wait_out_the_grace_needlessly() {
    let (client, server) = tcp_pair();
    let leaky = config(URING)
        .with_quirks(Quirks::LEAK_UNRELEASED_ZERO_COPY)
        .with_release_grace(Duration::from_secs(30));
    let start = Instant::now();
    Engine::scope(&PCB, &leaky, |engine| {
        let _ticket = engine
            .submit(SyscallOp::SendZeroCopy { target: client.as_fd().into(), buf: filled(b"obol") })
            .expect("submit");
    })
    .expect("engine");
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(take(&server), b"obol");
}

#[test]
fn zero_copy_needs_a_capable_socket() {
    each(&[URING], |engine| {
        // Unix-domain sockets cannot send zero-copy.
        let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let _ticket = engine
            .submit(SyscallOp::SendZeroCopy { target: left.as_fd().into(), buf: filled(b"x") })
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("not zero-copy capable, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert_eq!(effect, FailureEffect::NoEffect);
        core::assert_matches!(done.done, Done::SendZeroCopy(ref buf) if buf.as_slice() == b"x");
        assert!(engine.wait().expect("wait").is_none());
    });
    each(&[EPOLL, POOL], |engine| {
        let (client, _server) = tcp_pair();
        let rejected = engine
            .submit(SyscallOp::SendZeroCopy { target: client.as_fd().into(), buf: filled(b"x") })
            .expect_err("only io_uring sends zero-copy");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::SendZeroCopy { .. }, "comes back intact");
    });
}

/// `SharedPort` lets every shard's listener bind the same port; without
/// it the second bind fails.
#[test]
fn shared_port_lets_listeners_share_a_port() {
    each(&with_inline(), |engine| {
        let setup = shared_port();
        let first = set_up_socket(engine, &setup).expect("set up");
        assert_eq!(bind(engine, &first, "127.0.0.1:0"), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &first), TerminalOutcome::Completed(0));
        let address = rustix::net::getsockname(&first).expect("address");
        let address = core::net::SocketAddr::try_from(address).expect("IP").to_string();

        let second = set_up_socket(engine, &setup).expect("set up");
        assert_eq!(bind(engine, &second, &address), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &second), TerminalOutcome::Completed(0));

        let alone = new_socket(engine);
        let outcome = bind(engine, &alone, &address);
        core::assert_matches!(outcome, TerminalOutcome::Failed { error, .. }
                if error.kind() == ErrorKind::AddressInUse,
            "{outcome:?}"
        );
    });
}

/// A setup the socket refuses rejects the operation, intact; so does
/// eBPF steering with maps, before any socket exists.
#[test]
fn a_failing_setup_rejects_the_socket() {
    use crate::options::linux::{EbpfSteering, Steering};
    each(&with_inline(), |engine| {
        // An IPv6 option on an IPv4 socket.
        let mut setup = SocketSetup::new();
        setup.common.ipv6_v6only = Some(true);
        let kind = set_up_socket(engine, &setup).expect_err("refused");
        core::assert_matches!(kind, ErrorKind::Unsupported | ErrorKind::InvalidInput, "{kind:?}");

        let map = memfd();
        let mut setup = SocketSetup::new();
        setup.linux.steering = Some(Steering::Ebpf(EbpfSteering {
            prog: map.as_fd(),
            sockarray: Some(map.as_fd()),
            load_map: None,
            shard_index: 0,
        }));
        assert_eq!(set_up_socket(engine, &setup).expect_err("refused"), ErrorKind::Unsupported);
    });
}

/// A staged socket takes a `'static` setup: applied inline at `queue`,
/// a refusal rejected there, intact, with nothing left to flush.
#[test]
fn a_staged_socket_is_set_up_or_rejected() {
    const fn v6_only() -> SocketSetup<'static> {
        let mut setup = SocketSetup::new();
        setup.common.ipv6_v6only = Some(true);
        setup
    }
    static SHARED: SocketSetup<'static> = shared_port();
    static REFUSED: SocketSetup<'static> = v6_only();
    fn socket<'env>(setup: &'static SocketSetup<'static>) -> SyscallOp<'env, 'static, Heap> {
        SyscallOp::Socket {
            domain: SocketDomain::Ipv4,
            kind: SocketType::Stream,
            setup: Some(setup),
        }
    }
    each(&with_inline(), |engine| {
        let _ticket = engine.queue(socket(&SHARED)).expect("staged");
        engine.flush().expect("flush");
        let fd = created(only(engine));
        assert!(rustix::net::sockopt::socket_reuseport(&fd).expect("SO_REUSEPORT"));

        let rejected = engine.queue(socket(&REFUSED)).expect_err("refused");
        let kind = rejected.error.kind();
        core::assert_matches!(kind, ErrorKind::Unsupported | ErrorKind::InvalidInput, "{kind:?}");
        core::assert_matches!(rejected.op, SyscallOp::Socket { setup: Some(s), .. }
            if core::ptr::eq(s, &raw const REFUSED));
        engine.flush().expect("nothing staged");
        assert!(engine.reap().is_none(), "no completion for a rejection");
    });
}

#[test]
fn socket_creation_falls_back_to_the_pool() {
    each(&[URING], |engine| {
        engine.decline_on_uring(SyscallOpKind::Socket);
        drop(new_socket(engine));
    });
}

#[test]
fn io_uring_registers_files_in_its_fixed_table() {
    use crate::sys::Attachment;
    each(&ALL, |engine| {
        let id = engine.register(memfd()).expect("register");
        let expected = if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
            Attachment::Fixed(i32::try_from(id.id().index).expect("small index"))
        } else {
            Attachment::Plain
        };
        assert_eq!(engine.attachment_of(id), Some(expected));
    });
}

#[test]
fn io_uring_without_a_fixed_table_uses_descriptor_numbers() {
    use crate::sys::Attachment;
    each(&[URING], |engine| {
        engine.forget_fixed_files_on_uring();
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        assert_eq!(engine.attachment_of(id), Some(Attachment::Plain));
        let _ticket = engine
            .submit(SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        assert_eq!(file_contents(&file, 1), b"x");
        drop(engine.unregister(id).expect("unregister"));
    });
}

/// A one-shot operation holds no registration, so its fixed-file entry
/// may be emptied and reused while it is pending. The kernel keeps the
/// file the operation started with (pins that claim).
#[test]
fn a_pending_operation_keeps_its_file_when_the_slot_is_reused() {
    each(&[URING], |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::try_heap(1).expect("heap"),
                offset: None,
            })
            .expect("submit");
        drop(engine.unregister(id).expect("one-shot operations hold nothing"));
        let other = memfd();
        let reused = engine.register(other.try_clone().expect("dup")).expect("register");
        assert_eq!(reused.id().index, id.id().index, "the slot is reused");
        std::io::Write::write_all(&mut writer, b"!").expect("write");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"!");
        assert_eq!(file_contents(&other, 1), b"", "the new file was not touched");
    });
}

#[test]
fn path_operations_link() {
    each(&[URING], |engine| {
        let scratch = Scratch::new("chain");
        let id = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register");
        let dir = Some(id.into());
        let tickets = engine
            .submit_chain([
                SyscallOp::MkdirAt { dir, path: path("lethe") },
                SyscallOp::RenameAt {
                    from_dir: dir,
                    from: path("lethe"),
                    to_dir: dir,
                    to: path("mnemosyne"),
                },
                SyscallOp::UnlinkAt { dir, path: path("mnemosyne"), kind: UnlinkKind::File },
            ])
            .expect("chain");
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push((done.cookie, done.outcome));
        }
        outcomes.sort_by_key(|&(cookie, _)| {
            tickets.iter().position(|ticket| ticket.cookie() == cookie)
        });
        let outcomes: Vec<_> = outcomes.into_iter().map(|(_, outcome)| outcome).collect();
        // The unlink fails on a directory; the first two ran in order.
        assert_eq!(outcomes[..2], [TerminalOutcome::Completed(0); 2]);
        assert_failed(outcomes[2], ErrorKind::IsADirectory);
        assert!(scratch.has("mnemosyne") && !scratch.has("lethe"));
        drop(engine.unregister(id).expect("unregister"));
    });
}

#[path = "engine/family_options.rs"]
mod family_options;
#[path = "engine/pipe_moves.rs"]
mod pipe_moves;
#[path = "engine/signals.rs"]
mod signals;

#[path = "engine/setup_opcodes.rs"]
mod setup_opcodes;

#[path = "engine/libaio.rs"]
mod libaio;

/// `file`, opened again read-only: writes to it fail.
fn reopened_read_only(file: &OwnedFd) -> OwnedFd {
    use std::os::fd::AsRawFd as _;
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).expect("reopen").into()
}

#[test]
fn changes_of_granules_meet_the_state_their_predecessors_left() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let graph = OpGraph::build(|g| {
                let commit = g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[])?;
                // Checked now, before the commit, it would be refused.
                g.add(SyscallOp::VmDecommit { range: granules(id, 0, 1) }, &[commit])?;
                Ok::<_, Rejected<'_, '_, VmSlice<'_>>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let done = graph_done(engine, &tickets);
            assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(0); 2], "{backends:?}");
            assert!(!reservation.is_committed(0));
        })
        .expect("engine");
    }
}

#[test]
fn a_change_refused_at_start_ends_its_dependents() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let graph = OpGraph::build(|g| {
                let commit = g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[])?;
                // Refused when it starts: the granule is committed.
                let again = g.add(SyscallOp::VmCommit { range: granules(id, 0, 1) }, &[commit])?;
                g.add(SyscallOp::VmDecommit { range: granules(id, 0, 1) }, &[again])?;
                Ok::<_, Rejected<'_, '_, VmSlice<'_>>>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("graph");
            let done = graph_done(engine, &tickets);
            let outcomes = outcomes_of(&done);
            assert_eq!(outcomes[0], TerminalOutcome::Completed(0), "{backends:?}");
            let TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } = outcomes[1]
            else {
                panic!("refused without effect: {outcomes:?}")
            };
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(outcomes[2], SKIPPED);
            assert!(reservation.is_committed(0), "the decommit never ran");
        })
        .expect("engine");
    }
}

#[test]
fn cancelling_a_running_write_ends_its_dependent() {
    each(&ALL, |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let root = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(2) },
                &[root],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("graph");
        let root = engine.cancel(tickets.remove(0)).cookie();
        let mut root_outcome = None;
        let mut dependent = None;
        while let Some(done) = engine.wait().expect("wait") {
            let at = if done.cookie == root { &mut root_outcome } else { &mut dependent };
            assert!(at.replace(done.outcome).is_none(), "one completion per node");
        }
        let root_outcome = root_outcome.expect("root");
        core::assert_matches!(
            root_outcome,
            TerminalOutcome::Completed(1) | TerminalOutcome::Canceled(_),
            "{root_outcome:?}"
        );
        let contents = file_contents(&file, 4);
        if engine.linked_chains().is_some() && matches!(root_outcome, TerminalOutcome::Completed(1))
        {
            core::assert_matches!(
                dependent,
                Some(SKIPPED | TerminalOutcome::Completed(1)),
                "{dependent:?}"
            );
            if dependent == Some(SKIPPED) {
                assert_eq!(contents.get(2), None, "cancelled dependent wrote nothing");
            } else {
                assert_eq!(contents.get(2).copied(), Some(b'b'));
            }
        } else {
            assert_eq!(dependent, Some(SKIPPED));
            assert_eq!(contents.get(2), None, "the dependent never ran");
        }
        assert!(engine.graphs.is_empty());
    });
}

fn drive_until_reap_idle<S: KernelSource>(engine: &mut Engine<'_, S>, settle: Duration) {
    for _ in 0..8 {
        assert!(engine.reap().is_none(), "expected operation to still be running");
        thread::sleep(settle);
    }
    assert!(engine.reap().is_none(), "expected Step 2 to still be blocked");
}

#[test]
fn transfer_bounce_respects_budget_and_buffer_size() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    let bad = config(EPOLL).with_handoff_buffers(1).with_handoff_buffer_size(0);
    let invalid = Engine::<Heap>::scope(&PCB, &bad, |_| ()).expect_err("zero buf size");
    assert_eq!(invalid.kind(), ErrorKind::InvalidInput);

    for backends in POLLERS {
        Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
            let file = engine.register_as::<Seekable>(memfd()).expect("file");
            let (sock, _peer) = UnixStream::pair().expect("pair");
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
            let op = SyscallOp::Transfer {
                from: Endpoint::Seekable { file, offset: 0 },
                to: Endpoint::Sequential(sock),
                len: 4,
            };
            let rejected = engine.submit(op).expect_err("zero handoff budget");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            core::assert_matches!(rejected.op, SyscallOp::Transfer { len: 4, .. });
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");

        let cfg = config(backends).with_handoff_buffers(1).with_handoff_buffer_size(4);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.handoff_buffer_size(), 4);
            let file = memfd();
            put(&file, b"abcdefgh");
            let file = engine.register_as::<Seekable>(file).expect("file");
            let (a, a_peer) = UnixStream::pair().expect("pair");
            let (b, b_peer) = UnixStream::pair().expect("pair");
            let a = engine.register_as::<Sequential>(OwnedFd::from(a)).expect("a");
            let b = engine.register_as::<Sequential>(OwnedFd::from(b)).expect("b");

            let done = transfer(
                engine,
                Endpoint::Seekable { file, offset: 0 },
                Endpoint::Sequential(a),
                8,
            );
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            assert_eq!(take(&a_peer), b"abcd");
            assert_eq!(engine.handoff_buffers_available(), 1);

            // Exhaust the single buffer with an idle socket bounce, then recover.
            let _first = engine
                .submit(SyscallOp::Transfer {
                    from: Endpoint::Sequential(a),
                    to: Endpoint::Sequential(b),
                    len: 4,
                })
                .expect("takes last buffer");
            assert_eq!(engine.handoff_buffers_available(), 0);
            let second = engine
                .submit(SyscallOp::Transfer {
                    from: Endpoint::Sequential(b),
                    to: Endpoint::Sequential(a),
                    len: 4,
                })
                .expect_err("budget exhausted");
            assert_eq!(second.error.kind(), ErrorKind::Busy);
            put(&a_peer, b"xy");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
            assert_eq!(take(&b_peer), b"xy");
            assert_eq!(engine.handoff_buffers_available(), 1);

            put(&b_peer, b"z");
            let recovered = transfer(engine, Endpoint::Sequential(b), Endpoint::Sequential(a), 4);
            assert_eq!(recovered.outcome, TerminalOutcome::Completed(1));
            assert_eq!(take(&a_peer), b"z");
        })
        .expect("engine");
    }
}

#[test]
fn transfer_bounce_partial_loss_on_sequential_source() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let total = engine.handoff_buffers_total();
        let ro_backing = memfd();
        let ro_fd = reopened_read_only(&ro_backing);
        let ro_sink = engine.register_as::<Seekable>(ro_fd).expect("ro");
        let (sock, sock_peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

        // Sequential -> read-only Seekable fails in Step 2 with PartialLoss.
        put(&sock_peer, b"lostbytes");
        let done = transfer(
            engine,
            Endpoint::Sequential(sock),
            Endpoint::Seekable { file: ro_sink, offset: 0 },
            9,
        );
        core::assert_matches!(
                done.outcome,
                TerminalOutcome::Failed {
                    effect: FailureEffect::PartialLoss { transferred: 0, lost },
                    ..
                } if lost.get() == 9
            ,
            "unexpected outcome: {:?}",
            done.outcome
        );
        assert_eq!(done.outcome.lost(), 9);
        assert_eq!(engine.handoff_buffers_available(), total);

        // Sequential -> closed socket fails with PartialLoss; Seekable -> closed has NoEffect.
        let (closed_sock, closed_peer) = UnixStream::pair().expect("pair");
        drop(closed_peer);
        let closed_sock =
            engine.register_as::<Sequential>(OwnedFd::from(closed_sock)).expect("closed");
        put(&sock_peer, b"gone");
        let seq_fail =
            transfer(engine, Endpoint::Sequential(sock), Endpoint::Sequential(closed_sock), 4);
        core::assert_matches!(
                seq_fail.outcome,
                TerminalOutcome::Failed {
                    effect: FailureEffect::PartialLoss { transferred: 0, lost },
                    ..
                } if lost.get() == 4
            ,
            "unexpected seq->closed outcome: {:?}",
            seq_fail.outcome
        );

        let file = memfd();
        put(&file, b"kept");
        let file = engine.register_as::<Seekable>(file).expect("file");
        let file_fail = transfer(
            engine,
            Endpoint::Seekable { file, offset: 0 },
            Endpoint::Sequential(closed_sock),
            4,
        );
        core::assert_matches!(
            file_fail.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        assert_eq!(file_fail.outcome.lost(), 0);
        assert_eq!(engine.handoff_buffers_available(), total);
    });
}

#[test]
fn transfer_bounce_holds_both_ends_and_cancels_step2_with_partial_loss() {
    use crate::resource::Sequential;
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let total = engine.handoff_buffers_total();
        let (src, src_peer) = UnixStream::pair().expect("pair");
        let (dst, dst_peer) = UnixStream::pair().expect("pair");
        fill_nonblocking(&dst);
        let src = engine.register_as::<Sequential>(OwnedFd::from(src)).expect("src");
        let dst = engine.register_as::<Sequential>(OwnedFd::from(dst)).expect("dst");

        // While Step 1 waits on `src`, both ends stay Busy for unregister and detach.
        let running = engine
            .submit(SyscallOp::Transfer {
                from: Endpoint::Sequential(src),
                to: Endpoint::Sequential(dst),
                len: 4,
            })
            .expect("submit bounce");
        assert_eq!(engine.unregister(src).expect_err("from held").kind(), ErrorKind::Busy);
        assert_eq!(engine.unregister(dst).expect_err("to held").kind(), ErrorKind::Busy);
        assert_eq!(engine.detach(&PCB, src).expect_err("from held").kind(), ErrorKind::Busy);
        assert_eq!(engine.detach(&PCB, dst).expect_err("to held").kind(), ErrorKind::Busy);

        // Feed 4 bytes so Step 1 completes and Step 2 blocks on the full `dst` socket.
        put(&src_peer, b"abcd");
        drive_until_reap_idle(engine, Duration::from_millis(5));
        let _canceling = engine.cancel(running);
        let done = only(engine);
        core::assert_matches!(
                done.outcome,
                TerminalOutcome::Canceled(CancelEffect::PartialLoss { transferred: 0, lost })
                    if lost.get() == 4
            ,
            "expected Step 2 PartialLoss cancel, got {:?}",
            done.outcome
        );
        assert_eq!(done.outcome.lost(), 4);
        assert_eq!(engine.handoff_buffers_available(), total);
        drop(dst_peer);
    });
}

#[test]
fn transfer_bounce_via_queue_and_graph() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let total = engine.handoff_buffers_total();
        let file = memfd();
        put(&file, b"queued");
        let file = engine.register_as::<Seekable>(file).expect("file");
        let (sock, peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

        let ticket = engine
            .queue(SyscallOp::Transfer {
                from: Endpoint::Seekable { file, offset: 0 },
                to: Endpoint::Sequential(sock),
                len: 6,
            })
            .expect("queue");
        assert_eq!(engine.in_flight(), 1);
        assert_eq!(engine.handoff_buffers_available(), total.saturating_sub(1));
        engine.flush().expect("flush");
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (ticket.cookie(), TerminalOutcome::Completed(6)));
        assert_eq!(take(&peer), b"queued");
        assert_eq!(engine.handoff_buffers_available(), total);

        // Bounce inside an OpGraph: completing normally and skipped on predecessor failure.
        let ok_graph = OpGraph::build(|g| {
            let w = g.add(
                SyscallOp::Write { target: file.into(), buf: filled(b"graph"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Transfer {
                    from: Endpoint::Seekable { file, offset: 0 },
                    to: Endpoint::Sequential(sock),
                    len: 5,
                },
                &[w],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("ok graph");
        let tickets = engine.submit_graph(ok_graph).expect("submit ok");
        let completions = graph_done(engine, &tickets);
        assert_eq!(
            outcomes_of(&completions),
            vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
        );
        assert_eq!(take(&peer), b"graph");
        assert_eq!(engine.handoff_buffers_available(), total);

        let ro_sink = memfd();
        let ro_id = engine.register(reopened_read_only(&ro_sink)).expect("ro");
        let skipped_graph = OpGraph::build(|g| {
            let fail = g.add(
                SyscallOp::Write { target: ro_id.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Transfer {
                    from: Endpoint::Seekable { file, offset: 0 },
                    to: Endpoint::Sequential(sock),
                    len: 5,
                },
                &[fail],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("skip graph");
        let tickets = engine.submit_graph(skipped_graph).expect("submit skip");
        let completions = graph_done(engine, &tickets);
        core::assert_matches!(
            completions.as_slice(),
            [
                Completion { outcome: TerminalOutcome::Failed { .. }, .. },
                Completion { outcome: SKIPPED, done: Done::Transfer(None), .. }
            ]
        );
        assert_eq!(engine.handoff_buffers_available(), total);
    });
}

/// The kernel does not find a linked operation that has not started, so its cancellation must
/// reach it later. Here it would otherwise wait for ever.
#[test]
fn cancelling_a_waiting_link_ends_it_after_its_predecessor() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let (first, mut first_peer) = UnixStream::pair().expect("pair");
        let (second, _second_peer) = UnixStream::pair().expect("pair");
        let first = engine.register(OwnedFd::from(first)).expect("first");
        let second = engine.register(OwnedFd::from(second)).expect("second");
        let byte = || IoBuf::try_heap(1).expect("heap");
        let [head, tail] = engine
            .submit_portable_chain([
                SyscallOp::Recv { target: first.into(), buf: byte() },
                SyscallOp::Recv { target: second.into(), buf: byte() },
            ])
            .expect("chain");
        let head = head.cookie();
        let tail = engine.cancel(tail).cookie();
        first_peer.write_all(b"x").expect("write");
        let guard = SyscallOp::Timeout { duration: Duration::from_secs(5) };
        let guard = engine.submit(guard).expect("guard");
        let mut ended = Vec::new();
        while ended.len() < 2 {
            let done = engine.wait().expect("wait").expect("completion");
            assert_ne!(done.cookie, guard.cookie(), "the cancellation was lost: {ended:?}");
            ended.push((done.cookie, done.outcome));
        }
        ended.sort_by_key(|&(cookie, _)| cookie != head);
        assert_eq!(ended[0], (head, TerminalOutcome::Completed(1)));
        assert_eq!(ended[1].0, tail);
        core::assert_matches!(ended[1].1, TerminalOutcome::Canceled(_));
        let _canceling = engine.cancel(guard);
        while engine.wait().expect("wait").is_some() {}
    });
}

#[test]
fn graph_handoff_cancel_and_teardown_release_buffers() {
    use crate::resource::{Seekable, Sequential};
    use std::os::unix::net::UnixStream;
    each(&POLLERS, |engine| {
        let total = engine.handoff_buffers_total();
        let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
        let (sock, _peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");

        // Cancel running producer: producer cancels, pending consumer becomes SKIPPED.
        let g1 = OpGraph::build(|g| {
            let r = g.recv_sequential(sock, 4, &[])?;
            g.write_seekable(dst, 0, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g1");
        let t1 = engine.submit_graph(g1).expect("submit g1");
        let p1 = t1.into_iter().next().expect("p1");
        let _canceling = engine.cancel(p1);
        let done = engine.wait().expect("w0").expect("c");
        core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_));
        let done2 = engine.wait().expect("w1").expect("c");
        assert_eq!(done2.outcome, SKIPPED);
        assert!(engine.wait().expect("idle").is_none());
        assert_eq!(engine.handoff_buffers_available(), total);

        // Cancel pending producer gated behind another operation.
        let g2 = OpGraph::build(|g| {
            let gate = g
                .add(
                    SyscallOp::Recv { target: sock.into(), buf: IoBuf::try_heap(1).expect("heap") },
                    &[],
                )
                .map_err(|rejected| rejected.error)?;
            let r = g.read_seekable(dst, 0, 4, &[gate])?;
            g.write_seekable(dst, 0, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g2");
        let mut t2 = engine.submit_graph(g2).expect("submit g2").into_iter();
        let gate = t2.next().expect("gate");
        let producer = t2.next().expect("producer");
        let _consumer = t2.next().expect("consumer");
        let _c_prod = engine.cancel(producer);
        let _c_gate = engine.cancel(gate);
        while engine.wait().expect("wait").is_some() {}
        assert_eq!(engine.handoff_buffers_available(), total);

        // Cancel running consumer blocked on a full socket.
        let src = memfd();
        put(&src, b"wait");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let (full_sock, _full_peer) = UnixStream::pair().expect("pair");
        fill_nonblocking(&full_sock);
        let full_sock = engine.register_as::<Sequential>(OwnedFd::from(full_sock)).expect("full");
        let g3 = OpGraph::build(|g| {
            let r = g.read_seekable(src, 0, 4, &[])?;
            g.send_sequential(full_sock, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g3");
        let mut t3 = engine.submit_graph(g3).expect("submit g3").into_iter();
        let _p3 = t3.next().expect("p3");
        let c3 = t3.next().expect("c3");
        let c_p3 = only(engine);
        assert_eq!(c_p3.outcome, TerminalOutcome::Completed(4));
        drive_until_reap_idle(engine, Duration::from_millis(5));
        let _canceling_c3 = engine.cancel(c3);
        let done_c3 = only(engine);
        core::assert_matches!(done_c3.outcome, TerminalOutcome::Canceled(_));
        assert_eq!(engine.handoff_buffers_available(), total);
    });

    for backends in POLLERS {
        let (sock_norm, _p1) = UnixStream::pair().expect("pair");
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let sock = engine.register_as::<Sequential>(OwnedFd::from(sock_norm)).expect("sock");
            let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
            let graph = OpGraph::build(|g| {
                let r = g.recv_sequential(sock, 4, &[])?;
                g.write_seekable(dst, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let _t = engine.submit_graph(graph).expect("submit");
        })
        .expect("clean teardown");

        let (sock_panic, _p2) = UnixStream::pair().expect("pair");
        let unwound = std::panic::catch_unwind(|| {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let sock =
                    engine.register_as::<Sequential>(OwnedFd::from(sock_panic)).expect("sock");
                let dst = engine.register_as::<Seekable>(memfd()).expect("dst");
                let graph = OpGraph::build(|g| {
                    let r = g.recv_sequential(sock, 4, &[])?;
                    g.write_seekable(dst, 0, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("graph");
                let _t = engine.submit_graph(graph).ok();
                panic!("inside scope with handoff graph");
            })
        });
        assert!(unwound.is_err(), "{backends:?}");
    }
}

#[test]
fn graph_fuses_file_to_file_into_copy_file_range_without_handoff_buffers() {
    use crate::resource::Seekable;
    for &backends in &ALL {
        let cfg = config(backends).with_handoff_buffers(0).with_handoff_buffer_size(4);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert!(engine.plan_caps().contains(PlanCaps::COPY_FILE_RANGE));
            assert!(!engine.plan_caps().contains(PlanCaps::CPU_BOUND));
            let src = memfd();
            put(&src, b"xxsixteen-byte-msg");
            let dst = memfd();
            let dst_kept = dst.try_clone().expect("dup");
            let src = engine.register_as::<Seekable>(src).expect("src");
            let dst = engine.register_as::<Seekable>(dst).expect("dst");

            // Length 16 exceeds `handoff_buffer_size(4)` and uses 0 buffers via fusion.
            let graph = OpGraph::build(|g| {
                let buf = g.read_seekable(src, 2, 16, &[])?;
                g.write_seekable(dst, 3, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit fused copy_file_range");
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(16), TerminalOutcome::Completed(16)]
            );
            assert!(done.iter().all(|c| matches!(c.done, Done::Handoff)));
            assert_eq!(file_contents(&dst_kept, 20), b"\0\0\0sixteen-byte-msg");
            assert!(engine.graphs.is_empty());

            // Short EOF reports actual copied bytes for both partner and carrier.
            let short_src = memfd();
            put(&short_src, b"abc");
            let short_dst = memfd();
            let short_dst_kept = short_dst.try_clone().expect("dup");
            let short_src = engine.register_as::<Seekable>(short_src).expect("short_src");
            let short_dst = engine.register_as::<Seekable>(short_dst).expect("short_dst");
            let short_graph = OpGraph::build(|g| {
                let buf = g.read_seekable(short_src, 0, 8, &[])?;
                g.write_seekable(short_dst, 0, buf, &[])?;
                Ok::<_, Error>(())
            })
            .expect("short");
            let short_tickets = engine.submit_graph(short_graph).expect("submit short");
            let short_done = graph_done(engine, &short_tickets);
            assert_eq!(
                outcomes_of(&short_done),
                vec![TerminalOutcome::Completed(3), TerminalOutcome::Completed(3)]
            );
            assert_eq!(file_contents(&short_dst_kept, 8), b"abc");

            if backends != POOL {
                // Cancelling the fused producer ticket forwards to the waiting carrier.
                let cancel_graph = OpGraph::build(|g| {
                    let gate = g
                        .add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])
                        .map_err(|r| r.error)?;
                    let r = g.read_seekable(src, 0, 4, &[gate])?;
                    g.write_seekable(short_dst, 4, r, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("cancel_graph");
                let mut t = engine.submit_graph(cancel_graph).expect("submit").into_iter();
                let gate = t.next().expect("gate");
                let producer = t.next().expect("producer");
                let consumer = t.next().expect("consumer");
                let p_c = engine.cancel(producer).cookie();
                let c_done = engine.wait().expect("w1").expect("c1");
                let p_done = engine.wait().expect("w2").expect("c2");
                let pair = [(c_done.cookie, c_done.outcome), (p_done.cookie, p_done.outcome)];
                assert!(pair.contains(&(consumer.cookie(), SKIPPED)));
                assert!(pair.contains(&(p_c, SKIPPED)));
                let _cg = engine.cancel(gate);
                let g_done = only(engine);
                core::assert_matches!(g_done.outcome, TerminalOutcome::Canceled(_));
                assert!(engine.graphs.is_empty());
            }
        })
        .expect("engine");
    }
}

fn assert_fused_pipe_pair(backends: BackendMask) {
    use crate::resource::{Seekable, Sequential};
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
        let (in_read, mut in_write) = std::io::pipe().expect("pipe3a");
        let (mut out_read, out_write) = std::io::pipe().expect("pipe3b");
        in_write.write_all(b"pipes").expect("write pipe3a");
        let in_read = engine.register_as::<Sequential>(OwnedFd::from(in_read)).expect("in_read");
        let out_write =
            engine.register_as::<Sequential>(OwnedFd::from(out_write)).expect("out_write");
        let g3 = OpGraph::build(|g| {
            let r = g.recv_sequential(in_read, 5, &[])?;
            g.send_sequential(out_write, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g3");
        let t3 = engine.submit_graph(g3).expect("submit g3");
        let done3 = graph_done(engine, &t3);
        assert_eq!(
            outcomes_of(&done3),
            vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
        );
        let mut got3 = [0_u8; 5];
        out_read.read_exact(&mut got3).expect("read pipe3b");
        assert_eq!(&got3, b"pipes");

        let (read4, mut write4) = std::io::pipe().expect("pipe4");
        write4.write_all(b"sockp").expect("write pipe4");
        let read4 = engine.register_as::<Sequential>(OwnedFd::from(read4)).expect("read4");
        let (sock, mut peer) = UnixStream::pair().expect("pair");
        let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
        let g4 = OpGraph::build(|g| {
            let r = g.recv_sequential(read4, 5, &[])?;
            g.send_sequential(sock, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g4");
        let t4 = engine.submit_graph(g4).expect("submit g4");
        let done4 = graph_done(engine, &t4);
        assert_eq!(
            outcomes_of(&done4),
            vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
        );
        let mut got4 = [0_u8; 5];
        peer.read_exact(&mut got4).expect("read peer");
        assert_eq!(&got4, b"sockp");
        assert!(engine.graphs.is_empty());

        // Pipe -> Seekable.
        let (read2, mut write2) = std::io::pipe().expect("pipe2");
        write2.write_all(b"world").expect("write2");
        let read2 = engine.register_as::<Sequential>(OwnedFd::from(read2)).expect("read2");
        let dst = memfd();
        let dst_kept = dst.try_clone().expect("dup");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let g2 = OpGraph::build(|g| {
            let r = g.recv_sequential(read2, 5, &[])?;
            g.write_seekable(dst, 0, r, &[])?;
            Ok::<_, Error>(())
        })
        .expect("g2");
        let t2 = engine.submit_graph(g2).expect("submit g2");
        let done2 = graph_done(engine, &t2);
        assert_eq!(
            outcomes_of(&done2),
            vec![TerminalOutcome::Completed(5), TerminalOutcome::Completed(5)]
        );
        assert_eq!(file_contents(&dst_kept, 8), b"world");
    })
    .expect("engine");
}

#[test]
fn graph_fuses_pipe_transfers_into_splice_without_handoff_buffers() {
    use crate::resource::{Seekable, Sequential};
    use std::io::Read as _;
    Engine::<Heap>::scope(&PCB, &config(URING).with_handoff_buffers(0), |engine| {
        assert!(engine.plan_caps().contains(PlanCaps::SPLICE));
        let initial_links = engine.linked_chains().unwrap_or(0);

        // Seekable -> pipe -> FsSync.
        let src = memfd();
        put(&src, b"hello");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let (mut read1, write1) = std::io::pipe().expect("pipe1");
        let write1 = engine.register_as::<Sequential>(OwnedFd::from(write1)).expect("write1");
        let g1 = OpGraph::build(|g| {
            let r = g.read_seekable(src, 0, 5, &[])?;
            let s = g.send_sequential(write1, r, &[])?;
            g.add(SyscallOp::FsSync { target: src.into(), data_only: false }, &[s])
                .map_err(|rej| rej.error)?;
            Ok::<_, Error>(())
        })
        .expect("g1");
        let t1 = engine.submit_graph(g1).expect("submit g1");
        let done1 = graph_done(engine, &t1);
        assert_eq!(
            outcomes_of(&done1),
            vec![
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(0),
            ]
        );
        let mut got1 = [0_u8; 5];
        read1.read_exact(&mut got1).expect("read1");
        assert_eq!(&got1, b"hello");
        assert_eq!(engine.linked_chains(), Some(initial_links.saturating_add(1)));
    })
    .expect("uring splice");
    assert_fused_pipe_pair(URING);

    for backends in [EPOLL, POOL] {
        Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
            assert!(!engine.plan_caps().contains(PlanCaps::SPLICE));
            let src = engine.register_as::<Seekable>(memfd()).expect("src");
            let (_r, write) = std::io::pipe().expect("pipe");
            let write = engine.register_as::<Sequential>(OwnedFd::from(write)).expect("write");
            let fallback = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 4, &[])?;
                g.send_sequential(write, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("fallback");
            let expected_err =
                if backends == EPOLL { ErrorKind::Busy } else { ErrorKind::Unsupported };
            assert_eq!(
                engine.submit_graph(fallback).expect_err("unfused fallback").error.kind(),
                expected_err
            );
        })
        .expect("fallback caps");
    }
}

#[test]
fn graph_does_not_fuse_non_pipe_sequential_or_fanout() {
    use crate::resource::{Seekable, Sequential};
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    for &backends in &POLLERS {
        Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(0), |engine| {
            let src = engine.register_as::<Seekable>(memfd()).expect("src");
            let dst1 = engine.register_as::<Seekable>(memfd()).expect("dst1");
            let dst2 = engine.register_as::<Seekable>(memfd()).expect("dst2");
            let (sock_a, _peer_a) = UnixStream::pair().expect("pair_a");
            let sock_a = engine.register_as::<Sequential>(OwnedFd::from(sock_a)).expect("sock_a");
            let (sock_b, _peer_b) = UnixStream::pair().expect("pair_b");
            let sock_b = engine.register_as::<Sequential>(OwnedFd::from(sock_b)).expect("sock_b");

            let file_to_sock = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 4, &[])?;
                g.send_sequential(sock_a, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("file_to_sock");
            assert_eq!(
                engine.submit_graph(file_to_sock).expect_err("no fuse").error.kind(),
                ErrorKind::Busy
            );

            let sock_to_file = OpGraph::build(|g| {
                let r = g.recv_sequential(sock_a, 4, &[])?;
                g.write_seekable(dst1, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("sock_to_file");
            assert_eq!(
                engine.submit_graph(sock_to_file).expect_err("no fuse").error.kind(),
                ErrorKind::Busy
            );

            let sock_to_sock = OpGraph::build(|g| {
                let r = g.recv_sequential(sock_a, 4, &[])?;
                g.send_sequential(sock_b, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("sock_to_sock");
            assert_eq!(
                engine.submit_graph(sock_to_sock).expect_err("no fuse").error.kind(),
                ErrorKind::Busy
            );

            let fanout = OpGraph::build(|g| {
                let r = g.read_seekable(src, 0, 4, &[])?;
                g.write_seekable(dst1, 0, r, &[])?;
                g.write_seekable(dst2, 0, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("fanout");
            assert_eq!(
                engine.submit_graph(fanout).expect_err("fanout does not fuse").error.kind(),
                ErrorKind::Busy
            );
        })
        .expect("engine 0 bufs");

        Engine::<Heap>::scope(&PCB, &config(backends).with_handoff_buffers(2), |engine| {
            let total = engine.handoff_buffers_total();
            let (sock_a, mut peer_a) = UnixStream::pair().expect("pair_a");
            let sock_a = engine.register_as::<Sequential>(OwnedFd::from(sock_a)).expect("sock_a");
            let (sock_b, mut peer_b) = UnixStream::pair().expect("pair_b");
            let sock_b = engine.register_as::<Sequential>(OwnedFd::from(sock_b)).expect("sock_b");
            peer_a.write_all(b"ping").expect("write peer_a");
            let sock_to_sock = OpGraph::build(|g| {
                let r = g.recv_sequential(sock_a, 4, &[])?;
                g.send_sequential(sock_b, r, &[])?;
                Ok::<_, Error>(())
            })
            .expect("sock_to_sock");
            let t = engine.submit_graph(sock_to_sock).expect("submit");
            let done = graph_done(engine, &t);
            assert_eq!(
                outcomes_of(&done),
                vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
            );
            let mut got = [0_u8; 4];
            peer_b.read_exact(&mut got).expect("read peer_b");
            assert_eq!(&got, b"ping");
            assert_eq!(engine.handoff_buffers_available(), total);
        })
        .expect("engine with bufs");
    }
}

fn assert_linked_handoffs(engine: &mut Engine<'_, Heap>, baseline_links: u64) {
    use crate::resource::{Seekable, Sequential};
    use std::io::{ErrorKind as IoErrorKind, Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    let full_src = memfd();
    put(&full_src, b"link");
    let full_src = engine.register_as::<Seekable>(full_src).expect("full_src");
    let (sock, mut peer) = UnixStream::pair().expect("pair");
    peer.set_nonblocking(true).expect("nonblock");
    let sock = engine.register_as::<Sequential>(OwnedFd::from(sock)).expect("sock");
    let g_full = OpGraph::build(|g| {
        let r = g.read_seekable(full_src, 0, 4, &[])?;
        g.send_sequential(sock, r, &[])?;
        Ok::<_, Error>(())
    })
    .expect("g_full");
    let t_full = engine.submit_graph(g_full).expect("submit g_full");
    assert_eq!(engine.linked_chains(), Some(baseline_links.saturating_add(1)));
    let done_full = graph_done(engine, &t_full);
    assert_eq!(
        outcomes_of(&done_full),
        vec![TerminalOutcome::Completed(4), TerminalOutcome::Completed(4)]
    );
    let mut got = [0_u8; 4];
    peer.read_exact(&mut got).expect("read peer");
    assert_eq!(&got, b"link");

    // Short file ReadSeekable -> SendSequential(socket): kernel breaks link and cancels send.
    let short_src = memfd();
    put(&short_src, b"abc");
    let short_src = engine.register_as::<Seekable>(short_src).expect("short_src");
    let g_short = OpGraph::build(|g| {
        let r = g.read_seekable(short_src, 0, 8, &[])?;
        g.send_sequential(sock, r, &[])?;
        Ok::<_, Error>(())
    })
    .expect("g_short");
    let t_short = engine.submit_graph(g_short).expect("submit g_short");
    assert_eq!(engine.linked_chains(), Some(baseline_links.saturating_add(2)));
    let done_short = graph_done(engine, &t_short);
    assert_eq!(outcomes_of(&done_short), vec![TerminalOutcome::Completed(3), SKIPPED]);
    let mut probe = [0_u8; 1];
    assert_eq!(peer.read(&mut probe).expect_err("empty").kind(), IoErrorKind::WouldBlock);
    assert_eq!(engine.handoff_buffers_available(), engine.handoff_buffers_total());

    // RecvSequential(socket) never links forward.
    peer.write_all(b"hi").expect("write hi");
    let dst = memfd();
    let dst_kept = dst.try_clone().expect("dup");
    let dst = engine.register_as::<Seekable>(dst).expect("dst");
    let g_recv = OpGraph::build(|g| {
        let r = g.recv_sequential(sock, 2, &[])?;
        g.write_seekable(dst, 0, r, &[])?;
        Ok::<_, Error>(())
    })
    .expect("g_recv");
    let t_recv = engine.submit_graph(g_recv).expect("submit g_recv");
    assert_eq!(
        engine.linked_chains(),
        Some(baseline_links.saturating_add(2)),
        "recv never starts a link"
    );
    let done_recv = graph_done(engine, &t_recv);
    assert_eq!(
        outcomes_of(&done_recv),
        vec![TerminalOutcome::Completed(2), TerminalOutcome::Completed(2)]
    );
    assert_eq!(file_contents(&dst_kept, 4), b"hi");
}

#[test]
fn graph_lowers_linear_chains_to_io_uring_links() {
    each(&[URING], |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let g1 = OpGraph::build(|g| {
            let w1 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                &[],
            )?;
            let w2 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(1) },
                &[w1],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(2).expect("heap"),
                    offset: Some(0),
                },
                &[w2],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("g1");
        let t1 = engine.submit_graph(g1).expect("submit g1");
        assert_eq!(engine.linked_chains(), Some(1));
        let mut done1 = graph_done(engine, &t1);
        assert_eq!(
            outcomes_of(&done1),
            vec![
                TerminalOutcome::Completed(1),
                TerminalOutcome::Completed(1),
                TerminalOutcome::Completed(2),
            ]
        );
        let Done::Read(rbuf) = done1.remove(2).done else { panic!("read") };
        assert_eq!(rbuf.as_slice(), b"ab");

        assert_linked_handoffs(engine, 1);

        // Blocking linked chain cancel.
        let g_block = OpGraph::build(|g| {
            let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"Z"), offset: Some(3) },
                &[wait],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("g_block");
        let mut t_block = engine.submit_graph(g_block).expect("submit g_block").into_iter();
        assert_eq!(engine.linked_chains(), Some(4));
        let w_ticket = t_block.next().expect("wait");
        let _c_ticket = engine.cancel(w_ticket);
        let b0 = only(engine);
        let b1 = only(engine);
        assert!([b0.outcome, b1.outcome].contains(&SKIPPED));
        assert!([b0.outcome, b1.outcome].iter().any(|o| matches!(o, TerminalOutcome::Canceled(_))));
        assert_eq!(file_contents(&file, 4).get(3), None);
        assert!(engine.graphs.is_empty());
    });
}

#[test]
fn graph_links_chunk_and_keep_inline_and_teardown() {
    // Long linear chain exceeding `sq_entries` (8) chunks across 2 links (`[0..8]`, `[8..10]`).
    let small_sq = Config::default().with_capacity(16).with_ring_entries(8).with_backends(URING);
    Engine::<Heap>::scope(&PCB, &small_sq, |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let long = OpGraph::build(|g| {
            let mut prev = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"0"), offset: Some(0) },
                &[],
            )?;
            for i in 1_u8..=9 {
                let ch = [b'0'.saturating_add(i)];
                prev = g.add(
                    SyscallOp::Write {
                        target: id.into(),
                        buf: filled(&ch),
                        offset: Some(u64::from(i) * 2),
                    },
                    &[prev],
                )?;
            }
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("long");
        let tickets = engine.submit_graph(long).expect("submit long");
        let done = graph_done(engine, &tickets);
        assert!(done.iter().all(|c| c.outcome == TerminalOutcome::Completed(1)));
        assert_eq!(engine.linked_chains(), Some(2), "chains chunk at sq_entries");
        assert_eq!(file_contents(&file, 20), b"0\x001\x002\x003\x004\x005\x006\x007\x008\x009");
    })
    .expect("small_sq");

    // `WITH_INLINE` preserves `Inline` priority instead of merging inline ops into links.
    let with_inline = config(URING.union(BackendMask::INLINE));
    Engine::<Heap>::scope(&PCB, &with_inline, |engine| {
        let file = memfd();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let dev_null = registered_device(engine, "/dev/null").id();
        let g_inline = OpGraph::build(|g| {
            let w1 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                &[],
            )?;
            let inline_op = g.add(
                SyscallOp::Write { target: dev_null.into(), buf: filled(b"i"), offset: None },
                &[w1],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(1) },
                &[inline_op],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("g_inline");
        let tickets = engine.submit_graph(g_inline).expect("submit g_inline");
        assert_eq!(
            engine.linked_chains(),
            Some(0),
            "inline device write must not be pulled into a link"
        );
        let done = graph_done(engine, &tickets);
        assert_eq!(
            outcomes_of(&done),
            vec![
                TerminalOutcome::Completed(1),
                TerminalOutcome::Completed(1),
                TerminalOutcome::Completed(1),
            ]
        );
        assert_eq!(file_contents(&file, 4), b"ab");
    })
    .expect("with_inline");
}

#[test]
fn graph_linked_chain_teardown_drains_and_writes_nothing() {
    let clean_file = memfd();
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        let id = engine.register(clean_file.try_clone().expect("dup")).expect("register");
        let g = OpGraph::build(|g| {
            let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                &[wait],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("clean");
        let _t = engine.submit_graph(g).expect("submit");
    })
    .expect("clean scope");
    assert_eq!(file_contents(&clean_file, 1), b"");

    let panic_file = memfd();
    let panic_file_kept = panic_file.try_clone().expect("dup");
    let unwound = std::panic::catch_unwind(|| {
        Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
            let id = engine.register(panic_file).expect("register");
            let g = OpGraph::build(|g| {
                let wait = g.add(SyscallOp::Timeout { duration: Duration::from_secs(60) }, &[])?;
                g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                    &[wait],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("panic");
            let _t = engine.submit_graph(g).ok();
            panic!("unwind with linked chain");
        })
    });
    assert!(unwound.is_err());
    assert_eq!(file_contents(&panic_file_kept, 1), b"");
}

#[test]
fn direct_io_open_handles_fs_support_and_failures_cleanly() {
    each(&ALL, |engine| {
        // 1. `/tmp` (tmpfs): older Linux returns EINVAL (`InvalidInput`) for
        // `O_DIRECT`; newer Linux supports `O_DIRECT` on tmpfs. Either way
        // the engine returns the path intact and enforces the mode.
        let tmp = Scratch::new("tmpfs-direct");
        let _ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(tmp.dir.as_fd().into()),
                path: path("tmpfs-nope"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit");
        let done = only(engine);
        match (done.outcome, done.done) {
            (TerminalOutcome::Failed { error, .. }, Done::OpenAt { file: None, path: back }) => {
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                assert_eq!(back.as_c_str(), c"tmpfs-nope");
            }
            (TerminalOutcome::Completed(0), Done::OpenAt { file: Some(fd), path: back }) => {
                assert_eq!(back.as_c_str(), c"tmpfs-nope");
                let reg = engine.register_as::<Seekable>(fd).expect("register");
                assert!(engine.direct_align(reg).expect("direct_align").is_some());
            }
            (outcome, other) => panic!("unexpected tmpfs direct result: {outcome:?} {other:?}"),
        }

        // 2. Missing path with `OpenSetup::direct()` returns `NotFound`
        // and hands `path` back intact.
        let direct_dir = DirectScratch::new("missing");
        let _missing = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(direct_dir.dir.as_fd().into()),
                path: path("does-not-exist"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::OpenExisting,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit missing");
        let done = only(engine);
        assert_failed(done.outcome, ErrorKind::NotFound);
        let Done::OpenAt { file: None, path: back } = done.done else {
            panic!("expected Done::OpenAt {{ file: None, .. }}");
        };
        assert_eq!(back.as_c_str(), c"does-not-exist");
    });
}

#[test]
fn direct_io_slab_fixed_buffers_on_io_uring() {
    let slab = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.register_slab(&slab).expect("register_slab"), Pinning::Pinned);
        let scratch = DirectScratch::new("slab");
        let _ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("slab-direct"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit OpenAt(Direct)");
        let Done::OpenAt { file: Some(fd), .. } = only(engine).done else {
            panic!("expected opened fd");
        };
        let id = engine.register_as::<Seekable>(fd).expect("register Seekable").id();
        let align = engine.direct_align(id).expect("direct_align").expect("direct mode");

        let mut wbuf = IoBuf::new(slab.take().expect("granule"));
        assert!(wbuf.capacity() >= align.len_align().get());
        let fill = vec![0xa5_u8; wbuf.capacity()];
        wbuf.fill_from(&fill);

        let expected_len = u32::try_from(fill.len()).expect("granule fits u32");
        let _wt = engine
            .submit(SyscallOp::WriteDirect { target: id.into(), buf: wbuf, offset: 0 })
            .expect("submit fixed WriteDirect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected_len));

        let rbuf = IoBuf::new(slab.take().expect("second granule"));
        let _rt = engine
            .submit(SyscallOp::ReadDirect { target: id.into(), buf: rbuf, offset: 0 })
            .expect("submit fixed ReadDirect");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_len));
        assert_eq!(engine.fixed_transfers(), Some(2), "both direct transfers used fixed buffers");
        let Done::ReadDirect(rbuf) = rdone.done else { panic!("Done::ReadDirect") };
        assert_eq!(rbuf.as_slice(), fill);
    })
    .expect("engine");
}

#[test]
fn vectored_validation_rejects_read_only_and_oversized_ranges() {
    struct FakeSource {
        cap: usize,
        prot: Protection,
    }
    // SAFETY: tests use this only for validation before submission; the
    // engine rejects it in `describe` and never sends its pointer to a driver.
    unsafe impl KernelSource for FakeSource {
        fn as_ptr(&self) -> NonNull<u8> {
            NonNull::dangling()
        }
        fn protection(&self) -> Protection {
            self.prot
        }
    }
    // SAFETY: tests inspect capacity only.
    unsafe impl OpaqueSource for FakeSource {
        fn capacity(&self) -> usize {
            self.cap
        }

        fn initially_initialized(&self) -> usize {
            self.cap
        }
    }

    Engine::<FakeSource>::scope(&PCB, &config(URING), |engine| {
        let file = memfd();
        let target: TargetDescriptor<'_, '_> = file.as_fd().into();
        // Read-only buffer in Readv rejected.
        let ro = IoBuf::new(FakeSource { cap: 8, prot: Protection::ReadOnly });
        let rw = IoBuf::new(FakeSource { cap: 8, prot: Protection::ReadWrite });
        let rej_ro = engine
            .submit(SyscallOp::Readv { target, bufs: vectored_vec([rw, ro]), offset: Some(0) })
            .expect_err("read-only readv");
        assert_eq!(rej_ro.error.kind(), ErrorKind::InvalidInput);

        // Total byte sum exceeding `u32::MAX` rejected.
        let big1 =
            IoBuf::new(FakeSource { cap: usize_from(u32::MAX), prot: Protection::ReadWrite });
        let big2 = IoBuf::new(FakeSource { cap: 1, prot: Protection::ReadWrite });
        let rej_sum = engine
            .submit(SyscallOp::Readv { target, bufs: vectored_vec([big1, big2]), offset: Some(0) })
            .expect_err("sum overflow");
        assert_eq!(rej_sum.error.kind(), ErrorKind::InvalidInput);
    })
    .expect("engine");
}

/// Fusion keeps Windows' page-list rule when a page size is given:
/// members must be whole pages at a page boundary and a run at most
/// `MAX_SCATTER_PAGES` pages; without one (every other target) only
/// contiguity and `MAX_IOV` limit it.
#[test]
fn vectored_fusion_keeps_the_page_list_rule() {
    use crate::graph::NodeId;
    use crate::sys::MAX_SCATTER_PAGES;

    const PAGE: usize = 4096;
    fn reads(id: ResourceId<'_>, bufs: [IoBuf<Heap, Unsubmitted>; 3]) -> OpGraph<'_, Heap> {
        OpGraph::build(|g| {
            let mut prev: Option<NodeId> = None;
            let mut offset = 0_u64;
            for buf in bufs {
                let len = u64::try_from(buf.raw_parts().1).expect("len");
                let deps: &[NodeId] = match &prev {
                    Some(node) => core::slice::from_ref(node),
                    None => &[],
                };
                let node =
                    g.add(SyscallOp::Read { target: id.into(), buf, offset: Some(offset) }, deps)?;
                prev = Some(node);
                offset += len;
            }
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph")
    }
    let aligned = |len| IoBuf::new(Heap::aligned(len, PAGE).expect("aligned"));
    let both = steps::bit(1) | steps::bit(2);

    each(&[EPOLL], |engine| {
        let id = ResourceId::from(engine.register(memfd()).expect("register"));
        // Whole aligned pages fuse with or without the rule.
        let g = reads(id, [aligned(PAGE), aligned(2 * PAGE), aligned(PAGE)]);
        assert_eq!(graph_vectored_mask(&g, None), both);
        assert_eq!(graph_vectored_mask(&g, Some(PAGE)), both);

        // A partial page fuses only without the rule (negative control).
        let g = reads(id, [aligned(PAGE), aligned(512), aligned(PAGE)]);
        assert_eq!(graph_vectored_mask(&g, None), both);
        assert_eq!(graph_vectored_mask(&g, Some(PAGE)), 0);

        // 64 + 64 pages reach the limit; a third member starts anew.
        let half = MAX_SCATTER_PAGES / 2 * PAGE;
        let g = reads(id, [aligned(half), aligned(half), aligned(PAGE)]);
        assert_eq!(graph_vectored_mask(&g, None), both);
        assert_eq!(graph_vectored_mask(&g, Some(PAGE)), steps::bit(1));
    });
}

#[test]
fn opgraph_non_contiguous_offsets_stay_separate() {
    // 5. Non-contiguous offsets stay separate on io_uring (2 scalar fixed ops, 0 vectored).
    let slab_nc = slab();
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(URING), |engine| {
        engine.register_slab(&slab_nc).expect("pin");
        let file = memfd();
        let id = engine.register(file).expect("register");
        let mut b0 = IoBuf::new(slab_nc.take().expect("b0"));
        b0.fill_from(b"aa");
        let mut b1 = IoBuf::new(slab_nc.take().expect("b1"));
        b1.fill_from(b"bb");
        let g = OpGraph::build(|g| {
            let w0 =
                g.add(SyscallOp::Write { target: id.into(), buf: b0, offset: Some(0) }, &[])?;
            g.add(SyscallOp::Write { target: id.into(), buf: b1, offset: Some(4) }, &[w0])?;
            Ok::<_, Rejected<'_, '_, SlabSlice<'_>>>(())
        })
        .expect("non-contiguous");
        let t = engine.submit_graph(g).expect("submit");
        let done = graph_done(engine, &t);
        assert_eq!(
            outcomes_of(&done),
            vec![TerminalOutcome::Completed(2), TerminalOutcome::Completed(2)]
        );
        assert_eq!(engine.fixed_transfers(), Some(2));
        assert_eq!(engine.fixed_vectored_transfers(), Some(0));
    })
    .expect("engine");
}

#[test]
fn direct_vectored_io_on_btrfs() {
    each(&ALL, |engine| {
        let scratch = DirectScratch::new("vectored-direct");
        let _open = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("vd-heap"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct");
        let Done::OpenAt { file: Some(fd), .. } = only(engine).done else {
            panic!("expected fd");
        };
        let id = engine.register_as::<Seekable>(fd).expect("register").id();
        let align = engine.direct_align(id).expect("direct_align").expect("direct");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let mem = align.mem_align().get();

        let mut w0 = IoBuf::new(Heap::aligned(chunk, mem).expect("w0"));
        w0.fill_from(&vec![0x41_u8; chunk]);
        let mut w1 = IoBuf::new(Heap::aligned(chunk, mem).expect("w1"));
        w1.fill_from(&vec![0x52_u8; chunk]);
        let wbufs = vectored_vec([w0, w1]);
        let _wt = engine
            .submit(SyscallOp::WritevDirect { target: id.into(), bufs: wbufs, offset: 0 })
            .expect("writev direct");
        let expected_total = u32::try_from(chunk * 2).expect("total u32");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected_total));

        let r0 = Heap::aligned(chunk, mem).expect("r0");
        let r1 = Heap::aligned(chunk, mem).expect("r1");
        let rbufs = vectored_vec([IoBuf::new(r0), IoBuf::new(r1)]);
        let _rt = engine
            .submit(SyscallOp::ReadvDirect { target: id.into(), bufs: rbufs, offset: 0 })
            .expect("readv direct");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_total));
        let Done::ReadvDirect(rbufs) = rdone.done else { panic!("Done::ReadvDirect") };
        assert!(rbufs[0].as_slice().iter().all(|&b| b == 0x41));
        assert!(rbufs[1].as_slice().iter().all(|&b| b == 0x52));

        let bad = alloc_unaligned_heap(chunk, mem);
        let ok_seg = IoBuf::new(Heap::aligned(chunk, mem).expect("ok_seg"));
        let rej = engine
            .submit(SyscallOp::ReadvDirect {
                target: id.into(),
                bufs: vectored_vec([ok_seg, bad]),
                offset: 0,
            })
            .expect_err("unaligned segment must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::ReadvDirect { bufs: back, .. } = rej.op else { panic!("op") };
        assert_eq!(back.len(), 2);

        let cached = memfd();
        let cid = engine.register(cached).expect("register cached");
        let c_rej = engine
            .submit(SyscallOp::ReadvDirect { target: cid.into(), bufs: back, offset: 0 })
            .expect_err("ReadvDirect on cached fd must fail");
        assert_eq!(c_rej.error.kind(), ErrorKind::InvalidInput);
    });
}

#[test]
fn direct_vectored_fixed_and_graph_merge_on_btrfs() {
    use crate::slab::{GranuleOrder, PageSize};
    type BufSet<'s> = crate::buffer_set![SlabSlice<'s>, Heap];

    let order = GranuleOrder::new(12).expect("4 KiB granules");
    let slab1 = Slab::new(order, 4, PageSize::Base).expect("slab1");
    let slab2 = Slab::new(order, 2, PageSize::Base).expect("slab2");
    Engine::<BufSet<'_>>::scope(&PCB, &config(URING), |engine| {
        engine.register_slab(&slab1).expect("pin slab1");
        engine.register_slab(&slab2).expect("pin slab2");
        let scratch = DirectScratch::new("vd-slab");
        let _open = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("vd-slab-file"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("open direct");
        let Done::OpenAt { file: Some(fd), .. } = only(engine).done else { panic!("fd") };
        let id = engine.register_as::<Seekable>(fd).expect("register").id();

        let mut s0 = IoBuf::new(slab1.take().expect("s0"));
        s0.fill_from(&vec![0x11_u8; 4096]);
        let mut s1 = IoBuf::new(slab1.take().expect("s1"));
        s1.fill_from(&vec![0x22_u8; 4096]);
        let graph = OpGraph::build(|g| {
            let w0 = g.add(
                SyscallOp::WriteDirect { target: id.into(), buf: s0.widen(), offset: 0 },
                &[],
            )?;
            g.add(
                SyscallOp::WriteDirect { target: id.into(), buf: s1.widen(), offset: 4096 },
                &[w0],
            )?;
            Ok::<_, Rejected<'_, '_, BufSet<'_>>>(())
        })
        .expect("direct write graph");
        let wt = engine.submit_graph(graph).expect("submit direct graph");
        let wdone = graph_done(engine, &wt);
        assert_eq!(
            outcomes_of(&wdone),
            vec![TerminalOutcome::Completed(4096), TerminalOutcome::Completed(4096)]
        );
        let before_mixed = engine.fixed_vectored_transfers().unwrap_or(0);

        let m0 = IoBuf::new(slab1.take().expect("m0")).widen::<BufSet<'_>, _>();
        let m1 = IoBuf::new(slab2.take().expect("m1")).widen::<BufSet<'_>, _>();
        let _mt = engine
            .submit(SyscallOp::ReadvDirect {
                target: id.into(),
                bufs: vectored_vec([m0, m1]),
                offset: 0,
            })
            .expect("multi-slab ReadvDirect");
        let mdone = only(engine);
        assert_eq!(mdone.outcome, TerminalOutcome::Completed(8192));
        assert_eq!(engine.fixed_vectored_transfers(), Some(before_mixed));
        let Done::ReadvDirect(mbufs) = mdone.done else { panic!("ReadvDirect") };
        assert!(mbufs[0].as_slice().iter().all(|&b| b == 0x11));
        assert!(mbufs[1].as_slice().iter().all(|&b| b == 0x22));
    })
    .expect("engine");
}

#[test]
fn supported_kinds_include_recv_multishot_when_stream_buffers_configured() {
    for backends in [URING, EPOLL] {
        let cfg = config(backends).with_stream_buffers(8);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert!(engine.supports(SyscallOpKind::AcceptMultishot));
            assert!(engine.supports(SyscallOpKind::RecvMultishot));
            assert!(engine.supports(SyscallOpKind::ReadMultishot));
        })
        .expect("engine");
    }
    let pool_cfg = config(POOL).with_stream_buffers(8);
    Engine::<Heap>::scope(&PCB, &pool_cfg, |engine| {
        assert!(!engine.supports(SyscallOpKind::AcceptMultishot));
        assert!(!engine.supports(SyscallOpKind::RecvMultishot));
        assert!(!engine.supports(SyscallOpKind::ReadMultishot));
    })
    .expect("engine");
}

/// A fallback accept stream whose next accept cannot start delivers the
/// connection it accepted, then ends failed with that start's error
/// rather than as if it had completed.
#[test]
fn accept_stream_reports_a_failed_restart() {
    let cfg = config(URING).with_stream_buffers(4);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        engine.decline_on_uring(SyscallOpKind::AcceptMultishot);
        let (listener, addr) = listener();
        let ticket =
            engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept stream");
        // The single-shot accept is in flight; the next one will be refused.
        engine.decline_on_uring(SyscallOpKind::Accept);
        let _client = std::net::TcpStream::connect(addr).expect("connect");
        {
            let ev = engine.wait_stream_event().expect("wait").expect("accepted");
            assert_eq!(ev.id, ticket.id());
            assert!(ev.more, "the accepted connection is not the end");
            core::assert_matches!(ev.item, StreamItem::Accept(_));
        }
        let end = engine.wait_stream_event().expect("wait").expect("end");
        assert!(end.is_terminal());
        core::assert_matches!(end.item, StreamItem::Ended);
        core::assert_matches!(
            end.terminal,
            Some(TerminalOutcome::Failed { error, .. }) if error.kind() == ErrorKind::Unsupported
        );
    })
    .expect("engine");
}

/// The native multishot started again after an empty datagram falls
/// back to single-shot receives when `io_uring` declines it.
#[test]
fn recv_stream_restart_after_empty_datagram_falls_back() {
    use std::os::unix::net::UnixDatagram;

    let cfg = config(URING).with_stream_buffers(4).with_stream_buffer_size(64);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let (tx, rx) = UnixDatagram::pair().expect("pair");
        let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
        engine.decline_on_uring(SyscallOpKind::RecvMultishot);
        tx.send(b"").expect("send empty");
        tx.send(b"next").expect("send next");
        assert_eq!(next_recv(engine), (true, Some(Vec::new()), None));
        assert_eq!(next_recv(engine), (true, Some(b"next".to_vec()), None));
    })
    .expect("engine");
}

/// `SOCK_SEQPACKET` keeps zero bytes as the end: its closed peer reads
/// exactly like an empty record, and only the end can be assumed
/// without looping forever (negative control for the datagram rule).
#[test]
fn recv_stream_seqpacket_ends_at_zero_bytes() {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            if force_decline {
                engine.decline_on_uring(SyscallOpKind::RecvMultishot);
            }
            let (tx, rx) =
                socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)
                    .expect("seqpacket");
            let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            rustix::net::send(&tx, b"rec", rustix::net::SendFlags::empty()).expect("send");
            assert_eq!(next_recv(engine), (true, Some(b"rec".to_vec()), None));
            drop(tx);
            assert_eq!(next_recv(engine), (false, None, Some(TerminalOutcome::Completed(0))));
        })
        .expect("engine");
    }
}

#[test]
fn read_stream_pipe_delivers_chunks_eof_and_cancels() {
    for (backends, force_decline) in [(URING, false), (URING, true), (EPOLL, false)] {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            if force_decline {
                engine.decline_on_uring(SyscallOpKind::ReadMultishot);
            }
            let (reader, writer) = std::io::pipe().expect("pipe");
            let ticket = engine.submit_read_stream(reader.as_fd().into()).expect("read stream");
            assert_eq!(ticket.kind(), StreamKind::Read);
            let mut w = writer;
            std::io::Write::write_all(&mut w, b"hello").expect("write 1");
            assert_eq!(next_recv(engine), (true, Some(b"hello".to_vec()), None));
            std::io::Write::write_all(&mut w, b"world").expect("write 2");
            assert_eq!(next_recv(engine), (true, Some(b"world".to_vec()), None));
            drop(w);
            assert_eq!(next_recv(engine), (false, None, Some(TerminalOutcome::Completed(0))));

            // Cancel a quiet pipe read stream and confirm slot reuse.
            let (reader2, _writer2) = std::io::pipe().expect("pipe 2");
            let ticket2 = engine.submit_read_stream(reader2.as_fd().into()).expect("read stream 2");
            let _canceling = engine.cancel_stream(ticket2);
            let (more, data, outcome) = next_recv(engine);
            assert!(!more);
            assert!(data.is_none());
            core::assert_matches!(outcome, Some(TerminalOutcome::Canceled(_)));
        })
        .expect("engine");
    }
}

#[test]
fn linux_pipe_wait_child_and_futex_round_trip() {
    use crate::process::{ChildHandle, ExitStatus, FutexWord, PipeSetup, WaitMode};
    use core::sync::atomic::Ordering;

    // 1. Pipe creation with explicit CLOEXEC / inherit across all primaries.
    each(&ALL, |engine| {
        for inherit in [false, true] {
            let _t = engine
                .submit(SyscallOp::Pipe { setup: PipeSetup::new().with_inherit(inherit) })
                .expect("submit Pipe");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::Pipe(Some((read_end, write_end))) = done.done else {
                panic!("expected Done::Pipe");
            };
            let flags = rustix::io::fcntl_getfd(&read_end).expect("getfd");
            assert_eq!(flags.contains(rustix::io::FdFlags::CLOEXEC), !inherit);
            drop(write_end);
        }
    });

    // 2. WaitChild observe, reap, duplicate-reap refusal, and cancel on io_uring and epoll.
    each(&[URING, EPOLL], |engine| {
        let child =
            std::process::Command::new("/bin/sh").args(["-c", "exit 9"]).spawn().expect("spawn sh");
        let handle = ChildHandle::from_child(child).expect("from_child");
        let _t = engine
            .submit(SyscallOp::WaitChild { child: handle, mode: WaitMode::Observe })
            .expect("submit Observe");
        let done = only(engine);
        let Done::WaitChild { child, status } = done.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(9)));
        assert!(!child.is_reaped());

        let _t2 = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect("submit Reap");
        let done2 = only(engine);
        let Done::WaitChild { child, status } = done2.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(9)));
        assert!(child.is_reaped());

        let dup = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect_err("duplicate reap refused");
        assert_eq!(dup.error.kind(), ErrorKind::InvalidInput);
    });

    // 3. FutexWait (WouldBlock mismatch, cross-thread wake, cancel) and FutexWake on io_uring.
    each(&[URING], |engine| {
        if !engine.supports(SyscallOpKind::FutexWait) {
            return;
        }
        let word = FutexWord::new(1);
        // Mismatch returns WouldBlock immediately.
        let _t = engine
            .submit(SyscallOp::FutexWait { word: word.clone(), expected: 0 })
            .expect("submit mismatch");
        let done = only(engine);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::WouldBlock
        );

        // Matching value sleeps until woken from another thread.
        let wait_t = engine
            .submit(SyscallOp::FutexWait { word: word.clone(), expected: 1 })
            .expect("submit FutexWait");
        let done = thread::scope(|scope| {
            let waker = thread::Builder::new()
                .spawn_scoped(scope, || {
                    thread::sleep(Duration::from_millis(15));
                    word.store(2, Ordering::Release);
                    crate::sys::unix::futex_wake(&word, 1).ok();
                })
                .expect("spawn");
            let done = only(engine);
            waker.join().expect("waker join");
            done
        });
        assert_eq!(done.cookie, wait_t.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(word.load(Ordering::Acquire), 2);

        // Cancel a sleeping FutexWait cleanly.
        let wait_c = engine
            .submit(SyscallOp::FutexWait { word: word.clone(), expected: 2 })
            .expect("submit FutexWait cancel");
        let _c = engine.cancel(wait_c);
        let done_c = only(engine);
        core::assert_matches!(done_c.outcome, TerminalOutcome::Canceled(_));

        // FutexWake with no waiters completes with 0 woken.
        let _tw =
            engine.submit(SyscallOp::FutexWake { word, max_waiters: 1 }).expect("submit FutexWake");
        let done_w = only(engine);
        assert_eq!(done_w.outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn stream_cq_headroom_enforces_reserve_and_teardown_drains_active_streams() {
    // Reserve 30 of 32 CQ entries (ring_entries = 8 -> cq_entries = 32 -> reserve = 30
    // leaves room for only 0 single-shot ops once 1 stream is active).
    let cfg = Config::default()
        .with_capacity(8)
        .with_ring_entries(8)
        .with_backends(URING)
        .with_stream_buffers(4)
        .with_stream_buffer_size(64)
        .with_stream_cq_reserve(30);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let (listener, _) = listener();
        let _accept_stream =
            engine.submit_accept_stream(listener.as_fd().into(), None).expect("first stream");
        let (_tx, rx) = tcp_pair();
        let stream_full =
            engine.submit_recv_stream(rx.as_fd().into()).expect_err("second stream exceeds CQ");
        assert_eq!(stream_full.kind(), ErrorKind::Busy);

        let single_full = engine
            .submit(SyscallOp::Timeout { duration: Duration::ZERO })
            .expect_err("single-shot blocked by stream CQ reserve");
        assert_eq!(single_full.error.kind(), ErrorKind::Busy);
        // Exit scope with active uncancelled accept stream to verify `Engine::drain`.
    })
    .expect("engine drains active accept stream on drop");

    // Reserved slots count as in flight. 32 entries, 14 for the stream,
    // two for wakeups, three per single-shot operation: the repeater's
    // four reserved slots take 12, leaving room for one operation; not
    // counting them would leave room for five.
    let cfg = Config::default()
        .with_capacity(8)
        .with_ring_entries(8)
        .with_backends(URING)
        .with_stream_buffers(4)
        .with_stream_buffer_size(64)
        .with_stream_cq_reserve(14);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        use crate::graph::RepeatGraph;
        use crate::resource::Sequential;

        let (_tx, rx) = tcp_pair();
        let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
        let (_reader, writer) = std::io::pipe().expect("pipe");
        let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
        let timeout = || SyscallOp::Timeout { duration: Duration::from_secs(3600) };
        let graph =
            RepeatGraph::build(&stream, core::num::NonZero::new(2).expect("2"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
        engine.admit_repeat(graph).expect("four slots reserved");
        assert_eq!(engine.slots.available(), 3, "slots alone would take three more");
        let pending = engine.submit(timeout()).expect("room for one");
        let full = engine.submit(timeout()).expect_err("reserved entries count");
        assert_eq!(full.error.kind(), ErrorKind::Busy);
        drop(engine.cancel(pending));
    })
    .expect("engine");

    // Also verify teardown drains an uncancelled active recv stream on EPOLL and URING.
    for backends in [URING, EPOLL] {
        let cfg2 = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg2, |engine| {
            let (listener, _) = listener();
            let (_tx, rx) = tcp_pair();
            let _a = engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept");
            let _r = engine.submit_recv_stream(rx.as_fd().into()).expect("recv");
        })
        .expect("teardown drains active streams cleanly");
    }
}

#[test]
fn epoll_secondary_wakes_io_uring_for_io_timers_and_remote() {
    use crate::resource::Sequential;
    use std::io::Write as _;

    let config = config(BackendMask::LINUX_IO_URING | BackendMask::LINUX_EPOLL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        assert_eq!(engine.drivers.primary().backend(), Some(Backend::LinuxIoUring));
        assert!(engine.active_backends().contains(BackendMask::LINUX_EPOLL));
        engine.decline_on_uring(SyscallOpKind::Read);
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let pipe = engine.register_as::<Sequential>(reader).expect("register pipe");
        let read = engine.submit(read_op(pipe.into(), 1)).expect("submit read");
        assert_eq!(engine.backend_of(read.cookie()), Some(Backend::LinuxEpoll));
        assert!(engine.reap().is_none());
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                writer.write_all(b"x").expect("write");
            });
            let done = engine.wait().expect("wait").expect("epoll read");
            assert_eq!(done.cookie, read.cookie());
            core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"x");
        });

        engine.decline_on_uring(SyscallOpKind::Timeout);
        let start = Instant::now();
        let delay = Duration::from_millis(15);
        let timer = engine.submit(SyscallOp::Timeout { duration: delay }).expect("submit timer");
        assert_eq!(engine.backend_of(timer.cookie()), Some(Backend::LinuxEpoll));
        assert_eq!(engine.wait().expect("wait").expect("epoll timer").cookie, timer.cookie());
        assert!(start.elapsed() >= delay);

        let timer = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(30) })
            .expect("submit cancelable timer");
        let remote = engine.remote();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(15));
                remote.wake();
            });
            core::assert_matches!(engine.wait_or_wake().expect("remote wait"), Wakeup::Remote);
        });
        let cookie = timer.cookie();
        let _timer = engine.cancel(timer);
        assert_eq!(engine.wait().expect("wait").expect("canceled timer").cookie, cookie);

        // The task waiter only sees io_uring's fd. Its wakeup must still
        // carry the secondary's deadline with all other sources idle.
        let driver = crate::task::Driver::try_new(engine).expect("allocate");
        let timeout = driver.submit(SyscallOp::Timeout { duration: delay }).expect("submit");
        let mut readiness = driver.readiness().expect("register task readiness");
        let completion = crate::task::test_support::local(readiness.run(timeout)).expect("wait");
        assert_eq!(completion.outcome, TerminalOutcome::Completed(0));
    })
    .expect("Linux scope");
}
