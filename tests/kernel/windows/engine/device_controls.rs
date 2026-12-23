//! File locks and named pipe connections on the completion port, with
//! `Inline` for the calls that cannot wait.

use core::num::NonZeroU64;
use core::time::Duration;
use std::time::Instant;

use super::*;
use crate::op::{LockMode, LockRange, LockWait};

const PORT: BackendMask = IOCP.union(BackendMask::INLINE);

const fn bytes(offset: u64, len: u64) -> LockRange {
    match NonZeroU64::new(len) {
        Some(len) => LockRange::Bytes { offset, len },
        None => LockRange::WholeFile,
    }
}

const fn lock_op<'e>(
    target: TargetDescriptor<'e, 'static>,
    mode: LockMode,
    range: LockRange,
    wait: LockWait,
) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::LockFile { target, mode, range, wait }
}

/// A second overlapped handle on `path`: locks belong to the handle.
fn reopen(path: &std::path::Path) -> File {
    OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(path)
        .expect("second handle")
}

#[test]
fn locks_conflict_wait_and_cancel_on_the_port() {
    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        let (file, path) = scratch_file_and_path("lock", FILE_FLAG_OVERLAPPED);
        let other = reopen(&path);
        let first = engine.register(file).expect("register").id();
        let second = engine.register(other).expect("register").id();
        let (ex, sh) = (LockMode::Exclusive, LockMode::Shared);

        let _t =
            engine.submit(lock_op(first.into(), ex, bytes(0, 10), LockWait::Fail)).expect("lock");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(matches!(done.done, Done::LockFile));

        // A conflict that may not wait fails at once, and leaves nothing
        // behind on the port.
        let _t =
            engine.submit(lock_op(second.into(), sh, bytes(5, 10), LockWait::Fail)).expect("try");
        let outcome = only(engine).outcome;
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::WouldBlock
        );
        assert_eq!(engine.in_flight(), 0);
        let _t = engine
            .submit(lock_op(second.into(), sh, bytes(10, 10), LockWait::Fail))
            .expect("disjoint");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // A waiting lock pends until cancelled, taking nothing.
        let ticket =
            engine.submit(lock_op(second.into(), ex, bytes(0, 5), LockWait::Wait)).expect("wait");
        assert!(engine.reap().is_none(), "the first handle holds the range");
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

        // Released by the holder, a waiting lock is granted.
        let _t =
            engine.submit(lock_op(second.into(), ex, bytes(0, 5), LockWait::Wait)).expect("wait");
        assert!(engine.reap().is_none());
        let _t = engine
            .submit(SyscallOp::UnlockFile { target: first.into(), range: bytes(0, 10) })
            .expect("unlock");
        let outcomes: Vec<_> = (0..2).map(|_| only(engine)).map(|done| done.outcome).collect();
        assert_eq!(outcomes, [TerminalOutcome::Completed(0); 2]);
        assert!(engine.wait().expect("wait").is_none(), "no stray packet");

        // An unlock must name a locked range exactly.
        let _t = engine
            .submit(SyscallOp::UnlockFile { target: first.into(), range: LockRange::WholeFile })
            .expect("unlock");
        assert!(only(engine).outcome.to_result().is_err());
    })
    .expect("engine");
}

/// A handle that skips the port on success gets no packet for a lock or a
/// transfer that finishes at once; each still completes, once.
#[test]
fn calls_complete_on_handles_that_skip_the_port() {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::SetFileCompletionNotificationModes;
    use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;

    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        let file = scratch_file("lock-skip", FILE_FLAG_OVERLAPPED);
        let mode = u8::try_from(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS).expect("Win32 flag");
        // SAFETY: a valid overlapped file handle with no other users.
        assert_ne!(unsafe { SetFileCompletionNotificationModes(file.as_raw_handle(), mode) }, 0);
        let id = engine.register(file).expect("register").id();
        for wait in [LockWait::Fail, LockWait::Wait] {
            let range = bytes(0, 10);
            let _t =
                engine.submit(lock_op(id.into(), LockMode::Exclusive, range, wait)).expect("lock");
            let done = reap_within(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let _t =
                engine.submit(SyscallOp::UnlockFile { target: id.into(), range }).expect("unlock");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        }
        // Transfers that finish at once complete with their byte count.
        let _t = engine.submit(write_at(id.into(), b"abc", 0)).expect("write");
        assert_eq!(reap_within(engine).outcome, TerminalOutcome::Completed(3));
        let read = SyscallOp::Read {
            target: id.into(),
            buf: IoBuf::try_heap(8).expect("heap"),
            offset: Some(0),
        };
        let _t = engine.submit(read).expect("read");
        let done = reap_within(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(3));
        let Done::Read(buf) = done.done else { panic!("a read, got {:?}", done.done) };
        assert_eq!(buf.as_slice(), b"abc");
        assert!(engine.reap().is_none(), "one outcome each");
    })
    .expect("engine");
}

/// The next completion, failing after five seconds rather than hanging.
fn reap_within(engine: &mut Engine<'_, Heap>) -> Completion<Heap> {
    let deadline = Instant::now().checked_add(Duration::from_secs(5)).expect("deadline");
    loop {
        if let Some(done) = engine.reap() {
            return done;
        }
        assert!(Instant::now() < deadline, "no completion");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The pool has no lock route: refused intact.
#[test]
fn locks_need_the_port_or_inline() {
    Engine::scope(&PCB, &config(POOL), |engine: &mut Engine<'_, Heap>| {
        let id = engine.register(scratch_file("lock-pool", 0)).expect("register").id();
        let rejected = engine
            .submit(lock_op(id.into(), LockMode::Shared, LockRange::WholeFile, LockWait::Fail))
            .expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

/// The outcome of `op`, which finishes during `submit`.
fn done_at_once<'e>(
    engine: &mut Engine<'e, Heap>,
    op: SyscallOp<'e, 'static, Heap>,
) -> TerminalOutcome {
    let _ticket = engine.submit(op).expect("submit");
    engine.reap().expect("finished during submit").outcome
}

/// `Inline` tries locks on any primary, and leaves no packet on a port.
#[test]
fn inline_tries_locks_during_submit() {
    use std::os::windows::io::AsHandle as _;

    each(&with_inline(), |engine| {
        assert!(engine.supports(SyscallOpKind::LockFile));
        let (file, path) = scratch_file_and_path("lock-inline", FILE_FLAG_OVERLAPPED);
        let other = reopen(&path);
        let sync = OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .open(&path)
            .expect("synchronous handle");
        let first = engine.register(file).expect("register").id();
        let second = engine.register(other).expect("register").id();
        let (ex, sh) = (LockMode::Exclusive, LockMode::Shared);
        let conflict = |outcome| {
            core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::WouldBlock
            );
        };
        for range in [bytes(0, 10), LockRange::WholeFile] {
            assert_eq!(
                done_at_once(engine, lock_op(first.into(), ex, range, LockWait::Fail)),
                TerminalOutcome::Completed(0)
            );
            conflict(done_at_once(engine, lock_op(second.into(), sh, range, LockWait::Fail)));
            let _t = engine
                .submit(SyscallOp::UnlockFile { target: first.into(), range })
                .expect("unlock");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            // Two shared locks agree; an exclusive one conflicts with both.
            assert_eq!(
                done_at_once(engine, lock_op(first.into(), sh, range, LockWait::Fail)),
                TerminalOutcome::Completed(0)
            );
            assert_eq!(
                done_at_once(engine, lock_op(second.into(), sh, range, LockWait::Fail)),
                TerminalOutcome::Completed(0)
            );
            for id in [first, second] {
                let _t = engine
                    .submit(SyscallOp::UnlockFile { target: id.into(), range })
                    .expect("unlock");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
        }
        assert!(engine.wait().expect("wait").is_none(), "no stray packet");

        // A synchronous handle queues calls behind its other I/O, and a
        // borrowed one was never probed: both come back intact.
        let borrowed = reopen(&path);
        let sync = engine.register(sync).expect("register").id();
        let (mode, range, wait) = (ex, bytes(0, 1), LockWait::Fail);
        let rejected = engine.submit(lock_op(sync.into(), mode, range, wait)).expect_err("sync");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::LockFile { .. });
        let target = borrowed.as_handle().into();
        let rejected =
            engine.submit(SyscallOp::LockFile { target, mode, range, wait }).expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// `OpenAt` does not wait for the holder of an oplock to acknowledge its
/// break, so a lock on the new handle can meet the break still in
/// progress. The try must end without waiting for the holder.
#[test]
fn a_lock_try_does_not_wait_for_an_oplock_break() {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult};
    use windows_sys::Win32::System::Ioctl::FSCTL_REQUEST_BATCH_OPLOCK;

    use crate::op::{Disposition, FileAccess};
    use crate::options::OpenSetup;

    each(&with_inline(), |engine| {
        let (holder, path) = scratch_file_and_path("lock-oplock", FILE_FLAG_OVERLAPPED);
        let mut request = OVERLAPPED::default();
        // SAFETY: the control takes no buffers; `request` outlives it (below).
        let ok = unsafe {
            DeviceIoControl(
                holder.as_raw_handle(),
                FSCTL_REQUEST_BATCH_OPLOCK,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut request,
            )
        };
        assert_eq!(ok, 0, "an oplock request pends until the break");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(997),
            "ERROR_IO_PENDING: the oplock was granted"
        );
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path.parent().expect("parent"))
            .expect("directory");
        let name = path.file_name().and_then(|name| name.to_str()).expect("name");
        let _t = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(dir.as_handle().into()),
                path: KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL")),
                access: FileAccess::ReadWrite,
                disposition: Disposition::OpenExisting,
                setup: OpenSetup::default(),
            })
            .expect("open");
        let Done::OpenAt { file: Some(opened), .. } = only(engine).done else {
            panic!("the open completes during the break")
        };
        let mut moved = 0;
        // SAFETY: polls the request without waiting.
        let broken = unsafe {
            GetOverlappedResult(holder.as_raw_handle(), &raw const request, &raw mut moved, 0)
        };
        assert_ne!(broken, 0, "the open started the break, not yet acknowledged");

        let id = engine.register(opened).expect("register").id();
        let started = Instant::now();
        let _t = engine
            .submit(lock_op(id.into(), LockMode::Exclusive, bytes(0, 1), LockWait::Fail))
            .expect("try");
        let outcome = engine.reap().expect("finished during submit").outcome;
        assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
        assert_eq!(outcome, TerminalOutcome::Completed(0));
    });
}

/// An overlapped single-instance named pipe server with no client yet.
fn pipe_server() -> (OwnedHandle, String) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = format!(r"\\.\pipe\charon-connect-{}-{unique}", std::process::id());
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the name is terminated and default security is requested.
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        )
    };
    assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
    // SAFETY: CreateNamedPipeW returned a new handle that nothing else owns.
    (unsafe { OwnedHandle::from_raw_handle(raw) }, path)
}

fn client(path: &str) -> File {
    OpenOptions::new().read(true).write(true).open(path).expect("pipe client")
}

/// A disconnected instance takes no client until the next connect, so
/// each reuse starts with `PipeConnect`.
#[test]
fn pipe_connect_waits_disconnects_and_reuses() {
    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        let (server, path) = pipe_server();
        let id = engine.register(server).expect("register").id();
        let connect = || SyscallOp::PipeConnect { target: id.into() };
        let disconnect = || SyscallOp::PipeDisconnect { target: id.into() };

        // A client that opened a fresh instance first completes the
        // connect at once, with no packet left behind.
        let first = client(&path);
        let _t = engine.submit(connect()).expect("connect");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(matches!(done.done, Done::PipeConnect));
        assert!(engine.wait().expect("wait").is_none(), "no packet for a prior client");
        let _t = engine.submit(disconnect()).expect("disconnect");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(matches!(done.done, Done::PipeDisconnect));
        drop(first);

        // Pending until the next client opens the pipe.
        let _t = engine.submit(connect()).expect("connect");
        assert!(engine.reap().is_none(), "no client yet");
        let second = client(&path);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(disconnect()).expect("disconnect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(second);

        // A cancelled connect leaves the server reusable.
        let ticket = engine.submit(connect()).expect("connect");
        assert!(engine.reap().is_none());
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let _t = engine.submit(connect()).expect("reconnect");
        let _third = client(&path);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    })
    .expect("engine");
}

/// An unregistered server end has no port association: refused intact.
#[test]
fn pipe_connect_needs_a_registered_server() {
    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        use std::os::windows::io::AsHandle as _;
        let (server, _path) = pipe_server();
        let rejected = engine
            .submit(SyscallOp::PipeConnect { target: server.as_handle().into() })
            .expect_err("not associated");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

/// Without `Inline`, the port driver locks, unlocks and disconnects.
#[test]
fn whole_file_locks_and_disconnects_without_inline() {
    Engine::scope(&PCB, &config(IOCP), |engine: &mut Engine<'_, Heap>| {
        let (file, path) = scratch_file_and_path("lock-whole", FILE_FLAG_OVERLAPPED);
        let other = reopen(&path);
        let first = engine.register(file).expect("register").id();
        let second = engine.register(other).expect("register").id();
        let whole = LockRange::WholeFile;
        let ex = LockMode::Exclusive;
        let _t = engine.submit(lock_op(first.into(), ex, whole, LockWait::Fail)).expect("lock");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(lock_op(second.into(), ex, whole, LockWait::Fail)).expect("try");
        assert!(only(engine).outcome.to_result().is_err(), "the whole file is held");
        let _t = engine
            .submit(SyscallOp::UnlockFile { target: first.into(), range: whole })
            .expect("unlock on the port");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(lock_op(second.into(), ex, whole, LockWait::Fail)).expect("lock");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let (server, path) = pipe_server();
        let pipe = engine.register(server).expect("register").id();
        let _client = client(&path);
        let _t = engine.submit(SyscallOp::PipeConnect { target: pipe.into() }).expect("connect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine
            .submit(SyscallOp::PipeDisconnect { target: pipe.into() })
            .expect("disconnect on the port");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    })
    .expect("engine");
}

/// A stale id is refused intact; a full engine refuses with `Busy`; and
/// teardown drains waiting locks and connects still pending.
#[test]
fn stale_ids_exhaustion_and_teardown_with_pending_waits() {
    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        let (file, path) = scratch_file_and_path("lock-full", FILE_FLAG_OVERLAPPED);
        let holder = engine.register(file).expect("register").id();
        let stale = engine.register(reopen(&path)).expect("register").id();
        drop(engine.unregister(stale).expect("unregister"));
        let rejected = engine
            .submit(lock_op(stale.into(), LockMode::Shared, bytes(0, 1), LockWait::Wait))
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(rejected.op, SyscallOp::LockFile { .. });

        let ex = LockMode::Exclusive;
        let _t =
            engine.submit(lock_op(holder.into(), ex, bytes(0, 1), LockWait::Fail)).expect("hold");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let waiter = engine.register(reopen(&path)).expect("register").id();
        let (server, _path) = pipe_server();
        let pipe = engine.register(server).expect("register").id();
        let _t = engine.submit(SyscallOp::PipeConnect { target: pipe.into() }).expect("connect");
        // The capacity is 8: one connect and seven waiting locks fill it.
        for _ in 0..7 {
            let _t = engine
                .submit(lock_op(waiter.into(), ex, bytes(0, 1), LockWait::Wait))
                .expect("wait");
        }
        assert!(engine.reap().is_none(), "every operation waits");
        let rejected = engine
            .submit(lock_op(waiter.into(), ex, bytes(0, 1), LockWait::Wait))
            .expect_err("full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        // Leaving the scope tears down with all eight in flight.
    })
    .expect("engine");
}

/// `TransactNamedPipe` is a write and a read on a message-mode pipe: the
/// engine's `Write` and `Read` round-trip whole messages.
#[test]
fn message_pipes_round_trip_with_write_and_read() {
    use std::io::{Read as _, Write as _};
    use windows_sys::Win32::System::Pipes::{PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE};
    Engine::scope(&PCB, &config(PORT), |engine: &mut Engine<'_, Heap>| {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = format!(r"\\.\pipe\charon-message-{}-{unique}", std::process::id());
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        // SAFETY: the name is terminated and default security is requested.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
        // SAFETY: CreateNamedPipeW returned a new handle that nothing else owns.
        let server = unsafe { OwnedHandle::from_raw_handle(raw) };
        let id = engine.register(server).expect("register").id();
        let mut peer = client(&path);
        let _t = engine.submit(SyscallOp::PipeConnect { target: id.into() }).expect("connect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        peer.write_all(b"request").expect("request");
        let _t = engine.submit(read_op(id.into(), 64)).expect("read");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(7));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"request");
        let _t = engine
            .submit(SyscallOp::Write { target: id.into(), buf: filled(b"reply"), offset: None })
            .expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
        let mut reply = [0; 16];
        assert_eq!(peer.read(&mut reply).expect("reply"), 5);
        assert_eq!(&reply[..5], b"reply");
    })
    .expect("engine");
}

#[cfg(feature = "quic")]
#[test]
fn quic_over_named_pipes() {
    use super::super::shared_tests::quic::{byte_exchange, carrier_exchange};
    use crate::quic::LocalMode;
    use std::io::Write as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Pipes::{PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE};

    let pair = |tag, mode| {
        let path = format!(r"\\.\pipe\charon-quic-{}-{tag}", std::process::id());
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        // SAFETY: the name is terminated and the handle is synchronous.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                mode | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
        // SAFETY: the new handle is owned only by this file.
        let server = unsafe { File::from_raw_handle(raw) };
        (client(&path), server)
    };
    let (a, b) = pair("byte", 0);
    byte_exchange(&a, &b, &b, &a);
    let mode = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE;
    let (mut send, receive) = pair("request", mode);
    let (mut reply, read_reply) = pair("reply", mode);
    let mut continued = false;
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (writer, reader) =
            if forward { (&mut send, &receive) } else { (&mut reply, &read_reply) };
        assert_eq!(writer.write(packet).expect("message"), packet.len());
        let mut used = 0;
        loop {
            let chunk = buffer.get_mut(used..).expect("capacity");
            let mut n = 0;
            let size = u32::try_from(chunk.len().min(97)).expect("bounded");
            // SAFETY: the synchronous read borrows the writable chunk and count until return.
            let ok = unsafe {
                ReadFile(
                    reader.as_raw_handle(),
                    chunk.as_mut_ptr(),
                    size,
                    &raw mut n,
                    core::ptr::null_mut(),
                )
            };
            let error = std::io::Error::last_os_error();
            used += usize::try_from(n).expect("size");
            if ok != 0 {
                break used;
            }
            assert_eq!(error.raw_os_error(), i32::try_from(ERROR_MORE_DATA).ok());
            assert!(n > 0);
            continued = true;
        }
    });
    assert!(continued);
}
