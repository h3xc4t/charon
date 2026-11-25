//! Engine contracts exercised against each applicable Windows primary:
//! the completion port and the pool, with registered files and pipes.
#![expect(clippy::expect_used, reason = "test helpers fail by panicking")]

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::path::PathBuf;

use portable_atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS};

use super::shared_tests::*;
use super::*;
use crate::buf::Heap;

/// The NTFS directory for scratch files: `CHARON_TEST_NTFS_DIR`, else the
/// temporary directory.
fn ntfs() -> PathBuf {
    std::env::var_os("CHARON_TEST_NTFS_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// A new overlapped scratch file, deleted when its last handle closes.
fn scratch_file(name: &str, flags: u32) -> File {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = ntfs().join(format!("charon-{name}-{}-{unique}", std::process::id()));
    OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .create_new(true)
        .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE | flags)
        .open(path)
        .expect("scratch file")
}

/// An overlapped named pipe server with its connected synchronous client.
fn pipe() -> (OwnedHandle, File) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = format!(r"\\.\pipe\charon-engine-{}-{unique}", std::process::id());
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
    let server = unsafe { OwnedHandle::from_raw_handle(raw) };
    // Opening the client connects the single instance without ConnectNamedPipe.
    let client = OpenOptions::new().read(true).write(true).open(path).expect("pipe client");
    (server, client)
}

fn write_at<'e>(
    target: TargetDescriptor<'e, 'static>,
    bytes: &[u8],
    offset: u64,
) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::Write { target, buf: filled(bytes), offset: Some(offset) }
}

#[test]
fn registered_file_round_trip_at_offsets() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file("rw", 0)).expect("register").id();
        let _ticket = engine.submit(write_at(id.into(), b"obol", 4)).expect("submit write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(Heap::new(16)),
                offset: Some(0),
            })
            .expect("submit read");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(8));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"\0\0\0\0obol");
        // Reading at the end of the file completes with no bytes.
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(Heap::new(4)),
                offset: Some(8),
            })
            .expect("submit read at end");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

/// A disk file has no position the port can use: a transfer needs an
/// offset, and one without comes back intact before any I/O.
#[test]
fn a_disk_transfer_without_an_offset_is_refused() {
    each(&POLLERS, |engine| {
        let id = engine.register(scratch_file("no-offset", 0)).expect("register").id();
        let rejected = engine.submit(read_op(id.into(), 8)).expect_err("needs an offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Read { buf, offset: None, .. } = rejected.op else {
            panic!("returned intact")
        };
        assert_eq!(buf.capacity(), 8);
        assert!(engine.reap().is_none(), "nothing in flight");
    });
}

#[test]
fn pipe_round_trip() {
    each(&POLLERS, |engine| {
        let (server, mut client) = pipe();
        let id = engine.register(server).expect("register").id();
        std::io::Write::write_all(&mut client, b"obol").expect("client write");
        let _ticket = engine.submit(read_op(id.into(), 16)).expect("submit read");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
        let _ticket = engine
            .submit(SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: None })
            .expect("submit write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let mut back = [0; 4];
        std::io::Read::read_exact(&mut client, &mut back).expect("client read");
        assert_eq!(&back, b"styx");
    });
}

/// A pool read of a pipe may wait without bound (P8): the pool refuses
/// it, intact, until its planned opt-in exists.
#[test]
fn the_pool_refuses_a_pipe_read() {
    each(&[POOL], |engine| {
        let (server, _client) = pipe();
        let id = engine.register(server).expect("register").id();
        let rejected = engine.submit(read_op(id.into(), 8)).expect_err("may block");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::Read { buf, .. } = rejected.op else { panic!("returned intact") };
        assert_eq!(buf.capacity(), 8);
    });
}

#[test]
fn cancelled_pipe_read_returns_its_buffer() {
    each(&POLLERS, |engine| {
        let (server, _client) = pipe();
        let id = engine.register(server).expect("register").id();
        let ticket = engine.submit(read_op(id.into(), 32)).expect("submit");
        assert!(engine.reap().is_none(), "nothing was written to the pipe");
        assert_eq!((engine.in_flight(), engine.in_limbo()), (1, 0));

        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
    });
}

/// A handle stays registered while an operation holds it, and its id is
/// stale once it is unregistered.
#[test]
fn unregister_waits_for_operations_holding_the_handle() {
    each(&POLLERS, |engine| {
        let (server, _client) = pipe();
        let id = engine.register(server).expect("register").id();
        let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
        assert_eq!(engine.unregister(id).expect_err("in flight").kind(), ErrorKind::Busy);
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        drop(engine.unregister(id).expect("unregister"));

        let rejected = engine.submit(read_op(id.into(), 8)).expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(rejected.op, SyscallOp::Read { .. });
    });
}

/// The scope ends with a read still pending: teardown cancels it and
/// drains the port before the handle closes.
#[test]
fn teardown_drains_a_pending_pipe_read() {
    for &backends in &POLLERS {
        let (server, _client) = pipe();
        Engine::scope(&PCB, &config(backends), |engine| {
            let id = engine.register(server).expect("register").id();
            let _ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
            assert_eq!(engine.in_flight(), 1);
        })
        .expect("teardown drains");
    }
}

#[test]
fn direct_io_round_trip_on_all_primaries() {
    each(&ALL, |engine| {
        let id = engine
            .register_as::<Seekable>(scratch_file("direct", FILE_FLAG_NO_BUFFERING))
            .expect("register Seekable")
            .id();
        let align = engine
            .direct_align(id)
            .expect("direct_align lookup")
            .expect("FILE_FLAG_NO_BUFFERING reports DirectAlign");
        let chunk = align.len_align().get().max(align.offset_align().get());
        let offset = u64::try_from(align.offset_align().get()).expect("usize fits u64");
        let pattern: Vec<u8> =
            (0..chunk).map(|i| u8::try_from(i % 251).expect("mod fits u8")).collect();
        let mut wbuf =
            IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        wbuf.fill_from(&pattern);
        let expected = TerminalOutcome::Completed(u32::try_from(chunk).expect("chunk fits u32"));

        let _ticket = engine
            .submit(SyscallOp::WriteDirect { target: id.into(), buf: wbuf, offset })
            .expect("submit WriteDirect");
        assert_eq!(only(engine).outcome, expected);
        let rbuf = IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let _ticket = engine
            .submit(SyscallOp::ReadDirect { target: id.into(), buf: rbuf, offset })
            .expect("submit ReadDirect");
        let done = only(engine);
        assert_eq!(done.outcome, expected);
        let Done::ReadDirect(rbuf) = done.done else { panic!("expected Done::ReadDirect") };
        assert_eq!(rbuf.as_slice(), pattern);

        // A misaligned offset comes back intact before any I/O.
        let rbuf = IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let rejected = engine
            .submit(SyscallOp::ReadDirect { target: id.into(), buf: rbuf, offset: 1 })
            .expect_err("misaligned offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::ReadDirect { offset: 1, .. });
    });
}

/// A lookup no server answers fails in the system resolver before the
/// provider's 30-second wait expires: Windows Server 2025 (26100) gives
/// up after about 12 seconds with `WSAHOST_NOT_FOUND`. Point the system
/// resolver at an address that drops queries and name an uncached host
/// in `CHARON_TEST_UNANSWERED_HOST`.
#[test]
#[ignore = "needs a resolver that never answers"]
fn an_unanswered_lookup_fails_before_the_provider_wait() {
    use windows_sys::Win32::Networking::WinSock::WSAHOST_NOT_FOUND;

    let host = std::env::var("CHARON_TEST_UNANSWERED_HOST").expect("an uncached host name");
    each(&POLLERS, |engine| {
        let host = KernelPath::from(alloc::ffi::CString::new(host.as_str()).expect("no NUL"));
        let started = Instant::now();
        let _ticket = engine
            .submit(SyscallOp::ResolveDns { host, port: 80, family: None, buf: AddrBuf::new() })
            .expect("submit");
        let done = only(engine);
        assert!(started.elapsed() < Duration::from_secs(30), "{:?}", started.elapsed());
        let error = done.outcome.to_result().expect_err("no answer");
        assert_eq!((error.kind(), error.os_code()), (ErrorKind::NotFound, WSAHOST_NOT_FOUND));
        core::assert_matches!(done.done, Done::ResolveDns { ref buf, .. } if buf.addresses().is_empty());
    });
}
