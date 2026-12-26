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
    scratch_file_with_flags(name, FILE_FLAG_OVERLAPPED | flags)
}

fn scratch_file_with_flags(name: &str, flags: u32) -> File {
    scratch_file_and_path(name, flags).0
}

fn scratch_file_and_path(name: &str, flags: u32) -> (File, PathBuf) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = ntfs().join(format!("charon-{name}-{}-{unique}", std::process::id()));
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .create_new(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | flags)
        .open(&path)
        .expect("scratch file");
    (file, path)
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
                buf: IoBuf::try_heap(16).expect("heap"),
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
                buf: IoBuf::try_heap(4).expect("heap"),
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
fn waiting_pool_reads_a_synchronous_pipe_when_enabled() {
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let id = engine.register(OwnedHandle::from(reader)).expect("register").id();
        let ticket = engine.submit(read_op(id.into(), 8)).expect("pipe read");
        std::io::Write::write_all(&mut writer, b"peer").expect("write");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice() == b"peer");
    })
    .expect("engine");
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
            .submit(SyscallOp::ResolveDns {
                host,
                port: 80,
                family: None,
                buf: AddrBuf::try_new().expect("allocate"),
            })
            .expect("submit");
        let done = only(engine);
        assert!(started.elapsed() < Duration::from_secs(30), "{:?}", started.elapsed());
        let error = done.outcome.to_result().expect_err("no answer");
        assert_eq!((error.kind(), error.os_code()), (ErrorKind::NotFound, WSAHOST_NOT_FOUND));
        core::assert_matches!(done.done, Done::ResolveDns { ref buf, .. } if buf.addresses().is_empty());
    });
}

/// The pool resolves only behind Q5, on a worker that waits for
/// `GetAddrInfoExW`: without it the lookup is refused intact; with it a
/// numeric host comes back as itself, `localhost` from the hosts file,
/// and a host with no address of the family fails.
#[test]
fn the_windows_pool_resolves_behind_q5() {
    use core::net::{Ipv4Addr, SocketAddr};
    fn lookup<'e>(
        host: &core::ffi::CStr,
        family: Option<crate::op::IpFamily>,
    ) -> SyscallOp<'e, 'static, Heap> {
        SyscallOp::ResolveDns {
            host: KernelPath::from(alloc::ffi::CString::from(host)),
            port: 8080,
            family,
            buf: AddrBuf::try_new().expect("allocate"),
        }
    }
    Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        assert!(!engine.supports(SyscallOpKind::ResolveDns));
        let rejected = engine.submit(lookup(c"127.0.0.1", None)).expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::ResolveDns { ref host, .. } if host.as_c_str() == c"127.0.0.1");
    })
    .expect("engine");
    let config = config(POOL).with_quirks(Quirks::DNS_MAY_BLOCK);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        assert!(engine.supports(SyscallOpKind::ResolveDns));
        let ticket = engine.submit(lookup(c"127.0.0.1", None)).expect("lookup");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        core::assert_matches!(done.done, Done::ResolveDns { ref buf, .. } if buf.addresses() == [v4]);

        let _ticket =
            engine.submit(lookup(c"localhost", Some(crate::op::IpFamily::Ipv4))).expect("lookup");
        let done = only(engine);
        let Done::ResolveDns { buf, .. } = done.done else { panic!("a lookup") };
        assert_ne!(buf.addresses(), []);
        assert_eq!(
            done.outcome,
            TerminalOutcome::Completed(u32::try_from(buf.found()).expect("few"))
        );

        let _ticket =
            engine.submit(lookup(c"::1", Some(crate::op::IpFamily::Ipv4))).expect("lookup");
        let done = only(engine);
        let error = done.outcome.to_result().expect_err("no IPv4 address");
        assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
    })
    .expect("engine");
}

/// A buffer and a registered file trade bytes at the file's offset, as
/// `Write` and `Read`; `len` and the buffer bound the count.
#[test]
fn transfer_between_a_buffer_and_a_file() {
    each(&ALL, |engine| {
        let id = engine.register_as::<Seekable>(scratch_file("transfer", 0)).expect("register");
        let to = Endpoint::Seekable { file: id, offset: 2 };
        let done = transfer(engine, Endpoint::Buffer(filled(b"charon")), to, 4);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "len bounds it");
        assert_eq!(transferred_bytes(done.done), b"charon", "the source unchanged");

        let from = Endpoint::Seekable { file: id, offset: 0 };
        let done = transfer(engine, from, Endpoint::Buffer(IoBuf::try_heap(16).expect("heap")), 64);
        assert_eq!(done.outcome, TerminalOutcome::Completed(6), "end of file bounds it");
        assert_eq!(transferred_bytes(done.done), b"\0\0char");
    });
}

/// Between two buffers the pool copies: every byte, both buffers back.
#[test]
fn transfer_copies_between_buffers() {
    each(&ALL, |engine| {
        for len in [0_usize, 5, 1 << 16] {
            let pattern: Vec<u8> =
                (0..len).map(|i| u8::try_from(i % 251).expect("below 251")).collect();
            let from = Endpoint::Buffer(filled(&pattern));
            let to = Endpoint::Buffer(IoBuf::try_heap(len.saturating_add(8)).expect("heap"));
            let len_u32 = u32::try_from(len).expect("small");
            let _ticket =
                engine.submit(SyscallOp::Transfer { from, to, len: len_u32 }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(len_u32));
            core::assert_matches!(
                done.done,
                Done::TransferBuffers { ref from, ref to }
                    if from.as_slice() == pattern && to.as_slice() == pattern
            );
        }
    });
}

/// The port's scatter and gather take whole, page-aligned pages; there a
/// sector-sized segment comes back intact before any I/O.
#[test]
fn vectored_direct_round_trip_on_all_primaries() {
    each(&ALL, |engine| {
        let id = engine
            .register_as::<Seekable>(scratch_file("direct-v", FILE_FLAG_NO_BUFFERING))
            .expect("register Seekable")
            .id();
        let align = engine.direct_align(id).expect("lookup").expect("direct");
        let sector = align.len_align().get().max(align.offset_align().get());
        let small = vectored_vec([IoBuf::new(
            Heap::aligned(sector, align.mem_align().get()).expect("aligned heap"),
        )]);
        if engine.active_backends().contains(BackendMask::WIN_IOCP)
            && sector < crate::sys::os::page_size()
        {
            let rejected = engine
                .submit(SyscallOp::ReadvDirect { target: id.into(), bufs: small, offset: 0 })
                .expect_err("not a whole page");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(rejected.op, SyscallOp::ReadvDirect { ref bufs, .. } if bufs.len() == 1);
        }
        let chunk = crate::sys::os::page_size().max(sector);
        let aligned = |byte: u8| {
            let mut buf = IoBuf::new(Heap::aligned(chunk, chunk).expect("aligned heap"));
            buf.fill_from(&vec![byte; chunk]);
            buf
        };
        let total = TerminalOutcome::Completed(u32::try_from(2 * chunk).expect("fits u32"));
        let bufs = vectored_vec([aligned(1), aligned(2)]);
        let _ticket = engine
            .submit(SyscallOp::WritevDirect { target: id.into(), bufs, offset: 0 })
            .expect("submit WritevDirect");
        assert_eq!(only(engine).outcome, total);

        let empty = || IoBuf::new(Heap::aligned(chunk, chunk).expect("aligned"));
        let bufs = vectored_vec([empty(), empty()]);
        let _ticket = engine
            .submit(SyscallOp::ReadvDirect { target: id.into(), bufs, offset: 0 })
            .expect("submit ReadvDirect");
        let done = only(engine);
        assert_eq!(done.outcome, total);
        let Done::ReadvDirect(bufs) = done.done else { panic!("expected Done::ReadvDirect") };
        let bytes: Vec<u8> = bufs.iter().flat_map(|buf| buf.as_slice().iter().copied()).collect();
        assert_eq!(bytes, [vec![1; chunk], vec![2; chunk]].concat());
    });
}

#[test]
fn close_releases_an_owned_disk_handle() {
    each(&ALL, |engine| {
        let (file, path) = scratch_file_and_path("close", FILE_FLAG_OVERLAPPED);
        let _ticket = engine.submit(SyscallOp::Close { descriptor: file.into() }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Close(None));
        assert!(!path.try_exists().expect("query file after close"));
    });
}

#[test]
fn close_refuses_a_pipe_and_a_socket_intact() {
    use std::os::windows::io::{AsRawHandle as _, AsRawSocket as _};

    each(&ALL, |engine| {
        let (server, _client) = pipe();
        let raw = server.as_raw_handle();
        let refused = engine
            .submit(SyscallOp::Close { descriptor: server.into() })
            .expect_err("pipe refused");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            refused.op,
            SyscallOp::Close { descriptor: OwnedDescriptor::Handle(handle) }
                if handle.as_raw_handle() == raw
        );

        let listener =
            std::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let raw = listener.as_raw_socket();
        let refused = engine
            .submit(SyscallOp::Close { descriptor: listener.into() })
            .expect_err("socket refused");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            refused.op,
            SyscallOp::Close { descriptor: OwnedDescriptor::Socket(socket) }
                if socket.as_raw_socket() == raw
        );
    });
}

#[test]
fn fs_sync_flushes_a_registered_file() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file("sync", 0)).expect("register").id();
        let _ticket = engine.submit(write_at(id.into(), b"obol", 0)).expect("submit write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        for data_only in [false, true] {
            let _ticket =
                engine.submit(SyscallOp::FsSync { target: id.into(), data_only }).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "data_only {data_only}");
            core::assert_matches!(done.done, Done::FsSync);
        }
    });
}

/// Windows charges a commit up front, so it needs no opt-in: committed
/// granules carry transfers, and a decommit frees them.
#[test]
fn committed_granules_carry_transfers_and_decommit() {
    let pattern: Vec<u8> = (0..1_u32 << 16).map(|i| (i % 251).to_le_bytes()[0]).collect();
    for &backends in &ALL {
        let reservation = Reservation::new(crate::slab::GranuleOrder::new(16).expect("order"), 4)
            .expect("reserve");
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let region = engine.register_reservation(&reservation).expect("register");
            let range =
                VmRange { region, first: 0, count: core::num::NonZeroU32::new(2).expect("two") };
            let _ticket = engine.submit(SyscallOp::VmCommit { range }).expect("commit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert!(reservation.is_committed(0) && reservation.is_committed(1));

            let file = engine.register(scratch_file("granules", 0)).expect("register").id();
            let mut source = IoBuf::new(reservation.take(0).expect("committed"));
            source.fill_from(&pattern);
            let _ticket = engine
                .submit(SyscallOp::Write { target: file.into(), buf: source, offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1 << 16));
            let sink = IoBuf::new(reservation.take(1).expect("committed"));
            let _ticket = engine
                .submit(SyscallOp::Read { target: file.into(), buf: sink, offset: Some(0) })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1 << 16));
            let Done::Read(sink) = done.done else { panic!("not a read") };
            assert!(sink.as_slice() == pattern.as_slice(), "{backends:?}");
            drop(sink);

            let _ticket = engine.submit(SyscallOp::VmDecommit { range }).expect("decommit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert!(!reservation.is_committed(0) && !reservation.is_committed(1));
        })
        .expect("engine");
    }
}

/// A real Ctrl-Break ends a `SignalWait` on the port, which takes it in
/// place of ending the process. The test runs itself again in a new
/// process group, so the event reaches that child alone.
#[test]
fn a_console_break_ends_a_signal_wait() {
    use std::io::{BufRead as _, Write as _};
    use std::os::windows::process::CommandExt as _;
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
    use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

    use crate::op::{AnySignal, Signal, SignalSet};

    const CHILD: &str = "CHARON_TEST_CONSOLE_BREAK_CHILD";
    const NAME: &str = "engine::windows_tests::a_console_break_ends_a_signal_wait";
    let quit = SignalSet::of(Signal::Quit);
    if std::env::var_os(CHILD).is_some() {
        PCB.block_signals(quit).expect("block Ctrl-Break");
        each(&POLLERS, |engine| {
            let buf = SignalBuf::new(quit).expect("buffer");
            let _ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("submit");
            let mut out = std::io::stdout();
            out.write_all(b"ready\n").and_then(|()| out.flush()).expect("report ready");
            let done = only(engine);
            done.outcome.to_result().expect("a signal");
            let Done::SignalWait { info, .. } = done.done else { panic!("a signal wait") };
            assert_eq!(info.map(|info| info.signal), Some(AnySignal::Standard(Signal::Quit)));
        });
        return;
    }
    let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([NAME, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child");
    let stdout = child.stdout.take().expect("piped");
    let mut lines = std::io::BufReader::new(stdout).lines().map_while(Result::ok);
    assert!(lines.any(|line| line == "ready"), "the child reported its wait");
    // SAFETY: plain call; the child leads its own process group.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    assert_ne!(sent, 0, "{}", std::io::Error::last_os_error());
    // Keep reading, so the child can report and exit.
    let rest: Vec<String> = lines.collect();
    assert!(child.wait().expect("wait for child").success(), "{rest:?}");
}

/// A connected loopback TCP pair: the side to register and its peer.
fn tcp_pair(ip: core::net::IpAddr) -> (std::net::TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
    let peer =
        std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (accepted, _) = listener.accept().expect("accept");
    (accepted, peer)
}

const LOOPBACKS: [core::net::IpAddr; 2] = [
    core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST),
    core::net::IpAddr::V6(core::net::Ipv6Addr::LOCALHOST),
];

#[test]
fn registered_sockets_are_typed() {
    each(&ALL, |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        engine.register_as::<crate::resource::Sequential>(stream).expect("stream is Sequential");
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        engine.register_as::<crate::resource::Listener>(listener).expect("listener is Listener");
    });
}

#[test]
fn socket_send_recv_round_trip() {
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let (stream, mut peer) = tcp_pair(ip);
            let id = engine.register(stream).expect("register").id();
            std::io::Write::write_all(&mut peer, b"obol").expect("peer write");
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::try_heap(16).expect("heap"),
                })
                .expect("submit recv");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Recv(ref buf) if buf.as_slice() == b"obol");
            let _ticket = engine
                .submit(SyscallOp::Send { target: id.into(), buf: filled(b"styx") })
                .expect("submit send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let mut back = [0; 4];
            std::io::Read::read_exact(&mut peer, &mut back).expect("peer read");
            assert_eq!(&back, b"styx");
            // The peer's orderly close reads as zero bytes.
            drop(peer);
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::try_heap(4).expect("heap"),
                })
                .expect("submit recv at end");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            // Unregistering hands the socket back as a socket.
            core::assert_matches!(engine.unregister(id), Ok(OwnedDescriptor::Socket(_)));
        });
    }
}

#[test]
fn iocp_sends_udp_messages_to_explicit_and_connected_peers() {
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let receiver = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receive timeout");
            let peer = receiver.local_addr().expect("address");
            let explicit = std::net::UdpSocket::bind((ip, 0)).expect("sender");
            let local = explicit.local_addr().expect("source address");
            let raw = engine.register(explicit).expect("register").id();

            let connected = std::net::UdpSocket::bind((ip, 0)).expect("connected sender");
            connected.connect(peer).expect("connect");
            let paired_local = connected.local_addr().expect("source address");
            let paired = engine.register(connected).expect("register").id();

            let info = crate::net::SendPacketInfo { source: ip, interface: None };
            for (target, destination, expected_source) in
                [(raw, Some(peer), local), (paired, None, paired_local)]
            {
                let _ticket = engine
                    .submit(SyscallOp::SendMsg {
                        target: target.into(),
                        bufs: IoBufs::try_from_iter([filled(b"st"), filled(b"yx")]).expect("list"),
                        destination,
                        packet_info: Some(info),
                        segmentation: crate::net::SendSegmentation::Socket,
                        transmit_time: None,
                    })
                    .expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                core::assert_matches!(done.done, Done::SendMsg(bufs)
                    if bufs.first().expect("first buffer").as_slice() == b"st"
                        && bufs.last().expect("last buffer").as_slice() == b"yx");
                let mut bytes = [0_u8; 8];
                let (len, source) = receiver.recv_from(&mut bytes).expect("datagram");
                assert_eq!(&bytes[..len], b"styx");
                assert_eq!(source, expected_source);
            }

            let _ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: paired.into(),
                    bufs: IoBufs::new(),
                    destination: None,
                    packet_info: None,
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time: None,
                })
                .expect("submit empty");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::SendMsg(bufs) if bufs.is_empty());
            assert_eq!(receiver.recv(&mut [0; 8]).expect("empty datagram"), 0);
            assert!(engine.reap().is_none());
        });
    }
}

#[test]
fn iocp_copying_zero_copy_sends_require_the_opt_in() {
    for quirks in [Quirks::empty(), Quirks::COPY_ZERO_COPY_SEND] {
        let config = config(IOCP).with_quirks(quirks);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let receiver = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("receiver");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            let sender = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("sender");
            let id = engine.register(sender).expect("register").id();
            let op = SyscallOp::SendMsgZeroCopy {
                target: id.into(), bufs: IoBufs::try_from_iter([filled(b"st"), filled(b"yx")]).expect("list"),
                destination: Some(receiver.local_addr().expect("address")), packet_info: None,
                segmentation: crate::net::SendSegmentation::Socket, transmit_time: None,
            };
            if quirks.is_empty() {
                let rejected = engine.submit(op).expect_err("zero-copy mode is unavailable");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::SendMsgZeroCopy { bufs, .. } if bufs.len() == 2);
                return;
            }
            let ticket = engine.submit(op).expect("copying send");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIocp));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::SendMsgZeroCopy(bufs) if bufs.len() == 2);
            let mut out = [0; 8];
            assert_eq!(receiver.recv(&mut out).expect("datagram"), 4);
            assert_eq!(out.get(..4), Some(b"styx".as_slice()));
            assert!(engine.wait().expect("wait").is_none());
        }).expect("engine");
    }
}

/// `UDP_SEND_MSG_SIZE` splits one send into datagrams of the requested
/// size, beside a packet-info record.
#[test]
fn iocp_offloaded_udp_message_splits_into_datagrams() {
    let size = core::num::NonZeroU16::new(3).expect("nonzero");
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let receiver = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receive timeout");
            let sender = std::net::UdpSocket::bind((ip, 0)).expect("sender");
            let source = sender.local_addr().expect("source address");
            let id = engine.register(sender).expect("register").id();
            let _ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: id.into(),
                    bufs: IoBufs::try_from_iter([filled(b"abcd"), filled(b"efg")]).expect("list"),
                    destination: Some(receiver.local_addr().expect("address")),
                    packet_info: Some(crate::net::SendPacketInfo { source: ip, interface: None }),
                    segmentation: crate::net::SendSegmentation::Offload(size),
                    transmit_time: None,
                })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(7));
            let mut bytes = [0_u8; 8];
            for expected in [b"abc".as_slice(), b"def", b"g"] {
                let (len, from) = receiver.recv_from(&mut bytes).expect("one segment");
                assert_eq!(bytes.get(..len), Some(expected));
                assert_eq!(from, source);
            }
        });
    }
}

#[test]
fn iocp_refuses_wrong_udp_message_targets_intact() {
    each(&POLLERS, |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let wrong_socket = engine.register(stream).expect("register").id();
        let udp = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("sender");
        let source = udp.local_addr().expect("source address");
        let udp_id = engine.register(udp).expect("register").id();
        let wrong_family = SocketAddr::new(LOOPBACKS[1], 9);
        // Winsock has no per-send transmit time.
        for (id, peer, transmit_time, error) in [
            (wrong_socket, source, None, ErrorKind::Unsupported),
            (udp_id, wrong_family, None, ErrorKind::InvalidInput),
            (udp_id, source, Some(Duration::ZERO), ErrorKind::Unsupported),
        ] {
            let refused = engine
                .submit(SyscallOp::SendMsg {
                    target: id.into(),
                    bufs: IoBufs::from(filled(b"intact")),
                    destination: Some(peer),
                    packet_info: None,
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time,
                })
                .expect_err("wrong datagram target");
            assert_eq!(refused.error.kind(), error);
            core::assert_matches!(refused.op, SyscallOp::SendMsg { bufs, destination: Some(address), .. }
                if address == peer && bufs.first().expect("buffer").as_slice() == b"intact");
        }
        assert!(engine.reap().is_none());
    });
}

#[expect(unsafe_code, reason = "enable an integer Winsock option for a live test socket")]
fn set_udp_receive_option(socket: &std::net::UdpSocket, level: i32, option: i32) {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::setsockopt;

    let raw = usize::try_from(socket.as_raw_socket()).expect("Winsock socket value");
    let value = 1_i32;
    let len = i32::try_from(size_of::<i32>()).expect("option length");
    // SAFETY: socket is open and value contains len readable bytes.
    let result = unsafe { setsockopt(raw, level, option, (&raw const value).cast(), len) };
    assert_eq!(result, 0, "setsockopt {option}");
}

#[test]
fn iocp_receives_udp_packet_info_and_truncated_payload() {
    use crate::net::{ReceiveControl, ReceivedControl, ReceivedPacketInfo};
    use windows_sys::Win32::Networking::WinSock::{
        IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO,
    };
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let socket = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
            let (level, option) =
                if ip.is_ipv4() { (IPPROTO_IP, IP_PKTINFO) } else { (IPPROTO_IPV6, IPV6_PKTINFO) };
            set_udp_receive_option(&socket, level, option);
            let target = socket.local_addr().expect("receiver address");
            let id = engine.register(socket).expect("register").id();
            let sender = std::net::UdpSocket::bind((ip, 0)).expect("sender");
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: id.into(),
                    bufs: IoBufs::try_from_iter([
                        IoBuf::try_heap(1).expect("heap"),
                        IoBuf::try_heap(2).expect("heap"),
                    ])
                    .expect("list"),
                    control: ReceiveControl::PacketInfo,
                })
                .expect("submit");
            assert!(engine.reap().is_none());
            assert_eq!(sender.send_to(b"styx", target).expect("send"), 4);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("first").as_slice(), b"s");
            assert_eq!(bufs.last().expect("last").as_slice(), b"ty");
            assert_eq!(message.source, Some(sender.local_addr().expect("source")));
            assert!(message.payload_truncated);
            core::assert_matches!(
                message.control,
                ReceivedControl::Complete(Some(ReceivedPacketInfo { destination, interface }))
                    if destination == ip && interface.is_some()
            );
            assert!(engine.reap().is_none());
        });
    }
}

#[test]
fn iocp_reports_control_truncation_and_ignores_unrequested_control() {
    use crate::net::{ReceiveControl, ReceivedControl, ReceivedSegments};
    use windows_sys::Win32::Networking::WinSock::{
        IP_ORIGINAL_ARRIVAL_IF, IP_PKTINFO, IP_RECVDSTADDR, IP_RECVECN, IP_RECVIF, IP_RECVTOS,
        IP_RECVTTL, IPPROTO_IP,
    };
    each(&POLLERS, |engine| {
        let ip = LOOPBACKS[0];
        let socket = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
        // The buffer fits packet info, a segment size, a hop limit and a
        // traffic class; loopback adds four more records beside them.
        for option in [
            IP_PKTINFO,
            IP_RECVTTL,
            IP_RECVTOS,
            IP_RECVECN,
            IP_RECVIF,
            IP_RECVDSTADDR,
            IP_ORIGINAL_ARRIVAL_IF,
        ] {
            set_udp_receive_option(&socket, IPPROTO_IP, option);
        }
        let target = socket.local_addr().expect("receiver address");
        let id = engine.register(socket).expect("register").id();
        let sender = std::net::UdpSocket::bind((ip, 0)).expect("sender");
        for (mode, payload) in
            [(ReceiveControl::PacketInfo, b"x".as_slice()), (ReceiveControl::Ignore, b"")]
        {
            assert_eq!(sender.send_to(payload, target).expect("send"), payload.len());
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: id.into(),
                    bufs: IoBufs::from(IoBuf::try_heap(4).expect("heap")),
                    control: mode,
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(payload.len()).expect("short payload"))
            );
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("buffer").as_slice(), payload);
            assert!(!message.payload_truncated);
            assert_eq!(message.segments, ReceivedSegments::Unknown);
            match mode {
                ReceiveControl::PacketInfo | ReceiveControl::TransmitTimestamps => {
                    core::assert_matches!(message.control, ReceivedControl::Truncated(_));
                }
                ReceiveControl::Ignore => {
                    assert_eq!(message.control, ReceivedControl::NotRequested);
                }
            }
        }
    });
}

#[expect(unsafe_code, reason = "read an integer Winsock option of a live test socket")]
fn udp_option(socket: &std::net::UdpSocket, level: i32, option: i32) -> i32 {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::getsockopt;

    let raw = usize::try_from(socket.as_raw_socket()).expect("Winsock socket value");
    let mut value = 0_i32;
    let mut len = i32::try_from(size_of::<i32>()).expect("option length");
    // SAFETY: socket is open and value has len writable bytes.
    let result = unsafe { getsockopt(raw, level, option, (&raw mut value).cast(), &raw mut len) };
    assert_eq!(result, 0, "getsockopt {option}");
    value
}

#[expect(unsafe_code, reason = "borrow a live test socket as the handle options take")]
fn apply_udp_setup(
    socket: &std::net::UdpSocket,
    setup: &crate::options::SocketSetup<'_>,
) -> Result<(), Error> {
    use std::os::windows::io::{AsRawSocket as _, BorrowedHandle};

    let raw = usize::try_from(socket.as_raw_socket()).expect("Winsock socket value");
    // SAFETY: the socket stays open through this call; a Winsock socket
    // value is a kernel handle.
    let handle = unsafe { BorrowedHandle::borrow_raw(core::ptr::without_provenance_mut(raw)) };
    crate::options::apply_socket(handle, setup)
}

/// `SocketFlags::RECV_HOP_LIMIT` and `RECV_TRAFFIC_CLASS` report each
/// datagram's hop limit and traffic class whatever `ReceiveControl` says.
/// Winsock refuses to set a TOS byte, so loopback reports 0.
/// `RX_TIMESTAMP` is refused before any option is set.
#[test]
fn iocp_reports_hop_limit_and_traffic_class_when_enabled() {
    use crate::net::{ReceiveControl, ReceivedControl};
    use crate::options::{SocketFlags, SocketSetup};
    use windows_sys::Win32::Networking::WinSock::{
        IP_HOPLIMIT, IPPROTO_IP, IPPROTO_IPV6, IPV6_HOPLIMIT,
    };
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let socket = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
            let mut setup = SocketSetup::default();
            setup.common.flags = SocketFlags::RX_TIMESTAMP;
            setup.common.flags |= SocketFlags::RECV_HOP_LIMIT;
            let refused = apply_udp_setup(&socket, &setup).expect_err("no Winsock timestamps");
            assert_eq!(refused.kind(), ErrorKind::Unsupported);
            let (level, option) = if ip.is_ipv4() {
                (IPPROTO_IP, IP_HOPLIMIT)
            } else {
                (IPPROTO_IPV6, IPV6_HOPLIMIT)
            };
            assert_eq!(udp_option(&socket, level, option), 0, "refused before any option was set");
            setup.common.flags = SocketFlags::RECV_HOP_LIMIT | SocketFlags::RECV_TRAFFIC_CLASS;
            apply_udp_setup(&socket, &setup).expect("receive records");
            let target = socket.local_addr().expect("receiver address");
            let id = engine.register(socket).expect("register").id();
            let sender = std::net::UdpSocket::bind((ip, 0)).expect("sender");
            assert_eq!(sender.send_to(b"obol", target).expect("send"), 4);
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: id.into(),
                    bufs: IoBufs::from(IoBuf::try_heap(8).expect("heap")),
                    control: ReceiveControl::Ignore,
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let Done::RecvMsg { message: Some(message), .. } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(message.control, ReceivedControl::NotRequested);
            assert_eq!(message.hop_limit, Some(128), "{ip}");
            assert_eq!(message.traffic_class, Some(0), "{ip}");
            assert_eq!(message.timestamp, None);
        });
    }
}

/// Winsock has no socket error queue: the receive is refused before
/// receipt with its buffers intact.
#[test]
fn iocp_refuses_transmit_timestamp_receives_intact() {
    use crate::net::ReceiveControl;
    each(&POLLERS, |engine| {
        let socket = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("socket");
        let id = engine.register(socket).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::RecvMsg {
                target: id.into(),
                bufs: IoBufs::from(filled(b"untouched")),
                control: ReceiveControl::TransmitTimestamps,
            })
            .expect_err("no error queue");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::RecvMsg { bufs, .. } if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert!(engine.reap().is_none());
    });
}

#[test]
fn iocp_cancels_only_the_selected_pending_udp_receive() {
    use crate::net::ReceiveControl;
    each(&POLLERS, |engine| {
        let ip = LOOPBACKS[0];
        let socket = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
        let target = socket.local_addr().expect("receiver address");
        let id = engine.register(socket).expect("register").id();
        let receive = || SyscallOp::RecvMsg {
            target: id.into(),
            bufs: IoBufs::from(IoBuf::try_heap(8).expect("heap")),
            control: ReceiveControl::Ignore,
        };
        let canceled = engine.submit(receive()).expect("first receiver");
        let retained = engine.submit(receive()).expect("second receiver");
        assert!(engine.reap().is_none());
        assert_eq!(engine.unregister(id).expect_err("in flight").kind(), ErrorKind::Busy);
        let canceled = engine.cancel(canceled);
        let done = only(engine);
        assert_eq!(done.cookie, canceled.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::RecvMsg { bufs, message: None }
            if bufs.first().expect("buffer").is_empty());
        let sender = std::net::UdpSocket::bind((ip, 0)).expect("sender");
        assert_eq!(sender.send_to(b"still pending", target).expect("send"), 13);
        let done = only(engine);
        assert_eq!(done.cookie, retained.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(8));
        core::assert_matches!(done.done, Done::RecvMsg { bufs, message: Some(message) }
            if bufs.first().expect("buffer").as_slice() == b"still pe" && message.payload_truncated);
        assert!(engine.reap().is_none());
    });
}

/// A pool receive may wait without bound (P8): the pool refuses it intact.
#[test]
fn the_pool_refuses_a_socket_recv() {
    each(&[POOL], |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let id = engine.register(stream).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::Recv { target: id.into(), buf: IoBuf::try_heap(8).expect("heap") })
            .expect_err("may block");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::Recv { buf, .. } = rejected.op else { panic!("returned intact") };
        assert_eq!(buf.capacity(), 8);
    });
}

#[test]
fn cancelled_socket_recv_returns_its_buffer() {
    each(&POLLERS, |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let id = engine.register(stream).expect("register").id();
        let ticket = engine
            .submit(SyscallOp::Recv { target: id.into(), buf: IoBuf::try_heap(32).expect("heap") })
            .expect("submit");
        assert!(engine.reap().is_none(), "the peer sent nothing");
        assert_eq!(engine.unregister(id).expect_err("in flight").kind(), ErrorKind::Busy);

        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::Recv(buf) = done.done else { panic!("not a receive") };
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit(SyscallOp::Recv { target: id.into(), buf: IoBuf::try_heap(8).expect("heap") })
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// The scope ends with a receive pending: teardown cancels it and drains
/// the port before `closesocket`.
#[test]
fn teardown_drains_a_pending_socket_recv() {
    for &backends in &POLLERS {
        let (stream, _peer) = tcp_pair(LOOPBACKS[1]);
        Engine::scope(&PCB, &config(backends), |engine| {
            let id = engine.register(stream).expect("register").id();
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                })
                .expect("submit");
            assert_eq!(engine.in_flight(), 1);
        })
        .expect("teardown drains");
    }
}

fn with_inline() -> [BackendMask; ALL.len()] {
    ALL.map(|primary| primary | BackendMask::INLINE)
}

const fn socket_op<'e>(
    domain: crate::op::SocketDomain,
    setup: Option<&'static crate::options::SocketSetup<'static>>,
) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::Socket { domain, kind: crate::op::SocketType::Stream, setup }
}

/// The socket a `Socket` completion carries.
#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
fn created(completion: Completion<Heap>) -> OwnedDescriptor {
    assert_eq!(completion.outcome, TerminalOutcome::Completed(0), "no socket value as a count");
    let Done::Socket(Some(socket)) = completion.done else {
        panic!("no socket: {:?}", completion.done)
    };
    socket
}

fn bind(
    engine: &mut Engine<'_, Heap>,
    socket: &OwnedDescriptor,
    address: SocketAddr,
) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Bind { target: socket.as_handle().into(), address: address.into() })
        .expect("bind");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Bind);
    done.outcome
}

use core::net::SocketAddr;

/// `Socket`, `Bind` and `Listen` build an IPv4 or IPv6 listener inside
/// the engine, which registers as one and takes a connection.
#[test]
fn a_listener_is_built_inside_the_engine() {
    use crate::op::SocketDomain;
    static SETUP: crate::options::SocketSetup<'static> = {
        let mut setup = crate::options::SocketSetup::new();
        setup.common.reuse = Some(crate::options::ReuseMode::RestartSafe);
        setup
    };
    for (domain, ip, setup) in
        [(SocketDomain::Ipv4, LOOPBACKS[0], None), (SocketDomain::Ipv6, LOOPBACKS[1], Some(&SETUP))]
    {
        each(&with_inline(), |engine| {
            let _ticket = engine.submit(socket_op(domain, setup)).expect("socket");
            let socket = created(only(engine));
            assert_eq!(
                bind(engine, &socket, SocketAddr::new(ip, 0)),
                TerminalOutcome::Completed(0)
            );
            let _ticket = engine
                .submit(SyscallOp::Listen { target: socket.as_handle().into(), backlog: 16 })
                .expect("listen");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Listen);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let OwnedDescriptor::Socket(socket) = socket else { panic!("a socket") };
            let listener = std::net::TcpListener::from(socket);
            let address = listener.local_addr().expect("address");
            assert_ne!(address.port(), 0, "the system picked a port");
            engine.register_as::<crate::resource::Listener>(listener).expect("a listener");
            drop(std::net::TcpStream::connect(address).expect("connect"));
        });
    }
}

/// An address another socket holds fails the bind and leaves the socket
/// unbound.
#[test]
fn a_taken_address_fails_the_bind() {
    each(&with_inline(), |engine| {
        let holder = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("holder");
        let taken = holder.local_addr().expect("address");
        let _ticket =
            engine.submit(socket_op(crate::op::SocketDomain::Ipv4, None)).expect("socket");
        let socket = created(only(engine));
        let outcome = bind(engine, &socket, taken);
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::AddressInUse,
            "{outcome:?}"
        );
        assert_eq!(
            bind(engine, &socket, SocketAddr::new(LOOPBACKS[0], 0)),
            TerminalOutcome::Completed(0)
        );
    });
}

/// What no Windows backend creates or runs comes back intact before any
/// socket exists: a datagram socket, a setup that fails, and `Listen` on a
/// registered socket, whose kind would change.
#[test]
fn socket_setup_refusals_come_back_intact() {
    static SHARED: crate::options::SocketSetup<'static> = {
        let mut setup = crate::options::SocketSetup::new();
        setup.common.reuse = Some(crate::options::ReuseMode::SharedPort);
        setup
    };
    each(&with_inline(), |engine| {
        let rejected = engine
            .submit(SyscallOp::Socket {
                domain: crate::op::SocketDomain::Ipv4,
                kind: crate::op::SocketType::Datagram,
                setup: None,
            })
            .expect_err("no datagram route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::Socket { kind: crate::op::SocketType::Datagram, .. }
        );

        let rejected = engine
            .submit(socket_op(crate::op::SocketDomain::Ipv4, Some(&SHARED)))
            .expect_err("no shared port on Windows");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Socket { setup: Some(_), .. });

        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let id = engine.register(stream).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::Listen { target: id.into(), backlog: 1 })
            .expect_err("a registered socket keeps its kind");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Listen { backlog: 1, .. });
        assert!(engine.reap().is_none(), "nothing in flight");
    });
}

#[test]
fn udp_registers_as_a_datagram_socket() {
    for ip in LOOPBACKS {
        each(&ALL, |engine| {
            let udp = std::net::UdpSocket::bind((ip, 0)).expect("bind");
            engine.register_as::<crate::resource::Datagram>(udp).expect("UDP is Datagram");
        });
    }
}

/// A socket named by its handle without registering is never duplicated
/// as a handle, whose close would bypass its provider.
#[test]
fn an_unregistered_socket_is_not_duplicated() {
    let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
    PCB.winsock().start().expect("winsock");
    let socket = OwnedDescriptor::from(stream);
    let target = Target { descriptor: socket.as_handle(), registered: None };
    let error = target.duplicate().expect_err("a socket");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

/// The receive a re-registered socket runs, for the retry tests.
fn recv_round_trip<'e>(
    engine: &mut Engine<'e, Heap>,
    id: ResourceId<'e>,
    peer: &mut std::net::TcpStream,
) {
    std::io::Write::write_all(peer, b"lethe").expect("peer write");
    let _ticket = engine
        .submit(SyscallOp::Recv { target: id.into(), buf: IoBuf::try_heap(16).expect("heap") })
        .expect("submit recv");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Recv(ref buf) if buf.as_slice() == b"lethe");
}

/// An unregistered socket registers again with the same engine, whose
/// port it stays associated with.
#[test]
fn a_socket_registers_again_after_unregister() {
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let (stream, mut peer) = tcp_pair(ip);
            let id = engine.register(stream).expect("register").id();
            let socket = engine.unregister(id).expect("unregister");
            let id = engine.register(socket).expect("register again").id();
            recv_round_trip(engine, id, &mut peer);
        });
    }
}

/// A socket the caller associated with a port of its own is refused,
/// handed back intact, and registers once that port lets go of it.
#[test]
fn a_socket_on_a_foreign_port_is_refused() {
    use std::os::windows::io::{AsRawHandle as _, AsSocket as _, FromRawHandle as _};
    use windows_sys::Win32::System::IO::CreateIoCompletionPort;
    each(&POLLERS, |engine| {
        let (stream, mut peer) = tcp_pair(LOOPBACKS[0]);
        // SAFETY: creates a new port; the arguments are plain values.
        let port =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, core::ptr::null_mut(), 0, 1) };
        assert!(!port.is_null(), "{}", std::io::Error::last_os_error());
        // SAFETY: CreateIoCompletionPort returned a new handle that nothing else owns.
        let port = unsafe { OwnedHandle::from_raw_handle(port) };
        // SAFETY: both handles are valid; associating transfers nothing.
        let associated = unsafe {
            CreateIoCompletionPort(
                crate::sys::os::socket_as_handle(stream.as_socket()).as_raw_handle(),
                port.as_raw_handle(),
                0,
                0,
            )
        };
        assert!(!associated.is_null(), "{}", std::io::Error::last_os_error());
        let (error, socket) = engine.register(stream).expect_err("bound to another port");
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        crate::sys::os::dissociate(socket.as_handle()).expect("dissociate");
        let id = engine.register(socket).expect("register").id();
        recv_round_trip(engine, id, &mut peer);
    });
}

/// Adopts `parcel` into an engine of `backends` on another thread, which
/// receives on it where it can.
fn adopt_elsewhere(
    backends: BackendMask,
    parcel: parcel::Descriptor<'static, crate::resource::Sequential>,
    mut peer: std::net::TcpStream,
) {
    let run = move || {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let id = engine.adopt(parcel).expect("adopt");
            if backends == POLLERS[0] {
                recv_round_trip(engine, id.into(), &mut peer);
            }
        })
        .expect("engine");
    };
    thread::scope(|scope| {
        thread::Builder::new().spawn_scoped(scope, run).expect("spawn").join().expect("thread");
    });
}

/// A registered socket leaves one engine as a parcel and serves the
/// engine on another thread that adopts it.
#[test]
fn a_detached_socket_moves_between_engines() {
    for (from, to) in ALL.into_iter().flat_map(|from| ALL.map(|to| (from, to))) {
        let (stream, peer) = tcp_pair(LOOPBACKS[0]);
        let parcel = Engine::<Heap>::scope(&PCB, &config(from), |engine| {
            let id = engine.register_as::<crate::resource::Sequential>(stream).expect("register");
            engine.detach(&PCB, id).expect("detach")
        })
        .expect("engine");
        adopt_elsewhere(to, parcel, peer);
    }
}

/// `Shutdown` of the sending side reads as the end at the peer, on IPv4
/// and IPv6; an unconnected socket fails, and a borrowed one comes back
/// intact.
#[test]
fn shutdown_ends_the_stream_at_the_peer() {
    for ip in LOOPBACKS {
        each(&POLLERS, |engine| {
            let (stream, mut peer) = tcp_pair(ip);
            let id = engine.register(stream).expect("register").id();
            let how = std::net::Shutdown::Write;
            let _ticket =
                engine.submit(SyscallOp::Shutdown { target: id.into(), how }).expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Shutdown);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let mut rest = Vec::new();
            std::io::Read::read_to_end(&mut peer, &mut rest).expect("peer read");
            assert_eq!(rest.len(), 0, "the peer read only the end");
        });
    }
    each(&with_inline(), |engine| {
        let _ticket =
            engine.submit(socket_op(crate::op::SocketDomain::Ipv4, None)).expect("socket");
        let socket = created(only(engine));
        let rejected = engine
            .submit(SyscallOp::Shutdown {
                target: socket.as_handle().into(),
                how: std::net::Shutdown::Both,
            })
            .expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let id = engine.register(socket).expect("register").id();
        if engine.supports(SyscallOpKind::Shutdown) {
            let _ticket = engine
                .submit(SyscallOp::Shutdown { target: id.into(), how: std::net::Shutdown::Both })
                .expect("submit");
            let outcome = only(engine).outcome;
            core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::NotConnected,
                "{outcome:?}"
            );
        }
    });
}

/// The completion port with `Inline`, which creates sockets.
const IOCP_INLINE: [BackendMask; 1] = [BackendMask::WIN_IOCP.union(BackendMask::INLINE)];

/// A new, unbound socket of `ip`'s family, registered.
fn unbound<'e>(engine: &mut Engine<'e, Heap>, ip: core::net::IpAddr) -> ResourceId<'e> {
    let domain =
        if ip.is_ipv4() { crate::op::SocketDomain::Ipv4 } else { crate::op::SocketDomain::Ipv6 };
    let _ticket = engine.submit(socket_op(domain, None)).expect("socket");
    let socket = created(only(engine));
    engine.register(socket).expect("register").id()
}

/// The two completions of an accept and a connect, in submission order.
fn both(engine: &mut Engine<'_, Heap>) -> [Completion<Heap>; 2] {
    let first = only(engine);
    let second = only(engine);
    if matches!(first.done, Done::Connect) { [second, first] } else { [first, second] }
}

/// `Connect` from a socket never bound, and `Accept` on a registered
/// listener, meet over IPv4 and IPv6; both sockets then carry data and
/// shut down, which needs the context each update gives them.
#[test]
fn accept_meets_connect() {
    for ip in LOOPBACKS {
        each(&IOCP_INLINE, |engine| {
            let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let listener =
                engine.register_as::<crate::resource::Listener>(listener).expect("listener");
            let client = unbound(engine, ip);
            let _accept = engine
                .submit(SyscallOp::Accept { target: listener.into(), setup: None })
                .expect("accept");
            let _connect = engine
                .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
                .expect("connect");
            let [accepted, connected] = both(engine);
            assert_eq!(connected.outcome, TerminalOutcome::Completed(0), "{connected:?}");
            assert_eq!(accepted.outcome, TerminalOutcome::Completed(0), "{accepted:?}");
            let Done::Accept(Some(server)) = accepted.done else { panic!("no socket") };
            let OwnedDescriptor::Socket(ref raw) = server else { panic!("a socket") };
            let peer = std::net::TcpStream::from(raw.try_clone().expect("clone"));
            assert_eq!(peer.peer_addr().expect("peer").ip(), ip, "the accept context is set");
            drop(peer);
            let server = engine.register(server).expect("register accepted").id();
            let _ticket = engine
                .submit(SyscallOp::Send { target: client.into(), buf: filled(b"obol") })
                .expect("send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: server.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                })
                .expect("recv");
            core::assert_matches!(only(engine).done, Done::Recv(ref buf) if buf.as_slice() == b"obol");
            for id in [client, server] {
                let _ticket = engine
                    .submit(SyscallOp::Shutdown {
                        target: id.into(),
                        how: std::net::Shutdown::Write,
                    })
                    .expect("shutdown");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
        });
    }
}

/// Whether `socket` would pass to a child process (`HANDLE_FLAG_INHERIT`).
fn inheritable(socket: &std::os::windows::io::OwnedSocket) -> bool {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
    let mut flags = 0;
    let handle =
        core::ptr::without_provenance_mut(usize::try_from(socket.as_raw_socket()).expect("fits"));
    // SAFETY: the socket is live for the call; `flags` is writable.
    let ok = unsafe { GetHandleInformation(handle, &raw mut flags) };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    flags & HANDLE_FLAG_INHERIT != 0
}

/// Without `Quirks::POOL_MAY_WAIT` the pool refuses a socket call that
/// waits for its peer, and the operation comes back intact. With it, the
/// engine's own workers run `recv`, `send`, `connect` and `accept`, each
/// completing once the peer acts; the accepted socket is not inheritable.
#[test]
fn waiting_pool_runs_socket_calls_when_enabled() {
    use std::io::{Read as _, Write as _};
    let pool = [POOL.union(BackendMask::INLINE)];
    each(&pool, |engine| {
        let (stream, _peer) = tcp_pair(LOOPBACKS[0]);
        let id = engine.register(stream).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::Recv { target: id.into(), buf: IoBuf::try_heap(8).expect("heap") })
            .expect_err("waits for the peer");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Recv { ref buf, .. } if buf.capacity() == 8);
    });
    let config = config(pool[0]).with_quirks(Quirks::POOL_MAY_WAIT);
    for ip in LOOPBACKS {
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let (stream, mut peer) = tcp_pair(ip);
            let id = engine.register(stream).expect("register").id();
            let ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                })
                .expect("receive");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert!(engine.reap().is_none(), "the peer has not written");
            peer.write_all(b"peer").expect("peer write");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Recv(ref buf) if buf.as_slice() == b"peer");
            let _ticket = engine
                .submit(SyscallOp::Send { target: id.into(), buf: filled(b"styx") })
                .expect("send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let mut got = [0; 4];
            peer.read_exact(&mut got).expect("peer read");
            assert_eq!(&got, b"styx");

            let listener = std::net::TcpListener::bind((ip, 0)).expect("bind");
            let address = listener.local_addr().expect("address");
            let listener =
                engine.register_as::<crate::resource::Listener>(listener).expect("listener");
            let accept = engine
                .submit(SyscallOp::Accept { target: listener.into(), setup: None })
                .expect("accept");
            assert_eq!(engine.backend_of(accept.cookie()), Some(Backend::BlockingPool));
            let client = unbound(engine, ip);
            let connect = engine
                .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
                .expect("connect");
            assert_eq!(engine.backend_of(connect.cookie()), Some(Backend::BlockingPool));
            let [accepted, connected] = both(engine);
            assert_eq!(connected.outcome, TerminalOutcome::Completed(0));
            assert_eq!(accepted.outcome, TerminalOutcome::Completed(0));
            let Done::Accept(Some(OwnedDescriptor::Socket(conn))) = accepted.done else {
                panic!("no socket")
            };
            assert!(!inheritable(&conn), "an accepted socket must not pass to children");
            let conn = engine.register(OwnedDescriptor::Socket(conn)).expect("register").id();
            let _ticket = engine
                .submit(SyscallOp::Send { target: client.into(), buf: filled(b"x") })
                .expect("send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            let _ticket = engine
                .submit(SyscallOp::Recv {
                    target: conn.into(),
                    buf: IoBuf::try_heap(1).expect("heap"),
                })
                .expect("receive");
            core::assert_matches!(only(engine).done, Done::Recv(buf) if buf.as_slice() == b"x");
        })
        .expect("engine");
    }
}

/// Behind `Quirks::POOL_MAY_WAIT` the pool's workers wait for datagram
/// messages: a receive completes when a datagram arrives, truncated to
/// its buffers with the sender's address; a send reaches its peer; and,
/// with `Quirks::COPY_ZERO_COPY_SEND` as well, zero-copy sends copy on
/// the pool. Without the waiting flag each is refused.
#[test]
fn waiting_pool_runs_datagram_messages_when_enabled() {
    let pool = POOL.union(BackendMask::INLINE);
    let waiting = config(pool).with_quirks(Quirks::POOL_MAY_WAIT | Quirks::COPY_ZERO_COPY_SEND);
    for ip in LOOPBACKS {
        Engine::<Heap>::scope(&PCB, &waiting, |engine| {
            let socket = std::net::UdpSocket::bind((ip, 0)).expect("receiver");
            let target = socket.local_addr().expect("receiver address");
            let id = engine.register(socket).expect("register").id();
            let peer = std::net::UdpSocket::bind((ip, 0)).expect("peer");
            peer.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            let ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: id.into(),
                    bufs: IoBufs::try_from_iter([
                        IoBuf::try_heap(1).expect("heap"),
                        IoBuf::try_heap(2).expect("heap"),
                    ])
                    .expect("list"),
                    control: crate::net::ReceiveControl::Ignore,
                })
                .expect("receive");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert!(engine.reap().is_none(), "nothing sent yet");
            assert_eq!(peer.send_to(b"styx", target).expect("send"), 4);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("first").as_slice(), b"s");
            assert_eq!(bufs.last().expect("last").as_slice(), b"ty");
            assert_eq!(message.source, Some(peer.local_addr().expect("source")));
            assert!(message.payload_truncated);
            // A datagram already queued, and too long, is truncated alike.
            assert_eq!(peer.send_to(b"lethe", target).expect("send"), 5);
            thread::sleep(Duration::from_millis(50));
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: id.into(),
                    bufs: IoBufs::from(IoBuf::try_heap(2).expect("heap")),
                    control: crate::net::ReceiveControl::Ignore,
                })
                .expect("receive");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(2));
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("first").as_slice(), b"le");
            assert!(message.payload_truncated);

            let destination = Some(peer.local_addr().expect("peer address"));
            let ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: id.into(),
                    bufs: IoBufs::try_from_iter([filled(b"st"), filled(b"yx")]).expect("list"),
                    destination,
                    packet_info: None,
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time: None,
                })
                .expect("send");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let mut got = [0; 8];
            assert_eq!(peer.recv(&mut got).expect("datagram"), 4);
            assert_eq!(got.get(..4), Some(b"styx".as_slice()));

            let ticket = engine
                .submit(SyscallOp::SendMsgZeroCopy {
                    target: id.into(),
                    bufs: IoBufs::try_from_iter([filled(b"ob"), filled(b"ol")]).expect("list"),
                    destination,
                    packet_info: None,
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time: None,
                })
                .expect("copying send");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::SendMsgZeroCopy(bufs) if bufs.len() == 2);
            assert_eq!(peer.recv(&mut got).expect("datagram"), 4);
            assert_eq!(got.get(..4), Some(b"obol".as_slice()));
        })
        .expect("engine");
    }
}

/// Without `Quirks::COPY_ZERO_COPY_SEND` the waiting pool refuses a
/// zero-copy send, and without `Quirks::POOL_MAY_WAIT` a receive; each
/// comes back intact.
#[test]
fn waiting_pool_refuses_messages_without_their_flags() {
    let pool = POOL.union(BackendMask::INLINE);
    let copying = config(pool).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &copying, |engine| {
        let socket = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("sender");
        let id = engine.register(socket).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::SendMsgZeroCopy {
                target: id.into(),
                bufs: IoBufs::from(filled(b"ob")),
                destination: Some((LOOPBACKS[0], 9).into()),
                packet_info: None,
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
            })
            .expect_err("copying needs its own flag");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::SendMsgZeroCopy { ref bufs, .. } if bufs.len() == 1);
    })
    .expect("engine");
    Engine::<Heap>::scope(&PCB, &config(pool), |engine| {
        let socket = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("receiver");
        let id = engine.register(socket).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::RecvMsg {
                target: id.into(),
                bufs: IoBufs::from(IoBuf::try_heap(4).expect("heap")),
                control: crate::net::ReceiveControl::Ignore,
            })
            .expect_err("waits for the peer");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

/// A `Transfer` to or from a socket lowers to `Send` or `Recv`, which the
/// waiting pool then runs; the peer's bytes bound a receive.
#[test]
fn waiting_pool_transfers_through_a_socket() {
    use std::io::{Read as _, Write as _};
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (stream, mut peer) = tcp_pair(LOOPBACKS[0]);
        let socket = engine.register_as::<crate::resource::Sequential>(stream).expect("register");
        let to = Endpoint::Sequential(socket);
        let done = transfer(engine, Endpoint::Buffer(filled(b"charon")), to, 6);
        assert_eq!(done.outcome, TerminalOutcome::Completed(6));
        let mut got = [0; 6];
        peer.read_exact(&mut got).expect("peer read");
        assert_eq!(&got, b"charon");
        peer.write_all(b"obol").expect("peer write");
        let into = Endpoint::Buffer(IoBuf::try_heap(16).expect("heap"));
        let done = transfer(engine, Endpoint::Sequential(socket), into, 16);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        assert_eq!(transferred_bytes(done.done), b"obol");
    })
    .expect("engine");
}

/// With both flags, a zero-copy stream send copies on the pool's worker.
#[test]
fn waiting_pool_copies_zero_copy_stream_sends() {
    use std::io::Read as _;
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT | Quirks::COPY_ZERO_COPY_SEND);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (stream, mut peer) = tcp_pair(LOOPBACKS[0]);
        let id = engine.register(stream).expect("register").id();
        let ticket = engine
            .submit(SyscallOp::SendZeroCopy { target: id.into(), buf: filled(b"lethe") })
            .expect("copying send");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
        let mut got = [0; 5];
        peer.read_exact(&mut got).expect("peer read");
        assert_eq!(&got, b"lethe");
    })
    .expect("engine");
}

/// A connect to a port nothing listens on fails as refused.
#[test]
fn a_refused_connect_fails() {
    each(&IOCP_INLINE, |engine| {
        let address = std::net::TcpListener::bind((LOOPBACKS[0], 0))
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let client = unbound(engine, LOOPBACKS[0]);
        let _ticket = engine
            .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
            .expect("connect");
        let outcome = only(engine).outcome;
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::ConnectionRefused,
            "{outcome:?}"
        );
    });
}

/// A pending accept is cancelled, closing the socket made for it; the
/// listener then accepts again, and a scope ending with one pending
/// drains it.
#[test]
fn a_pending_accept_cancels_and_drains() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[1], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let listener = engine.register_as::<crate::resource::Listener>(listener).expect("listener");
        let ticket = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        assert!(engine.reap().is_none(), "nobody connected");
        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_), "{:?}", done.outcome);
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        let _client = std::net::TcpStream::connect(address).expect("connect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _pending = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        assert_eq!(engine.in_flight(), 1);
    });
}

/// Accept and connect need a registered IP stream socket: a borrowed one
/// comes back intact.
#[test]
fn accept_and_connect_refuse_a_borrowed_socket() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let listener = OwnedDescriptor::from(listener);
        let rejected = engine
            .submit(SyscallOp::Accept { target: listener.as_handle().into(), setup: None })
            .expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Accept { .. });
        let rejected = engine
            .submit(SyscallOp::Connect {
                target: listener.as_handle().into(),
                address: address.into(),
            })
            .expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Connect { .. });
    });
}

/// An accept's setup reaches the accepted socket before completion.
#[test]
fn accept_setup_applies_before_completion() {
    use crate::options::{AcceptFlags, AcceptSetup};
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let listener = engine.register_as::<crate::resource::Listener>(listener).expect("listener");
        let mut setup = AcceptSetup::new();
        setup.common.flags = AcceptFlags::NODELAY;
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: Some(&setup) })
            .expect("accept");
        let _client = std::net::TcpStream::connect(address).expect("connect");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{done:?}");
        let Done::Accept(Some(OwnedDescriptor::Socket(socket))) = done.done else {
            panic!("no socket")
        };
        assert!(std::net::TcpStream::from(socket).nodelay().expect("nodelay"));
    });
}

/// An accept submitted after the client connected takes the connection
/// already waiting in the backlog.
#[test]
fn an_accept_takes_a_waiting_connection() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let listener = engine.register_as::<crate::resource::Listener>(listener).expect("listener");
        let client = std::net::TcpStream::connect(address).expect("connect");
        let _ticket = engine
            .submit(SyscallOp::Accept { target: listener.into(), setup: None })
            .expect("accept");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{done:?}");
        let Done::Accept(Some(OwnedDescriptor::Socket(socket))) = done.done else {
            panic!("no socket")
        };
        let server = std::net::TcpStream::from(socket);
        assert_eq!(server.peer_addr().expect("peer"), client.local_addr().expect("local"));
    });
}

/// A connect still waiting on a refused loopback port, which Windows
/// retries for about two seconds, is cancelled; a scope ending with one
/// pending drains it.
#[test]
fn a_pending_connect_cancels_and_drains() {
    each(&IOCP_INLINE, |engine| {
        let address = std::net::TcpListener::bind((LOOPBACKS[0], 0))
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let client = unbound(engine, LOOPBACKS[0]);
        let ticket = engine
            .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
            .expect("connect");
        assert!(engine.reap().is_none(), "the refusal takes seconds");
        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(done.outcome, TerminalOutcome::Canceled(_), "{:?}", done.outcome);
        let client = unbound(engine, LOOPBACKS[0]);
        let _pending = engine
            .submit(SyscallOp::Connect { target: client.into(), address: address.into() })
            .expect("connect");
        assert_eq!(engine.in_flight(), 1);
    });
}

/// The accept stream re-arms single-shot accepts on the completion port,
/// applies its setup to each socket and ends on cancel; the pool has no
/// accept.
#[test]
fn an_accept_stream_runs_on_the_completion_port() {
    use crate::options::AcceptFlags;
    let mut setup = AcceptSetup::new();
    setup.common.flags = AcceptFlags::NODELAY;
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[1], 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let borrowed =
            OwnedDescriptor::from(std::net::TcpListener::bind((LOOPBACKS[1], 0)).expect("bind"));
        let error =
            engine.submit_accept_stream(borrowed.as_handle().into(), None).expect_err("borrowed");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let id = engine.register_as::<crate::resource::Listener>(listener).expect("listener").id();
        let ticket = engine.submit_accept_stream(id.into(), Some(setup)).expect("accept stream");
        assert_eq!(ticket.kind(), StreamKind::Accept);
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(std::net::TcpStream::connect(address).expect("connect"));
            let event = engine.wait_stream_event().expect("wait").expect("event");
            assert_eq!(event.id, ticket.id());
            assert!(event.more && !event.is_terminal());
            let StreamItem::Accept(OwnedDescriptor::Socket(socket)) = event.item else {
                panic!("an accepted socket")
            };
            assert!(std::net::TcpStream::from(socket).nodelay().expect("nodelay"));
        }
        let _canceling = engine.cancel_stream(ticket);
        {
            let end = engine.wait_stream_event().expect("wait").expect("terminal");
            assert!(end.is_terminal() && !end.more);
            core::assert_matches!(end.terminal, Some(TerminalOutcome::Canceled(_)));
        }
        drop(engine.unregister(id).expect("unregister after the stream ended"));
    });
    each(&[POOL], |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let id = engine.register_as::<crate::resource::Listener>(listener).expect("listener").id();
        let error = engine.submit_accept_stream(id.into(), None).expect_err("no pool accept");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    });
}

/// Pending accepts fill the engine; the next comes back `Busy` and intact,
/// and the scope drains every socket made for them.
#[test]
fn a_full_engine_refuses_an_accept() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind((LOOPBACKS[0], 0)).expect("bind");
        let listener = engine.register_as::<crate::resource::Listener>(listener).expect("listener");
        let accept = || SyscallOp::Accept { target: listener.into(), setup: None };
        let tickets: Vec<_> = (0..8).map(|_| engine.submit(accept()).expect("room")).collect();
        let rejected = engine.submit(accept()).expect_err("full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        core::assert_matches!(rejected.op, SyscallOp::Accept { .. });
        assert_eq!(engine.in_flight(), tickets.len());
    });
}

#[test]
fn typed_offsets_on_the_completion_port() {
    use crate::op::{FileOffset, IoPosition};
    use crate::resource::Seekable;

    each(&POLLERS, |engine| {
        let file =
            engine.register_as::<Seekable>(scratch_file("typed-offset", 0)).expect("register file");
        let rejected = engine
            .queue(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"wrong"),
                offset: Some(u64::MAX),
            })
            .expect_err("out-of-range offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::Write { buf, .. } if buf.as_slice() == b"wrong");
        assert!(engine.reap().is_none());
        let position = IoPosition::At { file, offset: FileOffset::new(0).expect("offset") };
        let _ticket = engine.queue(SyscallOp::write(position, filled(b"ok"))).expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
        let _ticket = engine
            .submit(SyscallOp::read(position, IoBuf::try_heap(2).expect("heap")))
            .expect("read back");
        core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == b"ok");
    });
}

/// A registered file moves to another engine, with a fresh completion-port
/// association and an operation that names that registration.
#[test]
fn descriptor_bundle_moves_to_another_completion_port() {
    use crate::op::{FileOffset, IoPosition};
    use crate::resource::Seekable;

    for backends in POLLERS {
        let bundle = Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let file = engine
                .register_as::<Seekable>(scratch_file("descriptor-bundle", 0))
                .expect("register file");
            let position = IoPosition::At { file, offset: FileOffset::new(0).expect("offset") };
            let _ticket = engine.submit(SyscallOp::write(position, filled(b"ok"))).expect("write");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
            let op = SyscallOp::read(position, IoBuf::try_heap(2).expect("heap"));
            engine.detach_bundle(&PCB, file, op).expect("detach")
        })
        .expect("source engine");
        let adopt = move || {
            Engine::<Heap>::scope(&PCB, &config(backends).with_registered_files(1), |engine| {
                let filler = engine
                    .register(scratch_file("descriptor-bundle-filler", 0))
                    .expect("register filler");
                let (error, bundle) = engine.adopt_bundle(bundle).expect_err("full table");
                assert_eq!(error.kind(), ErrorKind::Busy);
                drop(engine.unregister(filler).expect("unregister filler"));

                let adopted = engine.adopt_bundle(bundle).expect("adopt");
                let id = adopted.descriptor.id();
                assert_ne!(id, filler.id());
                assert_eq!(adopted.op.registrations(), [Some(id), None]);
                let _ticket = engine.submit(adopted.op).expect("read");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(2));
                core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice() == b"ok");
            })
            .expect("destination engine");
        };
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, adopt)
                .expect("spawn")
                .join()
                .expect("destination thread");
        });
    }
}

/// Two overlapped handles both associate with an IOCP destination and both
/// dissociate on detach, so a pool engine can adopt them afterwards.
#[test]
fn descriptor_pair_moves_two_overlapped_handles_between_ports() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        let from = engine
            .register_as::<Seekable>(scratch_file("descriptor-pair-from", 0))
            .expect("source registration");
        let to = engine
            .register_as::<Seekable>(scratch_file("descriptor-pair-to", 0))
            .expect("target registration");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach two associations")
    })
    .expect("source engine");
    let pair = Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        assert_eq!(engine.active_backends(), IOCP);
        let adopted = engine.adopt_pair(pair).expect("two associations");
        for id in [adopted.first.id(), adopted.second.id()] {
            let file = engine.files.get(id.index, id.generation).expect("registration");
            assert_eq!(file.attachment, Attachment::Associated);
        }
        let write = engine.submit(write_at(adopted.second.into(), b"ok", 0)).expect("write");
        let cookie = write.cookie();
        let backend =
            engine.slots.get(cookie.slot().value(), cookie.generation()).and_then(|f| f.backend);
        assert_eq!(backend, Some(Backend::WinIocp));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
        engine
            .detach_pair(&PCB, adopted.first, adopted.second, adopted.op)
            .expect("two dissociations")
    })
    .expect("destination engine");
    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        let adopted = engine.adopt_pair(pair).expect("both handles dissociated");
        drop(engine.unregister(adopted.first).expect("source remains owned"));
        drop(engine.unregister(adopted.second).expect("target remains owned"));
    })
    .expect("third engine");
}

/// One overlapped handle can move alongside a synchronous handle. Each
/// operand order associates only the overlapped handle.
#[test]
fn descriptor_pair_moves_one_overlapped_handle_between_ports() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    for overlapped_first in [false, true] {
        let pair = Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
            let a = scratch_file_with_flags(
                "descriptor-pair-a",
                if overlapped_first { FILE_FLAG_OVERLAPPED } else { 0 },
            );
            let b = scratch_file_with_flags(
                "descriptor-pair-b",
                if overlapped_first { 0 } else { FILE_FLAG_OVERLAPPED },
            );
            let from = engine.register_as::<Seekable>(a).expect("source");
            let to = engine.register_as::<Seekable>(b).expect("target");
            let op = SyscallOp::Transfer {
                from: Endpoint::Seekable { file: from, offset: 0 },
                to: Endpoint::Seekable { file: to, offset: 0 },
                len: 1,
            };
            engine.detach_pair(&PCB, from, to, op).expect("detach pair")
        })
        .expect("source engine");
        Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
            assert_eq!(engine.active_backends(), IOCP);
            let adopted = engine.adopt_pair(pair).expect("adopt pair");
            let (overlapped, synchronous) = if overlapped_first {
                (adopted.first, adopted.second)
            } else {
                (adopted.second, adopted.first)
            };
            let attachment = |id: ResourceId<'_>| {
                engine.files.get(id.index, id.generation).expect("registration").attachment
            };
            assert_eq!(attachment(overlapped.id()), Attachment::Associated);
            assert_eq!(attachment(synchronous.id()), Attachment::Plain);
            let write = engine.submit(write_at(overlapped.into(), b"ok", 0)).expect("write");
            let cookie = write.cookie();
            let backend = engine
                .slots
                .get(cookie.slot().value(), cookie.generation())
                .and_then(|flight| flight.backend);
            assert_eq!(backend, Some(Backend::WinIocp));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
            drop(
                engine
                    .detach_pair(&PCB, adopted.first, adopted.second, adopted.op)
                    .expect("detach pair from destination"),
            );
        })
        .expect("destination engine");
    }
}

/// A refused native association leaves both operands available for retry
/// after the overlapped handle is detached from its foreign port.
#[test]
fn descriptor_pair_returns_both_handles_after_association_failure() {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use windows_sys::Win32::System::IO::CreateIoCompletionPort;

    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let a = scratch_file("descriptor-pair-foreign", 0);
    let observer = a.try_clone().expect("duplicate handle");
    // SAFETY: the file handle is live; a null port creates a new port.
    let port = unsafe { CreateIoCompletionPort(a.as_raw_handle(), core::ptr::null_mut(), 0, 1) };
    assert!(!port.is_null(), "{}", std::io::Error::last_os_error());
    // SAFETY: the kernel returned a new owned port handle.
    let _foreign = unsafe { OwnedHandle::from_raw_handle(port) };
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Seekable>(a).expect("overlapped source");
        let to = engine
            .register_as::<Seekable>(scratch_file_with_flags("descriptor-pair-plain", 0))
            .expect("synchronous target");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair from pool")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        assert_eq!(engine.active_backends(), IOCP);
        let rejected = engine.adopt_pair(pair).expect_err("associated with a foreign port");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert!(engine.files.is_empty());
        crate::sys::os::dissociate(observer.as_handle()).expect("release foreign association");
        let adopted = engine.adopt_pair(rejected.pair).expect("retry pair");
        drop(
            engine
                .detach_pair(&PCB, adopted.first, adopted.second, adopted.op)
                .expect("intact pair"),
        );
    })
    .expect("IOCP engine");
}

/// If the second of two associations fails, the first is dissociated: the
/// retry can associate both once the foreign port lets go.
#[test]
fn descriptor_pair_undoes_first_association_when_second_fails() {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use windows_sys::Win32::System::IO::CreateIoCompletionPort;

    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let b = scratch_file("descriptor-pair-second-foreign", 0);
    let observer = b.try_clone().expect("duplicate handle");
    // SAFETY: the file handle is live; a null port creates a new port.
    let port = unsafe { CreateIoCompletionPort(b.as_raw_handle(), core::ptr::null_mut(), 0, 1) };
    assert!(!port.is_null(), "{}", std::io::Error::last_os_error());
    // SAFETY: the kernel returned a new owned port handle.
    let _foreign = unsafe { OwnedHandle::from_raw_handle(port) };
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine
            .register_as::<Seekable>(scratch_file("descriptor-pair-first", 0))
            .expect("overlapped source");
        let to = engine.register_as::<Seekable>(b).expect("overlapped target");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair from pool")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        assert_eq!(engine.active_backends(), IOCP);
        let rejected = engine.adopt_pair(pair).expect_err("second has a foreign port");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert!(engine.files.is_empty());
        crate::sys::os::dissociate(observer.as_handle()).expect("release foreign association");
        let adopted = engine.adopt_pair(rejected.pair).expect("first was dissociated");
        drop(
            engine
                .detach_pair(&PCB, adopted.first, adopted.second, adopted.op)
                .expect("intact pair"),
        );
    })
    .expect("IOCP engine");
}

/// Windows opens only below a directory handle, so the graph's unanchored open
/// is refused without effect and the read keeps its untouched buffer.
#[test]
fn graph_descriptor_returns_read_buffer_when_windows_open_is_unsupported() {
    use crate::op::FileOffset;

    struct ScratchPath(PathBuf);
    impl Drop for ScratchPath {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).ok();
        }
    }

    let scratch = ScratchPath(ntfs().join(format!("charon-graph-open-{}", std::process::id())));
    std::fs::write(&scratch.0, b"graph").expect("seed source");
    each(&ALL, |engine| {
        let path = KernelPath::from(
            alloc::ffi::CString::new(scratch.0.to_str().expect("UTF-8 path")).expect("no NUL"),
        );
        let graph = OpGraph::build(|build| {
            let file = build.open_seekable(None, path, &[]).expect("open node");
            build
                .read_opened(
                    file,
                    FileOffset::new(1).expect("offset"),
                    IoBuf::try_heap(4).expect("heap"),
                    &[],
                )
                .expect("read node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let rejected = engine.submit_graph(graph).expect_err("unanchored Windows OpenAt rejected");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(engine.graphs.is_empty());
    });
}

/// An accepted socket is not registered with the completion port, so a graph
/// that hands one to a receive is refused whole, with its operations intact.
#[test]
fn graph_accept_handoff_is_refused_on_windows() {
    each(&ALL, |engine| {
        let listener =
            std::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let listener = engine.register(listener).expect("register listener").id();
        let graph = OpGraph::build(|build| {
            let socket = build.accept_sequential(listener.into(), &[]).expect("accept node");
            build.recv_accepted(socket, IoBuf::try_heap(4).expect("heap"), &[]).expect("recv node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let rejected = engine.submit_graph(graph).expect_err("accept handoff refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert_eq!(rejected.graph.ops().len(), 2);
        assert!(engine.graphs.is_empty());
        assert!(engine.reap().is_none());
    });
}

#[path = "engine/apc.rs"]
mod apc;
#[path = "engine/bluetooth.rs"]
mod bluetooth;
#[path = "engine/coexistence.rs"]
mod coexistence;
#[path = "engine/device_controls.rs"]
mod device_controls;
#[path = "engine/handle_messages.rs"]
mod handle_messages;
#[path = "engine/hyperv.rs"]
mod hyperv;
#[path = "engine/ioring.rs"]
mod ioring;
#[path = "engine/placeholders.rs"]
mod placeholders;
#[path = "engine/poll_ready.rs"]
mod poll_ready;
#[path = "engine/pool_calls.rs"]
mod pool_calls;
#[path = "engine/rio.rs"]
mod rio;
#[path = "engine/serial.rs"]
mod serial;
#[path = "engine/tcp_setup.rs"]
mod tcp_setup;
#[path = "engine/unix_domain.rs"]
mod unix_domain;

/// Prefetch preserves bytes and checks the complete pages before submission.
#[test]
fn windows_prefetch_preserves_bytes_and_refuses_invalid_advice() {
    for backends in ALL {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let rejected = engine.submit(SyscallOp::MemAdvise {
                buf: filled(b"x"),
                advice: Advice::WillNeed,
                vouch: None,
            }).expect_err("partial page");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(rejected.op, SyscallOp::MemAdvise { buf, .. } if buf.as_slice() == b"x");

            let page = crate::sys::os::page_size();
            for advice in [
                Advice::DontNeed,
                Advice::Cold,
                Advice::PageOut,
                Advice::PopulateRead,
                Advice::PopulateWrite,
                Advice::HugePage,
                Advice::NoHugePage,
            ] {
                let mut buf = IoBuf::new(Heap::aligned(page, page).expect("whole page"));
                buf.fill_from(b"keep");
                let rejected = engine.submit(SyscallOp::MemAdvise { buf, advice, vouch: None })
                    .expect_err("only prefetch advice is routed");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::MemAdvise { buf, .. } if buf.as_slice() == b"keep");
            }
            let mut buf = IoBuf::new(Heap::aligned(page, page).expect("whole page"));
            buf.fill_from(b"keep");
            assert!(engine.reap().is_none());

            let ticket = engine.submit(SyscallOp::MemAdvise { buf, advice: Advice::WillNeed, vouch: None })
                .expect("prefetch");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::MemAdvise(buf) if buf.as_slice() == b"keep" && buf.capacity() == page);
            assert!(engine.reap().is_none());
        }).expect("engine");
    }
}

/// Behind their opt-ins, the populating advice prefetches and keeps the
/// bytes, `DontNeed` discards (each byte reads back as before or as
/// zero), and a buffer that is not whole pages is advised for the pages
/// it touches; the advice without a route stays refused.
#[test]
fn windows_discard_and_populate_take_their_opt_ins() {
    let quirks = Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES
        | Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER
        | Quirks::MEM_ADVISE_ROUNDS_OUT;
    let page = crate::sys::os::page_size();
    for backends in ALL {
        Engine::<Heap>::scope(&PCB, &config(backends).with_quirks(quirks), |engine| {
            for advice in [Advice::PopulateRead, Advice::PopulateWrite] {
                let mut buf = IoBuf::new(Heap::aligned(page, page).expect("whole page"));
                buf.fill_from(b"keep");
                let _ticket = engine
                    .submit(SyscallOp::MemAdvise { buf, advice, vouch: None })
                    .expect("prefetch");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{advice:?}");
                core::assert_matches!(done.done, Done::MemAdvise(buf) if buf.as_slice() == b"keep");
            }
            let mut buf = IoBuf::new(Heap::aligned(page, page).expect("whole page"));
            buf.fill_from(b"keep");
            let _ticket = engine
                .submit(SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None })
                .expect("discard");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(
                done.done,
                Done::MemAdvise(buf) if buf.as_slice() == b"keep" || buf.as_slice() == [0; 4]
            );
            // Rounded out: the heap buffer's own page.
            let _ticket = engine
                .submit(SyscallOp::MemAdvise {
                    buf: filled(b"x"),
                    advice: Advice::WillNeed,
                    vouch: None,
                })
                .expect("rounded prefetch");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::MemAdvise(buf) if buf.as_slice() == b"x");
            // Discarding beside the buffer still needs the word.
            let rejected = engine
                .submit(SyscallOp::MemAdvise {
                    buf: filled(b"x"),
                    advice: Advice::DontNeed,
                    vouch: None,
                })
                .expect_err("partial discard");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            for advice in [Advice::Cold, Advice::PageOut, Advice::HugePage, Advice::NoHugePage] {
                let buf = IoBuf::new(Heap::aligned(page, page).expect("whole page"));
                let rejected = engine
                    .submit(SyscallOp::MemAdvise { buf, advice, vouch: None })
                    .expect_err("no route");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported, "{advice:?}");
            }
            assert!(engine.reap().is_none());
        })
        .expect("engine");
    }
}

/// The reservation sheds access on decommit and regains access on recommit.
#[test]
fn windows_reservation_access_tracks_commit_decommit_and_live_slice() {
    use core::num::NonZeroU32;

    use crate::slab::GranuleOrder;
    use crate::vm::{Reservation, VmRange, VmSlice};

    for backends in ALL {
        let reservation =
            Reservation::new(GranuleOrder::new(16).expect("granule order"), 2).expect("reserve");
        assert!(reservation.take(0).is_none());
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let region = engine.register_reservation(&reservation).expect("register");
            let range = VmRange { region, first: 0, count: NonZeroU32::MIN };
            let _ticket = engine.submit(SyscallOp::VmCommit { range }).expect("commit");
            core::assert_matches!(
                only(engine),
                Completion { outcome: TerminalOutcome::Completed(0), done: Done::VmCommit, .. }
            );
            assert!(reservation.take(1).is_none());
            let mut live = IoBuf::new(reservation.take(0).expect("committed page"));
            live.fill_from(b"initialized");
            let refused =
                engine.submit(SyscallOp::VmDecommit { range }).expect_err("page is leased");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(live.as_slice(), b"initialized");
            drop(live);

            let _ticket = engine.submit(refused.op).expect("retry decommit");
            core::assert_matches!(
                only(engine),
                Completion { outcome: TerminalOutcome::Completed(0), done: Done::VmDecommit, .. }
            );
            assert!(reservation.take(0).is_none());
            let _ticket = engine.submit(SyscallOp::VmCommit { range }).expect("recommit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert!(reservation.take(0).is_some());
        })
        .expect("engine");
    }
}

#[test]
fn dropping_an_armed_readiness_registration_preserves_the_iocp_packet() {
    staged_readiness_packet(false);
}

#[test]
fn engine_teardown_recovers_an_iocp_packet_if_registration_is_forgotten() {
    staged_readiness_packet(true);
}

#[expect(
    clippy::mem_forget,
    reason = "the regression bypasses guard drop to exercise engine teardown"
)]
fn staged_readiness_packet(forget_registration: bool) {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::task::{Context, Waker};
    use std::io::Write as _;
    use std::thread::{self, Thread};
    use std::time::Instant;

    use crate::task::Driver;

    struct Observe(AtomicBool, Thread);

    impl Wake for Observe {
        fn wake(self: Arc<Self>) {
            // Release pairs with the Acquire in the waiting test thread.
            self.0.store(true, Ordering::Release);
            self.1.unpark();
        }
    }

    each(&POLLERS, |engine| {
        let (server, mut client) = pipe();
        let id = engine.register(server).expect("register").id();
        let driver = Driver::try_new(engine).expect("allocate");
        let read = driver.submit(read_op(id.into(), 16)).expect("submit");
        let mut readiness = driver.readiness().expect("readiness");
        let observe = Arc::new(Observe(AtomicBool::new(false), thread::current()));
        let waker = Waker::from(Arc::clone(&observe));
        assert!(readiness.poll_turn(&mut Context::from_waker(&waker)).is_pending());
        client.write_all(b"obol").expect("write");
        let deadline = Instant::now().checked_add(Duration::from_secs(10)).expect("deadline");
        while !observe.0.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "IOCP packet was not staged");
            thread::park_timeout(remaining);
        }

        if forget_registration {
            core::mem::forget(readiness);
            return;
        }
        drop(readiness);
        let done = driver.block_on(read).expect("recover staged packet");
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
    });
}

#[test]
fn mkdir_at_uses_the_directory_handle_after_rename() {
    use std::os::windows::io::AsHandle as _;

    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    static NEXT: AtomicU32 = AtomicU32::new(0);
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::MkdirAt));
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let scratch = Scratch(ntfs().join(format!("charon-mkdir-{}-{unique}", std::process::id())));
        let original = scratch.0.join("original");
        let moved = scratch.0.join("moved");
        std::fs::create_dir_all(&original).expect("parent");
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&original)
            .expect("directory handle");
        std::fs::rename(&original, &moved).expect("rename parent");
        std::fs::create_dir(&original).expect("create replacement parent");

        let path = |name| KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"));
        let create =
            || SyscallOp::MkdirAt { dir: Some(directory.as_handle().into()), path: path("🦀") };
        let ticket = engine.submit(create()).expect("admit handle-relative create");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::MkdirAt(returned) if returned == path("🦀"));
        assert!(moved.join("🦀").is_dir());
        assert!(!original.join("🦀").exists());

        let ticket = engine.submit(create()).expect("admit existing child check");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::AlreadyExists
        );
        for name in ["", ".", "..", "sub/child", r"sub\child", "C:child", "child:stream", "child."]
        {
            let op =
                SyscallOp::MkdirAt { dir: Some(directory.as_handle().into()), path: path(name) };
            let rejected = engine.submit(op).expect_err("invalid single child name");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(
                rejected.op, SyscallOp::MkdirAt { path: returned, .. } if returned == path(name)
            );
        }
        let unanchored = SyscallOp::MkdirAt { dir: None, path: path("unanchored") };
        let rejected = engine.submit(unanchored).expect_err("directory required");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(engine.reap().is_none());
    });
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises OpenAt, Fallocate, Statx, RenameAt and UnlinkAt end-to-end on NTFS"
)]
fn windows_open_stat_unlink_rename_and_fallocate_routes() {
    use core::num::NonZeroU64;
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::AsHandle as _;

    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    use crate::op::{Allocation, Disposition, FileAccess, FileKind, Symlinks, UnlinkKind};
    use crate::options::OpenSetup;
    use crate::path::MetadataBuf;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
    static NEXT: AtomicU32 = AtomicU32::new(0);

    let open_dir = |p: &PathBuf| {
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)
            .expect("open dir handle")
    };
    let kpath = |name: &str| KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"));

    each(&ALL, |engine| {
        for kind in [
            SyscallOpKind::OpenAt,
            SyscallOpKind::Statx,
            SyscallOpKind::UnlinkAt,
            SyscallOpKind::RenameAt,
            SyscallOpKind::Fallocate,
        ] {
            assert!(engine.supports(kind), "expected {kind:?} support");
        }
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let scratch = Scratch(ntfs().join(format!("charon-fs-{}-{unique}", std::process::id())));
        let dir_a_path = scratch.0.join("a");
        let dir_b_path = scratch.0.join("b");
        std::fs::create_dir_all(&dir_a_path).expect("dir a");
        std::fs::create_dir_all(&dir_b_path).expect("dir b");
        let dir_a = open_dir(&dir_a_path);
        let dir_b = open_dir(&dir_b_path);

        // OpenAt CreateNew creates a file and returns an owned handle.
        let ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(dir_a.as_handle().into()),
                path: kpath("alpha.bin"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: OpenSetup::default(),
            })
            .expect("submit OpenAt CreateNew");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::OpenAt { file: Some(created), .. } = done.done else {
            panic!("expected OpenAt handle");
        };
        let reg = engine.register(created).expect("register created file");
        let mut buf = IoBuf::try_heap(12).expect("heap");
        buf.fill_from(b"hello-charon");
        let ticket = engine
            .submit(SyscallOp::Write { target: reg.id().into(), buf, offset: Some(0) })
            .expect("write opened handle");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(12));
        core::assert_matches!(done.done, Done::Write(_));

        // Fallocate ReserveKeepSize preserves EOF and existing bytes.
        let ticket = engine
            .submit(SyscallOp::Fallocate {
                target: reg.id().into(),
                offset: 0,
                len: NonZeroU64::new(4096).expect("nonzero"),
                mode: Allocation::ReserveKeepSize,
            })
            .expect("submit ReserveKeepSize");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 12);

        // Fallocate Reserve extends EOF and preserves prefix.
        let ticket = engine
            .submit(SyscallOp::Fallocate {
                target: reg.id().into(),
                offset: 0,
                len: NonZeroU64::new(64).expect("nonzero"),
                mode: Allocation::Reserve,
            })
            .expect("submit Reserve");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 64);

        // Truncate resizes the file via FileEndOfFileInfo.
        let ticket = engine
            .submit(SyscallOp::Truncate { target: reg.id().into(), len: 32 })
            .expect("submit Truncate");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 32);
        let ticket = engine
            .submit(SyscallOp::Truncate { target: reg.id().into(), len: 64 })
            .expect("submit Truncate restore");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 64);

        // Fallocate ZeroRange zeroes interior bytes without shrinking EOF.
        let ticket = engine
            .submit(SyscallOp::Fallocate {
                target: reg.id().into(),
                offset: 5,
                len: NonZeroU64::new(7).expect("nonzero"),
                mode: Allocation::ZeroRange,
            })
            .expect("submit ZeroRange");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let mut check_bytes = Vec::new();
        File::open(dir_a_path.join("alpha.bin"))
            .expect("open check")
            .read_to_end(&mut check_bytes)
            .expect("read check");
        assert_eq!(check_bytes.len(), 64);
        assert_eq!(&check_bytes[..5], b"hello");
        assert!(check_bytes[5..12].iter().all(|&b| b == 0));

        // PunchHole on a non-sparse file reports Unsupported without shrinking EOF.
        let ticket = engine
            .submit(SyscallOp::Fallocate {
                target: reg.id().into(),
                offset: 0,
                len: NonZeroU64::new(16).expect("nonzero"),
                mode: Allocation::PunchHole,
            })
            .expect("submit PunchHole");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::Unsupported
        );
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 64);

        // Close the registered handle via unregister + drop.
        let owned = engine.unregister(reg.id()).expect("unregister");
        drop(owned);

        // OpenAt TruncateExisting empties the file.
        let ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(dir_a.as_handle().into()),
                path: kpath("alpha.bin"),
                access: FileAccess::Write,
                disposition: Disposition::TruncateExisting,
                setup: OpenSetup::default(),
            })
            .expect("submit TruncateExisting");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::OpenAt { file: Some(file), .. } = done.done else { panic!("a file") };
        let registered = engine.register(file).expect("a write-only handle can be registered");
        core::assert_matches!(registered, Resource::Seekable(_));
        drop(engine.unregister(registered.id()).expect("unregister"));
        assert_eq!(std::fs::metadata(dir_a_path.join("alpha.bin")).expect("meta").len(), 0);

        // OpenAt opens a directory to read, and not to write.
        std::fs::create_dir(dir_a_path.join("inner")).expect("a directory");
        for access in [FileAccess::Read, FileAccess::Write] {
            let ticket = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(dir_a.as_handle().into()),
                    path: kpath("inner"),
                    access,
                    disposition: Disposition::OpenExisting,
                    setup: OpenSetup::default(),
                })
                .expect("submit the open of a directory");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            let Done::OpenAt { file, .. } = done.done else { panic!("an open") };
            assert_eq!(file.is_some(), matches!(access, FileAccess::Read));
            if let Some(file) = file {
                let registered = engine.register(file).expect("register the directory");
                core::assert_matches!(registered, Resource::Directory(_));
                drop(engine.unregister(registered.id()).expect("unregister"));
            }
        }
        std::fs::remove_dir(dir_a_path.join("inner")).expect("no handle keeps it");

        // Statx on empty path describes dir_a; on child describes alpha.bin.
        let ticket = engine
            .submit(SyscallOp::Statx {
                dir: Some(dir_a.as_handle().into()),
                path: kpath(""),
                symlinks: Symlinks::DoNotFollow,
                buf: MetadataBuf::try_new().expect("allocate"),
            })
            .expect("submit Statx empty");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::Statx { metadata: Some(dir_meta), buf, .. } = done.done else {
            panic!("dir metadata");
        };
        assert_eq!(dir_meta.kind, Some(FileKind::Directory));
        assert_eq!(dir_meta.permissions, None);
        assert!(dir_meta.inode.is_some());

        let ticket = engine
            .submit(SyscallOp::Statx {
                dir: Some(dir_a.as_handle().into()),
                path: kpath("alpha.bin"),
                symlinks: Symlinks::Follow,
                buf,
            })
            .expect("submit Statx file");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::Statx { metadata: Some(file_meta), .. } = done.done else {
            panic!("file metadata");
        };
        assert_eq!(file_meta.kind, Some(FileKind::File));
        assert_eq!(file_meta.size, Some(0));
        assert_eq!(file_meta.links, Some(1));
        assert_eq!(file_meta.permissions, None);
        assert!(file_meta.modified.is_some());

        // RenameAt moves alpha.bin from dir_a into dir_b as beta.bin.
        let ticket = engine
            .submit(SyscallOp::RenameAt {
                from_dir: Some(dir_a.as_handle().into()),
                from: kpath("alpha.bin"),
                to_dir: Some(dir_b.as_handle().into()),
                // A name of one letter is shorter than the padding of the native record.
                to: kpath("b"),
            })
            .expect("submit RenameAt");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(!dir_a_path.join("alpha.bin").exists());
        assert!(dir_b_path.join("b").is_file());

        // UnlinkAt removes beta.bin even while another handle is open (POSIX semantics).
        let mut held = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir_b_path.join("b"))
            .expect("open held");
        held.write_all(b"still-alive").expect("write held");
        let ticket = engine
            .submit(SyscallOp::UnlinkAt {
                dir: Some(dir_b.as_handle().into()),
                path: kpath("b"),
                kind: UnlinkKind::File,
            })
            .expect("submit UnlinkAt open file");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(!dir_b_path.join("b").exists());
        drop(held);

        // UnlinkAt on a nonempty directory fails with DirectoryNotEmpty and leaves it intact.
        let sub = dir_b_path.join("sub");
        std::fs::create_dir(&sub).expect("sub");
        std::fs::write(sub.join("keep"), b"x").expect("keep");
        let ticket = engine
            .submit(SyscallOp::UnlinkAt {
                dir: Some(dir_b.as_handle().into()),
                path: kpath("sub"),
                kind: UnlinkKind::Directory,
            })
            .expect("submit UnlinkAt nonempty dir");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::DirectoryNotEmpty
        );
        assert!(sub.join("keep").is_file());

        // UnlinkAt with wrong UnlinkKind fails with IsADirectory.
        let ticket = engine
            .submit(SyscallOp::UnlinkAt {
                dir: Some(dir_b.as_handle().into()),
                path: kpath("sub"),
                kind: UnlinkKind::File,
            })
            .expect("submit UnlinkAt dir as file");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::IsADirectory
        );
        std::fs::remove_file(sub.join("keep")).expect("remove keep");
        let ticket = engine
            .submit(SyscallOp::UnlinkAt {
                dir: Some(dir_b.as_handle().into()),
                path: kpath("sub"),
                kind: UnlinkKind::Directory,
            })
            .expect("submit UnlinkAt empty dir");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(!sub.exists());
    });
}

#[test]
fn windows_watch_vnode_monitors_directory_changes_and_cancels() {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
    };

    use crate::op::VnodeEvents;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
    static NEXT: AtomicU32 = AtomicU32::new(0);

    each(&[IOCP], |engine| {
        assert!(engine.supports(SyscallOpKind::WatchVnode));
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let scratch = Scratch(ntfs().join(format!("charon-watch-{}-{unique}", std::process::id())));
        std::fs::create_dir_all(&scratch.0).expect("watch dir");
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(&scratch.0)
            .expect("open overlapped dir");
        let reg = engine.register(dir).expect("register dir");

        // Unsupported event bits are rejected intact before arming.
        let rejected = engine
            .submit(SyscallOp::WatchVnode { target: reg.id().into(), events: VnodeEvents::DELETE })
            .expect_err("DELETE unsupported on ReadDirectoryChangesW");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);

        // Creating a child triggers WRITE on the watched directory.
        let watch = engine
            .submit(SyscallOp::WatchVnode { target: reg.id().into(), events: VnodeEvents::WRITE })
            .expect("submit WatchVnode");
        std::fs::write(scratch.0.join("child.txt"), b"hi").expect("create child");
        let done = only(engine);
        assert_eq!(done.cookie, watch.cookie());
        core::assert_matches!(
            done.done,
            Done::WatchVnode(Some(ev)) if ev.contains(VnodeEvents::WRITE)
        );

        // Canceling an armed watch on a quiet directory returns Canceled.
        let quiet_path = scratch.0.join("quiet");
        std::fs::create_dir(&quiet_path).expect("quiet dir");
        let quiet_dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(&quiet_path)
            .expect("open quiet dir");
        let quiet_reg = engine.register(quiet_dir).expect("register quiet dir");
        let watch2 = engine
            .submit(SyscallOp::WatchVnode {
                target: quiet_reg.id().into(),
                events: VnodeEvents::WRITE,
            })
            .expect("submit WatchVnode 2");
        let canceling = engine.cancel(watch2);
        let canceled = only(engine);
        assert_eq!(canceled.cookie, canceling.cookie());
        assert_eq!(canceled.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

        let owned_quiet = engine.unregister(quiet_reg.id()).expect("unregister quiet dir");
        drop(owned_quiet);
        let owned = engine.unregister(reg.id()).expect("unregister dir");
        drop(owned);
    });
}

#[test]
fn windows_buffered_readv_and_writev_handle_positioned_and_short_transfers() {
    use std::os::windows::io::AsHandle as _;

    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::Readv));
        assert!(engine.supports(SyscallOpKind::Writev));

        let file = scratch_file("readv-buf", 0);
        let mut a = IoBuf::try_heap(5).expect("heap");
        a.fill_from(b"hello");
        let mut b = IoBuf::try_heap(6).expect("heap");
        b.fill_from(b"-world");
        let write_vecs = vectored_vec([a, b]);

        let _wt = engine
            .submit(SyscallOp::Writev {
                target: file.as_handle().into(),
                bufs: write_vecs,
                offset: Some(0),
            })
            .expect("submit Writev");
        let wdone = only(engine);
        assert_eq!(wdone.outcome, TerminalOutcome::Completed(11));

        // Positioned Readv across three buffers, with the third hitting EOF (short read).
        let read_vecs = vectored_vec([
            IoBuf::try_heap(4).expect("heap"),
            IoBuf::try_heap(4).expect("heap"),
            IoBuf::try_heap(8).expect("heap"),
        ]);

        let _rt = engine
            .submit(SyscallOp::Readv {
                target: file.as_handle().into(),
                bufs: read_vecs,
                offset: Some(0),
            })
            .expect("submit Readv");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(11));
        let Done::Readv(vecs) = rdone.done else { panic!("expected Done::Readv") };
        let combined: Vec<u8> =
            vecs.iter().flat_map(|buf| buf.as_slice().iter().copied()).collect();
        assert_eq!(combined, b"hello-world");
    });
}

#[test]
fn windows_read_stream_delivers_chunks_eof_and_cancels() {
    use crate::stream::{StreamItem, StreamKind};
    use std::io::Write as _;

    let cfg = config(IOCP).with_stream_buffers(4).with_stream_buffer_size(64);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.supports(SyscallOpKind::ReadMultishot));
        let (rx, mut tx) = tcp_pair(LOOPBACKS[0]);
        let rx_id = engine.register(rx).expect("register rx").id();
        let ticket = engine.submit_read_stream(rx_id.into()).expect("read stream");
        assert_eq!(ticket.kind(), StreamKind::Read);

        tx.write_all(b"ping").expect("write 1");
        {
            let ev1 = engine.wait_stream_event().expect("wait 1").expect("ev 1");
            assert!(ev1.more);
            let StreamItem::Recv(buf1) = ev1.item else { panic!("expected chunk") };
            assert_eq!(buf1.as_slice(), b"ping");
        }

        drop(tx);
        {
            let eof = engine.wait_stream_event().expect("wait eof").expect("eof");
            assert!(!eof.more);
            assert_eq!(eof.terminal, Some(TerminalOutcome::Completed(0)));
        }
        drop(engine.unregister(rx_id).expect("unregister rx"));
    })
    .expect("engine");
}

#[test]
fn windows_pipe_and_wait_child_observe_reap_and_cancel() {
    use crate::process::{ChildHandle, ExitStatus, PipeSetup, WaitMode};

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
            drop(read_end);
            drop(write_end);
        }
    });

    each(&[IOCP], |engine| {
        let child =
            std::process::Command::new("cmd").args(["/C", "exit 5"]).spawn().expect("spawn cmd");
        let handle = ChildHandle::from_child(child).expect("from_child");
        let _t = engine
            .submit(SyscallOp::WaitChild { child: handle, mode: WaitMode::Observe })
            .expect("submit Observe");
        let done = only(engine);
        let Done::WaitChild { child, status } = done.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(5)));
        assert!(!child.is_reaped());

        let _t2 = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect("submit Reap");
        let done2 = only(engine);
        let Done::WaitChild { child, status } = done2.done else {
            panic!("expected Done::WaitChild");
        };
        assert_eq!(status, Some(ExitStatus::Exited(5)));
        assert!(child.is_reaped());

        let dup = engine
            .submit(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
            .expect_err("duplicate reap refused");
        assert_eq!(dup.error.kind(), ErrorKind::InvalidInput);
    });
}

/// The file system keeps the sequential hint in the handle's mode. It does not report the
/// random one, so that open only has to succeed.
#[test]
fn an_open_tells_the_access_pattern() {
    use crate::op::{Disposition, FileAccess};
    use crate::options::{AccessPattern, OpenSetup};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_MODE_INFORMATION, FILE_SEQUENTIAL_ONLY, FileModeInformation, NtQueryInformationFile,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let name = format!("charon-pattern-{}.bin", std::process::id());
    let path = std::env::temp_dir().join(&name);
    std::fs::write(&path, b"styx").expect("seed");
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(std::env::temp_dir())
        .expect("directory");
    each(&ALL, |engine| {
        for (pattern, sequential) in [
            (AccessPattern::Unspecified, false),
            (AccessPattern::Sequential, true),
            (AccessPattern::Random, false),
        ] {
            let _ticket = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(dir.as_handle().into()),
                    path: KernelPath::from(alloc::ffi::CString::new(name.as_str()).expect("name")),
                    access: FileAccess::Read,
                    disposition: Disposition::OpenExisting,
                    setup: OpenSetup::cached().with_pattern(pattern),
                })
                .expect("submit");
            let Done::OpenAt { file: Some(file), .. } = only(engine).done else {
                panic!("no handle for {pattern:?}");
            };
            let mut status = IO_STATUS_BLOCK::default();
            let mut mode = FILE_MODE_INFORMATION::default();
            // SAFETY: the handle is open, and both outputs are writable for their sizes.
            let result = unsafe {
                NtQueryInformationFile(
                    file.as_handle().as_raw_handle(),
                    &raw mut status,
                    (&raw mut mode).cast(),
                    crate::num::size_u32::<FILE_MODE_INFORMATION>(),
                    FileModeInformation,
                )
            };
            assert_eq!(result, 0);
            assert_eq!(mode.Mode & FILE_SEQUENTIAL_ONLY != 0, sequential, "{pattern:?}");
        }
    });
    drop(dir);
    std::fs::remove_file(&path).expect("remove");
}
