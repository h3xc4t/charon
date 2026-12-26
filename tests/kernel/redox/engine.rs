//! Pool and event-scheme readiness contracts on the Redox kernel.

use super::*;
use crate::buf::{Heap, IoBufs};
use crate::op::{Disposition, FileAccess, FileKind, Symlinks, UnlinkKind};
use crate::options::OpenSetup;
use std::io::{Seek as _, SeekFrom};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;

#[path = "../unix/engine/poll_ready.rs"]
mod poll_ready;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

#[test]
fn scalar_io_preserves_positions_and_initializes_only_the_read_prefix() {
    let path = std::env::temp_dir().join(format!("charon-redox-{}", std::process::id()));
    let mut file = std::fs::File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .expect("scratch");
    std::fs::remove_file(path).expect("unlink scratch");
    let config = Config::default().with_capacity(2).with_backends(BackendMask::BLOCKING_POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let target = file.as_fd().into();
        let mut buf = IoBuf::try_heap(4).expect("heap");
        buf.fill_from(b"abcd");
        let ticket =
            engine.submit(SyscallOp::Write { target, buf, offset: Some(0) }).expect("write");
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        assert_eq!(file.stream_position().expect("cursor"), 0);
        let target = file.as_fd().into();
        let buf = IoBuf::try_heap(16).expect("heap");
        let ticket = engine.submit(SyscallOp::Read { target, buf, offset: Some(2) }).expect("read");
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(2));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"cd");
        assert_eq!(file.stream_position().expect("cursor"), 0);
        file.seek(SeekFrom::Start(1)).expect("seek");
        let target = file.as_fd().into();
        let buf = IoBuf::try_heap(16).expect("heap");
        let _ticket = engine.submit(SyscallOp::Read { target, buf, offset: None }).expect("read");
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.outcome, TerminalOutcome::Completed(3));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"bcd");
        assert_eq!(file.stream_position().expect("cursor"), 4);
        assert!(engine.wait().expect("wait").is_none());
    })
    .expect("engine");
}

#[test]
fn path_calls_preserve_the_directory_anchor_and_refuse_direct_io() {
    use crate::sys::unix;
    let path = std::env::temp_dir().join(format!("charon-redox-path-{}", std::process::id()));
    std::fs::create_dir(&path).expect("scratch");
    let dir = std::fs::File::open(&path).expect("directory");
    let fd = Some(dir.as_fd());
    let setup = OpenSetup::new();
    unix::mkdir_at(fd, c"sub").expect("mkdirat");
    let raw = unix::open_at(fd, c"sub/data", FileAccess::ReadWrite, Disposition::CreateNew, setup)
        .expect("openat");
    // SAFETY: the successful raw open returned a new descriptor owned here.
    let file = unsafe { unix::adopt(raw) }.expect("adopt");
    drop(file);
    unix::link_at(fd, c"sub/data", fd, c"hard", Symlinks::DoNotFollow).expect("linkat");
    unix::symlink_at(c"sub/data", fd, c"sym").expect("symlinkat");
    assert!(path.join("hard").is_file());
    assert!(path.join("sym").is_symlink());
    let rejected = unix::open_at(
        fd,
        c"missing",
        FileAccess::ReadWrite,
        Disposition::CreateNew,
        OpenSetup { cache: crate::options::CacheMode::Direct, ..setup },
    );
    assert_eq!(rejected.expect_err("direct unsupported").kind(), ErrorKind::Unsupported);
    assert!(!path.join("missing").exists());
    for name in [c"hard", c"sym", c"sub/data"] {
        unix::unlink_at(fd, name, UnlinkKind::File).expect("unlinkat");
    }
    unix::unlink_at(fd, c"sub", UnlinkKind::Directory).expect("rmdir");
    drop(dir);
    std::fs::remove_dir(path).expect("cleanup");
}

/// The scheme accepts an event record with an fd, flags and a user cookie.
/// Exercise its registration, delivery and removal before building a driver.
#[test]
fn event_scheme_reports_pipe_and_socket_readiness() {
    use rustix::fs::{Mode, OFlags};
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsRawFd as _;

    const RECORD: usize = 3 * size_of::<usize>();
    const _: () = assert!(RECORD == size_of::<syscall::Event>());
    fn record(fd: usize, flags: usize, cookie: usize) -> [u8; RECORD] {
        let mut bytes = [0; RECORD];
        for (chunk, word) in
            bytes.as_chunks_mut::<{ size_of::<usize>() }>().0.iter_mut().zip([fd, flags, cookie])
        {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        bytes
    }

    let queue = rustix::fs::open(
        c"/scheme/event",
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open event scheme");
    let mut queue = std::fs::File::from(queue);
    let (mut reader, mut writer) = std::io::pipe().expect("pipe");
    let (mut socket, mut peer) = UnixStream::pair().expect("socket pair");
    let read = syscall::EventFlags::EVENT_READ.bits();
    let pipe = usize::try_from(reader.as_raw_fd()).expect("pipe fd");
    let stream = usize::try_from(socket.as_raw_fd()).expect("socket fd");
    let mut bytes = [0; RECORD];
    for (fd, cookie) in [(pipe, 0x1234), (stream, 0x5678)] {
        queue.write_all(&record(fd, read, cookie)).expect("register");
        assert_eq!(
            queue.read(&mut bytes).expect_err("empty").kind(),
            std::io::ErrorKind::WouldBlock
        );
        if fd == pipe {
            writer.write_all(b"p").expect("wakeup");
        } else {
            peer.write_all(b"s").expect("socket data");
        }
        let deadline = Instant::now().checked_add(Duration::from_secs(2)).expect("deadline");
        loop {
            match queue.read(&mut bytes) {
                Ok(RECORD) => break,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                other => assert_eq!(other.expect("event"), RECORD),
            }
        }
        assert_eq!(bytes, record(fd, read, cookie));
        queue.write_all(&record(fd, 0, 0)).expect("remove registration");
        let mut value = [0_u8];
        if fd == pipe {
            reader.read_exact(&mut value).expect("pipe data");
            assert_eq!(value, *b"p");
            writer.write_all(b"x").expect("unregistered pipe data");
        } else {
            socket.read_exact(&mut value).expect("socket data");
            assert_eq!(value, *b"s");
            peer.write_all(b"x").expect("unregistered socket data");
        }
        assert_eq!(
            queue.read(&mut bytes).expect_err("removed").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn readiness_cancels_queued_events_and_reuses_slots() {
    use rustix::pipe::{PipeFlags, pipe_with};
    use std::io::Write as _;
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).expect("pipe");
    let mut writer = std::fs::File::from(writer);
    let config = Config::default().with_capacity(2).with_backends(BackendMask::REDOX_EVENT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let read = || SyscallOp::Read {
            target: reader.as_fd().into(),
            buf: IoBuf::try_heap(8).expect("buffer"),
            offset: None,
        };
        let first = engine.submit(read()).expect("first");
        let second = engine.submit(read()).expect("second");
        assert_eq!(engine.backend_of(first.cookie()), Some(Backend::RedoxEvent));
        let rejected = engine.submit(read()).expect_err("capacity");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        writer.write_all(b"x").expect("queue readiness");
        let first_cookie = first.cookie();
        let _cancel = engine.cancel(first);
        let done = engine.wait().expect("wait").expect("cancel");
        assert_eq!(done.cookie, first_cookie);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice().is_empty());
        let replacement = engine.submit(rejected.op).expect("slot reused");
        let done = engine.wait().expect("wait").expect("read");
        let other = if done.cookie == second.cookie() { replacement } else { second };
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice() == b"x");
        writer.write_all(b"y").expect("second read");
        let done = engine.wait().expect("wait").expect("read");
        assert_eq!(done.cookie, other.cookie());
        core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice() == b"y");
        assert!(engine.wait().expect("wait").is_none());
        let _pending = engine.submit(read()).expect("teardown cancels pending read");
    })
    .expect("engine");
}

#[test]
fn readiness_pipe_write_and_access_error() {
    use rustix::pipe::{PipeFlags, pipe_with};
    use std::io::Read as _;
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).expect("pipe");
    let mut reader = std::fs::File::from(reader);
    let config = Config::default().with_capacity(2).with_backends(BackendMask::REDOX_EVENT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let mut buf = IoBuf::try_heap(4).expect("buffer");
        buf.fill_from(b"data");
        let ticket = engine.submit(SyscallOp::Write { target: writer.as_fd().into(), buf, offset: None }).expect("write");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::RedoxEvent));
        let done = engine.wait().expect("wait").expect("write");
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let mut bytes = [0; 4];
        reader.read_exact(&mut bytes).expect("read");
        assert_eq!(&bytes, b"data");
        let ticket = engine.submit(SyscallOp::Read { target: writer.as_fd().into(), buf: IoBuf::try_heap(4).expect("buffer"), offset: None }).expect("bad read");
        let done = engine.wait().expect("wait").expect("descriptor error");
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(done.outcome, TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } if error.kind() == ErrorKind::BadDescriptor);
        core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice().is_empty());
    }).expect("engine");
}

#[test]
fn readiness_unix_stream_send_receive_and_peer_close() {
    let (socket, peer) = UnixStream::pair().expect("socket pair");
    socket.set_nonblocking(true).expect("nonblocking");
    exercise_stream(socket, peer, drop);
}

#[test]
fn readiness_tcp_stream_send_receive_and_peer_close() {
    use core::net::Ipv4Addr;
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
    let socket = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (peer, _) = listener.accept().expect("accept");
    socket.set_nonblocking(true).expect("nonblocking");
    // Redox's smolnetd delivers TCP EOF readiness on shutdown(Write) rather than bare close.
    exercise_stream(socket, peer, |peer| {
        peer.shutdown(std::net::Shutdown::Write).expect("shutdown");
        drop(peer);
    });
}

/// An accept takes a waiting connection, waits for one, and leaves the listener
/// usable after a cancel. The socket is nonblocking and close-on-exec.
#[test]
fn listeners_accept_through_the_event_scheme() {
    use core::net::Ipv4Addr;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    let config = Config::default().with_capacity(4).with_backends(BackendMask::REDOX_EVENT);
    Engine::scope(&PCB, &config, |engine: &mut Engine<'_, Heap>| {
        assert!(engine.supports(SyscallOpKind::Accept));
        assert!(engine.supports(SyscallOpKind::AcceptMultishot));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("address");
        let accept = || SyscallOp::Accept { target: listener.as_fd().into(), setup: None };

        let ticket = engine.submit(accept()).expect("accept");
        let _canceling = engine.cancel(ticket);
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

        for already_there in [true, false] {
            let early = already_there.then(|| TcpStream::connect(address).expect("connect"));
            let _ticket = engine.submit(accept()).expect("accept");
            let mut peer = early.unwrap_or_else(|| TcpStream::connect(address).expect("connect"));
            let done = engine.wait().expect("wait").expect("completion");
            let Done::Accept(Some(accepted)) = done.done else {
                panic!("no socket: {:?}", done.outcome)
            };
            let flags = rustix::io::fcntl_getfd(&accepted).expect("flags");
            assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
            assert!(crate::sys::unix::is_nonblocking(accepted.as_fd()).expect("mode"));
            peer.write_all(b"obol").expect("write");
            let accepted = TcpStream::from(accepted);
            accepted.set_nonblocking(false).expect("blocking");
            let mut bytes = [0; 4];
            std::io::Read::read_exact(&mut &accepted, &mut bytes).expect("read");
            assert_eq!(&bytes, b"obol");
        }

        // The engine re-arms single accepts for a stream.
        let stream = engine.submit_accept_stream(listener.as_fd().into(), None).expect("stream");
        for _ in 0..3 {
            let _client = TcpStream::connect(address).expect("connect");
            let event = engine.wait_stream_event().expect("wait").expect("event");
            assert!(event.more);
            core::assert_matches!(event.item, StreamItem::Accept(_));
        }
        let _canceling = engine.cancel_stream(stream);
        let end = engine.wait_stream_event().expect("wait").expect("event");
        core::assert_matches!(end.terminal, Some(TerminalOutcome::Canceled(_)));
    })
    .expect("engine");
}

#[expect(clippy::expect_used, reason = "test helper fails by panicking")]
fn exercise_stream<P: std::io::Read>(socket: impl AsFd, mut peer: P, close_peer: impl FnOnce(P)) {
    let config = Config::default().with_capacity(2).with_backends(BackendMask::REDOX_EVENT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let target = socket.as_fd().into();
        let mut buf = IoBuf::try_heap(4).expect("buffer");
        buf.fill_from(b"data");
        let ticket = engine.submit(SyscallOp::Send { target, buf }).expect("send");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::RedoxEvent));
        assert_eq!(
            engine.wait().expect("wait").expect("send").outcome,
            TerminalOutcome::Completed(4)
        );
        let mut bytes = [0; 4];
        peer.read_exact(&mut bytes).expect("read");
        assert_eq!(&bytes, b"data");
        let ticket = engine
            .submit(SyscallOp::Recv {
                target: socket.as_fd().into(),
                buf: IoBuf::try_heap(4).expect("buffer"),
            })
            .expect("receive");
        close_peer(peer);
        let timer = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(2) })
            .expect("deadline");
        let done = engine.wait().expect("wait").expect("EOF");
        assert_eq!(done.cookie, ticket.cookie(), "EOF must arrive before the deadline");
        let _cancel = engine.cancel(timer);
        let _done = engine.wait().expect("drain timer");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Recv(buf) if buf.as_slice().is_empty());
    })
    .expect("engine");
}

#[test]
fn pool_cancel_exhaustion_and_teardown_keep_buffers_owned() {
    let path = std::env::temp_dir().join(format!("charon-redox-pool-{}", std::process::id()));
    std::fs::write(&path, b"x").expect("scratch");
    let file = std::fs::File::open(&path).expect("open");
    std::fs::remove_file(path).expect("unlink");
    let config = Config::default().with_capacity(2).with_backends(BackendMask::BLOCKING_POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let read = || SyscallOp::Read {
            target: file.as_fd().into(),
            buf: IoBuf::try_heap(8).expect("buffer"),
            offset: Some(0),
        };
        let first = engine.submit(read()).expect("first");
        let second = engine.submit(read()).expect("second");
        let rejected = engine.submit(read()).expect_err("capacity");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        let cookies = [first.cookie(), second.cookie()];
        let _first = engine.cancel(first);
        let _second = engine.cancel(second);
        let mut seen = [false; 2];
        while let Some(done) = engine.wait().expect("wait") {
            let index = cookies.iter().position(|&cookie| cookie == done.cookie).expect("cookie");
            assert!(!core::mem::replace(&mut seen[index], true));
            match done.outcome {
                TerminalOutcome::Completed(1) => {
                    core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice() == b"x");
                }
                TerminalOutcome::Canceled(CancelEffect::NoEffect) => {
                    core::assert_matches!(done.done, Done::Read(buf) if buf.as_slice().is_empty());
                }
                other @ (TerminalOutcome::Completed(_)
                | TerminalOutcome::Canceled(_)
                | TerminalOutcome::Failed { .. }) => panic!("unexpected outcome {other:?}"),
            }
        }
        assert_eq!(seen, [true; 2]);
        let _pending = engine.submit(rejected.op).expect("slot reused");
    })
    .expect("engine drains the accepted read on teardown");
}

#[test]
fn pool_symlink_failure_preserves_uncertain_effect() {
    let path = std::env::temp_dir().join(format!("charon-redox-symlink-{}", std::process::id()));
    std::fs::create_dir(&path).expect("scratch");
    let dir = std::fs::File::open(&path).expect("directory");
    let config = Config::default().with_capacity(1).with_backends(BackendMask::BLOCKING_POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let ticket = engine
            .submit(SyscallOp::SymlinkAt {
                target: c"target".to_owned().into(),
                dir: Some(dir.as_fd().into()),
                link: c"missing/link".to_owned().into(),
            })
            .expect("symlink");
        let done = engine.wait().expect("wait").expect("failure");
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
    })
    .expect("engine");
    drop(dir);
    std::fs::remove_dir(path).expect("cleanup");
}

#[expect(clippy::expect_used, clippy::panic, reason = "test helper")]
fn completed<'env>(engine: &mut Engine<'env, Heap>, op: SyscallOp<'env, '_, Heap>) -> u32 {
    let ticket = engine.submit(op).expect("submit");
    let done = engine.wait().expect("wait").expect("completion");
    assert_eq!(done.cookie, ticket.cookie());
    match done.outcome {
        TerminalOutcome::Completed(count) => count,
        other @ (TerminalOutcome::Canceled(_) | TerminalOutcome::Failed { .. }) => {
            panic!("unexpected outcome {other:?}")
        }
    }
}

#[test]
fn statx_describes_files_links_and_directories() {
    let path = std::env::temp_dir().join(format!("charon-redox-statx-{}", std::process::id()));
    std::fs::create_dir(&path).expect("scratch");
    std::fs::write(path.join("file"), b"abc").expect("file");
    std::os::unix::fs::symlink("file", path.join("link")).expect("link");
    let dir = std::fs::File::open(&path).expect("directory");
    let config = Config::default().with_capacity(1).with_backends(BackendMask::BLOCKING_POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let mut statx = |name: &core::ffi::CStr, dir: Option<BorrowedFd<'_>>, symlinks| {
            let op = SyscallOp::Statx {
                dir: dir.map(Into::into),
                path: name.to_owned().into(),
                symlinks,
                buf: MetadataBuf::try_new().expect("buffer"),
            };
            let _ticket = engine.submit(op).expect("statx");
            let done = engine.wait().expect("wait").expect("completion");
            let Done::Statx { metadata, .. } = done.done else { panic!("another operation") };
            (done.outcome, metadata)
        };
        let anchor = Some(dir.as_fd());
        let (outcome, metadata) = statx(c"file", anchor, Symlinks::DoNotFollow);
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        let file = metadata.expect("metadata");
        let native = std::fs::metadata(path.join("file")).expect("native");
        assert_eq!(file.kind, Some(FileKind::File));
        assert_eq!(file.size, Some(3));
        assert_eq!(file.inode, Some(native.ino()));
        assert_eq!(file.links, u32::try_from(native.nlink()).ok());
        assert_eq!(file.permissions, u16::try_from(native.mode() & 0o7777).ok());
        assert_eq!(file.modified.map(|time| time.seconds), Some(native.mtime()));

        let (_, metadata) = statx(c"link", anchor, Symlinks::Follow);
        assert_eq!(metadata, Some(file));
        let (_, metadata) = statx(c"link", anchor, Symlinks::DoNotFollow);
        assert_eq!(metadata.and_then(|link| link.kind), Some(FileKind::Symlink));
        let (_, metadata) = statx(c"", anchor, Symlinks::Follow);
        let directory = metadata.expect("metadata");
        assert_eq!(directory.kind, Some(FileKind::Directory));
        assert_eq!(directory.inode, Some(dir.metadata().expect("native").ino()));
        let (_, metadata) = statx(c"", None, Symlinks::Follow);
        assert_eq!(metadata.and_then(|cwd| cwd.kind), Some(FileKind::Directory));
        let (outcome, metadata) = statx(c"missing", anchor, Symlinks::Follow);
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::NotFound
        );
        assert_eq!(metadata, None);
    })
    .expect("engine");
    drop(dir);
    std::fs::remove_dir_all(path).expect("cleanup");
}

/// Ten chunks through four buffers, then the end of the stream.
#[expect(clippy::expect_used, clippy::panic, reason = "test helper")]
fn drain_stream(engine: &mut Engine<'_, Heap>, id: StreamId, mut tx: impl std::io::Write) {
    for seq in b'a'..=b'j' {
        tx.write_all(&[seq; 17]).expect("write");
        let event = engine.wait_stream_event().expect("wait").expect("event");
        assert_eq!(event.id, id);
        assert!(event.more);
        let StreamItem::Recv(buf) = event.item else { panic!("expected bytes") };
        assert_eq!(buf.as_slice(), [seq; 17]);
    }
    drop(tx);
    let end = engine.wait_stream_event().expect("wait").expect("end");
    core::assert_matches!(end.item, StreamItem::Ended);
    assert_eq!(end.terminal, Some(TerminalOutcome::Completed(0)));
}

#[expect(clippy::expect_used, reason = "test helper")]
fn cancel_stream<'env>(engine: &mut Engine<'env, Heap>, ticket: StreamTicket<'env, StreamRunning>) {
    let _canceling = engine.cancel_stream(ticket);
    let end = engine.wait_stream_event().expect("wait").expect("end");
    core::assert_matches!(end.item, StreamItem::Ended);
    core::assert_matches!(end.terminal, Some(TerminalOutcome::Canceled(_)));
}

#[test]
fn streams_recycle_buffers_end_cancel_and_tear_down() {
    let config = Config::default()
        .with_capacity(4)
        .with_backends(BackendMask::REDOX_EVENT)
        .with_stream_buffers(4)
        .with_stream_buffer_size(64);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (rx, tx) = UnixStream::pair().expect("pair");
        rx.set_nonblocking(true).expect("nonblocking");
        let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
        drain_stream(engine, ticket.id(), tx);
        let (rx, _tx) = UnixStream::pair().expect("pair");
        rx.set_nonblocking(true).expect("nonblocking");
        let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
        cancel_stream(engine, ticket);

        let (rx, tx) = std::io::pipe().expect("pipe");
        rustix::io::ioctl_fionbio(&rx, true).expect("nonblocking");
        let ticket = engine.submit_read_stream(rx.as_fd().into()).expect("read stream");
        drain_stream(engine, ticket.id(), tx);
        let (rx, mut tx) = std::io::pipe().expect("pipe");
        rustix::io::ioctl_fionbio(&rx, true).expect("nonblocking");
        let ticket = engine.submit_read_stream(rx.as_fd().into()).expect("read stream");
        cancel_stream(engine, ticket);

        // Bytes nobody collects go back to the pool.
        let _ticket = engine.submit_read_stream(rx.as_fd().into()).expect("read stream");
        std::io::Write::write_all(&mut tx, b"unread").expect("write");
        assert!(engine.reap().is_none(), "no single-shot work");
        engine.drain().expect("drain");
        let free = engine.stream_pool.as_ref().map(StreamBufPool::available_count);
        assert_eq!(free, Some(4), "every buffer returned");
    })
    .expect("engine");
    let config = config.with_backends(BackendMask::BLOCKING_POOL);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (rx, _tx) = std::io::pipe().expect("pipe");
        let error = engine.submit_read_stream(rx.as_fd().into()).expect_err("pool");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

#[expect(clippy::expect_used, reason = "test helper")]
const fn first_granules(region: VmId<'_>, count: u32) -> VmRange<'_> {
    VmRange { region, first: 0, count: core::num::NonZeroU32::new(count).expect("count") }
}

#[test]
fn reservations_commit_and_decommit_only_behind_their_opt_ins() {
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    let reservation = Reservation::new(order, 2).expect("reserve");
    let config = Config::default().with_capacity(1);
    Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let refused =
            engine.submit(SyscallOp::VmCommit { range: first_granules(id, 1) }).expect_err("Q6");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        assert!(!engine.supports(SyscallOpKind::VmDecommit));
    })
    .expect("engine");

    let quirks = Quirks::LAZY_COMMIT | Quirks::DECOMMIT_MAY_LOSE_GRANULES;
    Engine::<VmSlice<'_>>::scope(&PCB, &config.with_quirks(quirks), |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let mut change = |op| {
            let _ticket = engine.submit(op).expect("change");
            engine.wait().expect("wait").expect("completion").outcome
        };
        let commit = SyscallOp::VmCommit { range: first_granules(id, 2) };
        assert_eq!(change(commit), TerminalOutcome::Completed(0));
        let mut first = IoBuf::new(reservation.take(0).expect("committed"));
        let mut neighbour = IoBuf::new(reservation.take(1).expect("neighbour"));
        first.fill_from(b"old");
        neighbour.fill_from(b"keep");
        drop(first);
        let decommit = SyscallOp::VmDecommit { range: first_granules(id, 1) };
        assert_eq!(change(decommit), TerminalOutcome::Completed(0));
        assert!(reservation.take(0).is_none());
        assert_eq!(neighbour.as_slice(), b"keep");
        let commit = SyscallOp::VmCommit { range: first_granules(id, 1) };
        assert_eq!(change(commit), TerminalOutcome::Completed(0));
        let first = reservation.take(0).expect("recommitted");
        // SAFETY: the commit made this owned page accessible, and a fresh
        // anonymous mapping starts zeroed.
        assert_eq!(unsafe { first.as_ptr().as_ptr().read() }, 0);
    })
    .expect("engine");
}

fn segments<const N: usize>(sizes: [usize; N]) -> Result<IoBufs<Heap, Unsubmitted>, Error> {
    let bufs = sizes.into_iter().filter_map(|size| IoBuf::try_heap(size).ok());
    IoBufs::try_from_iter(bufs)
}

#[test]
fn vectored_transfers_fill_segments_in_order_on_regular_files_only() {
    let path = std::env::temp_dir().join(format!("charon-redox-iov-{}", std::process::id()));
    std::fs::write(&path, b"__________").expect("scratch");
    let mut file = std::fs::File::options().read(true).write(true).open(&path).expect("open");
    let read_only = std::fs::File::open(&path).expect("read-only");
    std::fs::remove_file(path).expect("unlink");
    let config = Config::default()
        .with_capacity(2)
        .with_backends(BackendMask::BLOCKING_POOL)
        .with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let words = || {
            let mut bufs = segments([3, 2]).expect("list");
            bufs[0].fill_from(b"abc");
            bufs[1].fill_from(b"de");
            bufs
        };
        let target = file.as_fd().into();
        let op = SyscallOp::Writev { target, bufs: words(), offset: Some(4) };
        assert_eq!(completed(engine, op), 5);
        assert_eq!(file.stream_position().expect("cursor"), 0);

        let mut read = |offset| {
            let op = SyscallOp::Readv {
                target: file.as_fd().into(),
                bufs: segments([4, 3, 9]).expect("list"),
                offset,
            };
            let _ticket = engine.submit(op).expect("readv");
            let done = engine.wait().expect("wait").expect("completion");
            let Done::Readv(bufs) = done.done else { panic!("another operation") };
            let bytes: Vec<Vec<u8>> = bufs.iter().map(|buf| buf.as_slice().to_vec()).collect();
            (done.outcome, bytes)
        };
        let whole = vec![b"____".to_vec(), b"abc".to_vec(), b"de_".to_vec()];
        assert_eq!(read(Some(0)), (TerminalOutcome::Completed(10), whole.clone()));
        assert_eq!(read(None), (TerminalOutcome::Completed(10), whole));
        assert_eq!(read(None), (TerminalOutcome::Completed(0), vec![Vec::new(); 3]));
        assert_eq!(file.stream_position().expect("cursor"), 10);

        let target = read_only.as_fd().into();
        let op = SyscallOp::Writev { target, bufs: words(), offset: Some(0) };
        let _ticket = engine.submit(op).expect("writev");
        let done = engine.wait().expect("wait").expect("completion");
        core::assert_matches!(done.outcome, TerminalOutcome::Failed { .. });
        let (rx, _tx) = std::io::pipe().expect("pipe");
        let op = SyscallOp::Readv {
            target: rx.as_fd().into(),
            bufs: segments([1, 1]).expect("list"),
            offset: None,
        };
        let refused = engine.submit(op).expect_err("a pipe could wait between segments");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

/// The event queue moves whole segments while the pipe has room or bytes, and
/// waits only for the first.
#[test]
fn vectored_transfers_on_a_pipe_stop_where_they_would_wait() {
    use rustix::pipe::{PipeFlags, pipe_with};
    let (rx, tx) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).expect("pipe");
    let config = Config::default().with_capacity(2).with_backends(BackendMask::REDOX_EVENT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let readv = |sizes| SyscallOp::Readv {
            target: rx.as_fd().into(),
            bufs: segments::<3>(sizes).expect("list"),
            offset: None,
        };
        let waiting = engine.submit(readv([2, 2, 4])).expect("readv");
        let mut bufs = segments([3, 2]).expect("list");
        bufs[0].fill_from(b"abc");
        bufs[1].fill_from(b"de");
        let writev = SyscallOp::Writev { target: tx.as_fd().into(), bufs, offset: None };
        let sent = engine.submit(writev).expect("writev");
        for _ in 0..2 {
            let done = engine.wait().expect("wait").expect("completion");
            assert_eq!(done.outcome, TerminalOutcome::Completed(5));
            if done.cookie == sent.cookie() {
                continue;
            }
            assert_eq!(done.cookie, waiting.cookie());
            let Done::Readv(bufs) = done.done else { panic!("another operation") };
            assert_eq!(bufs[0].as_slice(), b"ab");
            assert_eq!(bufs[1].as_slice(), b"cd");
            assert_eq!(bufs[2].as_slice(), b"e");
        }
        drop(tx);
        assert_eq!(completed(engine, readv([1, 1, 1])), 0);
    })
    .expect("engine");
}
