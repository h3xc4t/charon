//! Pool-only contracts on the Redox kernel.

use super::*;
use crate::buf::Heap;
use crate::op::{Disposition, FileAccess, Symlinks, UnlinkKind};
use crate::options::OpenSetup;
use std::io::{Seek as _, SeekFrom};
use std::os::fd::AsFd as _;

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
    let (mut socket, mut peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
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
