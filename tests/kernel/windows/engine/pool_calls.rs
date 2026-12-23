//! Calls the pool runs in place of the port or `Inline`.

use std::os::windows::io::AsHandle as _;
use std::path::Path;

use super::*;
use crate::op::{FileAdvice, SocketDomain, SocketType, Symlinks, SyncRangeFlags, XattrFlags};

/// Without `Inline`, the pool creates sockets; what no Windows backend
/// creates is refused intact.
#[test]
fn the_pool_creates_sockets() {
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::Socket));
        for domain in [SocketDomain::Ipv4, SocketDomain::Ipv6] {
            let _t = engine.submit(socket_op(domain, None)).expect("socket");
            let socket = created(only(engine));
            // Registration asks Winsock for the type, so only a socket passes.
            core::assert_matches!(socket, OwnedDescriptor::Socket(_));
            engine.register(socket).expect("register");
        }
        let datagram = SyscallOp::Socket {
            domain: SocketDomain::Ipv4,
            kind: SocketType::Datagram,
            setup: None,
        };
        let rejected = engine.submit(datagram).expect_err("no backend creates it");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Socket { kind: SocketType::Datagram, .. });
    });
}

/// The pool shuts a registered stream down; an unconnected one fails, and a
/// borrowed one comes back intact.
#[test]
fn the_pool_shuts_a_stream_down() {
    each(&[POOL], |engine| {
        assert!(engine.supports(SyscallOpKind::Shutdown));
        for ip in LOOPBACKS {
            let (stream, mut peer) = tcp_pair(ip);
            let id = engine.register(stream).expect("register").id();
            let how = std::net::Shutdown::Write;
            let _t = engine.submit(SyscallOp::Shutdown { target: id.into(), how }).expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::Shutdown);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let mut rest = Vec::new();
            std::io::Read::read_to_end(&mut peer, &mut rest).expect("peer read");
            assert_eq!(rest.len(), 0, "the peer read only the end");
        }
        let _t = engine.submit(socket_op(SocketDomain::Ipv4, None)).expect("socket");
        let socket = created(only(engine));
        let how = std::net::Shutdown::Both;
        let rejected = engine
            .submit(SyscallOp::Shutdown { target: socket.as_handle().into(), how })
            .expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let id = engine.register(socket).expect("register").id();
        let _t = engine.submit(SyscallOp::Shutdown { target: id.into(), how }).expect("submit");
        let outcome = only(engine).outcome;
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::NotConnected
        );
        let stale = id;
        drop(engine.unregister(id).expect("unregister"));
        let rejected =
            engine.submit(SyscallOp::Shutdown { target: stale.into(), how }).expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// Only a connected kind of socket shuts down: a file and a datagram socket
/// come back intact, from the port as from the pool.
#[test]
fn shutdown_refuses_files_and_datagrams() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("shutdown");
        let path = scratch.0.join("file");
        std::fs::write(&path, b"kept").expect("file");
        let file = engine.register(overlapped(&path, GENERIC_READ, 0)).expect("file").id();
        let socket = std::net::UdpSocket::bind((LOOPBACKS[0], 0)).expect("bind");
        let socket =
            engine.register_as::<crate::resource::Datagram>(socket).expect("datagram").id();
        let how = std::net::Shutdown::Both;
        for op in [
            SyscallOp::Shutdown { target: file.into(), how },
            SyscallOp::Shutdown { target: socket.into(), how },
        ] {
            let rejected = engine.submit(op).expect_err("not a stream");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Shutdown { .. });
        }
    });
}

fn open_handles() -> u32 {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
    let mut count = 0;
    // SAFETY: returns the constant pseudo-handle of this process.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo-handle is always valid, and `count` is writable.
    let ok = unsafe { GetProcessHandleCount(process, &raw mut count) };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    count
}

/// Teardown closes the sockets of jobs that ran and nobody reaped. The test
/// runs itself again, since other tests open handles in this process.
#[test]
fn teardown_closes_unreaped_sockets() {
    const CHILD: &str = "CHARON_TEST_UNREAPED_SOCKETS_CHILD";
    const NAME: &str = "engine::windows_tests::pool_calls::teardown_closes_unreaped_sockets";
    const ROUNDS: u32 = 8;
    const JOBS: u32 = 4;
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([NAME, "--exact", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run child");
        let out = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{out}{}", String::from_utf8_lossy(&child.stderr));
        assert!(out.contains("1 passed"), "the child ran this test: {out}");
        return;
    }
    let round = || {
        each(&ALL, |engine| {
            let before = open_handles();
            for _ in 0..JOBS {
                let _t = engine.submit(socket_op(SocketDomain::Ipv4, None)).expect("socket");
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while open_handles() < before + JOBS {
                assert!(Instant::now() < deadline, "the workers made the sockets");
                thread::sleep(Duration::from_millis(1));
            }
        });
    };
    round();
    let before = open_handles();
    for _ in 0..ROUNDS {
        round();
    }
    let after = open_handles();
    // A leak would add at least `JOBS` handles each round.
    assert!(after < before + ROUNDS, "{before} handles became {after}");
}

/// A cancel ends each job once, before or after it ran, and teardown takes
/// jobs nobody reaped.
#[test]
fn pool_sockets_cancel_and_tear_down() {
    each(&ALL, |engine| {
        let ticket = engine.submit(socket_op(SocketDomain::Ipv4, None)).expect("socket");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        match done.outcome {
            TerminalOutcome::Canceled(CancelEffect::NoEffect) => {
                core::assert_matches!(done.done, Done::Socket(None));
            }
            TerminalOutcome::Completed(0) => {
                core::assert_matches!(done.done, Done::Socket(Some(_)));
            }
            TerminalOutcome::Completed(_)
            | TerminalOutcome::Canceled(_)
            | TerminalOutcome::Failed { .. } => panic!("{:?}", done.outcome),
        }
        for _ in 0..4 {
            let _t = engine.submit(socket_op(SocketDomain::Ipv4, None)).expect("socket");
        }
    });
}

/// A scratch directory on the NTFS volume, removed with its contents.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = ntfs().join(format!("charon-{name}-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&path).expect("scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn open_dir(path: &Path) -> File {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .expect("directory")
}

fn kpath(name: &str) -> KernelPath {
    KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"))
}

/// The outcome of a symbolic link `link` to `target` in the directory `dir`.
fn symlink(engine: &mut Engine<'_, Heap>, dir: &Path, target: &str, link: &str) -> TerminalOutcome {
    let dir = open_dir(dir);
    let _t = engine
        .submit(SyscallOp::SymlinkAt {
            target: kpath(target),
            dir: Some(dir.as_handle().into()),
            link: kpath(link),
        })
        .expect("submit");
    let done = only(engine);
    core::assert_matches!(done.done, Done::SymlinkAt { .. });
    done.outcome
}

/// `SymlinkAt` makes a link of the kind its target has, replaces nothing, and
/// leaves no entry behind when it fails.
#[test]
#[expect(clippy::print_stderr, reason = "says which part this system could not run")]
fn symbolic_links_are_created_relative_to_directory_handles() {
    use std::os::windows::fs::FileTypeExt as _;
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::SymlinkAt));
        let scratch = Scratch::new("symlink");
        let root = scratch.0.join("root");
        std::fs::create_dir_all(root.join("sub").join("deep")).expect("directories");
        std::fs::write(root.join("a"), b"one").expect("file");
        std::fs::write(root.join("sub").join("b"), b"two").expect("file");
        if let Err(error) = symlink(engine, &root, "a", "file").to_result() {
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert!(std::fs::symlink_metadata(root.join("file")).is_err(), "nothing is left");
            std::eprintln!("NOTE: no symbolic links here: the privilege is not held");
            return;
        }
        assert_eq!(std::fs::read(root.join("file")).expect("follow"), b"one");
        for (dir, target, link, is_dir) in [
            (".", "sub", "🦀", true),
            (".", "./sub/../sub/deep", "dots", true),
            (".", "sub/b", "slash", false),
            (".", "🦀", "again", true),
            (".", "missing", "dangling", false),
            ("sub", "../a", "up", false),
            ("sub", "..", "parent", true),
            ("sub", ".", "self", true),
        ] {
            let dir = root.join(dir);
            let outcome = symlink(engine, &dir, target, link);
            assert_eq!(outcome, TerminalOutcome::Completed(0), "{target}");
            let path = dir.join(link);
            let kind = std::fs::symlink_metadata(&path).expect("stat").file_type();
            assert_eq!(kind.is_symlink_dir(), is_dir, "{target}");
            assert_eq!(kind.is_symlink_file(), !is_dir, "{target}");
            let stored = std::fs::read_link(&path).expect("target");
            assert_eq!(stored.to_str(), Some(target.replace('/', r"\").as_str()));
            assert_eq!(std::fs::metadata(&path).is_ok(), target != "missing", "{target}");
        }
        assert_eq!(std::fs::read(root.join("sub").join("up")).expect("follow"), b"one");

        let existing = symlink(engine, &root, "sub", "a").to_result().expect_err("taken");
        assert_eq!(existing.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(root.join("a")).expect("kept"), b"one");
        // The look at the target follows no link on the way.
        symlink(engine, &root, "🦀/deep", "through").to_result().expect_err("through a link");
        assert!(std::fs::symlink_metadata(root.join("through")).is_err(), "nothing is left");
    });
}

#[test]
fn a_symbolic_link_that_cannot_be_made_is_refused_intact() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("symlink-refused");
        let top = open_dir(&scratch.0);
        let deep = String::from("a") + &r"\..".repeat(3000);
        for (dir, target, link, expected) in [
            (None, "a", "x", ErrorKind::Unsupported),
            (Some(&top), r"C:\a", "x", ErrorKind::Unsupported),
            (Some(&top), "/a", "x", ErrorKind::Unsupported),
            (Some(&top), "", "x", ErrorKind::InvalidInput),
            (Some(&top), "sub//b", "x", ErrorKind::InvalidInput),
            (Some(&top), &deep, "x", ErrorKind::InvalidInput),
            (Some(&top), "a", r"sub\x", ErrorKind::InvalidInput),
        ] {
            let rejected = engine
                .submit(SyscallOp::SymlinkAt {
                    target: kpath(target),
                    dir: dir.map(|dir| dir.as_handle().into()),
                    link: kpath(link),
                })
                .expect_err("refused");
            assert_eq!(rejected.error.kind(), expected, "{link}");
            core::assert_matches!(
                rejected.op,
                SyscallOp::SymlinkAt { target: kept, .. } if kept == kpath(target)
            );
        }
        // Teardown waits for a link nobody reaped.
        let _t = engine
            .submit(SyscallOp::SymlinkAt {
                target: kpath("a"),
                dir: Some(top.as_handle().into()),
                link: kpath("last"),
            })
            .expect("submit");
    });
}

/// `LinkAt` names a file again from two directory handles, never replaces
/// an entry, and does not link directories.
#[test]
#[expect(clippy::print_stderr, reason = "says which part this system could not run")]
fn hard_links_are_created_relative_to_directory_handles() {
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::LinkAt));
        let scratch = Scratch::new("link");
        let (from, to) = (scratch.0.join("from"), scratch.0.join("to"));
        std::fs::create_dir(&from).expect("from");
        std::fs::create_dir(&to).expect("to");
        std::fs::write(from.join("a"), b"one").expect("file");
        std::fs::create_dir(from.join("sub")).expect("directory");
        let (old_dir, new_dir) = (open_dir(&from), open_dir(&to));
        let mut link = |old: &str, new: &str, symlinks| {
            let _t = engine
                .submit(SyscallOp::LinkAt {
                    old_dir: Some(old_dir.as_handle().into()),
                    old_path: kpath(old),
                    new_dir: Some(new_dir.as_handle().into()),
                    new_path: kpath(new),
                    symlinks,
                })
                .expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::LinkAt { .. });
            done.outcome
        };
        let failure = |outcome: TerminalOutcome| {
            outcome.to_result().expect_err("refused by the kernel").kind()
        };
        assert_eq!(link("a", "🦀", Symlinks::Follow), TerminalOutcome::Completed(0));
        std::fs::write(from.join("a"), b"two").expect("rewrite");
        assert_eq!(std::fs::read(to.join("🦀")).expect("linked"), b"two", "one file, two names");

        std::fs::write(to.join("kept"), b"kept").expect("existing");
        assert_eq!(failure(link("a", "kept", Symlinks::Follow)), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(to.join("kept")).expect("kept"), b"kept");
        assert_eq!(failure(link("missing", "b", Symlinks::Follow)), ErrorKind::NotFound);
        failure(link("sub", "c", Symlinks::Follow));
        assert!(!to.join("c").exists(), "directories have one name");

        // Creating a symbolic link takes a privilege or developer mode.
        if std::os::windows::fs::symlink_file("a", from.join("s")).is_ok() {
            assert_eq!(link("s", "followed", Symlinks::Follow), TerminalOutcome::Completed(0));
            assert_eq!(link("s", "itself", Symlinks::DoNotFollow), TerminalOutcome::Completed(0));
            let is_link = |name: &str| {
                std::fs::symlink_metadata(to.join(name)).expect("stat").file_type().is_symlink()
            };
            assert!(!is_link("followed"));
            assert!(is_link("itself"));
        } else {
            std::eprintln!("NOTE: no symbolic links here: the privilege is not held");
        }

        // Refused intact: no directory, or more than a child name.
        for (dir, name) in [(None, "a"), (Some(old_dir.as_handle().into()), r"sub\a")] {
            let rejected = engine
                .submit(SyscallOp::LinkAt {
                    old_dir: dir,
                    old_path: kpath(name),
                    new_dir: Some(new_dir.as_handle().into()),
                    new_path: kpath("d"),
                    symlinks: Symlinks::Follow,
                })
                .expect_err("refused");
            core::assert_matches!(
                rejected.op,
                SyscallOp::LinkAt { old_path, .. } if old_path == kpath(name)
            );
        }
        // Teardown waits for a link nobody reaped.
        let _t = engine
            .submit(SyscallOp::LinkAt {
                old_dir: Some(old_dir.as_handle().into()),
                old_path: kpath("a"),
                new_dir: Some(new_dir.as_handle().into()),
                new_path: kpath("last"),
                symlinks: Symlinks::Follow,
            })
            .expect("submit");
    });
}

fn overlapped(path: &Path, access: u32, flags: u32) -> File {
    OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_OVERLAPPED | flags)
        .open(path)
        .expect("open")
}

fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("heap");
    buf.fill_from(bytes);
    buf
}

/// Every combination of steps writes the data back; the call needs write
/// access, and nothing asked for is nothing done.
#[test]
fn write_back_covers_every_step() {
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::SyncFileRange));
        let scratch = Scratch::new("write-back");
        let path = scratch.0.join("f");
        std::fs::write(&path, [7; 8192]).expect("file");
        let file = overlapped(&path, GENERIC_READ | GENERIC_WRITE, 0);
        let id = engine.register(file).expect("register").id();
        for bits in 0..=SyncRangeFlags::all().bits() {
            let _t = engine.submit(write_at(id.into(), b"dirty", 4096)).expect("write");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
            let flags = SyncRangeFlags::from_bits_retain(bits);
            let _t = engine
                .submit(SyscallOp::SyncFileRange { target: id.into(), offset: 4096, len: 5, flags })
                .expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::SyncFileRange);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{flags:?}");
        }
        let read_only = overlapped(&path, GENERIC_READ, 0);
        let op = |flags| SyscallOp::SyncFileRange {
            target: read_only.as_handle().into(),
            offset: 0,
            len: 0,
            flags,
        };
        let _t = engine.submit(op(SyncRangeFlags::WRITE)).expect("submit");
        let error = only(engine).outcome.to_result().expect_err("no write access");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        // Teardown waits for a write-back nobody reaped.
        let _t = engine.submit(op(SyncRangeFlags::all())).expect("submit");
    });
}

/// `WillNeed` reads the range into the cache; other advice, and handles a
/// read would disturb or not help, come back intact.
#[test]
fn read_ahead_takes_will_need_only() {
    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::FileAdvise));
        let scratch = Scratch::new("read-ahead");
        let path = scratch.0.join("f");
        std::fs::write(&path, vec![7; 1 << 20]).expect("file");
        let file = overlapped(&path, GENERIC_READ, 0);
        let id = engine.register(file).expect("register").id();
        // The whole file, a part, across the end, past it.
        for (offset, len) in [(0, 0), (4097, 300_000), (1 << 19, 1 << 40), (1 << 30, 1)] {
            let advice = FileAdvice::WillNeed;
            let _t = engine
                .submit(SyscallOp::FileAdvise { target: id.into(), offset, len, advice })
                .expect("submit");
            let done = only(engine);
            core::assert_matches!(done.done, Done::FileAdvise);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        }
        assert!(engine.wait().expect("wait").is_none(), "no stray packet");

        // A lock someone else holds ends the hint, not in failure.
        let holder = overlapped(&path, GENERIC_READ | GENERIC_WRITE, 0);
        let whole = crate::op::LockRange::WholeFile;
        let local = crate::sys::os::Local::new();
        let exclusive = crate::op::LockMode::Exclusive;
        crate::sys::os::lock_file_now(holder.as_handle(), exclusive, whole, &local).expect("lock");
        let hint = |target| SyscallOp::FileAdvise {
            target,
            offset: 0,
            len: 0,
            advice: FileAdvice::WillNeed,
        };
        let _t = engine.submit(hint(id.into())).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(holder);

        for advice in [
            FileAdvice::Normal,
            FileAdvice::Random,
            FileAdvice::Sequential,
            FileAdvice::DontNeed,
            FileAdvice::NoReuse,
        ] {
            let rejected = engine
                .submit(SyscallOp::FileAdvise { target: id.into(), offset: 0, len: 0, advice })
                .expect_err("no such hint");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        }
        let synchronous = File::open(&path).expect("open");
        let direct = overlapped(&path, GENERIC_READ, FILE_FLAG_NO_BUFFERING);
        for handle in [&synchronous, &direct] {
            let rejected = engine
                .submit(SyscallOp::FileAdvise {
                    target: handle.as_handle().into(),
                    offset: 0,
                    len: 0,
                    advice: FileAdvice::WillNeed,
                })
                .expect_err("declined");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::FileAdvise { .. });
        }
    });
}

/// Extended attributes round-trip by handle and by drive path, on NTFS.
#[test]
fn extended_attributes_round_trip() {
    each(&ALL, |engine| {
        for kind in [
            SyscallOpKind::GetXattr,
            SyscallOpKind::SetXattr,
            SyscallOpKind::FGetXattr,
            SyscallOpKind::FSetXattr,
        ] {
            assert!(engine.supports(kind));
        }
        let scratch = Scratch::new("xattr");
        let path = scratch.0.join("f");
        std::fs::write(&path, b"data").expect("file");
        let file = overlapped(&path, GENERIC_READ | GENERIC_WRITE, 0);
        let id = engine.register(file).expect("register").id();
        let full = path.to_str().expect("UTF-8");

        let set = |name: &str, value: &[u8], flags| SyscallOp::FSetXattr {
            target: id.into(),
            name: kpath(name),
            value: filled(value),
            flags,
        };
        let get = |name: &str, room: usize| SyscallOp::FGetXattr {
            target: id.into(),
            name: kpath(name),
            buf: IoBuf::try_heap(room).expect("heap"),
        };
        let set_path = |path: &str, name: &str, value: &[u8]| SyscallOp::SetXattr {
            path: kpath(path),
            name: kpath(name),
            value: filled(value),
            flags: XattrFlags::ReplaceOrCreate,
        };
        let get_path = |path: &str, name: &str, room: usize| SyscallOp::GetXattr {
            path: kpath(path),
            name: kpath(name),
            buf: IoBuf::try_heap(room).expect("heap"),
        };
        let any = XattrFlags::ReplaceOrCreate;
        let kind = |outcome: TerminalOutcome| outcome.to_result().expect_err("fails").kind();

        // A file with no attributes at all, then without this one.
        let _t = engine.submit(get("user.a", 16)).expect("submit");
        assert_eq!(kind(only(engine).outcome), ErrorKind::NotFound);
        let _t = engine.submit(set("user.a", b"one", any)).expect("submit");
        let done = only(engine);
        core::assert_matches!(done.done, Done::FSetXattr { .. });
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(get("user.b", 16)).expect("submit");
        assert_eq!(kind(only(engine).outcome), ErrorKind::NotFound);

        // Read back, in any case of letters; then replaced through the path.
        for name in ["user.a", "USER.A"] {
            let _t = engine.submit(get(name, 16)).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::FGetXattr { buf, .. } = done.done else { panic!("{:?}", done.done) };
            assert_eq!(buf.as_slice(), b"one");
        }
        let _t = engine.submit(set_path(full, "user.a", b"second")).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(get_path(&full.replace('\\', "/"), "user.a", 6)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(6));
        let Done::GetXattr { buf, .. } = done.done else { panic!("{:?}", done.done) };
        assert_eq!(buf.as_slice(), b"second");

        // The size alone, and a buffer too short for the value.
        let _t = engine.submit(get("user.a", 0)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        let _t = engine.submit(get("user.a", 5)).expect("submit");
        assert!(only(engine).outcome.to_result().is_err(), "nothing truncated");

        // A long value; the kernel sets the limit for one file.
        let long = vec![9; 60_000];
        let _t = engine.submit(set("long", &long, any)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _t = engine.submit(get("long", 65_535)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(60_000));
        let Done::FGetXattr { buf, .. } = done.done else { panic!("{:?}", done.done) };
        assert_eq!(buf.as_slice(), long);
        assert!(engine.wait().expect("wait").is_none(), "no stray packet");

        // What Windows cannot express comes back intact.
        for (op, expected) in [
            (set("user.a", b"x", XattrFlags::Create), ErrorKind::Unsupported),
            (set("user.a", b"x", XattrFlags::Replace), ErrorKind::Unsupported),
            (set("user.a", b"", any), ErrorKind::Unsupported),
            (set("a:b", b"x", any), ErrorKind::InvalidInput),
            (set("", b"x", any), ErrorKind::InvalidInput),
            (set(&"n".repeat(255), b"x", any), ErrorKind::InvalidInput),
            (set("big", &vec![0; 65_536], any), ErrorKind::InvalidInput),
            (get("ü", 1), ErrorKind::InvalidInput),
            (get_path("relative", "a", 1), ErrorKind::Unsupported),
            (get_path(r"C:relative", "a", 1), ErrorKind::Unsupported),
            (get_path(r"\\server\share\f", "a", 1), ErrorKind::Unsupported),
            (get_path(r"\\?\C:\f", "a", 1), ErrorKind::Unsupported),
            (get_path(r"C:\a\..\f", "a", 1), ErrorKind::InvalidInput),
            (get_path(r"C:\f:stream", "a", 1), ErrorKind::InvalidInput),
        ] {
            let rejected = engine.submit(op).expect_err("refused");
            assert_eq!(rejected.error.kind(), expected, "{:?}", rejected.op);
        }
        // The refused writes changed nothing.
        let _t = engine.submit(get("user.a", 16)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));

        let missing = scratch.0.join("missing");
        let _t = engine.submit(get_path(missing.to_str().expect("UTF-8"), "a", 1)).expect("submit");
        assert_eq!(kind(only(engine).outcome), ErrorKind::NotFound);
        // Teardown waits for a write nobody reaped.
        let _t = engine.submit(set("last", b"x", any)).expect("submit");
    });
}
