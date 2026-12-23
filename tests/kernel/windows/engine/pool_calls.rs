//! Calls the pool runs in place of the port or `Inline`.

use std::os::windows::io::AsHandle as _;
use std::path::Path;

use super::*;
use crate::op::{SocketDomain, SocketType, Symlinks};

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

/// A cancel ends each job once, before or after it ran, and teardown closes
/// the sockets of jobs nobody reaped.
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
