//! Scratch files, loopback sockets and the path helpers of the Unix engine tests.

use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;

use super::*;

/// The scratch directory unlinks the file on return; the open descriptor keeps it alive.
pub(crate) fn scratch_file() -> OwnedFd {
    let scratch = Scratch::new("file");
    std::fs::File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(scratch.path.join("data"))
        .expect("scratch file")
        .into()
}

/// Scratch file reopened for reads only, then unlinked.
pub(crate) fn scratch_read_only() -> OwnedFd {
    let scratch = Scratch::new("read-only");
    let path = scratch.path.join("data");
    std::fs::write(&path, []).expect("create");
    std::fs::File::open(path).expect("open read-only").into()
}

/// A new, empty directory under the system's temporary directory, open
/// as a descriptor, removed with everything in it when dropped.
pub(crate) struct Scratch {
    pub(crate) path: std::path::PathBuf,
    pub(crate) dir: OwnedFd,
}

#[cfg_attr(event_ports, expect(dead_code, reason = "the shared tests here use only the path"))]
impl Scratch {
    pub(crate) fn new(tag: &str) -> Self {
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

    pub(crate) fn has(&self, name: &str) -> bool {
        self.path.join(name).exists()
    }

    pub(crate) fn fifo(&self) -> std::path::PathBuf {
        let fifo = self.path.join("styx");
        assert!(
            std::process::Command::new("mkfifo").arg(&fifo).status().expect("mkfifo").success()
        );
        fifo
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Best effort; a leftover directory fails no test.
        std::fs::remove_dir_all(&self.path).ok();
    }
}

pub(crate) fn path(name: &str) -> KernelPath {
    KernelPath::from(alloc::ffi::CString::new(name).expect("no NUL"))
}

#[track_caller]
pub(crate) fn assert_failed(outcome: TerminalOutcome, kind: ErrorKind) {
    core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == kind
        ,
        "expected {kind:?}, got {outcome:?}"
    );
}

pub(crate) fn stream_socket() -> OwnedFd {
    use rustix::net::{AddressFamily, SocketType};
    rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("socket")
}

pub(crate) fn listener() -> (TcpListener, core::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let address = listener.local_addr().expect("address");
    (listener, address)
}

/// `fd`, made non-blocking on NetBSD and OpenBSD, which give an internet
/// socket no identity and so refuse to register a blocking one.
#[cfg_attr(
    not(any(target_os = "netbsd", target_os = "openbsd")),
    expect(clippy::missing_const_for_fn, reason = "sets the mode on NetBSD and OpenBSD")
)]
pub(crate) fn adoptable<T: AsFd>(fd: T) -> T {
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    rustix::io::ioctl_fionbio(&fd, true).expect("non-blocking");
    fd
}

/// A connected loopback TCP pair: the client and the server's end.
pub(crate) fn tcp_pair() -> (TcpStream, TcpStream) {
    let (listener, address) = listener();
    let client = TcpStream::connect(address).expect("connect");
    listener.set_nonblocking(false).expect("blocking");
    let (server, _) = listener.accept().expect("accept");
    (client, server)
}
