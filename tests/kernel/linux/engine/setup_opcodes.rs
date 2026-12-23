//! `IORING_OP_BIND` and `IORING_OP_LISTEN` (Linux 6.11) and
//! `IORING_OP_PIPE` (Linux 6.16), on a ring without `Inline` or a pool,
//! which would take the operations.

use std::io::Read as _;
use std::os::fd::BorrowedFd;

use super::*;
use crate::net::{SocketAddress, UnixAddress};
use crate::process::PipeSetup;
use crate::resource::Sequential;

const RING: BackendMask = BackendMask::LINUX_IO_URING;

/// Runs `test` on the ring alone if its kernel has the opcodes of `kinds`.
fn on_ring(kinds: &[SyscallOpKind], test: impl Fn(&mut Engine<'_, Heap>)) {
    each(&[RING], |engine| {
        if kinds.iter().all(|&kind| engine.uring_runs(kind)) {
            test(engine);
        }
    });
}

fn any_port() -> SocketAddress<'static> {
    "127.0.0.1:0".parse::<core::net::SocketAddr>().expect("address").into()
}

/// Submits `op`, checks that io_uring took it, and waits for its end.
fn run<'env>(engine: &mut Engine<'env, Heap>, op: SyscallOp<'env, '_, Heap>) -> Completion<Heap> {
    let ticket = engine.submit(op).expect("submit");
    assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
    only(engine)
}

fn run_inline<'env>(engine: &mut Engine<'env, Heap>, op: SyscallOp<'env, '_, Heap>) {
    let ticket = engine.submit(op).expect("submit");
    assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::Inline));
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
}

fn assert_unsupported<'env>(engine: &mut Engine<'env, Heap>, op: SyscallOp<'env, '_, Heap>) {
    let kind = op.kind();
    let rejected = engine.submit(op).expect_err("no route");
    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    assert_eq!(rejected.op.kind(), kind, "the operation comes back");
    assert_eq!(engine.in_flight(), 0);
}

fn tcp_socket() -> OwnedFd {
    rustix::net::socket(rustix::net::AddressFamily::INET, rustix::net::SocketType::STREAM, None)
        .expect("socket")
}

#[test]
fn io_uring_binds_and_listens() {
    on_ring(&[SyscallOpKind::Bind, SyscallOpKind::Listen], |engine| {
        let fd = tcp_socket();
        let done = run(engine, SyscallOp::Bind { target: fd.as_fd().into(), address: any_port() });
        core::assert_matches!(done.done, Done::Bind);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        // More than an `int` holds: lowered to the system's limit.
        let listen = SyscallOp::Listen { target: fd.as_fd().into(), backlog: u32::MAX };
        let done = run(engine, listen);
        core::assert_matches!(done.done, Done::Listen);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let address = rustix::net::getsockname(&fd).expect("address");
        let address = core::net::SocketAddr::try_from(address).expect("an IP address");
        drop(std::net::TcpStream::connect(address).expect("connect"));

        // The address is taken now; a failed bind leaves the socket free.
        let other = tcp_socket();
        let taken = SyscallOp::Bind { target: other.as_fd().into(), address: address.into() };
        core::assert_matches!(
            run(engine, taken).outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::AddressInUse
        );
        // A registered socket binds through its fixed file.
        let id = engine.register_as::<Sequential>(other).expect("register");
        let done = run(engine, SyscallOp::Bind { target: id.into(), address: any_port() });
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn io_uring_binds_an_abstract_name() {
    on_ring(&[SyscallOpKind::Bind], |engine| {
        let name = format!("charon-ring-{}", std::process::id());
        let address = UnixAddress::abstract_name(name.as_bytes()).expect("name");
        let socket = std::os::unix::net::UnixDatagram::unbound().expect("socket");
        let bind = SyscallOp::Bind { target: socket.as_fd().into(), address: (&address).into() };
        assert_eq!(run(engine, bind).outcome, TerminalOutcome::Completed(0));
        let bound = rustix::net::getsockname(&socket).expect("getsockname");
        let bound = rustix::net::SocketAddrUnix::try_from(bound).expect("a Unix address");
        assert_eq!(bound.abstract_name(), Some(name.as_bytes()));
    });
}

/// io_uring declines what `Inline` declines: a bind that creates a socket
/// file, a descriptor that is no socket, and a registered listener.
#[test]
fn io_uring_declines_what_inline_declines() {
    let scratch = Scratch::new("ring-bind");
    let path = UnixAddress::path(&scratch.path.join("ring.sock")).expect("address");
    on_ring(&[SyscallOpKind::Bind, SyscallOpKind::Listen], |engine| {
        let socket = std::os::unix::net::UnixDatagram::unbound().expect("socket");
        let bind = SyscallOp::Bind { target: socket.as_fd().into(), address: (&path).into() };
        assert_unsupported(engine, bind);
        assert!(!scratch.has("ring.sock"));

        let (reader, _writer) = std::io::pipe().expect("pipe");
        let target = reader.as_fd();
        assert_unsupported(engine, SyscallOp::Listen { target: target.into(), backlog: 1 });
        assert_unsupported(engine, SyscallOp::Bind { target: target.into(), address: any_port() });

        let id = engine.register_as::<Sequential>(tcp_socket()).expect("register");
        assert_unsupported(engine, SyscallOp::Listen { target: id.into(), backlog: 1 });
    });
}

#[test]
fn io_uring_creates_a_pipe() {
    on_ring(&[SyscallOpKind::Pipe], |engine| {
        for inherit in [false, true] {
            let setup = PipeSetup::new().with_inherit(inherit);
            let done = run(engine, SyscallOp::Pipe { setup });
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            let Done::Pipe(Some((read_end, write_end))) = done.done else {
                panic!("expected both ends");
            };
            for end in [&read_end, &write_end] {
                let flags = rustix::io::fcntl_getfd(end).expect("getfd");
                assert_eq!(flags.contains(rustix::io::FdFlags::CLOEXEC), !inherit);
            }
            assert_eq!(rustix::io::write(&write_end, b"io").expect("write"), 2);
            drop(write_end);
            let mut read = Vec::new();
            File::from(read_end).read_to_end(&mut read).expect("read");
            assert_eq!(read, b"io");
        }
    });
}

/// The other end of the write end the kernel made for `cookie`: it reads
/// the end of the pipe once no write end is open.
fn watch_write_end(engine: &Engine<'_, Heap>, cookie: CompletionCookie) -> File {
    let [read, _] = engine.uring_pipe_fds(cookie).expect("a pipe in flight");
    assert!(read > 2, "the kernel stored {read}");
    // SAFETY: the driver owns the descriptor until it reports the pipe.
    let read = unsafe { BorrowedFd::borrow_raw(read) };
    read.try_clone_to_owned().expect("dup").into()
}

/// A pipe the kernel finished before the cancel comes back whole, and one
/// nobody reaped is closed with the engine.
#[test]
fn a_cancelled_or_abandoned_pipe_leaks_no_end() {
    on_ring(&[SyscallOpKind::Pipe], |engine| {
        let ticket = engine.submit(SyscallOp::Pipe { setup: PipeSetup::new() }).expect("submit");
        let mut watched = watch_write_end(engine, ticket.cookie());
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        let Done::Pipe(pair) = done.done else { panic!("not a pipe") };
        assert_eq!(pair.is_some(), matches!(done.outcome, TerminalOutcome::Completed(0)));
        drop(pair);
        assert_eq!(watched.read(&mut [0]).expect("read"), 0, "the write end is closed");
    });
    let abandoned = core::cell::RefCell::new(None);
    on_ring(&[SyscallOpKind::Pipe], |engine| {
        let ticket = engine.submit(SyscallOp::Pipe { setup: PipeSetup::new() }).expect("submit");
        abandoned.replace(Some(watch_write_end(engine, ticket.cookie())));
    });
    if let Some(mut watched) = abandoned.into_inner() {
        assert_eq!(watched.read(&mut [0]).expect("read"), 0, "teardown closed the write end");
    }
}

/// A chain keeps no room for a pipe's output, so it comes back whole.
#[test]
fn a_chain_refuses_a_pipe() {
    each(&[RING], |engine| {
        let pipe = || SyscallOp::Pipe { setup: PipeSetup::new() };
        let rejected = engine.submit_chain([pipe(), pipe()]).expect_err("no linked pipe");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert_eq!(engine.in_flight(), 0);
    });
}

/// A cancelled bind or listen reports its real result or never ran, and
/// one nobody reaped ends with the engine.
#[test]
fn a_cancelled_or_abandoned_bind_and_listen_end_once() {
    let bound = |fd: &OwnedFd| {
        let name = rustix::net::getsockname(fd).expect("name");
        core::net::SocketAddr::try_from(name).expect("an IP address").port() != 0
    };
    let listens = |fd: &OwnedFd| rustix::net::sockopt::socket_acceptconn(fd).expect("option");
    let kinds = [SyscallOpKind::Bind, SyscallOpKind::Listen];
    on_ring(&kinds, |engine| {
        let fd = tcp_socket();
        let bind = SyscallOp::Bind { target: fd.as_fd().into(), address: any_port() };
        let ticket = engine.submit(bind).expect("submit");
        let _canceling = engine.cancel(ticket);
        let outcome = only(engine).outcome;
        assert_eq!(bound(&fd), outcome == TerminalOutcome::Completed(0), "{outcome:?}");

        let listen = SyscallOp::Listen { target: fd.as_fd().into(), backlog: 1 };
        let ticket = engine.submit(listen).expect("submit");
        let _canceling = engine.cancel(ticket);
        let outcome = only(engine).outcome;
        assert_eq!(listens(&fd), outcome == TerminalOutcome::Completed(0), "{outcome:?}");
        assert_eq!(engine.in_flight(), 0);
    });
    let (binding, listening) = (tcp_socket(), tcp_socket());
    on_ring(&kinds, |engine| {
        let bind = SyscallOp::Bind { target: binding.as_fd().into(), address: any_port() };
        let _bind = engine.submit(bind).expect("submit");
        let listen = SyscallOp::Listen { target: listening.as_fd().into(), backlog: 1 };
        let _listen = engine.submit(listen).expect("submit");
        assert_eq!(engine.in_flight(), 2);
    });
    assert_eq!(bound(&binding), listens(&listening), "both ran, or the test was skipped");
}

/// The kernel starts a linked listen once the bind before it succeeded,
/// and cancels it once that failed.
#[test]
fn a_chain_binds_and_listens() {
    on_ring(&[SyscallOpKind::Bind, SyscallOpKind::Listen], |engine| {
        for address in ["127.0.0.1:0", "192.0.2.1:0"] {
            let address = address.parse::<core::net::SocketAddr>().expect("address");
            let fd = tcp_socket();
            // SAFETY: `fd` outlives the chain, which is reaped below.
            let target = unsafe { BorrowedFd::borrow_raw(std::os::fd::AsRawFd::as_raw_fd(&fd)) };
            let chain = [
                SyscallOp::Bind { target: target.into(), address: address.into() },
                SyscallOp::Listen { target: target.into(), backlog: 1 },
            ];
            let [bind, listen] = engine.submit_chain(chain).expect("chain");
            for ticket in [bind, listen] {
                assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
            }
            let mut completed = 0_usize;
            while let Some(done) = engine.wait().expect("wait") {
                completed += usize::from(done.outcome == TerminalOutcome::Completed(0));
            }
            let expected = if address.ip().is_loopback() { 2 } else { 0 };
            assert_eq!(completed, expected);
            let listens = rustix::net::sockopt::socket_acceptconn(&fd).expect("option");
            assert_eq!(listens, address.ip().is_loopback());
        }
    });
}

/// `Inline` runs the operations with the opcodes and without them.
#[test]
fn a_kernel_without_the_opcodes_keeps_the_inline_route() {
    let kinds = [SyscallOpKind::Bind, SyscallOpKind::Listen, SyscallOpKind::Pipe];
    each(&[RING | BackendMask::INLINE], |engine| {
        let fd = tcp_socket();
        run_inline(engine, SyscallOp::Bind { target: fd.as_fd().into(), address: any_port() });
        run_inline(engine, SyscallOp::Listen { target: fd.as_fd().into(), backlog: 1 });
        run_inline(engine, SyscallOp::Pipe { setup: PipeSetup::new() });
    });
    each(&[RING, RING | BackendMask::INLINE], |engine| {
        engine.forget_setup_opcodes_on_uring();
        for kind in kinds {
            assert!(!engine.uring_runs(kind));
        }
        let fd = tcp_socket();
        let ops = || {
            [
                SyscallOp::Bind { target: fd.as_fd().into(), address: any_port() },
                SyscallOp::Listen { target: fd.as_fd().into(), backlog: 1 },
                SyscallOp::Pipe { setup: PipeSetup::new() },
            ]
        };
        for op in ops() {
            if engine.active_backends() == RING {
                assert_unsupported(engine, op);
                continue;
            }
            run_inline(engine, op);
        }
    });
}
