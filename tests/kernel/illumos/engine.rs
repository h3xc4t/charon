use super::shared_tests::{
    ALL, EVENT_PORTS, PCB, POLLERS, POOL, config, each, filled, only, read_op, transfer,
    transferred_bytes, vectored_vec,
};
use super::*;
use crate::op::{FileKind, Metadata, Symlinks};
use crate::path::MetadataBuf;
use crate::resource::Directory;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;

#[path = "engine/children.rs"]
mod children;
#[path = "../unix/engine/datagram_messages.rs"]
mod datagram_messages;
#[path = "../../support/unix/files.rs"]
mod files;
#[path = "../unix/engine/handle_messages.rs"]
mod handle_messages;
#[path = "../unix/engine/metadata.rs"]
mod metadata;
#[path = "engine/options.rs"]
mod options;
#[path = "../unix/engine/poll_ready.rs"]
mod poll_ready;
#[path = "engine/pool.rs"]
mod pool;
#[path = "../unix/engine/reservations.rs"]
mod reservations;
#[path = "../unix/engine/serial.rs"]
mod serial;
#[path = "../unix/engine/streams.rs"]
mod streams;
#[path = "engine/watch.rs"]
mod watch;
use files::*;

fn make_nonblocking(fd: impl AsFd) {
    let flags = rustix::fs::fcntl_getfl(&fd).expect("F_GETFL");
    rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK).expect("F_SETFL");
}

fn is_nonblocking(fd: impl AsFd) -> bool {
    rustix::fs::fcntl_getfl(&fd).expect("F_GETFL").contains(rustix::fs::OFlags::NONBLOCK)
}

/// The bytes a read filled.
#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
fn read_bytes(done: Done<Heap>) -> Vec<u8> {
    let Done::Read(buf) = done else { panic!("a read buffer, got {done:?}") };
    buf.as_slice().to_vec()
}

fn recv_op<'e, 'fd>(target: TargetDescriptor<'e, 'fd>, len: usize) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Recv { target, buf: IoBuf::try_heap(len).expect("heap") }
}

/// Event ports take only transfers that cannot block. The port declines a
/// blocking pipe, which the pool refuses by default and takes behind
/// `POOL_MAY_WAIT`; the same pipe made non-blocking, and a socket receive
/// (`MSG_DONTWAIT`), go to the port.
#[test]
fn event_ports_take_only_transfers_that_cannot_block() {
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let rejected = engine.submit(read_op(reader.as_fd().into(), 8)).expect_err("blocking");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert!(matches!(rejected.op, SyscallOp::Read { .. }));
        assert_eq!(engine.in_flight(), 0);
    })
    .expect("engine");
    let waiting = config(EVENT_PORTS).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &waiting, |engine| {
        let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("blocking read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        writer.write_all(b"styx").expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
    })
    .expect("engine");

    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        make_nonblocking(&reader);
        let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        writer.write_all(b"lethe").expect("write");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        assert_eq!(read_bytes(done.done), b"lethe");

        let (socket, mut peer) = UnixStream::pair().expect("pair");
        let ticket = engine.submit(recv_op(socket.as_fd().into(), 8)).expect("recv");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        peer.write_all(b"acheron").expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(7));
    })
    .expect("engine");
}

/// A delivered event removes the association. When another reader takes
/// the byte first, the attempt finds nothing and associates again, and
/// the next write completes the read.
#[test]
fn a_stolen_event_associates_again() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let mut thief = reader.try_clone().expect("dup");
        let mut writer = writer;
        writer.write_all(b"x").expect("write");
        let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        let mut stolen = [0_u8; 1];
        assert_eq!(thief.read(&mut stolen).expect("steal"), 1);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(50));
                writer.write_all(b"late").expect("late write");
            });
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            assert_eq!(read_bytes(done.done), b"late");
        });
    })
    .expect("engine");
}

/// A pipe's hangup (`POLLHUP`) and a stream peer's `SHUT_WR` (`POLLIN`
/// alone) both end a waiting read with zero bytes.
#[test]
fn hangup_and_shutdown_end_reads_with_zero() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        drop(writer);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let (socket, peer) = UnixStream::pair().expect("pair");
        let _ticket = engine.submit(recv_op(socket.as_fd().into(), 8)).expect("recv");
        peer.shutdown(std::net::Shutdown::Write).expect("shutdown");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    })
    .expect("engine");
}

/// Cancelling dissociates the descriptor, which drops the event the port
/// queued for it; the slot's next operation gets the data, and nothing
/// stale follows.
#[test]
fn a_cancelled_read_leaves_no_event_for_its_successor() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS).with_capacity(1), |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let first = engine.submit(read_op(reader.as_fd().into(), 8)).expect("first");
        writer.write_all(b"ab").expect("write");
        let first_cookie = first.cookie();
        let _canceling = engine.cancel(first);
        let canceled = only(engine);
        assert_eq!(canceled.cookie, first_cookie);
        core::assert_matches!(canceled.outcome, TerminalOutcome::Canceled(_));

        let second = engine.submit(read_op(reader.as_fd().into(), 8)).expect("second");
        assert_ne!(second.cookie(), first_cookie);
        let done = only(engine);
        assert_eq!(done.cookie, second.cookie());
        assert_eq!(read_bytes(done.done), b"ab");
        assert!(engine.wait().expect("wait").is_none(), "a stale event surfaced");
    })
    .expect("engine");
}

/// A full engine refuses another operation with `Busy` and returns it.
#[test]
fn a_full_engine_refuses_with_busy() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS).with_capacity(1), |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        let rejected = engine.submit(read_op(reader.as_fd().into(), 8)).expect_err("full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        assert!(matches!(rejected.op, SyscallOp::Read { .. }));
        writer.write_all(b"z").expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
    })
    .expect("engine");
}

/// Teardown with a read waiting ends it without taking data: bytes
/// written afterwards are still the caller's.
#[test]
fn teardown_with_a_waiting_read_takes_nothing() {
    let (mut reader, mut writer) = std::io::pipe().expect("pipe");
    make_nonblocking(&reader);
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
    })
    .expect("engine");
    writer.write_all(b"kept").expect("write");
    let mut got = [0_u8; 8];
    assert_eq!(reader.read(&mut got).expect("read back"), 4);
    assert_eq!(&got[..4], b"kept");
}

/// A remote wake from another thread ends a wait on the port while a
/// read is still pending.
#[test]
fn a_remote_wake_ends_a_port_wait() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        let remote = engine.remote();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(50));
                remote.wake();
            });
            core::assert_matches!(engine.wait_or_wake().expect("wait"), Wakeup::Remote);
        });
        writer.write_all(b"q").expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
    })
    .expect("engine");
}

/// A vectored read on a non-blocking pipe waits on the port and fills
/// its buffers in order.
#[test]
fn a_vectored_read_waits_on_the_port() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&reader);
        let bufs =
            vectored_vec([IoBuf::try_heap(2).expect("heap"), IoBuf::try_heap(4).expect("heap")]);
        let ticket = engine
            .submit(SyscallOp::Readv { target: reader.as_fd().into(), bufs, offset: None })
            .expect("readv");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        writer.write_all(b"cocyt").expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
    })
    .expect("engine");
}

/// A transfer between two registered non-blocking pipes, and from a pipe
/// into a buffer, runs on the port.
#[test]
fn a_pipe_to_pipe_transfer_runs_on_the_port() {
    use crate::resource::Sequential;

    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (from, mut feed) = std::io::pipe().expect("pipe");
        let (mut drain, to) = std::io::pipe().expect("pipe");
        make_nonblocking(&from);
        make_nonblocking(&to);
        let from = engine.register_as::<Sequential>(OwnedFd::from(from)).expect("register");
        let to = engine.register_as::<Sequential>(OwnedFd::from(to)).expect("register");
        feed.write_all(b"phlegethon").expect("write");
        let done = transfer(engine, Endpoint::Sequential(from), Endpoint::Sequential(to), 10);
        assert_eq!(done.outcome, TerminalOutcome::Completed(10));
        let mut got = [0_u8; 10];
        drain.read_exact(&mut got).expect("drain");
        assert_eq!(&got, b"phlegethon");

        feed.write_all(b"lake").expect("write");
        let buf = IoBuf::try_heap(4).expect("heap");
        let done = transfer(engine, Endpoint::Sequential(from), Endpoint::Buffer(buf), 4);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        assert_eq!(transferred_bytes(done.done), b"lake");
    })
    .expect("engine");
}

/// A socket `Send` (`MSG_DONTWAIT | MSG_NOSIGNAL`) runs on the port and
/// delivers its bytes to the peer.
#[test]
fn send_round_trip_runs_on_the_port() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (socket, mut peer) = UnixStream::pair().expect("pair");
        let ticket = engine
            .submit(SyscallOp::Send { target: socket.as_fd().into(), buf: filled(b"tartarus") })
            .expect("send");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(8));
        let mut got = [0_u8; 8];
        peer.read_exact(&mut got).expect("peer read");
        assert_eq!(&got, b"tartarus");
    })
    .expect("engine");
}

/// Registration puts a blocking socket into non-blocking mode for
/// `Accept` and `Connect` on the port, restores the mode on unregister
/// and at scope end, and leaves a mode it did not set untouched.
#[test]
fn registration_sets_and_restores_nonblocking_for_accept_and_connect() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let listener: OwnedFd = listener.into();
        let kept = listener.try_clone().expect("dup");
        assert!(!is_nonblocking(&kept));
        let id = engine.register(listener).expect("register");
        assert!(is_nonblocking(&kept));
        let ticket =
            engine.submit(SyscallOp::Accept { target: id.into(), setup: None }).expect("accept");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        let _client = TcpStream::connect(address).expect("connect");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        drop(done);
        drop(engine.unregister(id).expect("unregister"));
        assert!(!is_nonblocking(&kept), "unregister restores the mode");

        // Already non-blocking: unregister keeps it non-blocking.
        let socket = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("socket");
        make_nonblocking(&socket);
        let kept_socket = socket.try_clone().expect("dup");
        let id = engine.register(socket).expect("register");
        drop(engine.unregister(id).expect("unregister"));
        assert!(is_nonblocking(&kept_socket), "a mode it did not set stays");

        // Connect on a registered blocking socket; scope end restores mode.
        let server = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = server.local_addr().expect("address");
        let socket = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("socket");
        let kept_socket = socket.try_clone().expect("dup");
        assert!(!is_nonblocking(&kept_socket));
        let id = engine.register(socket).expect("register");
        assert!(is_nonblocking(&kept_socket));
        let ticket = engine
            .submit(SyscallOp::Connect { target: id.into(), address: address.into() })
            .expect("connect");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _accepted = server.accept().expect("server accept");
        kept_socket
    })
    .map(|kept| assert!(!is_nonblocking(&kept), "scope end restores the mode"))
    .expect("engine");
}

/// Transfers over a registered connected socket run on the port in both
/// directions.
#[test]
fn a_connected_socket_transfer_runs_on_the_port() {
    use crate::resource::Sequential;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let client = TcpStream::connect(address).expect("connect");
    let (mut peer, _) = listener.accept().expect("accept");

    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let socket = engine.register_as::<Sequential>(OwnedFd::from(client)).expect("register");
        peer.write_all(b"asphodel").expect("write");
        let buf = IoBuf::try_heap(8).expect("heap");
        let done = transfer(engine, Endpoint::Sequential(socket), Endpoint::Buffer(buf), 8);
        assert_eq!(done.outcome, TerminalOutcome::Completed(8));
        assert_eq!(transferred_bytes(done.done), b"asphodel");

        let done =
            transfer(engine, Endpoint::Buffer(filled(b"elysium")), Endpoint::Sequential(socket), 7);
        assert_eq!(done.outcome, TerminalOutcome::Completed(7));
        let mut got = [0_u8; 7];
        peer.read_exact(&mut got).expect("read");
        assert_eq!(&got, b"elysium");
    })
    .expect("engine");
}

/// A `Connect` to a closed local port completes with `ConnectionRefused`.
#[test]
fn a_refused_connect_fails_with_connection_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    drop(listener);

    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let socket = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("socket");
        let id = engine.register(socket).expect("register");
        let ticket = engine
            .submit(SyscallOp::Connect { target: id.into(), address: address.into() })
            .expect("connect");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        let error = only(engine).outcome.to_result().expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    })
    .expect("engine");
}

/// A vectored write on a non-blocking pipe runs on the port and writes
/// its buffers in order.
#[test]
fn a_vectored_write_waits_on_the_port() {
    Engine::<Heap>::scope(&PCB, &config(EVENT_PORTS), |engine| {
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        make_nonblocking(&writer);
        let bufs = vectored_vec([filled(b"dis"), filled(b"pater")]);
        let ticket = engine
            .submit(SyscallOp::Writev { target: writer.as_fd().into(), bufs, offset: None })
            .expect("writev");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::SolarisEventPorts));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(8));
        let mut got = [0_u8; 8];
        reader.read_exact(&mut got).expect("read");
        assert_eq!(&got, b"dispater");
    })
    .expect("engine");
}
