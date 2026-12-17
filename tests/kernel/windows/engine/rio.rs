//! Registered I/O (`WinRio`) beside the completion port, on loopback TCP
//! sockets registered with `register_for_rio`: transfers from registered
//! slabs, the slab reservation, refusals, a full request queue, cancelling
//! and unregistering (both close the socket), connecting after
//! registration, and teardown with requests in flight.
//!
//! A send's completion arrives only once the peer reads, so each test reads
//! on the peer before it waits for a send.

use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::windows::io::{FromRawSocket as _, OwnedSocket};

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IPPROTO_TCP, SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
    WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSA_FLAG_REGISTERED_IO, WSASocketW, connect,
};

use super::*;
use crate::slab::{GranuleOrder, PageSize, Slab, SlabSlice};

const RIO: BackendMask = IOCP.union(BackendMask::WIN_RIO);

/// Runs `test` on an IOCP + RIO engine with a registered slab of eight
/// 4 KiB slices.
fn with_rio(test: impl for<'s> Fn(&mut Engine<'_, SlabSlice<'s>>, &'s Slab)) {
    let slab = new_slab();
    // Stream buffers, so a stream start reaches the RIO refusal.
    let config = config(RIO).with_stream_buffers(4).with_stream_buffer_size(64);
    Engine::<SlabSlice<'_>>::scope(&PCB, &config, |engine| {
        assert_eq!(engine.active_backends(), RIO, "Server 2012 and later have RIO");
        engine.register_slab(&slab).expect("register slab");
        test(engine, &slab);
    })
    .expect("engine");
}

pub(super) fn new_slab() -> Slab {
    Slab::new(GranuleOrder::new(12).expect("order"), 8, PageSize::Base).expect("slab")
}

/// A TCP socket flagged for RIO, `flags` overriding the default.
fn flagged(flags: u32) -> OwnedSocket {
    // Starts Winsock.
    drop(TcpListener::bind("127.0.0.1:0").expect("bind"));
    // SAFETY: a new socket this function owns.
    let raw = unsafe {
        WSASocketW(i32::from(AF_INET), SOCK_STREAM, IPPROTO_TCP, core::ptr::null(), 0, flags)
    };
    assert_ne!(raw, INVALID_SOCKET, "WSASocketW");
    // SAFETY: `raw` is a new socket nothing else owns.
    unsafe { OwnedSocket::from_raw_socket(u64::try_from(raw).expect("socket fits u64")) }
}

const RIO_FLAGS: u32 = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO;

/// A flagged socket connected to a loopback peer, and the peer.
pub(super) fn rio_pair() -> (OwnedSocket, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let socket = flagged(RIO_FLAGS);
    let port = listener.local_addr().expect("address").port();
    let mut address =
        SOCKADDR_IN { sin_family: AF_INET, sin_port: port.to_be(), ..Default::default() };
    address.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    let len = i32::try_from(size_of::<SOCKADDR_IN>()).expect("fits");
    // SAFETY: the socket is live and `address` is a valid IPv4 address.
    let code = unsafe {
        connect(
            std::os::windows::io::AsRawSocket::as_raw_socket(&socket).try_into().expect("fits"),
            (&raw const address).cast::<SOCKADDR>(),
            len,
        )
    };
    assert_eq!(code, 0, "connect");
    let (peer, _) = listener.accept().expect("accept");
    peer.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    (socket, peer)
}

pub(super) fn slice<'s>(slab: &'s Slab, bytes: &[u8]) -> IoBuf<SlabSlice<'s>, Unsubmitted> {
    let mut buf = IoBuf::new(slab.take().expect("granule"));
    buf.fill_from(bytes);
    buf
}

pub(super) fn on_rio<S: KernelSource>(
    engine: &Engine<'_, S>,
    ticket: &Ticket<'_, Running>,
) -> bool {
    engine.backend_of(ticket.cookie()) == Some(Backend::WinRio)
}

/// Reads exactly `len` bytes on the peer.
pub(super) fn peer_reads(peer: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut got = vec![0; len];
    peer.read_exact(&mut got).expect("peer read");
    got
}

/// What the peer sees once the registered socket closed: end of stream
/// or a reset, never data and never a timeout.
pub(super) fn peer_sees_close(peer: &mut TcpStream) {
    let mut byte = [0; 1];
    match peer.read(&mut byte) {
        Ok(read) => assert_eq!(read, 0, "data after close"),
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ),
            "{error:?}"
        ),
    }
}

#[test]
fn opted_in_sockets_transfer_through_rio() {
    with_rio(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        let ticket = engine
            .submit(SyscallOp::Send { target: id.into(), buf: slice(slab, b"obol") })
            .expect("send");
        assert!(on_rio(engine, &ticket));
        assert_eq!(peer_reads(&mut peer, 4), b"obol");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Send(ref buf) if buf.as_slice() == b"obol");

        let ticket = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert!(on_rio(engine, &ticket));
        peer.write_all(b"styx").expect("peer write");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Recv(ref buf) if buf.as_slice() == b"styx");

        // The peer's shutdown is a zero-byte receive.
        peer.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let _ticket = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        // No stray port packet or second event follows.
        assert!(engine.wait().expect("wait").is_none());
        engine.unregister_rio(id).expect("unregister");
    });
}

#[test]
fn a_send_waits_for_its_whole_slab() {
    with_rio(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        let recv = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert!(on_rio(engine, &recv));
        // Another slice of the same slab: refused intact until the receive ends.
        let rejected = engine
            .submit(SyscallOp::Send { target: id.into(), buf: slice(slab, b"obol") })
            .expect_err("the slab has a receive outstanding");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        let SyscallOp::Send { buf, .. } = rejected.op else { panic!("not the send") };
        assert_eq!(buf.as_slice(), b"obol");
        peer.write_all(b"x").expect("peer write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _send = engine.submit(SyscallOp::Send { target: id.into(), buf }).expect("retry");
        assert_eq!(peer_reads(&mut peer, 4), b"obol");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
    });
}

#[test]
fn rio_refuses_what_it_cannot_serve() {
    with_rio(|engine, slab| {
        let (socket, _peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();

        // Kinds RIO lacks never reach a socket that would fail them raw.
        let rejected = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
                offset: None,
            })
            .expect_err("no RIO read");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let refused = engine.submit_recv_stream(id.into()).expect_err("no RIO stream");
        assert_eq!(refused.kind(), ErrorKind::Unsupported);

        // The registration cannot be undone or moved.
        assert_eq!(
            engine.unregister(id).expect_err("never given back").kind(),
            ErrorKind::Unsupported
        );
        let typed = Registered::<crate::resource::Sequential>::new(id);
        assert_eq!(
            engine.detach(&PCB, typed).expect_err("never moved").kind(),
            ErrorKind::Unsupported
        );

        // A socket without the flag, a listener and UDP come back unchanged.
        let (plain, _peer) = tcp_pair(LOOPBACKS[0]);
        let (error, _plain) = engine.register_for_rio(plain).expect_err("unflagged");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let (error, _listener) = engine.register_for_rio(listener).expect_err("listener");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let (error, _udp) = engine.register_for_rio(udp).expect_err("udp");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    });
}

#[test]
fn rio_refuses_slabs_never_registered() {
    let (registered, other) = (new_slab(), new_slab());
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(RIO), |engine| {
        engine.register_slab(&registered).expect("register slab");
        let (socket, _peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::Send { target: id.into(), buf: slice(&other, b"obol") })
            .expect_err("unregistered slab");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

#[test]
fn a_full_request_queue_is_busy() {
    with_rio(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        for _ in 0..crate::sys::rio::QUEUE_DEPTH {
            let ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            assert!(on_rio(engine, &ticket));
        }
        let rejected = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect_err("queue full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        peer.write_all(b"abcd").expect("peer write");
        let mut received = 0;
        while received < 4 {
            let TerminalOutcome::Completed(bytes) = only(engine).outcome else { panic!("failed") };
            received += bytes;
        }
        peer.shutdown(std::net::Shutdown::Write).expect("shutdown");
        while engine.wait().expect("wait").is_some() {}
    });
}

#[test]
fn cancel_closes_the_socket() {
    with_rio(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        let first = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let _second = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        let canceling = engine.cancel(first);
        let mut outcomes = [None, None];
        for _ in 0..2 {
            let done = only(engine);
            let index = usize::from(done.cookie != canceling.cookie());
            assert!(outcomes[index].replace(done.outcome).is_none(), "one event each");
        }
        assert!(matches!(outcomes[0], Some(TerminalOutcome::Canceled(_))), "{outcomes:?}");
        // Its sibling ends with the close's error, not with stream bytes.
        assert!(matches!(outcomes[1], Some(TerminalOutcome::Failed { .. })), "{outcomes:?}");
        // The registration ended with the socket.
        let rejected = engine
            .submit(SyscallOp::Send { target: id.into(), buf: slice(slab, b"late") })
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(engine.unregister_rio(id).expect_err("gone").kind(), ErrorKind::BadDescriptor);
        peer_sees_close(&mut peer);
        assert!(engine.reap().is_none());
    });
}

#[test]
fn unregister_closes_the_socket() {
    with_rio(|engine, slab| {
        let (socket, mut peer) = rio_pair();
        let id = engine.register_for_rio(socket).expect("register").id();
        let _recv = engine
            .submit(SyscallOp::Recv {
                target: id.into(),
                buf: IoBuf::new(slab.take().expect("granule")),
            })
            .expect("recv");
        assert_eq!(engine.unregister_rio(id).expect_err("in flight").kind(), ErrorKind::Busy);
        peer.write_all(b"x").expect("peer write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        engine.unregister_rio(id).expect("unregister");
        peer_sees_close(&mut peer);
        let (plain, _peer) = tcp_pair(LOOPBACKS[0]);
        let plain = engine.register(plain).expect("register").id();
        assert_eq!(
            engine.unregister_rio(plain).expect_err("not RIO").kind(),
            ErrorKind::InvalidInput
        );
    });
}

#[test]
fn a_socket_registered_unconnected_connects_then_sends() {
    with_rio(|engine, slab| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let id = engine.register_for_rio(flagged(RIO_FLAGS)).expect("register").id();
        let ticket = engine
            .submit(SyscallOp::Connect { target: id.into(), address: address.into() })
            .expect("connect");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::WinIocp));
        let (mut peer, _) = listener.accept().expect("accept");
        peer.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let ticket = engine
            .submit(SyscallOp::Send { target: id.into(), buf: slice(slab, b"obol") })
            .expect("send");
        assert!(on_rio(engine, &ticket));
        assert_eq!(peer_reads(&mut peer, 4), b"obol");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
    });
}

#[test]
fn rio_teardown_closes_sockets_with_requests_in_flight() {
    let slab = new_slab();
    let (socket, mut peer) = rio_pair();
    let socket = core::cell::Cell::new(Some(socket));
    Engine::<SlabSlice<'_>>::scope(&PCB, &config(RIO), |engine| {
        engine.register_slab(&slab).expect("register slab");
        let socket = socket.take().expect("socket");
        let id = engine.register_for_rio(socket).expect("register").id();
        for _ in 0..2 {
            let ticket = engine
                .submit(SyscallOp::Recv {
                    target: id.into(),
                    buf: IoBuf::new(slab.take().expect("granule")),
                })
                .expect("recv");
            assert!(on_rio(engine, &ticket));
        }
        // The engine ends with both receives pending and the peer silent:
        // teardown cancels, which closes the socket, and drains them.
    })
    .expect("engine");
    peer_sees_close(&mut peer);
}

#[test]
fn rio_needs_the_port_primary() {
    for backends in [BackendMask::WIN_RIO | POOL, BackendMask::WIN_RIO] {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert!(!engine.active_backends().contains(BackendMask::WIN_RIO));
            let (socket, _peer) = rio_pair();
            let (error, _socket) = engine.register_for_rio(socket).expect_err("no driver");
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            // The engine waits on the port it created without a primary:
            // a pool operation still completes.
            if backends.contains(POOL) {
                let id = engine.register(scratch_file("rio-pool", 0)).expect("register").id();
                let _ticket = engine.submit(write_at(id.into(), b"obol", 0)).expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            }
        })
        .expect("engine");
    }
}

/// Each socket reserves `2 * QUEUE_DEPTH` completion-queue entries out of
/// twice the engine's capacity: with capacity 8, two sockets fit. The
/// third comes back `Busy` with its socket, and closing a socket frees
/// its room shortly after: Server 2025 refused a registration right after
/// a close in 6 of 400 rounds, for at most four yields.
#[test]
fn a_full_completion_queue_is_busy_until_a_socket_closes() {
    use std::os::windows::io::AsRawSocket as _;

    let config = config(RIO).with_capacity(8);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (first, _first_peer) = rio_pair();
        let first = engine.register_for_rio(first).expect("first").id();
        let (second, _second_peer) = rio_pair();
        engine.register_for_rio(second).expect("second");
        let (third, _third_peer) = rio_pair();
        let raw = third.as_raw_socket();
        let (error, third) = engine.register_for_rio(third).expect_err("queue full");
        assert_eq!(error.kind(), ErrorKind::Busy);
        let OwnedDescriptor::Socket(third) = third else { panic!("a socket comes back") };
        assert_eq!(third.as_raw_socket(), raw, "the same socket comes back");
        engine.unregister_rio(first).expect("unregister");
        let third = register_once_freed(engine, third.into());
        engine.unregister_rio(third).expect("unregister");
        let stale = engine.unregister_rio(third).expect_err("stale");
        assert_eq!(stale.kind(), ErrorKind::BadDescriptor);
        for _ in 0..5 {
            let (socket, _peer) = rio_pair();
            let id = register_once_freed(engine, socket.into());
            engine.unregister_rio(id).expect("cycle unregister");
        }
    })
    .expect("engine");
}

/// Registers `socket` for RIO, retrying for up to a second while the room
/// a close frees is still on its way back.
fn register_once_freed<'e>(
    engine: &mut Engine<'e, Heap>,
    mut socket: OwnedDescriptor,
) -> ResourceId<'e> {
    let started = Instant::now();
    loop {
        match engine.register_for_rio(socket) {
            Ok(resource) => return resource.id(),
            Err((error, back)) => {
                assert_eq!(error.kind(), ErrorKind::Busy, "only a full queue is retried");
                assert!(started.elapsed() < Duration::from_secs(1), "the room never came back");
                socket = back;
                thread::yield_now();
            }
        }
    }
}
