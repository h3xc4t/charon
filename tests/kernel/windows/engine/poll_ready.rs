//! `PollReady` on sockets (`ProcessSocketNotifications`).
#![expect(
    clippy::print_stderr,
    clippy::result_large_err,
    reason = "a skipped test says so, and the graph builder returns rejected operations intact"
)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};

use super::*;
use crate::op::{PollEvents, PollInterest};

/// Runs `test` on the port, unless the system posts no readiness.
fn polling(test: impl Fn(&mut Engine<'_, Heap>)) {
    each(&[IOCP], |engine| {
        if engine.supports(SyscallOpKind::PollReady) {
            test(engine);
        } else {
            std::eprintln!("NOTE: no socket notifications here");
        }
    });
}

/// A connected socket that `engine` owns, and its peer.
fn pair<'e>(engine: &mut Engine<'e, Heap>) -> (ResourceId<'e>, TcpStream) {
    let (ours, peer) = tcp_pair(core::net::Ipv4Addr::LOCALHOST.into());
    (engine.register(ours).expect("register").into(), peer)
}

/// A socket opened without overlapped I/O, and its peer. No port takes it, so
/// the engine registers its duplicates too.
#[expect(unsafe_code, reason = "the standard library opens overlapped sockets only")]
fn synchronous_pair() -> (UdpSocket, UdpSocket) {
    use std::os::windows::io::{FromRawSocket as _, OwnedSocket};

    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, INVALID_SOCKET, IPPROTO_UDP, SOCK_DGRAM, WSA_FLAG_NO_HANDLE_INHERIT, WSASocketW,
    };
    // The standard library starts Winsock.
    let peer = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let flags = WSA_FLAG_NO_HANDLE_INHERIT;
    // SAFETY: opens a socket this function owns; no protocol record is given.
    let raw = unsafe {
        WSASocketW(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP, core::ptr::null(), 0, flags)
    };
    assert_ne!(raw, INVALID_SOCKET, "WSASocketW");
    // SAFETY: `raw` is a new socket nothing else owns.
    let ours = unsafe { OwnedSocket::from_raw_socket(u64::try_from(raw).expect("fits")) };
    let ours = UdpSocket::from(ours);
    ours.connect(peer.local_addr().expect("address")).expect("connect");
    peer.connect(ours.local_addr().expect("address")).expect("connect");
    (ours, peer)
}

fn poll<'e>(
    engine: &mut Engine<'e, Heap>,
    socket: ResourceId<'e>,
    interest: PollInterest,
) -> Ticket<'e, Running> {
    let op = SyscallOp::PollReady { target: socket.into(), interest };
    engine.submit(op).expect("poll")
}

/// The conditions a completed poll reports, checked against its count.
fn seen(done: &Completion<Heap>) -> PollEvents {
    let events = if let Done::PollReady(events) = done.done { events } else { None };
    let events = events.expect("a completed poll");
    assert_eq!(done.outcome, TerminalOutcome::Completed(events.bits()));
    events
}

#[test]
fn a_poll_waits_for_data_and_leaves_it() {
    polling(|engine| {
        let (ours, mut peer) = tcp_pair(core::net::Ipv4Addr::LOCALHOST.into());
        let mut reader = ours.try_clone().expect("clone");
        let socket = engine.register(ours).expect("register").into();
        // Again after the first: the registration is gone by then.
        for _ in 0..2 {
            let _ticket = poll(engine, socket, PollInterest::IN);
            assert!(engine.reap().is_none(), "nothing to read yet");
            peer.write_all(b"xy").expect("write");
            assert_eq!(seen(&only(engine)), PollEvents::IN);
            let mut bytes = [0; 2];
            reader.read_exact(&mut bytes).expect("the poll took nothing");
            assert_eq!(&bytes, b"xy");
        }
    });
}

#[test]
fn a_poll_of_both_directions_reports_each() {
    polling(|engine| {
        let (socket, mut peer) = pair(engine);
        let both = PollInterest::IN | PollInterest::OUT;
        let _ticket = poll(engine, socket, both);
        assert_eq!(seen(&only(engine)), PollEvents::OUT);
        peer.write_all(b"x").expect("write");
        let _ticket = poll(engine, socket, PollInterest::IN);
        assert_eq!(seen(&only(engine)), PollEvents::IN, "delivered");
        let _ticket = poll(engine, socket, both);
        assert_eq!(seen(&only(engine)), PollEvents::IN | PollEvents::OUT);
    });
}

#[test]
fn a_poll_reports_the_peer_closing_and_resetting() {
    polling(|engine| {
        let (socket, peer) = pair(engine);
        let _ticket = poll(engine, socket, PollInterest::IN);
        drop(peer);
        let events = seen(&only(engine));
        assert!(events.contains(PollEvents::IN | PollEvents::HUP), "{events:?}");

        // Closing with data unread resets the connection.
        let (ours, peer) = tcp_pair(core::net::Ipv4Addr::LOCALHOST.into());
        (&ours).write_all(b"unread").expect("write");
        peer.peek(&mut [0]).expect("delivered");
        let socket = engine.register(ours).expect("register").into();
        let _ticket = poll(engine, socket, PollInterest::IN);
        drop(peer);
        assert!(seen(&only(engine)).contains(PollEvents::ERR));
    });
}

#[test]
fn a_poll_waits_for_connections_and_datagrams() {
    polling(|engine| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let address = listener.local_addr().expect("address");
        let listening = engine.register(listener).expect("register").into();
        let _ticket = poll(engine, listening, PollInterest::IN);
        let _client = TcpStream::connect(address).expect("connect");
        assert_eq!(seen(&only(engine)), PollEvents::IN);

        let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = receiver.local_addr().expect("address");
        let receiving = engine.register(receiver).expect("register").into();
        let _ticket = poll(engine, receiving, PollInterest::IN);
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind");
        sender.send_to(b"x", address).expect("send");
        assert_eq!(seen(&only(engine)), PollEvents::IN);
    });
}

/// Windows keeps one registration per socket, and a second would replace it.
#[test]
fn a_socket_takes_one_poll_at_a_time() {
    polling(|engine| {
        let (ours, peer) = synchronous_pair();
        let duplicate = engine.register(ours.try_clone().expect("clone")).expect("register");
        let socket = engine.register(ours).expect("register").into();
        let _ticket = poll(engine, socket, PollInterest::IN);
        for target in [socket, duplicate.into()] {
            let second =
                SyscallOp::PollReady { target: target.into(), interest: PollInterest::OUT };
            let refused = engine.submit(second).expect_err("the first still waits");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
        }
        peer.send(b"x").expect("send");
        assert_eq!(seen(&only(engine)), PollEvents::IN, "the first is untouched");
        let _ticket = poll(engine, socket, PollInterest::OUT);
        assert_eq!(seen(&only(engine)), PollEvents::OUT);
    });
}

#[test]
fn a_poll_refuses_what_the_port_cannot_watch() {
    polling(|engine| {
        let (socket, _peer) = pair(engine);
        let file = engine.register(scratch_file("poll", 0)).expect("register").into();
        for (target, interest, kind) in [
            (socket, PollInterest::empty(), ErrorKind::InvalidInput),
            (socket, PollInterest::PRI, ErrorKind::Unsupported),
            (file, PollInterest::IN, ErrorKind::Unsupported),
        ] {
            let op = SyscallOp::PollReady { target: target.into(), interest };
            assert_eq!(engine.submit(op).expect_err("refused").error.kind(), kind);
        }
        let (loose, _peer) = tcp_pair(core::net::Ipv4Addr::LOCALHOST.into());
        let target = std::os::windows::io::AsSocket::as_socket(&loose).into();
        let op = SyscallOp::PollReady { target, interest: PollInterest::IN };
        let refused = engine.submit(op).expect_err("not registered");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    });
}

#[test]
fn a_canceled_poll_frees_its_socket() {
    polling(|engine| {
        let (socket, mut peer) = pair(engine);
        for _ in 0..100 {
            let ticket = poll(engine, socket, PollInterest::IN);
            let _canceled = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        }
        let _ticket = poll(engine, socket, PollInterest::IN);
        peer.write_all(b"x").expect("write");
        assert_eq!(seen(&only(engine)), PollEvents::IN);
    });
}

#[test]
fn teardown_ends_a_waiting_poll() {
    let (ours, peer) = synchronous_pair();
    polling(|engine| {
        let socket = engine.register(ours.try_clone().expect("clone")).expect("register");
        let _ticket = poll(engine, socket.into(), PollInterest::IN);
        assert_eq!(engine.in_flight(), 1);
    });
    // A registration left behind would refuse the next engine's port.
    peer.send(b"x").expect("send");
    polling(|engine| {
        let socket = engine.register(ours.try_clone().expect("clone")).expect("register");
        let _ticket = poll(engine, socket.into(), PollInterest::IN);
        assert_eq!(seen(&only(engine)), PollEvents::IN);
    });
}

#[test]
fn polls_fill_the_engine_and_release_their_sockets() {
    polling(|engine| {
        let mut pairs: Vec<_> = (0..9).map(|_| pair(engine)).collect();
        let (spare, _peer) = pairs.pop().expect("nine pairs");
        let tickets: Vec<_> =
            pairs.iter().map(|&(socket, _)| poll(engine, socket, PollInterest::IN)).collect();
        let op = SyscallOp::PollReady { target: spare.into(), interest: PollInterest::IN };
        assert_eq!(engine.submit(op).expect_err("full").error.kind(), ErrorKind::Busy);
        for (_, peer) in &mut pairs {
            peer.write_all(b"x").expect("write");
        }
        let mut done: Vec<_> = tickets
            .iter()
            .map(|_| {
                let done = only(engine);
                assert_eq!(seen(&done), PollEvents::IN);
                done.cookie
            })
            .collect();
        for ticket in &tickets {
            let at = done.iter().position(|&cookie| cookie == ticket.cookie());
            done.swap_remove(at.expect("each poll ends once"));
        }
        for (socket, _) in pairs {
            drop(engine.unregister(socket).expect("released"));
            let op = SyscallOp::PollReady { target: socket.into(), interest: PollInterest::IN };
            let stale = engine.submit(op).expect_err("stale");
            assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
        }
    });
}

/// A send starts only once the poll before it ended.
#[test]
fn a_graph_runs_on_after_a_poll() {
    polling(|engine| {
        let (gate, mut opener) = pair(engine);
        let (out, mut sink) = pair(engine);
        let graph = OpGraph::build(|g| {
            let op = SyscallOp::PollReady { target: gate.into(), interest: PollInterest::IN };
            let ready = g.add(op, &[])?;
            g.add(SyscallOp::Send { target: out.into(), buf: filled(b"go") }, &[ready])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("submit");
        assert!(engine.reap().is_none(), "the send waits");
        opener.write_all(b"x").expect("write");
        let (polled, sent) = (only(engine), only(engine));
        assert_eq!(
            tickets.iter().map(Ticket::cookie).collect::<Vec<_>>(),
            [polled.cookie, sent.cookie]
        );
        assert_eq!(seen(&polled), PollEvents::IN);
        assert_eq!(sent.outcome, TerminalOutcome::Completed(2));
        let mut bytes = [0; 2];
        sink.read_exact(&mut bytes).expect("read");
        assert_eq!(&bytes, b"go");
    });
}
