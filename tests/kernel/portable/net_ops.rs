use std::net::{TcpListener, UdpSocket};

use super::{
    BackendMask, Done, Heap, IoBuf, OpGraph, POLLERS, SyscallOp, TerminalOutcome, each, filled,
    only,
};
use crate::net::{NetOp, ReceiveControl, SendSegmentation};
use crate::op::{SocketDomain, SocketType};
use crate::resource::{Datagram, Listener, Sequential};

#[cfg_attr(target_os = "redox", ignore = "the event scheme has no Connect")]
#[test]
fn net_op_tcp_round_trip() {
    each(&POLLERS.map(|backend| backend.union(BackendMask::INLINE)), |engine| {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("TCP listener");
        listener.set_nonblocking(true).expect("nonblocking listener");
        let peer = listener.local_addr().expect("listener address");
        let listener = engine.register_as::<Listener>(listener).expect("register listener");
        let _socket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Ipv4,
                kind: SocketType::Stream,
                setup: None,
            })
            .expect("TCP socket");
        let Done::Socket(Some(client)) = only(engine).done else {
            panic!("socket completion");
        };
        let client = engine.register_as::<Sequential>(client).expect("register client");
        let _connect =
            engine.submit(NetOp::Connect { socket: client, peer }.lower()).expect("connect");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _accept = engine.submit(NetOp::Accept { socket: listener }.lower()).expect("accept");
        let Done::Accept(Some(server)) = only(engine).done else {
            panic!("accept completion");
        };
        let server = engine.register_as::<Sequential>(server).expect("register accepted socket");

        let _send = engine
            .submit(NetOp::Send { socket: client, buf: filled(b"x") }.lower())
            .expect("send stream data");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _recv = engine
            .submit(
                NetOp::Receive { socket: server, buf: IoBuf::try_heap(8).expect("heap") }.lower(),
            )
            .expect("receive stream data");
        let Done::Recv(data) = only(engine).done else { panic!("receive completion") };
        assert_eq!(data.as_slice(), b"x");
    });
}

#[test]
fn net_op_udp_graph_preserves_short_and_empty_datagrams() {
    each(&POLLERS, |engine| {
        let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP receiver");
        let peer = receiver.local_addr().expect("receiver address");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP sender");
        // Redox's registration leaves the mode to the caller.
        for socket in [&receiver, &sender] {
            socket.set_nonblocking(true).expect("nonblocking");
        }
        let receiver = engine.register_as::<Datagram>(receiver).expect("register receiver");
        let sender = engine.register_as::<Datagram>(sender).expect("register sender");

        for payload in [b"abc".as_slice(), b""] {
            let (graph, receive_node) = OpGraph::build_with(|graph| {
                let bufs = (!payload.is_empty()).then(|| filled(payload));
                let bufs = crate::buf::IoBufs::try_from_iter(bufs).expect("list");
                let send = graph.add(
                    NetOp::SendDatagram {
                        socket: sender,
                        bufs,
                        peer: Some(peer),
                        packet_info: None,
                        segmentation: SendSegmentation::Socket,
                        transmit_time: None,
                    }
                    .lower(),
                    &[],
                )?;
                let receive = graph.add(
                    NetOp::ReceiveDatagram {
                        socket: receiver,
                        bufs: crate::buf::IoBufs::from(IoBuf::try_heap(1).expect("heap")),
                        control: ReceiveControl::Ignore,
                    }
                    .lower(),
                    &[send],
                )?;
                Ok::<_, crate::engine::Rejected<'_, '_, Heap>>(receive.index())
            })
            .expect("UDP graph");
            let tickets = engine.submit_graph(graph).expect("submit UDP graph");
            let receive_cookie =
                tickets.get(usize::from(receive_node)).expect("receive ticket").cookie();
            let first = only(engine);
            let second = only(engine);
            let receive = if first.cookie == receive_cookie { first } else { second };
            let Done::RecvMsg { bufs, message: Some(message) } = receive.done else {
                panic!("UDP receive completion");
            };
            let expected = if payload.is_empty() { b"".as_slice() } else { b"a" };
            assert_eq!(bufs.first().expect("receive payload").as_slice(), expected);
            assert_eq!(message.payload_truncated, !payload.is_empty());
        }
    });
}

/// What the scheme cannot carry is refused at submission: an oversized
/// datagram would be lost or stop the system's networking.
#[cfg(target_os = "redox")]
#[test]
fn redox_udp_refuses_what_the_scheme_loses_and_waits_for_the_rest() {
    use crate::error::ErrorKind;

    each(&POLLERS, |engine| {
        let [receiver, sender] = [(); 2].map(|()| {
            let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP socket");
            socket.set_nonblocking(true).expect("nonblocking");
            socket
        });
        let peer = receiver.local_addr().expect("receiver address");
        let from = sender.local_addr().expect("sender address");
        let receiver = engine.register_as::<Datagram>(receiver).expect("register receiver");
        let sender = engine.register_as::<Datagram>(sender).expect("register sender");
        let send = |bytes: &[u8], peer| NetOp::SendDatagram {
            socket: sender,
            bufs: crate::buf::IoBufs::from(filled(bytes)),
            peer: Some(peer),
            packet_info: None,
            segmentation: SendSegmentation::Socket,
            transmit_time: None,
        };
        let receive = || NetOp::ReceiveDatagram {
            socket: receiver,
            bufs: crate::buf::IoBufs::try_from_iter([
                IoBuf::try_heap(4).expect("heap"),
                IoBuf::try_heap(2000).expect("heap"),
            ])
            .expect("list"),
            control: ReceiveControl::PacketInfo,
        };

        let rejected = engine.submit(send(&[1; 1459], peer).lower()).expect_err("too large");
        assert_eq!(rejected.error.os_code(), libc::EMSGSIZE);
        let v6 = (core::net::Ipv6Addr::LOCALHOST, peer.port()).into();
        let rejected = engine.submit(send(b"x", v6).lower()).expect_err("no IPv6");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        // Either would pass a length shorter than the datagram on.
        let buf = || IoBuf::try_heap(1).expect("heap");
        let recv = SyscallOp::Recv { target: receiver.into(), buf: buf() };
        assert!(engine.submit(recv).is_err(), "Recv on UDP");
        let read = SyscallOp::Read { target: receiver.into(), buf: buf(), offset: None };
        assert!(engine.submit(read).is_err(), "Read on UDP");

        let ticket = engine.submit(receive().lower()).expect("receive to cancel");
        let _canceling = engine.cancel(ticket);
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));

        let waiting = engine.submit(receive().lower()).expect("waiting receive").cookie();
        let _send = engine.submit(send(&[7; 1458], peer).lower()).expect("largest datagram");
        let (first, second) = (only(engine), only(engine));
        let arrival = if first.cookie == waiting { first } else { second };
        assert_eq!(arrival.outcome, TerminalOutcome::Completed(1458));
        let Done::RecvMsg { bufs, message: Some(message) } = arrival.done else {
            panic!("UDP receive completion");
        };
        assert_eq!(bufs.iter().map(|buf| buf.as_slice().len()).collect::<Vec<_>>(), [4, 1454]);
        assert!(bufs.iter().all(|buf| buf.as_slice().iter().all(|&byte| byte == 7)));
        assert_eq!(message.source, Some(from));
        assert!(!message.payload_truncated);
    });
}
