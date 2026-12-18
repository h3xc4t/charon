use std::net::{TcpListener, UdpSocket};

use super::{
    BackendMask, Done, Heap, IoBuf, OpGraph, POLLERS, SyscallOp, TerminalOutcome, each, filled,
    only,
};
use crate::net::{NetOp, ReceiveControl, SendSegmentation};
use crate::op::{SocketDomain, SocketType};
use crate::resource::{Datagram, Listener, Sequential};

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
        let receiver = engine.register_as::<Datagram>(receiver).expect("register receiver");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP sender");
        let sender = engine.register_as::<Datagram>(sender).expect("register sender");

        for payload in [b"abc".as_slice(), b""] {
            let (graph, receive_node) = OpGraph::build_with(|graph| {
                let bufs = (!payload.is_empty()).then(|| filled(payload)).into_iter().collect();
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
                        bufs: [IoBuf::try_heap(1).expect("heap")].into_iter().collect(),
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
