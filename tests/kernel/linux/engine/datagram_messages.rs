use super::*;

#[cfg(target_os = "linux")]
#[test]
fn ring_retains_the_verified_socket_until_receive_completion() {
    each(&[BackendMask::LINUX_IO_URING], |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socket = UdpSocket::bind(local).expect("receive socket");
        let address = socket.local_addr().expect("socket address");
        let peer = UdpSocket::bind(local).expect("peer");
        set_control_option(&socket, libc::IPPROTO_IP, IPV4_PACKET_INFO);
        let _ticket = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
                control: ReceiveControl::PacketInfo,
            })
            .expect("submit");
        drop(socket);

        assert_eq!(peer.send_to(b"obol", address).expect("send"), 4);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
            panic!("receive completion");
        };
        assert_eq!(bufs.first().expect("buffer").as_slice(), b"obol");
        assert_eq!(message.source, Some(peer.local_addr().expect("peer address")));
        core::assert_matches!(message.control, ReceivedControl::Complete(Some(_)));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn zero_copy_message_returns_segments_after_the_release_notification() {
    each(&[BackendMask::LINUX_IO_URING], |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let socket = UdpSocket::bind(local).expect("receiver");
            let sender = UdpSocket::bind(local).expect("sender");
            socket.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
            let destination = socket.local_addr().expect("destination");
            let op = SyscallOp::SendMsgZeroCopy {
                target: sender.as_fd().into(),
                bufs: [filled(b"st"), filled(b"yx")].into_iter().collect(),
                destination: Some(destination),
                packet_info: Some(SendPacketInfo { source: ip, interface: None }),
                segmentation: crate::net::SendSegmentation::Socket,
            };
            if !engine.supports(SyscallOpKind::SendMsgZeroCopy) {
                let rejected = engine.submit(op).expect_err("no zero-copy opcode");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::SendMsgZeroCopy { bufs, .. } if bufs.len() == 2);
                continue;
            }
            let before = engine.held_back().expect("io_uring");
            let ticket = engine.submit(op).expect("zero-copy send");
            drop(sender);
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let Done::SendMsgZeroCopy(bufs) = done.done else {
                panic!("zero-copy send completion")
            };
            assert_eq!(bufs.first().expect("first").as_slice(), b"st");
            assert_eq!(bufs.last().expect("last").as_slice(), b"yx");
            assert_eq!(engine.held_back(), before.checked_add(1));
            assert!(engine.reap().is_none());

            let mut bytes = [0; 8];
            let (n, peer) = socket.recv_from(&mut bytes).expect("one UDP datagram");
            assert_eq!(bytes.get(..n), Some(b"styx".as_slice()));
            assert_eq!(peer.ip(), ip);
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_ring_link_cannot_bypass_zero_copy_message_release() {
    each(&[BackendMask::LINUX_IO_URING], |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        socket.set_nonblocking(true).expect("nonblocking");
        let destination = socket.local_addr().expect("destination");
        let id = engine.register(OwnedFd::from(sender)).expect("register").id();
        let rejected = engine
            .submit_chain([
                SyscallOp::SendMsgZeroCopy {
                    target: id.into(),
                    bufs: [filled(b"untouched")].into_iter().collect(),
                    destination: Some(destination),
                    packet_info: None,
                    segmentation: crate::net::SendSegmentation::Socket,
                },
                SyscallOp::Timeout { duration: Duration::ZERO },
            ])
            .expect_err("a kernel link can bypass the release CQE");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.ops,
            [SyscallOp::SendMsgZeroCopy { bufs, .. }, SyscallOp::Timeout { .. }]
                if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            socket.recv(&mut [0]).expect_err("nothing sent").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
    });
}
