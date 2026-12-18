use super::*;

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_ipv4_message_refuses_an_interface_intact() {
    each(MESSAGE_BACKENDS, |engine| {
        let ip = Ipv4Addr::LOCALHOST.into();
        let sender = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("sender");
        let receiver = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("receiver");
        receiver.set_nonblocking(true).expect("nonblocking");
        let destination = receiver.local_addr().expect("address");
        let packet_info = SendPacketInfo { source: ip, interface: core::num::NonZeroU32::new(1) };
        let rejected = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: Some(destination),
                packet_info: Some(packet_info),
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
            })
            .expect_err("unsupported packet info");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::SendMsg { bufs, destination: Some(peer), packet_info: Some(info), .. }
                if peer == destination && info == packet_info
                    && bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            receiver.recv(&mut [0]).expect_err("queue is empty").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
    });
}
