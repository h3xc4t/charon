//! UDP message contracts on the readiness driver that implements them.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::net::UdpSocket;

use super::*;
use crate::net::SendPacketInfo;

const BACKEND: BackendMask = core::cfg_select! {
    target_os = "linux" => BackendMask::LINUX_EPOLL,
    _ => BackendMask::DARWIN_KQUEUE,
};

#[test]
fn message_sends_one_datagram_and_returns_every_segment() {
    each(&[BACKEND], |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let receiver = UdpSocket::bind(local).expect("receiver");
            let sender = UdpSocket::bind(local).expect("sender");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receive timeout");
            let destination = receiver.local_addr().expect("address");
            let _ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: sender.as_fd().into(),
                    bufs: [filled(b"st"), filled(b"yx")].into_iter().collect(),
                    destination: Some(destination),
                    packet_info: Some(SendPacketInfo { source: ip, interface: None }),
                })
                .expect("send datagram");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let Done::SendMsg(bufs) = done.done else { panic!("send completion") };
            assert_eq!(bufs.len(), 2);
            assert_eq!(bufs.first().expect("first").as_slice(), b"st");
            assert_eq!(bufs.last().expect("last").as_slice(), b"yx");

            let mut packet = [0; 8];
            let (count, peer) = receiver.recv_from(&mut packet).expect("receive payload");
            assert_eq!((count, peer), (4, sender.local_addr().expect("sender address")));
            assert_eq!(packet.get(..count), Some(b"styx".as_slice()));

            sender.connect(destination).expect("connect");
            let _ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: sender.as_fd().into(),
                    bufs: heapless::Vec::new(),
                    destination: None,
                    packet_info: None,
                })
                .expect("send empty datagram");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::SendMsg(bufs) if bufs.is_empty());
            assert_eq!(receiver.recv_from(&mut packet).expect("empty datagram").0, 0);
        }
    });
}

#[test]
fn message_refuses_unix_datagrams_intact() {
    each(&[BACKEND], |engine| {
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().expect("socket pair");
        receiver.set_nonblocking(true).expect("nonblocking");
        let rejected = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: None,
                packet_info: None,
            })
            .expect_err("unsupported socket");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::SendMsg { bufs, destination: None, packet_info: None, .. }
                if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            receiver.recv(&mut [0]).expect_err("queue is empty").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
    });
}

#[test]
fn canceling_message_before_readiness_returns_the_payload_without_sending() {
    each(&[BACKEND], |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let receiver = UdpSocket::bind(local).expect("receiver");
        let sender = UdpSocket::bind(local).expect("sender");
        receiver.set_nonblocking(true).expect("nonblocking");
        let pending = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: Some(receiver.local_addr().expect("address")),
                packet_info: None,
            })
            .expect("submit");
        let _cancel = engine.cancel(pending);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(
            done.done,
            Done::SendMsg(bufs) if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            receiver.recv(&mut [0]).expect_err("queue is empty").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
    });
}

#[test]
fn message_preserves_kernel_refusal_of_an_invalid_interface() {
    each(&[BACKEND], |engine| {
        let local = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0);
        let receiver = UdpSocket::bind(local).expect("receiver");
        let sender = UdpSocket::bind(local).expect("sender");
        receiver.set_nonblocking(true).expect("nonblocking");
        let _ticket = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: Some(receiver.local_addr().expect("address")),
                packet_info: Some(SendPacketInfo {
                    source: local.ip(),
                    interface: core::num::NonZeroU32::new(u32::MAX),
                }),
            })
            .expect("submit");
        let done = only(engine);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        core::assert_matches!(
            done.done,
            Done::SendMsg(bufs) if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            receiver.recv(&mut [0]).expect_err("queue is empty").kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
}
