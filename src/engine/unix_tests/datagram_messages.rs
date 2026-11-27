//! UDP message contracts on the readiness driver that implements them.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::net::UdpSocket;

use super::*;
#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
use crate::net::SendPacketInfo;
use crate::net::{ReceiveControl, ReceivedControl, ReceivedPacketInfo};

const BACKEND: BackendMask = core::cfg_select! {
    target_os = "linux" => BackendMask::LINUX_EPOLL,
    target_os = "freebsd" => BackendMask::BSD_KQUEUE,
    _ => BackendMask::DARWIN_KQUEUE,
};

const IPV4_PACKET_INFO: libc::c_int = core::cfg_select! {
    target_os = "freebsd" => libc::IP_RECVDSTADDR,
    _ => libc::IP_PKTINFO,
};

const MESSAGE_BACKENDS: &[BackendMask] = core::cfg_select! {
    target_os = "linux" => &[BackendMask::LINUX_IO_URING, BACKEND],
    _ => &[BACKEND],
};

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn message_sends_one_datagram_and_returns_every_segment() {
    each(MESSAGE_BACKENDS, |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let receiver = UdpSocket::bind(local).expect("receiver");
            let bind_ip = if cfg!(target_os = "freebsd") && ip.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                ip
            };
            let sender = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).expect("sender");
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
            let sender_port = sender.local_addr().expect("sender address").port();
            assert_eq!((count, peer), (4, SocketAddr::new(ip, sender_port)));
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn message_refuses_unix_datagrams_intact() {
    each(MESSAGE_BACKENDS, |engine| {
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn message_preserves_kernel_refusal_of_an_invalid_interface() {
    each(MESSAGE_BACKENDS, |engine| {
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

fn set_control_option(socket: &UdpSocket, level: libc::c_int, option: libc::c_int) {
    use std::os::fd::AsRawFd as _;

    let on = 1_i32;
    let len = libc::socklen_t::try_from(size_of_val(&on)).expect("option length");
    // SAFETY: the live UDP socket and integer option value are borrowed for this call.
    let result =
        unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, (&raw const on).cast(), len) };
    assert_eq!(result, 0);
}

#[test]
fn receive_returns_source_packet_info_and_per_segment_lengths() {
    each(MESSAGE_BACKENDS, |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let socket = UdpSocket::bind(local).expect("receive socket");
            let peer = UdpSocket::bind(local).expect("peer");
            match ip {
                IpAddr::V4(_) => set_control_option(&socket, libc::IPPROTO_IP, IPV4_PACKET_INFO),
                IpAddr::V6(_) => {
                    set_control_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO);
                }
            }
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: socket.as_fd().into(),
                    bufs: [IoBuf::new(Heap::new(1)), IoBuf::new(Heap::new(2))]
                        .into_iter()
                        .collect(),
                    control: ReceiveControl::PacketInfo,
                })
                .expect("submit before data arrives");
            assert!(engine.reap().is_none());
            assert_eq!(
                peer.send_to(b"styx", socket.local_addr().expect("local address")).expect("send"),
                4
            );
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("first").as_slice(), b"s");
            assert_eq!(bufs.last().expect("last").as_slice(), b"ty");
            assert_eq!(message.source, Some(peer.local_addr().expect("peer address")));
            assert!(message.payload_truncated);
            core::assert_matches!(
                message.control,
                ReceivedControl::Complete(Some(ReceivedPacketInfo { destination, interface }))
                    if destination == ip && interface.is_some() != (cfg!(target_os = "freebsd") && ip.is_ipv4())
            );
            assert!(engine.reap().is_none());
        }
    });
}

#[test]
fn receive_reports_control_truncation_separately_and_accepts_empty_payload() {
    each(MESSAGE_BACKENDS, |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socket = UdpSocket::bind(local).expect("receive socket");
        let peer = UdpSocket::bind(local).expect("peer");
        set_control_option(&socket, libc::IPPROTO_IP, IPV4_PACKET_INFO);
        set_control_option(&socket, libc::IPPROTO_IP, libc::IP_RECVTTL);
        for (mode, payload) in
            [(ReceiveControl::PacketInfo, b"x".as_slice()), (ReceiveControl::Ignore, b"")]
        {
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: socket.as_fd().into(),
                    bufs: [IoBuf::new(Heap::new(8))].into_iter().collect(),
                    control: mode,
                })
                .expect("receive");
            assert_eq!(
                peer.send_to(payload, socket.local_addr().expect("local address")).expect("send"),
                payload.len()
            );
            let done = only(engine);
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(payload.len()).expect("length"))
            );
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(bufs.first().expect("buffer").as_slice(), payload);
            assert_eq!(message.source, Some(peer.local_addr().expect("peer address")));
            assert!(!message.payload_truncated);
            match mode {
                ReceiveControl::PacketInfo => {
                    core::assert_matches!(message.control, ReceivedControl::Truncated(_));
                }
                ReceiveControl::Ignore => {
                    assert_eq!(message.control, ReceivedControl::NotRequested);
                }
            }
        }
    });
}

#[test]
fn canceling_a_pending_message_returns_empty_receive_buffers() {
    each(MESSAGE_BACKENDS, |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("socket");
        let pending = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [IoBuf::new(Heap::new(8))].into_iter().collect(),
                control: ReceiveControl::PacketInfo,
            })
            .expect("submit");
        assert!(engine.reap().is_none());
        let cancel = engine.cancel(pending);
        let done = only(engine);
        assert_eq!(done.cookie, cancel.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(
            done.done,
            Done::RecvMsg { bufs, message: None }
                if bufs.first().expect("buffer").is_empty()
        );
        assert!(engine.reap().is_none());
    });
}

#[test]
fn receive_refuses_queued_descriptor_rights_without_consuming_them() {
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };
    use std::io::{IoSlice, IoSliceMut};

    const CHILD: &str = "CHARON_TEST_UDP_RIGHTS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Count descriptors in a process with no concurrently running tests.
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "engine::unix_tests::datagram_messages::receive_refuses_queued_descriptor_rights_without_consuming_them",
                "--exact",
            ])
            .env(CHILD, "1")
            .status()
            .expect("isolated descriptor test");
        assert!(status.success());
        return;
    }
    each(MESSAGE_BACKENDS, |engine| {
        let (sender, socket) = std::os::unix::net::UnixDatagram::pair().expect("socket pair");
        let sent = std::fs::File::open("/dev/null").expect("descriptor");
        let rights = [sent.as_fd()];
        let mut send_storage =
            [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut send_storage);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        assert_eq!(
            sendmsg(&sender, &[IoSlice::new(b"x")], &mut control, SendFlags::empty()),
            Ok(1)
        );
        let count = || {
            let path = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
            std::fs::read_dir(path).expect("list descriptors").count()
        };
        let before = count();
        let rejected = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [IoBuf::new(Heap::new(8))].into_iter().collect(),
                control: ReceiveControl::PacketInfo,
            })
            .expect_err("ordinary receive must refuse this socket");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::RecvMsg { bufs, .. } if bufs.first().expect("buffer").is_empty()
        );
        assert_eq!(count(), before);
        assert!(engine.reap().is_none());
        let mut payload = [0];
        let mut vectors = [IoSliceMut::new(&mut payload)];
        let mut recv_storage =
            [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut received = RecvAncillaryBuffer::new(&mut recv_storage);
        let message = recvmsg(&socket, &mut vectors, &mut received, RecvFlags::DONTWAIT)
            .expect("queued datagram");
        assert_eq!(message.bytes, 1);
        assert_eq!(payload, *b"x");
        let received_count = received
            .drain()
            .filter_map(|record| {
                let RecvAncillaryMessage::ScmRights(rights) = record else {
                    return None;
                };
                Some(rights.count())
            })
            .sum::<usize>();
        assert_eq!(received_count, 1);
        assert_eq!(count(), before);
    });
}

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
                bufs: [IoBuf::new(Heap::new(8))].into_iter().collect(),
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

#[test]
fn a_copying_backend_refuses_zero_copy_message_intact() {
    each(&[BACKEND], |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        socket.set_nonblocking(true).expect("nonblocking");
        let destination = socket.local_addr().expect("destination");
        let rejected = engine
            .submit(SyscallOp::SendMsgZeroCopy {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: Some(destination),
                packet_info: None,
            })
            .expect_err("no zero-copy route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op, SyscallOp::SendMsgZeroCopy { bufs, destination: Some(addr), .. }
                if addr == destination && bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert_eq!(
            socket.recv(&mut [0]).expect_err("no copying send").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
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
