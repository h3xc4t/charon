//! UDP message contracts on the readiness driver that implements them.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::net::UdpSocket;

use super::*;
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
use crate::net::SendPacketInfo;
use crate::net::{ReceiveControl, ReceivedControl, ReceivedPacketInfo, ReceivedSegments};

const BACKEND: BackendMask = core::cfg_select! {
    target_os = "linux" => BackendMask::LINUX_EPOLL,
    bsd_dstaddr => BackendMask::BSD_KQUEUE,
    event_ports => BackendMask::SOLARIS_EVENT_PORTS,
    _ => BackendMask::DARWIN_KQUEUE,
};

const IPV4_PACKET_INFO: libc::c_int = core::cfg_select! {
    bsd_dstaddr => libc::IP_RECVDSTADDR,
    _ => libc::IP_PKTINFO,
};

/// `IP_RECVTTL` (`netinet/in.h`), which the libc crate leaves out on
/// NetBSD, OpenBSD, illumos and Solaris.
const IP_RECVTTL: libc::c_int = core::cfg_select! {
    target_os = "netbsd" => 23,
    target_os = "openbsd" => 31,
    event_ports => 0xb,
    _ => libc::IP_RECVTTL,
};
const MESSAGE_BACKENDS: &[BackendMask] = core::cfg_select! {
    target_os = "linux" => &[BackendMask::LINUX_IO_URING, BACKEND],
    _ => &[BACKEND],
};

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
#[test]
fn message_sends_one_datagram_and_returns_every_segment() {
    each(MESSAGE_BACKENDS, |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let receiver = UdpSocket::bind(local).expect("receiver");
            let bind_ip =
                if cfg!(bsd_dstaddr) && ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { ip };
            let sender = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).expect("sender");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receive timeout");
            let destination = receiver.local_addr().expect("address");
            let _ticket = engine
                .submit(SyscallOp::SendMsg {
                    target: sender.as_fd().into(),
                    bufs: [filled(b"st"), filled(b"yx")].into_iter().collect(),
                    destination: Some(destination),
                    packet_info: Some(SendPacketInfo { source: ip, interface: None }),
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time: None,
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
                    segmentation: crate::net::SendSegmentation::Socket,
                    transmit_time: None,
                })
                .expect("send empty datagram");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::SendMsg(bufs) if bufs.is_empty());
            assert_eq!(receiver.recv_from(&mut packet).expect("empty datagram").0, 0);
        }
    });
}

/// Only Linux has a per-send transmit time; elsewhere admission refuses it
/// with the request intact.
#[cfg(any(bsd_dstaddr, darwin_msg_nosignal, event_ports))]
#[test]
fn transmit_time_is_refused_off_linux() {
    each(MESSAGE_BACKENDS, |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let sender = UdpSocket::bind(local).expect("sender");
        let rejected = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                destination: Some(sender.local_addr().expect("address")),
                packet_info: None,
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: Some(Duration::ZERO),
            })
            .expect_err("no transmit time");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::SendMsg { bufs, transmit_time: Some(_), .. }
                if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
    });
}

/// Only Linux has a socket error queue: the receive is refused before
/// receipt with its buffers intact.
#[cfg(not(target_os = "linux"))]
#[test]
fn transmit_timestamps_are_refused_off_linux() {
    each(MESSAGE_BACKENDS, |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("socket");
        let rejected = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [filled(b"untouched")].into_iter().collect(),
                control: ReceiveControl::TransmitTimestamps,
            })
            .expect_err("no error queue");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::RecvMsg { bufs, .. } if bufs.first().expect("buffer").as_slice() == b"untouched"
        );
        assert!(engine.reap().is_none());
    });
}

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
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
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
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

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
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
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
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

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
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
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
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

fn set_control_option(socket: &UdpSocket, level: libc::c_int, option: libc::c_int) {
    set_control_value(socket, level, option, 1);
}

fn set_control_value(socket: &UdpSocket, level: libc::c_int, option: libc::c_int, value: i32) {
    use std::os::fd::AsRawFd as _;

    let len = libc::socklen_t::try_from(size_of_val(&value)).expect("option length");
    // SAFETY: the live UDP socket and integer option value are borrowed for this call.
    let result = unsafe {
        libc::setsockopt(socket.as_raw_fd(), level, option, (&raw const value).cast(), len)
    };
    assert_eq!(result, 0);
}

/// Reads an integer socket option.
fn control_value(socket: &UdpSocket, level: libc::c_int, option: libc::c_int) -> i32 {
    use std::os::fd::AsRawFd as _;

    let mut value = 0_i32;
    let mut len = libc::socklen_t::try_from(size_of_val(&value)).expect("option length");
    // SAFETY: the live UDP socket, the integer and its length are borrowed for this call.
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), level, option, (&raw mut value).cast(), &raw mut len)
    };
    assert_eq!(result, 0);
    value
}

/// IPv4 receive records that, beside packet info, overflow the control
/// buffer, which holds packet info, a segment size, a timestamp, a hop
/// limit and a traffic class. Measured on each system's loopback.
const OVERFLOWING_RECORDS: &[(libc::c_int, libc::c_int, i32)] = core::cfg_select! {
    target_os = "linux" => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, libc::IP_RECVTOS, 1),
        (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1),
        // A second, `SCM_TIMESTAMPING` software receive record.
        (
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPING,
            (libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE).cast_signed(),
        ),
    ],
    target_os = "freebsd" => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, libc::IP_RECVTOS, 1),
        (libc::IPPROTO_IP, libc::IP_RECVIF, 1),
        (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1),
        (libc::SOL_SOCKET, libc::SO_BINTIME, 1),
    ],
    target_os = "netbsd" => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, libc::IP_RECVIF, 1),
        (libc::IPPROTO_IP, libc::IP_RECVPKTINFO, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1),
    ],
    target_os = "openbsd" => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, libc::IP_RECVIF, 1),
        // `IP_RECVDSTPORT` (`netinet/in.h`), which libc leaves out.
        (libc::IPPROTO_IP, 33, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1),
    ],
    // `IP_RECVTOS` and `IP_RECVIF` (`netinet/in.h`), which libc leaves out.
    event_ports => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, 0xc, 1),
        (libc::IPPROTO_IP, 0x9, 1),
        (libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1),
    ],
    _ => &[
        (libc::IPPROTO_IP, IP_RECVTTL, 1),
        (libc::IPPROTO_IP, libc::IP_RECVTOS, 1),
        (libc::IPPROTO_IP, libc::IP_RECVIF, 1),
        (libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1),
        (libc::SOL_SOCKET, libc::SO_TIMESTAMP_MONOTONIC, 1),
    ],
};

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
                    bufs: [IoBuf::try_heap(1).expect("heap"), IoBuf::try_heap(2).expect("heap")]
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
                    if destination == ip && interface.is_some() != (cfg!(bsd_dstaddr) && ip.is_ipv4())
            );
            assert!(engine.reap().is_none());
        }
    });
}

/// NetBSD and OpenBSD report no IPv4 TOS byte.
const IPV4_TRAFFIC_CLASS: bool = !cfg!(any(target_os = "netbsd", target_os = "openbsd"));

/// `SocketFlags::RECV_HOP_LIMIT`, `RECV_TRAFFIC_CLASS` and `RX_TIMESTAMP`
/// report the datagram's hop limit, traffic class and software receive
/// time, whatever `ReceiveControl` says; without them, none.
#[test]
fn receive_reports_hop_limit_traffic_class_and_time_only_when_enabled() {
    use crate::options::{SocketFlags, SocketSetup};

    each(MESSAGE_BACKENDS, |engine| {
        for (ip, enabled) in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]
            .into_iter()
            .flat_map(|ip| [(ip, true), (ip, false)])
        {
            let local = SocketAddr::new(ip, 0);
            let socket = UdpSocket::bind(local).expect("receive socket");
            let peer = UdpSocket::bind(local).expect("peer");
            let class = ip.is_ipv6() || IPV4_TRAFFIC_CLASS;
            let (level, option) = match ip {
                IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_TOS),
                IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
            };
            set_control_value(&peer, level, option, 0x2e);
            // illumos has other defaults.
            let (level, option) = match ip {
                IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_TTL),
                IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
            };
            set_control_value(&peer, level, option, 64);
            if enabled && cfg!(event_ports) {
                // No typed socket options there: `netinet/in.h`'s
                // `IP_RECVTOS` and `IPV6_RECVHOPLIMIT`.
                let (level, options) = match ip {
                    IpAddr::V4(_) => (libc::IPPROTO_IP, [IP_RECVTTL, 0xc]),
                    IpAddr::V6(_) => (libc::IPPROTO_IPV6, [0x13, libc::IPV6_RECVTCLASS]),
                };
                for option in options {
                    set_control_option(&socket, level, option);
                }
                set_control_option(&socket, libc::SOL_SOCKET, libc::SO_TIMESTAMP);
            } else if enabled {
                let mut setup = SocketSetup::default();
                setup.common.flags = SocketFlags::RECV_HOP_LIMIT
                    | SocketFlags::RECV_TRAFFIC_CLASS
                    | SocketFlags::RX_TIMESTAMP;
                if !class {
                    let refused = crate::options::apply_socket(socket.as_fd(), &setup)
                        .expect_err("no IPv4 TOS record");
                    assert_eq!(refused.kind(), ErrorKind::Unsupported);
                    // Refused before any option was set.
                    assert_eq!(control_value(&socket, libc::IPPROTO_IP, IP_RECVTTL), 0);
                    assert_eq!(control_value(&socket, libc::SOL_SOCKET, libc::SO_TIMESTAMP), 0);
                    setup.common.flags.remove(SocketFlags::RECV_TRAFFIC_CLASS);
                }
                crate::options::apply_socket(socket.as_fd(), &setup).expect("receive records");
            }
            let epoch = std::time::SystemTime::UNIX_EPOCH;
            let before = epoch.elapsed().expect("clock after epoch");
            assert_eq!(
                peer.send_to(b"obol", socket.local_addr().expect("address")).expect("send"),
                4
            );
            let after = epoch.elapsed().expect("clock after epoch");
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: socket.as_fd().into(),
                    bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
                    control: ReceiveControl::Ignore,
                })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            let Done::RecvMsg { message: Some(message), .. } = done.done else {
                panic!("receive completion");
            };
            assert_eq!(message.control, ReceivedControl::NotRequested);
            if !enabled {
                assert_eq!(
                    (message.hop_limit, message.traffic_class, message.timestamp),
                    (None, None, None)
                );
                continue;
            }
            assert_eq!(message.hop_limit, Some(64), "{ip}");
            assert_eq!(message.traffic_class, class.then_some(0x2e), "{ip}");
            let time = message.timestamp.expect("an enabled socket reports its receive time");
            let slack = Duration::from_millis(50);
            assert!(
                time + slack >= before && time <= after + slack,
                "{time:?} outside {before:?}..{after:?}"
            );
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
        for &(level, option, value) in OVERFLOWING_RECORDS {
            set_control_value(&socket, level, option, value);
        }
        // Overflowing control data can hide a segment size where the
        // kernel coalesces.
        let segments = if cfg!(target_os = "linux") {
            ReceivedSegments::Unknown
        } else {
            ReceivedSegments::Single
        };
        for (mode, payload) in
            [(ReceiveControl::PacketInfo, b"x".as_slice()), (ReceiveControl::Ignore, b"")]
        {
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: socket.as_fd().into(),
                    bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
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
            assert_eq!(message.segments, segments);
            match mode {
                ReceiveControl::PacketInfo | ReceiveControl::TransmitTimestamps => {
                    core::assert_matches!(message.control, ReceivedControl::Truncated(_));
                }
                ReceiveControl::Ignore => {
                    assert_eq!(message.control, ReceivedControl::NotRequested);
                }
            }
        }
    });
}

/// Coalescing is opportunistic, so this checks the rebuilt datagram
/// sequence rather than that a segment size arrived.
#[cfg(target_os = "linux")]
#[test]
fn coalesced_receive_splits_back_into_the_sent_datagrams() {
    each(MESSAGE_BACKENDS, |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socket = UdpSocket::bind(local).expect("receive socket");
        let payload = send_segmented(&socket, 350);

        let mut datagrams = Vec::new();
        while datagrams.iter().map(Vec::len).sum::<usize>() < payload.len() {
            let _ticket = engine
                .submit(SyscallOp::RecvMsg {
                    target: socket.as_fd().into(),
                    bufs: [IoBuf::try_heap(4096).expect("heap")].into_iter().collect(),
                    control: ReceiveControl::Ignore,
                })
                .expect("receive");
            let done = only(engine);
            let TerminalOutcome::Completed(bytes) = done.outcome else { panic!("receive outcome") };
            let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                panic!("receive completion");
            };
            assert!(!message.payload_truncated);
            let data = bufs.first().expect("buffer").as_slice();
            for range in message.datagrams(bytes).expect("known boundaries") {
                let to_usize = |n| usize::try_from(n).expect("offset");
                let range = to_usize(range.start)..to_usize(range.end);
                datagrams.push(data.get(range).expect("in bounds").to_vec());
            }
        }
        let expected: Vec<&[u8]> = payload.chunks(100).collect();
        assert_eq!(datagrams, expected);
        assert!(engine.reap().is_none());
    });
}

/// Enables `UDP_GRO` on `socket` and sends it `len` bytes from a fresh
/// peer as one `UDP_SEGMENT` send of 100-byte datagrams.
#[cfg(target_os = "linux")]
fn send_segmented(socket: &UdpSocket, len: u32) -> Vec<u8> {
    use std::os::fd::AsRawFd as _;

    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("peer");
    set_control_option(socket, libc::SOL_UDP, libc::UDP_GRO);
    let size = 100_i32;
    let option_len = libc::socklen_t::try_from(size_of_val(&size)).expect("option length");
    // SAFETY: the live UDP socket and integer option value are borrowed for this call.
    let result = unsafe {
        libc::setsockopt(
            peer.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const size).cast(),
            option_len,
        )
    };
    assert_eq!(result, 0);
    let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).expect("byte")).collect();
    let target = socket.local_addr().expect("local address");
    assert_eq!(peer.send_to(&payload, target).expect("segmented send"), payload.len());
    payload
}

/// Loopback keeps a `UDP_SEGMENT` send whole for a `UDP_GRO` receiver, so
/// a short buffer truncates the batch: the last range is cut short and the
/// rest of the batch is gone with the same receive.
#[cfg(target_os = "linux")]
#[test]
fn truncated_coalesced_receive_cuts_the_last_datagram_and_drops_the_rest() {
    each(MESSAGE_BACKENDS, |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receive socket");
        let payload = send_segmented(&socket, 350);

        let _ticket = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [IoBuf::try_heap(150).expect("heap")].into_iter().collect(),
                control: ReceiveControl::Ignore,
            })
            .expect("receive");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(150));
        let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
            panic!("receive completion");
        };
        assert!(message.payload_truncated);
        let size = core::num::NonZeroU16::new(100).expect("nonzero");
        assert_eq!(message.segments, ReceivedSegments::Coalesced(size));
        let ranges: Vec<_> = message.datagrams(150).expect("known boundaries").collect();
        assert_eq!(ranges, [0..100, 100..150]);
        assert_eq!(bufs.first().expect("buffer").as_slice(), payload.get(..150).expect("prefix"));

        socket.set_nonblocking(true).expect("nonblocking");
        let error = socket.recv(&mut [0; 512]).expect_err("batch consumed");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert!(engine.reap().is_none());
    });
}

#[test]
fn canceling_a_pending_message_returns_empty_receive_buffers() {
    each(MESSAGE_BACKENDS, |engine| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("socket");
        let pending = engine
            .submit(SyscallOp::RecvMsg {
                target: socket.as_fd().into(),
                bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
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
                bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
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

#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
#[test]
fn copying_zero_copy_message_preserves_segments_and_metadata() {
    for (backend, quirks) in [
        (BACKEND, Quirks::COPY_ZERO_COPY_SEND),
        (POOL, Quirks::COPY_ZERO_COPY_SEND | Quirks::POOL_MAY_WAIT),
    ] {
        // The pool sends no datagrams on illumos.
        if cfg!(event_ports) && backend == POOL {
            continue;
        }
        let config = config(backend).with_quirks(quirks);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
            let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            let ticket = engine.submit(SyscallOp::SendMsgZeroCopy {
                target: sender.as_fd().into(),
                bufs: [filled(b"st"), filled(b"yx")].into_iter().collect(),
                destination: Some(receiver.local_addr().expect("address")),
                packet_info: None,
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
            }).expect("send");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::SendMsgZeroCopy(bufs) if bufs.len() == 2 && bufs.first().expect("first").as_slice() == b"st" && bufs.last().expect("last").as_slice() == b"yx");
            let mut out = [0; 8];
            assert_eq!(receiver.recv(&mut out).expect("datagram"), 4);
            assert_eq!(out.get(..4), Some(b"styx".as_slice()));
            assert!(engine.wait().expect("wait").is_none());
        }).expect("engine");
    }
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
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: None,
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
#[path = "../../linux/engine/datagram_messages.rs"]
mod linux;

#[cfg(target_os = "freebsd")]
#[path = "../../freebsd/engine/datagram_messages.rs"]
mod freebsd;

/// Linux splits an offloaded send into datagrams of the requested size, with
/// a packet-info record beside the segment record. Other Unix targets refuse
/// it before sending, returning the operation intact.
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
#[test]
fn offloaded_send_splits_on_linux_and_is_refused_elsewhere() {
    use crate::net::SendSegmentation;

    let size = core::num::NonZeroU16::new(3).expect("nonzero");
    each(MESSAGE_BACKENDS, |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let receiver = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("receiver");
            let sender = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("sender");
            receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
            let destination = receiver.local_addr().expect("address");
            let op = SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"abcd"), filled(b"efg")].into_iter().collect(),
                destination: Some(destination),
                packet_info: Some(SendPacketInfo { source: ip, interface: None }),
                segmentation: SendSegmentation::Offload(size),
                transmit_time: None,
            };
            if !cfg!(target_os = "linux") {
                let rejected = engine.submit(op).expect_err("no per-send segment size");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::SendMsg { segmentation: SendSegmentation::Offload(s), .. } if s == size
                );
                receiver.set_nonblocking(true).expect("nonblocking");
                let error = receiver.recv(&mut [0]).expect_err("nothing sent");
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                continue;
            }
            let _ticket = engine.submit(op).expect("offloaded send");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(7));
            let mut bytes = [0; 8];
            for expected in [b"abc".as_slice(), b"def", b"g"] {
                let (n, peer) = receiver.recv_from(&mut bytes).expect("one segment");
                assert_eq!(bytes.get(..n), Some(expected));
                assert_eq!(peer, sender.local_addr().expect("sender address"));
            }
        }
    });
}

/// More segments than the kernel allows fail the whole send: nothing arrives.
#[cfg(target_os = "linux")]
#[test]
fn offloaded_send_beyond_the_segment_limit_sends_nothing() {
    let size = core::num::NonZeroU16::new(1).expect("nonzero");
    each(MESSAGE_BACKENDS, |engine| {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        receiver.set_nonblocking(true).expect("nonblocking");
        let mut payload = IoBuf::try_heap(1024).expect("heap");
        payload.fill_from(&[7; 1024]);
        let _ticket = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [payload].into_iter().collect(),
                destination: Some(receiver.local_addr().expect("address")),
                packet_info: None,
                segmentation: crate::net::SendSegmentation::Offload(size),
                transmit_time: None,
            })
            .expect("submit");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { ref error, .. } if error.kind() == ErrorKind::InvalidInput
        );
        let error = receiver.recv(&mut [0]).expect_err("nothing sent");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    });
}
