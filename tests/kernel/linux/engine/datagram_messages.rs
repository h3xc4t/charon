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
                transmit_time: None,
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
                    transmit_time: None,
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

/// With `LinuxFlags::TX_TIMESTAMP`, each send queues a software transmit
/// timestamp on the error queue. A `TransmitTimestamps` receive submitted
/// before the send waits for it (`POLLERR`, not `POLLIN`), copies no
/// payload and reports the send counter, the stage and the time.
#[test]
fn transmit_timestamps_report_each_send_from_the_error_queue() {
    use crate::net::{TransmitReport, TransmitStage};
    use crate::options::linux::LinuxFlags;

    each(MESSAGE_BACKENDS, |engine| {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let local = SocketAddr::new(ip, 0);
            let receiver = UdpSocket::bind(local).expect("receiver");
            let sender = UdpSocket::bind(local).expect("sender");
            let mut setup = SocketSetup::default();
            setup.linux.flags = LinuxFlags::TX_TIMESTAMP;
            crate::options::apply_socket(sender.as_fd(), &setup).expect("transmit timestamps");
            let receive = || SyscallOp::RecvMsg {
                target: sender.as_fd().into(),
                bufs: [IoBuf::try_heap(8).expect("heap")].into_iter().collect(),
                control: ReceiveControl::TransmitTimestamps,
            };
            let _ticket = engine.submit(receive()).expect("submit before the send");
            assert!(engine.reap().is_none());
            let destination = receiver.local_addr().expect("address");
            let epoch = std::time::SystemTime::UNIX_EPOCH;
            let before = epoch.elapsed().expect("clock after epoch");
            for payload in [b"first".as_slice(), b"second"] {
                assert_eq!(sender.send_to(payload, destination).expect("send"), payload.len());
            }
            let after = epoch.elapsed().expect("clock after epoch");
            for id in [0, 1] {
                if id == 1 {
                    let _ticket = engine.submit(receive()).expect("submit after the send");
                }
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{ip}");
                let Done::RecvMsg { bufs, message: Some(message) } = done.done else {
                    panic!("receive completion");
                };
                assert_eq!(bufs.first().expect("buffer").as_slice(), b"");
                assert_eq!(message.control, ReceivedControl::Complete(None));
                assert_eq!(
                    message.transmit,
                    Some(TransmitReport { id, stage: TransmitStage::Sent })
                );
                let time = message.timestamp.expect("a software transmit time");
                let slack = Duration::from_millis(50);
                assert!(
                    time + slack >= before && time <= after + slack,
                    "{time:?} outside {before:?}..{after:?}"
                );
            }
            // The datagrams themselves arrive unchanged.
            let mut bytes = [0; 8];
            assert_eq!(receiver.recv(&mut bytes).expect("first datagram"), 5);
            assert!(engine.reap().is_none());
        }
    });
}

/// A transmit time needs `SO_TXTIME`: without it the kernel refuses the
/// send and nothing leaves; with it the datagram is sent. A time past
/// `u64::MAX` nanoseconds is refused at admission.
#[test]
fn transmit_time_needs_so_txtime() {
    each(MESSAGE_BACKENDS, |engine| {
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let receiver = UdpSocket::bind(local).expect("receiver");
        receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receive timeout");
        let destination = receiver.local_addr().expect("address");
        let sender = UdpSocket::bind(local).expect("sender");
        let send_at = |time| SyscallOp::SendMsg {
            target: sender.as_fd().into(),
            bufs: [filled(b"lethe")].into_iter().collect(),
            destination: Some(destination),
            packet_info: None,
            segmentation: crate::net::SendSegmentation::Socket,
            transmit_time: Some(time),
        };
        let send = || send_at(Duration::ZERO);
        // A time past u64::MAX nanoseconds is refused before sending.
        let rejected = engine.submit(send_at(Duration::MAX)).expect_err("time out of range");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(
            rejected.op,
            SyscallOp::SendMsg { transmit_time: Some(Duration::MAX), .. }
        );
        let _ticket = engine.submit(send()).expect("submit");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { ref error, .. } if error.kind() == ErrorKind::InvalidInput
        );
        receiver.set_nonblocking(true).expect("nonblocking");
        let error = receiver.recv(&mut [0]).expect_err("nothing sent");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        receiver.set_nonblocking(false).expect("blocking");

        let config = libc::sock_txtime { clockid: libc::CLOCK_MONOTONIC, flags: 0 };
        let len = libc::socklen_t::try_from(size_of_val(&config)).expect("option length");
        // SAFETY: the live socket and the sock_txtime value are borrowed for this call.
        let result = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&sender),
                libc::SOL_SOCKET,
                libc::SO_TXTIME,
                (&raw const config).cast(),
                len,
            )
        };
        assert_eq!(result, 0);
        let _ticket = engine.submit(send()).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
        let mut buf = [0; 8];
        assert_eq!(receiver.recv(&mut buf).expect("datagram"), 5);
        assert_eq!(&buf[..5], b"lethe");
    });
}

/// Schedules a datagram through a real software ETF qdisc. Its destination
/// lives in another network namespace so the local delivery path cannot
/// bypass the qdisc. See the native kernel verification checklist.
#[test]
#[ignore = "requires a disposable ETF veth pair and network namespace"]
fn transmit_time_is_paced_by_etf() {
    fn tai() -> Duration {
        let now = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Tai)
            .expect("CLOCK_TAI");
        Duration::new(
            u64::try_from(now.tv_sec).expect("positive seconds"),
            u32::try_from(now.tv_nsec).expect("nanoseconds"),
        )
    }

    let namespace = std::env::var_os("CHARON_TEST_ETF_NETNS").expect("peer namespace path");
    let namespace = std::fs::File::open(namespace).expect("network namespace");
    let local = Ipv4Addr::new(192, 0, 2, 1);
    let peer = Ipv4Addr::new(192, 0, 2, 2);

    // A socket retains its network namespace after the creating thread exits.
    let receiver = thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, || {
                // SAFETY: this new thread owns the live network namespace
                // descriptor. Only the thread's network namespace changes.
                let result = unsafe {
                    libc::setns(std::os::fd::AsRawFd::as_raw_fd(&namespace), libc::CLONE_NEWNET)
                };
                assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
                UdpSocket::bind((peer, 0)).expect("peer socket")
            })
            .expect("peer thread")
            .join()
            .expect("peer socket")
    });
    receiver.set_read_timeout(Some(Duration::from_secs(3))).expect("receive timeout");
    let destination = receiver.local_addr().expect("peer address");

    each(MESSAGE_BACKENDS, |engine| {
        let sender = UdpSocket::bind((local, 0)).expect("sender");
        let config = libc::sock_txtime { clockid: libc::CLOCK_TAI, flags: 0 };
        let len = libc::socklen_t::try_from(size_of_val(&config)).expect("option length");
        // SAFETY: the live socket and configuration are borrowed for this call.
        let result = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&sender),
                libc::SOL_SOCKET,
                libc::SO_TXTIME,
                (&raw const config).cast(),
                len,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());

        let deadline = tai().checked_add(Duration::from_secs(1)).expect("future transmit time");
        let ticket = engine
            .submit(SyscallOp::SendMsg {
                target: sender.as_fd().into(),
                bufs: [filled(b"lethe")].into_iter().collect(),
                destination: Some(destination),
                packet_info: None,
                segmentation: crate::net::SendSegmentation::Socket,
                transmit_time: Some(deadline),
            })
            .expect("queued send");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        assert!(tai() + Duration::from_millis(200) < deadline, "send queued before transmit time");

        receiver.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            receiver.recv(&mut [0]).expect_err("not yet transmitted").kind(),
            std::io::ErrorKind::WouldBlock
        );
        receiver.set_nonblocking(false).expect("blocking");
        let mut bytes = [0; 8];
        let stop = Instant::now() + Duration::from_secs(3);
        loop {
            let result = receiver.recv(&mut bytes);
            if result.as_ref().is_err_and(|error| error.kind() == std::io::ErrorKind::Interrupted)
                && Instant::now() < stop
            {
                continue;
            }
            assert_eq!(result.expect("scheduled datagram"), 5);
            break;
        }
        assert_eq!(&bytes[..5], b"lethe");
        // ETF dequeues at timestamp minus delta (100 ms allows for VM scheduling jitter).
        assert!(tai() + Duration::from_millis(110) >= deadline, "datagram transmitted early");
    });
}
