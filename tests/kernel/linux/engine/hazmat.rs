use super::*;

/// `SOCKET_URING_OP_SIOCINQ` (`cmd_op` 0, `include/uapi/linux/io_uring.h`,
/// Linux 6.7): the size of the next datagram waiting on a UDP socket. The
/// attached buffer comes back unchanged; other primaries refuse.
#[cfg(target_os = "linux")]
#[test]
fn uring_commands_reach_the_driver() {
    const SIOCINQ: u32 = 0;
    each(&[URING], |engine| {
        assert!(engine.supports(SyscallOpKind::RawUringCmd));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().expect("address");
        socket.send_to(b"styx", address).expect("send");
        // SAFETY: `SIOCINQ` names no memory.
        let cmd = unsafe { hazmat::uring_cmd(SIOCINQ, [0; 16]) };
        let op = SyscallOp::RawUringCmd {
            target: socket.as_fd().into(),
            cmd,
            buf: Some(filled(b"obol")),
        };
        let _ticket = engine.submit(op).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::RawUringCmd(Some(ref buf)) if buf.as_slice() == b"obol");
        // An uninitialised tail would reach the driver: refused intact.
        let mut partial = IoBuf::try_heap(8).expect("heap");
        partial.fill_from(b"obol");
        // SAFETY: as above.
        let cmd = unsafe { hazmat::uring_cmd(SIOCINQ, [0; 16]) };
        let op = SyscallOp::RawUringCmd { target: socket.as_fd().into(), cmd, buf: Some(partial) };
        let rejected = engine.submit(op).expect_err("partly initialised");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(
            rejected.op,
            SyscallOp::RawUringCmd { buf: Some(ref buf), .. } if buf.as_slice() == b"obol"
        );
    });
    each(&[EPOLL, POOL], |engine| {
        assert!(!engine.supports(SyscallOpKind::RawUringCmd));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        // SAFETY: as above.
        let cmd = unsafe { hazmat::uring_cmd(SIOCINQ, [0; 16]) };
        let op = SyscallOp::RawUringCmd {
            target: socket.as_fd().into(),
            cmd,
            buf: Some(filled(b"obol")),
        };
        let rejected = engine.submit(op).expect_err("io_uring only");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(
            rejected.op,
            SyscallOp::RawUringCmd { buf: Some(ref buf), .. } if buf.as_slice() == b"obol"
        );
    });
}

/// The socket command is read-only and works with either SQE width.
#[cfg(target_os = "linux")]
#[test]
fn uring_mixed_width_commands_keep_their_own_completions() {
    let config = config(URING).with_ring_entries(4);
    Engine::scope(&PCB, &config, |engine| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket.send_to(b"styx", socket.local_addr().expect("address")).expect("send");
        let id = engine.register(socket).expect("register");
        let supports_wide = matches!(engine.drivers.primary(), Primary::Uring(driver) if driver.wide_commands());
        // Repeatedly mix widths so an extended entry needs padding at ring wrap.
        for turn in 0..12 {
            // SAFETY: SOCKET_URING_OP_SIOCINQ names no memory.
            let cmd = unsafe { hazmat::uring_cmd128(0, [0; 80]) };
            let op = SyscallOp::RawUringCmd { target: id.into(), cmd, buf: Some(filled(b"obol")) };
            let submission = if turn & 1 == 0 { engine.queue(op) } else { engine.submit(op) };
            match submission {
                Ok(ticket) => {
                    assert!(supports_wide);
                    let cookie = ticket.cookie();
                    if turn == 0 {
                        let _canceling = engine.cancel(ticket);
                    }
                    let done = only(engine);
                    assert_eq!(done.cookie, cookie);
                    if turn == 0 {
                        core::assert_matches!(done.outcome, TerminalOutcome::Completed(4)
                            | TerminalOutcome::Canceled(CancelEffect::Uncertain));
                    } else {
                        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                    }
                    core::assert_matches!(done.done, Done::RawUringCmd(Some(ref buf)) if buf.as_slice() == b"obol");
                }
                Err(rejected) => {
                    assert!(!supports_wide);
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                    core::assert_matches!(rejected.op, SyscallOp::RawUringCmd { buf: Some(ref buf), .. } if buf.as_slice() == b"obol");
                    assert_eq!(engine.in_flight(), 0);
                    return;
                }
            }
            // SAFETY: same read-only socket command, using the original width.
            let cmd = unsafe { hazmat::uring_cmd(0, [0; 16]) };
            let ticket = engine
                .submit(SyscallOp::RawUringCmd { target: id.into(), cmd, buf: None })
                .expect("submit short command");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        }
        assert!(engine.wait().expect("wait").is_none());
        // SAFETY: same read-only socket command, drained by Engine::scope.
        let cmd = unsafe { hazmat::uring_cmd128(0, [0; 80]) };
        let _drain = engine.queue(SyscallOp::RawUringCmd {
            target: id.into(), cmd, buf: Some(filled(b"drain")),
        }).expect("queue for teardown");
    }).expect("engine");
}
