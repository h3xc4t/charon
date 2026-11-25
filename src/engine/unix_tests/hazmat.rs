//! `charon::hazmat` (T3): `RawIoctl` and `fcntl(2)` commands outside the
//! table run only on the pool, on a registered target, with Q11.

use super::*;

use crate::hazmat;
use crate::op::{FcntlCall, RawArg};
use core::ptr::NonNull;
use std::io::Write as _;

const UNKNOWN: libc::c_int = 0x7fff_0000;

fn hazmat_engines(test: impl Fn(&mut Engine<'_, Heap>)) {
    for backends in ALL {
        let config = config(backends).with_quirks(Quirks::RAW_CONTROL_MAY_BLOCK);
        Engine::scope(&PCB, &config, |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

/// `FIONREAD` counts the bytes waiting on a socket.
#[test]
fn ioctl_requests_run_on_the_pool_with_the_opt_in() {
    each(&ALL, |engine| {
        assert!(!engine.supports(SyscallOpKind::RawIoctl));
        let (_left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let id = engine.register(right).expect("register");
        // SAFETY: no pointer argument.
        let call = unsafe { hazmat::ioctl(libc::FIONREAD, RawArg::Void) };
        let rejected =
            engine.submit(SyscallOp::RawIoctl { target: id.into(), call }).expect_err("refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
    hazmat_engines(|engine| {
        assert!(engine.supports(SyscallOpKind::RawIoctl));
        let (mut left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        left.write_all(b"styx").expect("write");
        let id = engine.register(right).expect("register");
        let mut waiting: libc::c_int = 0;
        let arg = RawArg::Ptr(NonNull::from(&mut waiting).cast());
        // SAFETY: `FIONREAD` writes one `int`, and `waiting` lives, unread,
        // until the completion below.
        let call = unsafe { hazmat::ioctl(libc::FIONREAD, arg) };
        let _ticket =
            engine.submit(SyscallOp::RawIoctl { target: id.into(), call }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::RawIoctl);
        assert_eq!(waiting, 4);
    });
}

/// A command outside the table: refused without the caller's word or
/// without Q11, run (and failed by the kernel) with both.
#[test]
fn unknown_fcntl_commands_need_the_word_and_the_opt_in() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        // SAFETY: the kernel rejects the command without reading anything.
        let call = unsafe { hazmat::unchecked_fcntl(FcntlCall::void(UNKNOWN)) };
        let rejected =
            engine.submit(SyscallOp::RawFcntl { target: id.into(), call }).expect_err("refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported, "taken to wait");
    });
    hazmat_engines(|engine| {
        let file = scratch_file();
        // Negative control: without the word, the table refuses it.
        let call = FcntlCall::void(UNKNOWN);
        let borrowed = TargetDescriptor::Borrowed(file.as_fd());
        let rejected =
            engine.submit(SyscallOp::RawFcntl { target: borrowed, call }).expect_err("refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let id = engine.register(file).expect("register");
        // SAFETY: as above.
        let call = unsafe { hazmat::unchecked_fcntl(FcntlCall::void(UNKNOWN)) };
        let _ticket =
            engine.submit(SyscallOp::RawFcntl { target: id.into(), call }).expect("submit");
        let TerminalOutcome::Failed { error, .. } = only(engine).outcome else { panic!("ran") };
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    });
}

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
        let supports_wide = matches!(&engine.primary, Primary::Uring(driver) if driver.wide_commands());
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
