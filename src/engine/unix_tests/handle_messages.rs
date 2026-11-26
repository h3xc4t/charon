#![expect(clippy::panic, reason = "test rejects unexpected terminal payloads")]

use core::mem::MaybeUninit;
use std::io::{IoSliceMut, Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixStream};

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

use super::*;
use crate::op::{HandleList, MAX_HANDLES};

const ROUTE: BackendMask = core::cfg_select! {
    target_os = "linux" => BackendMask::LINUX_EPOLL,
    target_os = "freebsd" => BackendMask::BSD_KQUEUE,
    _ => BackendMask::DARWIN_KQUEUE,
};

fn receive_rights(socket: &impl AsFd) -> (u8, HandleList) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut marker = [0_u8];
    let received = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut marker)],
        &mut control,
        RecvFlags::DONTWAIT,
    )
    .expect("receive the pending descriptor message");
    assert_eq!(received.bytes, 1);
    assert!(!received.flags.contains(rustix::net::ReturnFlags::CTRUNC));
    let Some(RecvAncillaryMessage::ScmRights(descriptors)) = control.drain().next() else {
        panic!("expected descriptors");
    };
    (marker[0], descriptors.collect())
}

fn transfers_two_rights(sender: &impl AsFd, receiver: &impl AsFd) {
    each(&[ROUTE], |engine| {
        let (first, mut first_writer) = std::io::pipe().expect("first pipe");
        let (second, mut second_writer) = std::io::pipe().expect("second pipe");
        let handles = [OwnedFd::from(first), OwnedFd::from(second)].into_iter().collect();
        let _ticket = engine
            .submit(SyscallOp::SendHandles { target: sender.as_fd().into(), marker: 42, handles })
            .expect("send");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::SendHandles(sent) = completion.done else { panic!("original descriptors") };
        assert_eq!(sent.len(), 2);
        // The kernel holds the copies even if the sender closes its originals.
        drop(sent);

        let (marker, handles) = receive_rights(receiver);
        assert_eq!(marker, 42);
        assert_eq!(handles.len(), 2);
        first_writer.write_all(b"a").expect("write first");
        second_writer.write_all(b"b").expect("write second");
        for (handle, expected) in handles.into_iter().zip(*b"ab") {
            let mut reader = std::fs::File::from(handle);
            let mut actual = [0_u8];
            reader.read_exact(&mut actual).expect("read transferred pipe");
            assert_eq!(actual, [expected]);
        }
        assert!(engine.reap().is_none());
    });
}

#[test]
fn sends_rights_over_unix_stream_and_datagram_socket_pairs() {
    let (stream_tx, stream_rx) = UnixStream::pair().expect("streams");
    transfers_two_rights(&stream_tx, &stream_rx);

    let (datagram_tx, datagram_rx) = UnixDatagram::pair().expect("datagrams");
    transfers_two_rights(&datagram_tx, &datagram_rx);
}

#[test]
fn refuses_a_non_unix_transport_and_returns_the_handles() {
    each(&[ROUTE], |engine| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP socket");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let refused = engine
            .submit(SyscallOp::SendHandles {
                target: socket.as_fd().into(),
                marker: 7,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect_err("this is an IP socket");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::SendHandles { marker: 7, handles, .. } = refused.op else {
            panic!("rejected message returned intact");
        };
        let mut handles = handles.into_iter();
        let mut reader = std::fs::File::from(handles.next().expect("original pipe"));
        writer.write_all(b"x").expect("write");
        let mut received = [0_u8];
        reader.read_exact(&mut received).expect("original pipe remains open");
        assert_eq!(received, *b"x");
        assert!(engine.reap().is_none());
    });
}

#[test]
fn canceling_a_pending_handle_send_returns_the_originals() {
    each(&[ROUTE], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let ticket = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 17,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        let canceled = engine.cancel(ticket);
        let completion = only(engine);
        assert_eq!(completion.cookie, canceled.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(completion.done, Done::SendHandles(handles) if handles.len() == 1);
        receiver.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            receiver.recv(&mut [0_u8]).expect_err("no marker").kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(engine.reap().is_none());
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn receive_adopts_rights_with_atomic_close_on_exec() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::io::{FdFlags, fcntl_getfd};

    each(&[ROUTE], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("receive");
        let send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 29,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        for _ in 0..2 {
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = completion.done else {
                assert_eq!(completion.cookie, send.cookie());
                core::assert_matches!(completion.done, Done::SendHandles(handles) if handles.len() == 1);
                continue;
            };
            assert_eq!(completion.cookie, recv.cookie());
            let Some(HandleReceipt::Message { marker: 29, mut handles }) = buf.take() else {
                panic!("received marker and pipe");
            };
            let reader = handles.pop().expect("pipe");
            assert!(handles.is_empty());
            assert!(fcntl_getfd(&reader).expect("descriptor flags").contains(FdFlags::CLOEXEC));
            let mut reader = std::fs::File::from(reader);
            writer.write_all(b"y").expect("write received pipe");
            let mut byte = [0];
            reader.read_exact(&mut byte).expect("read received pipe");
            assert_eq!(byte, *b"y");
            assert!(buf.take().is_none());
        }
        assert!(engine.reap().is_none());
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn truncated_rights_close_every_delivered_copy() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each(&[ROUTE], |engine| {
        const OVERSIZE: usize = MAX_HANDLES + 2;
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (exported, mut witness) = UnixStream::pair().expect("observable descriptor");
        let copies = [exported.as_fd(); OVERSIZE];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(OVERSIZE))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&copies)));
        assert_eq!(
            rustix::net::sendmsg(&sender, &[IoSlice::new(b"x")], &mut control, SendFlags::DONTWAIT)
                .expect("send oversized descriptor message"),
            1
        );
        drop(exported);

        let _recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("receive");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Truncated { marker: Some(b'x') }));

        // Any leaked descriptor would keep the other end open.
        witness.set_nonblocking(true).expect("nonblocking");
        assert_eq!(witness.read(&mut [0]).expect("every copy closed"), 0);
    });
}

#[cfg(target_os = "macos")]
#[test]
fn receive_without_atomic_close_on_exec_refuses_before_reading() {
    each(&[ROUTE], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let _send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: b'q',
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let refused = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: crate::net::HandleBuf::new(),
            })
            .expect_err("native atomic close-on-exec is unavailable");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::RecvHandles { .. });
        assert!(engine.reap().is_none());
        let (marker, mut handles) = receive_rights(&receiver);
        assert_eq!(marker, b'q');
        let mut reader = std::fs::File::from(handles.pop().expect("queued pipe"));
        assert!(handles.is_empty());
        writer.write_all(b"z").expect("write");
        let mut byte = [0_u8];
        reader.read_exact(&mut byte).expect("queued pipe remains usable");
        assert_eq!(byte, *b"z");
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn descriptor_message_survives_sender_process_exit() {
    use crate::net::{HandleBuf, HandleReceipt};
    use std::process::{Command, Stdio};

    const CHILD: &str = "CHARON_TEST_DESCRIPTOR_MESSAGE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        each(&[ROUTE], |engine| {
            let (reader, mut writer) = std::io::pipe().expect("pipe");
            writer.write_all(b"c").expect("write");
            let transport = std::io::stdin();
            let _sent = engine
                .submit(SyscallOp::SendHandles {
                    target: transport.as_fd().into(),
                    marker: b'p',
                    handles: [OwnedFd::from(reader)].into_iter().collect(),
                })
                .expect("send to parent");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        });
        return;
    }

    each(&[ROUTE], |engine| {
        let (transport, child_transport) = UnixStream::pair().expect("stream pair");
        let ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: transport.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("start receive");
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "engine::unix_tests::handle_messages::descriptor_message_survives_sender_process_exit",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::from(OwnedFd::from(child_transport)))
            .status()
            .expect("sender process");
        assert!(status.success());

        let completion = only(engine);
        assert_eq!(completion.cookie, ticket.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        let Some(HandleReceipt::Message { marker: b'p', mut handles }) = buf.take() else {
            panic!("marker and transferred pipe");
        };
        let mut reader = std::fs::File::from(handles.pop().expect("received pipe"));
        assert!(handles.is_empty());
        let mut byte = [0];
        reader.read_exact(&mut byte).expect("pipe survives sender exit");
        assert_eq!(byte, *b"c");
    });
}
