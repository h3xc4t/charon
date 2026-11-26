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
