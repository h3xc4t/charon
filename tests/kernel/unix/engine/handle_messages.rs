#![expect(clippy::panic, reason = "test rejects unexpected terminal payloads")]

use core::mem::MaybeUninit;
use std::io::IoSliceMut;
#[cfg(not(event_ports))]
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixStream};

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

use super::*;
use crate::op::{HandleList, MAX_HANDLES};

const ROUTE: BackendMask = core::cfg_select! {
    target_os = "linux" => BackendMask::LINUX_EPOLL,
    target_vendor = "apple" => BackendMask::DARWIN_KQUEUE,
    event_ports => BackendMask::SOLARIS_EVENT_PORTS,
    _ => BackendMask::BSD_KQUEUE,
};

const ROUTES: &[BackendMask] = core::cfg_select! {
    target_os = "linux" => &[ROUTE, BackendMask::LINUX_IO_URING, BackendMask::POSIX_POLL],
    event_ports => &[ROUTE, BackendMask::SOLARIS_DEVPOLL, BackendMask::POSIX_POLL],
    _ => &[ROUTE, BackendMask::POSIX_POLL],
};

/// Runs `test` on each route with Q13 accepted. The flag changes nothing
/// where receives are atomic.
fn each_q13(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    for &backends in backends {
        let config = config(backends).with_quirks(Quirks::RECV_HANDLES_LATE_CLOEXEC);
        Engine::scope(&PCB, &config, |engine| {
            assert_eq!(engine.active_backends(), backends);
            test(engine);
        })
        .expect("engine");
    }
}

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
    each(ROUTES, |engine| {
        let (first, mut first_writer) = std::io::pipe().expect("first pipe");
        let (second, mut second_writer) = std::io::pipe().expect("second pipe");
        let handles = [OwnedFd::from(first), OwnedFd::from(second)].into_iter().collect();
        let _ticket = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 42,
                transfer: crate::op::HandleTransfer::Copy,
                handles,
            })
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
fn move_on_success_closes_the_originals_after_a_completed_send() {
    each(ROUTES, |engine| {
        let (sender, receiver) = UnixStream::pair().expect("streams");
        let (reader, writer) = std::io::pipe().expect("pipe");
        rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK).expect("nonblocking reader");
        let _ticket = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 9,
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
                handles: [OwnedFd::from(writer)].into_iter().collect(),
            })
            .expect("send");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::SendHandles(sent) = completion.done else { panic!("emptied list") };
        assert!(sent.is_empty());

        // Closing the receiver discards the queued copy inside the kernel.
        // Receiving it instead would make a descriptor without
        // close-on-exec on macOS, which a test spawning a child in
        // parallel could inherit.
        drop(receiver);
        // With the original closed, no writer remains: the reader sees end
        // of file. A forked child holds a copy until its `exec`, so allow
        // a short wait before failing.
        let deadline = Instant::now().checked_add(Duration::from_secs(2)).expect("deadline");
        let mut byte = [0_u8];
        loop {
            match rustix::io::read(&reader, &mut byte) {
                Ok(0) => break,
                Err(rustix::io::Errno::AGAIN) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                other => panic!("the original writer is still open: {other:?}"),
            }
        }
        assert!(engine.reap().is_none());
    });
}

#[test]
fn sends_a_typed_handle_range_with_caller_framing() {
    use crate::buf::HandleSource;
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;

    struct FileRange(File);

    // SAFETY: the file contains the range in the fixture and the length
    // of the range remains fixed for the lifetime of the source.
    unsafe impl OpaqueSource for FileRange {
        fn capacity(&self) -> usize {
            4
        }

        fn initially_initialized(&self) -> usize {
            4
        }
    }

    // SAFETY: the source owns the file, which covers bytes 2 through 5.
    // The descriptor and offset stay fixed across moves and threads.
    unsafe impl HandleSource for FileRange {
        fn descriptor(&self) -> BorrowedDescriptor<'_> {
            self.0.as_fd()
        }

        fn offset(&self) -> u64 {
            2
        }
    }

    each(ROUTES, |engine| {
        let (tx, rx) = UnixDatagram::pair().expect("datagram pair");
        let file = File::from(scratch_file());
        file.write_all_at(b"abcdef", 0).expect("populate the range");
        let source = FileRange(file);
        let (op, (offset, len)) = SyscallOp::send_handle_range(tx.as_fd().into(), b'r', &source)
            .expect("descriptor copy");
        assert_eq!((offset, len), (2, 4));

        let _ticket = engine.submit(op).expect("send range");
        let sent = only(engine);
        assert_eq!(sent.outcome, TerminalOutcome::Completed(1));
        drop(sent);

        let (marker, handles) = receive_rights(&rx);
        assert_eq!(marker, b'r');
        let [received] = handles.into_array().expect("one descriptor");
        let mut bytes = [0; 4];
        File::from(received).read_exact_at(&mut bytes, offset).expect("read range");
        assert_eq!(&bytes, b"cdef");
        source.0.read_exact_at(&mut bytes, 0).expect("source is still open");
        assert_eq!(&bytes, b"abcd");
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn sends_a_shrink_sealed_memfd_range() {
    use crate::buf::{HandleSource, MemfdRange};
    each(ROUTES, |engine| {
        let (tx, rx) = UnixDatagram::pair().expect("datagrams");
        let file = MemfdRange::try_new(4096).expect("owned memfd");
        assert_eq!(rustix::io::pwrite(file.descriptor(), b"charon", 128).expect("populate"), 6);
        let duplicate = rustix::io::dup(file.descriptor()).expect("duplicate");
        let range = MemfdRange::try_from_descriptor(duplicate, 128, 6).expect("subrange");
        let (op, (offset, length)) =
            SyscallOp::send_handle_range(tx.as_fd().into(), b'r', &range).expect("send range");
        assert_eq!((offset, length), (128, 6));
        drop((range, file));
        let _ticket = engine.submit(op).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let (marker, handles) = receive_rights(&rx);
        assert_eq!(marker, b'r');
        let [received] = handles.into_array().expect("one descriptor");
        let received = MemfdRange::try_from_descriptor(
            received,
            offset,
            usize::try_from(length).expect("len"),
        )
        .expect("received range");
        let mut bytes = [0; 6];
        assert_eq!(rustix::io::pread(received.descriptor(), &mut bytes, offset).expect("read"), 6);
        assert_eq!(&bytes, b"charon");
    });
}

#[test]
fn refuses_a_non_unix_transport_and_returns_the_handles() {
    each(ROUTES, |engine| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP socket");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let refused = engine
            .submit(SyscallOp::SendHandles {
                target: socket.as_fd().into(),
                marker: 7,
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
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
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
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

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[test]
fn receive_adopts_rights_close_on_exec() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::io::{FdFlags, fcntl_getfd};

    each_q13(ROUTES, |engine| {
        assert!(engine.supports(SyscallOpKind::RecvHandles));
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 29,
                transfer: crate::op::HandleTransfer::Copy,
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

#[cfg(any(target_os = "linux", all(kqueue, not(target_vendor = "apple")), darwin_msg_nosignal))]
#[test]
fn waiting_pool_transfers_rights_with_the_required_cloexec_gate() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::io::{FdFlags, fcntl_getfd};
    let config =
        config(POOL).with_quirks(Quirks::POOL_MAY_WAIT | Quirks::RECV_HANDLES_LATE_CLOEXEC);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (sender, receiver) = UnixStream::pair().expect("pair");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let _send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 19,
                transfer: crate::op::HandleTransfer::Copy,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receipt") };
        let Some(HandleReceipt::Message { marker: 19, mut handles }) = buf.take() else {
            panic!("marker and descriptor")
        };
        let handle = handles.pop().expect("pipe");
        assert!(fcntl_getfd(&handle).expect("flags").contains(FdFlags::CLOEXEC));
        writer.write_all(b"x").expect("write");
        let mut reader = std::fs::File::from(handle);
        let mut byte = [0];
        reader.read_exact(&mut byte).expect("read");
        assert_eq!(&byte, b"x");
    })
    .expect("engine");
}

#[cfg(any(target_os = "linux", all(kqueue, not(target_vendor = "apple")), event_ports))]
#[test]
fn truncated_rights_close_every_delivered_copy() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each(ROUTES, |engine| {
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
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Truncated { marker: Some(b'x') }));

        expect_every_copy_closed(&mut witness);
    });
}

/// A leaked descriptor keeps the peer open. A child forked by a parallel
/// test may hold a copy until exec, so allow a bounded wait before failing.
#[cfg(any(target_os = "linux", all(kqueue, not(target_vendor = "apple")), event_ports))]
#[expect(clippy::expect_used, reason = "test witness and checked deadline must be valid")]
fn expect_every_copy_closed(witness: &mut UnixStream) {
    witness.set_nonblocking(true).expect("nonblocking");
    let deadline = Instant::now().checked_add(Duration::from_secs(2)).expect("deadline");
    loop {
        match witness.read(&mut [0]) {
            Ok(0) => break,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            other => panic!("every copy closed: {other:?}"),
        }
    }
}

/// An unexpected `SCM_CREDENTIALS` record (`SO_PASSCRED`) beside the
/// rights is skipped: one descriptor still arrives whole. With a full
/// list it pushes rights out of the buffer, so the receipt is truncated
/// and every descriptor the kernel did install is closed.
#[cfg(target_os = "linux")]
#[test]
fn credentials_beside_rights_are_skipped_and_overflow_closes_every_copy() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each(ROUTES, |engine| {
        for count in [1, MAX_HANDLES] {
            let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
            rustix::net::sockopt::set_socket_passcred(&receiver, true).expect("SO_PASSCRED");
            let (exported, mut witness) = UnixStream::pair().expect("observable descriptor");
            let copies = [exported.as_fd(); MAX_HANDLES];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            assert!(control.push(SendAncillaryMessage::ScmRights(&copies[..count])));
            assert_eq!(
                rustix::net::sendmsg(
                    &sender,
                    &[IoSlice::new(b"x")],
                    &mut control,
                    SendFlags::DONTWAIT
                )
                .expect("send descriptor message"),
                1
            );
            drop(exported);
            let _recv = engine
                .submit(SyscallOp::RecvHandles {
                    target: receiver.as_fd().into(),
                    buf: HandleBuf::try_new().expect("allocate"),
                })
                .expect("receive");
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
            match buf.take() {
                Some(HandleReceipt::Message { marker: b'x', handles }) if count == 1 => {
                    assert_eq!(handles.len(), 1);
                }
                Some(HandleReceipt::Truncated { marker: Some(b'x') }) if count == MAX_HANDLES => {}
                other => panic!("{count} rights beside credentials: {other:?}"),
            }
            expect_every_copy_closed(&mut witness);
        }
    });
}

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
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
                    transfer: crate::op::HandleTransfer::Copy,
                    handles: [OwnedFd::from(reader)].into_iter().collect(),
                })
                .expect("send to parent");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        });
        return;
    }

    let (_, module) = module_path!().split_once("::").expect("a module of the crate");
    let name = format!("{module}::descriptor_message_survives_sender_process_exit");
    each_q13(ROUTES, |engine| {
        let (transport, child_transport) = UnixStream::pair().expect("stream pair");
        let ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: transport.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("start receive");
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", &name])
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

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[test]
fn receive_refuses_a_non_unix_transport_before_reading() {
    each_q13(ROUTES, |engine| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP socket");
        socket.connect(socket.local_addr().expect("address")).expect("connect to self");
        socket.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
        socket.send(b"d").expect("queue a datagram");
        let mut byte = [0_u8];
        assert_eq!(socket.peek(&mut byte).expect("datagram is queued"), 1);
        assert_eq!(byte, *b"d");
        let refused = engine
            .submit(SyscallOp::RecvHandles {
                target: socket.as_fd().into(),
                buf: crate::net::HandleBuf::try_new().expect("allocate"),
            })
            .expect_err("this is an IP socket");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::RecvHandles { .. });
        assert!(engine.reap().is_none());
        byte.fill(0);
        assert_eq!(socket.recv(&mut byte).expect("queued datagram remains"), 1);
        assert_eq!(byte, *b"d");
    });
}

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[test]
fn a_canceled_receive_takes_no_message() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each_q13(ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: crate::net::HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let canceled = engine.cancel(ticket);
        let completion = only(engine);
        assert_eq!(completion.cookie, canceled.cookie());
        core::assert_matches!(completion.outcome, TerminalOutcome::Canceled(_));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        assert!(buf.take().is_none());
        assert!(engine.reap().is_none());

        let (reader, _writer) = std::io::pipe().expect("pipe");
        let rights = [reader.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        rustix::net::sendmsg(&sender, &[IoSlice::new(b"m")], &mut control, SendFlags::DONTWAIT)
            .expect("send after cancel");
        let (marker, handles) = receive_rights(&receiver);
        assert_eq!((marker, handles.len()), (b'm', 1));
    });
}

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[test]
fn a_receive_racing_cancel_adopts_or_leaves_the_message() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each_q13(ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let (exported, mut witness) = UnixStream::pair().expect("observable descriptor");
        let rights = [exported.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        rustix::net::sendmsg(&sender, &[IoSlice::new(b"r")], &mut control, SendFlags::DONTWAIT)
            .expect("queue a descriptor message");
        drop(exported);

        let ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let canceled = engine.cancel(ticket);
        let completion = only(engine);
        assert_eq!(completion.cookie, canceled.cookie());
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        match completion.outcome {
            TerminalOutcome::Completed(1) => core::assert_matches!(
                buf.take(),
                Some(HandleReceipt::Message { marker: b'r', handles }) if handles.len() == 1
            ),
            TerminalOutcome::Canceled(_) => {
                assert!(buf.take().is_none());
                let (marker, handles) = receive_rights(&receiver);
                assert_eq!((marker, handles.len()), (b'r', 1));
            }
            other @ (TerminalOutcome::Completed(_) | TerminalOutcome::Failed { .. }) => {
                panic!("unexpected outcome {other:?}")
            }
        }
        assert!(engine.reap().is_none());
        // Every copy is closed by now; a leaked one would keep this open.
        // A child forked by a parallel test holds a copy until its `exec`,
        // so allow a short wait before failing.
        witness.set_nonblocking(true).expect("nonblocking");
        let deadline = Instant::now().checked_add(Duration::from_secs(2)).expect("deadline");
        loop {
            match witness.read(&mut [0]) {
                Ok(0) => break,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                other => panic!("a copy is still open: {other:?}"),
            }
        }
    });
}

#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[test]
fn registered_transports_carry_rights_and_go_stale() {
    use crate::net::{HandleBuf, HandleReceipt};

    each_q13(ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let sender = engine.register(OwnedFd::from(sender)).expect("register sender");
        let receiver = engine.register(OwnedFd::from(receiver)).expect("register receiver");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let _send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.into(),
                marker: b's',
                transfer: crate::op::HandleTransfer::Copy,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        for _ in 0..2 {
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            if let Done::RecvHandles(mut buf) = completion.done {
                core::assert_matches!(
                    buf.take(),
                    Some(HandleReceipt::Message { marker: b's', handles }) if handles.len() == 1
                );
            }
        }

        drop(engine.unregister(receiver).expect("unregister"));
        let stale = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect_err("stale registration");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(stale.op, SyscallOp::RecvHandles { .. });
        assert!(engine.reap().is_none());
    });
}

#[test]
fn max_handles_round_trip_and_eof_returns_no_marker() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::io::{FdFlags, fcntl_getfd};

    each_q13(ROUTES, |engine| {
        let (sender, receiver) = UnixStream::pair().expect("streams");
        let (exported, mut witness) = UnixStream::pair().expect("observable descriptor");
        let mut handles = HandleList::new();
        for _ in 0..MAX_HANDLES {
            handles.push(exported.try_clone().expect("dup").into()).expect("fits MAX_HANDLES");
        }
        drop(exported);

        let _recv = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("receive");
        let _send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: b'M',
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
                handles,
            })
            .expect("send MAX_HANDLES");
        let mut recv_buf = None;
        for _ in 0..2 {
            let completion = only(engine);
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            if let Done::RecvHandles(mut buf) = completion.done {
                let Some(HandleReceipt::Message { marker: b'M', handles }) = buf.take() else {
                    panic!("expected MAX_HANDLES receipt");
                };
                assert_eq!(handles.len(), MAX_HANDLES);
                for handle in &handles {
                    assert!(fcntl_getfd(handle).expect("getfd").contains(FdFlags::CLOEXEC));
                }
                drop(handles);
                recv_buf = Some(buf);
            } else {
                core::assert_matches!(completion.done, Done::SendHandles(sent) if sent.is_empty());
            }
        }
        // Every copy was moved and dropped, so the witness sees EOF. A child
        // forked by a parallel test holds a copy until its `exec`, so allow a
        // short wait before failing.
        witness.set_nonblocking(true).expect("nonblocking");
        let deadline = Instant::now().checked_add(Duration::from_secs(2)).expect("deadline");
        loop {
            match witness.read(&mut [0]) {
                Ok(0) => break,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                other => panic!("a copy is still open: {other:?}"),
            }
        }

        // Closing the stream peer while a receive is pending yields NoMarker with zero bytes.
        let _eof = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: recv_buf.expect("reusable HandleBuf"),
            })
            .expect("receive eof");
        drop(sender);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::RecvHandles(mut buf) = done.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::NoMarker));
    });
}

#[test]
fn messages_of_a_closed_peer_arrive_before_the_end() {
    use crate::net::{HandleBuf, HandleReceipt};

    each_q13(ROUTES, |engine| {
        let (sender, receiver) = UnixStream::pair().expect("streams");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _sent = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: b'L',
                transfer: crate::op::HandleTransfer::Copy,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        drop(sender);
        let mut receive = || {
            let _ticket = engine
                .submit(SyscallOp::RecvHandles {
                    target: receiver.as_fd().into(),
                    buf: HandleBuf::try_new().expect("allocate"),
                })
                .expect("receive");
            let done = only(engine);
            core::assert_matches!(done.outcome, TerminalOutcome::Completed(_));
            let Done::RecvHandles(mut buf) = done.done else { panic!("receive buffer") };
            buf.take().expect("a receipt")
        };
        core::assert_matches!(
            receive(),
            HandleReceipt::Message { marker: b'L', handles } if handles.len() == 1
        );
        core::assert_matches!(receive(), HandleReceipt::NoMarker);
    });
}

#[test]
fn a_receive_on_an_unconnected_stream_is_refused() {
    use crate::net::HandleBuf;
    use rustix::net::{AddressFamily, SocketType, socket};

    each_q13(ROUTES, |engine| {
        let alone = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("a socket");
        let refused = engine
            .submit(SyscallOp::RecvHandles {
                target: alone.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect_err("it has no peer");
        assert_eq!(refused.error.kind(), ErrorKind::NotConnected);
    });
}

#[test]
fn rejected_handle_ops_return_ownership_intact() {
    use crate::net::HandleBuf;

    each_q13(ROUTES, |engine| {
        // Empty handle list is rejected before touching the transport.
        let (sender, _receiver) = UnixDatagram::pair().expect("datagrams");
        let empty = engine
            .submit(SyscallOp::SendHandles {
                target: sender.as_fd().into(),
                marker: 1,
                transfer: crate::op::HandleTransfer::Copy,
                handles: HandleList::new(),
            })
            .expect_err("empty handles rejected");
        assert_eq!(empty.error.kind(), ErrorKind::InvalidInput);

        // Unconnected Unix datagram socket is rejected intact on send and receive.
        let unconnected = UnixDatagram::unbound().expect("unbound unix datagram");
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let send_err = engine
            .submit(SyscallOp::SendHandles {
                target: unconnected.as_fd().into(),
                marker: 2,
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect_err("unconnected send rejected");
        assert_eq!(send_err.error.kind(), ErrorKind::NotConnected);
        let SyscallOp::SendHandles { mut handles, .. } = send_err.op else {
            panic!("send op returned intact");
        };
        let mut reader = std::fs::File::from(handles.pop().expect("original pipe"));
        writer.write_all(b"k").expect("write");
        let mut byte = [0_u8];
        reader.read_exact(&mut byte).expect("original pipe still open");
        assert_eq!(byte, *b"k");

        let recv_err = engine
            .submit(SyscallOp::RecvHandles {
                target: unconnected.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect_err("unconnected receive rejected");
        assert_eq!(recv_err.error.kind(), ErrorKind::NotConnected);
        assert!(engine.reap().is_none());
    });
}

#[cfg(target_os = "linux")]
#[path = "../../linux/engine/handle_messages.rs"]
mod linux;

#[cfg(target_os = "macos")]
#[path = "../../macos/engine/handle_messages.rs"]
mod macos;

/// illumos has an atomic close-on-exec, so receives need no opt-in.
#[cfg(target_os = "illumos")]
#[test]
fn receive_needs_no_q13_where_the_kernel_closes_on_exec() {
    assert!(crate::sys::unix::rights::arrive_closed_on_exec());
    each(ROUTES, |engine| assert!(engine.supports(SyscallOpKind::RecvHandles)));
}
