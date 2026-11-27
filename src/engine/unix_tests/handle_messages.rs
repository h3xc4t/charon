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

#[cfg(target_os = "linux")]
const ROUTES: [BackendMask; 2] = [ROUTE, BackendMask::LINUX_IO_URING];
#[cfg(not(target_os = "linux"))]
const ROUTES: [BackendMask; 1] = [ROUTE];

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
    each(&ROUTES, |engine| {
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

    each(&ROUTES, |engine| {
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

#[test]
fn refuses_a_non_unix_transport_and_returns_the_handles() {
    each(&ROUTES, |engine| {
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn receive_adopts_rights_close_on_exec() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::io::{FdFlags, fcntl_getfd};

    each_q13(&ROUTES, |engine| {
        assert!(engine.supports(SyscallOpKind::RecvHandles));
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

    each(&ROUTES, |engine| {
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
fn q13_truncation_closes_every_reported_descriptor() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    fn oversized(sender: &UnixDatagram) {
        const COUNT: usize = MAX_HANDLES + 2;
        let (read, _write) = std::io::pipe().expect("pipe");
        let copies = [read.as_fd(); COUNT];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(COUNT))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&copies)));
        let sent =
            rustix::net::sendmsg(sender, &[IoSlice::new(b"x")], &mut control, SendFlags::DONTWAIT);
        assert_eq!(sent.expect("send oversized descriptor message"), 1);
    }

    fn descriptor_count() -> usize {
        std::fs::read_dir("/dev/fd").expect("descriptor list").count()
    }

    const CHILD: &str = "CHARON_TEST_XNU_RIGHTS_TRUNCATION_CHILD";
    const NAME: &str =
        "engine::unix_tests::handle_messages::q13_truncation_closes_every_reported_descriptor";
    if std::env::var_os(CHILD).is_none() {
        // Excess descriptors the kernel omits from the buffer are closed
        // when the isolated child exits.
        let result = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", NAME])
            .env(CHILD, "1")
            .status()
            .expect("run isolated descriptor fixture");
        assert!(result.success());
        return;
    }

    let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
    let before = descriptor_count();
    oversized(&sender);
    let mut payload = [0_u8];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let native_result = rustix::net::recvmsg(
        &receiver,
        &mut [IoSliceMut::new(&mut payload)],
        &mut control,
        RecvFlags::DONTWAIT,
    )
    .expect("native truncated receipt");
    assert!(native_result.flags.contains(ReturnFlags::CTRUNC));
    let mut reported = 0_usize;
    for record in control.drain() {
        if let RecvAncillaryMessage::ScmRights(descriptors) = record {
            reported = reported.checked_add(descriptors.count()).expect("reported descriptors");
        }
    }
    // Darwin can fit one more descriptor in the alignment padding.
    assert!((MAX_HANDLES..MAX_HANDLES + 2).contains(&reported));
    let kernel_excess = descriptor_count().checked_sub(before).expect("kernel descriptor delta");

    each_q13(&ROUTES, |engine| {
        let before = descriptor_count();
        oversized(&sender);
        let _ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("receive");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = done.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Truncated { marker: Some(b'x') }));
        assert_eq!(
            descriptor_count().checked_sub(before),
            Some(kernel_excess),
            "the engine closes every copy reported by the kernel"
        );
    });
}

#[cfg(target_os = "macos")]
#[test]
fn receive_without_q13_refuses_before_reading() {
    each(&ROUTES, |engine| {
        assert!(!engine.supports(SyscallOpKind::RecvHandles));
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
            .expect_err("received descriptors would be inheritable until marked");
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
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

    each_q13(&ROUTES, |engine| {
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

#[cfg(target_os = "linux")]
#[test]
fn ring_cancellation_releases_the_slot_and_receive_retains_its_transport() {
    use crate::net::{HandleBuf, HandleReceipt};

    each(&[BackendMask::LINUX_IO_URING], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let pending = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("receive");
        assert!(engine.reap().is_none());
        let canceled = engine.cancel(pending);
        let completion = only(engine);
        assert_eq!(completion.cookie, canceled.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        assert!(buf.take().is_none());

        let pending = engine
            .submit(SyscallOp::RecvHandles { target: receiver.as_fd().into(), buf })
            .expect("reuse the buffer");
        drop(receiver);
        assert_eq!(sender.send(b"p").expect("transport is still open"), 1);
        let completion = only(engine);
        assert_eq!(completion.cookie, pending.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b'p', handles })
            if handles.is_empty());
        assert!(engine.reap().is_none());
    });
}

#[cfg(target_os = "linux")]
#[test]
#[expect(
    unsafe_code,
    clippy::print_stdout,
    reason = "enable the Linux option and report when an older kernel lacks it"
)]
fn receive_discards_kernel_process_descriptors() {
    use crate::net::{HandleBuf, HandleReceipt};
    use std::os::fd::AsRawFd as _;
    use std::process::Command;

    const CHILD: &str = "CHARON_TEST_DISCARD_PROCESS_DESCRIPTOR";
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "engine::unix_tests::handle_messages::receive_discards_kernel_process_descriptors",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .expect("isolated descriptor count");
        assert!(status.success());
        return;
    }

    each(&ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let on = 1_i32;
        let len = libc::socklen_t::try_from(size_of::<i32>()).expect("option length");
        // SAFETY: the receiver is open and on contains len readable bytes.
        let enabled = unsafe {
            libc::setsockopt(
                receiver.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSPIDFD,
                (&raw const on).cast(),
                len,
            )
        };
        if enabled != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOPROTOOPT)
        {
            println!("SO_PASSPIDFD is unavailable on this kernel");
            return;
        }
        assert_eq!(enabled, 0, "enable SO_PASSPIDFD");
        let count = || std::fs::read_dir("/proc/self/fd").expect("descriptor directory").count();
        let before = count();
        assert_eq!(sender.send(b"q").expect("send with kernel credentials"), 1);
        let _pending = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::new(),
            })
            .expect("receive");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b'q', handles })
            if handles.is_empty());
        assert_eq!(count(), before, "kernel process descriptor must be closed");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn ring_links_descriptor_messages_with_separate_slot_storage() {
    use crate::net::{HandleBuf, HandleReceipt};

    each(&[BackendMask::LINUX_IO_URING], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let sender = engine.register(sender).expect("register sender").id();
        let receiver = engine.register(receiver).expect("register receiver").id();
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let [send, receive] = engine
            .submit_chain([
                SyscallOp::SendHandles {
                    target: sender.into(),
                    marker: b'l',
                    handles: [OwnedFd::from(reader)].into_iter().collect(),
                },
                SyscallOp::RecvHandles { target: receiver.into(), buf: HandleBuf::new() },
            ])
            .expect("link send and receive");

        let transmitted = only(engine);
        assert_eq!(transmitted.cookie, send.cookie());
        assert_eq!(transmitted.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(transmitted.done, Done::SendHandles(handles) if handles.len() == 1);
        let completion = only(engine);
        assert_eq!(completion.cookie, receive.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        let Some(HandleReceipt::Message { marker: b'l', mut handles }) = buf.take() else {
            panic!("chain produced a marker and rights");
        };
        let mut reader = std::fs::File::from(handles.pop().expect("received pipe"));
        assert!(handles.is_empty());
        writer.write_all(b"l").expect("write");
        let mut byte = [0];
        reader.read_exact(&mut byte).expect("read linked result");
        assert_eq!(byte, *b"l");
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn receive_refuses_a_non_unix_transport_before_reading() {
    each_q13(&ROUTES, |engine| {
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
                buf: crate::net::HandleBuf::new(),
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn a_canceled_receive_takes_no_message() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each_q13(&ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let ticket = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: crate::net::HandleBuf::new(),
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

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn a_receive_racing_cancel_adopts_or_leaves_the_message() {
    use crate::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;

    each_q13(&ROUTES, |engine| {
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
                buf: HandleBuf::new(),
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
        witness.set_nonblocking(true).expect("nonblocking");
        assert_eq!(witness.read(&mut [0]).expect("every copy closed"), 0);
    });
}

#[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
#[test]
fn registered_transports_carry_rights_and_go_stale() {
    use crate::net::{HandleBuf, HandleReceipt};

    each_q13(&ROUTES, |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let sender = engine.register(OwnedFd::from(sender)).expect("register sender");
        let receiver = engine.register(OwnedFd::from(receiver)).expect("register receiver");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _recv = engine
            .submit(SyscallOp::RecvHandles { target: receiver.into(), buf: HandleBuf::new() })
            .expect("receive");
        let _send = engine
            .submit(SyscallOp::SendHandles {
                target: sender.into(),
                marker: b's',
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
            .submit(SyscallOp::RecvHandles { target: receiver.into(), buf: HandleBuf::new() })
            .expect_err("stale registration");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(stale.op, SyscallOp::RecvHandles { .. });
        assert!(engine.reap().is_none());
    });
}
