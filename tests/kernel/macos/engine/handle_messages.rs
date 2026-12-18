use super::*;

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
                buf: HandleBuf::try_new().expect("allocate"),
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
                transfer: crate::op::HandleTransfer::Copy,
                handles: [OwnedFd::from(reader)].into_iter().collect(),
            })
            .expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let refused = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: crate::net::HandleBuf::try_new().expect("allocate"),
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
