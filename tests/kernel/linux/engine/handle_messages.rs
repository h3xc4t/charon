use super::*;

#[cfg(target_os = "linux")]
#[test]
fn ring_cancellation_releases_the_slot_and_receive_retains_its_transport() {
    use crate::net::{HandleBuf, HandleReceipt};

    each(&[BackendMask::LINUX_IO_URING], |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let pending = engine
            .submit(SyscallOp::RecvHandles {
                target: receiver.as_fd().into(),
                buf: HandleBuf::try_new().expect("allocate"),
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
                buf: HandleBuf::try_new().expect("allocate"),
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
                    transfer: crate::op::HandleTransfer::Copy,
                    handles: [OwnedFd::from(reader)].into_iter().collect(),
                },
                SyscallOp::RecvHandles {
                    target: receiver.into(),
                    buf: HandleBuf::try_new().expect("allocate"),
                },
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
