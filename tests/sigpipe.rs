//! A send to a closed peer must return a completion without raising
//! SIGPIPE. This executable restores the default disposition to check it.

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
fn main() {
    native::run();
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
const fn main() {}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
mod native {
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;

    use charon::backend::BackendMask;
    use charon::buf::{Heap, IoBuf};
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{Done, FailureEffect, SyscallOp, TerminalOutcome};
    use charon::process::ProcessControlBlock;
    use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, socketpair};

    #[cfg(target_os = "linux")]
    const PRIMARIES: [BackendMask; 2] = [BackendMask::LINUX_IO_URING, BackendMask::LINUX_EPOLL];
    #[cfg(kqueue)]
    const PRIMARIES: [BackendMask; 1] = [if cfg!(target_vendor = "apple") {
        BackendMask::DARWIN_KQUEUE
    } else {
        BackendMask::BSD_KQUEUE
    }];

    static PCB: ProcessControlBlock = ProcessControlBlock::new();

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::empty(), None)
            .expect("socket pair without signal suppression")
    }

    #[allow(unsafe_code, reason = "only this standalone test process changes its disposition")]
    fn restore_sigpipe() {
        // SAFETY: SIG_DFL is the default disposition for the valid SIGPIPE number.
        let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        assert_ne!(previous, libc::SIG_ERR);
    }

    pub(super) fn run() {
        restore_sigpipe();
        if std::env::args_os().any(|arg| arg == "--control") {
            let (sender, peer) = pair();
            drop(peer);
            rustix::net::send(&sender, b"x", SendFlags::empty()).expect_err("closed peer");
            return;
        }

        let control = Command::new(std::env::current_exe().expect("test executable"))
            .arg("--control")
            .status()
            .expect("start control");
        assert_eq!(control.signal(), Some(libc::SIGPIPE));

        for primary in PRIMARIES {
            let config = Config::default().with_capacity(4).with_backends(primary);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                assert_eq!(engine.active_backends(), primary);
                send_with_default_signal_disposition(engine);
            })
            .expect("engine");
        }
    }

    fn send_with_default_signal_disposition(engine: &mut Engine<'_, Heap>) {
        let supported = cfg!(any(not(target_vendor = "apple"), darwin_msg_nosignal));
        assert_eq!(engine.supports(charon::op::SyscallOpKind::Send), supported);
        let (sender, peer) = pair();
        #[cfg(target_os = "macos")]
        assert!(!rustix::net::sockopt::socket_nosigpipe(&sender).expect("default socket option"));
        let send = || {
            let mut buf = IoBuf::new(Heap::new(4));
            buf.fill_from(b"styx");
            SyscallOp::Send { target: sender.as_fd().into(), buf }
        };
        if !supported {
            drop(peer);
            let rejected = engine.submit(send()).expect_err("deployment cannot suppress SIGPIPE");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Send { buf, .. } if buf.as_slice() == b"styx");
            assert_eq!(engine.in_flight(), 0);
            return;
        }
        let watchdog = engine
            .submit(SyscallOp::Timeout { duration: core::time::Duration::from_secs(5) })
            .expect("watchdog");
        let ticket = engine.submit(send()).expect("send");
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Send(buf) if buf.as_slice() == b"styx");
        let mut data = [0; 4];
        assert_eq!(rustix::io::read(&peer, &mut data).expect("received"), 4);
        assert_eq!(&data, b"styx");

        drop(peer);
        let ticket = engine.submit(send()).expect("send after close");
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, ticket.cookie());
        core::assert_matches!(done.done, Done::Send(buf) if buf.as_slice() == b"styx");
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::BrokenPipe
        );
        #[cfg(target_os = "macos")]
        assert!(!rustix::net::sockopt::socket_nosigpipe(&sender).expect("unchanged socket option"));
        let _canceling = engine.cancel(watchdog);
        assert_eq!(
            engine.wait().expect("timer").expect("canceled").outcome,
            TerminalOutcome::Canceled(charon::op::CancelEffect::NoEffect)
        );
    }
}
