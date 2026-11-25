//! A signal sent to the whole process, the way a service manager stops a
//! service (`kill -TERM <pid>`), ends a `SignalWait` on each native primary.
//!
//! It runs as its own process with no test harness (`harness = false` in
//! `Cargo.toml`): the kernel hands a process-directed signal to any thread
//! that does not block it, so every thread must block `SIGTERM`, and the
//! test harness starts threads of its own that this test cannot reach.
//! Here `main` blocks it before any other thread exists, and threads the
//! engines start inherit the mask.
//!
//! Failing is panicking: a `SIGTERM` delivered the usual way would end the
//! process instead, which fails the test too.
#![cfg_attr(
    any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "dragonfly"),
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

fn main() {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    native::run();
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
mod native {
    use core::time::Duration;
    use std::process::Command;

    use charon::backend::BackendMask;
    use charon::buf::Heap;
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{Done, Signal, SignalSet, SyscallOp, TerminalOutcome};
    use charon::path::SignalBuf;
    use charon::process::ProcessControlBlock;

    /// The process's state, shared by every engine here.
    static PCB: ProcessControlBlock = ProcessControlBlock::new();

    #[cfg(target_os = "linux")]
    const PRIMARIES: [(&str, BackendMask); 2] = [
        ("io_uring", BackendMask::LINUX_IO_URING.union(BackendMask::BLOCKING_POOL)),
        ("epoll", BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL)),
    ];

    #[cfg(kqueue)]
    const PRIMARIES: [(&str, BackendMask); 1] = [(
        "kqueue",
        if cfg!(target_vendor = "apple") {
            BackendMask::DARWIN_KQUEUE
        } else {
            BackendMask::BSD_KQUEUE
        }
        .union(BackendMask::BLOCKING_POOL),
    )];

    /// `si_code` for a signal `kill(2)` sent.
    #[cfg(target_os = "linux")]
    const SI_USER: i32 = 0;

    fn config(backends: BackendMask) -> Config {
        let config = Config::default().with_capacity(4).with_backends(backends);
        #[cfg(target_os = "macos")]
        let config = config.with_quirks(charon::quirks::Quirks::SIGNAL_WAIT_MAY_BLOCK);
        config
    }

    fn terminate<'e>() -> SyscallOp<'e, 'static, Heap> {
        let buf = SignalBuf::new(SignalSet::of(Signal::Terminate)).expect("signalfd");
        SyscallOp::SignalWait { buf }
    }

    pub(super) fn run() {
        // Negative control: before `SIGTERM` is blocked, a wait for it is
        // refused, and no signal is sent.
        Engine::scope(&PCB, &config(PRIMARIES[0].1), |engine| {
            let rejected = engine.submit(terminate()).expect_err("SIGTERM is not blocked yet");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
        println!("sigterm: unblocked wait refused ... ok");

        // Only this thread exists now; every later one inherits the mask.
        PCB.block_signals(SignalSet::of(Signal::Terminate)).expect("block SIGTERM");

        #[cfg(target_os = "macos")]
        Engine::scope(
            &PCB,
            &Config::default().with_capacity(4).with_backends(PRIMARIES[0].1),
            |engine| {
                let rejected = engine.submit(terminate()).expect_err("Apple signal wait needs Q2");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::SignalWait { .. });
            },
        )
        .expect("engine");

        for (name, backends) in PRIMARIES {
            Engine::scope(&PCB, &config(backends), |engine| {
                assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
                sent_by_another_process(name, engine);
            })
            .expect("engine");
            println!("sigterm: process-directed SIGTERM on {name} ... ok");
        }
    }

    /// Waits for `SIGTERM` while a `kill` process sends it to this one.
    fn sent_by_another_process(name: &str, engine: &mut Engine<'_, Heap>) {
        let wait = engine.submit(terminate()).expect("submit");
        // A bound, so a wait that never ends fails instead of hanging.
        let watchdog = engine
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(10) })
            .expect("watchdog");
        // Another process sends it to this one, not to a thread.
        let mut kill = Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .spawn()
            .expect("spawn kill");
        #[cfg(not(target_vendor = "apple"))]
        let sender = kill.id();
        let done = engine.wait().expect("wait").expect("in flight");
        assert!(kill.wait().expect("kill").success(), "kill succeeded");
        assert_eq!(done.cookie, wait.cookie(), "{name}: the signal came before the watchdog");
        #[cfg(target_os = "linux")]
        let record_len = 128;
        #[cfg(kqueue)]
        let record_len =
            u32::try_from(size_of::<charon::op::SignalInfo>()).expect("signal record size");
        assert_eq!(done.outcome, TerminalOutcome::Completed(record_len));
        let Done::SignalWait { info, .. } = done.done else { panic!("{name}: not a signal wait") };
        let info = info.expect("a signal");
        assert_eq!(info.signal, Signal::Terminate.into());
        #[cfg(target_os = "macos")]
        assert!(info.origin.is_none());
        #[cfg(not(target_vendor = "apple"))]
        {
            let origin = info.origin.expect("backend reports the sender");
            #[cfg(target_os = "linux")]
            assert_eq!(origin.code, SI_USER, "{name}: sent with kill(2)");
            assert_eq!(origin.sender_pid, sender, "{name}: from the kill process");
        }
        let _canceling = engine.cancel(watchdog);
        while engine.wait().expect("wait").is_some() {}
    }
}
