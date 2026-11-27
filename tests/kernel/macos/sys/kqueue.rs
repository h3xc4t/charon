use super::*;

#[cfg(target_os = "macos")]
#[test]
fn a_thread_directed_signal_completes_a_blocking_wait() {
    use std::os::unix::thread::JoinHandleExt as _;

    use crate::backend::BackendMask;
    use crate::buf::Heap;
    use crate::engine::{Config, Engine};
    use crate::op::{Done, Signal, SyscallOp, TerminalOutcome};
    use crate::path::SignalBuf;
    use crate::process::ProcessControlBlock;

    static PCB: ProcessControlBlock = ProcessControlBlock::new();
    let signals = SignalSet::of(Signal::User1);
    let (ready, started) = std::sync::mpsc::channel();
    let (finished, keep_alive) = std::sync::mpsc::channel();
    let receiver = std::thread::spawn(move || {
        PCB.block_signals(signals).expect("block on this thread");
        let config = Config::default()
            .with_backends(BackendMask::DARWIN_KQUEUE)
            .with_quirks(Quirks::SIGNAL_WAIT_MAY_BLOCK);
        let result = Engine::<Heap>::scope(&PCB, &config, |engine| {
            let buf = SignalBuf::new(signals).expect("buffer");
            let ticket = engine.submit(SyscallOp::SignalWait { buf }).expect("wait");
            let watchdog = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(2) })
                .expect("watchdog");
            ready.send(()).expect("armed");
            let done = engine.wait().expect("wait").expect("completion");
            let _canceling = engine.cancel(watchdog);
            (ticket.cookie(), done)
        });
        keep_alive.recv().expect("signal sent");
        result.expect("engine")
    });
    started.recv().expect("armed");
    // Give the engine time to sleep in kevent after arming the wait.
    std::thread::sleep(Duration::from_millis(50));
    // SAFETY: the thread waits for the finished message before exiting.
    let sent = unsafe { libc::pthread_kill(receiver.as_pthread_t(), libc::SIGUSR1) };
    finished.send(()).expect("receiver alive");
    let (cookie, done) = receiver.join().expect("receiver");
    assert_eq!(sent, 0);
    assert_eq!(done.cookie, cookie, "signal must arrive before the watchdog");
    assert_eq!(
        done.outcome,
        TerminalOutcome::Completed(u32::try_from(size_of::<SignalInfo>()).expect("record length"))
    );
    core::assert_matches!(
        done.done,
        Done::SignalWait { info: Some(info), .. }
            if info.signal == Signal::User1.into() && info.origin.is_none()
    );
}
