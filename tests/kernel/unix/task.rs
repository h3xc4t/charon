use core::time::Duration;
use std::os::fd::AsFd;

use super::*;
use crate::backend::BackendMask;
use crate::buf::{Heap, IoBuf};
use crate::engine::Config;
use crate::error::ErrorKind;
use crate::op::{Done, TerminalOutcome};
use crate::process::ProcessControlBlock;

/// Shared by every test engine (`ProcessControlBlock`).
static PCB: ProcessControlBlock = ProcessControlBlock::new();

/// Runs `test` once with each native kernel primary backend.
fn each_primary(test: impl Fn(&Driver<'_, '_, Heap>)) {
    let primaries = core::cfg_select! {
        target_os = "linux" => [BackendMask::LINUX_IO_URING, BackendMask::LINUX_EPOLL],
        target_vendor = "apple" => [BackendMask::DARWIN_KQUEUE],
        _ => [BackendMask::BSD_KQUEUE],
    };
    for primary in primaries {
        let config =
            Config::default().with_capacity(8).with_backends(primary | BackendMask::BLOCKING_POOL);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            assert!(engine.active_backends().contains(primary), "{primary:?}");
            test(&Driver::try_new(engine).expect("allocate"));
        })
        .expect("engine");
    }
}

/// Ready once another thread has set its flag and woken it.
struct External<'a> {
    flag: &'a AtomicBool,
    waker: &'a std::sync::Mutex<Option<Waker>>,
}

impl Future for External<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if self.flag.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *self.waker.lock().expect("lock") = Some(context.waker().clone());
        // Re-check after publishing the waker, so a set in between is seen.
        if self.flag.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
    }
}

#[test]
fn foreign_wakeup_interrupts_the_kernel_wait() {
    each_primary(|driver| {
        // Keeps the engine busy, so `block_on` waits in the kernel, not
        // in `park`.
        let timeout = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
            .expect("submit");
        let flag = AtomicBool::new(false);
        let waker = std::sync::Mutex::new(None::<Waker>);
        let started = std::time::Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                flag.store(true, Ordering::Release);
                if let Some(waker) = waker.lock().expect("lock").take() {
                    waker.wake();
                }
            });
            driver.block_on(External { flag: &flag, waker: &waker }).expect("block_on");
        });
        assert!(started.elapsed() < Duration::from_secs(60));
        drop(timeout); // requests cancellation; teardown drains it
    });
}

#[test]
fn awaits_a_round_trip() {
    each_primary(|driver| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let received = driver
            .block_on(async {
                let mut buf = IoBuf::try_heap(16).expect("heap");
                buf.fill_from(b"styx");
                let write = driver
                    .submit(SyscallOp::Write { target: writer.as_fd().into(), buf, offset: None })
                    .expect("submit");
                let Done::Write(buf) = write.await.done else { panic!("not a write") };

                let read = driver
                    .submit(SyscallOp::Read {
                        target: reader.as_fd().into(),
                        buf: buf.reset(),
                        offset: None,
                    })
                    .expect("submit");
                let completion = read.await;
                assert_eq!(completion.outcome, TerminalOutcome::Completed(4));
                let Done::Read(buf) = completion.done else { panic!("not a read") };
                buf.as_slice().to_vec()
            })
            .expect("block_on");
        assert_eq!(received, b"styx");
    });
}

#[test]
fn dropping_a_future_cancels_but_keeps_the_buffer_until_the_backend_is_done() {
    each_primary(|driver| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let read = driver
            .submit(SyscallOp::Read {
                target: reader.as_fd().into(),
                buf: IoBuf::try_heap(4096).expect("heap"),
                offset: None,
            })
            .expect("submit");
        drop(read);

        // Observation is detached, the operation is in limbo, the buffer
        // is still owned by the engine.
        {
            let shared = driver.shared.borrow();
            assert_eq!(shared.engine.in_flight(), 1);
            assert_eq!(shared.engine.in_limbo(), 1);
            assert!(shared.watches.get_slot(0).is_none());
        }

        // The terminal completion releases everything.
        assert_eq!(driver.turn(true).expect("turn"), 1);
        let shared = driver.shared.borrow();
        assert_eq!(shared.engine.in_flight(), 0);
        assert!(shared.watches.get_slot(0).is_none());
    });
}

#[test]
fn operations_complete_out_of_submission_order() {
    each_primary(|driver| {
        let slow = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(40) })
            .expect("submit");
        let fast = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
            .expect("submit");

        let (first, second) = driver
            .block_on(async {
                let first = fast.await;
                // `slow` was submitted first and has been running all
                // along.
                (first, slow.await)
            })
            .expect("block_on");
        assert_eq!(
            (first.outcome, second.outcome),
            (TerminalOutcome::Completed(0), TerminalOutcome::Completed(0))
        );
    });
}

#[test]
fn completion_before_first_poll_is_kept() {
    each_primary(|driver| {
        let timeout = driver
            .submit(SyscallOp::Timeout { duration: Duration::from_millis(1) })
            .expect("submit");
        assert_eq!(driver.turn(true).expect("turn"), 1);
        let completion = driver.block_on(timeout).expect("block_on");
        assert_eq!(completion.outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn rejection_passes_through() {
    each_primary(|driver| {
        let capacity = driver.shared.borrow().engine.capacity();
        let held: Vec<_> = (0..capacity)
            .map(|_| {
                driver
                    .submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) })
                    .expect("submit")
            })
            .collect();
        let rejected =
            driver.submit(SyscallOp::Timeout { duration: Duration::ZERO }).expect_err("full");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        drop(held);
    });
}

#[test]
fn readiness_delivers_a_native_pipe_completion() {
    each_primary(|driver| {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let read = driver
            .submit(SyscallOp::Read {
                target: reader.as_fd().into(),
                buf: IoBuf::try_heap(16).expect("heap"),
                offset: None,
            })
            .expect("submit");
        let mut readiness = driver.readiness().expect("readiness");
        let first = readiness.poll_turn(&mut Context::from_waker(Waker::noop()));
        assert!(first.is_pending());
        std::io::Write::write_all(&mut writer, b"styx").expect("write");

        let completion = test_support::local(readiness.run(read)).expect("readiness result");
        core::assert_matches!(completion.done, Done::Read(ref buf) if buf.as_slice() == b"styx");
    });
}
