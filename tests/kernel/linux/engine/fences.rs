//! `PollReady` on Linux descriptors, and `FenceWait` on a `sync_file`.
//!
//! The fences come from the kernel's test timeline, which needs root,
//! `CONFIG_SW_SYNC` and debugfs:
//! `sudo target/debug/deps/charon-… fence --ignored`.
#![expect(unsafe_code, reason = "the test timeline has only ioctls")]

use std::fs::File;
use std::os::fd::{FromRawFd as _, OwnedFd};

use rustix::event::{EventfdFlags, eventfd};
use rustix::ioctl::{Setter, Updater, ioctl, opcode};

use super::poll_ready::poll;
use super::*;
use crate::op::{PollEvents, PollInterest};

/// `struct sw_sync_create_fence_data` (`drivers/dma-buf/sw_sync.c`).
#[repr(C)]
struct CreateFence {
    value: u32,
    name: [u8; 32],
    fence: i32,
}

const CREATE_FENCE: rustix::ioctl::Opcode = opcode::read_write::<CreateFence>(b'W', 0);
const INCREMENT: rustix::ioctl::Opcode = opcode::write::<u32>(b'W', 1);

/// A timeline that fails its unsignalled fences with `ENOENT` when closed.
struct Timeline(File);

impl Timeline {
    fn new() -> Self {
        let path = "/sys/kernel/debug/sync/sw_sync";
        Self(File::options().read(true).write(true).open(path).expect("sw_sync"))
    }

    /// A fence that signals once the timeline reaches `value`.
    fn fence(&self, value: u32) -> OwnedFd {
        let mut request = CreateFence { value, name: [0; 32], fence: -1 };
        // SAFETY: the opcode encodes the size of `CreateFence`.
        let create = unsafe { Updater::<CREATE_FENCE, CreateFence>::new(&mut request) };
        // SAFETY: as above.
        unsafe { ioctl(&self.0, create) }.expect("fence");
        // SAFETY: the kernel installed the descriptor for this caller.
        unsafe { OwnedFd::from_raw_fd(request.fence) }
    }

    fn advance(&self) {
        // SAFETY: the opcode encodes a `u32`, which the kernel only reads.
        let step = unsafe { Setter::<INCREMENT, u32>::new(1) };
        // SAFETY: as above.
        unsafe { ioctl(&self.0, step) }.expect("advance");
    }
}

#[test]
fn a_poll_waits_for_an_eventfd() {
    each(&POLLERS, |engine| {
        let event = eventfd(0, EventfdFlags::CLOEXEC).expect("eventfd");
        let _ticket = engine.submit(poll(event.as_fd().into(), PollInterest::IN)).expect("poll");
        assert!(engine.reap().is_none());
        rustix::io::write(&event, &1_u64.to_ne_bytes()).expect("signal");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(PollEvents::IN.bits()));
    });
}

/// Mixed with another condition, and with a waiting peer thread.
#[test]
fn priority_data_wakes_a_blocked_wait() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let name = listener.local_addr().expect("name");
        let near = std::net::TcpStream::connect(name).expect("connect");
        let (far, _) = listener.accept().expect("accept");
        let interest = PollInterest::PRI | PollInterest::IN;
        for (flags, seen) in [
            (rustix::net::SendFlags::empty(), PollEvents::IN),
            (rustix::net::SendFlags::OOB, PollEvents::IN | PollEvents::PRI),
        ] {
            let _ticket = engine.submit(poll(near.as_fd().into(), interest)).expect("poll");
            thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(10));
                    rustix::net::send(&far, b"!", flags).expect("send");
                });
                let outcome = only(engine).outcome;
                let TerminalOutcome::Completed(bits) = outcome else { panic!("{outcome:?}") };
                assert!(seen.contains(PollEvents::from_bits_truncate(bits)), "{bits:#x}");
            });
        }
    });
}

/// `epoll_ctl` refuses a device without poll support, which `poll` and
/// io_uring call ready.
#[test]
fn a_device_without_poll_support_is_ready() {
    each(&POLLERS, |engine| {
        let null = File::open("/dev/null").expect("null");
        let _ticket = engine.submit(poll(null.as_fd().into(), PollInterest::IN)).expect("poll");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(PollEvents::IN.bits()));
    });
    each(&[URING, EPOLL], |engine| {
        let null = File::open("/dev/null").expect("null");
        let refused = engine
            .submit(poll(null.as_fd().into(), PollInterest::PRI))
            .expect_err("it never has priority data");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
    });
}

#[test]
fn a_link_timeout_bounds_a_poll() {
    each(&[URING], |engine| {
        let (read, _write) = std::io::pipe().expect("pipe");
        let id = engine.register(OwnedFd::from(read)).expect("register");
        let deadline = SyscallOp::LinkTimeout { duration: Duration::from_millis(10) };
        let [polled, _timer] =
            engine.submit_chain([poll(id.into(), PollInterest::IN), deadline]).expect("chain");
        let done = [only(engine), only(engine)];
        let ended = done.iter().find(|done| done.cookie == polled.cookie()).expect("poll");
        assert_eq!(ended.outcome, SKIPPED);
    });
}

#[test]
fn a_fence_wait_refuses_other_descriptors() {
    each(&POLLERS, |engine| {
        let (read, _write) = std::io::pipe().expect("pipe");
        let refused = engine
            .submit(SyscallOp::FenceWait { target: read.as_fd().into() })
            .expect_err("a pipe");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
    });
}

#[test]
#[ignore = "requires root and sw_sync"]
fn a_fence_wait_completes_when_the_fence_signals() {
    each(&POLLERS, |engine| {
        let timeline = Timeline::new();
        let fence = timeline.fence(1);
        let wait = || SyscallOp::FenceWait { target: fence.as_fd().into() };
        let _ticket = engine.submit(wait()).expect("wait");
        assert!(engine.reap().is_none(), "unsignalled");
        timeline.advance();
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::FenceWait);
        let _ticket = engine.submit(wait()).expect("already signalled");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let pending = timeline.fence(5);
        let ticket =
            engine.submit(SyscallOp::FenceWait { target: pending.as_fd().into() }).expect("wait");
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, SKIPPED);
    });
}

/// A failed fence polls readable, so only its status can stop the write.
#[test]
#[ignore = "requires root and sw_sync"]
fn a_failed_fence_stops_the_write_after_it() {
    each(&POLLERS, |engine| {
        let timeline = Timeline::new();
        let fence = engine.register(timeline.fence(1)).expect("register");
        let file = File::from(scratch_file());
        let out = engine.register(OwnedFd::from(file.try_clone().expect("dup"))).expect("register");
        let graph = OpGraph::build(|g| {
            let ready = g.add(SyscallOp::FenceWait { target: fence.into() }, &[])?;
            g.add(
                SyscallOp::Write { target: out.into(), buf: filled(b"bad"), offset: Some(0) },
                &[ready],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("submit");
        assert!(engine.reap().is_none());
        drop(timeline);
        let done = graph_done(engine, &tickets);
        let TerminalOutcome::Failed { error, .. } = done[0].outcome else {
            panic!("a failure, got {:?}", done[0].outcome)
        };
        assert_eq!(error.kind(), ErrorKind::FenceFailed);
        assert_eq!(error.os_code(), rustix::io::Errno::NOENT.raw_os_error());
        assert_eq!(done[1].outcome, SKIPPED);
        assert_eq!(file.metadata().expect("metadata").len(), 0, "nothing was written");
    });
}

/// The kernel would start the write of a linked chain after a failed fence.
#[test]
#[ignore = "requires root and sw_sync"]
fn a_chain_may_only_bound_a_fence() {
    each(&[URING], |engine| {
        let timeline = Timeline::new();
        let fence = engine.register(timeline.fence(1)).expect("register");
        let wait = || SyscallOp::FenceWait { target: fence.into() };
        let write = SyscallOp::Write { target: fence.into(), buf: filled(b"x"), offset: Some(0) };
        let refused = engine.submit_chain([wait(), write]).expect_err("a write");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let deadline = SyscallOp::LinkTimeout { duration: Duration::from_millis(10) };
        let [waited, _timer] = engine.submit_chain([wait(), deadline]).expect("chain");
        let done = [only(engine), only(engine)];
        let ended = done.iter().find(|done| done.cookie == waited.cookie()).expect("wait");
        assert_eq!(ended.outcome, SKIPPED);
    });
}
