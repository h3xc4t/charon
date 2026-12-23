//! `PollReady` on every Unix primary, and behind the pool's waiting opt-in.

#![expect(
    clippy::expect_used,
    clippy::result_large_err,
    reason = "test helpers panic, and the graph builder returns rejected operations intact"
)]

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

#[cfg(kqueue)]
use crate::engine::shared_tests::KQUEUE;
#[cfg(any(target_os = "linux", kqueue))]
use crate::engine::shared_tests::{PCB, POOL, config};
use crate::engine::shared_tests::{POLLERS, SKIPPED, each, filled, only};
use crate::engine::*;
use crate::op::{PollEvents, PollInterest};

fn temporary() -> std::fs::File {
    let path = std::env::temp_dir().join(format!("charon-poll-{}", std::process::id()));
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .expect("temporary file");
    std::fs::remove_file(path).ok();
    file
}

pub(super) const fn poll<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    interest: PollInterest,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::PollReady { target, interest }
}

/// The conditions a completed poll reports, checked against its count.
fn seen(done: &Completion<Heap>) -> PollEvents {
    let events = if let Done::PollReady(events) = done.done { events } else { None };
    let events = events.expect("a completed poll");
    assert_eq!(done.outcome, TerminalOutcome::Completed(events.bits()));
    events
}

fn submit_poll<'env>(
    engine: &mut Engine<'env, Heap>,
    target: TargetDescriptor<'env, '_>,
    interest: PollInterest,
) -> Ticket<'env, Running> {
    engine.submit(poll(target, interest)).expect("poll")
}

/// The pipes stay blocking: the operation never changes their mode.
#[test]
fn a_poll_waits_for_data_and_leaves_it() {
    each(&POLLERS, |engine| {
        let (mut read, mut write) = std::io::pipe().expect("pipe");
        let _ticket = submit_poll(engine, read.as_fd().into(), PollInterest::IN);
        assert!(engine.reap().is_none(), "nothing to read yet");
        write.write_all(b"xy").expect("write");
        assert!(seen(&only(engine)).contains(PollEvents::IN));
        let mut bytes = [0; 2];
        read.read_exact(&mut bytes).expect("the poll took nothing");
        assert_eq!(&bytes, b"xy");
        assert!(!crate::sys::os::is_nonblocking(read.as_fd()).expect("mode"));
    });
}

#[test]
fn a_poll_of_both_directions_reports_each() {
    each(&POLLERS, |engine| {
        let (near, mut far) = UnixStream::pair().expect("pair");
        let both = PollInterest::IN | PollInterest::OUT;
        let _ticket = submit_poll(engine, near.as_fd().into(), both);
        assert_eq!(seen(&only(engine)), PollEvents::OUT, "only writable");
        far.write_all(b"x").expect("write");
        let _ticket = submit_poll(engine, near.as_fd().into(), both);
        assert_eq!(seen(&only(engine)), PollEvents::IN | PollEvents::OUT);
        // No registration of the ended polls fires into a later one.
        let quiet = submit_poll(engine, far.as_fd().into(), PollInterest::IN);
        assert!(engine.reap().is_none(), "nothing sent the other way");
        let _canceling = engine.cancel(quiet);
        assert_eq!(only(engine).outcome, SKIPPED);
    });
}

#[test]
fn a_poll_reports_the_peer_closing() {
    each(&POLLERS, |engine| {
        let (read, write) = std::io::pipe().expect("pipe");
        let _ticket = submit_poll(engine, read.as_fd().into(), PollInterest::IN);
        assert!(engine.reap().is_none());
        drop(write);
        let events = seen(&only(engine));
        assert!(events.contains(PollEvents::HUP), "{events:?}");

        let (read, write) = std::io::pipe().expect("pipe");
        drop(read);
        let gone = PollEvents::ERR | PollEvents::HUP;
        let closed = Instant::now();
        // A child that another test forks holds a copy until it calls `exec`.
        let events = loop {
            let _ticket = submit_poll(engine, write.as_fd().into(), PollInterest::OUT);
            let events = seen(&only(engine));
            if events.intersects(gone) || closed.elapsed().as_secs() >= 10 {
                break events;
            }
        };
        // Linux reports the missing reader as an error, others as a hangup.
        assert!(events.intersects(gone), "{events:?}");
    });
}

#[test]
fn a_poll_refuses_what_is_always_ready() {
    each(&POLLERS, |engine| {
        let file = temporary();
        let directory = std::fs::File::open(std::env::temp_dir()).expect("directory");
        for fd in [file.as_fd(), directory.as_fd()] {
            let refused = engine.submit(poll(fd.into(), PollInterest::IN)).expect_err("a file");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            core::assert_matches!(refused.op, SyscallOp::PollReady { .. });
        }
        let (read, _write) = std::io::pipe().expect("pipe");
        let refused = engine
            .submit(poll(read.as_fd().into(), PollInterest::empty()))
            .expect_err("nothing to wait for");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn a_canceled_poll_ends_without_effect() {
    each(&POLLERS, |engine| {
        let (read, mut write) = std::io::pipe().expect("pipe");
        let ticket = submit_poll(engine, read.as_fd().into(), PollInterest::IN);
        let ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (ticket.cookie(), SKIPPED));
        core::assert_matches!(done.done, Done::PollReady(None));
        write.write_all(b"x").expect("write");
        assert!(engine.reap().is_none(), "no registration is left");
    });
}

#[test]
fn polls_fill_the_engine_and_release_their_files() {
    each(&POLLERS, |engine| {
        let (read, mut write) = std::io::pipe().expect("pipe");
        let id = engine.register(OwnedFd::from(read)).expect("register");
        let tickets: Vec<_> =
            (0..8).map(|_| submit_poll(engine, id.into(), PollInterest::IN)).collect();
        let refused = engine.submit(poll(id.into(), PollInterest::IN)).expect_err("full");
        assert_eq!(refused.error.kind(), ErrorKind::Busy);
        write.write_all(b"x").expect("write");
        for _ in &tickets {
            assert!(seen(&only(engine)).contains(PollEvents::IN));
        }
        drop(engine.unregister(id).expect("released"));
        let stale = engine.submit(poll(id.into(), PollInterest::IN)).expect_err("stale");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
    });
}

#[test]
fn teardown_ends_a_waiting_poll() {
    let (read, _write) = std::io::pipe().expect("pipe");
    each(&POLLERS, |engine| {
        let _ticket = submit_poll(engine, read.as_fd().into(), PollInterest::IN);
        assert_eq!(engine.in_flight(), 1);
    });
}

/// A write that needs room starts only once the poll before it ended.
#[test]
fn a_graph_runs_on_after_a_poll() {
    each(&POLLERS, |engine| {
        let (read, mut write) = std::io::pipe().expect("pipe");
        let gate = engine.register(OwnedFd::from(read)).expect("register");
        let file = temporary();
        let out = engine.register(OwnedFd::from(file.try_clone().expect("dup"))).expect("register");
        let graph = OpGraph::build(|g| {
            let ready = g.add(poll(gate.into(), PollInterest::IN), &[])?;
            g.add(
                SyscallOp::Write { target: out.into(), buf: filled(b"go"), offset: Some(0) },
                &[ready],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("submit");
        assert!(engine.reap().is_none());
        assert_eq!(file.metadata().expect("metadata").len(), 0, "the write waits");
        write.write_all(b"x").expect("write");
        let (polled, written) = (only(engine), only(engine));
        assert_eq!(
            tickets.iter().map(Ticket::cookie).collect::<Vec<_>>(),
            [polled.cookie, written.cookie]
        );
        assert!(seen(&polled).contains(PollEvents::IN));
        assert_eq!(written.outcome, TerminalOutcome::Completed(2));
    });
}

/// Without the opt-in no worker may wait; with it, one local worker does.
#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn the_pool_polls_only_behind_its_opt_in() {
    each(&[POOL], |engine| {
        let (read, _write) = std::io::pipe().expect("pipe");
        let refused =
            engine.submit(poll(read.as_fd().into(), PollInterest::IN)).expect_err("a wait");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    });
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT).with_local_workers(1);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (read, mut write) = std::io::pipe().expect("pipe");
        let ticket = submit_poll(engine, read.as_fd().into(), PollInterest::IN);
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        write.write_all(b"x").expect("write");
        assert!(seen(&only(engine)).contains(PollEvents::IN));
    })
    .expect("engine");
}

/// No kqueue filter reports it everywhere; `poll(2)` does.
#[cfg(kqueue)]
#[test]
fn kqueue_refuses_priority_data() {
    each(&[KQUEUE], |engine| {
        let (near, _far) = UnixStream::pair().expect("pair");
        let refused = engine
            .submit(poll(near.as_fd().into(), PollInterest::PRI | PollInterest::IN))
            .expect_err("priority");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    });
}

/// TCP out-of-band data is priority data.
#[cfg(any(target_os = "linux", event_ports))]
#[test]
fn a_poll_reports_priority_data() {
    each(&POLLERS, |engine| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let near =
            std::net::TcpStream::connect(listener.local_addr().expect("name")).expect("connect");
        let (far, _) = listener.accept().expect("accept");
        let _ticket = submit_poll(engine, near.as_fd().into(), PollInterest::PRI);
        assert!(engine.reap().is_none());
        rustix::net::send(&far, b"!", rustix::net::SendFlags::OOB).expect("urgent");
        assert!(seen(&only(engine)).contains(PollEvents::PRI));
    });
}
