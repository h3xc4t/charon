//! Engine contracts exercised against each applicable Unix primary.
#![expect(
    clippy::expect_used,
    clippy::result_large_err,
    clippy::excessive_nesting,
    reason = "test helpers panic and per-backend graph builders propagate rejected operations intact"
)]

pub(super) use super::shared_tests::*;
use super::*;

use crate::buf::Heap;
use crate::op::{
    Disposition, FileAccess, FileKind, IpFamily, Metadata, SocketDomain, SocketType, Symlinks,
    UnlinkKind,
};
use crate::options::{ReuseMode, SocketSetup};
use crate::path::MetadataBuf;
use crate::resource::Directory;
use crate::state::Unsubmitted;
use std::os::fd::{AsFd, OwnedFd};

/// A pipe `engine`'s primary takes: `poll(2)` does not say how much is ready,
/// so its driver declines a blocking one.
#[expect(clippy::expect_used, reason = "test helper fails by panicking")]
fn pipe_for(engine: &Engine<'_, Heap>) -> (std::io::PipeReader, std::io::PipeWriter) {
    let (reader, writer) = std::io::pipe().expect("pipe");
    if engine.active_backends().intersects(POLL_LIKE) {
        rustix::io::ioctl_fionbio(&reader, true).expect("nonblocking");
        rustix::io::ioctl_fionbio(&writer, true).expect("nonblocking");
    }
    (reader, writer)
}

/// `poll(2)` does not bound what a blocking transfer would wait for.
#[test]
fn poll_declines_a_blocking_pipe() {
    each(&[POLL], |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        rustix::io::write(&writer, b"ready").expect("write");
        let rejected = engine.submit(read_op(reader.as_fd().into(), 8)).expect_err("blocking");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);

        rustix::io::ioctl_fionbio(&reader, true).expect("nonblocking");
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
    });
}

#[test]
fn pipe_round_trip() {
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(b"obol"),
                offset: None,
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        let _ticket = engine.submit(read_op(reader.as_fd().into(), 16)).expect("submit");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
    });
}

/// A readiness backend must never block the engine thread: a write
/// larger than the pipe completes short instead of waiting for a
/// reader.
#[test]
fn large_pipe_write_completes_short() {
    each(&POLLERS, |engine| {
        let (_reader, writer) = pipe_for(engine);
        let started = Instant::now();
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(&vec![7; 1 << 20]),
                offset: None,
            })
            .expect("submit");
        let written = only(engine).outcome.to_result().expect("write");
        assert!(written > 0 && written < 1 << 20, "{written}");
        assert!(started.elapsed() < Duration::from_secs(5));

        let (_reader, writer) = pipe_for(engine);
        let wbufs = vectored_vec([filled(&vec![7; 1 << 19]), filled(&vec![8; 1 << 19])]);
        let _ticket = engine
            .submit(SyscallOp::Writev { target: writer.as_fd().into(), bufs: wbufs, offset: None })
            .expect("submit writev");
        let written = only(engine).outcome.to_result().expect("writev");
        assert!(written > 0 && written < 1 << 20, "{written}");
    });
}

#[test]
fn cancelled_read_returns_its_buffer() {
    each(&POLLERS, |engine| {
        let (reader, _writer) = pipe_for(engine);
        let ticket = engine.submit(read_op(reader.as_fd().into(), 32)).expect("submit");
        assert!(engine.reap().is_none(), "nothing was written to the pipe");
        assert_eq!((engine.in_flight(), engine.in_limbo()), (1, 0));

        let ticket = engine.cancel(ticket);
        assert_eq!(engine.in_limbo(), 1);
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!((engine.in_flight(), engine.in_limbo()), (0, 0));
    });
}

#[test]
fn cancel_after_completion_is_harmless() {
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: writer.as_fd().into(),
                buf: filled(b"obol"),
                offset: None,
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));

        let read = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        // Reaped already: cancelling is a no-op.
        let _canceling = engine.cancel(read);
        assert_eq!(engine.in_flight(), 0);
        assert!(engine.wait().expect("wait").is_none());
    });
}

/// The claim eager submission rests on: once `submit` returns, the
/// backend holds its own reference to the file, so the borrow may end.
#[test]
fn target_may_be_closed_once_submitted() {
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let ticket = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
        drop(reader);

        std::io::Write::write_all(&mut &writer, b"lethe").expect("write");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(5));
        core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"lethe");
    });
}

#[test]
fn directories_are_created_renamed_and_removed() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("paths");
        let id = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register");
        let borrowed = Some(scratch.dir.as_fd().into());
        let registered = Some(id.into());
        let expected = if engine.active_backends().contains(BackendMask::LINUX_IO_URING) {
            Backend::LinuxIoUring
        } else {
            Backend::BlockingPool
        };

        let ticket = engine
            .submit(SyscallOp::MkdirAt { dir: borrowed, path: path("asphodel") })
            .expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(expected));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::MkdirAt(back) = done.done else { panic!("not a mkdir") };
        assert_eq!(back.as_c_str(), c"asphodel");
        assert!(scratch.has("asphodel"));

        // It exists now. Registered directories go by number, never by
        // fixed-file index, which io_uring refuses for paths.
        let _ticket =
            engine.submit(SyscallOp::MkdirAt { dir: registered, path: back }).expect("submit");
        assert_failed(only(engine).outcome, ErrorKind::AlreadyExists);

        let _ticket = engine
            .submit(SyscallOp::RenameAt {
                from_dir: registered,
                from: path("asphodel"),
                to_dir: borrowed,
                to: path("elysium"),
            })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::RenameAt { from, to } = done.done else { panic!("not a rename") };
        assert_eq!((from.as_c_str(), to.as_c_str()), (c"asphodel", c"elysium"));
        assert!(!scratch.has("asphodel") && scratch.has("elysium"));

        let unlink = |name, kind| SyscallOp::UnlinkAt { dir: registered, path: path(name), kind };
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::File)).expect("submit");
        // Linux and DragonFly (native 6.4.2 run on HAMMER2) report EISDIR.
        // Darwin and the other BSDs report EPERM.
        let expected = if cfg!(any(target_os = "linux", target_os = "dragonfly")) {
            ErrorKind::IsADirectory
        } else {
            ErrorKind::PermissionDenied
        };
        assert_failed(only(engine).outcome, expected);
        assert!(scratch.has("elysium"), "unchanged after the failure");
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::UnlinkAt(ref back) if back.as_c_str() == c"elysium");
        assert!(!scratch.has("elysium"));
        let _ticket = engine.submit(unlink("elysium", UnlinkKind::Directory)).expect("submit");
        assert_failed(only(engine).outcome, ErrorKind::NotFound);

        // Every hold on the directory ended with its operation.
        drop(engine.unregister(id).expect("unregister"));
    });
}

#[test]
fn absolute_paths_need_no_directory() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("absolute");
        let absolute = scratch.path.join("tartarus");
        let absolute = absolute.to_str().expect("UTF-8 temporary directory");
        let _ticket =
            engine.submit(SyscallOp::MkdirAt { dir: None, path: path(absolute) }).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        assert!(scratch.has("tartarus"));
    });
}

pub(super) fn file_contents(file: &OwnedFd, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let read = rustix::io::pread(file, &mut bytes, 0).expect("pread");
    bytes.truncate(read);
    bytes
}

/// Waits for every completion and returns them in ticket order.
pub(super) fn graph_done<'e, S: KernelSource>(
    engine: &mut Engine<'e, S>,
    tickets: &[Ticket<'e, Running>],
) -> Vec<Completion<S>> {
    let mut done: Vec<Option<Completion<S>>> = tickets.iter().map(|_| None).collect();
    while let Some(completion) = engine.wait().expect("wait") {
        let at = tickets
            .iter()
            .position(|ticket| ticket.cookie() == completion.cookie)
            .and_then(|at| done.get_mut(at))
            .expect("a ticket of the graph");
        assert!(at.is_none(), "one completion per node");
        *at = Some(completion);
    }
    done.into_iter().map(|completion| completion.expect("every node completes")).collect()
}

pub(super) fn outcomes_of<S: KernelSource>(done: &[Completion<S>]) -> Vec<TerminalOutcome> {
    done.iter().map(|completion| completion.outcome).collect()
}

#[test]
fn file_write_sync_read() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let target = TargetDescriptor::Borrowed(file.as_fd());

        let ticket = engine
            .submit(SyscallOp::Write { target, buf: filled(b"hello, styx"), offset: Some(0) })
            .expect("submit write");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(11));
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

        for data_only in [true, false] {
            let ticket = engine.submit(SyscallOp::FsSync { target, data_only }).expect("submit");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::FsSync);
        }

        let _ticket = engine
            .submit(SyscallOp::Read {
                target,
                buf: IoBuf::try_heap(64).expect("heap"),
                offset: Some(7),
            })
            .expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"styx");

        assert_eq!(engine.in_flight(), 0);
        assert!(engine.wait().expect("wait").is_none());
    });
}

#[test]
fn admission_control_pushes_back() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let capacity = engine.capacity();
        let op = |engine: &Engine<'_, Heap>| {
            if engine.active_backends() == POOL {
                read_op(file.as_fd().into(), 8)
            } else {
                SyscallOp::Timeout { duration: Duration::from_millis(1) }
            }
        };
        let (mut accepted, mut seen, mut rejections) = (Vec::new(), Vec::new(), 0);
        while accepted.len() < capacity * 8 {
            match engine.submit(op(engine)) {
                Ok(ticket) => accepted.push(ticket.cookie()),
                Err(rejected) => {
                    assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                    assert_eq!(engine.in_flight(), capacity);
                    rejections += 1;
                    seen.push(only(engine).cookie);
                }
            }
        }
        while let Some(done) = engine.wait().expect("wait") {
            seen.push(done.cookie);
        }
        assert!(rejections > 0);
        seen.sort_by_key(CompletionCookie::raw_value);
        accepted.sort_by_key(CompletionCookie::raw_value);
        assert_eq!(seen, accepted);
    });
}

/// A full engine still reports an operation no backend can take as
/// unsupported, not as "retry later".
#[test]
fn unsupported_wins_over_busy() {
    let config = config(POOL).with_capacity(1);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let file = scratch_file();
        let _held = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
        let rejected = engine
            .submit(SyscallOp::Timeout { duration: Duration::ZERO })
            .expect_err("the pool has no timers");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

#[test]
fn queued_operations_run_on_every_primary() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        let write = SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) };
        let ticket = engine.queue(write).expect("queue");
        assert_eq!(engine.in_flight(), 1, "accepted when queue returns");
        engine.flush().expect("flush");
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (ticket.cookie(), TerminalOutcome::Completed(4)));
    });
}

#[test]
fn registered_files() {
    each(&ALL, |engine| {
        let id = engine.register(scratch_file()).expect("register");
        let _ticket = engine
            .submit(SyscallOp::Write { target: id.into(), buf: filled(b"charon"), offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: id.into(),
                buf: IoBuf::try_heap(8).expect("heap"),
                offset: Some(0),
            })
            .expect("submit");
        core::assert_matches!(only(engine).done, Done::Read(ref buf) if buf.as_slice() == b"charon"
        );

        let _file = engine.unregister(id).expect("unregister");
        assert_eq!(engine.unregister(id).expect_err("gone").kind(), ErrorKind::BadDescriptor);
        let stale = engine.submit(read_op(id.into(), 8)).expect_err("stale registration");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// `register_as` hands a descriptor of another kind back, unchanged
/// and unregistered; one of its kind gets the typed id.
#[test]
fn registering_as_the_wrong_kind_hands_the_descriptor_back() {
    use std::os::fd::AsRawFd as _;

    use crate::resource::{Directory, Seekable};

    each(&ALL, |engine| {
        let file = scratch_file();
        let number = file.as_raw_fd();
        let (error, back) = engine.register_as::<Directory>(file).expect_err("not a directory");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(back.as_raw_fd(), number, "the same descriptor comes back");
        assert!(engine.files.iter().next().is_none(), "nothing stays registered");

        let id = engine.register_as::<Seekable>(back).expect("a regular file");
        let _ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(id).expect("unregister"));
    });
}

#[test]
fn a_reused_file_slot_reaches_the_new_file() {
    each(&ALL, |engine| {
        let (old, new) = (scratch_file(), scratch_file());
        let first = engine.register(old.try_clone().expect("dup")).expect("register");
        drop(engine.unregister(first).expect("unregister"));
        let second = engine.register(new.try_clone().expect("dup")).expect("register");
        assert_eq!(second.id().index, first.id().index, "the slot is reused");
        let _ticket = engine
            .submit(SyscallOp::Write { target: second.into(), buf: filled(b"x"), offset: Some(0) })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        assert_eq!(file_contents(&new, 1), b"x");
        assert_eq!(file_contents(&old, 1), b"");
    });
}

/// Several operations may be in flight on one registered descriptor.
#[test]
fn concurrent_operations_on_one_registered_descriptor() {
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let id = engine.register(reader).expect("register");
        let first = engine.submit(read_op(id.into(), 4)).expect("first");
        let second = engine.submit(read_op(id.into(), 4)).expect("second");
        assert!(engine.reap().is_none());

        std::io::Write::write_all(&mut &writer, b"abcdefgh").expect("write");
        let mut cookies = vec![only(engine).cookie, only(engine).cookie];
        cookies.sort_by_key(CompletionCookie::raw_value);
        let mut expected = vec![first.cookie(), second.cookie()];
        expected.sort_by_key(CompletionCookie::raw_value);
        assert_eq!(cookies, expected);
    });
}

/// A descriptor opened in the wrong direction fails instead of waiting
/// for a readiness that never comes.
#[test]
fn wrong_direction_fails() {
    each(&POLLERS, |engine| {
        use rustix::fs::{Mode, OFlags, open};
        let scratch = Scratch::new("wrong-direction");
        // FreeBSD's anonymous pipes are bidirectional.
        let reader = open(
            scratch.fifo(),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("read-only FIFO");
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: reader.as_fd().into(),
                buf: filled(b"x"),
                offset: None,
            })
            .expect("submit");
        let error = only(engine).outcome.to_result().expect_err("read end is not writable");
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
    });
}

#[test]
fn drop_with_operations_in_flight_does_not_hang() {
    for backends in ALL {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let file = scratch_file();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            for _ in 0..2 {
                // Some backends refuse some of these; only the accepted ones matter.
                engine.submit(read_op(reader.as_fd().into(), 4096)).ok();
                engine.submit(read_op(file.as_fd().into(), 4096)).ok();
            }
            engine.submit(SyscallOp::Timeout { duration: Duration::from_secs(3600) }).ok();
            assert!(engine.in_flight() >= 2);
        })
        .expect("engine");
    }
}

#[test]
fn panic_inside_the_scope_does_not_hang() {
    for backends in ALL {
        let outcome = std::panic::catch_unwind(|| {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let file = scratch_file();
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                engine.submit(read_op(reader.as_fd().into(), 64)).ok();
                engine.submit(read_op(file.as_fd().into(), 64)).ok();
                panic!("inside the scope");
            })
        });
        assert!(outcome.is_err(), "{backends:?}");
    }
}

#[test]
fn closing_a_pipe_end_reaches_the_other_end() {
    each(&ALL, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let _ticket =
            engine.submit(SyscallOp::Close { descriptor: writer.into() }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Close(None));
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut &reader, &mut rest).expect("end of stream");
        assert_eq!(rest, b"");
    });
}

#[test]
fn graphs_run_in_order() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let write = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(4).expect("heap"),
                    offset: Some(0),
                },
                &[write],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        assert_eq!(engine.in_flight(), 2, "the read waits in its slot");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(4); 2]);
        let Done::Read(buf) = &done[1].done else { panic!("a read") };
        // Started before the write completed, the read would see nothing.
        assert_eq!(buf.as_slice(), b"styx");
        assert!(engine.graphs.is_empty(), "the graph is forgotten");
    });
}

#[test]
fn a_join_waits_for_every_predecessor() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let first = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"styx"), offset: Some(0) },
                &[],
            )?;
            let second = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"lete"), offset: Some(4) },
                &[],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: Some(0),
                },
                &[first, second],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let done = graph_done(engine, &tickets);
        let Done::Read(buf) = &done[2].done else { panic!("a read") };
        assert_eq!(buf.as_slice(), b"styxlete");
    });
}

#[test]
fn a_short_read_ends_its_dependents() {
    each(&ALL, |engine| {
        let file = scratch_file();
        rustix::io::pwrite(&file, b"ab", 0).expect("pwrite");
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let graph = OpGraph::build(|g| {
            let read = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(4).expect("heap"),
                    offset: Some(0),
                },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"x"), offset: Some(0) },
                &[read],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(2), SKIPPED]);
        assert_eq!(file_contents(&file, 4), b"ab");
    });
}

#[test]
fn an_expired_timeout_ends_its_dependents() {
    each(&POLLERS, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let descriptor: OwnedFd = scratch_file();
        let graph = OpGraph::build(|g| {
            let wait = g.add(SyscallOp::Timeout { duration: Duration::from_millis(1) }, &[])?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"obol"), offset: Some(0) },
                &[wait],
            )?;
            g.add(SyscallOp::Close { descriptor }, &[wait])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        let mut done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(0), SKIPPED, SKIPPED]);
        assert!(file_contents(&file, 4).is_empty(), "the write never ran");
        // A close that never ran hands its descriptor back, open.
        let Done::Close(Some(back)) = done.remove(2).done else { panic!("not closed") };
        rustix::fs::fstat(&back).expect("still open");
    });
}

#[test]
fn cancelling_a_waiting_node_ends_it_and_its_descendants() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let write = |byte: &[u8], at| SyscallOp::Write {
            target: id.into(),
            buf: filled(byte),
            offset: Some(at),
        };
        let graph = OpGraph::build(|g| {
            let root_a = g.add(write(b"a", 0), &[])?;
            let root_b = g.add(write(b"d", 3), &[])?;
            let middle = g.add(write(b"b", 1), &[root_a, root_b])?;
            g.add(write(b"c", 2), &[middle])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("graph");
        // `middle` waits on a join, so it stays pending before any reap.
        let middle = tickets.remove(2);
        let middle = engine.cancel(middle).cookie();
        let mut outcomes = Vec::new();
        while let Some(done) = engine.wait().expect("wait") {
            outcomes.push((done.cookie, done.outcome));
        }
        assert_eq!(outcomes.len(), 4);
        for (cookie, outcome) in outcomes {
            let expected = if cookie == tickets[0].cookie() || cookie == tickets[1].cookie() {
                TerminalOutcome::Completed(1)
            } else {
                assert!(cookie == middle || cookie == tickets[2].cookie());
                SKIPPED
            };
            assert_eq!(outcome, expected);
        }
        assert_eq!(file_contents(&file, 4), b"a\0\0d");
    });
}

#[test]
fn rejected_graphs_come_back_intact() {
    let sizes = [9, 1];
    for backends in ALL {
        let config = config(backends).with_graphs(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = scratch_file();
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let writes = |n| {
                OpGraph::build(|g| {
                    for at in 0..n {
                        let op = SyscallOp::Write {
                            target: id.into(),
                            buf: filled(b"x"),
                            offset: Some(at),
                        };
                        g.add(op, &[])?;
                    }
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph")
            };
            // Nine nodes, eight slots.
            let refused = engine.submit_graph(writes(sizes[0])).expect_err("too many");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(refused.graph.len(), 9);
            assert_eq!(engine.in_flight(), 0);
            // One graph at a time.
            let tickets = engine.submit_graph(writes(sizes[1])).expect("room");
            let refused = engine.submit_graph(writes(sizes[1])).expect_err("one graph");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(engine.in_flight(), 1);
            drop(graph_done(engine, &tickets));
            // A stale registration.
            let stale = engine.register(scratch_file()).expect("register");
            drop(engine.unregister(stale).expect("unregister"));
            let graph = OpGraph::build(|g| {
                let op =
                    SyscallOp::Write { target: stale.into(), buf: filled(b"x"), offset: Some(0) };
                g.add(op, &[])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let refused = engine.submit_graph(graph).expect_err("stale");
            assert_eq!(refused.error.kind(), ErrorKind::BadDescriptor);
            let [GraphOp::Syscall(SyscallOp::Write { buf, .. })] = refused.graph.ops() else {
                panic!("one write")
            };
            assert_eq!(buf.as_slice(), b"x");
            assert!(
                engine
                    .submit_graph(OpGraph::build(|_| Ok::<_, ()>(())).expect("empty"))
                    .expect("empty")
                    .is_empty()
            );
            assert!(engine.graphs.is_empty() && engine.in_flight() == 0);
        })
        .expect("engine");
    }
}

#[test]
fn a_waiting_node_keeps_its_registration() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");
        let other = engine.register(scratch_file()).expect("register");
        let graph = OpGraph::build(|g| {
            let root = g.add(
                SyscallOp::Write { target: other.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"y"), offset: Some(0) },
                &[root],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("graph");
        assert_eq!(engine.unregister(id).expect_err("waited on").kind(), ErrorKind::Busy);
        drop(graph_done(engine, &tickets));
        drop(engine.unregister(id).expect("let go"));
    });
}

#[test]
fn teardown_ends_waiting_nodes() {
    for backends in ALL {
        let file = scratch_file();
        let started = Instant::now();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register(file.try_clone().expect("dup")).expect("register");
            let graph = OpGraph::build(|g| {
                let mut last = g.add(
                    SyscallOp::Write { target: id.into(), buf: filled(b"a"), offset: Some(0) },
                    &[],
                )?;
                for at in 1..4 {
                    let op =
                        SyscallOp::Write { target: id.into(), buf: filled(b"b"), offset: Some(at) };
                    last = g.add(op, &[last])?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("graph");
            let _tickets = engine.submit_graph(graph).expect("graph");
        })
        .expect("engine");
        assert!(started.elapsed() < Duration::from_secs(10), "{backends:?}");
        let outcome = std::panic::catch_unwind(|| {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let id = engine.register(file.try_clone().expect("dup")).expect("register");
                let write = |at| SyscallOp::Write {
                    target: id.into(),
                    buf: filled(b"c"),
                    offset: Some(at),
                };
                let graph = OpGraph::build(|g| {
                    let first = g.add(write(0), &[])?;
                    g.add(write(1), &[first])?;
                    Ok::<_, Rejected<'_, '_, Heap>>(())
                })
                .expect("graph");
                let _tickets = engine.submit_graph(graph).ok();
                panic!("inside the scope");
            })
        });
        assert!(outcome.is_err(), "{backends:?}");
    }
}

#[test]
fn opgraph_merges_linear_contiguous_chains_and_splits_short_outcomes() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let id = engine.register(file.try_clone().expect("dup")).expect("register");

        // 1. Contiguous Write -> Write -> Write merges and writes full data.
        let wg = OpGraph::build(|g| {
            let w0 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"char"), offset: Some(0) },
                &[],
            )?;
            let w1 = g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"on-"), offset: Some(4) },
                &[w0],
            )?;
            g.add(
                SyscallOp::Write { target: id.into(), buf: filled(b"vec"), offset: Some(7) },
                &[w1],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("wg");
        let wt = engine.submit_graph(wg).expect("submit wg");
        let wdone = graph_done(engine, &wt);
        assert_eq!(
            outcomes_of(&wdone),
            vec![
                TerminalOutcome::Completed(4),
                TerminalOutcome::Completed(3),
                TerminalOutcome::Completed(3),
            ]
        );
        assert_eq!(file_contents(&file, 10), b"charon-vec");

        // 2. Contiguous Read -> Read -> Read with short EOF distributes bytes sequentially.
        let rg = OpGraph::build(|g| {
            let r0 = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(5).expect("heap"),
                    offset: Some(0),
                },
                &[],
            )?;
            let r1 = g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(8).expect("heap"),
                    offset: Some(5),
                },
                &[r0],
            )?;
            g.add(
                SyscallOp::Read {
                    target: id.into(),
                    buf: IoBuf::try_heap(4).expect("heap"),
                    offset: Some(13),
                },
                &[r1],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("rg");
        let rt = engine.submit_graph(rg).expect("submit rg");
        let mut rdone = graph_done(engine, &rt);
        assert_eq!(
            outcomes_of(&rdone),
            vec![
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(5),
                TerminalOutcome::Completed(0),
            ]
        );
        let Done::Read(b2) = rdone.remove(2).done else { panic!("r2") };
        let Done::Read(b1) = rdone.remove(1).done else { panic!("r1") };
        let Done::Read(b0) = rdone.remove(0).done else { panic!("r0") };
        assert_eq!(b0.as_slice(), b"charo");
        assert_eq!(b1.as_slice(), b"n-vec");
        assert_eq!(b2.as_slice(), []);
    });
}

#[test]
fn opgraph_merges_long_chains_and_cancel_returns_buffers() {
    for &backends in &ALL {
        let cfg = Config::default().with_capacity(32).with_backends(backends);
        Engine::scope(&PCB, &cfg, |engine| {
            // 3. Long contiguous chain > MAX_IOV (18 nodes) chunks cleanly (16 + 2).
            let file2 = scratch_file();
            let id2 = engine.register(file2.try_clone().expect("dup")).expect("register");
            let long_w = OpGraph::build(|g| {
                let mut prev = g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"aa"), offset: Some(0) },
                    &[],
                )?;
                for idx in 1_u64..18 {
                    let ch = [b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0)); 2];
                    prev = g.add(
                        SyscallOp::Write {
                            target: id2.into(),
                            buf: filled(&ch),
                            offset: Some(idx * 2),
                        },
                        &[prev],
                    )?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("long_w");
            let lwt = engine.submit_graph(long_w).expect("submit long_w");
            let lwdone = graph_done(engine, &lwt);
            assert!(lwdone.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));

            let long_r = OpGraph::build(|g| {
                let mut prev = g.add(
                    SyscallOp::Read {
                        target: id2.into(),
                        buf: IoBuf::try_heap(2).expect("heap"),
                        offset: Some(0),
                    },
                    &[],
                )?;
                for idx in 1_u64..18 {
                    prev = g.add(
                        SyscallOp::Read {
                            target: id2.into(),
                            buf: IoBuf::try_heap(2).expect("heap"),
                            offset: Some(idx * 2),
                        },
                        &[prev],
                    )?;
                }
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("long_r");
            let lrt = engine.submit_graph(long_r).expect("submit long_r");
            let reads_done = graph_done(engine, &lrt);
            assert!(reads_done.iter().all(|c| c.outcome == TerminalOutcome::Completed(2)));
            for (idx, item) in reads_done.into_iter().enumerate() {
                let Done::Read(buf) = item.done else { panic!("read") };
                let ch = b'a'.saturating_add(u8::try_from(idx % 26).unwrap_or(0));
                assert_eq!(buf.as_slice(), &[ch, ch]);
            }

            // 4. Cancel on a merged vectored partner returns every buffer cleanly.
            let cancel_g = OpGraph::build(|g| {
                let w0 = g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"xy"), offset: Some(0) },
                    &[],
                )?;
                g.add(
                    SyscallOp::Write { target: id2.into(), buf: filled(b"zw"), offset: Some(2) },
                    &[w0],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("cancel_g");
            let mut ct = engine.submit_graph(cancel_g).expect("submit cancel_g");
            let _c = engine.cancel(ct.remove(0));
            let c1 = only(engine);
            let c2 = only(engine);
            core::assert_matches!(c1.done, Done::Write(_));
            core::assert_matches!(c2.done, Done::Write(_));
            assert!(engine.graphs.is_empty());
        })
        .expect("engine");
    }
}

/// A non-blocking, close-on-exec descriptor, as every created socket
/// must be.
pub(super) fn assert_socket_flags(fd: &OwnedFd) {
    let status = rustix::fs::fcntl_getfl(fd).expect("getfl");
    assert!(status.contains(rustix::fs::OFlags::NONBLOCK), "non-blocking");
    let flags = rustix::io::fcntl_getfd(fd).expect("getfd");
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "close-on-exec");
}

/// The descriptor a `Socket`, `Accept` or `OpenAt` created, checked for a clean
/// success that reports no byte count.
pub(super) fn created(completion: Completion<Heap>) -> OwnedFd {
    assert_eq!(completion.outcome, TerminalOutcome::Completed(0), "no fd number as a count");
    let fd = match completion.done {
        Done::Socket(fd) | Done::Accept(fd) | Done::OpenAt { file: fd, .. } => fd,
        #[cfg(feature = "compression")]
        Done::Transform { .. } => None,
        #[cfg(feature = "checksum")]
        Done::Checksum { .. } | Done::HandoffChecksum(_) => None,
        #[cfg(feature = "crypto")]
        Done::Buffer(_)
        | Done::Aead { .. }
        | Done::Hash { .. }
        | Done::TlsRecord { .. }
        | Done::CryptoPair { .. }
        | Done::Kdf { .. }
        | Done::Verify { .. }
        | Done::HandoffDigest(_) => None,
        Done::Read(_)
        | Done::ReadDirect(_)
        | Done::WriteDirect(_)
        | Done::Transfer(_)
        | Done::TransferBuffers { .. }
        | Done::Handoff
        | Done::MemAdvise(_)
        | Done::VmCommit
        | Done::VmDecommit
        | Done::MemMap
        | Done::MemUnmap
        | Done::Write(_)
        | Done::Recv(_)
        | Done::Send(_)
        | Done::SendMsg(_)
        | Done::RecvMsg { .. }
        | Done::SendZeroCopy(_)
        | Done::SendMsgZeroCopy(_)
        | Done::RecvZeroCopy(_)
        | Done::SendHandles(_)
        | Done::RecvHandles(_)
        | Done::Connect
        | Done::Bind
        | Done::Listen
        | Done::SetOption
        | Done::Shutdown
        | Done::WatchVnode(_)
        | Done::PollReady(_)
        | Done::FenceWait
        | Done::SerialDrain
        | Done::SerialWait(_)
        | Done::Offload
        | Done::Close(_)
        | Done::Statx { .. }
        | Done::MkdirAt(_)
        | Done::UnlinkAt(_)
        | Done::RenameAt { .. }
        | Done::FsSync
        | Done::RawFcntl
        | Done::RawIoctl
        | Done::RawUringCmd(_)
        | Done::Fallocate
        | Done::Truncate
        | Done::SymlinkAt { .. }
        | Done::LinkAt { .. }
        | Done::FileAdvise
        | Done::SyncFileRange
        | Done::GetXattr { .. }
        | Done::SetXattr { .. }
        | Done::FGetXattr { .. }
        | Done::FSetXattr { .. }
        | Done::Splice
        | Done::Tee
        | Done::CopyFileRange
        | Done::Timeout
        | Done::LinkTimeout
        | Done::SignalWait { .. }
        | Done::Pipe(_)
        | Done::WaitChild { .. }
        | Done::Spawn { .. }
        | Done::FutexWait
        | Done::FutexWake
        | Done::PipeConnect
        | Done::PipeDisconnect
        | Done::LockFile
        | Done::UnlockFile
        | Done::SerialControl
        | Done::I2cControl
        | Done::ResolveDns { .. }
        | Done::Readv(_)
        | Done::Writev(_)
        | Done::ReadvDirect(_)
        | Done::WritevDirect(_) => None,
    };
    let fd = fd.expect("a created descriptor");
    assert_socket_flags(&fd);
    fd
}

pub(super) fn new_socket(engine: &mut Engine<'_, Heap>) -> OwnedFd {
    let _ticket = engine
        .submit(SyscallOp::Socket {
            domain: SocketDomain::Ipv4,
            kind: SocketType::Stream,
            setup: None,
        })
        .expect("submit");
    created(only(engine))
}

pub(super) fn nonblocking(fd: &OwnedFd) -> bool {
    rustix::fs::fcntl_getfl(fd).expect("flags").contains(rustix::fs::OFlags::NONBLOCK)
}

/// NetBSD and OpenBSD give an internet socket no identity, so a blocking
/// one is refused at registration and handed back still blocking.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
#[test]
fn a_blocking_internet_socket_is_refused_intact() {
    each(&POLLERS, |engine| {
        let (error, socket) = engine.register(stream_socket()).expect_err("no identity");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert!(!nonblocking(&socket));
        let socket = engine.register(adoptable(socket)).expect("non-blocking registers");
        drop(engine.unregister(socket).expect("unregister"));
    });
}

/// Registration sets the mode the primary needs and puts back the one
/// it found: a readiness driver gets blocking sockets
/// non-blocking, so `Accept` and `Connect` run where they were
/// refused before; io_uring and the pool leave the mode alone.
/// `unregister` and the end of the scope restore it, as a duplicate
/// the caller kept shows.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn registration_sets_and_restores_the_blocking_mode() {
    use std::net::{TcpListener, TcpStream};

    for backends in ALL {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("address");
            let listener: OwnedFd = listener.into();
            let kept = listener.try_clone().expect("dup");
            assert!(!nonblocking(&kept));
            let id = engine.register(listener).expect("register");
            assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
            if engine.supports(SyscallOpKind::Accept) {
                let _ticket = engine
                    .submit(SyscallOp::Accept { target: id.into(), setup: None })
                    .expect("submit");
                let _client = TcpStream::connect(address).expect("connect");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
            drop(engine.unregister(id).expect("unregister"));
            assert!(!nonblocking(&kept), "unregister restores the mode");

            // Already non-blocking: nothing to undo.
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("socket");
            rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
            let kept_socket = socket.try_clone().expect("dup");
            let id = engine.register(socket).expect("register");
            drop(engine.unregister(id).expect("unregister"));
            assert!(nonblocking(&kept_socket), "a mode it did not set stays");

            // Still registered when the scope ends.
            let server = TcpListener::bind("127.0.0.1:0").expect("bind");
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("socket");
            let kept_socket = socket.try_clone().expect("dup");
            let id = engine.register(socket).expect("register");
            if engine.supports(SyscallOpKind::Connect) {
                let address = server.local_addr().expect("address");
                let _ticket = engine
                    .submit(SyscallOp::Connect { target: id.into(), address: address.into() })
                    .expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            }
            assert_eq!(nonblocking(&kept_socket), readiness);
            kept_socket
        })
        .map(|kept| assert!(!nonblocking(&kept), "the scope's end restores the mode"))
        .expect("engine");
    }
}

/// Registrations of one socket share its mode, which belongs to the
/// open file description: duplicates in one engine, or in two
/// engines on one block. It is restored only when the last of them
/// lets go, by `unregister` or the end of a scope, and a mode charon did not set is never
/// cleared.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn a_shared_socket_keeps_its_mode_until_the_last_registration_goes() {
    for backends in ALL {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        for first_goes_first in [true, false] {
            Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
                let socket = stream_socket();
                let kept = socket.try_clone().expect("dup");
                let other = socket.try_clone().expect("dup");
                let first = engine.register(socket).expect("register");
                let second = engine.register(other).expect("register");
                assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
                let (early, late) =
                    if first_goes_first { (first, second) } else { (second, first) };
                drop(engine.unregister(early).expect("unregister"));
                assert_eq!(nonblocking(&kept), readiness, "another registration remains");
                drop(engine.unregister(late).expect("unregister"));
                assert!(!nonblocking(&kept), "the last one restores the mode");
            })
            .expect("engine");
        }

        Engine::<Heap>::scope(&PCB, &config(backends), |outer| {
            let socket = stream_socket();
            let kept = socket.try_clone().expect("dup");
            let [first, second] = [(); 2].map(|()| socket.try_clone().expect("dup"));
            let id = outer.register(socket).expect("register");
            Engine::<Heap>::scope(&PCB, &config(backends), |inner| {
                let id = inner.register(first).expect("register");
                drop(inner.unregister(id).expect("unregister"));
                assert_eq!(nonblocking(&kept), readiness, "the other engine's remains");
                // Still registered when the inner scope ends.
                inner.register(second).expect("register");
            })
            .expect("engine");
            assert_eq!(nonblocking(&kept), readiness, "the inner scope's end leaves it");
            drop(outer.unregister(id).expect("unregister"));
            assert!(!nonblocking(&kept), "the last one restores the mode");
        })
        .expect("engine");

        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let socket = stream_socket();
            rustix::io::ioctl_fionbio(&socket, true).expect("non-blocking");
            let kept = socket.try_clone().expect("dup");
            let other = socket.try_clone().expect("dup");
            let first = engine.register(socket).expect("register");
            let second = engine.register(other).expect("register");
            drop(engine.unregister(first).expect("unregister"));
            drop(engine.unregister(second).expect("unregister"));
            assert!(nonblocking(&kept), "a mode charon did not set stays");
        })
        .expect("engine");
    }
}

/// A borrowed `Accept` in flight on a readiness primary counts like
/// a registration: letting go of the registration that made the
/// socket non-blocking leaves it so until the accept ends, so `accept`
/// never runs on a blocking socket. (On the registered id, the
/// accept keeps `unregister` `Busy` instead.) io_uring changes no
/// mode at all.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn an_accept_in_flight_keeps_its_socket_non_blocking() {
    for backends in POLLERS {
        let readiness = backends.intersects(BackendMask::ALL_READINESS);
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let kept = OwnedFd::from(listener.try_clone().expect("dup"));
            let id = engine.register(OwnedFd::from(listener)).expect("register");
            assert_eq!(nonblocking(&kept), readiness, "{backends:?}");
            let ticket = engine
                .submit(SyscallOp::Accept { target: kept.as_fd().into(), setup: None })
                .expect("submit");
            drop(engine.unregister(id).expect("unregister"));
            assert_eq!(nonblocking(&kept), readiness, "the accept still needs it");
            let _canceling = engine.cancel(ticket);
            core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
            assert!(!nonblocking(&kept), "the accept's end restores the mode");
        })
        .expect("engine");
    }
}

/// An address that refuses connections while the second value lives.
fn refused_address() -> (core::net::SocketAddr, Option<OwnedFd>) {
    // Hold the port against parallel tests on kernels that refuse a
    // connection to a bound, non-listening socket.
    let held = stream_socket();
    rustix::net::bind(&held, &core::net::SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    let address =
        rustix::net::getsockname(&held).expect("address").try_into().expect("an internet address");
    // XNU, NetBSD and OpenBSD can time out while the bound socket owns the port.
    let drops = cfg!(any(target_vendor = "apple", target_os = "netbsd", target_os = "openbsd"));
    (address, (!drops).then_some(held))
}

#[test]
fn a_refused_connect_fails() {
    each(&POLLERS, |engine| {
        let (address, _held) = refused_address();
        let client = new_socket(engine);
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address: address.into() })
            .expect("connect");
        let outcome = only(engine).outcome;
        core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::ConnectionRefused
            ,
            "{outcome:?}"
        );
    });
}

/// A staged connect is prepared at a later kernel entry, so its
/// address must live in the engine, not on the caller's stack. Also
/// covers registered targets for every new socket operation.
#[test]
fn staged_connects_on_registered_sockets() {
    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let listening = engine.register(listener).expect("register listener");
        let client = new_socket(engine);
        let client = engine.register(client).expect("register client");
        let _connect = engine
            .queue(SyscallOp::Connect { target: client.into(), address: address.into() })
            .expect("queue");
        let accept = engine
            .submit(SyscallOp::Accept { target: listening.into(), setup: None })
            .expect("accept");
        let mut server = None;
        while let Some(done) = engine.wait().expect("wait") {
            if done.cookie == accept.cookie() {
                server = Some(created(done));
            } else {
                assert_eq!(done.outcome, TerminalOutcome::Completed(0), "connected");
            }
        }
        let server = server.expect("accepted");
        let _shutdown = engine
            .submit(SyscallOp::Shutdown { target: client.into(), how: std::net::Shutdown::Both })
            .expect("shutdown");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(server);
    });
}

#[cfg(any(target_os = "linux", kqueue))]
fn accept_connected(listener: &std::net::TcpListener) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    // A client completion can arrive before the server queues the connection.
    let mut readiness = [PollFd::new(listener, PollFlags::IN)];
    let deadline = Timespec { tv_sec: 5, tv_nsec: 0 };
    assert_eq!(poll(&mut readiness, Some(&deadline)), Ok(1), "listener ready");
    drop(listener.accept().expect("peer connected"));
}

// OpenBSD has no TCP keepalive tuning options.
#[cfg(any(target_os = "linux", all(kqueue, not(target_os = "openbsd"))))]
#[test]
fn registered_connect_applies_setup_before_completion() {
    use crate::options::{ConnectFlags, KeepAlive};
    use rustix::net::sockopt;

    for (host, domain) in [("127.0.0.1", SocketDomain::Ipv4), ("::1", SocketDomain::Ipv6)] {
        each(&POLLERS, |engine| {
            let listener = std::net::TcpListener::bind((host, 0)).expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let address = listener.local_addr().expect("address");
            let _socket = engine
                .submit(SyscallOp::Socket { domain, kind: SocketType::Stream, setup: None })
                .expect("create client");
            let socket = created(only(engine));
            let retained = socket.try_clone().expect("inspect socket");
            let id = engine.register(socket).expect("register");
            let mut setup = ConnectSetup::new();
            setup.common.flags = ConnectFlags::NODELAY | ConnectFlags::KEEPALIVE;
            let idle = Duration::from_secs(17);
            setup.common.keepalive = Some(KeepAlive { idle: Some(idle), ..KeepAlive::default() });

            let _ticket = engine
                .submit(SyscallOp::ConnectWithSetup {
                    target: id.into(),
                    address: address.into(),
                    setup: &setup,
                })
                .expect("connect");
            assert_eq!(
                engine.unregister(id).expect_err("setup still pending").kind(),
                ErrorKind::Busy
            );
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(sockopt::tcp_nodelay(&retained), Ok(true));
            assert_eq!(sockopt::socket_keepalive(&retained), Ok(true));
            assert_eq!(sockopt::tcp_keepidle(&retained), Ok(idle));
            accept_connected(&listener);
            drop(engine.unregister(id).expect("setup released registration"));
        });
    }
}

/// An integer socket option, as the kernel has it now.
#[cfg(any(target_os = "linux", kqueue))]
fn int_option(socket: &impl std::os::fd::AsRawFd, level: libc::c_int, name: libc::c_int) -> i32 {
    let mut value = 0_i32;
    let mut len = libc::socklen_t::try_from(size_of_val(&value)).expect("small");
    let out = (&raw mut value).cast();
    // SAFETY: `value` and `len` are live and describe each other.
    let code = unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, out, &raw mut len) };
    assert_eq!(code, 0, "{}", std::io::Error::last_os_error());
    value
}

/// Each tier 2 and tier 3 option reaches the kernel, or fails as
/// `Unsupported` where the system has no route.
#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn set_option_reaches_the_options_of_its_own_system() {
    use crate::options::SocketOption;
    use crate::options::unix::{CongestionAlgorithm, UnixOption};
    use core::num::NonZeroU32;

    const DONE: TerminalOutcome = TerminalOutcome::Completed(0);
    each(&with_inline(), |engine| {
        let (_listener, address) = listener();
        let socket = std::net::TcpStream::connect(address).expect("connect TCP socket");
        let kernel = socket.try_clone().expect("retain readback");
        let id = engine.register(adoptable(socket)).expect("register TCP");
        let mut set = |option| {
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            only(engine).outcome
        };
        let some = |value| NonZeroU32::new(value).expect("nonzero");
        let routed = |outcome, here: bool| match outcome {
            DONE => here,
            TerminalOutcome::Failed { error, .. } => {
                !here && error.kind() == ErrorKind::Unsupported
            }
            TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_) => false,
        };

        assert_eq!(set(SocketOption::Unix(UnixOption::RecvLowat(some(100)))), DONE);
        assert_eq!(int_option(&kernel, libc::SOL_SOCKET, libc::SO_RCVLOWAT), 100);
        assert_eq!(set(SocketOption::Unix(UnixOption::MaxSegment(some(1000)))), DONE);
        let linux = cfg!(target_os = "linux");
        let low_water = linux || cfg!(target_vendor = "apple");
        assert!(routed(set(SocketOption::Unix(UnixOption::NotSentLowat(4096))), low_water));
        let congestion = |name: &str| {
            let algorithm = CongestionAlgorithm::new(name).expect("short name");
            SocketOption::Unix(UnixOption::Congestion(algorithm))
        };
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            use rustix::net::sockopt::tcp_congestion;
            // FreeBSD may have only its default loaded.
            let current = tcp_congestion(&kernel).expect("TCP_CONGESTION");
            let name = if linux { "reno" } else { current.as_str() };
            assert_eq!(set(congestion(name)), DONE);
            assert_eq!(tcp_congestion(&kernel).as_deref(), Ok(name));
            core::assert_matches!(set(congestion("no-such")), TerminalOutcome::Failed { .. });
        }
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        assert!(routed(set(congestion("reno")), false));

        #[cfg(target_os = "linux")]
        linux_options(&mut set, &kernel);
        #[cfg(target_os = "freebsd")]
        {
            use crate::options::freebsd::{FreeBsdOption, TcpFunctionBlock};
            assert_eq!(set(SocketOption::FreeBsd(FreeBsdOption::UserCookie(7))), DONE);
            let stack = TcpFunctionBlock::new("freebsd").expect("short name");
            assert_eq!(set(SocketOption::FreeBsd(FreeBsdOption::FunctionBlock(stack))), DONE);
        }
        #[cfg(target_vendor = "apple")]
        apple_options(&mut set, &kernel);
    });
}

#[cfg(target_vendor = "apple")]
fn apple_options(
    set: &mut impl FnMut(crate::options::SocketOption) -> TerminalOutcome,
    kernel: &std::net::TcpStream,
) {
    use crate::options::SocketOption::Apple;
    use crate::options::apple::{self, AppleOption as O, NetworkServiceType as Service};
    use libc::{IPPROTO_TCP as TCP, SOL_SOCKET as SOCKET};

    const DONE: TerminalOutcome = TerminalOutcome::Completed(0);
    assert_eq!(int_option(kernel, TCP, apple::TCP_NOTSENT_LOWAT), 4096);
    for hold in [true, false] {
        assert_eq!(set(Apple(O::NoPush(hold))), DONE);
        assert_eq!(int_option(kernel, TCP, libc::TCP_NOPUSH) != 0, hold);
    }
    for seconds in [7, 0] {
        assert_eq!(set(Apple(O::ConnectTimeout(seconds))), DONE);
        let read = int_option(kernel, TCP, apple::TCP_CONNECTIONTIMEOUT);
        assert_eq!(u32::try_from(read), Ok(seconds));
    }
    core::assert_matches!(set(Apple(O::ConnectTimeout(u32::MAX))), TerminalOutcome::Failed { .. });
    for (raw, service) in (0..).zip([
        Service::BestEffort,
        Service::Background,
        Service::Signaling,
        Service::InteractiveVideo,
        Service::InteractiveVoice,
        Service::ResponsiveMedia,
        Service::StreamingMedia,
        Service::Management,
        Service::ResponsiveData,
    ]) {
        assert_eq!(set(Apple(O::ServiceType(service))), DONE);
        assert_eq!(int_option(kernel, SOCKET, apple::SO_NET_SERVICE_TYPE), raw);
    }
}

#[cfg(target_os = "linux")]
fn linux_options(
    set: &mut impl FnMut(crate::options::SocketOption) -> TerminalOutcome,
    kernel: &std::net::TcpStream,
) {
    use crate::options::linux::LinuxOption as O;
    use libc::{IPPROTO_TCP as TCP, SOL_SOCKET as SOCKET};

    let millis = Duration::from_millis;
    assert_eq!(int_option(kernel, TCP, libc::TCP_NOTSENT_LOWAT), 4096);
    // The kernel wants `CAP_NET_ADMIN` for the last group.
    for (option, level, name, value, free) in [
        (O::Cork(true), TCP, libc::TCP_CORK, 1, true),
        (O::Cork(false), TCP, libc::TCP_CORK, 0, true),
        (O::UserTimeout(millis(1500)), TCP, libc::TCP_USER_TIMEOUT, 1500, true),
        (O::UserTimeout(Duration::ZERO), TCP, libc::TCP_USER_TIMEOUT, 0, true),
        (O::ThinLinearTimeouts(true), TCP, libc::TCP_THIN_LINEAR_TIMEOUTS, 1, true),
        (O::ThinLinearTimeouts(false), TCP, libc::TCP_THIN_LINEAR_TIMEOUTS, 0, true),
        (O::QuickAck(false), TCP, libc::TCP_QUICKACK, 0, true),
        (O::QuickAck(true), TCP, libc::TCP_QUICKACK, 1, true),
        (O::Priority(5), SOCKET, libc::SO_PRIORITY, 5, true),
        (O::MaxPacingRate(1_000_000), SOCKET, libc::SO_MAX_PACING_RATE, 1_000_000, true),
        (O::PreferBusyPoll(true), SOCKET, libc::SO_PREFER_BUSY_POLL, 1, false),
        (O::PreferBusyPoll(false), SOCKET, libc::SO_PREFER_BUSY_POLL, 0, false),
        (O::BusyPoll(Duration::from_micros(50)), SOCKET, libc::SO_BUSY_POLL, 50, false),
        (O::BusyPollBudget(64), SOCKET, libc::SO_BUSY_POLL_BUDGET, 64, false),
        (O::Mark(9), SOCKET, libc::SO_MARK, 9, false),
    ] {
        let outcome = set(crate::options::SocketOption::Linux(option));
        if let TerminalOutcome::Failed { error, .. } = outcome
            && !free
        {
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{option:?}");
            continue;
        }
        assert_eq!(outcome, TerminalOutcome::Completed(0), "{option:?}");
        // The kernel cannot read the budget back (`ENOPROTOOPT`).
        if name != libc::SO_BUSY_POLL_BUDGET {
            assert_eq!(int_option(kernel, level, name), value, "{option:?}");
        }
    }
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn set_option_changes_registered_tcp_and_refuses_borrowed_and_stale_targets() {
    use crate::options::{Linger, SocketOption};
    use core::num::NonZeroU32;
    use rustix::net::sockopt;

    each(&with_inline(), |engine| {
        let (_listener, address) = listener();
        let socket = std::net::TcpStream::connect(address).expect("connect TCP socket");
        let retained = socket.try_clone().expect("retain readback");
        let option = SocketOption::TcpNoDelay(true);
        let rejected = engine
            .submit(SyscallOp::SetOption { target: socket.as_fd().into(), option })
            .expect_err("borrowed socket");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(false));

        let id = engine.register(adoptable(socket)).expect("register TCP");
        for enabled in [true, false] {
            let ticket = engine
                .submit(SyscallOp::SetOption {
                    target: id.into(),
                    option: SocketOption::TcpNoDelay(enabled),
                })
                .expect("set TCP_NODELAY");
            let cookie = ticket.cookie();
            let _canceled = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!((done.cookie, done.outcome), (cookie, TerminalOutcome::Completed(0)));
            core::assert_matches!(done.done, Done::SetOption);
            assert_eq!(sockopt::tcp_nodelay(&retained), Ok(enabled));
        }
        for enabled in [true, false] {
            let option = SocketOption::KeepAlive(enabled);
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(sockopt::socket_keepalive(&retained), Ok(enabled));
        }
        let mut set = |option| {
            let _ticket =
                engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("set");
            only(engine).outcome
        };
        let linger = Duration::from_secs(3);
        assert_eq!(
            set(SocketOption::Linger(Linger::Timeout(linger))),
            TerminalOutcome::Completed(0)
        );
        assert_eq!(sockopt::socket_linger(&retained), Ok(Some(linger)));
        assert_eq!(set(SocketOption::Linger(Linger::Disabled)), TerminalOutcome::Completed(0));
        assert_eq!(sockopt::socket_linger(&retained), Ok(None));
        let size = NonZeroU32::new(65_536).expect("nonzero");
        assert_eq!(set(SocketOption::RecvBuffer(size)), TerminalOutcome::Completed(0));
        assert!(sockopt::socket_recv_buffer_size(&retained).expect("SO_RCVBUF") >= 65_536);
        assert_eq!(set(SocketOption::SendBuffer(size)), TerminalOutcome::Completed(0));
        assert!(sockopt::socket_send_buffer_size(&retained).expect("SO_SNDBUF") >= 65_536);
        assert_eq!(set(SocketOption::Ttl(17)), TerminalOutcome::Completed(0));
        assert_eq!(sockopt::ip_ttl(&retained), Ok(17));
        core::assert_matches!(set(SocketOption::HopLimit(17)), TerminalOutcome::Failed { .. });
        for _ in 0..engine.capacity() {
            let _ticket = engine
                .submit(SyscallOp::Timeout { duration: Duration::ZERO })
                .expect("fill Inline completion slots");
        }
        let rejected = engine
            .submit(SyscallOp::SetOption { target: id.into(), option })
            .expect_err("full engine");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(false));
        for _ in 0..engine.capacity() {
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        }
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit(SyscallOp::SetOption { target: id.into(), option })
            .expect_err("stale registration");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn set_option_checks_udp_before_running_any_graph_node() {
    use crate::options::SocketOption;
    use rustix::net::sockopt;

    each(&with_inline(), |engine| {
        let (_listener, address) = listener();
        let socket = std::net::TcpStream::connect(address).expect("connect TCP socket");
        let retained = socket.try_clone().expect("retain readback");
        let tcp = engine.register(adoptable(socket)).expect("register TCP");
        let udp = std::net::UdpSocket::bind((core::net::Ipv4Addr::LOCALHOST, 0)).expect("bind UDP");
        let udp = engine.register(adoptable(udp)).expect("register UDP");
        let option = SocketOption::TcpNoDelay(true);
        let graph = OpGraph::build(|graph| {
            let tcp = graph.add(SyscallOp::SetOption { target: tcp.into(), option }, &[])?;
            graph.add(SyscallOp::SetOption { target: udp.into(), option }, &[tcp])?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let rejected = engine.submit_graph(graph).expect_err("UDP is not TCP");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(false));
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn set_option_reports_a_native_failure_once() {
    use crate::options::SocketOption;

    // An ordinary file lets the kernel refuse this already-admitted request.
    // Public engine admission rejects this descriptor before it gets here.
    let file = scratch_file();
    let target = Target { descriptor: file.as_fd(), registered: None };
    let request = Request::SetOption { target, option: SocketOption::TcpNoDelay(true) };
    let mut inline = Inline::new(1).expect("allocate");
    let cookie = CompletionCookie::new_with_raw_value(0);
    core::assert_matches!(inline.start(cookie, &request), Start::Accepted);
    let mut events = VecDeque::new();
    inline.poll(&mut events, Wait::No).expect("poll Inline");
    assert_eq!(events.len(), 1);
    let event = events.pop_front().expect("terminal event");
    let error = event.result.expect_err("setsockopt refuses a file");
    assert_eq!(error.os_code(), libc::ENOTSOCK);
    let held = Held::<Heap, Running>::SetOption;
    assert_eq!(
        outcome(event, held.quiet_failure(), held.quiet_cancel()),
        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
    );
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn set_option_graph_orders_option_changes() {
    use crate::options::SocketOption;
    use rustix::net::sockopt;

    each(&with_inline(), |engine| {
        let (_listener, address) = listener();
        let socket = std::net::TcpStream::connect(address).expect("connect TCP socket");
        let retained = socket.try_clone().expect("retain readback");
        let id = engine.register(adoptable(socket)).expect("register TCP");
        let graph = OpGraph::build(|graph| {
            let first = graph.add(
                SyscallOp::SetOption { target: id.into(), option: SocketOption::TcpNoDelay(true) },
                &[],
            )?;
            graph.add(
                SyscallOp::SetOption { target: id.into(), option: SocketOption::TcpNoDelay(false) },
                &[first],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        assert_eq!(
            engine.unregister(id).expect_err("graph pins the socket").kind(),
            ErrorKind::Busy
        );
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(true));
        let done = graph_done(engine, &tickets);
        assert!(done.iter().all(|event| matches!(event.done, Done::SetOption)
            && event.outcome == TerminalOutcome::Completed(0)));
        assert_eq!(sockopt::tcp_nodelay(&retained), Ok(false));
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn connect_setup_refuses_unsupported_options_before_connect() {
    use crate::options::ConnectFlags;

    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::TCP_FASTOPEN;

        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("preflight");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert_eq!(
            listener.accept().expect_err("no connection").kind(),
            std::io::ErrorKind::WouldBlock
        );

        let setup = ConnectSetup::new();
        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("empty setup");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        accept_connected(&listener);
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn connect_setup_refuses_datagram_before_connect() {
    use crate::options::ConnectFlags;

    each(&POLLERS, |engine| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
        let retained = socket.try_clone().expect("inspect socket");
        let id = engine.register(adoptable(OwnedFd::from(socket))).expect("register UDP");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let address = peer.local_addr().expect("peer address");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("reject UDP before connecting");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(rustix::net::getpeername(&retained), Err(rustix::io::Errno::NOTCONN));
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn connect_setup_refuses_local_stream_socket() {
    use crate::options::ConnectFlags;

    each(&POLLERS, |engine| {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("local stream");
        let id = engine.register(OwnedFd::from(socket)).expect("register");
        let (_listener, address) = listener();
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("reject a local stream before connecting");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn connect_setup_refuses_raw_tcp_before_connect() {
    use crate::options::ConnectFlags;
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, getpeername, ipproto, socket_with};

    let raw_socket = || {
        socket_with(AddressFamily::INET, SocketType::RAW, SocketFlags::CLOEXEC, Some(ipproto::TCP))
    };
    // Raw sockets require CAP_NET_RAW.

    each(&POLLERS, |engine| {
        let socket = match raw_socket() {
            Ok(socket) => socket,
            Err(Errno::PERM | Errno::ACCESS) => return,
            other => other.expect("raw TCP socket"),
        };
        let retained = socket.try_clone().expect("inspect socket");
        let id = engine.register(socket).expect("register");
        let (_listener, address) = listener();
        let before = getpeername(&retained);
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;

        let rejected = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect_err("raw TCP socket must be rejected before connect");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(getpeername(&retained), before);
        assert_eq!(engine.in_flight(), 0);
    });
}

// OpenBSD has no TCP keepalive tuning options.
#[cfg(any(target_os = "linux", all(kqueue, not(target_os = "openbsd"))))]
const REJECTED_TCP_KEEPALIVE: crate::options::KeepAlive = crate::options::KeepAlive {
    // FreeBSD and NetBSD bound the tick count. XNU rejects the signed
    // negative value.
    #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_vendor = "apple"))]
    idle: Some(Duration::from_secs(1 << 31)),
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    idle: None,
    interval: None,
    // Linux and DragonFly reject more than 127 probes.
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    count: core::num::NonZeroU32::new(128),
    #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_vendor = "apple"))]
    count: None,
};

// OpenBSD has no TCP keepalive tuning options.
#[cfg(any(target_os = "linux", all(kqueue, not(target_os = "openbsd"))))]
#[test]
fn connect_setup_failure_reports_the_live_connection() {
    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.keepalive = Some(REJECTED_TCP_KEEPALIVE);
        let _ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("submit");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
        accept_connected(&listener);
        let socket = engine.unregister(id).expect("release connection");
        assert_eq!(rustix::net::sockopt::socket_keepalive(socket), Ok(true));
    });
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn canceled_connect_setup_only_applies_on_success() {
    use crate::options::ConnectFlags;
    use rustix::net::sockopt;

    each(&POLLERS, |engine| {
        let (_listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let mut setup = ConnectSetup::new();
        setup.common.flags = ConnectFlags::NODELAY;
        let ticket = engine
            .submit(SyscallOp::ConnectWithSetup {
                target: id.into(),
                address: address.into(),
                setup: &setup,
            })
            .expect("connect");
        let cookie = ticket.cookie();
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, cookie);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Completed(0) | TerminalOutcome::Canceled(CancelEffect::Uncertain)
        );
        let socket = engine.unregister(id).expect("release connection");
        assert_eq!(
            sockopt::tcp_nodelay(&socket),
            Ok(done.outcome == TerminalOutcome::Completed(0))
        );
    });
}

// OpenBSD has no TCP keepalive tuning options.
#[cfg(any(target_os = "linux", all(kqueue, not(target_os = "openbsd"))))]
#[test]
fn graph_waits_for_connect_setup_before_starting_dependents() {
    use crate::options::CommonConnectSetup;

    const SETUP: ConnectSetup = ConnectSetup {
        common: CommonConnectSetup {
            keepalive: Some(REJECTED_TCP_KEEPALIVE),
            ..CommonConnectSetup::new()
        },
        ..ConnectSetup::new()
    };
    each(&POLLERS, |engine| {
        let (_listener, address) = listener();
        let socket = new_socket(engine);
        let id = engine.register(socket).expect("register");
        let graph = OpGraph::build(|graph| {
            let connect = graph.add(
                SyscallOp::ConnectWithSetup {
                    target: id.into(),
                    address: address.into(),
                    setup: &SETUP,
                },
                &[],
            )?;
            graph.add(
                SyscallOp::Shutdown { target: id.into(), how: std::net::Shutdown::Both },
                &[connect],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        let done = graph_done(engine, &tickets);
        core::assert_matches!(
            done.as_slice(),
            [
                Completion {
                    outcome: TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. },
                    ..
                },
                Completion { outcome: SKIPPED, .. }
            ]
        );
    });
}

/// A connect that fails at once (wrong address family) is a
/// completion, not a rejection, on readiness backends too.
#[test]
fn an_immediately_failing_connect_completes() {
    each(&POLLERS, |engine| {
        let client = new_socket(engine);
        let address = core::net::SocketAddr::from((core::net::Ipv6Addr::LOCALHOST, 9));
        let _connect = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address: address.into() })
            .expect("accepted, then failed");
        let outcome = only(engine).outcome;
        core::assert_matches!(outcome, TerminalOutcome::Failed { .. }, "{outcome:?}");
    });
}

/// Submits a receive of up to eight bytes on `socket`.
fn receive<'e>(
    engine: &mut Engine<'e, Heap>,
    socket: Registered<'e, crate::resource::Sequential>,
) -> Ticket<'e, Running> {
    let buf = IoBuf::try_heap(8).expect("heap");
    engine.submit(SyscallOp::Recv { target: socket.into(), buf }).expect("receive")
}

/// The poller goes on watching a registered socket after a receive that had
/// to wait. Neither a cancelled receive nor a byte that came while none
/// waited may cost a later one its wakeup.
#[test]
fn a_registered_socket_wakes_every_receive() {
    use std::io::Write;
    each(&POLLERS, |engine| {
        let (ours, mut peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("mode");
        let socket = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(ours))
            .expect("register");
        for _ in 0..3 {
            let ticket = receive(engine, socket);
            let _canceling = engine.cancel(ticket);
            assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            // Came while none waited.
            peer.write_all(b"a").expect("write");
            let _first = receive(engine, socket);
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
            // Comes while one waits.
            let _second = receive(engine, socket);
            engine.flush().expect("flush");
            assert!(engine.reap().is_none(), "nothing came");
            peer.write_all(b"bc").expect("write");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
        }
        drop(engine.unregister(socket).expect("unregister"));
    });
}

/// A socket that leaves the engine takes its watch along: the next one in its
/// place gets its own events, and the first works with another poller.
#[test]
fn a_socket_leaves_the_engine_without_its_watch() {
    use std::io::Write;
    each(&POLLERS, |engine| {
        let mut kept: Vec<(OwnedFd, std::os::unix::net::UnixStream)> = Vec::new();
        for _ in 0..3 {
            let (ours, mut peer) = std::os::unix::net::UnixStream::pair().expect("pair");
            ours.set_nonblocking(true).expect("mode");
            let socket = engine
                .register_as::<crate::resource::Sequential>(OwnedFd::from(ours))
                .expect("register");
            let _receive = receive(engine, socket);
            engine.flush().expect("flush");
            assert!(engine.reap().is_none(), "nothing came");
            // The sockets before it have news of no concern to the engine.
            for (_, earlier) in &mut kept {
                earlier.write_all(b"late").expect("write");
            }
            engine.flush().expect("flush");
            assert!(engine.reap().is_none(), "nothing came");
            peer.write_all(b"abc").expect("write");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
            kept.push((engine.unregister(socket).expect("unregister"), peer));
        }
    });
}

#[test]
fn a_cancelled_accept_leaves_the_listener_working() {
    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        let ticket = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let _canceling = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::Accept(None), "{:?}", done.done);

        let _client = std::net::TcpStream::connect(address).expect("connect");
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        drop(created(only(engine)));
    });
}

#[test]
fn the_pool_creates_and_shuts_down_sockets() {
    each(&[POOL], |engine| {
        drop(new_socket(engine));
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let _shutdown = engine
            .submit(SyscallOp::Shutdown {
                target: left.as_fd().into(),
                how: std::net::Shutdown::Write,
            })
            .expect("shutdown");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut &right, &mut rest).expect("end of stream");
        assert_eq!(rest, b"");
        // Waiting for a connection could block a worker forever.
        let rejected = engine
            .submit(SyscallOp::Accept { target: left.as_fd().into(), setup: None })
            .expect_err("no backend");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// Negative control: the pool takes no sockets, since they can block
/// forever.
#[test]
fn the_pool_takes_no_sockets() {
    each(&[POOL], |engine| {
        let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let rejected = engine
            .submit(SyscallOp::Send { target: left.as_fd().into(), buf: filled(b"x") })
            .expect_err("no backend");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Send { .. }, "comes back intact");
    });
}

/// Submits a lookup and waits for it alone.
#[expect(clippy::panic, reason = "test helper: another completion fails the test")]
pub(super) fn resolve<'e>(
    engine: &mut Engine<'e, Heap>,
    op: SyscallOp<'e, 'static, Heap>,
) -> (TerminalOutcome, KernelPath, AddrBuf) {
    let ticket = engine.submit(op).expect("submit");
    let done = only(engine);
    assert_eq!(done.cookie, ticket.cookie());
    let Done::ResolveDns { host, buf } = done.done else { panic!("a lookup") };
    (done.outcome, host, buf)
}

/// A lookup of `host` for port 8080, into a fresh buffer.
pub(super) fn lookup<'e>(
    host: &core::ffi::CStr,
    family: Option<IpFamily>,
) -> SyscallOp<'e, 'static, Heap> {
    let host = KernelPath::from(alloc::ffi::CString::from(host));
    SyscallOp::ResolveDns { host, port: 8080, family, buf: AddrBuf::try_new().expect("allocate") }
}

/// The resolver may wait without bound (Q5): without the opt-in no
/// backend takes a lookup, and it comes back intact.
#[test]
fn name_lookups_need_the_opt_in() {
    each(&ALL, |engine| {
        assert!(!engine.supports(SyscallOpKind::ResolveDns));
        let rejected = engine.submit(lookup(c"127.0.0.1", None)).expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::ResolveDns { host, .. } = rejected.op else { panic!("returned intact") };
        assert_eq!(host.as_c_str(), c"127.0.0.1");
        assert!(engine.reap().is_none(), "nothing in flight");
    });
}

/// With the opt-in the pool resolves: numeric addresses as they are,
/// `localhost` from the hosts file, never the network. A failed lookup
/// empties the buffer it reuses.
#[test]
fn name_lookups_fill_the_buffer() {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    for backends in ALL {
        let config = config(backends).with_quirks(Quirks::DNS_MAY_BLOCK);
        Engine::scope(&PCB, &config, |engine| {
            assert!(engine.supports(SyscallOpKind::ResolveDns));
            let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
            let (outcome, host, buf) = resolve(engine, lookup(c"127.0.0.1", None));
            assert_eq!(outcome, TerminalOutcome::Completed(1), "{backends:?}");
            assert_eq!((host.as_c_str(), buf.addresses()), (c"127.0.0.1", [v4].as_slice()));
            assert!(!buf.truncated());

            let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8080));
            let (outcome, _, buf) = resolve(engine, lookup(c"::1", Some(IpFamily::Ipv6)));
            assert_eq!(outcome, TerminalOutcome::Completed(1));
            assert_eq!(buf.addresses(), [v6]);

            // Reuse the filled buffer for a lookup that fails.
            let op = SyscallOp::ResolveDns {
                host: KernelPath::from(alloc::ffi::CString::from(c"::1")),
                port: 8080,
                family: Some(IpFamily::Ipv4),
                buf,
            };
            let (outcome, _, buf) = resolve(engine, op);
            let TerminalOutcome::Failed { error, .. } = outcome else { panic!("{outcome:?}") };
            // OpenBSD's resolver answers a numeric address of the other family
            // with `EAI_FAIL` (probed on an OpenBSD 8.0 snapshot), which is
            // `Other`: the same code reports a name server's lasting refusal.
            let expected =
                if cfg!(target_os = "openbsd") { ErrorKind::Other } else { ErrorKind::NotFound };
            assert_eq!(error.kind(), expected, "no IPv4 address");
            assert_eq!((buf.addresses(), buf.found()), ([].as_slice(), 0), "emptied");

            let (outcome, _, buf) = resolve(engine, lookup(c"localhost", Some(IpFamily::Ipv4)));
            assert_eq!(
                outcome,
                TerminalOutcome::Completed(u32::try_from(buf.found()).expect("few"))
            );
            assert_ne!(buf.addresses(), []);
            assert!(buf.addresses().iter().all(|a| a.ip().is_loopback() && a.port() == 8080));
        })
        .expect("engine");
    }
}

/// A detached descriptor moves to an engine on another thread, of any
/// primary, keeps its kind, and works there; the blocking mode the
/// sender set stays counted on the way and is restored by the
/// receiver's last registration (Q8).
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn detached_descriptors_move_between_engines() {
    use crate::resource::Listener;
    use std::net::{TcpListener, TcpStream};
    // Let go by `unregister`, or by the receiving scope's end.
    for (from, to, unregister) in ALL
        .into_iter()
        .flat_map(|f| ALL.into_iter().flat_map(move |t| [(f, t, true), (f, t, false)]))
    {
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("address");
            let listener: OwnedFd = listener.into();
            let kept = listener.try_clone().expect("dup");
            let parcel = Engine::<Heap>::scope(&PCB, &config(from), |engine| {
                let id = engine.register_as::<Listener>(listener).expect("register");
                engine.detach(&PCB, id).expect("detach")
            })
            .expect("engine");
            // Detached, the mode is as the sender left it.
            assert_eq!(
                nonblocking(&kept),
                from.intersects(BackendMask::ALL_READINESS),
                "{from:?} -> {to:?}"
            );
            thread::scope(|threads| {
                threads
                    .spawn(move || {
                        Engine::<Heap>::scope(&PCB, &config(to), |engine| {
                            let id = engine.adopt(parcel).expect("adopt");
                            assert_eq!(
                                nonblocking(&kept),
                                (from | to).intersects(BackendMask::ALL_READINESS),
                                "{from:?} -> {to:?}"
                            );
                            if engine.supports(SyscallOpKind::Accept) {
                                let _ticket = engine
                                    .submit(SyscallOp::Accept { target: id.into(), setup: None })
                                    .expect("submit");
                                let _client = TcpStream::connect(address).expect("connect");
                                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                            }
                            if unregister {
                                drop(engine.unregister(id).expect("unregister"));
                                assert!(!nonblocking(&kept), "{from:?} -> {to:?}: restored");
                            }
                        })
                        .expect("engine");
                        assert!(!nonblocking(&kept), "{from:?} -> {to:?}: the scope's end");
                    })
                    .join()
                    .expect("thread");
            });
        }
    }
}

/// An unsubmitted operation, its buffer with it, moves to an engine
/// on another thread, of any primary, and runs there; one naming a
/// registered descriptor stays, handed back intact.
#[test]
fn detached_operations_move_between_engines() {
    // A `'static` borrow, as a detached operation needs.
    let file: &'static OwnedFd = {
        static mut FILE: Option<OwnedFd> = None;
        let pointer = &raw mut FILE;
        // SAFETY: `pointer` is `FILE`'s, valid for `'static`, and the
        // harness runs this test function once, so this is the only
        // reference to `FILE` ever made.
        let slot = unsafe { &mut *pointer };
        slot.insert(scratch_file())
    };
    for from in ALL {
        for to in ALL {
            let parcel = Engine::<Heap>::scope(&PCB, &config(from), |engine| {
                let mut buf = IoBuf::try_heap(5).expect("heap");
                buf.fill_from(b"moved");
                let op = SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) };
                let (reader, _writer) = std::io::pipe().expect("pipe");
                let id = engine.register(reader).expect("register");
                let named = read_op(id.into(), 8);
                let refused = engine.detach_op(named).expect_err("names a registration");
                assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
                let Some(TargetDescriptor::Registered(back)) = refused.op.target() else {
                    panic!("handed back changed");
                };
                assert_eq!(back, id.id());
                engine.detach_op(op).expect("detach")
            })
            .expect("engine");
            thread::scope(|threads| {
                threads
                    .spawn(move || {
                        Engine::<Heap>::scope(&PCB, &config(to), |engine| {
                            let op = engine.adopt_op(parcel);
                            let _ticket = engine.submit(op).expect("submit");
                            let done = only(engine);
                            assert_eq!(done.outcome, TerminalOutcome::Completed(5));
                        })
                        .expect("engine");
                    })
                    .join()
                    .expect("thread");
            });
            let mut bytes = [0_u8; 5];
            assert_eq!(rustix::io::pread(file, &mut bytes, 0).expect("pread"), 5);
            assert_eq!(&bytes, b"moved", "{from:?} -> {to:?}");
        }
    }
}

/// Detach refuses what `unregister` refuses, and a block that is not
/// the engine's; the descriptor then stays registered.
#[test]
fn detach_refuses_and_leaves_the_registration() {
    use crate::resource::{Seekable, Sequential};
    static OTHER: ProcessControlBlock = ProcessControlBlock::new();
    for backends in ALL {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let (reader, _writer) = pipe_for(engine);
            let id = engine.register_as::<Sequential>(reader).expect("register");
            let wrong = engine.detach(&OTHER, id).expect_err("another block");
            assert_eq!(wrong.kind(), ErrorKind::InvalidInput);
            // Every primary refuses while an operation names it, also
            // io_uring, whose operations hold the kernel's reference
            // (which `unregister` does not wait for): running, ...
            if backends != POOL {
                let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
                let busy = engine.detach(&PCB, id).expect_err("in flight");
                assert_eq!(busy.kind(), ErrorKind::Busy);
                let _canceling = engine.cancel(ticket);
                let _ = only(engine);
            }
            // ... or finished but not reaped. An operation on another
            // registration does not count.
            let file = engine.register_as::<Seekable>(scratch_file()).expect("register");
            let _ticket = engine.submit(read_op(file.into(), 8)).expect("submit");
            let busy = engine.detach(&PCB, file).expect_err("not reaped");
            assert_eq!(busy.kind(), ErrorKind::Busy);
            let _ = only(engine);
            drop(engine.detach(&PCB, file).expect("reaped"));
            let parcel = engine.detach(&PCB, id).expect("detach");
            let stale = engine.detach(&PCB, id).expect_err("gone");
            assert_eq!(stale.kind(), ErrorKind::BadDescriptor);
            drop(parcel);
        })
        .expect("engine");
    }
}

/// A blocked detach returns the source operation. A rejected adoption
/// keeps the bundle available for another engine and submission.
#[test]
fn descriptor_bundle_survives_rejection_and_moves_between_threads() {
    use crate::op::{FileOffset, IoPosition};
    use crate::resource::Seekable;

    static OTHER: ProcessControlBlock = ProcessControlBlock::new();
    for backends in ALL {
        let bundle = Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let file = scratch_file();
            assert_eq!(rustix::io::pwrite(&file, b"data", 0).expect("seed"), 4);
            let descriptor = engine.register_as::<Seekable>(file).expect("register");
            let offset = FileOffset::new(0).expect("file offset");
            let op = SyscallOp::read(
                IoPosition::At { file: descriptor, offset },
                IoBuf::try_heap(4).expect("heap"),
            );
            let _ticket = engine.submit(read_op(descriptor.into(), 4)).expect("submit");
            let rejected = engine.detach_bundle(&PCB, descriptor, op).expect_err("unreaped read");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            assert_eq!(rejected.op.registrations(), [Some(descriptor.id()), None]);
            let _ = only(engine);
            engine.detach_bundle(&PCB, descriptor, rejected.op).expect("detach")
        })
        .expect("source engine");

        thread::scope(|threads| {
            threads
                .spawn(move || {
                    let bundle = Engine::<Heap>::scope(&OTHER, &config(backends), |engine| {
                        let (error, bundle) =
                            engine.adopt_bundle(bundle).expect_err("different block");
                        assert_eq!(error.kind(), ErrorKind::InvalidInput);
                        bundle
                    })
                    .expect("wrong destination engine");
                    Engine::<Heap>::scope(
                        &PCB,
                        &config(backends).with_registered_files(1),
                        |engine| {
                            let filler = engine.register(scratch_file()).expect("register filler");
                            let (error, bundle) =
                                engine.adopt_bundle(bundle).expect_err("full table");
                            assert_eq!(error.kind(), ErrorKind::Busy);
                            drop(engine.unregister(filler).expect("remove filler"));

                            let adopted = engine.adopt_bundle(bundle).expect("adopt");
                            let descriptor = adopted.descriptor.id();
                            assert_ne!(descriptor, filler.id());
                            assert_eq!(adopted.op.registrations(), [Some(descriptor), None]);
                            let _ticket = engine.submit(adopted.op).expect("submit rebound read");
                            let completion = only(engine);
                            assert_eq!(completion.outcome, TerminalOutcome::Completed(4));
                            let Done::Read(buf) = completion.done else {
                                panic!("expected read buffer");
                            };
                            assert_eq!(buf.as_slice(), b"data");
                        },
                    )
                    .expect("destination engine");
                })
                .join()
                .expect("destination thread");
        });
    }
}

/// Two operands may share a registration. Distinct registrations stay
/// with the source, with the operation intact.
#[test]
fn descriptor_bundle_requires_one_unique_registration() {
    use crate::resource::Seekable;

    let bundle = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let file = engine.register_as::<Seekable>(scratch_file()).expect("register");
        let other = engine.register_as::<Seekable>(scratch_file()).expect("register other");
        let copy = |to| SyscallOp::CopyFileRange {
            from: file.into(),
            from_offset: Some(0),
            to,
            to_offset: Some(4),
            len: 4,
        };
        let rejected =
            engine.detach_bundle(&PCB, file, copy(other.into())).expect_err("two registrations");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(rejected.op.registrations(), [Some(other.id()), Some(file.id())]);
        drop(engine.unregister(other).expect("unregister other"));
        engine
            .detach_bundle(&PCB, file, copy(file.into()))
            .expect("both operands use one registration")
    })
    .expect("source engine");
    Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let adopted = engine.adopt_bundle(bundle).expect("adopt");
        let id = adopted.descriptor.id();
        assert_eq!(adopted.op.registrations(), [Some(id), Some(id)]);
    })
    .expect("destination engine");
}

/// The open's completion carries the path. Only its dependent read
/// can use the descriptor, and the graph releases it at read completion.
#[test]
fn graph_descriptor_opens_and_reads_at_an_explicit_offset() {
    use crate::op::FileOffset;
    use crate::resource::Directory;

    each(&ALL, |engine| {
        let scratch = Scratch::new("graph-open");
        std::fs::write(scratch.path.join("data"), b"graph").expect("seed source");
        let dir = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register directory");
        let graph = OpGraph::build(|build| {
            let file = build.open_seekable(Some(dir.into()), path("data"), &[]).expect("open node");
            build
                .read_opened(
                    file,
                    FileOffset::new(1).expect("offset"),
                    IoBuf::try_heap(4).expect("heap"),
                    &[],
                )
                .expect("read node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("submit");
        let opened = only(engine);
        assert_eq!(opened.cookie, tickets[0].cookie());
        assert_eq!(opened.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(opened.done, Done::OpenAt { file: None, path } if path.as_c_str() == c"data");
        let read = only(engine);
        assert_eq!(read.cookie, tickets[1].cookie());
        assert_eq!(read.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(read.done, Done::Read(buf) if buf.as_slice() == b"raph");
        assert!(engine.graphs.is_empty());
        assert!(engine.reap().is_none());
    });
}

/// An accepted socket feeds one in-graph receive or send. The accept
/// completion leaves the descriptor field empty: the graph closes the
/// socket after its consumer, which the peer sees as end of stream.
#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn graph_accept_hands_the_socket_to_a_receive_or_send() {
    use std::io::{Read as _, Write as _};

    each(&ALL, |engine| {
        if !engine.supports(SyscallOpKind::Accept) {
            return;
        }
        let (listener, address) = listener();
        let listener = engine.register(listener).expect("register listener");
        for receive in [true, false] {
            let mut client = std::net::TcpStream::connect(address).expect("connect");
            if receive {
                client.write_all(b"ping").expect("send ping");
            }
            let graph = OpGraph::build(|build| {
                let socket = build.accept_sequential(listener.into(), &[]).expect("accept node");
                if receive {
                    build
                        .recv_accepted(socket, IoBuf::try_heap(4).expect("heap"), &[])
                        .expect("recv");
                } else {
                    build.send_accepted(socket, filled(b"pong"), &[]).expect("send");
                }
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let accepted = only(engine);
            assert_eq!(accepted.cookie, tickets[0].cookie());
            assert_eq!(accepted.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(accepted.done, Done::Accept(None));
            let moved = only(engine);
            assert_eq!(moved.cookie, tickets[1].cookie());
            assert_eq!(moved.outcome, TerminalOutcome::Completed(4));
            if receive {
                core::assert_matches!(moved.done, Done::Recv(buf) if buf.as_slice() == b"ping");
            } else {
                core::assert_matches!(moved.done, Done::Send(_));
            }
            assert!(engine.graphs.is_empty());
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).expect("read to end");
            assert_eq!(rest, if receive { &b""[..] } else { b"pong" });
        }

        // Cancelling the pending accept cancels the receive and returns its buffer.
        let graph = OpGraph::build(|build| {
            let socket = build.accept_sequential(listener.into(), &[]).expect("accept node");
            build.recv_accepted(socket, IoBuf::try_heap(4).expect("heap"), &[]).expect("recv");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("submit");
        let consumer = tickets.pop().expect("consumer");
        let accept = tickets.pop().expect("accept");
        let _ticket = engine.cancel(accept);
        let mut done = [only(engine), only(engine)];
        done.sort_by_key(|event| event.cookie != consumer.cookie());
        core::assert_matches!(done[0].outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(&done[0].done, Done::Recv(buf) if buf.capacity() == 4 && buf.is_empty());
        core::assert_matches!(done[1].outcome, TerminalOutcome::Canceled(_));
        assert!(engine.graphs.is_empty());
        assert!(engine.reap().is_none());

        // A stale listener refuses the whole graph with its operations intact.
        drop(engine.unregister(listener).expect("unregister"));
        let graph = OpGraph::build(|build| {
            let socket = build.accept_sequential(listener.into(), &[]).expect("accept node");
            build.recv_accepted(socket, IoBuf::try_heap(4).expect("heap"), &[]).expect("recv");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let rejected = engine.submit_graph(graph).expect_err("stale listener");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(rejected.graph.ops().len(), 2);
        assert!(engine.graphs.is_empty());
    });
}

/// A write-capable open hands its descriptor to a positional write. An
/// open that fails cancels the write and returns its bytes unsent.
#[test]
fn graph_descriptor_creates_and_writes_at_an_explicit_offset() {
    use crate::op::{Disposition, FileAccess, FileOffset};
    use crate::resource::Directory;

    each(&ALL, |engine| {
        let scratch = Scratch::new("graph-open-write");
        let dir = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register directory");
        let offset = FileOffset::new(2).expect("offset");
        for first in [true, false] {
            let graph = OpGraph::build(|build| {
                let file = build
                    .open_seekable_for(
                        Some(dir.into()),
                        path("out"),
                        FileAccess::Write,
                        Disposition::CreateNew,
                        &[],
                    )
                    .expect("open node");
                build.write_opened(file, offset, filled(b"graph"), &[]).expect("write node");
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let opened = only(engine);
            assert_eq!(opened.cookie, tickets[0].cookie());
            let written = only(engine);
            assert_eq!(written.cookie, tickets[1].cookie());
            if first {
                assert_eq!(opened.outcome, TerminalOutcome::Completed(0));
                core::assert_matches!(opened.done, Done::OpenAt { file: None, .. });
                assert_eq!(written.outcome, TerminalOutcome::Completed(5));
                let data = std::fs::read(scratch.path.join("out")).expect("read back");
                assert_eq!(data, b"\0\0graph");
            } else {
                // A creating open reports `Uncertain` on failure.
                core::assert_matches!(
                    opened.outcome,
                    TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::AlreadyExists
                );
                assert_eq!(written.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                core::assert_matches!(written.done, Done::Write(buf) if buf.as_slice() == b"graph");
            }
            assert!(engine.graphs.is_empty());
        }
        assert!(engine.reap().is_none());
    });
}

/// A second producer or a producer without a consumer gives all operands back. An accepted
/// graph whose open fails cancels every dependent read and returns its buffer.
#[test]
fn graph_descriptor_refuses_a_bad_plan_and_propagates_open_failure() {
    use crate::op::FileOffset;
    use crate::resource::Directory;

    each(&ALL, |engine| {
        let scratch = Scratch::new("graph-open-failure");
        let dir = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register directory");
        let offset = FileOffset::new(0).expect("offset");
        for opens in [1, 2] {
            let bad = OpGraph::build(|build| {
                for _ in 0..opens {
                    let file = build
                        .open_seekable(Some(dir.into()), path("missing"), &[])
                        .expect("open node");
                    if opens == 2 {
                        build
                            .read_opened(file, offset, IoBuf::try_heap(4).expect("heap"), &[])
                            .expect("read node");
                    }
                }
                Ok::<_, Error>(())
            })
            .expect("graph");
            let nodes = bad.ops().len();
            let rejected = engine.submit_graph(bad).expect_err("bad plan");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(rejected.graph.ops().len(), nodes);
            assert!(engine.reap().is_none());
        }

        let graph = OpGraph::build(|build| {
            let file =
                build.open_seekable(Some(dir.into()), path("missing"), &[]).expect("open node");
            for _ in 0..2 {
                build
                    .read_opened(file, offset, IoBuf::try_heap(4).expect("heap"), &[])
                    .expect("read node");
            }
            Ok::<_, Error>(())
        })
        .expect("graph");
        let tickets = engine.submit_graph(graph).expect("submit");
        let opened = only(engine);
        assert_eq!(opened.cookie, tickets[0].cookie());
        assert_failed(opened.outcome, ErrorKind::NotFound);
        for _ in 0..2 {
            let read = only(engine);
            assert_eq!(read.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            core::assert_matches!(read.done, Done::Read(buf) if buf.capacity() == 4 && buf.is_empty());
        }
        assert!(engine.graphs.is_empty());
    });
}

/// Every completion until the engine is idle, in the order of `tickets`.
fn all_of(engine: &mut Engine<'_, Heap>, tickets: &[Ticket<'_, Running>]) -> Vec<Completion<Heap>> {
    let mut done: Vec<_> = tickets.iter().map(|_| only(engine)).collect();
    done.sort_by_key(|event| tickets.iter().position(|ticket| ticket.cookie() == event.cookie));
    done
}

/// One graph creates a socket, connects it, sends a request and receives the reply. The graph
/// closes the socket after its last user. A refused connect cancels what follows.
#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn graph_socket_connects_sends_and_receives() {
    use crate::op::{SocketDomain, SocketType};
    use std::io::{Read as _, Write as _};

    each(&ALL, |engine| {
        let build = |address: core::net::SocketAddr| {
            OpGraph::build(|build| {
                let socket = build
                    .create_socket(SocketDomain::Ipv4, SocketType::Stream, &[])
                    .expect("socket node");
                let connected =
                    build.connect_created(socket, address.into(), &[]).expect("connect node");
                let sent = build.send_accepted(connected, filled(b"ping"), &[]).expect("send node");
                build
                    .recv_accepted(connected, IoBuf::try_heap(4).expect("heap"), &[sent])
                    .expect("recv node");
                Ok::<_, Error>(())
            })
            .expect("graph")
        };
        let (listener, address) = listener();
        if !engine.supports(SyscallOpKind::Connect) {
            let rejected = engine.submit_graph(build(address)).expect_err("no connect");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert_eq!(rejected.graph.ops().len(), 4);
            return;
        }
        listener.set_nonblocking(false).expect("blocking listener");
        thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let (mut peer, _) = listener.accept().expect("accept");
                peer.set_nonblocking(false).expect("blocking peer");
                let mut request = [0; 4];
                peer.read_exact(&mut request).expect("request");
                peer.write_all(b"pong").expect("reply");
                assert_eq!(peer.read(&mut [0; 1]).expect("the graph closed its socket"), 0);
                request
            });
            let tickets = engine.submit_graph(build(address)).expect("submit");
            let done = all_of(engine, &tickets);
            assert_eq!(done[0].outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done[0].done, Done::Socket(None));
            core::assert_matches!(done[1].outcome, TerminalOutcome::Completed(_));
            assert_eq!(done[2].outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(&done[3].done, Done::Recv(buf) if buf.as_slice() == b"pong");
            assert!(engine.graphs.is_empty());
            assert_eq!(&peer.join().expect("peer"), b"ping");
        });

        drop(listener);
        let (address, _held) = refused_address();
        let tickets = engine.submit_graph(build(address)).expect("submit");
        let done = all_of(engine, &tickets);
        core::assert_matches!(
            done[1].outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::ConnectionRefused
        );
        for event in &done[2..] {
            assert_eq!(event.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        }
        core::assert_matches!(&done[2].done, Done::Send(buf) if buf.as_slice() == b"ping");
        assert!(engine.graphs.is_empty());
        assert!(engine.reap().is_none());
    });
}

/// Nodes of one graph write to and read from its pipe. The write end closes with its last
/// writer, which ends the data for a later read.
#[test]
fn graph_pipe_moves_bytes_and_ends_with_its_last_writer() {
    each(&ALL, |engine| {
        let graph = OpGraph::build(|build| {
            let pipe = build.create_pipe(&[]).expect("pipe node");
            let wrote = build.write_piped(pipe, filled(b"graph"), &[]).expect("write node");
            let read = build
                .read_piped(pipe, IoBuf::try_heap(5).expect("heap"), &[wrote])
                .expect("read node");
            build
                .read_piped(pipe, IoBuf::try_heap(8).expect("heap"), &[wrote, read])
                .expect("end node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        if engine.active_backends() == POOL {
            let rejected = engine.submit_graph(graph).expect_err("the pool would wait");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert_eq!(rejected.graph.ops().len(), 4);
            return;
        }
        let tickets = engine.submit_graph(graph).expect("submit");
        let done = all_of(engine, &tickets);
        core::assert_matches!(done[0].done, Done::Pipe(None));
        assert_eq!(done[1].outcome, TerminalOutcome::Completed(5));
        core::assert_matches!(&done[2].done, Done::Read(buf) if buf.as_slice() == b"graph");
        assert_eq!(done[3].outcome, TerminalOutcome::Completed(0));
        assert!(engine.graphs.is_empty());

        // A pipe with an unused end is refused.
        let graph = OpGraph::build(|build| {
            let pipe = build.create_pipe(&[]).expect("pipe node");
            build.write_piped(pipe, filled(b"graph"), &[]).expect("write node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let rejected = engine.submit_graph(graph).expect_err("no reader");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
    });
}

/// Cancelling the only writer closes the write end, so the pending read ends without data.
/// Cancelling a pending read leaves nothing behind, and an engine can end while its graph
/// holds a pipe.
#[test]
fn graph_pipe_survives_cancelled_users_and_teardown() {
    each(&POLLERS, |engine| {
        let (gate, release) = pipe_for(engine);
        let gate = engine.register(gate).expect("register gate");
        for cancel_writer in [true, false] {
            let graph = OpGraph::build(|build| {
                let gate = build.add(read_op(gate.into(), 1), &[]).expect("gate node");
                let pipe = build.create_pipe(&[]).expect("pipe node");
                build.write_piped(pipe, filled(b"late"), &[gate]).expect("write node");
                build.read_piped(pipe, IoBuf::try_heap(8).expect("heap"), &[]).expect("read node");
                Ok::<_, Error>(())
            })
            .expect("graph");
            let mut tickets = engine.submit_graph(graph).expect("submit");
            let created = only(engine);
            core::assert_matches!(created.done, Done::Pipe(None));
            let read = tickets.pop().expect("read");
            let write = tickets.pop().expect("write");
            if cancel_writer {
                let _ticket = engine.cancel(write);
                let mut done = [only(engine), only(engine)];
                done.sort_by_key(|event| event.cookie == read.cookie());
                assert_eq!(done[0].outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                assert_eq!(done[1].outcome, TerminalOutcome::Completed(0));
            } else {
                let _ticket = engine.cancel(read);
                core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
                let _ticket = engine.cancel(write);
                core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
            }
            assert_eq!(rustix::io::write(&release, b"g").expect("release gate"), 1);
            assert_eq!(only(engine).cookie, tickets[0].cookie());
            assert!(engine.graphs.is_empty());
        }

        let graph = OpGraph::build(|build| {
            let gate = build.add(read_op(gate.into(), 1), &[]).expect("gate node");
            let pipe = build.create_pipe(&[]).expect("pipe node");
            build.write_piped(pipe, filled(b"late"), &[gate]).expect("write node");
            build.read_piped(pipe, IoBuf::try_heap(8).expect("heap"), &[]).expect("read node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        engine.submit_graph(graph).expect("submit");
        core::assert_matches!(only(engine).done, Done::Pipe(None));
    });
}

/// Keep the consumer pending after the successful open. Cancelling it
/// releases the descriptor before an unrelated running node can complete.
#[test]
fn graph_descriptor_closes_when_its_pending_consumer_is_cancelled() {
    use crate::op::FileOffset;
    use crate::resource::Directory;

    each(&POLLERS, |engine| {
        let scratch = Scratch::new("graph-open-cancel");
        std::fs::write(scratch.path.join("data"), b"data").expect("seed source");
        let dir = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register directory");
        let (reader, writer) = pipe_for(engine);
        let reader = engine.register(reader).expect("register pipe");

        let graph = OpGraph::build(|build| {
            let file = build.open_seekable(Some(dir.into()), path("data"), &[]).expect("open node");
            let gate = build.add(read_op(reader.into(), 1), &[]).expect("gate node");
            build
                .read_opened(
                    file,
                    FileOffset::new(0).expect("offset"),
                    IoBuf::try_heap(4).expect("heap"),
                    &[gate],
                )
                .expect("read node");
            Ok::<_, Error>(())
        })
        .expect("graph");
        let mut tickets = engine.submit_graph(graph).expect("submit");
        let consumer = tickets.pop().expect("consumer");
        let opened = only(engine);
        assert_eq!(opened.cookie, tickets[0].cookie());
        core::assert_matches!(opened.done, Done::OpenAt { file: None, .. });
        let opened_file = |record: &GraphRecord| {
            let descriptor = record.descriptor.as_ref();
            descriptor.is_some_and(|descriptor| descriptor.ends[0].file.is_some())
        };
        assert!(engine.graphs.iter().any(|(_, _, record)| opened_file(record)));
        let _ticket = engine.cancel(consumer);
        let read = only(engine);
        assert_eq!(read.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(read.done, Done::Read(buf) if buf.capacity() == 4 && buf.is_empty());
        assert!(!engine.graphs.iter().any(|(_, _, record)| opened_file(record)));
        assert_eq!(rustix::io::write(&writer, b"g").expect("release gate"), 1);
        assert_eq!(only(engine).cookie, tickets[1].cookie());
        assert!(engine.graphs.is_empty());
    });
}

/// Pair refusal leaves both descriptors in place. Successful adoption
/// rebinds both endpoints, preserving the operation's operand order.
#[test]
fn descriptor_pair_preserves_both_registrations_on_refusal() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;
    static OTHER: ProcessControlBlock = ProcessControlBlock::new();

    let pair = Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        let from = scratch_file();
        assert_eq!(rustix::io::pwrite(&from, b"from", 0).expect("seed source"), 4);
        let from = engine.register_as::<Seekable>(from).expect("source registration");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target registration");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 4,
        };
        let _ticket = engine
            .submit(SyscallOp::Read {
                target: from.into(),
                buf: IoBuf::try_heap(4).expect("heap"),
                offset: Some(0),
            })
            .expect("read");
        let rejected = engine.detach_pair(&PCB, to, from, op).expect_err("source busy");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        let _ = only(engine);
        engine.detach_pair(&PCB, to, from, rejected.op).expect("detach both")
    })
    .expect("source engine");
    let pair = Engine::<Heap>::scope(&OTHER, &config(READINESS), |engine| {
        let rejected = engine.adopt_pair(pair).expect_err("wrong block");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        rejected.pair
    })
    .expect("wrong engine");

    Engine::<Heap>::scope(&PCB, &config(READINESS).with_registered_files(2), |engine| {
        let filler = engine.register(scratch_file()).expect("filler");
        let rejected = engine.adopt_pair(pair).expect_err("one vacant slot");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        assert_eq!(engine.files.available(), 1);
        drop(engine.unregister(filler).expect("unregister filler"));
        let adopted = engine.adopt_pair(rejected.pair).expect("retry");
        assert_ne!(adopted.first.id(), filler.id());
        let SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, .. },
            to: Endpoint::Seekable { file: to, .. },
            ..
        } = adopted.op
        else {
            panic!("expected two rebranded endpoints");
        };
        assert_eq!(from, adopted.second);
        assert_eq!(to, adopted.first);

        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            let op = SyscallOp::Transfer {
                from: Endpoint::Seekable { file: from, offset: 0 },
                to: Endpoint::Seekable { file: to, offset: 0 },
                len: 4,
            };
            let _ticket = engine.submit(op).expect("transfer");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let _ticket = engine.submit(read_op(to.into(), 4)).expect("read target");
        } else {
            let _ticket = engine.submit(read_op(from.into(), 4)).expect("read source");
        }
        core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == b"from");
    })
    .expect("destination engine");
}

/// Readiness adoption makes two distinct blocking sockets nonblocking and
/// restores each when its registration lets go.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn descriptor_pair_adopts_two_distinct_blocking_sockets() {
    use crate::op::Endpoint;
    use crate::resource::Sequential;
    let from = stream_socket();
    let to = stream_socket();
    let kept = [from.try_clone().expect("duplicate"), to.try_clone().expect("duplicate")];
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Sequential>(from).expect("register source");
        let to = engine.register_as::<Sequential>(to).expect("register target");
        engine
            .detach_pair(
                &PCB,
                from,
                to,
                SyscallOp::Transfer {
                    from: Endpoint::Sequential(from),
                    to: Endpoint::Sequential(to),
                    len: 1,
                },
            )
            .expect("detach pair")
    })
    .expect("pool engine");
    assert!(kept.iter().all(|socket| !nonblocking(socket)));
    Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        let adopted = engine.adopt_pair(pair).expect("two mode changes");
        assert!(kept.iter().all(nonblocking));
        drop(engine.unregister(adopted.first).expect("release source claim"));
        assert!(!nonblocking(&kept[0]) && nonblocking(&kept[1]));
        drop(engine.unregister(adopted.second).expect("release target claim"));
    })
    .expect("readiness engine");
    assert!(kept.iter().all(|socket| !nonblocking(socket)));
}

/// Two registrations of one socket share its one flag change and hold
/// separate mode counts until both descriptors are released.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn descriptor_pair_shares_one_socket_mode_change() {
    use crate::op::Endpoint;
    use crate::resource::Sequential;

    let socket = stream_socket();
    let other = socket.try_clone().expect("duplicate");
    let observer = socket.try_clone().expect("observe original socket");
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let first = engine.register_as::<Sequential>(socket).expect("register socket");
        let second = engine.register_as::<Sequential>(other).expect("register duplicate");
        let op = SyscallOp::Transfer {
            from: Endpoint::Sequential(first),
            to: Endpoint::Sequential(second),
            len: 1,
        };
        engine.detach_pair(&PCB, first, second, op).expect("detach pair")
    })
    .expect("pool engine");
    assert!(!nonblocking(&observer));
    Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        if cfg!(target_vendor = "apple") {
            let rejected = engine.adopt_pair(pair).expect_err("hashed socket identity");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(engine.files.is_empty());
            assert!(!nonblocking(&observer));
            return;
        }
        let adopted = engine.adopt_pair(pair).expect("one socket mode change");
        assert!(nonblocking(&observer));
        drop(engine.unregister(adopted.first).expect("release first claim"));
        assert!(nonblocking(&observer));
        drop(engine.unregister(adopted.second).expect("release second claim"));
        assert!(!nonblocking(&observer));
    })
    .expect("readiness engine");
}

/// A non-socket sequential descriptor needs no flag change, so it can
/// travel with the blocking socket in the same pair.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn descriptor_pair_adopts_pipe_and_blocking_socket() {
    use crate::op::Endpoint;
    use crate::resource::Sequential;

    let (pipe, _writer) = std::io::pipe().expect("pipe");
    let pipe_observer = pipe.try_clone().expect("observe pipe");
    let socket = stream_socket();
    let socket_observer = socket.try_clone().expect("observe socket");
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Sequential>(pipe).expect("register pipe");
        let to = engine.register_as::<Sequential>(socket).expect("register socket");
        let op = SyscallOp::Transfer {
            from: Endpoint::Sequential(from),
            to: Endpoint::Sequential(to),
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        let adopted = engine.adopt_pair(pair).expect("pipe and socket");
        assert!(
            !rustix::fs::fcntl_getfl(&pipe_observer)
                .expect("pipe flags")
                .contains(rustix::fs::OFlags::NONBLOCK)
        );
        assert!(nonblocking(&socket_observer));
        drop(engine.unregister(adopted.second).expect("release socket claim"));
        assert!(!nonblocking(&socket_observer));
    })
    .expect("readiness engine");
}

/// A readiness destination can take one new mode claim as its final
/// fallible step and keeps that count until its registration is released.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn descriptor_pair_adopts_one_new_mode_claim() {
    use crate::op::Endpoint;
    use crate::resource::{Seekable, Sequential};

    let socket = stream_socket();
    let kept = socket.try_clone().expect("duplicate");
    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let file = engine.register_as::<Seekable>(scratch_file()).expect("register file");
        let socket = engine.register_as::<Sequential>(socket).expect("register socket");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file, offset: 0 },
            to: Endpoint::Sequential(socket),
            len: 1,
        };
        engine.detach_pair(&PCB, file, socket, op).expect("detach pair")
    })
    .expect("pool engine");
    assert!(!nonblocking(&kept));
    Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        let adopted = engine.adopt_pair(pair).expect("one new mode claim");
        assert!(nonblocking(&kept));
        drop(engine.unregister(adopted.second).expect("release mode claim"));
        assert!(!nonblocking(&kept));
    })
    .expect("readiness engine");
}

/// A refused adoption hands the parcel back intact, to be adopted
/// later: from an engine on another block, or with a full table.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn a_refused_adoption_hands_the_parcel_back() {
    use crate::resource::Sequential;
    static OTHER: ProcessControlBlock = ProcessControlBlock::new();
    for backends in ALL {
        let socket = stream_socket();
        let kept = socket.try_clone().expect("dup");
        let parcel = Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_as::<Sequential>(socket).expect("register");
            engine.detach(&PCB, id).expect("detach")
        })
        .expect("engine");
        let parcel = Engine::<Heap>::scope(&OTHER, &config(backends), |engine| {
            let (error, parcel) = engine.adopt(parcel).expect_err("another block");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            parcel
        })
        .expect("engine");
        let full = config(backends).with_registered_files(1);
        Engine::<Heap>::scope(&PCB, &full, |engine| {
            let other = engine.register(scratch_file()).expect("register");
            let (error, parcel) = engine.adopt(parcel).expect_err("full");
            assert_eq!(error.kind(), ErrorKind::Busy);
            assert_eq!(
                nonblocking(&kept),
                backends.intersects(BackendMask::ALL_READINESS),
                "the count is still held"
            );
            drop(engine.unregister(other).expect("unregister"));
            let id = engine.adopt(parcel).expect("adopt");
            drop(engine.unregister(id).expect("unregister"));
        })
        .expect("engine");
        assert!(!nonblocking(&kept), "{backends:?}");
    }
}

/// A parcel dropped unadopted lets go of its count, restoring the
/// mode if no other registration needs it, and closes the descriptor.
#[cfg_attr(
    any(target_os = "netbsd", target_os = "openbsd"),
    ignore = "registers a blocking internet socket, which NetBSD and OpenBSD cannot identify"
)]
#[test]
fn an_unadopted_parcel_restores_the_mode_and_closes() {
    use crate::resource::Sequential;
    Engine::<Heap>::scope(&PCB, &config(READINESS), |engine| {
        let socket = stream_socket();
        let kept = socket.try_clone().expect("dup");
        let first = engine.register(socket.try_clone().expect("dup")).expect("register");
        let second = engine.register_as::<Sequential>(socket).expect("register");
        let parcel = engine.detach(&PCB, second).expect("detach");
        drop(engine.unregister(first).expect("unregister"));
        assert!(nonblocking(&kept), "the parcel still counts");
        drop(parcel);
        assert!(!nonblocking(&kept), "its drop restores the mode");

        let (ours, peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let id = engine.register_as::<Sequential>(ours).expect("register");
        drop(engine.detach(&PCB, id).expect("detach"));
        let mut byte = [0_u8; 1];
        assert_eq!(std::io::Read::read(&mut &peer, &mut byte).expect("read"), 0, "closed");
    })
    .expect("engine");
}

/// A pool result posted while the engine is about to sleep must still
/// wake it: many short pool jobs, each awaited with a blocking wait.
#[test]
fn pool_results_always_wake_the_engine() {
    let rounds = 500;
    each(&ALL, |engine| {
        // Push reads to the pool even when io_uring could serve them.
        #[cfg(target_os = "linux")]
        engine.decline_on_uring(SyscallOpKind::Read);
        let file = scratch_file();
        for _ in 0..rounds {
            let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert_eq!(only(engine).cookie, ticket.cookie());
        }
    });
}

/// Cancelling races workers picking jobs up: every job still completes
/// exactly once, either cancelled or done, with its buffer.
#[test]
fn pool_cancellation_races_workers() {
    for backends in [READINESS, POOL] {
        let config = config(backends).with_capacity(64).with_workers(2);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = scratch_file();
            for _ in 0..20 {
                let tickets: Vec<_> = (0..engine.capacity())
                    .map(|_| engine.submit(read_op(file.as_fd().into(), 8)).expect("submit"))
                    .collect();
                for ticket in tickets {
                    let _canceling = engine.cancel(ticket);
                }
                let mut completed = 0;
                while let Some(done) = engine.wait().expect("wait") {
                    core::assert_matches!(
                        done.outcome,
                        TerminalOutcome::Completed(_)
                            | TerminalOutcome::Canceled(CancelEffect::NoEffect)
                    );
                    core::assert_matches!(done.done, Done::Read(ref buf) if buf.capacity() == 8);
                    completed += 1;
                }
                assert_eq!(completed, engine.capacity());
            }
        })
        .expect("engine");
    }
}

/// A close the pool withdrew before running hands the descriptor back,
/// still open; one that ran closed it. Whether a cancel beats the worker is
/// timing, so rounds continue until one has, as a loaded host can let the
/// worker win every race of the first ten.
#[test]
fn a_cancelled_close_hands_the_descriptor_back() {
    for backends in [READINESS, POOL] {
        let config = config(backends).with_capacity(64).with_workers(1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let file = scratch_file();
            let mut returned = 0;
            for round in 0.. {
                if returned > 0 && round >= 10 {
                    break;
                }
                assert!(round < 200, "the worker started every close before its cancel");
                // Duplicated first, so each cancel follows its submit
                // more closely than the worker can wake up.
                let descriptors: Vec<_> =
                    (0..engine.capacity()).map(|_| file.try_clone().expect("dup")).collect();
                for descriptor in descriptors {
                    let ticket = engine.submit(SyscallOp::Close { descriptor }).expect("submit");
                    let _canceling = engine.cancel(ticket);
                }
                while let Some(done) = engine.wait().expect("wait") {
                    match (done.outcome, done.done) {
                        (TerminalOutcome::Completed(0), Done::Close(None)) => {}
                        (
                            TerminalOutcome::Canceled(CancelEffect::NoEffect),
                            Done::Close(Some(back)),
                        ) => {
                            rustix::io::fcntl_getfd(&back).expect("still open");
                            returned += 1;
                        }
                        other => panic!("unexpected {other:?}"),
                    }
                }
            }
        })
        .expect("engine");
    }
}

/// Four granules of one system page each.
pub(super) fn slab() -> Slab {
    page_slab(rustix::param::page_size(), 4)
}

#[test]
fn slab_slices_transfer_on_every_primary() {
    for &backends in &ALL {
        let slab = slab();
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let uring = backends.contains(BackendMask::LINUX_IO_URING);
            let pinning = engine.register_slab(&slab).expect("register");
            assert_eq!(pinning, if uring { Pinning::Pinned } else { Pinning::Unpinned });
            assert_eq!(engine.register_slab(&slab).expect("again"), pinning, "idempotent");

            let file = scratch_file();
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"obol");
            let _ticket = engine
                .submit(SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) })
                .expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            let buf = IoBuf::new(slab.take().expect("granule"));
            let _ticket = engine
                .submit(SyscallOp::Read { target: file.as_fd().into(), buf, offset: Some(0) })
                .expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(4));
            core::assert_matches!(done.done, Done::Read(ref buf) if buf.as_slice() == b"obol");
            drop(done);
            assert_eq!(slab.available(), 4, "every granule came back");
            #[cfg(target_os = "linux")]
            if uring {
                assert_eq!(engine.fixed_transfers(), Some(2), "both went out fixed");
            }
        })
        .expect("engine");
    }
}

/// A buffer and a registered file trade bytes at the file's offset,
/// as `Write` and `Read`; `len` and the buffer bound the count.
#[test]
fn transfer_between_a_buffer_and_a_file() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        let file = scratch_file();
        let kept = file.try_clone().expect("dup");
        let id = engine.register_as::<Seekable>(file).expect("register");

        let to = Endpoint::Seekable { file: id, offset: 2 };
        let done = transfer(engine, Endpoint::Buffer(filled(b"charon")), to, 4);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "len bounds it");
        assert_eq!(transferred_bytes(done.done), b"charon", "the source unchanged");
        assert_eq!(file_contents(&kept, 6), b"\0\0char");

        let from = Endpoint::Seekable { file: id, offset: 2 };
        let done = transfer(engine, from, Endpoint::Buffer(IoBuf::try_heap(8).expect("heap")), 64);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "end of file bounds it");
        assert_eq!(transferred_bytes(done.done), b"char");
    });
}

#[test]
fn vectored_readv_writev_across_all_backends() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let target: TargetDescriptor<'_, '_> = file.as_fd().into();
        let wbufs = vectored_vec([filled(b"alpha-"), filled(b"beta-"), filled(b"gamma")]);
        let ticket = engine
            .submit(SyscallOp::Writev { target, bufs: wbufs, offset: Some(0) })
            .expect("writev");
        let wdone = only(engine);
        assert_eq!(wdone.cookie, ticket.cookie());
        assert_eq!(wdone.outcome, TerminalOutcome::Completed(16));
        let Done::Writev(returned_w) = wdone.done else { panic!("not writev") };
        assert_eq!(returned_w.len(), 3);
        assert_eq!(file_contents(&file, 16), b"alpha-beta-gamma");

        let rbufs = vectored_vec([
            IoBuf::try_heap(4).expect("heap"),
            IoBuf::try_heap(1).expect("heap"),
            IoBuf::try_heap(16).expect("heap"),
        ]);
        let _rticket = engine
            .submit(SyscallOp::Readv { target, bufs: rbufs, offset: Some(6) })
            .expect("readv");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(10));
        let Done::Readv(returned_r) = rdone.done else { panic!("not readv") };
        assert_eq!(returned_r[0].as_slice(), b"beta");
        assert_eq!(returned_r[1].as_slice(), b"-");
        assert_eq!(returned_r[2].as_slice(), b"gamma");
    });

    // Streaming pipes with offset: None and EOF zero-trailing segments.
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let wbufs = vectored_vec([filled(b"hi-"), filled(b"pipe")]);
        let _wt = engine
            .submit(SyscallOp::Writev { target: writer.as_fd().into(), bufs: wbufs, offset: None })
            .expect("pipe writev");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(7));
        drop(writer);

        let rbufs = vectored_vec([
            IoBuf::try_heap(3).expect("heap"),
            IoBuf::try_heap(10).expect("heap"),
            IoBuf::try_heap(4).expect("heap"),
        ]);
        let _rt = engine
            .submit(SyscallOp::Readv { target: reader.as_fd().into(), bufs: rbufs, offset: None })
            .expect("pipe readv");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(7));
        let Done::Readv(returned) = rdone.done else { panic!("not readv") };
        assert_eq!(returned[0].as_slice(), b"hi-");
        assert_eq!(returned[1].as_slice(), b"pipe");
        assert_eq!(returned[2].as_slice(), []);
    });
}

#[cfg(target_os = "linux")]
const READINESS: BackendMask = EPOLL;
#[cfg(kqueue)]
const READINESS: BackendMask = KQUEUE;

pub(super) fn bind(engine: &mut Engine<'_, Heap>, fd: &OwnedFd, address: &str) -> TerminalOutcome {
    let address = address.parse::<core::net::SocketAddr>().expect("address").into();
    let _ticket =
        engine.submit(SyscallOp::Bind { target: fd.as_fd().into(), address }).expect("bind");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Bind);
    done.outcome
}

pub(super) fn listen(engine: &mut Engine<'_, Heap>, fd: &OwnedFd) -> TerminalOutcome {
    let _ticket = engine
        .submit(SyscallOp::Listen { target: fd.as_fd().into(), backlog: 16 })
        .expect("listen");
    let done = only(engine);
    core::assert_matches!(done.done, Done::Listen);
    done.outcome
}

/// `Socket`, `Bind` and `Listen` build a listener inside the engine,
/// which registers as one and accepts where the primary accepts.
#[test]
fn a_listener_is_built_inside_the_engine() {
    use crate::resource::Listener;
    each(&with_inline(), |engine| {
        let fd = new_socket(engine);
        assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &fd), TerminalOutcome::Completed(0));
        let address = rustix::net::getsockname(&fd).expect("address");
        let address = core::net::SocketAddr::try_from(address).expect("an IP address");
        assert_ne!(address.port(), 0, "the system picked a port");
        let accepts = engine.supports(SyscallOpKind::Accept);
        let id = engine.register_as::<Listener>(fd).expect("a listener");
        let client = std::net::TcpStream::connect(address).expect("connect");
        if !accepts {
            return;
        }
        let _accept =
            engine.submit(SyscallOp::Accept { target: id.into(), setup: None }).expect("accept");
        let server = created(only(engine));
        let peer = rustix::net::getpeername(&server).expect("peer").expect("named");
        let peer = core::net::SocketAddr::try_from(peer).expect("an IP address");
        assert_eq!(peer, client.local_addr().expect("client address"));
    });
}

/// An address another socket holds, or no interface has, fails the
/// bind and leaves the socket unbound.
#[test]
fn a_taken_or_foreign_address_fails_the_bind() {
    each(&with_inline(), |engine| {
        let (_holder, taken) = listener();
        let fd = new_socket(engine);
        let outcome = bind(engine, &fd, &taken.to_string());
        core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::AddressInUse
            ,
            "{outcome:?}"
        );
        // TEST-NET-1 (RFC 5737): assigned to no interface.
        let outcome = bind(engine, &fd, "192.0.2.1:0");
        core::assert_matches!(
                outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::AddressNotAvailable
            ,
            "{outcome:?}"
        );
        // Still unbound: a bind to a free address succeeds.
        assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
    });
}

/// Only `Inline` and io_uring bind and listen, and only on an IP or
/// Unix-domain socket (the pool binds Unix-domain paths only): anything
/// else is rejected, the operation intact.
#[test]
fn bind_and_listen_have_no_other_route() {
    each(&ALL, |engine| {
        #[cfg(target_os = "linux")]
        engine.decline_on_uring(SyscallOpKind::Bind);
        let fd = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("socket");
        let address = "127.0.0.1:0".parse::<core::net::SocketAddr>().expect("address").into();
        let rejected = engine
            .submit(SyscallOp::Bind { target: fd.as_fd().into(), address })
            .expect_err("no backend");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Bind { address: a, .. } if a == address);
    });
    each(&with_inline(), |engine| {
        let (left, _right) = rustix::pipe::pipe().expect("pipe");
        let rejected = engine
            .submit(SyscallOp::Listen { target: left.as_fd().into(), backlog: 1 })
            .expect_err("not a socket");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Listen { backlog: 1, .. });
    });
}

/// A registered socket binds like a borrowed one.
#[test]
fn a_registered_socket_binds() {
    use crate::resource::Sequential;
    each(&with_inline(), |engine| {
        let fd = new_socket(engine);
        let kept = fd.try_clone().expect("dup");
        let id = engine.register_as::<Sequential>(fd).expect("register");
        let address = "127.0.0.1:0".parse::<core::net::SocketAddr>().expect("address").into();
        let _ticket = engine.submit(SyscallOp::Bind { target: id.into(), address }).expect("bind");
        let done = only(engine);
        core::assert_matches!(done.done, Done::Bind);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let bound = rustix::net::getsockname(&kept).expect("address");
        let bound = core::net::SocketAddr::try_from(bound).expect("an IP address");
        assert_ne!(bound.port(), 0, "bound");
    });
}

/// A registered socket keeps the kind it was registered as, so it is
/// refused `Listen`, intact; the same socket borrowed listens.
#[test]
fn listen_refuses_a_registered_socket() {
    use crate::resource::Sequential;
    each(&with_inline(), |engine| {
        let fd = new_socket(engine);
        assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
        let kept = fd.try_clone().expect("dup");
        let id = engine.register_as::<Sequential>(fd).expect("register");
        let rejected = engine
            .submit(SyscallOp::Listen { target: id.into(), backlog: 7 })
            .expect_err("registered");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::Listen { backlog: 7, .. });
        // Control: the refusal is the registration's, not the socket's.
        assert_eq!(listen(engine, &kept), TerminalOutcome::Completed(0));
    });
}

pub(super) fn set_up_socket(
    engine: &mut Engine<'_, Heap>,
    setup: &SocketSetup<'_>,
) -> Result<OwnedFd, ErrorKind> {
    let op = SyscallOp::Socket {
        domain: SocketDomain::Ipv4,
        kind: SocketType::Stream,
        setup: Some(setup),
    };
    match engine.submit(op) {
        Ok(_ticket) => Ok(created(only(engine))),
        Err(rejected) => {
            core::assert_matches!(rejected.op, SyscallOp::Socket { setup: Some(s), .. }
                    if core::ptr::eq(s, setup),
                "handed back intact"
            );
            Err(rejected.error.kind())
        }
    }
}

pub(super) const fn shared_port() -> SocketSetup<'static> {
    let mut setup = SocketSetup::new();
    setup.common.reuse = Some(ReuseMode::SharedPort);
    setup
}

/// A socket with a setup comes back with its options set, and the
/// rest of the listener follows.
#[test]
fn a_socket_comes_set_up() {
    each(&with_inline(), |engine| {
        let mut setup = SocketSetup::new();
        setup.common.reuse = Some(ReuseMode::RestartSafe);
        let fd = set_up_socket(engine, &setup).expect("set up");
        assert!(rustix::net::sockopt::socket_reuseaddr(&fd).expect("SO_REUSEADDR"));
        assert!(!rustix::net::sockopt::socket_reuseport(&fd).expect("SO_REUSEPORT"));
        assert_eq!(bind(engine, &fd, "127.0.0.1:0"), TerminalOutcome::Completed(0));
        assert_eq!(listen(engine, &fd), TerminalOutcome::Completed(0));
    });
}

/// Only `Inline` sets a socket up; no other backend takes a setup.
#[test]
fn a_setup_needs_inline() {
    each(&ALL, |engine| {
        let setup = shared_port();
        assert_eq!(set_up_socket(engine, &setup).expect_err("no route"), ErrorKind::Unsupported);
        drop(new_socket(engine));
    });
}

pub(super) fn with_inline() -> [BackendMask; ALL.len()] {
    ALL.map(|primary| primary | BackendMask::INLINE)
}

pub(super) fn open<'e>(
    name: &str,
    access: FileAccess,
    disposition: Disposition,
) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::OpenAt {
        dir: None,
        path: path(name),
        access,
        disposition,
        setup: crate::options::OpenSetup::cached(),
    }
}

/// io_uring looks a path operation's directory up by number in a worker
/// thread, after `submit` returned; the driver's own reference keeps
/// the number naming the same directory.
#[test]
fn a_borrowed_directory_may_be_closed_once_submitted() {
    each(&ALL, |engine| {
        let (target, decoy) = (Scratch::new("target"), Scratch::new("decoy"));
        for round in 0..20 {
            let name = format!("shade-{round}");
            let dir = target.dir.try_clone().expect("dup");
            let _ticket = engine
                .submit(SyscallOp::MkdirAt { dir: Some(dir.as_fd().into()), path: path(&name) })
                .expect("submit");
            drop(dir);
            // Most likely takes the number `dir` had.
            let reused = decoy.dir.try_clone().expect("dup");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            drop(reused);
            assert!(target.has(&name) && !decoy.has(&name), "{name}");
        }
    });
}

#[test]
fn files_are_opened_written_and_closed() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("open");
        let borrowed = Some(scratch.dir.as_fd().into());
        let create = |access| SyscallOp::OpenAt {
            dir: borrowed,
            path: path("obol"),
            access,
            disposition: Disposition::CreateNew,
            setup: crate::options::OpenSetup::cached(),
        };
        let _ticket = engine.submit(create(FileAccess::ReadWrite)).expect("submit");
        let file = created(only(engine));
        assert!(scratch.has("obol"));
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: file.as_fd().into(),
                buf: filled(b"fare"),
                offset: Some(0),
            })
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        assert_eq!(file_contents(&file, 8), b"fare");

        let _ticket = engine.submit(SyscallOp::Close { descriptor: file }).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::Close(None), "closed, not handed back");

        // Creating it again fails; a creating open may have had an
        // effect, so the failure is uncertain.
        let _ticket = engine.submit(create(FileAccess::Write)).expect("submit");
        let done = only(engine);
        core::assert_matches!(
                done.outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::AlreadyExists
            ,
            "{:?}",
            done.outcome
        );
        let Done::OpenAt { file: None, path: back } = done.done else { panic!("a file") };
        assert_eq!(back.as_c_str(), c"obol");

        // Opening a missing file has no effect.
        let missing = scratch.path.join("charybdis");
        let missing = missing.to_str().expect("UTF-8 temporary directory");
        let _ticket = engine
            .submit(open(missing, FileAccess::Read, Disposition::OpenExisting))
            .expect("submit");
        assert_failed(only(engine).outcome, ErrorKind::NotFound);

        // Truncating needs write access: refused, and handed back.
        let rejected = engine
            .submit(open(missing, FileAccess::Read, Disposition::CreateOrTruncate))
            .expect_err("read-only truncation");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::OpenAt { path: back, .. } = rejected.op else { panic!("changed") };
        assert_eq!(back.as_c_str().to_bytes(), missing.as_bytes());
        assert_eq!(engine.in_flight(), 0);
        assert!(!scratch.has("charybdis"));
    });
}

#[test]
fn accept_setup_configures_single_shot_accepted_socket_and_rejects_bad_option() {
    use std::io::Read as _;

    use rustix::net::sockopt;

    use crate::options::AcceptFlags;

    let mut setup = AcceptSetup::new();
    setup.common.flags = AcceptFlags::NODELAY;

    each(&POLLERS, |engine| {
        let (listener, address) = listener();
        sockopt::set_socket_keepalive(&listener, true).expect("set listener keepalive");
        sockopt::set_tcp_nodelay(&listener, false).expect("set listener nodelay");
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: Some(&setup) })
            .expect("accept with setup");
        let _client = std::net::TcpStream::connect(address).expect("connect");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let accepted = created(done);
        assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));
        assert_eq!(sockopt::socket_keepalive(&accepted), Ok(true));
        assert_eq!(sockopt::tcp_nodelay(&listener), Ok(false));

        // Applying `TCP_NODELAY` on a Unix domain socket fails `apply_accept`,
        // drops the accepted fd, and turns the completion into `Failed`.
        let scratch = Scratch::new("accept");
        let sock_path = scratch.path.join("listener.sock");
        let unix_listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix");
        unix_listener.set_nonblocking(true).expect("nonblocking");
        let _bad_accept = engine
            .submit(SyscallOp::Accept { target: unix_listener.as_fd().into(), setup: Some(&setup) })
            .expect("submit unix accept");
        let mut unix_client =
            std::os::unix::net::UnixStream::connect(&sock_path).expect("connect unix");
        unix_client.set_read_timeout(Some(Duration::from_secs(1))).expect("read timeout");
        let bad_done = only(engine);
        core::assert_matches!(
            bad_done.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        core::assert_matches!(bad_done.done, Done::Accept(None));
        assert_eq!(unix_client.read(&mut [0]).expect("read peer close"), 0);
    });
}

/// Whether `advice` is about transparent huge pages and the kernel was
/// built without them, so it refuses the advice.
#[expect(clippy::print_stderr, reason = "a skipped fixture says so in the test log")]
fn lacks_huge_pages_for(advice: Advice) -> bool {
    let lacks = matches!(advice, Advice::HugePage | Advice::NoHugePage)
        && !std::path::Path::new("/sys/kernel/mm/transparent_hugepage").exists();
    if lacks {
        eprintln!("{advice:?}: no transparent huge pages, skipped");
    }
    lacks
}

/// Submits `MemAdvise` for `buf`, checks it ran on the expected
/// backend, and returns the buffer.
pub(super) fn advise<S: KernelSource + core::fmt::Debug>(
    engine: &mut Engine<'_, S>,
    buf: IoBuf<S, Unsubmitted>,
    advice: Advice,
) -> IoBuf<S, crate::state::Completed> {
    let uring = engine.active_backends().contains(BackendMask::LINUX_IO_URING);
    let ticket = engine.submit(SyscallOp::MemAdvise { buf, advice, vouch: None }).expect("submit");
    let expected = if uring { Backend::LinuxIoUring } else { Backend::BlockingPool };
    assert_eq!(engine.backend_of(ticket.cookie()), Some(expected));
    let done = only(engine);
    assert_eq!(done.outcome, TerminalOutcome::Completed(0));
    let buf = if let Done::MemAdvise(buf) = done.done { Some(buf) } else { None };
    buf.expect("a MemAdvise completion")
}

/// Control for the one above: advice that keeps the contents does.
#[test]
fn mem_advise_keeps_the_bytes_for_other_advice() {
    for &backends in &ALL {
        let slab = advice_slab(rustix::param::page_size());
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let supported = core::cfg_select! { target_os = "linux" => [
                Advice::WillNeed,
                Advice::Cold,
                Advice::PageOut,
                Advice::HugePage,
                Advice::NoHugePage,
            ], _ => [Advice::WillNeed], };
            for advice in supported {
                if lacks_huge_pages_for(advice) {
                    continue;
                }
                let mut buf = IoBuf::new(slab.take().expect("granule"));
                buf.fill_from(b"mnemosyne");
                let buf = advise(engine, buf, advice);
                assert_eq!(buf.as_slice(), b"mnemosyne", "{advice:?}");
            }
        })
        .expect("engine");
    }
}

/// The kernel rounds an advised range out to whole pages, so a buffer
/// that does not span whole pages is rejected before its advice could
/// empty a neighbour.
#[test]
fn mem_advise_rejects_buffers_that_are_not_whole_pages() {
    for &backends in &ALL {
        // Two half-page granules share one page.
        let slab = advice_slab(rustix::param::page_size() / 2);
        let advice = if cfg!(target_os = "linux") { Advice::DontNeed } else { Advice::WillNeed };
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut first = IoBuf::new(slab.take().expect("granule"));
            let mut second = IoBuf::new(slab.take().expect("granule"));
            first.fill_from(b"charon");
            second.fill_from(b"styx");
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf: first, advice, vouch: None })
                .expect_err("half a page");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::MemAdvise { buf: first, .. } = rejected.op else {
                panic!("not the operation")
            };
            assert_eq!(first.as_slice(), b"charon", "returned intact");
            // The second granule starts mid-page.
            let rejected = engine
                .submit(SyscallOp::MemAdvise { buf: second, advice, vouch: None })
                .expect_err("starts mid-page");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            assert_eq!(first.as_slice(), b"charon", "the neighbour is untouched");
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }
    // Heap memory is not page-aligned whole pages either.
    each(&ALL, |engine| {
        let buf = filled(b"obol");
        let rejected = engine
            .submit(SyscallOp::MemAdvise { buf, advice: Advice::WillNeed, vouch: None })
            .expect_err("heap");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
    });
}

/// `Quirks::MEM_ADVISE_ROUNDS_OUT` takes the advice the test above
/// rejects, for the whole page, and both halves keep their bytes;
/// `DontNeed` still needs the caller's word.
#[test]
fn rounded_advice_keeps_both_halves_of_the_page() {
    for &backends in &ALL {
        let slab = advice_slab(rustix::param::page_size() / 2);
        let config = config(backends).with_quirks(Quirks::MEM_ADVISE_ROUNDS_OUT);
        Engine::<SlabSlice<'_>>::scope(&PCB, &config, |engine| {
            let mut first = IoBuf::new(slab.take().expect("granule"));
            let mut second = IoBuf::new(slab.take().expect("granule"));
            first.fill_from(b"charon");
            second.fill_from(b"styx");
            let keeping = core::cfg_select! { target_os = "linux" => [
                Advice::WillNeed,
                Advice::Cold,
                Advice::PageOut,
                Advice::PopulateRead,
                Advice::PopulateWrite,
                Advice::HugePage,
                Advice::NoHugePage,
            ], _ => [Advice::WillNeed], };
            for advice in keeping {
                if lacks_huge_pages_for(advice) {
                    continue;
                }
                second = advise(engine, second, advice).reset();
                second.fill_from(b"styx");
                assert_eq!(first.as_slice(), b"charon", "{advice:?} kept the neighbour");
            }
            #[cfg(target_os = "linux")]
            {
                let rejected = engine
                    .submit(SyscallOp::MemAdvise {
                        buf: second,
                        advice: Advice::DontNeed,
                        vouch: None,
                    })
                    .expect_err("emptying the neighbour needs the word");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            }
            assert_eq!(first.as_slice(), b"charon");
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");
    }
}

pub(super) fn advice_slab(bytes: usize) -> Slab {
    page_slab(bytes, 2)
}

fn page_slab(bytes: usize, count: u32) -> Slab {
    use crate::slab::{GranuleOrder, PageSize};
    let order = GranuleOrder::new(u8::try_from(bytes.trailing_zeros()).expect("page order"))
        .expect("granule order");
    Slab::new(order, count, PageSize::Base).expect("slab")
}

#[cfg(target_os = "openbsd")]
#[test]
fn direct_open_is_unsupported_on_openbsd() {
    each(&ALL, |engine| {
        let scratch = DirectScratch::new("openbsd");
        let _ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("obol-direct"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit OpenAt(Direct)");
        let TerminalOutcome::Failed { error, .. } = only(engine).outcome else {
            panic!("direct open succeeded")
        };
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert!(std::fs::metadata(scratch.path.join("obol-direct")).is_err(), "no file");
    });
}

// OpenBSD has no direct I/O; `direct_open_is_unsupported_on_openbsd` pins the refusal.
#[cfg(not(target_os = "openbsd"))]
#[test]
fn direct_io_open_write_read_on_all_primaries() {
    each(&ALL, |engine| {
        let scratch = DirectScratch::new("rw");
        let _ticket = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("obol-direct"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit OpenAt(Direct)");
        let fd = created(only(engine));

        let file_id = engine.register_as::<Seekable>(fd).expect("register Seekable").id();
        let align = engine
            .direct_align(file_id)
            .expect("direct_align lookup")
            .expect("descriptor opened with OpenSetup::direct must report DirectAlign");
        assert!(align.mem_align().is_power_of_two());
        assert!(align.offset_align().is_power_of_two());
        assert!(align.len_align().is_power_of_two());

        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let offset = u64::try_from(align.offset_align().get()).expect("usize fits u64");

        let mut wbuf =
            IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let pattern: Vec<u8> =
            (0..chunk).map(|i| u8::try_from(i % 251).expect("mod fits u8")).collect();
        wbuf.fill_from(&pattern);

        let _wt = engine
            .submit(SyscallOp::WriteDirect { target: file_id.into(), buf: wbuf, offset })
            .expect("submit WriteDirect");
        let wdone = only(engine);
        let expected_u32 = u32::try_from(chunk).expect("chunk fits u32");
        assert_eq!(wdone.outcome, TerminalOutcome::Completed(expected_u32));
        let Done::WriteDirect(wbuf) = wdone.done else { panic!("expected Done::WriteDirect") };
        assert_eq!(wbuf.as_slice(), pattern);

        let rbuf = IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let _rt = engine
            .submit(SyscallOp::ReadDirect { target: file_id.into(), buf: rbuf, offset })
            .expect("submit ReadDirect");
        let rdone = only(engine);
        assert_eq!(rdone.outcome, TerminalOutcome::Completed(expected_u32));
        let Done::ReadDirect(rbuf) = rdone.done else { panic!("expected Done::ReadDirect") };
        assert_eq!(rbuf.as_slice(), pattern);

        // Aligned zero-length ReadDirect and WriteDirect succeed cleanly as 0 bytes.
        let empty_aligned =
            IoBuf::new(Heap::aligned(0, align.mem_align().get()).expect("empty aligned heap"));
        let _et = engine
            .submit(SyscallOp::WriteDirect {
                target: file_id.into(),
                buf: empty_aligned,
                offset: 0,
            })
            .expect("submit empty aligned WriteDirect");
        let zero_write = only(engine);
        assert_eq!(zero_write.outcome, TerminalOutcome::Completed(0));
        let Done::WriteDirect(empty_aligned) = zero_write.done else { panic!("Done::WriteDirect") };

        let _ert = engine
            .submit(SyscallOp::ReadDirect {
                target: file_id.into(),
                buf: empty_aligned.reset(),
                offset: 0,
            })
            .expect("submit empty aligned ReadDirect");
        let zero_read = only(engine);
        assert_eq!(zero_read.outcome, TerminalOutcome::Completed(0));
        let Done::ReadDirect(empty_aligned) = zero_read.done else { panic!("Done::ReadDirect") };
        assert_eq!(empty_aligned.as_slice(), []);

        // Borrowed direct descriptor also works when probed at submit time.
        let owned = engine.unregister(file_id).expect("unregister");
        assert_eq!(
            engine.direct_align(file_id).expect_err("stale id"),
            Error::new(ErrorKind::BadDescriptor)
        );
        let rbuf2 =
            IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let _bt = engine
            .submit(SyscallOp::ReadDirect { target: owned.as_fd().into(), buf: rbuf2, offset })
            .expect("submit ReadDirect on borrowed O_DIRECT fd");
        let bdone = only(engine);
        assert_eq!(bdone.outcome, TerminalOutcome::Completed(expected_u32));
        let Done::ReadDirect(rbuf2) = bdone.done else { panic!("Done::ReadDirect") };
        assert_eq!(rbuf2.as_slice(), pattern);
    });
}

pub(super) struct DirectScratch {
    pub(super) path: std::path::PathBuf,
    pub(super) dir: OwnedFd,
}

impl DirectScratch {
    pub(super) fn new(name: &str) -> Self {
        static NEXT: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::path::PathBuf::from("/var/tmp")
            .join(format!("charon-direct-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create /var/tmp direct scratch dir");
        let dir = std::fs::File::open(&path).expect("open /var/tmp direct scratch dir").into();
        Self { path, dir }
    }
}

impl Drop for DirectScratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.path));
    }
}

#[cfg(not(target_os = "openbsd"))]
#[expect(clippy::panic, reason = "test helper fails if rejected operation variant changes")]
fn assert_direct_invalid_ops<'e>(
    engine: &mut Engine<'e, Heap>,
    direct_id: Registered<'e, Seekable>,
    cached_id: Registered<'e, Seekable>,
    align: crate::direct::DirectAlign,
) {
    let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
    let aligned_heap = Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap");

    // 1. ReadDirect on a cached descriptor is rejected.
    let rej = engine
        .submit(SyscallOp::ReadDirect {
            target: cached_id.into(),
            buf: IoBuf::new(aligned_heap),
            offset: 0,
        })
        .expect_err("ReadDirect on cached fd must fail");
    assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    let SyscallOp::ReadDirect { buf: returned_buf, .. } = rej.op else { panic!("op") };

    // 2. Cached Read / Write on a direct descriptor are rejected.
    let rej = engine
        .submit(SyscallOp::Read { target: direct_id.into(), buf: returned_buf, offset: Some(0) })
        .expect_err("cached Read on direct fd must fail");
    assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    let SyscallOp::Read { buf: returned_buf, .. } = rej.op else { panic!("op") };

    let mut wbuf = returned_buf;
    wbuf.fill_from(&vec![0x11_u8; chunk]);
    let rej = engine
        .submit(SyscallOp::Write { target: direct_id.into(), buf: wbuf, offset: Some(0) })
        .expect_err("cached Write on direct fd must fail");
    assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    let SyscallOp::Write { buf: returned_buf, .. } = rej.op else { panic!("op") };

    // 3. Unaligned file offset is rejected without starting I/O.
    let rej = engine
        .submit(SyscallOp::WriteDirect { target: direct_id.into(), buf: returned_buf, offset: 1 })
        .expect_err("unaligned offset must fail");
    assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);

    // 4. Unaligned length and unaligned buffer pointer are rejected.
    if align.len_align().get() > 1 {
        let bad_len_buf = IoBuf::new(
            Heap::aligned(chunk.saturating_sub(1), align.mem_align().get()).expect("aligned heap"),
        );
        let rej = engine
            .submit(SyscallOp::ReadDirect { target: direct_id.into(), buf: bad_len_buf, offset: 0 })
            .expect_err("unaligned capacity must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    }
    if align.mem_align().get() > 1 {
        let unaligned = alloc_unaligned_heap(chunk, align.mem_align().get());
        let rej = engine
            .submit(SyscallOp::ReadDirect { target: direct_id.into(), buf: unaligned, offset: 0 })
            .expect_err("unaligned pointer must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(engine.in_flight(), 0);
}

// OpenBSD has no direct I/O; `direct_open_is_unsupported_on_openbsd` pins the refusal.
#[cfg(not(target_os = "openbsd"))]
#[test]
fn direct_io_rejects_misaligned_and_mode_mismatched_ops() {
    each(&ALL, |engine| {
        let scratch = DirectScratch::new("reject");
        let _t1 = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("direct"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::direct(),
            })
            .expect("submit");
        let direct_file = created(only(engine));
        let direct_id = engine.register_as::<Seekable>(direct_file).expect("register direct");

        let _t2 = engine
            .submit(SyscallOp::OpenAt {
                dir: Some(scratch.dir.as_fd().into()),
                path: path("cached"),
                access: FileAccess::ReadWrite,
                disposition: Disposition::CreateNew,
                setup: crate::options::OpenSetup::cached(),
            })
            .expect("submit");
        let cached_file = created(only(engine));
        let cached_id = engine.register_as::<Seekable>(cached_file).expect("register cached");

        let align = engine.direct_align(direct_id).expect("ok").expect("direct");
        assert_eq!(engine.direct_align(cached_id).expect("ok"), None);
        assert_direct_invalid_ops(engine, direct_id, cached_id, align);

        // Borrowed cached fd is also rejected on ReadDirect.
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let cached_owned = engine.unregister(cached_id).expect("unregister");
        let aligned_buf =
            IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned heap"));
        let rej = engine
            .submit(SyscallOp::ReadDirect {
                target: cached_owned.as_fd().into(),
                buf: aligned_buf,
                offset: 0,
            })
            .expect_err("ReadDirect on borrowed cached fd must fail");
        assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
    });
}

// OpenBSD has no direct I/O; `direct_open_is_unsupported_on_openbsd` pins the refusal.
#[cfg(not(target_os = "openbsd"))]
#[test]
fn direct_io_detach_and_adopt_preserves_direct_align() {
    let scratch = DirectScratch::new("parcel");
    let (parcel, expected_align, chunk) = Engine::<Heap>::scope(
        &PCB,
        &config(core::cfg_select! { target_os = "linux" => URING, _ => KQUEUE, }),
        |e1| {
            let _t = e1
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path("parcel-direct"),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit");
            let fd = created(only(e1));
            let reg = e1.register_as::<Seekable>(fd).expect("register");
            let align = e1.direct_align(reg).expect("ok").expect("direct");
            let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
            let mut wbuf =
                IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned"));
            let payload = vec![0x3c_u8; chunk];
            wbuf.fill_from(&payload);
            let _w = e1
                .submit(SyscallOp::WriteDirect { target: reg.into(), buf: wbuf, offset: 0 })
                .expect("write");
            assert_eq!(
                only(e1).outcome,
                TerminalOutcome::Completed(u32::try_from(chunk).expect("u32"))
            );
            let parcel = e1.detach(&PCB, reg).expect("detach");
            (parcel, align, chunk)
        },
    )
    .expect("e1");

    Engine::<Heap>::scope(&PCB, &config(POOL), |e2| {
        let reg2 = e2.adopt(parcel).expect("adopt");
        assert_eq!(e2.direct_align(reg2), Ok(Some(expected_align)));
        let rbuf =
            IoBuf::new(Heap::aligned(chunk, expected_align.mem_align().get()).expect("aligned"));
        let _r = e2
            .submit(SyscallOp::ReadDirect { target: reg2.into(), buf: rbuf, offset: 0 })
            .expect("read");
        let done = only(e2);
        assert_eq!(done.outcome, TerminalOutcome::Completed(u32::try_from(chunk).expect("u32")));
        let Done::ReadDirect(rbuf) = done.done else { panic!("Done::ReadDirect") };
        assert_eq!(rbuf.as_slice(), vec![0x3c_u8; chunk]);
    })
    .expect("e2");
}

#[cfg(not(target_os = "openbsd"))]
pub(super) fn alloc_unaligned_heap(capacity: usize, align: usize) -> IoBuf<Heap, Unsubmitted> {
    for extra in 0..16_usize {
        let candidate = IoBuf::try_heap(capacity.saturating_add(extra)).expect("heap");
        if !candidate.raw_parts().0.addr().get().is_multiple_of(align) {
            return candidate;
        }
    }
    // Fallback guaranteed unaligned against any >= 2 alignment via tiny heap.
    IoBuf::try_heap(0).expect("heap")
}

/// Closes `reader` and waits until the pipe has none: a child that another test
/// forks holds a copy until it calls `exec`, and a write would still succeed.
pub(super) fn close_reader(reader: std::io::PipeReader, writer: &std::io::PipeWriter) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    drop(reader);
    let closed = Instant::now();
    loop {
        let mut state = [PollFd::new(writer, PollFlags::OUT)];
        poll(&mut state, Some(&Timespec::default())).expect("poll");
        // Linux reports the missing reader as an error, others as a hang-up.
        if state[0].revents().intersects(PollFlags::ERR | PollFlags::HUP) {
            return;
        }
        assert!(closed.elapsed().as_secs() < 10, "the pipe still has a reader");
        thread::yield_now();
    }
}

#[path = "engine/copies.rs"]
mod copies;
#[path = "../../support/unix/files.rs"]
mod files;
#[path = "engine/metadata.rs"]
mod metadata;
#[path = "engine/reservations.rs"]
mod reservations;
#[path = "engine/streams.rs"]
mod streams;
pub(super) use files::*;
pub(super) use reservations::{change, granules, reservation};
#[cfg(target_os = "linux")]
pub(super) use streams::next_recv;
pub(super) use streams::{STREAM_CASES, force_fallback};
#[cfg(target_os = "freebsd")]
#[path = "../freebsd/engine/copy_file_range.rs"]
mod copy_file_range;
#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
#[path = "engine/handle_messages.rs"]
mod handle_messages;
#[path = "engine/handoffs.rs"]
mod handoffs;
#[cfg(charon_hazmat)]
#[path = "engine/hazmat.rs"]
mod hazmat;
#[cfg(posix_aio)]
#[path = "../kqueue/engine/kernel_aio.rs"]
mod kernel_aio;
#[path = "engine/locks.rs"]
mod locks;
#[path = "engine/poll_ready.rs"]
mod poll_ready;
#[path = "engine/process_pool.rs"]
mod process_pool;
#[path = "engine/raw_fcntl.rs"]
mod raw_fcntl;
#[path = "engine/repeaters.rs"]
mod repeaters;
#[path = "engine/serial.rs"]
pub(in crate::engine) mod serial;

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[path = "engine/bluetooth.rs"]
mod bluetooth;
#[cfg(all(kqueue, not(target_vendor = "apple")))]
#[path = "../kqueue/engine/bsd.rs"]
mod bsd;
#[cfg(target_os = "linux")]
#[path = "../linux/engine/fences.rs"]
mod fences;
#[cfg(target_os = "freebsd")]
#[path = "../freebsd/engine/hyperv.rs"]
mod hyperv;
#[cfg(target_os = "linux")]
#[path = "../linux/engine/i2c.rs"]
mod i2c;
#[cfg(any(target_os = "linux", kqueue, target_os = "illumos", target_os = "solaris"))]
#[path = "engine/route.rs"]
mod route;
#[cfg(target_os = "freebsd")]
#[path = "../freebsd/engine/signals.rs"]
mod signals;
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
#[path = "engine/socket_sends.rs"]
mod socket_sends;
#[path = "engine/unix_domain.rs"]
mod unix_domain;
#[cfg(kqueue)]
#[path = "../kqueue/engine/vnode.rs"]
mod vnode;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[path = "engine/vsock.rs"]
mod vsock;

/// Fills a pipe or file at its position.
pub(super) fn put(fd: impl AsFd, bytes: &[u8]) {
    let written = rustix::io::write(fd, bytes).expect("write");
    assert_eq!(written, bytes.len());
}

/// A transfer in flight counts in its descriptor's registration, so
/// `detach` waits for it.
#[test]
fn detach_waits_for_a_transfer() {
    use crate::resource::Sequential;
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        let reader = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reg");
        let into = Endpoint::Buffer(IoBuf::try_heap(8).expect("heap"));
        let op = SyscallOp::Transfer { from: Endpoint::Sequential(reader), to: into, len: 8 };
        let _ticket = engine.submit(op).expect("waits on an empty pipe");
        let error = engine.detach(&PCB, reader).expect_err("in flight");
        assert_eq!(error.kind(), ErrorKind::Busy);
        put(&writer, b"nyx");
        assert_eq!(transferred_bytes(only(engine).done), b"nyx");
        drop(engine.detach(&PCB, reader).expect("idle"));
    });
}

/// The destination counts too: a write waiting on a full pipe keeps
/// `detach` of its write end waiting.
#[test]
fn detach_waits_for_a_transfer_into_its_end() {
    use crate::resource::Sequential;
    each(&POLLERS, |engine| {
        let (reader, writer) = pipe_for(engine);
        // The engine gets the write end as it came.
        fill_nonblocking(&writer);
        let writer = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
        let op = SyscallOp::Transfer {
            from: Endpoint::Buffer(filled(b"nyx")),
            to: Endpoint::Sequential(writer),
            len: 3,
        };
        let _ticket = engine.submit(op).expect("waits on a full pipe");
        let error = engine.detach(&PCB, writer).expect_err("in flight");
        assert_eq!(error.kind(), ErrorKind::Busy);
        let mut drain = vec![0_u8; 1 << 20_u32];
        let drained = rustix::io::read(&reader, &mut drain).expect("drain");
        assert!(drained > 0);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
        drop(engine.detach(&PCB, writer).expect("idle"));
    });
}

#[test]
fn kernel_errors_are_normalised() {
    each(&ALL, |engine| {
        // A regular file opened read-only: every backend reaches the
        // kernel (io_uring itself, epoll through the pool).
        let file = scratch_read_only();
        let _ticket = engine
            .submit(SyscallOp::Write {
                target: file.as_fd().into(),
                buf: filled(b"x"),
                offset: Some(0),
            })
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("not writable, yet {:?}", done.outcome)
        };
        assert_eq!(effect, FailureEffect::NoEffect);
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(error.os_code(), rustix::io::Errno::BADF.raw_os_error());
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"x");
    });
}

/// The kernel may drop a fixed-file entry's reference after the update
/// returns, and a child another test forks holds one until it calls `exec`,
/// so the end of file may take a moment.
#[test]
fn unregistering_releases_the_kernels_reference() {
    each(&ALL, |engine| {
        let (reader, writer) = std::io::pipe().expect("pipe");
        rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::NONBLOCK).expect("nonblocking");
        let id = engine.register(writer).expect("register");
        let mut byte = [0_u8; 1];
        let open = rustix::io::read(&reader, &mut byte).expect_err("a writer is open");
        assert_eq!(open, rustix::io::Errno::AGAIN);
        // If a fixed-file entry kept the file, this would not be the last
        // writer and the read would never see end of file.
        drop(engine.unregister(id).expect("unregister"));
        let released = Instant::now();
        loop {
            match rustix::io::read(&reader, &mut byte) {
                Err(rustix::io::Errno::AGAIN) if released.elapsed().as_secs() < 10 => {
                    thread::yield_now();
                }
                end => break assert_eq!(end, Ok(0)),
            }
        }
    });
}

#[test]
fn unregister_waits_for_operations_holding_the_descriptor() {
    each(&[READINESS], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let id = engine.register(reader).expect("register");
        let ticket = engine.submit(read_op(id.into(), 8)).expect("submit");
        assert_eq!(engine.unregister(id).expect_err("in use").kind(), ErrorKind::Busy);
        let _canceling = engine.cancel(ticket);
        let _ = only(engine);
        engine.unregister(id).expect("unregister");
    });
}

/// Opening is non-blocking, so a FIFO without a writer never holds a
/// pool worker (the open would wait forever otherwise).
#[test]
fn opening_a_fifo_never_waits() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("fifo");
        let fifo = scratch.fifo();
        let fifo = fifo.to_str().expect("UTF-8 temporary directory");
        let _ticket =
            engine.submit(open(fifo, FileAccess::Read, Disposition::OpenExisting)).expect("submit");
        drop(created(only(engine)));
    });
}

#[test]
fn reservation_tables_fill_up() {
    for &backends in &ALL {
        let (first, second) = (reservation(), reservation());
        let config = config(backends).with_registered_reservations(1);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            engine.register_reservation(&first).expect("room for one");
            let full = engine.register_reservation(&second).expect_err("full");
            assert_eq!(full.kind(), ErrorKind::Busy);
        })
        .expect("engine");
    }
}

/// Committed granules carry real transfers, committed both ways: a
/// write from one granule and a read back into another.
#[test]
fn committed_granules_carry_transfers() {
    let pattern: Vec<u8> = (0..1_u32 << 16).map(|i| (i % 251).to_le_bytes()[0]).collect();
    let modes: &[Quirks] = core::cfg_select! {
        target_os = "linux" => &[Quirks::empty(), Quirks::LAZY_COMMIT],
        _ => &[Quirks::LAZY_COMMIT],
    };
    for &quirks in modes {
        for &backends in &ALL {
            let reservation = reservation();
            let file = scratch_file();
            let config = config(backends).with_quirks(quirks);
            Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
                let id = engine.register_reservation(&reservation).expect("register");
                let outcome = change(engine, granules(id, 0, 2), Change::Commit);
                assert_eq!(outcome, TerminalOutcome::Completed(0));
                let mut source = IoBuf::new(reservation.take(0).expect("committed"));
                source.fill_from(&pattern);
                let write =
                    SyscallOp::Write { target: file.as_fd().into(), buf: source, offset: Some(0) };
                let _ticket = engine.submit(write).expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(1 << 16), "{quirks:?}");
                drop(done);

                let sink = IoBuf::new(reservation.take(1).expect("committed"));
                let read =
                    SyscallOp::Read { target: file.as_fd().into(), buf: sink, offset: Some(0) };
                let _ticket = engine.submit(read).expect("submit");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(1 << 16), "{quirks:?}");
                let Done::Read(sink) = done.done else { panic!("not a read") };
                assert!(sink.as_slice() == pattern.as_slice(), "{quirks:?} {backends:?}");
            })
            .expect("engine");
        }
    }
}

// FreeBSD's pool copies file to file with copy_file_range, and kqueue alone
// refuses the transfer, so no FreeBSD engine bounces between files.
#[cfg(not(target_os = "freebsd"))]
#[test]
fn transfer_bounces_between_files_without_copy_file_range() {
    use crate::resource::Seekable;
    let (cfg, active) = core::cfg_select! {
        target_os = "linux" => (config(URING).with_workers(0), BackendMask::LINUX_IO_URING),
        _ => (config(POOL), POOL),
    };
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert_eq!(engine.active_backends(), active);
        assert!(!engine.supports(SyscallOpKind::CopyFileRange));
        let src = scratch_file();
        put(&src, b"ferry");
        let dst = scratch_file();
        let dst_kept = dst.try_clone().expect("dup");
        let src = engine.register_as::<Seekable>(src).expect("src");
        let dst = engine.register_as::<Seekable>(dst).expect("dst");
        let total = engine.handoff_pool.total();

        let done = transfer(
            engine,
            Endpoint::Seekable { file: src, offset: 1 },
            Endpoint::Seekable { file: dst, offset: 2 },
            4,
        );
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Transfer(None));
        assert_eq!(file_contents(&dst_kept, 6), b"\0\0erry");
        assert_eq!(engine.handoff_pool.available(), total);
    })
    .expect("engine");
}

pub(super) fn fill_nonblocking(fd: impl AsFd) {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let saved = fcntl_getfl(&fd).expect("getfl");
    fcntl_setfl(&fd, saved | OFlags::NONBLOCK).expect("nonblock");
    while rustix::io::write(&fd, &[0_u8; 4096]).is_ok() {}
    fcntl_setfl(&fd, saved).expect("restore flags");
}

#[test]
fn routing_falls_back_by_target() {
    each(&[READINESS], |engine| {
        let file = scratch_file();
        let (reader, _writer) = std::io::pipe().expect("pipe");

        // Readiness drivers refuse regular files; the pool takes them.
        let disk = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
        assert_eq!(engine.backend_of(disk.cookie()), Some(Backend::BlockingPool));
        let pipe = engine.submit(read_op(reader.as_fd().into(), 8)).expect("submit");
        let backend = core::cfg_select! {
            target_os = "linux" => Backend::LinuxEpoll,
            target_vendor = "apple" => Backend::DarwinKqueue,
            _ => Backend::BsdKqueue,
        };
        assert_eq!(engine.backend_of(pipe.cookie()), Some(backend));
    });
    #[cfg(target_os = "linux")]
    each(&[URING], |engine| {
        let file = scratch_file();
        let ticket = engine.submit(read_op(file.as_fd().into(), 8)).expect("submit");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
    });
}

#[test]
fn pool_refuses_descriptors_that_can_block_forever() {
    each(&[POOL], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let rejected = engine
            .submit(read_op(reader.as_fd().into(), 8))
            .expect_err("a pipe read could block a worker forever");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::Read { buf, .. } = rejected.op else {
            panic!("not the read that was submitted")
        };
        assert_eq!(buf.capacity(), 8);

        let rejected = engine
            .submit(SyscallOp::Timeout { duration: Duration::ZERO })
            .expect_err("the pool has no timers");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

#[test]
fn waiting_pool_bounds_workers_and_drains_a_stalled_peer() {
    let config = config(POOL).with_workers(1).with_capacity(2).with_quirks(Quirks::POOL_MAY_WAIT);
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        let writer = &mut writer;
        scope.spawn(move || {
            // Release even if a test assertion unwinds through engine teardown.
            receive.recv_timeout(Duration::from_secs(10)).ok();
            std::io::Write::write_all(writer, b"x").expect("write");
        });
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let first = engine.submit(read_op(reader.as_fd().into(), 8)).expect("pipe read");
            let started = Instant::now();
            while !engine.pool.as_ref().expect("pool").running(first.cookie()) {
                assert!(started.elapsed() < Duration::from_secs(5));
                thread::yield_now();
            }
            let second = engine
                .submit(SyscallOp::Timeout { duration: Duration::from_secs(60) })
                .expect("queued timeout");
            let rejected = engine
                .submit(SyscallOp::Timeout { duration: Duration::ZERO })
                .expect_err("capacity");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            let _canceling = engine.cancel(second);
            let _canceling = engine.cancel(first);
            send.send(()).expect("release peer");
            let read = only(engine);
            assert_eq!(read.outcome, TerminalOutcome::Completed(1));
            core::assert_matches!(read.done, Done::Read(buf) if buf.as_slice() == b"x");
            assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            assert!(engine.wait().expect("wait").is_none());
        })
        .expect("engine");
    });
}

#[test]
fn waiting_pool_receives_on_a_socket_when_enabled() {
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (left, mut right) = std::os::unix::net::UnixStream::pair().expect("pair");
        let ticket = engine
            .submit(SyscallOp::Recv {
                target: left.as_fd().into(),
                buf: IoBuf::try_heap(8).expect("heap"),
            })
            .expect("receive");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        drop(left);
        std::io::Write::write_all(&mut right, b"peer").expect("send");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Recv(buf) if buf.as_slice() == b"peer");
    })
    .expect("engine");
}

#[test]
fn waiting_pool_connects_and_accepts_without_a_readiness_primary() {
    let config = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let (listener, address) = listener();
        let client = new_socket(engine);
        let connect = engine
            .submit(SyscallOp::Connect { target: client.as_fd().into(), address: address.into() })
            .expect("connect");
        assert_eq!(engine.backend_of(connect.cookie()), Some(Backend::BlockingPool));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        let conn = created(only(engine));
        put(&client, b"x");
        let _recv = engine
            .submit(SyscallOp::Recv {
                target: conn.as_fd().into(),
                buf: IoBuf::try_heap(1).expect("heap"),
            })
            .expect("receive");
        core::assert_matches!(only(engine).done, Done::Recv(buf) if buf.as_slice() == b"x");
    })
    .expect("engine");
}

/// A transfer the engine cannot start comes back intact: a copy
/// longer than either buffer, an offset past `i64::MAX`, an id no
/// longer registered.
#[test]
fn a_refused_transfer_comes_back_intact() {
    use crate::resource::Seekable;
    each(&ALL, |engine| {
        for (to, len) in [(8, 6), (4, 5)] {
            let op = SyscallOp::Transfer {
                from: Endpoint::Buffer(filled(b"lethe")),
                to: Endpoint::Buffer(filled(&vec![b'.'; to])),
                len,
            };
            let rejected = engine.submit(op).expect_err("longer than a buffer");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
            let SyscallOp::Transfer {
                from: Endpoint::Buffer(from),
                to: Endpoint::Buffer(sink),
                ..
            } = rejected.op
            else {
                panic!("changed")
            };
            assert_eq!(from.as_slice(), b"lethe");
            assert_eq!(sink.as_slice(), vec![b'.'; to]);
        }

        let file = engine.register_as::<Seekable>(scratch_file()).expect("file");
        let op = SyscallOp::Transfer {
            from: Endpoint::Buffer(filled(b"lethe")),
            to: Endpoint::Seekable { file, offset: 1 << 63_u32 },
            len: 5,
        };
        let rejected = engine.submit(op).expect_err("past i64::MAX");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        drop(engine.unregister(file).expect("unregister"));
        let op = SyscallOp::Transfer {
            from: Endpoint::Buffer(filled(b"lethe")),
            to: Endpoint::Seekable { file, offset: 0 },
            len: 5,
        };
        let rejected = engine.submit(op).expect_err("stale");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(engine.in_flight(), 0);
    });
}

/// Negative controls: the pool takes no stream, so pool-only refuses
/// a stream end while it still copies files; a chain checks its
/// operations by their own kind, and no primary links a transfer.
#[test]
fn transfers_are_refused_without_a_route() {
    use crate::resource::{Seekable, Sequential};
    each(&ALL, |engine| {
        let (left, _right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let socket = engine.register_as::<Sequential>(OwnedFd::from(left)).expect("reg");
        let file = engine.register_as::<Seekable>(scratch_file()).expect("file");
        assert!(engine.supports(SyscallOpKind::Transfer), "files copy everywhere");
        if engine.active_backends() == POOL {
            for (from, to) in [
                (Endpoint::Buffer(filled(b"obol")), Endpoint::Sequential(socket)),
                (Endpoint::Sequential(socket), Endpoint::Buffer(IoBuf::try_heap(4).expect("heap"))),
            ] {
                let rejected =
                    engine.submit(SyscallOp::Transfer { from, to, len: 4 }).expect_err("no poller");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(rejected.op, SyscallOp::Transfer { len: 4, .. });
            }
        }
        let op = SyscallOp::Transfer {
            from: Endpoint::Buffer(filled(b"obol")),
            to: Endpoint::Seekable { file, offset: 0 },
            len: 4,
        };
        let rejected = engine.submit_chain([op]).expect_err("not linked");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let [SyscallOp::Transfer { from: Endpoint::Buffer(buf), .. }] = rejected.ops else {
            panic!("changed")
        };
        assert_eq!(buf.as_slice(), b"obol");
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(target_os = "freebsd")]
fn check_freebsd_reservation(
    file: &OwnedFd,
    before: rustix::fs::Stat,
    len: u64,
    outcome: TerminalOutcome,
) {
    let after = rustix::fs::fstat(file).expect("stat");
    let fs = rustix::fs::fstatfs(file).expect("statfs");
    let name = fs.f_fstypename.map(core::ffi::c_char::to_ne_bytes);
    if name.as_flattened().starts_with(b"ufs\0") || outcome == TerminalOutcome::Completed(0) {
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        assert_eq!(after.st_size, i64::try_from(len).expect("file length"));
        assert!(after.st_blocks > before.st_blocks);
        let data = file_contents(file, usize::try_from(len).expect("buffer length"));
        let (seed, added) = data.split_at(4);
        assert_eq!(seed, b"seed");
        assert!(added.iter().all(|byte| *byte == 0));
    } else {
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.os_code() == rustix::io::Errno::OPNOTSUPP.raw_os_error()
                    && error.kind() == ErrorKind::Unsupported
                || error.os_code() == rustix::io::Errno::INVAL.raw_os_error()
                    && error.kind() == ErrorKind::InvalidInput
        );
        assert_eq!(after.st_size, before.st_size);
        assert_eq!(after.st_blocks, before.st_blocks);
        assert_eq!(file_contents(file, 4), b"seed");
    }
}

/// Reads what is waiting in a pipe, up to 64 bytes.
#[cfg(any(not(target_vendor = "apple"), darwin_msg_nosignal))]
pub(super) fn take(fd: impl AsFd) -> Vec<u8> {
    let mut buf = [0_u8; 64];
    let read = rustix::io::read(fd, &mut buf).expect("read");
    buf.get(..read).expect("in bounds").to_vec()
}

/// Registration classifies what it is handed, on every
/// primary: the kind comes from the descriptor, not from the backend.
#[test]
fn registration_classifies_descriptors() {
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::net::{UnixListener, UnixStream};

    use crate::resource::ResourceKind;

    each(&ALL, |engine| {
        let scratch = Scratch::new("classify");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let (stream, _peer) = UnixStream::pair().expect("socket pair");
        let cases = [
            (scratch_file(), ResourceKind::Seekable),
            (scratch.dir.try_clone().expect("dup"), ResourceKind::Directory),
            (reader.into(), ResourceKind::Sequential),
            (std::fs::File::open("/dev/null").expect("open null").into(), ResourceKind::Sequential),
            (stream.into(), ResourceKind::Sequential),
            (
                adoptable(UdpSocket::bind("127.0.0.1:0").expect("udp")).into(),
                ResourceKind::Datagram,
            ),
            (
                adoptable(TcpListener::bind("127.0.0.1:0").expect("tcp")).into(),
                ResourceKind::Listener,
            ),
            (
                UnixListener::bind(scratch.path.join("socket")).expect("Unix listener").into(),
                ResourceKind::Listener,
            ),
        ];
        let mut check = |descriptor: OwnedFd, kind| {
            let resource = engine.register(descriptor).expect("register");
            assert_eq!(resource.kind(), kind);
            drop(engine.unregister(resource).expect("unregister"));
        };
        for (descriptor, kind) in cases {
            check(descriptor, kind);
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::net::{AddressFamily, SocketFlags, SocketType};

            let (packets, _other) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("seqpacket pair");
            let events =
                rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC).expect("eventfd");
            let interest = rustix::event::epoll::create(rustix::event::epoll::CreateFlags::CLOEXEC)
                .expect("epoll");
            check(packets, ResourceKind::Datagram);
            // Anonymous inodes: `fstat` names no file type.
            check(events, ResourceKind::Sequential);
            check(interest, ResourceKind::Sequential);
        }
    });
}

/// Readiness backends cannot accept on a blocking listener without
/// risking a blocked thread; io_uring can.
#[test]
fn blocking_listeners_are_refused_by_readiness_only() {
    let (listener, _) = listener();
    listener.set_nonblocking(false).expect("blocking");
    each(&[READINESS], |engine| {
        let rejected = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect_err("blocking listener");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::Accept { .. }, "comes back intact");
    });
    #[cfg(target_os = "linux")]
    each(&[URING], |engine| {
        let _client =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let _accept = engine
            .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
            .expect("accept");
        drop(created(only(engine)));
    });
}

#[test]
fn vectored_multi_slab_fixed_and_fallback() {
    use crate::slab::{GranuleOrder, PageSize};
    type BufSet<'s> = crate::buffer_set![SlabSlice<'s>, Heap];

    let order = GranuleOrder::new(3).expect("8-byte granules");
    for &backends in &ALL {
        let slab1 = Slab::new(order, 6, PageSize::Base).expect("slab1");
        let slab2 = Slab::new(order, 4, PageSize::Base).expect("slab2");
        Engine::<BufSet<'_>>::scope(&PCB, &config(backends), |engine| {
            let pinning = engine.register_slab(&slab1).expect("register slab1");
            assert_eq!(engine.register_slab(&slab2).expect("register slab2"), pinning);
            #[cfg(target_os = "linux")]
            let fixed = if let Primary::Uring(driver) = engine.drivers.primary() {
                let enabled = driver.fixed_vectored_opcodes();
                Some(enabled.into_iter().filter(|&op| op && pinning == Pinning::Pinned).count())
            } else {
                None
            };
            #[cfg(target_os = "linux")]
            let fixed = fixed.map(|count| u32::try_from(count).expect("two opcodes"));
            let file = scratch_file();
            let target: TargetDescriptor<'_, '_> = file.as_fd().into();

            // Single-slab segments trigger READV_FIXED / WRITEV_FIXED on io_uring.
            let mut s1_a = IoBuf::new(slab1.take().expect("s1_a"));
            s1_a.fill_from(b"slab1-a|");
            let mut s1_b = IoBuf::new(slab1.take().expect("s1_b"));
            s1_b.fill_from(b"slab1-b!");
            let _tw = engine
                .submit(SyscallOp::Writev {
                    target,
                    bufs: vectored_vec([s1_a.widen(), s1_b.widen()]),
                    offset: Some(0),
                })
                .expect("single-slab writev");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(16));

            let r1_a = IoBuf::new(slab1.take().expect("r1_a")).widen::<BufSet<'_>, _>();
            let r1_b = IoBuf::new(slab1.take().expect("r1_b")).widen::<BufSet<'_>, _>();
            let _tr = engine
                .submit(SyscallOp::Readv {
                    target,
                    bufs: vectored_vec([r1_a, r1_b]),
                    offset: Some(0),
                })
                .expect("single-slab readv");
            let rdone = only(engine);
            assert_eq!(rdone.outcome, TerminalOutcome::Completed(16));
            let Done::Readv(ret) = rdone.done else { panic!("not readv") };
            assert_eq!(ret[0].as_slice(), b"slab1-a|");
            assert_eq!(ret[1].as_slice(), b"slab1-b!");
            drop(ret);
            #[cfg(target_os = "linux")]
            assert_eq!(engine.fixed_vectored_transfers(), fixed);

            // Multi-slab (`slab1` + `slab2`) and mixed (`SlabSlice` + `Heap`) fall back to plain READV/WRITEV.
            let mut m_a = IoBuf::new(slab1.take().expect("m_a"));
            m_a.fill_from(b"multi-1:");
            let mut m_b = IoBuf::new(slab2.take().expect("m_b"));
            m_b.fill_from(b"multi-2!");
            let _mw = engine
                .submit(SyscallOp::Writev {
                    target,
                    bufs: vectored_vec([m_a.widen(), m_b.widen()]),
                    offset: Some(16),
                })
                .expect("multi-slab writev");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(16));

            let mix_a = IoBuf::new(slab2.take().expect("mix_a")).widen::<BufSet<'_>, _>();
            let mix_b = IoBuf::try_heap(8).expect("heap").widen::<BufSet<'_>, _>();
            let _mr = engine
                .submit(SyscallOp::Readv {
                    target,
                    bufs: vectored_vec([mix_a, mix_b]),
                    offset: Some(16),
                })
                .expect("mixed readv");
            let mix_done = only(engine);
            assert_eq!(mix_done.outcome, TerminalOutcome::Completed(16));
            let Done::Readv(mut mret) = mix_done.done else { panic!("not readv") };
            assert_eq!(mret.pop().expect("tail").as_slice(), b"multi-2!");
            assert_eq!(mret.pop().expect("head").as_slice(), b"multi-1:");
            #[cfg(target_os = "linux")]
            assert_eq!(
                engine.fixed_vectored_transfers(),
                fixed,
                "multi-slab and mixed must fall back to plain READV/WRITEV"
            );
        })
        .expect("engine");
    }
}

#[test]
fn vectored_validation_returns_rejected_buffers() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let target: TargetDescriptor<'_, '_> = file.as_fd().into();

        // Empty `bufs` rejected.
        let empty_r = engine
            .submit(SyscallOp::Readv { target, bufs: IoBufs::new(), offset: Some(0) })
            .expect_err("empty readv");
        assert_eq!(empty_r.error.kind(), ErrorKind::InvalidInput);
        let empty_w = engine
            .submit(SyscallOp::Writev { target, bufs: IoBufs::new(), offset: Some(0) })
            .expect_err("empty writev");
        assert_eq!(empty_w.error.kind(), ErrorKind::InvalidInput);

        // Zero-capacity segment in Readv rejected, both buffers returned.
        let r_zero =
            vectored_vec([IoBuf::try_heap(4).expect("heap"), IoBuf::try_heap(0).expect("heap")]);
        let rej_r = engine
            .submit(SyscallOp::Readv { target, bufs: r_zero, offset: Some(0) })
            .expect_err("zero seg readv");
        assert_eq!(rej_r.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Readv { bufs, .. } = rej_r.op else { panic!("readv") };
        assert_eq!(bufs.len(), 2);

        // Zero-length filled buffer in Writev rejected, both returned.
        let w_zero = vectored_vec([filled(b"ok"), IoBuf::try_heap(4).expect("heap")]);
        let rej_w = engine
            .submit(SyscallOp::Writev { target, bufs: w_zero, offset: Some(0) })
            .expect_err("zero seg writev");
        assert_eq!(rej_w.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::Writev { bufs, .. } = rej_w.op else { panic!("writev") };
        assert_eq!(bufs.len(), 2);
    });
}

#[cfg(feature = "crypto")]
#[path = "engine/crypto_tls.rs"]
mod crypto_tls;

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[path = "engine/transforms.rs"]
mod transforms;

#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos"))]
#[path = "engine/datagram_messages.rs"]
mod datagram_messages;
#[path = "engine/secondary.rs"]
mod secondary;
#[path = "engine/typed_offsets.rs"]
mod typed_offsets;

/// A short positional read succeeds while the following write is cancelled
/// without effect on its own file.
#[test]
fn portable_chain_cancels_followers_after_short_read() {
    each(&ALL, |engine| {
        let source = scratch_file();
        let target = scratch_file();
        assert_eq!(rustix::io::pwrite(&source, b"x", 0).expect("seed source"), 1);
        let source_id = engine.register(source).expect("source");
        let target_id =
            engine.register(target.try_clone().expect("duplicate target")).expect("target");
        let tickets = engine
            .submit_portable_chain([
                SyscallOp::Read {
                    target: source_id.into(),
                    buf: IoBuf::try_heap(2).expect("heap"),
                    offset: Some(0),
                },
                SyscallOp::Write {
                    target: target_id.into(),
                    buf: filled(b"never written"),
                    offset: Some(0),
                },
            ])
            .expect("chain");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [TerminalOutcome::Completed(1), SKIPPED]);
        core::assert_matches!(&done[0].done, Done::Read(buf) if buf.as_slice() == b"x");
        core::assert_matches!(&done[1].done, Done::Write(buf) if buf.as_slice() == b"never written");
        assert_eq!(rustix::fs::fstat(&target).expect("stat target").st_size, 0);
    });
}

#[test]
fn recv_zero_copy_rejects_every_mode_intact() {
    use core::num::NonZeroU32;

    use crate::net::RecvZeroCopyMode;
    use crate::resource::Sequential;

    let modes = [
        RecvZeroCopyMode::IoUringIfq {
            interface: NonZeroU32::new(1).expect("if_idx"),
            rx_queue: 0,
            rx_buf_len: NonZeroU32::new(4096),
            dmabuf: false,
        },
        RecvZeroCopyMode::IoUringIfq {
            interface: NonZeroU32::new(1).expect("if_idx"),
            rx_queue: 1,
            rx_buf_len: None,
            dmabuf: true,
        },
        RecvZeroCopyMode::DevmemTcp,
        RecvZeroCopyMode::TcpMmap,
        RecvZeroCopyMode::WinRio,
    ];
    each(&ALL, |engine| {
        assert!(
            !engine.supports(SyscallOpKind::RecvZeroCopy),
            "no active backend implements zero-copy receive yet"
        );
        let (a, _b) = tcp_pair();
        let reg = engine.register_as::<Sequential>(adoptable(a)).expect("register socket");
        for mode in modes {
            let rejected = engine
                .submit(SyscallOp::RecvZeroCopy {
                    target: reg.into(),
                    buf: IoBuf::try_heap(64).expect("heap"),
                    mode,
                })
                .expect_err("RecvZeroCopy must be refused as Unsupported");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(
                rejected.op,
                SyscallOp::RecvZeroCopy { buf, mode: got, .. } if buf.capacity() == 64 && got == mode
            );

            let graph = OpGraph::build(|g| {
                g.add(
                    SyscallOp::RecvZeroCopy {
                        target: reg.into(),
                        buf: IoBuf::try_heap(64).expect("heap"),
                        mode,
                    },
                    &[],
                )?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("build RecvZeroCopy graph");
            let rejected_graph = engine
                .submit_graph(graph)
                .expect_err("graph RecvZeroCopy must be refused as Unsupported");
            assert_eq!(rejected_graph.error.kind(), ErrorKind::Unsupported);
            assert_eq!(rejected_graph.graph.len(), 1);
        }
        engine.unregister(reg).expect("unregister socket");
    });
}

#[test]
fn ktls_rx_blocks_splice_while_tx_remains_eligible() {
    use crate::resource::Sequential;

    each(&[POOL], |engine| {
        let (sock, _peer) = tcp_pair();
        let (reader, writer) = std::io::pipe().expect("pipe");
        let sock_reg = engine.register_as::<Sequential>(sock).expect("register socket");
        let reader_reg = engine.register_as::<Sequential>(reader).expect("register reader");
        let writer_reg = engine.register_as::<Sequential>(writer).expect("register writer");

        // Mark both TX and RX kTLS active on the registered socket.
        let sock_id = sock_reg.id();
        engine.files.get_mut(sock_id.index, sock_id.generation).expect("socket slot").tls =
            KernelTls::TxRx;

        assert_eq!(
            node_splice_flags(
                &engine.files,
                &GraphOp::<Heap>::RecvSequential { stream: sock_reg, len: 64 }
            ),
            (false, false),
            "kTLS RX socket must never fuse into RX splice"
        );
        assert_eq!(
            node_splice_flags(
                &engine.files,
                &GraphOp::<Heap>::SendSequential { stream: sock_reg, source: 0 }
            ),
            (false, true),
            "kTLS TX socket remains eligible for TX pipe splice"
        );

        let rx_route = transfer_end_to_end::<Heap>(
            &engine.files,
            &Endpoint::Sequential(sock_reg),
            &Endpoint::Sequential(writer_reg),
            64,
            PlanCaps::SPLICE,
        )
        .expect("rx transfer route");
        assert!(
            matches!(rx_route, TransferRoute::Bounce(_)),
            "kTLS RX socket -> pipe must bounce instead of RX splice"
        );

        let tx_route = transfer_end_to_end::<Heap>(
            &engine.files,
            &Endpoint::Sequential(reader_reg),
            &Endpoint::Sequential(sock_reg),
            64,
            PlanCaps::SPLICE,
        )
        .expect("tx transfer route");
        assert!(
            matches!(tx_route, TransferRoute::Direct(Request::Splice { .. })),
            "pipe -> kTLS TX socket keeps TX splice"
        );

        engine.unregister(writer_reg).expect("unregister writer");
        engine.unregister(reader_reg).expect("unregister reader");
        engine.unregister(sock_reg).expect("unregister socket");
    });
}

/// `OpenResolve` keeps a path beneath its directory, or is refused before the open where the
/// system has no such flag.
fn confined_opens(
    engine: &mut Engine<'_, Heap>,
    dir: std::os::fd::BorrowedFd<'_>,
    at: &std::path::Path,
) {
    use crate::op::{Disposition, FileAccess};
    use crate::options::{AccessPattern, OpenResolve, OpenSetup};

    let kpath = |s: &str| KernelPath::from(alloc::ffi::CString::new(s).expect("no NUL"));
    // The order of reads is part of the open on Windows only.
    let hinted = SyscallOp::OpenAt {
        dir: Some(dir.into()),
        path: kpath("data.bin"),
        access: FileAccess::Read,
        disposition: Disposition::OpenExisting,
        setup: OpenSetup::cached().with_pattern(AccessPattern::Sequential),
    };
    let rejected = engine.submit(hinted).expect_err("no hint at open");
    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);

    let linux = cfg!(target_os = "linux");
    let apple = cfg!(target_vendor = "apple");
    let beneath = linux || apple || cfg!(target_os = "freebsd");
    std::os::unix::fs::symlink("..", at.join("out")).expect("escaping link");
    let all = OpenResolve::BENEATH | OpenResolve::NO_SYMLINKS;
    // The first case tells whether an Apple kernel knows `O_RESOLVE_BENEATH`: macOS 15.4 is the first.
    let mut lacks_beneath = false;
    for (path, resolve, here, opens) in [
        ("../.", OpenResolve::BENEATH, beneath, false),
        ("out", OpenResolve::BENEATH, beneath, false),
        ("/", OpenResolve::BENEATH, beneath, false),
        ("sym", OpenResolve::BENEATH, beneath, true),
        ("sym", OpenResolve::NO_SYMLINKS, linux || apple, false),
        ("data.bin", all, linux || apple, true),
        ("data.bin", OpenResolve::NO_XDEV, linux, true),
    ] {
        let open = SyscallOp::OpenAt {
            dir: Some(dir.into()),
            path: kpath(path),
            access: FileAccess::Read,
            disposition: Disposition::OpenExisting,
            setup: OpenSetup::cached().with_resolve(resolve),
        };
        if !here {
            let rejected = engine.submit(open).expect_err("no such flag");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            continue;
        }
        let ticket = engine.submit(open).expect("admit a confined open");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        let unsupported = matches!(
            done.outcome,
            TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::Unsupported
        );
        lacks_beneath |= apple && path == "../." && unsupported;
        let refused = lacks_beneath && resolve.contains(OpenResolve::BENEATH);
        assert_eq!(unsupported, refused, "{path} {resolve:?}");
        let opens = opens && !refused;
        assert_eq!(done.outcome == TerminalOutcome::Completed(0), opens, "{path} {resolve:?}");
        assert_eq!(matches!(done.done, Done::OpenAt { file: Some(_), .. }), opens);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises Truncate, SymlinkAt, LinkAt, xattrs, FileAdvise, SyncFileRange and OpenResolve on each primary"
)]
fn filesystem_parity_truncate_links_xattrs_advice_and_openat2() {
    use std::os::fd::AsFd as _;

    use crate::op::{FileAdvice, Symlinks, SyncRangeFlags, XattrFlags};

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
    static NEXT: portable_atomic::AtomicU32 = portable_atomic::AtomicU32::new(0);

    let kpath = |s: &str| KernelPath::from(alloc::ffi::CString::new(s).expect("no NUL"));

    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::Truncate));
        assert!(engine.supports(SyscallOpKind::SymlinkAt));
        assert!(engine.supports(SyscallOpKind::LinkAt));

        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let scratch = Scratch(
            std::env::temp_dir().join(format!("charon-fs-parity-{}-{id}", std::process::id())),
        );
        std::fs::create_dir_all(&scratch.0).expect("scratch dir");
        let dir = std::fs::File::open(&scratch.0).expect("open dir");
        let file_path = scratch.0.join("data.bin");
        std::fs::write(&file_path, b"0123456789abcdef").expect("write seed");
        let file =
            std::fs::OpenOptions::new().read(true).write(true).open(&file_path).expect("open");

        // Truncate shrinks and grows the file; rejects > i64::MAX before side effects.
        let rejected = engine
            .submit(SyscallOp::Truncate { target: file.as_fd().into(), len: u64::MAX })
            .expect_err("reject len > i64::MAX");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let ticket = engine
            .submit(SyscallOp::Truncate { target: file.as_fd().into(), len: 6 })
            .expect("submit Truncate");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::read(&file_path).expect("read truncated"), b"012345");

        // SymlinkAt creates a symlink and LinkAt creates a hard link.
        let ticket = engine
            .submit(SyscallOp::SymlinkAt {
                target: kpath("data.bin"),
                dir: Some(dir.as_fd().into()),
                link: kpath("sym"),
            })
            .expect("submit SymlinkAt");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(
            std::fs::read_link(scratch.0.join("sym")).expect("readlink"),
            std::path::PathBuf::from("data.bin")
        );

        let ticket = engine
            .submit(SyscallOp::LinkAt {
                old_dir: Some(dir.as_fd().into()),
                old_path: kpath("data.bin"),
                new_dir: Some(dir.as_fd().into()),
                new_path: kpath("hard"),
                symlinks: Symlinks::DoNotFollow,
            })
            .expect("submit LinkAt");
        let done = only(engine);
        assert_eq!(done.cookie, ticket.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert_eq!(std::fs::read(scratch.0.join("hard")).expect("read hard"), b"012345");

        confined_opens(engine, dir.as_fd(), &scratch.0);

        // FileAdvise on Linux and FreeBSD.
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            assert!(engine.supports(SyscallOpKind::FileAdvise));
            let ticket = engine
                .submit(SyscallOp::FileAdvise {
                    target: file.as_fd().into(),
                    offset: 0,
                    len: 0,
                    advice: FileAdvice::Sequential,
                })
                .expect("submit FileAdvise");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        }

        // SyncFileRange on Linux (distinct from durable FsSync).
        #[cfg(target_os = "linux")]
        {
            assert!(engine.supports(SyscallOpKind::SyncFileRange));
            let ticket = engine
                .submit(SyscallOp::SyncFileRange {
                    target: file.as_fd().into(),
                    offset: 0,
                    len: 6,
                    flags: SyncRangeFlags::WRITE | SyncRangeFlags::WAIT_AFTER,
                })
                .expect("submit SyncFileRange");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (FileAdvice::Normal, SyncRangeFlags::WRITE);
        }

        // Path and descriptor xattrs on Linux and Apple (if tmpdir supports user xattrs).
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            assert!(engine.supports(SyscallOpKind::GetXattr));
            assert!(engine.supports(SyscallOpKind::SetXattr));
            assert!(engine.supports(SyscallOpKind::FGetXattr));
            assert!(engine.supports(SyscallOpKind::FSetXattr));
            let full_str = file_path.to_str().expect("utf8");
            let attr_name = "user.charon_test";
            let mut val = IoBuf::try_heap(5).expect("heap");
            val.fill_from(b"ferry");
            let ticket = engine
                .submit(SyscallOp::SetXattr {
                    path: kpath(full_str),
                    name: kpath(attr_name),
                    value: val,
                    flags: XattrFlags::Create,
                })
                .expect("submit SetXattr");
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            if done.outcome == TerminalOutcome::Completed(0) {
                let ticket = engine
                    .submit(SyscallOp::GetXattr {
                        path: kpath(full_str),
                        name: kpath(attr_name),
                        buf: IoBuf::try_heap(16).expect("heap"),
                    })
                    .expect("submit GetXattr");
                let done = only(engine);
                assert_eq!(done.cookie, ticket.cookie());
                assert_eq!(done.outcome, TerminalOutcome::Completed(5));
                core::assert_matches!(
                    done.done,
                    Done::GetXattr { ref buf, .. } if buf.as_slice() == b"ferry"
                );

                let mut val2 = IoBuf::try_heap(4).expect("heap");
                val2.fill_from(b"obol");
                let ticket = engine
                    .submit(SyscallOp::FSetXattr {
                        target: file.as_fd().into(),
                        name: kpath(attr_name),
                        value: val2,
                        flags: XattrFlags::Replace,
                    })
                    .expect("submit FSetXattr");
                let done = only(engine);
                assert_eq!(done.cookie, ticket.cookie());
                assert_eq!(done.outcome, TerminalOutcome::Completed(0));

                let ticket = engine
                    .submit(SyscallOp::FGetXattr {
                        target: file.as_fd().into(),
                        name: kpath(attr_name),
                        buf: IoBuf::try_heap(16).expect("heap"),
                    })
                    .expect("submit FGetXattr");
                let done = only(engine);
                assert_eq!(done.cookie, ticket.cookie());
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                core::assert_matches!(
                    done.done,
                    Done::FGetXattr { ref buf, .. } if buf.as_slice() == b"obol"
                );

                // No room asks for the length alone.
                let _ticket = engine
                    .submit(SyscallOp::FGetXattr {
                        target: file.as_fd().into(),
                        name: kpath(attr_name),
                        buf: IoBuf::try_heap(0).expect("heap"),
                    })
                    .expect("submit FGetXattr");
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(4));
                core::assert_matches!(
                    done.done,
                    Done::FGetXattr { ref buf, .. } if buf.as_slice().is_empty()
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
        {
            let _ = XattrFlags::Create;
        }
    });
}

#[cfg(target_os = "linux")]
#[path = "../linux/engine/linux.rs"]
mod linux;

#[cfg(target_os = "freebsd")]
#[path = "../freebsd/engine.rs"]
mod freebsd;

#[cfg(target_os = "macos")]
#[path = "../macos/engine.rs"]
mod macos;

#[cfg(kqueue)]
#[path = "../kqueue/engine.rs"]
mod kqueue;

#[cfg(target_vendor = "apple")]
#[path = "../apple/engine.rs"]
mod apple;
