//! `Splice`, `Tee` and the futex pair off io_uring: epoll waits for a move
//! between pipes and sockets, and the pool runs waiting work only behind
//! `Quirks::POOL_MAY_WAIT`, on the engine's own workers. No engine here has
//! `Inline`, which would take `FutexWake`.

use super::*;

use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;

use crate::process::FutexWord;
use crate::resource::{Seekable, Sequential};

/// Every engine that takes a move between pipes, and the backend it runs on.
const MOVERS: [(BackendMask, Backend, Quirks); 3] = [
    (URING, Backend::LinuxIoUring, Quirks::empty()),
    (EPOLL, Backend::LinuxEpoll, Quirks::empty()),
    (POOL, Backend::BlockingPool, Quirks::POOL_MAY_WAIT),
];

fn each_mover(test: impl Fn(&mut Engine<'_, Heap>, Backend)) {
    for (backends, backend, quirks) in MOVERS {
        let config = config(backends).with_workers(1).with_quirks(quirks);
        Engine::scope(&PCB, &config, |engine| test(engine, backend)).expect("engine");
    }
}

/// Submits `op` and checks which backend took it.
fn on<'e>(
    engine: &mut Engine<'e, Heap>,
    backend: Backend,
    op: SyscallOp<'e, '_, Heap>,
) -> CompletionCookie {
    let cookie = engine.submit(op).expect("submit").cookie();
    assert_eq!(engine.backend_of(cookie), Some(backend));
    cookie
}

const fn tee<'e, 'fd>(
    from: TargetDescriptor<'e, 'fd>,
    to: TargetDescriptor<'e, 'fd>,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Tee { from, to, len: 16 }
}

/// Runs `test`, and `release` when it sends or, so that a failed assertion
/// cannot leave teardown waiting, after ten seconds.
fn releasing(release: impl FnOnce() + Send, test: impl FnOnce(&mpsc::Sender<()>)) {
    thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        thread::Builder::new()
            .spawn_scoped(scope, move || {
                receive.recv_timeout(Duration::from_secs(10)).ok();
                release();
            })
            .expect("spawn");
        test(&send);
    });
}

/// Wakes `word` until that finds a sleeper: running is not yet asleep.
fn wake_sleeper(word: &FutexWord) {
    let started = Instant::now();
    while crate::sys::unix::futex_wake(word, 1).expect("wake") == 0 {
        assert!(started.elapsed() < Duration::from_secs(5), "nobody sleeps");
        thread::yield_now();
    }
}

fn until_running(engine: &Engine<'_, Heap>, cookie: CompletionCookie) {
    let started = Instant::now();
    while !engine.pool.as_ref().expect("pool").running(cookie) {
        assert!(started.elapsed() < Duration::from_secs(5));
        thread::yield_now();
    }
}

#[test]
fn ready_pipes_tee_then_splice() {
    each_mover(|engine, backend| {
        let (a_reader, a_writer) = std::io::pipe().expect("pipe");
        let (b_reader, b_writer) = std::io::pipe().expect("pipe");
        put(&a_writer, b"obol");
        on(engine, backend, tee(a_reader.as_fd().into(), b_writer.as_fd().into()));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Tee);
        assert_eq!(take(&b_reader), b"obol");

        on(engine, backend, splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        core::assert_matches!(done.done, Done::Splice);
        assert_eq!(take(&b_reader), b"obol");

        // End of input.
        drop(a_writer);
        on(engine, backend, splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

/// Fills the pipe and returns how much it took.
fn fill(writer: &impl AsFd) -> usize {
    let flags = rustix::fs::fcntl_getfl(writer).expect("flags");
    rustix::fs::fcntl_setfl(writer, flags | rustix::fs::OFlags::NONBLOCK).expect("nonblock");
    let mut filled = 0_usize;
    while let Ok(wrote) = rustix::io::write(writer, &[7; 4096]) {
        filled = filled.saturating_add(wrote);
    }
    rustix::fs::fcntl_setfl(writer, flags).expect("restore");
    filled
}

/// First the input is empty, then the output full, with the descriptors
/// blocking and non-blocking.
#[test]
fn a_move_waits_for_either_end() {
    for nonblocking in [false, true] {
        each_mover(|engine, backend| {
            // io_uring hands a non-blocking end's `EAGAIN` to the caller.
            if nonblocking && backend == Backend::LinuxIoUring {
                return;
            }
            let (a_reader, a_writer) = std::io::pipe().expect("pipe");
            let (b_reader, b_writer) = std::io::pipe().expect("pipe");
            let full = fill(&b_writer);
            if nonblocking {
                for end in [a_reader.as_fd(), b_writer.as_fd()] {
                    crate::sys::unix::set_nonblocking(end, true).expect("nonblock");
                }
            }
            let drain = b_reader.try_clone().expect("clone");
            releasing(
                move || {
                    put(&a_writer, b"obol");
                    thread::sleep(Duration::from_millis(30));
                    let mut drained = 0_usize;
                    let mut buf = [0_u8; 4096];
                    while drained < full {
                        let read = rustix::io::read(&drain, &mut buf).expect("drain");
                        drained = drained.saturating_add(read);
                    }
                },
                |release| {
                    let op = splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None);
                    on(engine, backend, op);
                    assert!(engine.reap().is_none());
                    release.send(()).expect("release");
                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
                },
            );
            assert_eq!(take(&b_reader), b"obol");
        });
    }
}

#[test]
fn moves_between_sockets_and_pipes() {
    each_mover(|engine, backend| {
        let (near, far) = UnixStream::pair().expect("pair");
        let (reader, writer) = std::io::pipe().expect("pipe");
        // Registration makes the socket non-blocking.
        let near = engine.register(near).expect("register");
        releasing(
            || put(&far, b"styx"),
            |release| {
                on(engine, backend, splice(near.into(), None, writer.as_fd().into(), None));
                release.send(()).expect("release");
                let outcome = only(engine).outcome;
                if backend == Backend::LinuxIoUring {
                    // It may hand the caller the socket's `EAGAIN`.
                    return;
                }
                assert_eq!(outcome, TerminalOutcome::Completed(4));
                assert_eq!(take(&reader), b"styx");
            },
        );
        put(&writer, b"lethe");
        if backend == Backend::LinuxIoUring {
            return;
        }
        on(engine, backend, splice(reader.as_fd().into(), None, near.into(), None));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(5));
        assert_eq!(take(&far), b"lethe");
    });
}

#[test]
fn a_refused_move_is_a_completion() {
    each_mover(|engine, backend| {
        let (a_reader, a_writer) = std::io::pipe().expect("pipe");
        let (b_reader, b_writer) = std::io::pipe().expect("pipe");
        let failed = |engine: &mut Engine<'_, Heap>| {
            let TerminalOutcome::Failed { error, .. } = only(engine).outcome else {
                panic!("the kernel refuses it")
            };
            error.kind()
        };
        // The input is a pipe's write end.
        on(engine, backend, splice(a_writer.as_fd().into(), None, b_writer.as_fd().into(), None));
        assert_eq!(failed(engine), ErrorKind::BadDescriptor);
        // Nobody reads the output; this process ignores `SIGPIPE`.
        put(&a_writer, b"obol");
        close_reader(b_reader, &b_writer);
        on(engine, backend, tee(a_reader.as_fd().into(), b_writer.as_fd().into()));
        assert_eq!(failed(engine), ErrorKind::BrokenPipe);
        assert_eq!(take(&a_reader), b"obol", "nothing was taken");
    });
}

#[test]
fn epoll_cancels_a_waiting_move_and_drops_with_one_in_flight() {
    each(&[EPOLL], |engine| {
        let (a_reader, a_writer) = std::io::pipe().expect("pipe");
        let (b_reader, b_writer) = std::io::pipe().expect("pipe");
        // Waiting for the input, then for the output.
        for full in [false, true] {
            if full {
                put(&a_writer, b"obol");
                fill(&b_writer);
            }
            for op in [
                splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None),
                tee(a_reader.as_fd().into(), b_writer.as_fd().into()),
            ] {
                let ticket = engine.submit(op).expect("submit");
                assert!(engine.reap().is_none());
                let _canceling = engine.cancel(ticket);
                assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            }
        }
        assert_eq!(take(&a_reader), b"obol", "nothing moved");
        let _left = engine
            .submit(splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None))
            .expect("submit");
        drop((b_reader, a_writer));
    });
}

/// A file's side of a splice can wait for its disk, and a blocking socket's
/// for its peer: epoll declines both, and by default so does the pool.
#[test]
fn epoll_declines_files_and_blocking_sockets() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    let (socket, _far) = UnixStream::pair().expect("pair");
    let file = memfd();
    put(&file, b"charon");
    let (file, reader_end, writer_end) = (file.as_fd(), reader.as_fd(), writer.as_fd());
    let moves = [
        (file, Some(0), writer_end, None),
        (reader_end, None, file, Some(0)),
        (reader_end, None, socket.as_fd(), None),
    ];
    each(&[EPOLL], |engine| {
        for (from, from_offset, to, to_offset) in moves {
            let op = splice(from.into(), from_offset, to.into(), to_offset);
            let rejected = engine.submit(op).expect_err("declined");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Splice { len: 16, .. });
        }
        assert_eq!(engine.in_flight(), 0);
    });
    let waiting = config(EPOLL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &waiting, |engine| {
        for (from, from_offset, to, to_offset) in moves {
            let op = splice(from.into(), from_offset, to.into(), to_offset);
            on(engine, Backend::BlockingPool, op);
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
            if to_offset.is_some() {
                put(&writer, b"charon"); // For the socket.
            }
        }
    })
    .expect("engine");
}

#[test]
fn the_pool_refuses_waiting_work_without_the_opt_in() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    let word = FutexWord::new(1);
    let refuses = |engine: &mut Engine<'_, Heap>| {
        for op in [
            splice(reader.as_fd().into(), None, writer.as_fd().into(), None),
            tee(reader.as_fd().into(), writer.as_fd().into()),
            SyscallOp::FutexWait { word: word.clone(), expected: 0 },
        ] {
            let kind = op.kind();
            assert!(!engine.supports(kind));
            let rejected = engine.submit(op).expect_err("may wait for ever");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert_eq!(rejected.op.kind(), kind);
        }
        assert_eq!(engine.in_flight(), 0);
        // A wake never waits.
        let wake = SyscallOp::FutexWake { word: word.clone(), max_waiters: 1 };
        on(engine, Backend::BlockingPool, wake);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::FutexWake);
    };
    each(&[POOL], refuses);
    // The process's shared workers never take it, opted in or not.
    let one = NonZeroUsize::MIN;
    let shared = ProcessControlBlock::new().with_shared_pool(one, one);
    let waiting = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::scope(&shared, &waiting, refuses).expect("engine");
    Engine::<Heap>::scope(&shared, &waiting.with_local_workers(1), |engine| {
        assert!(engine.supports(SyscallOpKind::FutexWait));
        put(&writer, b"obol");
        let op = splice(reader.as_fd().into(), None, writer.as_fd().into(), None);
        on(engine, Backend::BlockingPool, op);
        // One pipe's two ends: the kernel refuses.
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Failed { .. });
    })
    .expect("engine");
}

#[test]
fn a_waiting_pool_sleeps_on_a_futex_until_woken() {
    for backends in [EPOLL, POOL] {
        let config = config(backends).with_workers(2).with_quirks(Quirks::POOL_MAY_WAIT);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let word = FutexWord::new(1);
            let pool = Backend::BlockingPool;
            on(engine, pool, SyscallOp::FutexWait { word: word.clone(), expected: 0 });
            core::assert_matches!(
                only(engine).outcome,
                TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::WouldBlock
            );

            let release = word.clone();
            releasing(
                move || wake_sleeper(&release),
                |release| {
                    let wait = SyscallOp::FutexWait { word: word.clone(), expected: 1 };
                    let wait = on(engine, pool, wait);
                    until_running(engine, wait);
                    // The other worker's wakes find it once it sleeps.
                    let started = Instant::now();
                    let mut woken = 0;
                    while woken == 0 {
                        assert!(started.elapsed() < Duration::from_secs(5));
                        let wake = SyscallOp::FutexWake { word: word.clone(), max_waiters: 1 };
                        let wake = on(engine, pool, wake);
                        let done = only(engine);
                        if done.cookie == wait {
                            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                            assert_eq!(only(engine).cookie, wake);
                            break;
                        }
                        let TerminalOutcome::Completed(count) = done.outcome else {
                            panic!("wake: {:?}", done.outcome)
                        };
                        woken = count;
                    }
                    if woken == 1 {
                        let done = only(engine);
                        assert_eq!(done.cookie, wait);
                        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                    }
                    // The releasing thread needs a sleeper of its own.
                    let last = SyscallOp::FutexWait { word: word.clone(), expected: 1 };
                    on(engine, pool, last);
                    release.send(()).expect("release");
                    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                },
            );
        })
        .expect("engine");
    }
}

/// Cancelling cannot interrupt running work, but withdraws queued work, and
/// the end of the scope waits for the former (P8).
#[test]
fn a_waiting_pool_drains_moves_and_futex_waits_at_teardown() {
    let config = config(POOL).with_workers(1).with_quirks(Quirks::POOL_MAY_WAIT);
    let (a_reader, a_writer) = std::io::pipe().expect("pipe");
    let (b_reader, b_writer) = std::io::pipe().expect("pipe");
    let word = FutexWord::new(1);
    let released = AtomicBool::new(false);
    // Moves between the two pipes, or waits on the word.
    let scope = |moves: bool, send: &mpsc::Sender<()>| {
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            let op = if moves {
                splice(a_reader.as_fd().into(), None, b_writer.as_fd().into(), None)
            } else {
                SyscallOp::FutexWait { word: word.clone(), expected: 1 }
            };
            let running = engine.submit(op).expect("submit");
            until_running(engine, running.cookie());
            let queued = engine
                .submit(SyscallOp::FutexWait { word: word.clone(), expected: 1 })
                .expect("queued");
            let _canceling = engine.cancel(queued);
            let _canceling = engine.cancel(running);
            assert!(engine.reap().is_none(), "still waiting");
            send.send(()).expect("release");
        })
        .expect("engine");
        assert!(released.swap(false, Ordering::AcqRel), "teardown waited");
    };
    releasing(
        || {
            thread::sleep(Duration::from_millis(30));
            released.store(true, Ordering::Release);
            put(&a_writer, b"obol");
        },
        |send| scope(true, send),
    );
    assert_eq!(take(&b_reader), b"obol", "the running move finished");
    releasing(
        || {
            thread::sleep(Duration::from_millis(30));
            released.store(true, Ordering::Release);
            wake_sleeper(&word);
        },
        |send| scope(false, send),
    );
}

/// Off io_uring the planner never picks a splice. Epoll reads into a buffer
/// and writes it out; the pool runs a bounce's ends on files only, so alone
/// it refuses a pipe whatever the opt-in.
#[test]
fn file_and_pipe_transfers_never_splice_off_io_uring() {
    for (backends, quirks) in [
        (EPOLL, Quirks::empty()),
        (EPOLL, Quirks::POOL_MAY_WAIT),
        (POOL, Quirks::POOL_MAY_WAIT),
        (POOL, Quirks::empty()),
    ] {
        Engine::<Heap>::scope(&PCB, &config(backends).with_quirks(quirks), |engine| {
            assert!(!engine.plan_caps().contains(PlanCaps::SPLICE));
            let source = memfd();
            put(&source, b"charon");
            let sink = File::from(memfd());
            let seen = sink.try_clone().expect("clone");
            let source = engine.register_as::<Seekable>(source).expect("source");
            let sink = engine.register_as::<Seekable>(OwnedFd::from(sink)).expect("sink");
            let (reader, writer) = std::io::pipe().expect("pipe");
            let reader = engine.register_as::<Sequential>(OwnedFd::from(reader)).expect("reader");
            let writer = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("writer");
            let transfers = [
                (Endpoint::Seekable { file: source, offset: 0 }, Endpoint::Sequential(writer)),
                (Endpoint::Sequential(reader), Endpoint::Seekable { file: sink, offset: 0 }),
            ];
            for (from, to) in transfers {
                let submitted = engine.submit(SyscallOp::Transfer { from, to, len: 6 });
                if backends == POOL {
                    let rejected = submitted.expect_err("the pool refuses pipes");
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                    continue;
                }
                let _ticket = submitted.expect("submit");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
            }
            if backends != POOL {
                let mut moved = [0_u8; 6];
                seen.read_exact_at(&mut moved, 0).expect("read");
                assert_eq!(&moved, b"charon");
            }
        })
        .expect("engine");
    }
}
