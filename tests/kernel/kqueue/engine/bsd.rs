//! Pool calls only some of the BSDs have: extended attributes (FreeBSD and
//! NetBSD), range writeback (NetBSD) and futexes (NetBSD and OpenBSD).

use super::*;

/// The other BSDs refuse the kinds before any call.
#[test]
fn bsd_pool_kinds_follow_the_system() {
    use SyscallOpKind as K;
    each(&ALL, |engine| {
        for kind in [K::GetXattr, K::SetXattr, K::FGetXattr, K::FSetXattr] {
            assert_eq!(engine.supports(kind), cfg!(xattr), "{kind:?}");
        }
        assert_eq!(engine.supports(K::SyncFileRange), cfg!(target_os = "netbsd"));
        assert_eq!(engine.supports(K::FutexWake), cfg!(futex));
        assert!(!engine.supports(K::FutexWait));

        let file = scratch_file();
        let rejected = engine
            .submit(SyscallOp::SyncFileRange {
                target: file.as_fd().into(),
                offset: 0,
                len: 0,
                flags: crate::op::SyncRangeFlags::WRITE,
            })
            .expect_err("no call only starts a writeback");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let word = crate::process::FutexWord::new(0);
        let rejected = engine
            .submit(SyscallOp::FutexWait { word, expected: 0 })
            .expect_err("waits need POOL_MAY_WAIT");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(xattr)]
mod attributes {
    use super::*;
    use crate::op::XattrFlags;

    /// The outcome and value of a read into `capacity` bytes, by path or
    /// by descriptor.
    fn read(
        engine: &mut Engine<'_, Heap>,
        file_name: &str,
        file: Option<&OwnedFd>,
        name: &str,
        capacity: usize,
    ) -> (TerminalOutcome, Vec<u8>) {
        let (name, buf) = (path(name), IoBuf::try_heap(capacity).expect("heap"));
        let op = match file {
            Some(file) => SyscallOp::FGetXattr { target: file.as_fd().into(), name, buf },
            None => SyscallOp::GetXattr { path: path(file_name), name, buf },
        };
        let _ticket = engine.submit(op).expect("submit read");
        let done = only(engine);
        let bytes = if let Done::GetXattr { buf, .. } | Done::FGetXattr { buf, .. } = done.done {
            Some(buf.as_slice().to_vec())
        } else {
            None
        };
        (done.outcome, bytes.expect("the read's buffer"))
    }

    #[test]
    fn attributes_round_trip_and_never_come_back_cut_short() {
        each(&ALL, |engine| {
            let scratch = Scratch::new("xattr");
            let name = scratch.path.join("data");
            let file = OwnedFd::from(std::fs::File::create_new(&name).expect("create"));
            let file_name = name.to_str().expect("UTF-8");
            let _ticket = engine
                .submit(SyscallOp::SetXattr {
                    path: path(file_name),
                    name: path("user.charon"),
                    value: filled(b"ferry"),
                    flags: XattrFlags::ReplaceOrCreate,
                })
                .expect("submit set");
            let done = only(engine);
            if let TerminalOutcome::Failed { error, .. } = done.outcome
                && error.kind() == ErrorKind::Unsupported
            {
                // Not every file system has them (NetBSD's tmpfs and FFSv2).
                return;
            }
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));

            for file in [None, Some(&file)] {
                // With room to spare, and exactly full.
                for capacity in [16, 5] {
                    let (outcome, bytes) = read(engine, file_name, file, "user.charon", capacity);
                    assert_eq!(outcome, TerminalOutcome::Completed(5));
                    assert_eq!(bytes, b"ferry");
                }
                // No room asks for the length alone.
                let (outcome, bytes) = read(engine, file_name, file, "user.charon", 0);
                assert_eq!(outcome, TerminalOutcome::Completed(5));
                assert_eq!(bytes, b"");
                let (outcome, bytes) = read(engine, file_name, file, "user.charon", 4);
                core::assert_matches!(
                    outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                        if error.os_code() == rustix::io::Errno::RANGE.raw_os_error()
                );
                assert_eq!(bytes, b"");
                for missing in ["user.absent", "charon"] {
                    let (outcome, _) = read(engine, file_name, file, missing, 16);
                    core::assert_matches!(outcome, TerminalOutcome::Failed { .. });
                }
            }

            // A shorter value replaces all of the longer one.
            let _ticket = engine
                .submit(SyscallOp::FSetXattr {
                    target: file.as_fd().into(),
                    name: path("user.charon"),
                    value: filled(b"obol"),
                    flags: XattrFlags::ReplaceOrCreate,
                })
                .expect("submit set");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let (_, bytes) = read(engine, file_name, None, "user.charon", 16);
            assert_eq!(bytes, b"obol");

            // The policies are the kernel's to keep, or refused.
            for (flags, name, passes) in [
                (XattrFlags::Create, "user.charon", false),
                (XattrFlags::Replace, "user.absent", false),
                (XattrFlags::Create, "user.new", true),
                (XattrFlags::Replace, "user.new", true),
            ] {
                let submitted = engine.submit(SyscallOp::SetXattr {
                    path: path(file_name),
                    name: path(name),
                    value: filled(b"styx"),
                    flags,
                });
                if cfg!(target_os = "freebsd") {
                    let rejected = submitted.expect_err("no atomic policy");
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                    core::assert_matches!(
                        rejected.op,
                        SyscallOp::SetXattr { ref value, .. } if value.as_slice() == b"styx"
                    );
                    continue;
                }
                let _ticket = submitted.expect("submit set");
                let outcome = only(engine).outcome;
                assert_eq!(outcome == TerminalOutcome::Completed(0), passes, "{flags:?} {name}");
            }
            let (_, bytes) = read(engine, file_name, None, "user.charon", 16);
            assert_eq!(bytes, b"obol");
        });
    }
}

#[cfg(target_os = "netbsd")]
#[test]
fn a_range_is_written_back_and_waited_for() {
    use crate::op::SyncRangeFlags as Flags;
    each(&ALL, |engine| {
        let file = scratch_file();
        put(&file, &[b'x'; 8192]);
        let sync =
            |target, offset, len, flags| SyscallOp::SyncFileRange { target, offset, len, flags };
        let both = Flags::WRITE | Flags::WAIT_AFTER;
        for (offset, len) in [(0, 0), (4096, 1), (1, 1 << 40), (8192, 0), (1 << 40, 5)] {
            let ticket = engine
                .submit(sync(file.as_fd().into(), offset, len, both | Flags::WAIT_BEFORE))
                .expect("submit");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0), "{offset} {len}");
        }
        for flags in [Flags::empty(), Flags::WAIT_BEFORE, Flags::WAIT_AFTER, Flags::WRITE] {
            let rejected = engine
                .submit(sync(file.as_fd().into(), 0, 0, flags))
                .expect_err("only the whole of it");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        }
    });
}

#[cfg(futex)]
mod futex {
    use super::*;
    use crate::process::FutexWord;

    const fn wait<'e, 'fd>(word: FutexWord, expected: u32) -> SyscallOp<'e, 'fd, Heap> {
        SyscallOp::FutexWait { word, expected }
    }

    fn wake(engine: &mut Engine<'_, Heap>, word: &FutexWord, max_waiters: u32) -> CompletionCookie {
        let op = SyscallOp::FutexWake { word: word.clone(), max_waiters };
        let ticket = engine.submit(op).expect("wake");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        ticket.cookie()
    }

    fn await_running(engine: &Engine<'_, Heap>, cookie: CompletionCookie) {
        let started = Instant::now();
        while !engine.pool.as_ref().expect("pool").running(cookie) {
            assert!(started.elapsed() < Duration::from_secs(5));
            thread::yield_now();
        }
        // The job runs; let it reach the kernel.
        thread::sleep(Duration::from_millis(100));
    }

    #[test]
    fn a_wake_counts_the_waiters_it_woke() {
        for primary in ALL {
            let config = config(primary).with_workers(4).with_quirks(Quirks::POOL_MAY_WAIT);
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                assert!(engine.supports(SyscallOpKind::FutexWait));
                let word = FutexWord::new(1);
                let _differs = engine.submit(wait(word.clone(), 0)).expect("mismatch");
                core::assert_matches!(
                    only(engine).outcome,
                    TerminalOutcome::Failed { error, .. } if error.kind() == ErrorKind::WouldBlock
                );
                let _none = wake(engine, &word, 1);
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

                for _ in 0..3 {
                    let waiter = engine.submit(wait(word.clone(), 1)).expect("wait");
                    assert_eq!(engine.backend_of(waiter.cookie()), Some(Backend::BlockingPool));
                    await_running(engine, waiter.cookie());
                }
                let mut waits = 0_usize;
                for (max_waiters, woken) in [(2, 2), (u32::MAX, 1)] {
                    let cookie = wake(engine, &word, max_waiters);
                    for _ in 0..=woken {
                        let done = engine.wait().expect("wait").expect("in flight");
                        let count = if done.cookie == cookie {
                            woken
                        } else {
                            waits += 1;
                            0
                        };
                        assert_eq!(done.outcome, TerminalOutcome::Completed(count));
                    }
                }
                assert_eq!(waits, 3);
                assert_eq!(engine.in_flight(), 0);
            })
            .expect("engine");
        }
    }

    /// As for the other waiting work: a queued wait is withdrawn, a running
    /// one ends with its wake, which teardown waits for.
    #[test]
    fn cancel_withdraws_only_a_queued_wait() {
        let config = config(POOL).with_workers(1).with_quirks(Quirks::POOL_MAY_WAIT);
        let word = FutexWord::new(1);
        thread::scope(|scope| {
            let waker = word.clone();
            Engine::<Heap>::scope(&PCB, &config, |engine| {
                let running = engine.submit(wait(word.clone(), 1)).expect("running");
                await_running(engine, running.cookie());
                let queued = engine.submit(wait(word.clone(), 1)).expect("queued");
                let (running_cookie, queued_cookie) = (running.cookie(), queued.cookie());
                let _canceling = engine.cancel(queued);
                let _canceling = engine.cancel(running);
                assert!(engine.reap().is_none());
                scope.spawn(move || {
                    thread::sleep(Duration::from_millis(50));
                    waker.store(2, Ordering::Release);
                    while crate::sys::os::futex_wake(&waker, 1).expect("wake") == 0 {
                        thread::yield_now();
                    }
                });
                let done = only(engine);
                assert_eq!(done.cookie, running_cookie);
                assert_eq!(done.outcome, TerminalOutcome::Completed(0));
                let done = only(engine);
                assert_eq!(done.cookie, queued_cookie);
                assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

                // Left asleep for teardown, which the wake below ends.
                let word = FutexWord::new(1);
                let waker = word.clone();
                let left = engine.submit(wait(word, 1)).expect("left");
                await_running(engine, left.cookie());
                scope.spawn(move || {
                    thread::sleep(Duration::from_millis(50));
                    crate::sys::os::futex_wake(&waker, 1).expect("wake")
                });
            })
            .expect("engine");
        });
    }
}
