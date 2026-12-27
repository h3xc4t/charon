//! Kernel AIO (`BsdKernelAio`, `DarwinPosixAio`) on registered regular files
//! of the file system `TMPDIR` names (UFS or ZFS on FreeBSD, FFS on NetBSD,
//! APFS on macOS):
//! positioned transfers, `fsync`, EOF, declines, cancellation and teardown
//! with requests in flight.

use super::*;

use std::os::unix::fs::FileExt as _;

const AIO_BACKEND: Backend =
    if cfg!(target_vendor = "apple") { Backend::DarwinPosixAio } else { Backend::BsdKernelAio };
const AIO: BackendMask = KQUEUE.union(AIO_BACKEND.mask());

/// Whether the kernel binds AIO completions to a kqueue: always on FreeBSD,
/// from macOS 26 on Apple systems.
fn binds_completions() -> bool {
    !cfg!(target_vendor = "apple") || macos_major() >= 26
}

fn macos_major() -> u32 {
    let output =
        std::process::Command::new("sw_vers").arg("-productVersion").output().expect("sw_vers");
    let version = String::from_utf8(output.stdout).expect("UTF-8");
    version.trim().split('.').next().and_then(|it| it.parse().ok()).expect("major")
}

/// The signal NetBSD AIO completions raise in this test binary.
#[cfg(target_os = "netbsd")]
const AIO_SIGNAL: u8 = 8;

/// Claims the NetBSD AIO signal for the whole test binary.
#[cfg(target_os = "netbsd")]
fn claim() {
    let signal = crate::op::RealtimeSignal::new(AIO_SIGNAL).expect("offset");
    // SAFETY: no test in this binary handles, waits for or sends
    // `SIGRTMIN + 8`; NetBSD has no real-time `SignalWait` tests.
    unsafe { PCB.claim_aio_signal(signal) }.expect("claim the AIO signal");
}

/// Runs `test` on a kqueue + AIO engine, or checks that the probe failed
/// where the kernel cannot bind completions.
fn with_aio(test: impl Fn(&mut Engine<'_, Heap>)) {
    #[cfg(target_os = "netbsd")]
    claim();
    Engine::scope(&PCB, &config(AIO), |engine| {
        if engine.active_backends() == AIO {
            test(engine);
        } else {
            assert!(!binds_completions(), "the AIO probe failed: {:?}", engine.active_backends());
            assert_eq!(engine.active_backends(), KQUEUE);
        }
    })
    .expect("engine");
}

fn read_at<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    len: usize,
    at: u64,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::Read { target, buf: IoBuf::try_heap(len).expect("heap"), offset: Some(at) }
}

fn on_aio(engine: &Engine<'_, Heap>, ticket: &Ticket<'_, Running>) -> bool {
    engine.backend_of(ticket.cookie()) == Some(AIO_BACKEND)
}

#[test]
fn registered_files_transfer_and_sync_through_kernel_aio() {
    with_aio(|engine| {
        let file = engine.register(scratch_file()).expect("register");

        let ticket = engine
            .submit(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"hello, styx"),
                offset: Some(0),
            })
            .expect("submit write");
        assert!(on_aio(engine, &ticket));
        assert_eq!(
            engine.unregister(file).expect_err("in-flight AIO keeps its registration").kind(),
            ErrorKind::Busy
        );
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(11));
        core::assert_matches!(done.done, Done::Write(ref buf) if buf.as_slice() == b"hello, styx");

        for data_only in [true, false] {
            let ticket =
                engine.submit(SyscallOp::FsSync { target: file.into(), data_only }).expect("sync");
            assert!(on_aio(engine, &ticket));
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::FsSync);
        }

        // Short at end of file, then empty past it.
        let ticket = engine.submit(read_at(file.into(), 64, 7)).expect("submit read");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"styx");
        let ticket = engine.submit(read_at(file.into(), 8, 4096)).expect("submit EOF read");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // Every slot at once, each with its own result.
        let tickets: Vec<_> = (0..8_u64)
            .map(|at| engine.submit(read_at(file.into(), 1, at)).expect("submit"))
            .collect();
        let mut seen = 0;
        for _ in &tickets {
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(1));
            let index =
                tickets.iter().position(|t| t.cookie() == done.cookie).expect("known cookie");
            let Done::Read(buf) = done.done else { panic!("not a read") };
            assert_eq!(buf.as_slice(), &b"hello, styx"[index..=index]);
            seen += 1;
        }
        assert_eq!(seen, 8);
        assert!(engine.wait().expect("wait").is_none());
    });
}

#[test]
fn kernel_aio_declines_position_appends_and_unregistered_files() {
    with_aio(|engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), b"abc");

        // The file position is the pool's.
        let ticket = engine
            .submit(SyscallOp::Read {
                target: file.into(),
                buf: IoBuf::try_heap(3).expect("heap"),
                offset: None,
            })
            .expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));

        // A borrowed descriptor is not registered.
        let fd = engine.unregister(file).expect("unregister");
        let ticket = engine.submit(read_at(fd.as_fd().into(), 3, 0)).expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));

        // A positioned write to an append descriptor keeps its pool semantics.
        rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::APPEND).expect("set O_APPEND");
        let file = engine.register(fd).expect("register");
        let ticket = engine
            .submit(SyscallOp::Write { target: file.into(), buf: filled(b"d"), offset: Some(0) })
            .expect("submit");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));

        // Reads on the append descriptor still use AIO.
        let ticket = engine.submit(read_at(file.into(), 8, 0)).expect("submit");
        assert!(on_aio(engine, &ticket));
        // The pool's positioned write honors the offset on Darwin and
        // appends on FreeBSD.
        let len = if cfg!(target_vendor = "apple") { 3 } else { 4 };
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(len));
    });
}

#[test]
fn kernel_aio_cancel_yields_one_terminal_outcome() {
    with_aio(|engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), &[7; 4096]);
        for _ in 0..16 {
            let ticket = engine.submit(read_at(file.into(), 4096, 0)).expect("submit");
            assert!(on_aio(engine, &ticket));
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(matches!(
                done.outcome,
                TerminalOutcome::Completed(4096) | TerminalOutcome::Canceled(_)
            ));
            assert!(engine.reap().is_none(), "one terminal event per accepted operation");
        }
    });
}

#[test]
fn kernel_aio_teardown_drains_requests_in_flight() {
    with_aio(|engine| {
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), &vec![1; 65536]);
        for _ in 0..8 {
            let ticket = engine.submit(read_at(file.into(), 65536, 0)).expect("submit");
            assert!(on_aio(engine, &ticket));
        }
    });
}

#[test]
fn kernel_aio_needs_the_kqueue_primary() {
    for backends in [AIO_BACKEND.mask() | POOL, AIO_BACKEND.mask()] {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert!(!engine.active_backends().contains(AIO_BACKEND.mask()));
        })
        .expect("engine");
    }
}

#[test]
fn kernel_aio_activates_where_the_kernel_binds_completions() {
    // A claim lasts for the process, so the unclaimed NetBSD case cannot
    // follow another test's claim; every test here claims first.
    #[cfg(target_os = "netbsd")]
    claim();
    Engine::<Heap>::scope(&PCB, &config(AIO), |engine| {
        assert_eq!(engine.active_backends().contains(AIO_BACKEND.mask()), binds_completions());
    })
    .expect("engine");
}

/// Writes `bytes` at offset 0 and checks it all landed.
fn put_at<'e>(engine: &mut Engine<'e, Heap>, target: TargetDescriptor<'e, '_>, bytes: &[u8]) {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("heap");
    buf.fill_from(bytes);
    let _ticket = engine.submit(SyscallOp::Write { target, buf, offset: Some(0) }).expect("submit");
    let expected = u32::try_from(bytes.len()).expect("fits u32");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected));
}

#[test]
fn kernel_aio_reads_what_other_writers_wrote() {
    with_aio(|engine| {
        let fd = scratch_file();
        let mirror = std::fs::File::from(fd.try_clone().expect("dup"));
        mirror.write_all_at(b"from outside", 0).expect("write");
        let file = engine.register(fd).expect("register");
        let ticket = engine.submit(read_at(file.into(), 7, 5)).expect("submit");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"outside");
    });
}

#[cfg(target_os = "netbsd")]
#[test]
fn the_aio_signal_is_claimed_once_and_in_range() {
    use crate::op::RealtimeSignal;
    claim();
    // SAFETY: each call is refused before it changes any disposition.
    let other = unsafe { PCB.claim_aio_signal(RealtimeSignal::new(9).expect("offset")) };
    assert_eq!(other.expect_err("another signal").kind(), ErrorKind::Busy);
    // SAFETY: as above.
    let past = unsafe { PCB.claim_aio_signal(RealtimeSignal::new(31).expect("offset")) };
    assert_eq!(past.expect_err("past SIGRTMAX").kind(), ErrorKind::InvalidInput);
    claim();
}

/// Builds a list of aligned filled buffers for `WritevDirect`.
fn filled_iov(align: usize, unit: usize, bytes: &[u8]) -> IoBufs<Heap, Unsubmitted> {
    let mut bufs = IoBufs::new();
    for &byte in bytes {
        let mut buf = IoBuf::try_heap_aligned(unit, align).expect("aligned heap");
        buf.fill_from(&vec![byte; unit]);
        bufs.push(buf).expect("fits MAX_IOV");
    }
    bufs
}

/// Builds a list of aligned empty buffers for `ReadvDirect`.
fn empty_iov(align: usize, unit: usize, count: usize) -> IoBufs<Heap, Unsubmitted> {
    let mut bufs = IoBufs::new();
    for _ in 0..count {
        bufs.push(IoBuf::try_heap_aligned(unit, align).expect("aligned heap"))
            .expect("fits MAX_IOV");
    }
    bufs
}

/// Opens and registers a direct-I/O regular file in a fresh scratch dir.
fn open_direct<'e>(
    engine: &mut Engine<'e, Heap>,
    name: &str,
) -> (Scratch, Resource<'e>, usize, usize) {
    let scratch = Scratch::new("aio-direct");
    let _ticket = engine
        .submit(SyscallOp::OpenAt {
            dir: Some(scratch.dir.as_fd().into()),
            path: path(name),
            access: FileAccess::ReadWrite,
            disposition: Disposition::CreateNew,
            setup: crate::options::OpenSetup::direct(),
        })
        .expect("submit direct open");
    let fd = created(only(engine));
    let file = engine.register(fd).expect("register direct");
    let align = engine.direct_align(file).expect("direct_align").expect("direct file");
    let mem = align.mem_align().get();
    let unit = align.len_align().get().max(align.offset_align().get());
    (scratch, file, mem, unit)
}

/// Whether `ReadvDirect`/`WritevDirect` are expected to route through kernel AIO: always on
/// FreeBSD, and from macOS 27, whose kernel is the first with `aio_readv` and `aio_writev`.
fn expects_vectored_aio() -> bool {
    !cfg!(target_os = "netbsd") && (!cfg!(target_vendor = "apple") || macos_major() >= 27)
}

#[test]
fn kernel_aio_vectored_direct_transfers_and_max_iov() {
    with_aio(|engine| {
        let (_scratch, file, align, unit) = open_direct(engine, "vectored");
        let unit_u32 = u32::try_from(unit).expect("unit fits u32");
        let unit_u64 = u64::try_from(unit).expect("unit fits u64");
        let expect_aio = expects_vectored_aio();

        // Multi-segment write (3 aligned segments).
        let ticket = engine
            .submit(SyscallOp::WritevDirect {
                target: file.into(),
                bufs: filled_iov(align, unit, b"c:v"),
                offset: 0,
            })
            .expect("submit writev");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        if expect_aio {
            assert_eq!(
                engine.unregister(file).expect_err("in-flight AIO keeps registration").kind(),
                ErrorKind::Busy
            );
        }
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(unit_u32 * 3));
        let Done::WritevDirect(bufs) = done.done else { panic!("not a writev") };
        assert_eq!(bufs.len(), 3);

        // Multi-segment read.
        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: file.into(),
                bufs: empty_iov(align, unit, 3),
                offset: 0,
            })
            .expect("submit readv");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(unit_u32 * 3));
        let Done::ReadvDirect(bufs) = done.done else { panic!("not a readv") };
        assert!(bufs[0].as_slice().iter().all(|&b| b == b'c'));
        assert!(bufs[1].as_slice().iter().all(|&b| b == b':'));
        assert!(bufs[2].as_slice().iter().all(|&b| b == b'v'));

        // Short count at EOF (only 1 segment remains from offset 2*unit) and empty past EOF.
        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: file.into(),
                bufs: empty_iov(align, unit, 3),
                offset: unit_u64 * 2,
            })
            .expect("submit short readv");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(unit_u32));
        let Done::ReadvDirect(bufs) = done.done else { panic!("not a readv") };
        assert!(bufs[0].as_slice().iter().all(|&b| b == b'v'));

        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: file.into(),
                bufs: empty_iov(align, unit, 2),
                offset: unit_u64 * 16,
            })
            .expect("submit EOF readv");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // Full MAX_IOV (16) segments round-trip.
        let markers: Vec<u8> = (0..MAX_IOV).map(|i| b'a' + u8::try_from(i).expect("u8")).collect();
        let expected = unit_u32 * u32::try_from(MAX_IOV).expect("u32");
        let ticket = engine
            .submit(SyscallOp::WritevDirect {
                target: file.into(),
                bufs: filled_iov(align, unit, &markers),
                offset: unit_u64 * 4,
            })
            .expect("submit MAX_IOV writev");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(expected));
        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: file.into(),
                bufs: empty_iov(align, unit, MAX_IOV),
                offset: unit_u64 * 4,
            })
            .expect("submit MAX_IOV readv");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(expected));
        let Done::ReadvDirect(bufs) = done.done else { panic!("not a readv") };
        for (i, buf) in bufs.iter().enumerate() {
            let byte = b'a' + u8::try_from(i).expect("fits u8");
            assert!(buf.as_slice().iter().all(|&b| b == byte));
        }
    });
}

#[test]
fn kernel_aio_vectored_declines_and_cancel() {
    with_aio(|engine| {
        let expect_aio = expects_vectored_aio();
        let (_scratch, file, align, unit) = open_direct(engine, "vectored-decline");
        let unit_u32 = u32::try_from(unit).expect("unit fits u32");
        let ticket = engine
            .submit(SyscallOp::WritevDirect {
                target: file.into(),
                bufs: filled_iov(align, unit, b"xx"),
                offset: 0,
            })
            .expect("seed writev");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(unit_u32 * 2));

        // Unregistered fd declines to pool.
        let fd = engine.unregister(file).expect("unregister");
        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: fd.as_fd().into(),
                bufs: empty_iov(align, unit, 2),
                offset: 0,
            })
            .expect("submit unregistered readv");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(unit_u32 * 2));

        // O_APPEND fd declines WritevDirect to pool; ReadvDirect still uses AIO.
        let flags = rustix::fs::fcntl_getfl(&fd).expect("getfl");
        rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::APPEND).expect("set O_APPEND");
        let file = engine.register(fd).expect("register");
        let ticket = engine
            .submit(SyscallOp::WritevDirect {
                target: file.into(),
                bufs: filled_iov(align, unit, b"!?"),
                offset: 0,
            })
            .expect("submit append writev");
        assert!(!on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(unit_u32 * 2));

        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: file.into(),
                bufs: empty_iov(align, unit, 2),
                offset: 0,
            })
            .expect("submit append readv");
        assert_eq!(on_aio(engine, &ticket), expect_aio);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(unit_u32 * 2));

        // Cancellation yields one terminal outcome.
        for _ in 0..8 {
            let ticket = engine
                .submit(SyscallOp::ReadvDirect {
                    target: file.into(),
                    bufs: empty_iov(align, unit, 2),
                    offset: 0,
                })
                .expect("submit cancel readv");
            assert_eq!(on_aio(engine, &ticket), expect_aio);
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(matches!(
                done.outcome,
                TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_)
            ));
            assert!(engine.reap().is_none(), "one terminal event per accepted operation");
        }
    });
}

#[test]
fn kernel_aio_capacity_exhaustion_preserves_ownership_and_drains() {
    const CHILD_ENV: &str = "CHARON_AIO_CAPACITY_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("current_exe");
        let status = std::process::Command::new(exe)
            .env(CHILD_ENV, "1")
            .args([
                "--exact",
                "engine::unix_tests::kernel_aio::kernel_aio_capacity_exhaustion_preserves_ownership_and_drains",
                "--nocapture",
            ])
            .status()
            .expect("spawn capacity child");
        assert!(status.success(), "capacity child failed: {status}");
        return;
    }
    #[cfg(target_os = "netbsd")]
    claim();
    let mut cfg = config(AIO);
    cfg.capacity = 320;
    Engine::scope(&PCB, &cfg, |engine| {
        if engine.active_backends() != AIO {
            assert!(!binds_completions());
            return;
        }
        let file = engine.register(scratch_file()).expect("register");
        put_at(engine, file.into(), &vec![0x5a; 65536]);

        let mut in_flight = 0_usize;
        let mut saw_busy = false;
        for _ in 0..320 {
            match engine.submit(read_at(file.into(), 65536, 0)) {
                Ok(ticket) => {
                    assert!(on_aio(engine, &ticket));
                    in_flight += 1;
                }
                Err(rejected) => {
                    assert_eq!(rejected.error.kind(), ErrorKind::Busy);
                    assert!(matches!(rejected.op, SyscallOp::Read { .. }));
                    saw_busy = true;
                    break;
                }
            }
        }
        assert!(in_flight > 0);
        let mut completed = 0_usize;
        while completed < in_flight {
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(65536));
            completed += 1;
        }
        let _ = saw_busy;
        let ticket = engine.submit(read_at(file.into(), 16, 0)).expect("submit after drain");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(16));
    })
    .expect("engine");
}

#[test]
fn simultaneous_kernel_aio_engines_complete_independently() {
    #[cfg(target_os = "netbsd")]
    claim();
    thread::scope(|scope| {
        let handles: Vec<_> = (0..2_u8)
            .map(|id| {
                thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        Engine::scope(&PCB, &config(AIO), |engine| {
                            if engine.active_backends() != AIO {
                                assert!(!binds_completions());
                                return;
                            }
                            let file = engine.register(scratch_file()).expect("register");
                            let payload = [b'A' + id; 32];
                            for iter in 0..8_u64 {
                                let ticket = engine
                                    .submit(SyscallOp::Write {
                                        target: file.into(),
                                        buf: filled(&payload),
                                        offset: Some(iter * 32),
                                    })
                                    .expect("write");
                                assert!(on_aio(engine, &ticket));
                                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(32));

                                let ticket = engine
                                    .submit(read_at(file.into(), 32, iter * 32))
                                    .expect("read");
                                assert!(on_aio(engine, &ticket));
                                let done = only(engine);
                                assert_eq!(done.outcome, TerminalOutcome::Completed(32));
                                let Done::Read(buf) = done.done else { panic!("not a read") };
                                assert_eq!(buf.as_slice(), &payload);
                            }
                        })
                        .expect("engine");
                    })
                    .expect("spawn")
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }
    });
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_signal_fallback_claims_transfers_cancels_and_rejects_signal_wait() {
    use crate::op::{Signal, SignalSet};
    use crate::path::SignalBuf;

    static SIGNAL_PCB: ProcessControlBlock = ProcessControlBlock::new();
    SIGNAL_PCB.force_aio_signal_fallback(true);

    // Without a claimed signal, forced signal fallback leaves AIO inactive.
    Engine::<Heap>::scope(&SIGNAL_PCB, &config(AIO), |engine| {
        assert_eq!(engine.active_backends(), KQUEUE);
    })
    .expect("engine without claim");

    // SAFETY: no test in this binary handles, waits for, or sends `SIGIO`.
    unsafe { SIGNAL_PCB.claim_aio_signal(Signal::Io) }.expect("claim SIGIO");
    // Idempotent re-claim succeeds; a different signal is Busy.
    // SAFETY: same signal already claimed.
    unsafe { SIGNAL_PCB.claim_aio_signal(Signal::Io) }.expect("re-claim SIGIO");
    // SAFETY: refused before changing any disposition.
    let other = unsafe { SIGNAL_PCB.claim_aio_signal(Signal::User2) };
    assert_eq!(other.expect_err("another signal").kind(), ErrorKind::Busy);

    Engine::scope(&SIGNAL_PCB, &config(AIO), |engine| {
        assert_eq!(engine.active_backends(), AIO);
        let file = engine.register(scratch_file()).expect("register");

        // Scalar write, fsync, read, short read, EOF.
        let ticket = engine
            .submit(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"darwin-signal-aio"),
                offset: Some(0),
            })
            .expect("write");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(17));

        let ticket = engine
            .submit(SyscallOp::FsSync { target: file.into(), data_only: false })
            .expect("sync");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        let ticket = engine.submit(read_at(file.into(), 32, 7)).expect("short read");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(10));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"signal-aio");

        let ticket = engine.submit(read_at(file.into(), 8, 4096)).expect("EOF read");
        assert!(on_aio(engine, &ticket));
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // Vectored direct transfer under signal fallback when symbols exist.
        let (_scratch, direct_file, align, unit) = open_direct(engine, "signal-vectored");
        let unit_u32 = u32::try_from(unit).expect("unit fits u32");
        let ticket = engine
            .submit(SyscallOp::WritevDirect {
                target: direct_file.into(),
                bufs: filled_iov(align, unit, b"ds"),
                offset: 0,
            })
            .expect("writev");
        assert_eq!(on_aio(engine, &ticket), expects_vectored_aio());
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(unit_u32 * 2));
        let ticket = engine
            .submit(SyscallOp::ReadvDirect {
                target: direct_file.into(),
                bufs: empty_iov(align, unit, 2),
                offset: 0,
            })
            .expect("readv");
        assert_eq!(on_aio(engine, &ticket), expects_vectored_aio());
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(unit_u32 * 2));
        let Done::ReadvDirect(bufs) = done.done else { panic!("not a readv") };
        assert!(bufs[0].as_slice().iter().all(|&b| b == b'd'));
        assert!(bufs[1].as_slice().iter().all(|&b| b == b's'));

        // Cancellation under signal fallback uses `aio_cancel` + `EVFILT_USER`.
        for _ in 0..16 {
            let ticket = engine.submit(read_at(file.into(), 17, 0)).expect("submit cancel");
            assert!(on_aio(engine, &ticket));
            let canceling = engine.cancel(ticket);
            let done = only(engine);
            assert_eq!(done.cookie, canceling.cookie());
            assert!(matches!(
                done.outcome,
                TerminalOutcome::Completed(17) | TerminalOutcome::Canceled(_)
            ));
            assert!(engine.reap().is_none(), "one terminal event per accepted operation");
        }

        // SignalWait colliding with the claimed AIO signal is refused with Busy.
        let buf = SignalBuf::new(SignalSet::EMPTY.with(Signal::Io)).expect("SignalBuf");
        let rejected = engine
            .submit(SyscallOp::SignalWait { buf })
            .expect_err("SignalWait on claimed AIO signal must be refused");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);

        // A stray/late signal after reaping causes no spurious event, and
        // subsequent AIO operations still complete normally.
        // SAFETY: `getpid` is always safe to call.
        let pid = unsafe { libc::getpid() };
        // SAFETY: SIGIO is ignored and claimed by SIGNAL_PCB.
        unsafe { libc::kill(pid, libc::SIGIO) };
        let ticket = engine.submit(read_at(file.into(), 6, 0)).expect("read after stray signal");
        assert!(on_aio(engine, &ticket));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(6));
        let Done::Read(buf) = done.done else { panic!("not a read") };
        assert_eq!(buf.as_slice(), b"darwin");

        // Teardown with requests in flight drains cleanly.
        for _ in 0..8 {
            let ticket = engine.submit(read_at(file.into(), 17, 0)).expect("in-flight");
            assert!(on_aio(engine, &ticket));
        }
    })
    .expect("engine with signal fallback");
}
