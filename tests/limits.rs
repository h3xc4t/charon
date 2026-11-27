//! An operation that meets a system limit is refused with nothing
//! changed, on each Linux primary: a `MemMap` fails with
//! `LimitReached` and `NoEffect`, its granules still reserved and
//! mappable once the limit allows; at the limit of descriptors, an
//! operation that needs a duplicate is rejected at `submit`, intact, and
//! an open fails with `NoEffect`, creating no file; a `VmCommit` past
//! the data limit fails with `NoEffect`, the access it gave part of the
//! range taken back; on io_uring, a zero-copy send and pinning a slab
//! at the locked-memory limit fail, sending and pinning nothing; and
//! writes, preallocations, copies and splices past the file-size limit
//! (`RLIMIT_FSIZE`) fail with `LimitReached` and `NoEffect` once
//! `ProcessControlBlock::ignore_file_size_signal` was called; without it,
//! forked children show which of them `SIGXFSZ` ends.
//!
//! The descriptor limit, file-size write limit and failed socket setup cases run on the kqueue
//! and pool-only primaries on Apple and BSD. FreeBSD also pins the opt-in
//! for creating or truncating opens that can change a file at the descriptor limit,
//! and on UFS the opt-in for reservations that can back blocks at the file-size limit.
//!
//! It runs as its own process with no test harness (`harness = false` in
//! `Cargo.toml`): it lowers limits of the whole process, the address
//! space (`RLIMIT_AS`), descriptors (`RLIMIT_NOFILE`), data
//! (`RLIMIT_DATA`), locked memory (`RLIMIT_MEMLOCK`) and the table of
//! mappings, which would fail the harness's other tests running beside
//! it.
#![allow(
    unsafe_code,
    reason = "sets process limits and makes a memfd and mappings through libc, which have no safe wrapper here"
)]
#![cfg_attr(
    any(target_os = "linux", kqueue),
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

extern crate alloc;

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
    #[cfg(kqueue)]
    unix::run_kqueue();
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::excessive_nesting,
    reason = "test arithmetic on page counts and sizes far from overflow; checks run inside the engine's closures"
)]
mod linux {
    use core::num::NonZeroU64;
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd, FromRawFd};

    use super::unix::{
        PCB, descriptors, failed_setups, limited, rights_at_descriptor_limit, set_limit,
    };
    use charon::backend::BackendMask;
    use charon::buf::{Heap, IoBuf, KernelSource};
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{Allocation, Done, FailureEffect, SyscallOp, SyscallOpKind, TerminalOutcome};
    use charon::quirks::Quirks;
    use charon::slab::{GranuleOrder, PageSize, Pinning, Slab, SlabSlice};
    use charon::state::KernelOnly;
    use charon::vm::{Reservation, VmRange, VmSlice};

    const PRIMARIES: [(&str, BackendMask); 3] = [
        ("io_uring", BackendMask::LINUX_IO_URING.union(BackendMask::BLOCKING_POOL)),
        ("epoll", BackendMask::LINUX_EPOLL.union(BackendMask::BLOCKING_POOL)),
        ("pool", BackendMask::BLOCKING_POOL),
    ];

    /// 2 MiB granules, 32 of them: 64 MiB, far more than the slack the
    /// lowered address-space limit leaves.
    const ORDER: u8 = 21;
    const COUNT: u32 = 32;
    const LEN: u64 = 64 << 20;
    /// What the lowered limit leaves above the address space in use, for
    /// what the engine and its threads map while the limit holds.
    const SLACK: u64 = 8 << 20;

    pub(super) fn run() {
        // Needs `fs.file-max` lowered by root and an unprivileged run: the
        // limit does not apply with `CAP_SYS_ADMIN`.
        if std::env::var_os("CHARON_TEST_SYSTEM_FILE_LIMIT").is_some() {
            for (name, backends) in PRIMARIES.into_iter().take(2) {
                super::unix::rights_at_system_file_limit(name, backends, false);
                super::unix::rights_at_system_file_limit(name, backends, true);
            }
            return;
        }
        for (name, backends) in PRIMARIES {
            for transfer in Transfer::ALL {
                let fate = fate_in_child(backends, transfer, false);
                assert_eq!(fate, default_fate(name, transfer), "{name} {transfer:?} by default");
                let fate = fate_in_child(backends, transfer, true);
                let routed = default_fate(name, transfer) != Fate::NotRouted;
                let expected = if routed { Fate::Refused } else { Fate::NotRouted };
                assert_eq!(fate, expected, "{name} {transfer:?} with SIGXFSZ ignored");
            }
            println!(
                "limits: SIGXFSZ at the file-size limit on {name}, with and without the call ... ok"
            );
        }
        assert!(!ignored_after_exec(), "SIGXFSZ at its default before the call");
        PCB.ignore_file_size_signal().expect("ignore SIGXFSZ");
        assert!(ignored_after_exec(), "SIGXFSZ ignored in an exec'd child after the call");
        println!("limits: SIGXFSZ ignored in a program started afterwards ... ok");
        for (name, backends) in PRIMARIES {
            address_space(name, backends);
            println!("limits: map past the address-space limit on {name} ... ok");
            descriptors(name, backends);
            println!("limits: open at the limit of descriptors on {name} ... ok");
            failed_setups(name, backends);
            println!("limits: a failed socket setup closes its socket on {name} ... ok");
            data(name, backends);
            println!("limits: commit past the data limit on {name} ... ok");
            file_size(name, backends);
            println!("limits: writes past the file-size limit on {name} ... ok");
        }
        for (name, backends) in PRIMARIES.into_iter().take(2) {
            rights_at_descriptor_limit(name, backends);
        }
        locked();
        println!(
            "limits: zero-copy send and pinning at the locked-memory limit on io_uring ... ok"
        );
        locked_message();
        map_table();
    }

    /// Q7 lets this kernel map even where it names no mapping; it changes
    /// nothing at this limit, which `mmap` meets before the granules move.
    fn config(backends: BackendMask) -> Config {
        Config::default()
            .with_capacity(4)
            .with_backends(backends)
            .with_quirks(Quirks::MAP_MAY_LOSE_GRANULES)
    }

    fn memfd() -> File {
        memfd_with_len(LEN)
    }

    fn memfd_with_len(len: u64) -> File {
        // SAFETY: a static nul-terminated name; the call takes no memory.
        let fd = unsafe { libc::memfd_create(c"charon-limits".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create");
        // SAFETY: a new descriptor, owned by nothing else.
        let file = unsafe { File::from_raw_fd(fd) };
        if len > 0 {
            file.set_len(len).expect("size");
        }
        file
    }

    /// The documented cost of `ignore_file_size_signal`: a program this
    /// process starts afterwards (`fork`, then `exec`) inherits the
    /// ignored `SIGXFSZ`, shown in its `SigIgn` mask.
    fn ignored_after_exec() -> bool {
        let out =
            std::process::Command::new("cat").arg("/proc/self/status").output().expect("run cat");
        let status = String::from_utf8(out.stdout).expect("utf-8");
        let line = status.lines().find(|line| line.starts_with("SigIgn:")).expect("SigIgn");
        let mask = u64::from_str_radix(line.split_whitespace().nth(1).expect("mask"), 16)
            .expect("hex mask");
        mask & (1_u64 << (libc::SIGXFSZ - 1)) != 0
    }

    /// The transfers that meet the file-size limit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Transfer {
        Write,
        Fallocate,
        CopyFileRange,
        Splice,
    }

    impl Transfer {
        const ALL: [Self; 4] = [Self::Write, Self::Fallocate, Self::CopyFileRange, Self::Splice];
    }

    /// What became of a child that started `transfer` at `RLIMIT_FSIZE`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fate {
        /// It failed with `LimitReached` and `NoEffect`.
        Refused,
        /// `SIGXFSZ` ended the child.
        Killed,
        /// The backend does not take the transfer.
        NotRouted,
        /// Any other end: the raw `waitpid` status.
        Other(i32),
    }

    /// How a child that did not ignore `SIGXFSZ` ends, observed on Linux
    /// 7.3: a transfer the blocking pool or a readiness primary runs
    /// raises the signal, which ends it; io_uring's own `Write`,
    /// `Fallocate` and `Splice` fail with `EFBIG` and no signal ends it.
    /// `CopyFileRange` runs on the pool behind io_uring too.
    fn default_fate(primary: &str, transfer: Transfer) -> Fate {
        match (primary, transfer) {
            ("io_uring", Transfer::Write | Transfer::Fallocate | Transfer::Splice) => Fate::Refused,
            ("epoll" | "pool", Transfer::Splice) => Fate::NotRouted,
            _ => Fate::Killed,
        }
    }

    /// Exit codes of the child in `fate_in_child`.
    const REFUSED: i32 = 0;
    const NOT_ROUTED: i32 = 4;

    /// Starts `transfer` at `RLIMIT_FSIZE` on `backends` in a forked
    /// child, after `PCB.ignore_file_size_signal()` if `ignore`, and
    /// reports how the child ended. Called before this process starts any
    /// thread or ignores `SIGXFSZ` itself, so the child inherits neither.
    fn fate_in_child(backends: BackendMask, transfer: Transfer, ignore: bool) -> Fate {
        // SAFETY: `run` calls this before any engine or thread starts, so
        // the child is a copy of a single-threaded process.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            let code =
                std::panic::catch_unwind(|| at_limit(backends, transfer, ignore)).unwrap_or(3);
            // SAFETY: ends the forked child without running the parent's
            // remaining checks or its exit handlers.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0_i32;
        // SAFETY: `pid` is the child forked above; `status` is writable.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid, "waitpid");
        if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGXFSZ {
            Fate::Killed
        } else if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == REFUSED {
            Fate::Refused
        } else if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == NOT_ROUTED {
            Fate::NotRouted
        } else {
            Fate::Other(status)
        }
    }

    /// The child's half of `fate_in_child`: its exit code.
    fn at_limit(backends: BackendMask, transfer: Transfer, ignore: bool) -> i32 {
        if ignore {
            PCB.ignore_file_size_signal().expect("ignore SIGXFSZ");
        }
        let mut src = memfd_with_len(0);
        src.write_all(b"abcdefgh").expect("seed source");
        let target = memfd_with_len(4);
        let (rx, mut tx) = std::io::pipe().expect("pipe");
        tx.write_all(b"abcd").expect("seed pipe");
        let config = Config::default().with_capacity(4).with_backends(backends);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            if !engine.supports(match transfer {
                Transfer::Write => SyscallOpKind::Write,
                Transfer::Fallocate => SyscallOpKind::Fallocate,
                Transfer::CopyFileRange => SyscallOpKind::CopyFileRange,
                Transfer::Splice => SyscallOpKind::Splice,
            }) {
                return NOT_ROUTED;
            }
            set_limit(libc::RLIMIT_FSIZE, 4);
            let to = target.as_fd().into();
            let op = match transfer {
                Transfer::Write => {
                    let mut buf = IoBuf::new(Heap::new(4));
                    buf.fill_from(b"abcd");
                    SyscallOp::Write { target: to, buf, offset: Some(4) }
                }
                Transfer::Fallocate => SyscallOp::Fallocate {
                    target: to,
                    offset: 4,
                    len: NonZeroU64::new(4).expect("4"),
                    mode: Allocation::Reserve,
                },
                Transfer::CopyFileRange => SyscallOp::CopyFileRange {
                    from: src.as_fd().into(),
                    from_offset: Some(0),
                    to,
                    to_offset: Some(4),
                    len: 4,
                },
                Transfer::Splice => SyscallOp::Splice {
                    from: rx.as_fd().into(),
                    from_offset: None,
                    to,
                    to_offset: Some(4),
                    len: 4,
                },
            };
            let _ticket = engine.submit(op).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            let unchanged = target.metadata().expect("meta").len() == 4;
            drop(tx);
            let mut left = Vec::new();
            (&rx).read_to_end(&mut left).expect("read pipe");
            let kept = left == b"abcd";
            if limited(done.outcome) && unchanged && kept { REFUSED } else { 1 }
        })
        .unwrap_or(2)
    }

    /// At `RLIMIT_FSIZE`, `Fallocate` refuses up front with `LimitReached`
    /// and `NoEffect`; a `Write`, `CopyFileRange` or `Splice` crossing the
    /// limit completes short at the limit, and a transfer starting at or
    /// past it fails with `LimitReached` and `NoEffect` instead of killing
    /// the process.
    fn file_size(name: &str, backends: BackendMask) {
        let mut src = memfd_with_len(0);
        src.write_all(b"abcdefgh").expect("seed source");
        let target = memfd_with_len(0);
        let copy_dst = memfd_with_len(0);
        let splice_dst = memfd_with_len(0);
        let config = Config::default().with_capacity(4).with_backends(backends);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let old = set_limit(libc::RLIMIT_FSIZE, 4);

            let _ticket = engine
                .submit(SyscallOp::Fallocate {
                    target: target.as_fd().into(),
                    offset: 0,
                    len: NonZeroU64::new(8).expect("8"),
                    mode: Allocation::Reserve,
                })
                .expect("submit fallocate");
            let done = engine.wait().expect("wait").expect("in flight");
            assert!(limited(done.outcome), "{name} fallocate: {:?}", done.outcome);
            assert_eq!(target.metadata().expect("meta").len(), 0, "{name} fallocate");

            let buf = super::unix::write_at_limit(engine, &target, name);

            let _ticket = engine
                .submit(SyscallOp::CopyFileRange {
                    from: src.as_fd().into(),
                    from_offset: Some(0),
                    to: copy_dst.as_fd().into(),
                    to_offset: Some(0),
                    len: 8,
                })
                .expect("submit crossing copy");
            let done = engine.wait().expect("wait").expect("in flight");
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} crossing copy");
            assert_eq!(copy_dst.metadata().expect("meta").len(), 4, "{name} crossing copy len");
            let _ticket = engine
                .submit(SyscallOp::CopyFileRange {
                    from: src.as_fd().into(),
                    from_offset: Some(0),
                    to: copy_dst.as_fd().into(),
                    to_offset: Some(4),
                    len: 8,
                })
                .expect("submit limited copy");
            let done = engine.wait().expect("wait").expect("in flight");
            assert!(limited(done.outcome), "{name} copy at limit: {:?}", done.outcome);
            assert_eq!(copy_dst.metadata().expect("meta").len(), 4, "{name} limited copy len");

            if engine.supports(SyscallOpKind::Splice) {
                let (rx, mut tx) = std::io::pipe().expect("pipe");
                tx.write_all(b"abcdefgh").expect("seed pipe");
                let _ticket = engine
                    .submit(SyscallOp::Splice {
                        from: rx.as_fd().into(),
                        from_offset: None,
                        to: splice_dst.as_fd().into(),
                        to_offset: Some(0),
                        len: 8,
                    })
                    .expect("submit crossing splice");
                let done = engine.wait().expect("wait").expect("in flight");
                assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} crossing splice");
                assert_eq!(
                    splice_dst.metadata().expect("meta").len(),
                    4,
                    "{name} crossing splice len"
                );
                let _ticket = engine
                    .submit(SyscallOp::Splice {
                        from: rx.as_fd().into(),
                        from_offset: None,
                        to: splice_dst.as_fd().into(),
                        to_offset: Some(4),
                        len: 4,
                    })
                    .expect("submit limited splice");
                let done = engine.wait().expect("wait").expect("in flight");
                assert!(limited(done.outcome), "{name} splice at limit: {:?}", done.outcome);
                assert_eq!(
                    splice_dst.metadata().expect("meta").len(),
                    4,
                    "{name} limited splice len"
                );
                drop(tx);
                let mut left = Vec::new();
                (&rx).read_to_end(&mut left).expect("read pipe");
                assert_eq!(left, b"efgh", "{name} limited splice took nothing from the pipe");
            }

            set_limit(libc::RLIMIT_FSIZE, old);
            super::unix::write_after_limit(engine, &target, name, buf);
        })
        .expect("engine");
    }

    fn reservation() -> Reservation<KernelOnly> {
        let order = GranuleOrder::new(ORDER).expect("order");
        Reservation::with_access(order, COUNT).expect("reserve")
    }

    fn range<'e, 'r>(
        engine: &mut Engine<'e, VmSlice<'r, KernelOnly>>,
        r: &'r Reservation<KernelOnly>,
    ) -> VmRange<'e> {
        let region = engine.register_reservation(r).expect("register");
        VmRange { region, first: 0, count: COUNT.try_into().expect("count") }
    }

    fn map<'e>(
        engine: &mut Engine<'e, VmSlice<'_, KernelOnly>>,
        file: &File,
        range: VmRange<'e>,
    ) -> TerminalOutcome {
        let op = SyscallOp::MemMap { target: file.as_fd().into(), offset: 0, range, vouch: None };
        let _ticket = engine.submit(op).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        core::assert_matches!(done.done, Done::MemMap, "a map completes as one");
        done.outcome
    }

    fn unmap<'e>(engine: &mut Engine<'e, VmSlice<'_, KernelOnly>>, range: VmRange<'e>) {
        let _ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "unmapped");
    }

    /// Bytes of address space in use: `VmSize` in `/proc/self/status`.
    fn address_space_in_use() -> u64 {
        status("VmSize:")
    }

    /// A field of `/proc/self/status`, in bytes.
    fn status(field: &str) -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let line = status.lines().find(|line| line.starts_with(field)).expect("field");
        let kib: u64 = line.split_whitespace().nth(1).expect("value").parse().expect("number");
        kib * 1024
    }

    /// The access of each mapping in `start..end`, from
    /// `/proc/self/maps`.
    fn accesses(start: usize, end: usize) -> Vec<String> {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("maps");
        maps.lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let (from, to) = fields.next()?.split_once('-')?;
                let from = usize::from_str_radix(from, 16).ok()?;
                let to = usize::from_str_radix(to, 16).ok()?;
                (from < end && start < to).then(|| fields.next().map(str::to_owned)).flatten()
            })
            .collect()
    }

    fn change<'e, 'r>(
        engine: &mut Engine<'e, VmSlice<'r, KernelOnly>>,
        op: SyscallOp<'e, '_, VmSlice<'r, KernelOnly>>,
    ) -> TerminalOutcome {
        let _ticket = engine.submit(op).expect("submit");
        engine.wait().expect("wait").expect("in flight").outcome
    }

    /// A commit past the data limit (`RLIMIT_DATA`), over a range of two
    /// mappings: granule 0, committed, populated and decommitted before,
    /// keeps its own (it holds pages' bookkeeping and its commit charge,
    /// so it no longer merges with the untouched rest). `mprotect` gives
    /// it access, then refuses the rest; the commit takes that access
    /// back and fails with `LimitReached` and `NoEffect`, every mapping
    /// of the range without access. It commits once the limit allows.
    fn data(name: &str, backends: BackendMask) {
        let reservation = reservation();
        Engine::scope(&PCB, &config(backends), |engine| {
            let region = engine.register_reservation(&reservation).expect("register");
            let first = VmRange { region, first: 0, count: 1.try_into().expect("one") };
            let all = VmRange { region, first: 0, count: COUNT.try_into().expect("count") };
            assert_eq!(
                change(engine, SyscallOp::VmCommit { range: first }),
                TerminalOutcome::Completed(0)
            );
            let start = reservation.take(0).expect("committed").as_ptr().addr().get();
            let end = start + usize::try_from(LEN).expect("length");
            assert_eq!(
                change(engine, SyscallOp::VmDecommit { range: first }),
                TerminalOutcome::Completed(0)
            );
            assert!(
                accesses(start, end).len() >= 2,
                "{name}: granule 0 apart: {:?}",
                accesses(start, end)
            );

            set_limit(libc::RLIMIT_DATA, status("VmData:") + SLACK);
            let outcome = change(engine, SyscallOp::VmCommit { range: all });
            set_limit(libc::RLIMIT_DATA, libc::RLIM_INFINITY);
            assert!(limited(outcome), "{name}: {outcome:?}");
            let left = accesses(start, end);
            assert!(left.iter().all(|access| access == "---p"), "{name}: access left: {left:?}");
            assert!(!reservation.is_committed(0), "{name}: the granules are still reserved");

            assert_eq!(
                change(engine, SyscallOp::VmCommit { range: all }),
                TerminalOutcome::Completed(0),
                "{name}"
            );
            assert!(reservation.is_committed(COUNT - 1), "{name}: committed once the limit allows");
        })
        .expect("engine");
    }

    fn set_address_space_limit(limit: libc::rlim_t) {
        set_limit(libc::RLIMIT_AS, limit);
    }

    /// Mapping the file where the kernel chooses needs 64 MiB of address
    /// space the lowered limit does not leave: the map fails before the
    /// granules move, with nothing changed, and maps once it is raised.
    fn address_space(name: &str, backends: BackendMask) {
        let (reservation, file) = (reservation(), memfd());
        Engine::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let range = range(engine, &reservation);
            set_address_space_limit(address_space_in_use() + SLACK);
            let outcome = map(engine, &file, range);
            set_address_space_limit(libc::RLIM_INFINITY);
            assert!(limited(outcome), "{name}: {outcome:?}");
            assert!(!reservation.is_committed(0), "{name}: the granules are still reserved");
            assert_eq!(map(engine, &file, range), TerminalOutcome::Completed(0), "{name}");
            assert!(reservation.is_committed(0), "{name}: mapped once the limit allows");
            unmap(engine, range);
        })
        .expect("engine");
    }

    /// With no memory to lock (`RLIMIT_MEMLOCK` at zero, and no
    /// `CAP_IPC_LOCK`): a zero-copy send fails with `LimitReached` and
    /// `NoEffect`, nothing received, and pinning a slab fails with
    /// `LimitReached`, nothing pinned. Both work once the limit allows.
    /// io_uring only: the other primaries send no zero-copy and pin
    /// nothing.
    fn locked() {
        use std::io::Read;
        let slab =
            Slab::new(GranuleOrder::new(16).expect("order"), 1, PageSize::Base).expect("slab");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sender =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let (mut receiver, _) = listener.accept().expect("accept");
        receiver.set_nonblocking(true).expect("non-blocking");
        let backends = PRIMARIES[0].1;
        let config = Config::default().with_capacity(4).with_backends(backends);
        Engine::<SlabSlice<'_>>::scope(&PCB, &config, |engine| {
            assert_eq!(engine.active_backends(), backends, "io_uring passed its probe");
            let mut buf = IoBuf::new(slab.take().expect("slice"));
            buf.fill_from(&[7; 4096]);
            let old = set_limit(libc::RLIMIT_MEMLOCK, 0);
            let send = |buf| SyscallOp::SendZeroCopy { target: sender.as_fd().into(), buf };
            let _ticket = engine.submit(send(buf)).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            let pinned = engine.register_slab(&slab);
            set_limit(libc::RLIMIT_MEMLOCK, old);

            assert!(limited(done.outcome), "send: {:?}", done.outcome);
            let mut incoming = [0; 8192];
            let nothing = receiver.read(&mut incoming).expect_err("nothing sent");
            assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);
            let error = pinned.expect_err("nothing to pin with");
            assert_eq!(error.kind(), ErrorKind::LimitReached, "{error:?}");

            assert_eq!(engine.register_slab(&slab).expect("pin"), Pinning::Pinned);
            let Done::SendZeroCopy(buf) = done.done else { panic!("the buffer comes back") };
            let mut buf = buf.reset();
            buf.fill_from(&[7; 4096]);
            let _ticket = engine.submit(send(buf)).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            assert_eq!(done.outcome, TerminalOutcome::Completed(4096), "sends once allowed");
        })
        .expect("engine");
    }

    fn locked_message() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("receiver");
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("sender");
        socket.set_nonblocking(true).expect("non-blocking");
        let destination = Some(socket.local_addr().expect("address"));
        let config = Config::default().with_capacity(4).with_backends(PRIMARIES[0].1);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            if !engine.supports(SyscallOpKind::SendMsgZeroCopy) {
                println!("limits: zero-copy message opcode unavailable");
                return;
            }
            let mut buf = IoBuf::new(Heap::new(4096));
            buf.fill_from(&[7; 4096]);
            let old = set_limit(libc::RLIMIT_MEMLOCK, 0);
            let ticket = engine.submit(SyscallOp::SendMsgZeroCopy {
                target: sender.as_fd().into(),
                bufs: [buf].into_iter().collect(),
                destination,
                packet_info: None,
            });
            let result = ticket.map(|_| engine.wait());
            set_limit(libc::RLIMIT_MEMLOCK, old);
            let done = result.expect("submit").expect("wait").expect("in flight");
            // Linux 6.8 can send without charging this operation, while
            // newer kernels can refuse it with ENOMEM.
            let mut incoming = [0; 4096];
            match done.outcome {
                TerminalOutcome::Completed(4096) => {
                    assert_eq!(socket.recv(&mut incoming).expect("datagram"), 4096);
                    assert_eq!(incoming, [7; 4096]);
                }
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::OutOfMemory
                        && error.os_code() == libc::ENOMEM => {}
                outcome @ (TerminalOutcome::Completed(_)
                | TerminalOutcome::Canceled(_)
                | TerminalOutcome::Failed { .. }) => panic!("zero-copy message: {outcome:?}"),
            }
            core::assert_matches!(
                done.done, Done::SendMsgZeroCopy(bufs)
                    if bufs.first().expect("buffer").as_slice() == [7; 4096]
            );
            let nothing = socket.recv(&mut [0]).expect_err("no extra datagram");
            assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);
            println!("limits: zero-copy message at the locked-memory limit on io_uring ... ok");
        })
        .expect("engine");
    }

    /// Fills the table of mappings until the move onto the granules is
    /// refused (`vm.max_map_count`), which leaves them reserved only
    /// where the reservation's mapping is named. Skipped where the
    /// kernel names no mapping, or the limit is out of reach (Fedora sets
    /// 2147483642): reported, not passed.
    fn map_table() {
        const REACHABLE: usize = 1 << 20;
        let max: usize = std::fs::read_to_string("/proc/sys/vm/max_map_count")
            .expect("max_map_count")
            .trim()
            .parse()
            .expect("number");
        let default = Config::default().with_capacity(4).with_backends(PRIMARIES[2].1);
        let names = Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &default, |engine| {
            engine.supports(SyscallOpKind::MemMap)
        })
        .expect("engine");
        if !names || max > REACHABLE {
            println!(
                "limits: map at vm.max_map_count ... skipped (names: {names}, max_map_count: {max})"
            );
            return;
        }
        let (reservation, file) = (reservation(), memfd());
        Engine::scope(&PCB, &default, |engine| {
            let range = range(engine, &reservation);
            let filler = Filler::new(max);
            let mut used = filler.fill_to(max.saturating_sub(16));
            loop {
                let outcome = map(engine, &file, range);
                if limited(outcome) {
                    assert!(!reservation.is_committed(0), "the granules are still reserved");
                    break;
                }
                assert_eq!(outcome, TerminalOutcome::Completed(0), "{outcome:?}");
                unmap(engine, range);
                used = filler.fill_to(used + 1);
                assert!(used < max, "no refusal before the table was full");
            }
            drop(filler);
            assert_eq!(map(engine, &file, range), TerminalOutcome::Completed(0), "maps again");
            unmap(engine, range);
        })
        .expect("engine");
        println!("limits: map at vm.max_map_count ... ok");
    }

    /// Pages whose access alternates, each a mapping of its own.
    struct Filler {
        base: *mut libc::c_void,
        pages: usize,
        /// The next page to take access from: odd, so a page with
        /// access stays between any two without.
        next: core::cell::Cell<usize>,
    }

    impl Filler {
        fn new(pages: usize) -> Self {
            let len = pages * page();
            // SAFETY: a new mapping where the kernel chooses.
            let base = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            assert_ne!(base, libc::MAP_FAILED, "filler");
            Self { base, pages, next: core::cell::Cell::new(1) }
        }

        /// Splits mappings until the process has at least `target` of
        /// them (each page that loses access splits one in three), and
        /// returns how many it has.
        fn fill_to(&self, target: usize) -> usize {
            let splits = target.saturating_sub(count()).div_ceil(2);
            for _ in 0..splits {
                let index = self.next.get();
                if index >= self.pages {
                    break;
                }
                // SAFETY: a page of the filler's own mapping, which
                // nothing refers to.
                let at = unsafe { self.base.cast::<u8>().add(index * page()) };
                // SAFETY: as above.
                if unsafe { libc::mprotect(at.cast(), page(), libc::PROT_NONE) } != 0 {
                    break;
                }
                self.next.set(index + 2);
            }
            count()
        }
    }

    impl Drop for Filler {
        fn drop(&mut self) {
            // SAFETY: the filler's own mapping, which nothing refers to.
            unsafe { libc::munmap(self.base, self.pages * page()) };
        }
    }

    fn page() -> usize {
        // SAFETY: no memory involved.
        usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page")
    }

    /// Mappings of the process: lines of `/proc/self/maps`.
    fn count() -> usize {
        std::fs::read_to_string("/proc/self/maps").expect("maps").lines().count()
    }
}

#[cfg(any(target_os = "linux", kqueue))]
mod unix {
    use alloc::ffi::CString;
    use std::fs::File;
    use std::os::fd::AsFd;

    use charon::backend::BackendMask;
    use charon::buf::{Heap, IoBuf};
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{
        Disposition, Done, FailureEffect, FileAccess, SocketDomain, SocketType, SyscallOp,
        TerminalOutcome,
    };
    use charon::options::SocketSetup;
    use charon::path::KernelPath;
    use charon::process::ProcessControlBlock;
    use charon::state::Completed;

    #[cfg(target_os = "linux")]
    type Resource = libc::__rlimit_resource_t;
    #[cfg(kqueue)]
    type Resource = libc::c_int;
    pub(super) static PCB: ProcessControlBlock = ProcessControlBlock::new();

    #[cfg(kqueue)]
    pub(super) fn run_kqueue() {
        use std::os::unix::process::ExitStatusExt as _;
        let primary = if cfg!(target_vendor = "apple") {
            BackendMask::DARWIN_KQUEUE
        } else {
            BackendMask::BSD_KQUEUE
        };
        let primaries = [
            ("kqueue", primary | BackendMask::BLOCKING_POOL),
            ("pool", BackendMask::BLOCKING_POOL),
        ];
        if let Ok(arg) = std::env::var("CHARON_TEST_FSIZE_PRIMARY") {
            let (name, backends) =
                primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
            file_size(name, backends);
            return;
        }
        #[cfg(target_os = "freebsd")]
        if let Ok(arg) = std::env::var("CHARON_TEST_COPY_PRIMARY") {
            let (name, backends) =
                primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
            copy_at_limit(name, backends);
            return;
        }
        #[cfg(target_os = "freebsd")]
        if let Ok(arg) = std::env::var("CHARON_TEST_RESERVE_PRIMARY") {
            let (name, backends) =
                primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
            reserve_at_limit(name, backends);
            return;
        }
        #[cfg(target_os = "freebsd")]
        let ufs = temp_is_ufs();
        let child = |variable, name| {
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .env(variable, name)
                .status()
                .expect("file-size child")
        };
        for (name, _) in primaries {
            assert_eq!(
                child("CHARON_TEST_FSIZE_PRIMARY", name).signal(),
                Some(libc::SIGXFSZ),
                "{name}: default disposition"
            );
            #[cfg(target_os = "freebsd")]
            assert_eq!(
                child("CHARON_TEST_COPY_PRIMARY", name).signal(),
                Some(libc::SIGXFSZ),
                "{name}: file-range copy with default disposition"
            );
            #[cfg(target_os = "freebsd")]
            if ufs {
                assert_eq!(
                    child("CHARON_TEST_RESERVE_PRIMARY", name).signal(),
                    Some(libc::SIGXFSZ),
                    "{name}: opted-in reservation with default signal disposition"
                );
            }
        }
        #[cfg(target_os = "freebsd")]
        rights_at_descriptor_limit("kqueue", primaries[0].1);
        PCB.ignore_file_size_signal().expect("ignore SIGXFSZ");
        for (name, backends) in primaries {
            assert!(
                child("CHARON_TEST_FSIZE_PRIMARY", name).success(),
                "{name}: inherited ignored disposition"
            );
            #[cfg(target_os = "freebsd")]
            assert!(
                child("CHARON_TEST_COPY_PRIMARY", name).success(),
                "{name}: file-range copy with inherited ignored disposition"
            );
            #[cfg(target_os = "freebsd")]
            if ufs {
                assert!(
                    child("CHARON_TEST_RESERVE_PRIMARY", name).success(),
                    "{name}: opted-in reservation with inherited ignored disposition"
                );
            }
            println!(
                "limits: writes at the file-size limit with both signal dispositions on {name} ... ok"
            );
            descriptors(name, backends);
            failed_setups(name, backends);
            println!("limits: descriptor exhaustion and socket setup cleanup on {name} ... ok");
        }
    }

    #[cfg(kqueue)]
    fn file_size(name: &str, backends: BackendMask) {
        let path = std::env::temp_dir().join(format!("charon-fsize-{}", std::process::id()));
        let target = File::create_new(&path).expect("scratch file");
        std::fs::remove_file(&path).expect("unlink scratch file");
        Engine::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let old = set_limit(libc::RLIMIT_FSIZE, 4);
            let buf = write_at_limit(engine, &target, name);
            set_limit(libc::RLIMIT_FSIZE, old);
            write_after_limit(engine, &target, name, buf);
        })
        .expect("engine");
    }

    /// A file-range copy crossing `RLIMIT_FSIZE` completes short at the
    /// limit; one starting at the limit fails with `LimitReached` and
    /// `NoEffect`. With `SIGXFSZ` at its default, the crossing copy ends
    /// the process, as a write does.
    #[cfg(target_os = "freebsd")]
    fn copy_at_limit(name: &str, backends: BackendMask) {
        use std::io::Write as _;
        let scratch = |tag: &str| {
            let path = std::env::temp_dir().join(format!("charon-{tag}-{}", std::process::id()));
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("scratch file");
            std::fs::remove_file(&path).expect("unlink scratch file");
            file
        };
        let (mut source, target) = (scratch("copy-from"), scratch("copy-to"));
        source.write_all(b"abcdefgh").expect("seed source");
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let copy = |to_offset| SyscallOp::CopyFileRange {
                from: source.as_fd().into(),
                from_offset: Some(0),
                to: target.as_fd().into(),
                to_offset: Some(to_offset),
                len: 8,
            };
            let old = set_limit(libc::RLIMIT_FSIZE, 4);
            let _ticket = engine.submit(copy(0)).expect("submit crossing copy");
            let crossing = engine.wait().expect("wait").expect("in flight").outcome;
            let _ticket = engine.submit(copy(4)).expect("submit copy at the limit");
            let at_limit = engine.wait().expect("wait").expect("in flight").outcome;
            set_limit(libc::RLIMIT_FSIZE, old);
            // UFS copies up to the limit; ZFS refuses the whole crossing copy.
            let expected_len = if temp_is_ufs() {
                assert_eq!(crossing, TerminalOutcome::Completed(4), "{name} crossing copy");
                4
            } else {
                assert!(limited(crossing), "{name} crossing copy: {crossing:?}");
                0
            };
            assert!(limited(at_limit), "{name} copy at limit: {at_limit:?}");
            assert_eq!(
                target.metadata().expect("meta").len(),
                expected_len,
                "{name} copied length"
            );
        })
        .expect("engine");
    }

    #[cfg(target_os = "freebsd")]
    fn temp_is_ufs() -> bool {
        let dir = File::open(std::env::temp_dir()).expect("temp directory");
        let fs = rustix::fs::fstatfs(&dir).expect("temp filesystem");
        fs.f_fstypename.map(core::ffi::c_char::to_ne_bytes).as_flattened().starts_with(b"ufs\0")
    }

    #[cfg(target_os = "freebsd")]
    fn reserve_at_limit(name: &str, backends: BackendMask) {
        use charon::op::Allocation;
        use charon::quirks::Quirks;
        use core::num::NonZeroU64;
        use std::os::unix::fs::MetadataExt as _;

        const LIMIT: u64 = 256 * 1024;
        const RANGE: u64 = 2 * LIMIT;
        const SPARSE_SIZE: u64 = 2 * RANGE;
        let path = std::env::temp_dir().join(format!("charon-reserve-{}", std::process::id()));
        let target = File::create_new(&path).expect("scratch file");
        std::fs::remove_file(&path).expect("unlink scratch file");
        let cfg = config(backends).with_quirks(Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let mut reserve = || {
                let _ticket = engine
                    .submit(SyscallOp::Fallocate {
                        target: target.as_fd().into(),
                        offset: 0,
                        len: NonZeroU64::new(RANGE).expect("nonempty"),
                        mode: Allocation::Reserve,
                    })
                    .expect("submit reserve");
                let done = engine.wait().expect("wait").expect("in flight");
                core::assert_matches!(done.done, Done::Fallocate);
                core::assert_matches!(
                    done.outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                        if error.kind() == ErrorKind::LimitReached
                            && error.os_code() == libc::EFBIG
                );
            };

            target.set_len(SPARSE_SIZE).expect("sparse file");
            let before = target.metadata().expect("sparse metadata");
            let old =
                set_limit(libc::RLIMIT_FSIZE, libc::rlim_t::try_from(LIMIT).expect("limit fits"));
            reserve();
            let after = target.metadata().expect("partly allocated metadata");
            assert_eq!(after.len(), SPARSE_SIZE);
            assert!(after.blocks() > before.blocks(), "{name}: blocks allocated before EFBIG");

            target.set_len(0).expect("empty file");
            let before = target.metadata().expect("empty metadata");
            reserve();
            let after = target.metadata().expect("refused growth metadata");
            assert_eq!(after.len(), 0);
            assert_eq!(after.blocks(), before.blocks());
            set_limit(libc::RLIMIT_FSIZE, old);
            println!("limits: FreeBSD reservation effects at the file-size limit on {name} ... ok");
        })
        .expect("engine");
    }

    fn config(backends: BackendMask) -> Config {
        Config::default().with_capacity(4).with_backends(backends)
    }
    pub(super) fn write_at_limit(
        engine: &mut Engine<'_, Heap>,
        target: &File,
        name: &str,
    ) -> IoBuf<Heap, Completed> {
        let mut buf = IoBuf::new(Heap::new(8));
        buf.fill_from(b"abcdefgh");
        let _ticket = engine
            .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(0) })
            .expect("submit crossing write");
        let done = engine.wait().expect("wait").expect("in flight");
        let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
        let buf = if cfg!(target_os = "freebsd") && limited(done.outcome) {
            // FreeBSD ZFS may refuse the entire write that crosses the limit.
            assert_eq!(target.metadata().expect("meta").len(), 0, "{name} crossing write len");
            let mut buf = buf.reset();
            buf.fill_from(b"abcd");
            let _ticket = engine
                .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(0) })
                .expect("submit write up to the limit");
            let done = engine.wait().expect("wait").expect("in flight");
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} exact-limit write");
            let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
            buf
        } else {
            assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} crossing write");
            buf
        };
        assert_eq!(target.metadata().expect("meta").len(), 4, "{name} reached the limit");
        let mut buf = buf.reset();
        buf.fill_from(b"abcdefgh");
        let _ticket = engine
            .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(4) })
            .expect("submit limited write");
        let done = engine.wait().expect("wait").expect("in flight");
        assert!(limited(done.outcome), "{name} write at limit: {:?}", done.outcome);
        assert_eq!(target.metadata().expect("meta").len(), 4, "{name} limited write len");
        let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
        buf
    }

    pub(super) fn write_after_limit(
        engine: &mut Engine<'_, Heap>,
        target: &File,
        name: &str,
        buf: IoBuf<Heap, Completed>,
    ) {
        let mut buf = buf.reset();
        buf.fill_from(b"abcdefgh");
        let _ticket = engine
            .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(4) })
            .expect("submit raised write");
        let done = engine.wait().expect("wait").expect("in flight");
        assert_eq!(done.outcome, TerminalOutcome::Completed(8), "{name} write once allowed");
        assert_eq!(target.metadata().expect("meta").len(), 12, "{name} final size");
    }

    pub(super) fn limited(outcome: TerminalOutcome) -> bool {
        matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::LimitReached
        )
    }

    /// Sets the soft `resource` limit to `limit`, returning the old one.
    pub(super) fn set_limit(resource: Resource, limit: libc::rlim_t) -> libc::rlim_t {
        let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `old` is a valid out-structure for the call.
        assert_eq!(unsafe { libc::getrlimit(resource, &raw mut old) }, 0);
        let new = libc::rlimit { rlim_cur: limit, rlim_max: old.rlim_max };
        // SAFETY: `new` is a valid structure for the call.
        assert_eq!(unsafe { libc::setrlimit(resource, &raw const new) }, 0, "setrlimit");
        old.rlim_cur
    }

    /// The number the next descriptor would get.
    fn lowest_free_descriptor() -> libc::rlim_t {
        // SAFETY: duplicates standard input, closed below.
        let fd = unsafe { libc::dup(0) };
        assert!(fd > 3, "descriptors 0 to 3 in use");
        // SAFETY: the duplicate just made, owned by nothing else.
        unsafe { libc::close(fd) };
        libc::rlim_t::from(u32::try_from(fd).expect("non-negative"))
    }

    /// Two pending rights and one free descriptor exercise receive cleanup
    /// without changing the hard limit or unrelated processes.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub(super) fn rights_at_descriptor_limit(name: &str, backends: BackendMask) {
        use charon::net::{HandleBuf, HandleReceipt};
        use core::time::Duration;
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
        use std::io::{IoSlice, Read as _};
        use std::os::unix::net::{UnixDatagram, UnixStream};

        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
            let receiver = engine.register(receiver).expect("register receiver").id();
            let (exported, mut witness) = UnixStream::pair().expect("witness socket");
            let rights = [exported.as_fd(); 2];
            let mut control = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
            let mut control = SendAncillaryBuffer::new(&mut control);
            assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
            assert_eq!(
                rustix::net::sendmsg(
                    &sender,
                    &[IoSlice::new(b"r")],
                    &mut control,
                    SendFlags::DONTWAIT
                )
                .expect("queue two rights"),
                1
            );
            drop(exported);
            let packet = engine
                .queue(SyscallOp::RecvHandles { target: receiver.into(), buf: HandleBuf::new() })
                .expect("arm the receive before lowering the limit");

            let spare = lowest_free_descriptor().checked_add(1).expect("one reserved entry");
            let old = set_limit(libc::RLIMIT_NOFILE, spare);
            let completion = engine.wait();
            set_limit(libc::RLIMIT_NOFILE, old);
            let completion = completion.expect("wait").expect("terminal receive");
            assert_eq!(completion.cookie, packet.cookie());
            let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
            let receipt = buf.take();
            #[cfg(target_os = "linux")]
            {
                assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
                core::assert_matches!(receipt, Some(HandleReceipt::Truncated { marker: Some(b'r') }));
            }
            #[cfg(target_os = "freebsd")]
            {
                core::assert_matches!(
                    completion.outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                        if error.kind() == ErrorKind::LimitReached && error.os_code() == libc::EMFILE
                );
                assert!(receipt.is_none());
            }
            // FreeBSD can defer closing the kernel's queued references.
            witness.set_read_timeout(Some(Duration::from_secs(2))).expect("witness deadline");
            let mut byte = [0_u8];
            assert_eq!(witness.read(&mut byte).expect("all transferred copies closed"), 0);

            assert_eq!(sender.send(b"n").expect("queue next marker"), 1);
            let _ticket = engine
                .submit(SyscallOp::RecvHandles { target: receiver.into(), buf })
                .expect("receive after restoring the limit");
            let completion = engine.wait().expect("wait").expect("second receive");
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
            core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b'n', handles })
                if handles.is_empty());
        })
        .expect("engine");
        println!("limits: rights at the descriptor limit on {name} ... ok");
    }

    /// With the system's file table full (`ENFILE`) and descriptor numbers
    /// to spare, ordinary rights reuse the open files. With
    /// `SO_PASSPIDFD`, the additional process descriptor needs a new file
    /// and failure truncates the whole receipt. Both paths recover.
    #[cfg(target_os = "linux")]
    pub(super) fn rights_at_system_file_limit(name: &str, backends: BackendMask, pass_pidfd: bool) {
        use charon::net::{HandleBuf, HandleReceipt};
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
        use std::io::IoSlice;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::net::UnixDatagram;

        fn queue_two(sender: &UnixDatagram) {
            let (first, second) = UnixDatagram::pair().expect("passed sockets");
            let rights = [first.as_fd(), second.as_fd()];
            let mut control = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
            let mut control = SendAncillaryBuffer::new(&mut control);
            assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
            let sent = rustix::net::sendmsg(
                sender,
                &[IoSlice::new(b"s")],
                &mut control,
                SendFlags::DONTWAIT,
            );
            assert_eq!(sent.expect("queue two rights"), 1);
        }

        let descriptor_count =
            || std::fs::read_dir("/proc/self/fd").expect("descriptor list").count();
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
            if pass_pidfd {
                let enabled = 1_i32;
                // SAFETY: receiver and the option value stay live for the call.
                let result = unsafe {
                    libc::setsockopt(
                        receiver.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PASSPIDFD,
                        (&raw const enabled).cast(),
                        u32::try_from(size_of::<i32>()).expect("socket option size"),
                    )
                };
                if result != 0
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOPROTOOPT)
                {
                    println!("limits: SO_PASSPIDFD is unavailable on {name}");
                    return;
                }
                assert_eq!(result, 0, "enable SO_PASSPIDFD");
            }
            let receiver = engine.register(receiver).expect("register receiver").id();
            let before = descriptor_count();
            queue_two(&sender);
            let packet = engine
                .queue(SyscallOp::RecvHandles { target: receiver.into(), buf: HandleBuf::new() })
                .expect("arm the receive before filling the file table");

            let mut filler = Vec::new();
            let error = loop {
                match File::open("/dev/null") {
                    Ok(file) => filler.push(file),
                    Err(error) => break error,
                }
            };
            assert_eq!(
                error.raw_os_error(),
                Some(libc::ENFILE),
                "file table full, not RLIMIT_NOFILE"
            );
            let completion = engine.wait();
            drop(filler);
            let completion = completion.expect("wait").expect("terminal receive");
            assert_eq!(completion.cookie, packet.cookie());
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
            if pass_pidfd {
                core::assert_matches!(buf.take(), Some(HandleReceipt::Truncated { marker: Some(b's') }));
            } else {
                core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b's', handles })
                    if handles.len() == 2);
            }
            assert_eq!(descriptor_count(), before, "descriptor count after the file limit");

            queue_two(&sender);
            let packet = engine.submit(SyscallOp::RecvHandles { target: receiver.into(), buf })
                .expect("receive once the file table has room");
            let completion = engine.wait().expect("wait").expect("terminal receive");
            assert_eq!(completion.cookie, packet.cookie());
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
            core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b's', handles })
                if handles.len() == 2);
            assert_eq!(descriptor_count(), before, "descriptor count after recovery");
        })
        .expect("engine");
        println!(
            "limits: rights at the system file limit on {name} (SO_PASSPIDFD={pass_pidfd}) ... ok"
        );
    }

    fn path(text: &str) -> KernelPath {
        KernelPath::from(CString::new(text).expect("no nul"))
    }

    /// With no descriptor to spare (`RLIMIT_NOFILE` at the lowest free
    /// number, above 3, where `std`'s duplicates start: at or below it
    /// `fcntl(F_DUPFD)` fails with `EINVAL` instead): an open
    /// relative to a directory needs the directory duplicated at `submit`
    /// on every primary (io_uring holds it for the entry, the pool for
    /// the job), so it comes back rejected, intact; an open by absolute
    /// path reaches the kernel. FreeBSD creates the file before failing,
    /// which requires the opt-in. The other kernels refuse first.
    /// Both work once the limit allows.
    pub(super) fn descriptors(name: &str, backends: BackendMask) {
        fn create<'e>(absolute: &str) -> SyscallOp<'e, 'static, Heap> {
            SyscallOp::OpenAt {
                dir: None,
                path: path(absolute),
                access: FileAccess::Write,
                disposition: Disposition::CreateNew,
                setup: charon::options::OpenSetup::cached(),
            }
        }
        let dir = std::env::temp_dir().join(format!("charon-limits-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let held = File::open(&dir).expect("open directory");
        let absolute = dir.join("styx");
        let absolute = absolute.to_str().expect("UTF-8 temporary directory");
        let mut cfg = config(backends);
        if cfg!(target_os = "freebsd") {
            Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                let rejected =
                    engine.submit(create(absolute)).expect_err("creating open needs opt-in");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported, "{name}");
                core::assert_matches!(rejected.op, SyscallOp::OpenAt { path: back, .. }
                    if back.as_c_str().to_bytes() == absolute.as_bytes(), "{name}");
                assert_eq!(engine.in_flight(), 0, "{name}");
            })
            .expect("engine");
            assert!(!std::fs::exists(absolute).expect("look"), "{name}: no creation on rejection");
            cfg = cfg.with_quirks(charon::quirks::Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT);
        }
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
            let old = set_limit(libc::RLIMIT_NOFILE, lowest_free_descriptor());
            let relative = |dir| SyscallOp::OpenAt {
                dir: Some(dir),
                path: path("acheron"),
                access: FileAccess::Write,
                disposition: Disposition::CreateNew,
                setup: charon::options::OpenSetup::cached(),
            };
            let rejected = engine.submit(relative(held.as_fd().into()));
            let _ticket = engine.submit(create(absolute)).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            set_limit(libc::RLIMIT_NOFILE, old);

            let rejected = rejected.expect_err("{name}: no duplicate to take");
            assert_eq!(rejected.error.kind(), ErrorKind::LimitReached, "{name}");
            let SyscallOp::OpenAt { path: back, .. } = rejected.op else {
                panic!("{name}: changed")
            };
            assert_eq!(back.as_c_str(), c"acheron", "{name}");
            assert_eq!(engine.in_flight(), 0, "{name}");
            core::assert_matches!(done.done, Done::OpenAt { file: None, .. }, "{name}");
            let created = std::fs::exists(absolute).expect("look");
            if cfg!(target_os = "freebsd") {
                core::assert_matches!(done.outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::LimitReached, "{name}");
                assert!(created, "{name}: created before EMFILE");
            } else {
                assert!(limited(done.outcome), "{name}: {:?}", done.outcome);
                assert!(!created, "{name}: not created");
            }

            let _ticket = engine.submit(relative(held.as_fd().into())).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{name}: opens once allowed");
        })
        .expect("engine");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// With one descriptor to spare, a setup the socket refuses is
    /// rejected again and again: each rejection closed the socket it made,
    /// or the next would find no descriptor and complete as a failure.
    /// The spare is still there afterwards for a socket without a setup.
    pub(super) fn failed_setups(name: &str, backends: BackendMask) {
        fn socket<'e, 'f>(setup: Option<&'f SocketSetup<'f>>) -> SyscallOp<'e, 'f, Heap> {
            SyscallOp::Socket { domain: SocketDomain::Ipv4, kind: SocketType::Stream, setup }
        }
        let mut refused = SocketSetup::new();
        // An IPv6 option on an IPv4 socket.
        refused.common.ipv6_v6only = Some(true);
        // Keeps the lowest free number above 3 (`lowest_free_descriptor`).
        let _held = File::open("/dev/null").expect("descriptor");
        let inline = config(backends.union(BackendMask::INLINE));
        Engine::<Heap>::scope(&PCB, &inline, |engine| {
            let old = set_limit(
                libc::RLIMIT_NOFILE,
                lowest_free_descriptor().checked_add(1).expect("one spare"),
            );
            let rejections: Vec<_> = (0..4)
                .map(|_| {
                    engine.submit(socket(Some(&refused))).map(drop).map_err(|r| r.error.kind())
                })
                .collect();
            let spare = engine.submit(socket(None)).map(drop);
            let done = spare.is_ok().then(|| engine.wait().expect("wait").expect("in flight"));
            set_limit(libc::RLIMIT_NOFILE, old);

            for rejection in rejections {
                let kind = rejection.expect_err(name);
                core::assert_matches!(
                    kind,
                    ErrorKind::Unsupported | ErrorKind::InvalidInput,
                    "{name}: {kind:?}"
                );
            }
            let done = done.expect("the spare descriptor is free");
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{name}");
            core::assert_matches!(done.done, Done::Socket(Some(_)), "{name}");
        })
        .expect("engine");
    }
}
