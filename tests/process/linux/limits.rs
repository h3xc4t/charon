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
    println!("limits: zero-copy send and pinning at the locked-memory limit on io_uring ... ok");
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
    let out = std::process::Command::new("cat").arg("/proc/self/status").output().expect("run cat");
    let status = String::from_utf8(out.stdout).expect("utf-8");
    let line = status.lines().find(|line| line.starts_with("SigIgn:")).expect("SigIgn");
    let mask =
        u64::from_str_radix(line.split_whitespace().nth(1).expect("mask"), 16).expect("hex mask");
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
        let code = std::panic::catch_unwind(|| at_limit(backends, transfer, ignore)).unwrap_or(3);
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

/// Only io_uring splices into a file by default: epoll takes pipes and
/// sockets.
fn splices_files(backends: BackendMask) -> bool {
    backends.contains(BackendMask::LINUX_IO_URING)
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
        }) || (transfer == Transfer::Splice && !splices_files(backends))
        {
            return NOT_ROUTED;
        }
        set_limit(libc::RLIMIT_FSIZE, 4);
        let to = target.as_fd().into();
        let op = match transfer {
            Transfer::Write => {
                let mut buf = IoBuf::try_heap(4).expect("heap");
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

        if splices_files(backends) {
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
            assert_eq!(splice_dst.metadata().expect("meta").len(), 4, "{name} crossing splice len");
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
            assert_eq!(splice_dst.metadata().expect("meta").len(), 4, "{name} limited splice len");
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
    let slab = Slab::new(GranuleOrder::new(16).expect("order"), 1, PageSize::Base).expect("slab");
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
        let mut buf = IoBuf::try_heap(4096).expect("heap");
        buf.fill_from(&[7; 4096]);
        let old = set_limit(libc::RLIMIT_MEMLOCK, 0);
        let ticket = engine.submit(SyscallOp::SendMsgZeroCopy {
            target: sender.as_fd().into(),
            bufs: charon::buf::IoBufs::from(buf),
            destination,
            packet_info: None,
            segmentation: charon::net::SendSegmentation::Socket,
            transmit_time: None,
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
                if error.kind() == ErrorKind::OutOfMemory && error.os_code() == libc::ENOMEM => {}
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
