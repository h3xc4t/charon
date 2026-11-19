//! An operation that meets a system limit is refused with nothing
//! changed (decision 37), on each Linux primary: a `MemMap` fails with
//! `LimitReached` and `NoEffect`, its granules still reserved and
//! mappable once the limit allows; at the limit of descriptors, an
//! operation that needs a duplicate is rejected at `submit`, intact, and
//! an open fails with `NoEffect`, creating no file; a `VmCommit` past
//! the data limit fails with `NoEffect`, the access it gave part of the
//! range taken back; on io_uring, a zero-copy send and pinning a slab
//! at the locked-memory limit fail, sending and pinning nothing.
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
    target_os = "linux",
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

extern crate alloc;

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::excessive_nesting,
    reason = "test arithmetic on page counts and sizes far from overflow; checks run inside the engine's closures"
)]
mod linux {
    use alloc::ffi::CString;
    use std::fs::File;
    use std::os::fd::{AsFd, FromRawFd};

    use charon::backend::BackendMask;
    use charon::buf::IoBuf;
    use charon::buf::KernelSource;
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{
        Disposition, Done, FailureEffect, FileAccess, SyscallOp, SyscallOpKind, TerminalOutcome,
    };
    use charon::path::KernelPath;
    use charon::process::ProcessControlBlock;
    use charon::quirks::Quirks;
    use charon::slab::{GranuleOrder, PageSize, Pinning, Slab, SlabSlice};
    use charon::state::KernelOnly;
    use charon::vm::{Reservation, VmRange, VmSlice};

    static PCB: ProcessControlBlock = ProcessControlBlock::new();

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
        for (name, backends) in PRIMARIES {
            address_space(name, backends);
            println!("limits: map past the address-space limit on {name} ... ok");
            descriptors(name, backends);
            println!("limits: open at the limit of descriptors on {name} ... ok");
            data(name, backends);
            println!("limits: commit past the data limit on {name} ... ok");
        }
        locked();
        println!(
            "limits: zero-copy send and pinning at the locked-memory limit on io_uring ... ok"
        );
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
        // SAFETY: a static nul-terminated name; the call takes no memory.
        let fd = unsafe { libc::memfd_create(c"charon-limits".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create");
        // SAFETY: a new descriptor, owned by nothing else.
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(LEN).expect("size");
        file
    }

    fn reservation() -> Reservation<KernelOnly> {
        let order = GranuleOrder::new(ORDER).expect("order");
        Reservation::with_access(order, COUNT).expect("reserve")
    }

    fn range<'r>(
        engine: &mut Engine<'_, VmSlice<'r, KernelOnly>>,
        r: &'r Reservation<KernelOnly>,
    ) -> VmRange {
        let region = engine.register_reservation(r).expect("register");
        VmRange { region, first: 0, count: COUNT.try_into().expect("count") }
    }

    fn map(
        engine: &mut Engine<'_, VmSlice<'_, KernelOnly>>,
        file: &File,
        range: VmRange,
    ) -> TerminalOutcome {
        let op = SyscallOp::MemMap { target: file.as_fd().into(), offset: 0, range, vouch: None };
        let _ticket = engine.submit(op).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        assert!(matches!(done.done, Done::MemMap(back) if back == range), "the range comes back");
        done.outcome
    }

    fn unmap(engine: &mut Engine<'_, VmSlice<'_, KernelOnly>>, range: VmRange) {
        let _ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "unmapped");
    }

    fn limited(outcome: TerminalOutcome) -> bool {
        matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::LimitReached
        )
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

    fn change<'r>(
        engine: &mut Engine<'_, VmSlice<'r, KernelOnly>>,
        op: SyscallOp<'_, VmSlice<'r, KernelOnly>>,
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

    /// Sets the soft `resource` limit to `limit`, returning the old one.
    fn set_limit(resource: libc::__rlimit_resource_t, limit: libc::rlim_t) -> libc::rlim_t {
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
        fd.try_into().expect("non-negative")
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
    /// path reaches the kernel, which refuses before it creates the file.
    /// Both work once the limit allows.
    fn descriptors(name: &str, backends: BackendMask) {
        let dir = std::env::temp_dir().join(format!("charon-limits-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let held = File::open(&dir).expect("open directory");
        let absolute = dir.join("styx");
        let absolute = absolute.to_str().expect("UTF-8 temporary directory");
        let relative = |dir| SyscallOp::OpenAt {
            dir: Some(dir),
            path: path("acheron"),
            access: FileAccess::Write,
            disposition: Disposition::CreateNew,
        };
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &config(backends), |engine| {
            let old = set_limit(libc::RLIMIT_NOFILE, lowest_free_descriptor());
            let rejected = engine.submit(relative(held.as_fd().into()));
            let open = SyscallOp::OpenAt {
                dir: None,
                path: path(absolute),
                access: FileAccess::Write,
                disposition: Disposition::CreateNew,
            };
            let _ticket = engine.submit(open).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            set_limit(libc::RLIMIT_NOFILE, old);

            let rejected = rejected.expect_err("{name}: no duplicate to take");
            assert_eq!(rejected.error.kind(), ErrorKind::LimitReached, "{name}");
            let SyscallOp::OpenAt { path: back, .. } = rejected.op else {
                panic!("{name}: changed")
            };
            assert_eq!(back.as_c_str(), c"acheron", "{name}");
            assert_eq!(engine.in_flight(), 0, "{name}");
            assert!(limited(done.outcome), "{name}: {:?}", done.outcome);
            assert!(matches!(done.done, Done::OpenAt { file: None, .. }), "{name}");
            assert!(!std::fs::exists(dir.join("styx")).expect("look"), "{name}: not created");

            let _ticket = engine.submit(relative(held.as_fd().into())).expect("submit");
            let done = engine.wait().expect("wait").expect("in flight");
            assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{name}: opens once allowed");
        })
        .expect("engine");
        std::fs::remove_dir_all(&dir).expect("clean up");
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
