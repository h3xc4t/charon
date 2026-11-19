//! A `MemMap` refused at a system limit fails with `LimitReached` and
//! `NoEffect`, its granules still reserved and mappable once the limit
//! allows (decision 37), on each Linux primary.
//!
//! It runs as its own process with no test harness (`harness = false` in
//! `Cargo.toml`): it lowers limits of the whole process, the address
//! space (`RLIMIT_AS`) and the table of mappings, which would fail the
//! harness's other tests running beside it.
#![allow(
    unsafe_code,
    reason = "sets process limits and makes a memfd and mappings through libc, which have no safe wrapper here"
)]
#![cfg_attr(
    target_os = "linux",
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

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
    use std::fs::File;
    use std::os::fd::{AsFd, FromRawFd};

    use charon::backend::BackendMask;
    use charon::engine::{Config, Engine};
    use charon::error::ErrorKind;
    use charon::op::{Done, FailureEffect, SyscallOp, SyscallOpKind, TerminalOutcome};
    use charon::process::ProcessControlBlock;
    use charon::quirks::Quirks;
    use charon::slab::GranuleOrder;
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
        }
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
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let line = status.lines().find(|line| line.starts_with("VmSize:")).expect("VmSize");
        let kib: u64 = line.split_whitespace().nth(1).expect("value").parse().expect("number");
        kib * 1024
    }

    fn set_address_space_limit(limit: libc::rlim_t) {
        let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `old` is a valid out-structure for the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &raw mut old) }, 0);
        let new = libc::rlimit { rlim_cur: limit, rlim_max: old.rlim_max };
        // SAFETY: `new` is a valid structure for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const new) }, 0, "setrlimit");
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
