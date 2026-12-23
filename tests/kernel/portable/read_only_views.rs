//! Files mapped read-only into kernel-only reservations, and lent to devices.

use core::num::NonZeroU32;
use std::io::{Read as _, Seek as _, Write as _};
#[cfg(unix)]
use std::os::fd::AsFd as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;

use super::*;
use crate::op::Advice;
use crate::slab::GranuleOrder;
use crate::state::KernelOnly;
use crate::vm::{Reservation, VmRange, VmSlice};

const GRANULE: usize = 1 << 16;
type View<'r> = VmSlice<'r, KernelOnly>;

/// The descriptor of `file`, as an operation's target.
macro_rules! target {
    ($file:expr) => {
        core::cfg_select! { unix => { $file.as_fd() } _ => { $file.as_handle() } }.into()
    };
}

const fn granules(count: u32) -> NonZeroU32 {
    NonZeroU32::new(count).expect("count")
}

const fn order() -> GranuleOrder {
    GranuleOrder::new(16).expect("order")
}

/// The word that starts each granule of [`Files::source`].
const WORDS: [&[u8; 4]; 2] = [b"grn0", b"grn1"];

/// Two granules of data opened for reading only, and an empty file to write.
struct Files {
    source: std::fs::File,
    sink: std::fs::File,
    paths: [std::path::PathBuf; 2],
}

impl Files {
    fn new(name: &str) -> Self {
        let path = |part: &str| {
            std::env::temp_dir().join(format!("charon-{name}-{part}-{}", std::process::id()))
        };
        let paths = [path("source"), path("sink")];
        let rest = vec![0; GRANULE - 4];
        let bytes = [WORDS[0].as_slice(), &rest, WORDS[1], &rest].concat();
        std::fs::write(&paths[0], bytes).expect("source");
        let sink = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&paths[1])
            .expect("sink");
        Self { source: std::fs::File::open(&paths[0]).expect("read-only"), sink, paths }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for path in &self.paths {
            std::fs::remove_file(path).ok();
        }
    }
}

/// Maps `source` into both granules of `reservation`, then runs `test` with
/// the engine and their range.
fn with_view<'r>(
    backends: BackendMask,
    reservation: &'r Reservation<KernelOnly>,
    source: &std::fs::File,
    test: impl for<'e> FnOnce(&mut Engine<'e, View<'r>>, VmRange<'e>),
) {
    let config = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
    Engine::<View<'_>>::scope(&PCB, &config, |engine| {
        let region = engine.register_reservation(reservation).expect("register");
        let range = VmRange { region, first: 0, count: granules(2) };
        let map = SyscallOp::MemMap { target: target!(source), offset: 0, range, vouch: None };
        let _ticket = engine.submit(map).expect("map");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        test(engine, range);
    })
    .expect("engine");
}

fn unmap<'e>(engine: &mut Engine<'e, View<'_>>, range: VmRange<'e>) {
    let _ticket = engine.submit(SyscallOp::MemUnmap { range }).expect("unmap");
    assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
}

#[test]
fn a_file_opened_for_reading_maps_read_only() {
    for backends in ALL {
        let mut files = Files::new("read-only-view");
        let reservation = Reservation::with_read_only_files(order(), 2).expect("reserve");
        with_view(backends, &reservation, &files.source, |engine, range| {
            for index in 0..2 {
                let mut buf = IoBuf::new(reservation.take(index).expect("mapped"));
                buf.set_len(4);
                let sink = target!(files.sink);
                let write =
                    SyscallOp::Write { target: sink, buf, offset: Some(4 * u64::from(index)) };
                let _ticket = engine.submit(write).expect("write out of the view");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
            }
            unmap(engine, range);
            assert!(!reservation.is_committed(0));
        });
        let mut copied = [0; 8];
        files.sink.rewind().expect("rewind");
        files.sink.read_exact(&mut copied).expect("copied");
        assert_eq!(copied, *b"grn0grn1");
    }
}

#[test]
fn nothing_writes_into_a_read_only_view() {
    for backends in ALL {
        let mut files = Files::new("no-write");
        files.sink.write_all(b"intruder").expect("seed");
        let reservation = Reservation::with_read_only_files(order(), 2).expect("reserve");
        with_view(backends, &reservation, &files.source, |engine, range| {
            let buf = IoBuf::new(reservation.take(0).expect("mapped"));
            let read = SyscallOp::Read { target: target!(files.sink), buf, offset: Some(0) };
            let refused = engine.submit(read).expect_err("a read stores to its buffer");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            drop(refused);
            unmap(engine, range);
            let commit = engine.submit(SyscallOp::VmCommit { range }).expect_err("writable memory");
            assert_ne!(commit.error.kind(), ErrorKind::Busy);
            assert!(!reservation.is_committed(0));
        });
    }
}

/// How mapping `source` fails, whether at submission or on the worker. `None`
/// if it maps or leaves an effect.
fn map_error<'e>(
    engine: &mut Engine<'e, View<'_>>,
    source: &std::fs::File,
    range: VmRange<'e>,
) -> Option<Error> {
    let map = SyscallOp::MemMap { target: target!(source), offset: 0, range, vouch: None };
    let _ticket = match engine.submit(map) {
        Ok(ticket) => ticket,
        Err(rejected) => return Some(rejected.error),
    };
    match only(engine).outcome {
        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect } => Some(error),
        TerminalOutcome::Completed(_)
        | TerminalOutcome::Canceled(_)
        | TerminalOutcome::Failed { .. } => None,
    }
}

/// The default mode still needs a file open for writing.
#[test]
fn the_writable_mode_refuses_a_file_opened_for_reading() {
    for backends in ALL {
        let files = Files::new("writable-view");
        let reservation = Reservation::<KernelOnly>::with_access(order(), 2).expect("reserve");
        let config = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
        Engine::<View<'_>>::scope(&PCB, &config, |engine| {
            let region = engine.register_reservation(&reservation).expect("register");
            let range = VmRange { region, first: 0, count: granules(2) };
            let error = map_error(engine, &files.source, range).expect("refused");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert!(!reservation.is_committed(0));
        })
        .expect("engine");
    }
}

#[test]
fn a_view_takes_advice_to_load_its_pages() {
    for backends in ALL {
        let files = Files::new("advice");
        let reservation = Reservation::with_read_only_files(order(), 2).expect("reserve");
        with_view(backends, &reservation, &files.source, |engine, range| {
            let buf = IoBuf::new(reservation.take(1).expect("mapped"));
            let advise = SyscallOp::MemAdvise { buf, advice: Advice::WillNeed, vouch: None };
            let _ticket = engine.submit(advise).expect("advise");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            drop(done);
            unmap(engine, range);
        });
    }
}

#[test]
fn a_lease_holds_its_granules_until_it_is_dropped() {
    for backends in ALL {
        let files = Files::new("lease");
        let reservation = Reservation::with_read_only_files(order(), 2).expect("reserve");
        // SAFETY: no device uses the span.
        let lend = |first, count| unsafe { reservation.lend(first, granules(count)) };
        assert_eq!(lend(0, 2).expect_err("nothing mapped").kind(), ErrorKind::InvalidInput);
        with_view(backends, &reservation, &files.source, |engine, range| {
            assert_eq!(lend(1, 2).expect_err("past the end").kind(), ErrorKind::InvalidInput);
            let slice = reservation.take(1).expect("mapped");
            assert_eq!(lend(0, 2).expect_err("one is taken").kind(), ErrorKind::Busy);
            let start = reservation.take(0).expect("a refused lease took nothing");
            let address = KernelSource::as_ptr(&start);
            drop((slice, start));

            let lease = lend(0, 2).expect("both");
            assert_eq!((lease.as_ptr(), lease.len()), (address, 2 * GRANULE));
            assert!(reservation.take(0).is_none() && reservation.take(1).is_none());
            assert_eq!(lend(1, 1).expect_err("lent").kind(), ErrorKind::Busy);
            let refused = engine.submit(SyscallOp::MemUnmap { range }).expect_err("lent");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            drop(lease);
            unmap(engine, range);
        });
    }
}

/// A device may still read the span of a leaked lease, so its granules stay
/// mapped after the engine and the reservation are gone.
#[test]
#[expect(clippy::mem_forget, reason = "the leak is what the test is about")]
fn a_leaked_lease_leaves_its_file_mapped() {
    let files = Files::new("leaked");
    let reservation = Reservation::with_read_only_files(order(), 2).expect("reserve");
    let mut address = None;
    with_view(POOL, &reservation, &files.source, |_, _| {
        // SAFETY: no device uses the span, and nothing changes the file.
        let lease = unsafe { reservation.lend(0, granules(2)) }.expect("lend");
        address = Some(lease.as_ptr().cast::<[u8; 4]>());
        core::mem::forget(lease);
    });
    drop(reservation);
    let address = address.expect("lent");
    // SAFETY: the leak keeps the file mapped readable, and nothing writes it.
    assert_eq!(&unsafe { address.read() }, WORDS[0]);
}
