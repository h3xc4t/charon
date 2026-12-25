//! Reservations whose granules are replaced by fixed mappings.

use super::*;

/// A reservation of four 64 KiB granules.
pub(crate) fn reservation() -> Reservation {
    Reservation::new(crate::slab::GranuleOrder::new(16).expect("order"), 4).expect("reserve")
}

pub(crate) const fn granules(region: VmId, first: u32, count: u32) -> VmRange {
    VmRange { region, first, count: core::num::NonZeroU32::new(count).expect("count") }
}

/// Submits a commit, decommit or unmap of `range` and returns its
/// outcome.
pub(crate) fn change<'e, A: crate::state::Access>(
    engine: &mut Engine<'e, VmSlice<'_, A>>,
    range: VmRange<'e>,
    change: Change,
) -> TerminalOutcome {
    let op = match change {
        Change::Commit => SyscallOp::VmCommit { range },
        Change::Decommit => SyscallOp::VmDecommit { range },
        Change::Unmap => SyscallOp::MemUnmap { range },
        // A map names its file: `map` submits it.
        Change::Map => {
            let error = Error::new(ErrorKind::InvalidInput);
            return TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect };
        }
    };
    let _ticket = engine.submit(op).expect("submit");
    let done = only(engine);
    core::assert_matches!(
        done.done,
        Done::VmCommit | Done::VmDecommit | Done::MemUnmap,
        "a change of granules completes as one"
    );
    done.outcome
}

#[cfg(any(kqueue, event_ports))]
#[test]
fn lazy_commit_and_replacement_decommit_require_separate_opt_ins() {
    for &backends in &ALL {
        let reservation = reservation();
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let op = SyscallOp::VmCommit { range: granules(id, 0, 1) };
            let rejected = engine.submit(op).expect_err("lazy commit needs the opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(!reservation.is_committed(0));
        })
        .expect("engine");

        let config = config(backends).with_quirks(Quirks::LAZY_COMMIT);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            let id = engine.register_reservation(&reservation).expect("register again");
            let range = granules(id, 0, 1);
            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            assert!(!engine.supports(SyscallOpKind::VmDecommit));
            let rejected =
                engine.submit(SyscallOp::VmDecommit { range }).expect_err("needs opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            assert!(reservation.is_committed(0));
        })
        .expect("engine");
    }
}

/// A fixed replacement releases only the requested granule. Recommit
/// gets fresh anonymous pages at the same address.
#[cfg(any(kqueue, event_ports))]
#[test]
fn decommit_replaces_one_granule_and_preserves_its_neighbour() {
    for backends in ALL {
        let reservation = reservation();
        let quirks = Quirks::LAZY_COMMIT | Quirks::DECOMMIT_MAY_LOSE_GRANULES;
        Engine::<VmSlice<'_>>::scope(&PCB, &config(backends).with_quirks(quirks), |engine| {
            assert!(engine.supports(SyscallOpKind::VmDecommit));
            let id = engine.register_reservation(&reservation).expect("register");
            assert_eq!(
                change(engine, granules(id, 0, 2), Change::Commit),
                TerminalOutcome::Completed(0),
            );
            let range = granules(id, 0, 1);
            let mut first = IoBuf::new(reservation.take(0).expect("committed"));
            let mut neighbour = IoBuf::new(reservation.take(1).expect("neighbour"));
            first.fill_from(b"old");
            neighbour.fill_from(b"keep");
            let refused = engine.submit(SyscallOp::VmDecommit { range }).expect_err("live slice");
            assert_eq!(refused.error.kind(), ErrorKind::Busy);
            assert_eq!(first.as_slice(), b"old");
            let old_address = first.raw_parts().0.as_ptr().addr();
            drop(first);

            let _ticket = engine.submit(refused.op).expect("decommit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(done.done, Done::VmDecommit);
            assert!(reservation.take(0).is_none());
            assert_eq!(neighbour.as_slice(), b"keep");

            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            let first = reservation.take(0).expect("recommitted");
            assert_eq!(first.as_ptr().as_ptr().addr(), old_address);
            // SAFETY: recommit made this owned anonymous page accessible.
            // A fresh anonymous mapping starts with zero-initialized bytes.
            let byte = unsafe { first.as_ptr().as_ptr().read() };
            assert_eq!(byte, 0);
            assert_eq!(neighbour.as_slice(), b"keep");
        })
        .expect("engine");
    }
}

/// A regular file maps into the kernel-only reservation after the
/// caller opts in. Refused inputs preserve the reservation.
#[cfg(any(kqueue, event_ports))]
#[test]
fn file_mapping_round_trip() {
    use crate::state::KernelOnly;

    const GRANULE: u64 = 1 << 16;
    for backends in ALL {
        let order = crate::slab::GranuleOrder::new(16).expect("order");
        let reservation = Reservation::<KernelOnly>::with_access(order, 2).expect("reserve");
        let file = std::fs::File::from(scratch_file());
        file.set_len(2 * GRANULE).expect("length");
        assert_eq!(rustix::io::pwrite(&file, b"old", GRANULE).expect("seed"), 3);
        let sink = scratch_file();

        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &config(backends), |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            assert!(!engine.supports(SyscallOpKind::MemMap));
            assert!(!engine.supports(SyscallOpKind::MemUnmap));
            let range = granules(id, 0, 1);
            let op = SyscallOp::MemMap {
                target: file.as_fd().into(),
                offset: GRANULE,
                range,
                vouch: None,
            };
            let refused = engine.submit(op).expect_err("requires opt-in");
            assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        })
        .expect("default engine");

        let cfg = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
        Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &cfg, |engine| {
            assert!(engine.supports(SyscallOpKind::MemMap));
            assert!(engine.supports(SyscallOpKind::MemUnmap));
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            let readonly = scratch_read_only();
            let socket = stream_socket();
            for (target, offset, expected) in [
                (readonly.as_fd(), 0, ErrorKind::PermissionDenied),
                (file.as_fd(), 1, ErrorKind::InvalidInput),
                (socket.as_fd(), 0, ErrorKind::Unsupported),
            ] {
                let op = SyscallOp::MemMap { target: target.into(), offset, range, vouch: None };
                assert_eq!(engine.submit(op).expect_err("unchecked input").error.kind(), expected);
                assert!(reservation.take(0).is_none());
            }

            let op = SyscallOp::MemMap {
                target: file.as_fd().into(),
                offset: GRANULE,
                range,
                vouch: None,
            };
            let _ticket = engine.submit(op).expect("map");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            let mut buf = IoBuf::new(reservation.take(0).expect("mapped"));
            // An attribute read may store through the CPU, which would fault.
            #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
            {
                let name = path("user.charon");
                let op = SyscallOp::FGetXattr { target: file.as_fd().into(), name, buf };
                let refused = engine.submit(op).expect_err("the CPU cannot store to it");
                assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
                let SyscallOp::FGetXattr { buf: back, .. } = refused.op else {
                    panic!("the read comes back")
                };
                buf = back;
            }
            buf.set_len(3);
            let _ticket = engine
                .submit(SyscallOp::Write { target: sink.as_fd().into(), buf, offset: Some(0) })
                .expect("write mapped bytes to sink");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(3));
            let Done::Write(buf) = done.done else {
                panic!("write buffer");
            };
            let mut bytes = [0; 3];
            assert_eq!(rustix::io::pread(&sink, &mut bytes, 0).expect("read sink"), 3);
            assert_eq!(&bytes, b"old");
            let unmap = engine.submit(SyscallOp::MemUnmap { range }).expect_err("live slice");
            assert_eq!(unmap.error.kind(), ErrorKind::Busy);

            assert_eq!(rustix::io::pwrite(&sink, b"new", 0).expect("change sink"), 3);
            let _ticket = engine
                .submit(SyscallOp::Read {
                    target: sink.as_fd().into(),
                    buf: buf.reset(),
                    offset: Some(0),
                })
                .expect("write through mapping");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(3));
            // OpenBSD has no unified buffer cache: `pread` sees bytes written
            // through a shared mapping only once it is unmapped.
            if !cfg!(target_os = "openbsd") {
                assert_eq!(rustix::io::pread(&file, &mut bytes, GRANULE).expect("read file"), 3);
                assert_eq!(&bytes, b"new");
            }

            let _ticket = engine.submit(unmap.op).expect("unmap");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            assert_eq!(rustix::io::pread(&file, &mut bytes, GRANULE).expect("read file"), 3);
            assert_eq!(&bytes, b"new");
            assert!(reservation.take(0).is_none());
            assert!(reservation.take(1).is_none());
        })
        .expect("opted-in engine");
    }
}

#[cfg(any(kqueue, event_ports))]
#[test]
fn file_mapping_refuses_cpu_visible_reservations() {
    use crate::state::ReadOnly;

    let order = crate::slab::GranuleOrder::new(16).expect("order");
    let reservation = Reservation::<ReadOnly>::with_access(order, 1).expect("reserve");
    let file = scratch_file();
    let cfg = config(POOL).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
    Engine::<VmSlice<'_, ReadOnly>>::scope(&PCB, &cfg, |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let op = SyscallOp::MemMap {
            target: file.as_fd().into(),
            offset: 0,
            range: granules(id, 0, 1),
            vouch: None,
        };
        assert_eq!(engine.submit(op).expect_err("CPU view").error.kind(), ErrorKind::Unsupported);
        // SAFETY: the map is refused at submit, so the file is never mapped.
        let vouch = Some(unsafe { crate::vm::Vouch::new() });
        let op = SyscallOp::MemMap {
            target: file.as_fd().into(),
            offset: 0,
            range: granules(id, 0, 1),
            vouch,
        };
        let refused = engine.submit(op).expect_err("vouched CPU view");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        assert!(reservation.take(0).is_none());
    })
    .expect("engine");
}

/// An engine whose buffers are a set registers a reservation of each access in the set.
#[test]
fn a_buffer_set_takes_reservations_of_both_accesses() {
    use crate::state::KernelOnly;
    type Buffers<'r> = crate::buffer_set![Heap, VmSlice<'r>, VmSlice<'r, KernelOnly>];
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    for &backends in &ALL {
        let memory = reservation();
        let files = Reservation::<KernelOnly>::with_access(order, 1).expect("reserve");
        let config = config(backends).with_quirks(Quirks::LAZY_COMMIT);
        Engine::<Buffers<'_>>::scope(&PCB, &config, |engine| {
            let _files = engine.register_reservation(&files).expect("kernel-only");
            let range = granules(engine.register_reservation(&memory).expect("memory"), 1, 1);
            let _ticket = engine.submit(SyscallOp::VmCommit { range }).expect("submit");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

            let granule = IoBuf::new(memory.take(1).expect("committed"));
            let copy = |from, to| SyscallOp::Transfer {
                from: Endpoint::Buffer(from),
                to: Endpoint::Buffer(to),
                len: 5,
            };
            let heap = |text: &[u8]| {
                let mut heap = IoBuf::try_heap_zeroed(5).expect("heap");
                heap.fill_from(text);
                heap.widen()
            };
            let _ticket =
                engine.submit(copy(heap(b"bytes"), granule.widen())).expect("into the granule");
            let Done::TransferBuffers { to: granule, .. } = only(engine).done else {
                panic!("both buffers come back");
            };
            let _ticket =
                engine.submit(copy(granule.reset(), heap(b""))).expect("out of the granule");
            let Done::TransferBuffers { to: heap, .. } = only(engine).done else {
                panic!("both buffers come back");
            };
            let heap = heap.narrow::<Heap, _>().expect("a heap buffer");
            assert_eq!(heap.as_slice(), b"bytes");
        })
        .expect("engine");
    }
}
