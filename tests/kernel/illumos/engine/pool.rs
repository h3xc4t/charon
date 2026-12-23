//! Pool calls of illumos: attribute reads and memory advice.

use super::*;
use rustix::fs::{Mode, OFlags};

/// Creates attribute `name` of `file`, the way `runat(1)` does.
fn set(file: &OwnedFd, name: &str, value: &[u8]) {
    let flags = OFlags::from_bits_retain(libc::O_XATTR.cast_unsigned())
        | OFlags::CREATE
        | OFlags::TRUNC
        | OFlags::WRONLY;
    let attribute = rustix::fs::openat(file, name, flags, Mode::RUSR | Mode::WUSR).expect("create");
    assert_eq!(rustix::io::write(&attribute, value).expect("write"), value.len());
}

/// The outcome and bytes of one read of attribute `name`.
fn read<'e>(
    engine: &mut Engine<'e, Heap>,
    op: SyscallOp<'e, '_, Heap>,
) -> (TerminalOutcome, Vec<u8>) {
    let ticket = engine.submit(op).expect("submit");
    assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
    let done = only(engine);
    let bytes = if let Done::GetXattr { buf, .. } | Done::FGetXattr { buf, .. } = done.done {
        Some(buf.as_slice().to_vec())
    } else {
        None
    };
    (done.outcome, bytes.expect("the read's buffer"))
}

/// An attribute, the room for it, and its value or the error.
type Case = (&'static str, usize, Result<&'static [u8], rustix::io::Errno>);

#[test]
fn attributes_are_read_whole_or_refused() {
    use rustix::io::Errno;
    let cases: [Case; 7] = [
        ("user.charon", 16, Ok(b"ferry")),
        ("user.charon", 5, Ok(b"ferry")),
        ("empty", 4, Ok(b"")),
        ("user.charon", 4, Err(Errno::RANGE)),
        ("absent", 4, Err(Errno::NODATA)),
        // The file itself, seen from its attribute directory.
        ("..", 16, Err(Errno::INVAL)),
        ("../data", 16, Err(Errno::INVAL)),
    ];
    each(&ALL, |engine| {
        let scratch = Scratch::new("xattr");
        let file_path = scratch.path.join("data");
        std::fs::write(&file_path, b"contents").expect("create");
        let file = OwnedFd::from(std::fs::File::open(&file_path).expect("open"));
        set(&file, "user.charon", b"ferry");
        set(&file, "empty", b"");
        let file_path = file_path.to_str().expect("UTF-8");

        // No room asks for the length alone.
        for (name, len) in [("user.charon", 5), ("empty", 0)] {
            let buf = IoBuf::try_heap(0).expect("heap");
            let op = SyscallOp::FGetXattr { target: file.as_fd().into(), name: path(name), buf };
            assert_eq!(read(engine, op), (TerminalOutcome::Completed(len), Vec::new()));
        }
        for (name, capacity, expected) in cases {
            let buf = || IoBuf::try_heap(capacity).expect("heap");
            let ops = [
                SyscallOp::GetXattr { path: path(file_path), name: path(name), buf: buf() },
                SyscallOp::FGetXattr { target: file.as_fd().into(), name: path(name), buf: buf() },
            ];
            for op in ops {
                let (outcome, bytes) = read(engine, op);
                let seen = match outcome {
                    TerminalOutcome::Completed(count) => Ok(usize_from(count)),
                    TerminalOutcome::Failed { error, .. } => Err(error.os_code()),
                    TerminalOutcome::Canceled(_) => Err(0),
                };
                let expected_len = expected.map(<[u8]>::len).map_err(Errno::raw_os_error);
                assert_eq!(seen, expected_len, "{name}: {outcome:?}");
                assert_eq!(bytes, expected.unwrap_or_default(), "{name}");
            }
        }
    });
}

/// A set takes effect whole or not at all, and leaves nothing beside it.
#[test]
fn attributes_are_set_whole_by_policy() {
    use crate::op::XattrFlags;
    use rustix::io::Errno;
    each(&ALL, |engine| {
        let scratch = Scratch::new("xattr-set");
        let file_path = scratch.path.join("data");
        std::fs::write(&file_path, b"contents").expect("create");
        let file = OwnedFd::from(std::fs::File::open(&file_path).expect("open"));
        let file_path = file_path.to_str().expect("UTF-8");
        let by_path = |name: &str, value: &[u8], flags| SyscallOp::SetXattr {
            path: path(file_path),
            name: path(name),
            value: filled(value),
            flags,
        };
        let by_fd = |name: &str, value: &[u8], flags| SyscallOp::FSetXattr {
            target: file.as_fd().into(),
            name: path(name),
            value: filled(value),
            flags,
        };
        let any = XattrFlags::ReplaceOrCreate;
        let new = XattrFlags::Create;
        let cases = [
            (by_path("a", b"ferry", any), None, &b"ferry"[..]),
            (by_fd("a", b"obol", any), None, b"obol"),
            (by_fd("a", b"other", new), Some(Errno::EXIST), b"obol"),
            (by_path("b", b"new", new), None, b"new"),
            (by_fd("b", b"", any), None, b""),
        ];
        for ((op, error, value), name) in cases.into_iter().zip(["a", "a", "a", "b", "b"]) {
            let _ticket = engine.submit(op).expect("submit");
            let failed = match only(engine).outcome {
                TerminalOutcome::Failed { error, .. } => Some(error.os_code()),
                TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_) => None,
            };
            assert_eq!(failed, error.map(Errno::raw_os_error), "{name}");
            let buf = IoBuf::try_heap(16).expect("heap");
            let get = SyscallOp::FGetXattr { target: file.as_fd().into(), name: path(name), buf };
            assert_eq!(read(engine, get).1, value, "{name}");
        }
        let rejected = engine.submit(by_fd("a", b"x", XattrFlags::Replace)).expect_err("no call");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);

        let flags = OFlags::from_bits_retain(libc::O_XATTR.cast_unsigned()) | OFlags::RDONLY;
        let directory = rustix::fs::openat(&file, c".", flags, Mode::empty()).expect("directory");
        let left = rustix::fs::Dir::read_from(directory)
            .expect("list")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_bytes().starts_with(b"charon-tmp"))
            .count();
        assert_eq!(left, 0);
    });
}

/// A device is not opened to look for attributes.
#[test]
fn attributes_of_a_device_are_refused() {
    each(&ALL, |engine| {
        let buf = IoBuf::try_heap(4).expect("heap");
        let op = SyscallOp::GetXattr { path: path("/dev/null"), name: path("a"), buf };
        let (outcome, _) = read(engine, op);
        assert_failed(outcome, ErrorKind::Unsupported);
    });
}

/// `WillNeed` keeps the bytes; other advice is refused with the buffer.
#[test]
fn memory_is_advised_only_that_it_is_needed() {
    use crate::op::Advice;
    use crate::slab::{GranuleOrder, PageSize, Slab, SlabSlice};
    let order = rustix::param::page_size().trailing_zeros();
    let order = GranuleOrder::new(u8::try_from(order).expect("page order")).expect("order");
    for backends in ALL {
        let slab = Slab::new(order, 1, PageSize::Base).expect("slab");
        Engine::<SlabSlice<'_>>::scope(&PCB, &config(backends), |engine| {
            let mut buf = IoBuf::new(slab.take().expect("granule"));
            buf.fill_from(b"mnemosyne");
            let op = SyscallOp::MemAdvise { buf, advice: Advice::DontNeed, vouch: None };
            let rejected = engine.submit(op).expect_err("no zeroing advice");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            let buf =
                if let SyscallOp::MemAdvise { buf, .. } = rejected.op { Some(buf) } else { None };
            let buf = buf.expect("the buffer back");
            let op = SyscallOp::MemAdvise { buf, advice: Advice::WillNeed, vouch: None };
            let _ticket = engine.submit(op).expect("submit");
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Completed(0));
            core::assert_matches!(
                done.done,
                Done::MemAdvise(ref buf) if buf.as_slice() == b"mnemosyne"
            );
        })
        .expect("engine");
    }
}

/// A view the CPU loads from is wired with `mlock(3C)`, which needs the
/// `proc_lock_memory` privilege: without it the map fails and the granule
/// is reserved again.
#[test]
fn a_vouched_view_is_wired_or_refused_whole() {
    use crate::vm::{VmRange, VmSlice, Vouch};
    for backends in ALL {
        let reservation = reservations::reservation();
        let file = std::fs::File::from(scratch_file());
        file.set_len(1 << 16).expect("length");
        assert_eq!(rustix::io::pwrite(&file, b"wired", 0).expect("seed"), 5);
        let config = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            let region = engine.register_reservation(&reservation).expect("register");
            let range = VmRange { region, first: 0, count: core::num::NonZeroU32::MIN };
            // SAFETY: nothing else maps or truncates the file while the
            // view lives.
            let vouch = Some(unsafe { Vouch::new() });
            let target = file.as_fd().into();
            let op = SyscallOp::MemMap { target, offset: 0, range, vouch };
            let _ticket = engine.submit(op).expect("submit");
            let outcome = only(engine).outcome;
            if outcome != TerminalOutcome::Completed(0) {
                assert_failed(outcome, ErrorKind::PermissionDenied);
                assert!(reservation.take(0).is_none());
                return;
            }
            let mut view = IoBuf::new(reservation.take(0).expect("mapped"));
            view.set_len(5);
            assert_eq!(view.as_slice(), b"wired");
        })
        .expect("engine");
    }
}
