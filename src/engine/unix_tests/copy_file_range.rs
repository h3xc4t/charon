//! `CopyFileRange` on FreeBSD's blocking pool, between regular files on the
//! file system `TMPDIR` names (UFS or ZFS).

use super::*;

use std::fs::File;
use std::os::unix::fs::FileExt as _;

const fn copy<'e, 'fd>(
    from: TargetDescriptor<'e, 'fd>,
    from_offset: Option<u64>,
    to: TargetDescriptor<'e, 'fd>,
    to_offset: Option<u64>,
    len: u32,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::CopyFileRange { from, from_offset, to, to_offset, len }
}

fn position(fd: impl AsFd) -> u64 {
    rustix::fs::seek(fd, rustix::fs::SeekFrom::Current(0)).expect("seek")
}

#[test]
fn copies_at_offsets_and_positions() {
    each(&ALL, |engine| {
        let source = File::from(scratch_file());
        put(&source, b"hello, styx");
        rustix::fs::seek(&source, rustix::fs::SeekFrom::Start(0)).expect("seek");
        let sink = File::from(scratch_file());
        let (from, to) = (source.as_fd().into(), sink.as_fd().into());

        // At offsets: neither position moves.
        let _ticket = engine.submit(copy(from, Some(7), to, Some(2), 64)).expect("submit");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "up to end of input");
        core::assert_matches!(done.done, Done::CopyFileRange);
        assert_eq!((position(&source), position(&sink)), (0, 0));

        // At each file's position, which advances.
        let _ticket = engine.submit(copy(from, None, to, None, 2)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(2));
        assert_eq!((position(&source), position(&sink)), (2, 2));
        let mut copied = [0_u8; 6];
        sink.read_exact_at(&mut copied, 0).expect("read");
        assert_eq!(&copied, b"hestyx");

        // At end of input.
        let _ticket = engine.submit(copy(from, Some(11), to, None, 8)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
    });
}

#[test]
fn copies_between_registered_files() {
    each(&ALL, |engine| {
        let source = scratch_file();
        put(&source, b"charon");
        let sink = File::from(scratch_file());
        let from = engine.register(source).expect("register");
        let to = engine.register(OwnedFd::from(sink.try_clone().expect("dup"))).expect("register");
        let _ticket =
            engine.submit(copy(from.into(), Some(0), to.into(), Some(0), 6)).expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(6));
        let mut copied = [0_u8; 6];
        sink.read_exact_at(&mut copied, 0).expect("read");
        assert_eq!(&copied, b"charon");
    });
}

/// The kernel refuses a destination opened read-only (`EBADF`); the pool
/// reports what it cannot rule out, an uncertain effect.
#[test]
fn a_refused_copy_is_uncertain() {
    each(&ALL, |engine| {
        let source = scratch_file();
        put(&source, b"x");
        let path = std::env::temp_dir().join(format!("charon-copy-ro-{}", std::process::id()));
        drop(File::create_new(&path).expect("create"));
        let sink = File::open(&path).expect("open read-only");
        std::fs::remove_file(&path).expect("unlink");
        let _ticket = engine
            .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), 1))
            .expect("submit");
        let done = only(engine);
        let TerminalOutcome::Failed { error, effect } = done.outcome else {
            panic!("read-only, yet {:?}", done.outcome)
        };
        assert_eq!(error.kind(), ErrorKind::BadDescriptor);
        assert_eq!(effect, FailureEffect::Uncertain);
    });
}

#[test]
fn takes_no_pipe() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let (reader, writer) = std::io::pipe().expect("pipe");
        let (file, reader, writer) =
            (file.as_fd().into(), reader.as_fd().into(), writer.as_fd().into());
        for (from, to) in [(reader, file), (file, writer)] {
            let rejected =
                engine.submit(copy(from, Some(0), to, Some(0), 16)).expect_err("no backend");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::CopyFileRange { len: 16, .. });
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

#[test]
fn rejects_offsets_past_i64() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let past = 1_u64 << 63_u32;
        for (from_offset, to_offset) in [(Some(past), Some(0)), (None, Some(u64::MAX))] {
            let fd = file.as_fd().into();
            let rejected =
                engine.submit(copy(fd, from_offset, fd, to_offset, 1)).expect_err("past i64");
            assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        }
        assert_eq!(engine.in_flight(), 0);
    });
}

/// Holes stay holes: FreeBSD copies only the data regions.
#[test]
fn keeps_holes() {
    each(&ALL, |engine| {
        let source = File::from(scratch_file());
        source.write_all_at(&[b'x'; 4096], 1 << 20).expect("write past a hole");
        let sink = File::from(scratch_file());
        let len = (1_u32 << 20) + 4096;
        let _ticket = engine
            .submit(copy(source.as_fd().into(), Some(0), sink.as_fd().into(), Some(0), len))
            .expect("submit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(len));
        assert_eq!(sink.metadata().expect("meta").len(), u64::from(len));
        let data = rustix::fs::seek(&sink, rustix::fs::SeekFrom::Data(0)).expect("first data");
        assert!(data >= 1 << 20, "the hole was filled: data at {data}");
    });
}
