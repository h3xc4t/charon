use std::io::{Seek as _, SeekFrom, Write as _};

use super::*;
use crate::op::{FileOffset, IoPosition};
use crate::resource::Seekable;

#[test]
fn typed_explicit_offsets_preserve_the_file_cursor() {
    each(&ALL, |engine| {
        let mut original = std::fs::File::from(scratch_file());
        original.write_all(b"abc").expect("seed file");
        original.seek(SeekFrom::Start(2)).expect("set cursor");
        let file = engine
            .register_as::<Seekable>(original.try_clone().expect("share cursor"))
            .expect("seekable");
        let at = |offset| IoPosition::At { file, offset: FileOffset::new(offset).expect("offset") };
        let _ticket = engine
            .submit(SyscallOp::read(at(0), IoBuf::try_heap(1).expect("heap")))
            .expect("explicit read");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(completion.done, Done::Read(buf) if buf.as_slice() == b"a");

        let _ticket = engine
            .queue(SyscallOp::writev(
                at(0),
                IoBufs::try_from_iter([filled(b"x"), filled(b"y")]).expect("list"),
            ))
            .expect("stage explicit writes");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(2));
        assert_eq!(original.stream_position().expect("cursor"), 2);

        let _ticket = engine
            .submit(SyscallOp::read(IoPosition::Current(file), IoBuf::try_heap(1).expect("heap")))
            .expect("read current cursor");
        let completion = only(engine);
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(completion.done, Done::Read(buf) if buf.as_slice() == b"c");
        assert_eq!(original.stream_position().expect("advanced cursor"), 3);
    });
}

#[test]
fn oversized_explicit_offsets_are_refused_before_submission() {
    assert_eq!(
        FileOffset::new(i64::MAX.cast_unsigned()).expect("largest offset").get(),
        i64::MAX.cast_unsigned()
    );
    assert_eq!(
        FileOffset::new(u64::MAX).expect_err("reserved sentinel").kind(),
        ErrorKind::InvalidInput
    );
    each(&ALL, |engine| {
        let mut original = std::fs::File::from(scratch_file());
        let file =
            engine.register(original.try_clone().expect("share cursor")).expect("register").id();
        let rejected = engine
            .submit(SyscallOp::Write {
                target: file.into(),
                buf: filled(b"x"),
                offset: Some(u64::MAX),
            })
            .expect_err("large explicit offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::Write { buf, offset: Some(u64::MAX), .. }
            if buf.as_slice() == b"x");

        let rejected = engine
            .queue(SyscallOp::Readv {
                target: file.into(),
                bufs: IoBufs::from(IoBuf::try_heap(1).expect("heap")),
                offset: Some(u64::MAX),
            })
            .expect_err("large staged offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::Readv { bufs, offset: Some(u64::MAX), .. }
            if bufs.len() == 1);
        assert!(engine.reap().is_none());
        assert_eq!(original.stream_position().expect("cursor"), 0);
        assert_eq!(original.metadata().expect("file").len(), 0);
    });
}

#[test]
fn an_invalid_graph_offset_keeps_the_predecessor_from_writing() {
    each(&ALL, |engine| {
        let original = std::fs::File::from(scratch_file());
        let file =
            engine.register(original.try_clone().expect("share file")).expect("register").id();
        let graph = OpGraph::build(|graph| {
            let write = graph.add(
                SyscallOp::Write { target: file.into(), buf: filled(b"x"), offset: Some(0) },
                &[],
            )?;
            let _read = graph.add(
                SyscallOp::Read {
                    target: file.into(),
                    buf: IoBuf::try_heap(1).expect("heap"),
                    offset: Some(u64::MAX),
                },
                &[write],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let rejected = engine.submit_graph(graph).expect_err("invalid dependent offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(rejected.graph.ops().len(), 2);
        assert!(engine.reap().is_none());
        assert_eq!(original.metadata().expect("file").len(), 0);
    });
}

#[cfg(target_os = "linux")]
#[path = "../../linux/engine/typed_offsets.rs"]
mod linux;
