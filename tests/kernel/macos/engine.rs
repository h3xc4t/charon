use super::*;

/// Only advice about a range has a range call; the rest is refused.
#[test]
fn will_need_reads_ahead_a_file_range() {
    use crate::op::FileAdvice;

    each(&ALL, |engine| {
        assert!(engine.supports(SyscallOpKind::FileAdvise));
        let file = scratch_file();
        put(&file, b"obol");
        let advise = |offset, len, advice| SyscallOp::FileAdvise {
            target: file.as_fd().into(),
            offset,
            len,
            advice,
        };
        // To the end, a part, past the end, and longer than one call takes.
        for (offset, len) in [(0, 0), (1, 2), (4096, 0), (4096, 1), (0, 1 << 40)] {
            let ticket =
                engine.submit(advise(offset, len, FileAdvice::WillNeed)).expect("will need");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        }
        for advice in [
            FileAdvice::Normal,
            FileAdvice::Random,
            FileAdvice::Sequential,
            FileAdvice::DontNeed,
            FileAdvice::NoReuse,
        ] {
            let rejected = engine.submit(advise(0, 0, advice)).expect_err("whole-file advice");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        }
        let rejected =
            engine.submit(advise(u64::MAX, 0, FileAdvice::WillNeed)).expect_err("signed range");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.in_flight(), 0);
    });
}

#[cfg(target_os = "macos")]
#[test]
fn punch_hole_preserves_length_and_neighbouring_blocks() {
    use crate::op::Allocation;

    each(&ALL, |engine| {
        let file = scratch_file();
        let block = rustix::fs::fstatvfs(&file).expect("statvfs").f_frsize;
        let bytes = usize::try_from(block).expect("block fits");
        let capacity = bytes.checked_mul(3).expect("three blocks fit");
        let len = core::num::NonZeroU64::new(block).expect("nonempty block");
        put(&file, &vec![b'x'; capacity]);
        rustix::fs::fsync(&file).expect("sync fixture");
        let before = rustix::fs::fstat(&file).expect("stat");
        let target = file.as_fd().into();

        for mode in [Allocation::Reserve, Allocation::ReserveKeepSize, Allocation::ZeroRange] {
            let rejected = engine
                .submit(SyscallOp::Fallocate { target, offset: block, len, mode })
                .expect_err("only hole punching is supported");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(rejected.op, SyscallOp::Fallocate { mode: returned, .. } if returned == mode);
        }
        assert_eq!(engine.in_flight(), 0);

        let hole =
            |offset| SyscallOp::Fallocate { target, offset, len, mode: Allocation::PunchHole };
        let rejected = engine.submit(hole(u64::MAX)).expect_err("signed range");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let _ticket = engine.submit(hole(1)).expect("kernel checks alignment");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.kind() == ErrorKind::InvalidInput
        );
        assert_eq!(file_contents(&file, capacity), vec![b'x'; capacity]);

        let ticket = engine.submit(hole(block)).expect("punch");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        assert!(matches!(done.done, Done::Fallocate));
        let after = rustix::fs::fstat(&file).expect("stat");
        assert_eq!(after.st_size, before.st_size);
        assert!(after.st_blocks < before.st_blocks);
        let result = file_contents(&file, capacity);
        let (left, rest) = result.split_at(bytes);
        let (hole, right) = rest.split_at(bytes);
        assert_eq!(left, vec![b'x'; bytes]);
        assert_eq!(hole, vec![0; bytes]);
        assert_eq!(right, vec![b'x'; bytes]);
    });
}

#[test]
fn kernel_event_cancel_and_teardown() {
    use crate::net::system::EventFilter;
    use crate::op::{SocketDomain, SocketType};

    each(&with_inline(), |engine| {
        let _creation = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::KernelEvent,
                kind: SocketType::Raw,
                setup: None,
            })
            .expect("event socket");
        let socket = created(only(engine));
        assert_socket_flags(&socket);
        let filter = EventFilter { vendor: 1, class: u32::MAX, subclass: u32::MAX };
        assert_eq!(filter.install(socket.as_fd()).expect("filter"), filter);
        if engine.active_backends() == POOL | BackendMask::INLINE {
            return;
        }
        let registered =
            engine.register_as::<crate::resource::Datagram>(socket).expect("register events");
        let receive = || SyscallOp::Recv {
            target: registered.into(),
            buf: IoBuf::try_heap(256).expect("heap"),
        };
        let ticket = engine.submit(receive()).expect("receive");
        assert!(engine.reap().is_none());
        let cancel = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.cookie, cancel.cookie());
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        assert!(engine.reap().is_none());
        let _pending = engine.submit(receive()).expect("pending at teardown");
    });
}
