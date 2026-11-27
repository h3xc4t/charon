use super::*;

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_file_reserve_uses_the_pool_only_when_opted_in() {
    use crate::op::Allocation;
    use core::num::NonZeroU64;

    for backends in ALL {
        let file = scratch_file();
        put(&file, b"seed");
        rustix::fs::fsync(&file).expect("sync fixture");
        let len = NonZeroU64::new(65536).expect("nonempty");
        let cfg = config(backends);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), backends);
            assert!(!engine.supports(SyscallOpKind::Fallocate));
            let rejected = engine
                .submit(SyscallOp::Fallocate {
                    target: file.as_fd().into(),
                    offset: 0,
                    len,
                    mode: Allocation::Reserve,
                })
                .expect_err("opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
            core::assert_matches!(
                rejected.op,
                SyscallOp::Fallocate { offset: 0, len: returned, mode: Allocation::Reserve, .. }
                    if returned == len
            );
            assert_eq!(engine.in_flight(), 0);
        })
        .expect("engine");

        let cfg = cfg.with_quirks(Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            assert_eq!(engine.active_backends(), backends);
            assert!(engine.supports(SyscallOpKind::Fallocate));
            let target = file.as_fd().into();
            let reserve = |offset, mode| SyscallOp::Fallocate { target, offset, len, mode };
            for mode in [Allocation::ReserveKeepSize, Allocation::PunchHole, Allocation::ZeroRange]
            {
                let rejected = engine.submit(reserve(0, mode)).expect_err("only Reserve");
                assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::Fallocate { offset: 0, len: returned, mode: m, .. }
                        if returned == len && m == mode
                );
            }
            for offset in [u64::try_from(i64::MAX).expect("positive"), u64::MAX] {
                let rejected =
                    engine.submit(reserve(offset, Allocation::Reserve)).expect_err("signed range");
                assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
                core::assert_matches!(
                    rejected.op,
                    SyscallOp::Fallocate { offset: o, len: returned, mode: Allocation::Reserve, .. }
                        if o == offset && returned == len
                );
            }
            assert_eq!(engine.in_flight(), 0);
            let before = rustix::fs::fstat(&file).expect("stat");
            let ticket = engine.submit(reserve(0, Allocation::Reserve)).expect("reserve");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
            let done = only(engine);
            assert!(matches!(done.done, Done::Fallocate));
            check_freebsd_reservation(&file, before, len.get(), done.outcome);
        })
        .expect("engine");
    }
}
