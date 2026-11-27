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

#[cfg(target_os = "freebsd")]
fn freebsd_vm_limit_child(name: &str) -> bool {
    const CHILD: &str = "CHARON_VM_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg(format!("engine::unix_tests::freebsd::{name}"))
        .env(CHILD, "1")
        .output()
        .expect("isolated limit test");
    assert!(
        child.status.success(),
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    false
}

#[cfg(target_os = "freebsd")]
fn with_low_freebsd_address_limit(run: impl FnOnce() -> TerminalOutcome) -> TerminalOutcome {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let old = getrlimit(Resource::As);
    setrlimit(Resource::As, Rlimit { current: Some(1), maximum: old.maximum })
        .expect("lower child limit");
    let outcome = run();
    setrlimit(Resource::As, old).expect("restore child limit");
    outcome
}

/// A valid fixed replacement can fail under the native address-space
/// limit. Isolate the limit and the poisoned reservation in a test child.
#[cfg(target_os = "freebsd")]
#[test]
fn kqueue_decommit_poisoned_on_freebsd_address_limit() {
    if !freebsd_vm_limit_child("kqueue_decommit_poisoned_on_freebsd_address_limit") {
        return;
    }

    for backends in ALL {
        let reservation = reservation();
        let config =
            config(backends).with_quirks(Quirks::LAZY_COMMIT | Quirks::DECOMMIT_MAY_LOSE_GRANULES);
        Engine::<VmSlice<'_>>::scope(&PCB, &config, |engine| {
            let id = engine.register_reservation(&reservation).expect("register");
            let range = granules(id, 0, 1);
            assert_eq!(change(engine, range, Change::Commit), TerminalOutcome::Completed(0));
            let outcome =
                with_low_freebsd_address_limit(|| change(engine, range, Change::Decommit));
            core::assert_matches!(
                outcome, TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.os_code() == rustix::io::Errno::NOMEM.raw_os_error()
            );
            assert!(reservation.take(0).is_none());
            let refused = engine.submit(SyscallOp::VmCommit { range }).expect_err("poisoned");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }
}

/// Both replacement directions poison the range on a native failure.
#[cfg(target_os = "freebsd")]
#[test]
fn kqueue_file_mapping_poisoned_on_freebsd_address_limit() {
    use crate::state::KernelOnly;

    if !freebsd_vm_limit_child("kqueue_file_mapping_poisoned_on_freebsd_address_limit") {
        return;
    }
    let order = crate::slab::GranuleOrder::new(16).expect("order");
    let reservation = Reservation::<KernelOnly>::with_access(order, 2).expect("reserve");
    let file = std::fs::File::from(scratch_file());
    file.set_len(1 << 16).expect("size");
    let cfg = config(POOL).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES | Quirks::LAZY_COMMIT);
    Engine::<VmSlice<'_, KernelOnly>>::scope(&PCB, &cfg, |engine| {
        let id = engine.register_reservation(&reservation).expect("register");
        let failed_map = granules(id, 0, 1);
        let failed_unmap = granules(id, 1, 1);
        let map = |range| SyscallOp::MemMap {
            target: file.as_fd().into(), offset: 0, range, vouch: None,
        };
        let _ticket = engine.submit(map(failed_unmap)).expect("map before limit");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        for (range, op) in [(failed_map, map(failed_map)), (failed_unmap, SyscallOp::MemUnmap { range: failed_unmap })] {
            let outcome = with_low_freebsd_address_limit(|| {
                let _ticket = engine.submit(op).expect("accepted replacement");
                only(engine).outcome
            });
            core::assert_matches!(outcome, TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.os_code() == rustix::io::Errno::NOMEM.raw_os_error());
            let refused = engine.submit(SyscallOp::VmCommit { range }).expect_err("poisoned");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        }
    }).expect("engine");
}
