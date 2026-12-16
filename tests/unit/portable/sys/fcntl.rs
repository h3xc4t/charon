use super::*;

const UNIX_SYSTEMS: [FcntlOs; 6] = [
    FcntlOs::Linux,
    FcntlOs::FreeBsd,
    FcntlOs::DragonFly,
    FcntlOs::NetBsd,
    FcntlOs::OpenBsd,
    FcntlOs::Apple,
];

#[test]
fn current_os_matches_target() {
    #[cfg(target_os = "linux")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::Linux);
    #[cfg(target_os = "freebsd")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::FreeBsd);
    #[cfg(target_os = "dragonfly")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::DragonFly);
    #[cfg(target_os = "netbsd")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::NetBsd);
    #[cfg(target_os = "openbsd")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::OpenBsd);
    #[cfg(target_vendor = "apple")]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::Apple);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_vendor = "apple"
    )))]
    assert_eq!(FcntlOs::CURRENT, FcntlOs::Other);
}

#[test]
fn allowed_nonblocking_commands_classify_with_expected_shapes() {
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETFD, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETFL, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETOWN, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETSIG, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETLEASE, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETPIPE_SZ, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_SETPIPE_SZ, FcntlArg::Int(4096)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_ADD_SEALS, FcntlArg::Int(0xf)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GET_SEALS, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GET_RW_HINT, FcntlArg::WritePtr(8)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::WritePtr(8), may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_SET_RW_HINT, FcntlArg::ReadPtr(8)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(8), may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETLK, FcntlArg::ReadWritePtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE),
            may_block: false,
        }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_SETLK, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
            may_block: false,
        }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_OFD_GETLK, FcntlArg::ReadWritePtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadWritePtr(linux::FLOCK_SIZE),
            may_block: false,
        }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_OFD_SETLK, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE),
            may_block: false,
        }
    );
}

#[test]
fn bsd_and_apple_commands_classify_correctly() {
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_RDAHEAD, FcntlArg::Int(1)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_GET_SEALS, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::DragonFly, dragonfly::F_GETPATH, FcntlArg::WritePtr(1024)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::WritePtr(1024), may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_NOCACHE, FcntlArg::Int(1)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_GETNOSIGPIPE, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_OFD_GETLK, FcntlArg::ReadWritePtr(24)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadWritePtr(24), may_block: false }
    );
}

#[test]
fn blocking_commands_require_may_block() {
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_SETLKW, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_OFD_SETLKW, FcntlArg::ReadPtr(linux::FLOCK_SIZE)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_SETLKW, FcntlArg::ReadPtr(freebsd::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE),
            may_block: true,
        }
    );
    assert_eq!(
        classify(FcntlOs::DragonFly, dragonfly::F_SETLKW, FcntlArg::ReadPtr(dragonfly::FLOCK_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE),
            may_block: true,
        }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_SETLKW, FcntlArg::ReadPtr(apple::FLOCK_SIZE)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_OFD_SETLKW, FcntlArg::ReadPtr(apple::FLOCK_SIZE)),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_FULLFSYNC, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_BARRIERFSYNC, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_PREALLOCATE, FcntlArg::ReadWritePtr(apple::FSTORE_SIZE)),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadWritePtr(apple::FSTORE_SIZE),
            may_block: true,
        }
    );
}

fn f_setown(os: FcntlOs) -> i32 {
    match os {
        FcntlOs::Linux => linux::F_SETOWN,
        FcntlOs::FreeBsd => freebsd::F_SETOWN,
        FcntlOs::DragonFly => dragonfly::F_SETOWN,
        FcntlOs::NetBsd => netbsd::F_SETOWN,
        FcntlOs::OpenBsd => openbsd::F_SETOWN,
        FcntlOs::Apple | FcntlOs::Other => apple::F_SETOWN,
    }
}

#[test]
fn engine_owned_state_is_guarded() {
    for os in UNIX_SYSTEMS {
        let nonblock = o_nonblock(os).expect("Unix OS has O_NONBLOCK");
        // `F_SETFD` is unconditionally refused.
        assert_eq!(classify(os, 2, FcntlArg::Void), FcntlVerdict::GuardedEngineState);
        assert_eq!(classify(os, 2, FcntlArg::Int(0)), FcntlVerdict::GuardedEngineState);
        assert_eq!(classify(os, 2, FcntlArg::Int(1)), FcntlVerdict::GuardedEngineState);

        // `F_DUPFD` is unconditionally refused.
        assert_eq!(classify(os, 0, FcntlArg::Int(3)), FcntlVerdict::GuardedEngineState);

        // `F_SETFL` lacking `O_NONBLOCK` or with non-integer args is refused.
        assert_eq!(classify(os, 4, FcntlArg::Void), FcntlVerdict::GuardedEngineState);
        assert_eq!(classify(os, 4, FcntlArg::Int(0)), FcntlVerdict::GuardedEngineState);
        assert_eq!(classify(os, 4, FcntlArg::Int(!nonblock)), FcntlVerdict::GuardedEngineState);
        assert_eq!(classify(os, 4, FcntlArg::ReadPtr(8)), FcntlVerdict::GuardedEngineState);

        // `F_SETFL` keeping `O_NONBLOCK` set is allowed.
        assert_eq!(
            classify(os, 4, FcntlArg::Int(nonblock)),
            FcntlVerdict::Allowed { shape: FcntlArgShape::Int, may_block: false }
        );

        // `F_SETFL` setting `O_APPEND`, `O_DIRECT` or `O_ASYNC` is
        // refused, each bit alone, even with `O_NONBLOCK` kept.
        let forbidden = setfl_forbidden(os).expect("Unix OS has a forbidden mask");
        let mut bits = forbidden;
        while bits != 0 {
            let bit = bits.isolate_lowest_one();
            assert_eq!(
                classify(os, 4, FcntlArg::Int(nonblock | bit)),
                FcntlVerdict::GuardedEngineState,
                "{os:?} F_SETFL with {bit:#x}"
            );
            bits &= !bit;
        }
        assert_eq!(forbidden & nonblock, 0, "{os:?}: O_NONBLOCK is not forbidden");

        // `F_SETOWN` (signals for the descriptor) is refused.
        assert_eq!(classify(os, f_setown(os), FcntlArg::Int(1)), FcntlVerdict::GuardedEngineState);
    }

    for cmd in [linux::F_SETOWN_EX, linux::F_SETSIG, linux::F_NOTIFY, linux::F_SETLEASE] {
        for arg in [FcntlArg::Int(0), FcntlArg::Int(1), FcntlArg::ReadPtr(64)] {
            assert_eq!(classify(FcntlOs::Linux, cmd, arg), FcntlVerdict::GuardedEngineState);
        }
    }
    // Control: the getters beside them stay allowed.
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_GETOWN, FcntlArg::Void),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: false }
    );

    assert_eq!(
        classify(FcntlOs::Linux, linux::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_DUP2FD, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_DUP2FD_CLOEXEC, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::DragonFly, dragonfly::F_DUP2FD, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_DUPFD_CLOEXEC, FcntlArg::Int(3)),
        FcntlVerdict::GuardedEngineState
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_SETNOSIGPIPE, FcntlArg::Int(0)),
        FcntlVerdict::GuardedEngineState
    );
}

#[test]
fn unknown_commands_and_other_os_return_unknown() {
    for os in FcntlOs::ALL {
        assert_eq!(classify(os, -1, FcntlArg::Void), FcntlVerdict::UnknownCommand);
        assert_eq!(classify(os, 999_999, FcntlArg::Int(0)), FcntlVerdict::UnknownCommand);
    }
    // Apple commands are unknown on Linux and vice versa.
    assert_eq!(
        classify(FcntlOs::Linux, apple::F_FULLFSYNC, FcntlArg::Void),
        FcntlVerdict::UnknownCommand
    );
    assert_eq!(
        classify(FcntlOs::Apple, linux::F_ADD_SEALS, FcntlArg::Int(1)),
        FcntlVerdict::UnknownCommand
    );
    assert_eq!(classify(FcntlOs::Other, 1, FcntlArg::Void), FcntlVerdict::UnknownCommand);
    assert_eq!(classify(FcntlOs::Other, 2, FcntlArg::Int(0)), FcntlVerdict::UnknownCommand);
    assert_eq!(o_nonblock(FcntlOs::Other), None);
}

#[test]
fn arg_shape_checks_direction_and_extent() {
    assert!(arg_satisfies_shape(FcntlArg::Void, FcntlArgShape::Void));
    assert!(!arg_satisfies_shape(FcntlArg::Int(0), FcntlArgShape::Void));

    assert!(arg_satisfies_shape(FcntlArg::Int(42), FcntlArgShape::Int));
    assert!(!arg_satisfies_shape(FcntlArg::Void, FcntlArgShape::Int));

    assert!(arg_satisfies_shape(FcntlArg::ReadPtr(8), FcntlArgShape::ReadPtr(8)));
    assert!(arg_satisfies_shape(FcntlArg::ReadPtr(16), FcntlArgShape::ReadPtr(8)));
    assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(8), FcntlArgShape::ReadPtr(8)));
    assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(7), FcntlArgShape::ReadPtr(8)));
    assert!(!arg_satisfies_shape(FcntlArg::WritePtr(8), FcntlArgShape::ReadPtr(8)));

    assert!(arg_satisfies_shape(FcntlArg::WritePtr(8), FcntlArgShape::WritePtr(8)));
    assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(16), FcntlArgShape::WritePtr(8)));
    assert!(!arg_satisfies_shape(FcntlArg::WritePtr(7), FcntlArgShape::WritePtr(8)));
    assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(8), FcntlArgShape::WritePtr(8)));

    assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(32), FcntlArgShape::ReadWritePtr(32)));
    assert!(arg_satisfies_shape(FcntlArg::ReadWritePtr(64), FcntlArgShape::ReadWritePtr(32)));
    assert!(!arg_satisfies_shape(FcntlArg::ReadWritePtr(31), FcntlArgShape::ReadWritePtr(32)));
    assert!(!arg_satisfies_shape(FcntlArg::ReadPtr(32), FcntlArgShape::ReadWritePtr(32)));
    assert!(!arg_satisfies_shape(FcntlArg::WritePtr(32), FcntlArgShape::ReadWritePtr(32)));
}

#[test]
fn table_entries_are_unique() {
    for os in FcntlOs::ALL {
        assert!(entries_unique(entries_for(os)), "duplicate entries for {os:?}");
    }
}
