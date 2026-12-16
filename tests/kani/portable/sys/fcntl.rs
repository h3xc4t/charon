use super::*;

fn any_os() -> FcntlOs {
    let index: usize = kani::any();
    kani::assume(index < FcntlOs::ALL.len());
    FcntlOs::ALL[index]
}

fn any_arg() -> FcntlArg {
    let kind: u8 = kani::any();
    let val: usize = kani::any();
    match kind % 5 {
        0 => FcntlArg::Void,
        1 => FcntlArg::Int(val),
        2 => FcntlArg::ReadPtr(val),
        3 => FcntlArg::WritePtr(val),
        _ => FcntlArg::ReadWritePtr(val),
    }
}

fn f_setfd(os: FcntlOs) -> i32 {
    match os {
        FcntlOs::Linux => linux::F_SETFD,
        FcntlOs::FreeBsd => freebsd::F_SETFD,
        FcntlOs::DragonFly => dragonfly::F_SETFD,
        FcntlOs::NetBsd => netbsd::F_SETFD,
        FcntlOs::OpenBsd => openbsd::F_SETFD,
        FcntlOs::Apple => apple::F_SETFD,
        FcntlOs::Other => 2,
    }
}

fn f_setfl(os: FcntlOs) -> i32 {
    match os {
        FcntlOs::Linux => linux::F_SETFL,
        FcntlOs::FreeBsd => freebsd::F_SETFL,
        FcntlOs::DragonFly => dragonfly::F_SETFL,
        FcntlOs::NetBsd => netbsd::F_SETFL,
        FcntlOs::OpenBsd => openbsd::F_SETFL,
        FcntlOs::Apple => apple::F_SETFL,
        FcntlOs::Other => 4,
    }
}

fn f_dupfd(os: FcntlOs) -> i32 {
    match os {
        FcntlOs::Linux => linux::F_DUPFD,
        FcntlOs::FreeBsd => freebsd::F_DUPFD,
        FcntlOs::DragonFly => dragonfly::F_DUPFD,
        FcntlOs::NetBsd => netbsd::F_DUPFD,
        FcntlOs::OpenBsd => openbsd::F_DUPFD,
        FcntlOs::Apple => apple::F_DUPFD,
        FcntlOs::Other => 0,
    }
}

fn f_dupfd_cloexec(os: FcntlOs) -> i32 {
    match os {
        FcntlOs::Linux => linux::F_DUPFD_CLOEXEC,
        FcntlOs::FreeBsd => freebsd::F_DUPFD_CLOEXEC,
        FcntlOs::DragonFly => dragonfly::F_DUPFD_CLOEXEC,
        FcntlOs::NetBsd => netbsd::F_DUPFD_CLOEXEC,
        FcntlOs::OpenBsd => openbsd::F_DUPFD_CLOEXEC,
        FcntlOs::Apple => apple::F_DUPFD_CLOEXEC,
        FcntlOs::Other => 1030,
    }
}

/// For every OS, symbolic command code `cmd: i32` and symbolic integer
/// argument `int_arg: usize` (plus any other `FcntlArg` shape),
/// `F_SETFD`, `F_DUPFD`, `F_DUPFD_CLOEXEC` and any `F_SETFL` whose
/// argument lacks `O_NONBLOCK` never return `FcntlVerdict::Allowed`.
#[kani::proof]
#[kani::unwind(32)]
fn engine_owned_state_is_never_admitted() {
    let os = any_os();
    let cmd: i32 = kani::any();
    let int_arg: usize = kani::any();

    let int_verdict = classify(os, cmd, FcntlArg::Int(int_arg));
    if cmd == f_setfd(os) || cmd == f_dupfd(os) || cmd == f_dupfd_cloexec(os) {
        assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
    }
    if cmd == f_setfl(os)
        && let Some(nonblock) = o_nonblock(os)
        && (int_arg & nonblock) != nonblock
    {
        assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
    }
    if cmd == f_setfl(os)
        && let Some(forbidden) = setfl_forbidden(os)
        && int_arg & forbidden != 0
    {
        assert!(!matches!(int_verdict, FcntlVerdict::Allowed { .. }));
    }

    // Also check every non-integer `FcntlArg` variant: `F_SETFD` and
    // `F_SETFL` without an integer argument never admit `Allowed`.
    let arg = any_arg();
    let verdict = classify(os, cmd, arg);
    if let FcntlVerdict::Allowed { .. } = verdict {
        assert!(os != FcntlOs::Other);
        assert!(cmd != f_setfd(os));
        assert!(cmd != f_dupfd(os));
        assert!(cmd != f_dupfd_cloexec(os));
        if cmd == f_setfl(os) {
            let nonblock = o_nonblock(os).unwrap();
            let forbidden = setfl_forbidden(os).unwrap();
            assert!(matches!(
                arg,
                FcntlArg::Int(flags) if flags & nonblock == nonblock && flags & forbidden == 0
            ));
        }
        // Commands that make the kernel signal for the descriptor.
        let signals = match os {
            FcntlOs::Linux => {
                cmd == linux::F_SETOWN
                    || cmd == linux::F_SETOWN_EX
                    || cmd == linux::F_SETSIG
                    || cmd == linux::F_NOTIFY
                    || cmd == linux::F_SETLEASE
            }
            FcntlOs::FreeBsd => cmd == freebsd::F_SETOWN,
            FcntlOs::DragonFly => cmd == dragonfly::F_SETOWN,
            FcntlOs::NetBsd => cmd == netbsd::F_SETOWN,
            FcntlOs::OpenBsd => cmd == openbsd::F_SETOWN,
            FcntlOs::Apple => cmd == apple::F_SETOWN,
            FcntlOs::Other => false,
        };
        assert!(!signals);
    }
}

/// Blocking lock and sync commands (`F_SETLKW`, `F_OFD_SETLKW`, and
/// Apple disk-sync/allocation controls) always classify as
/// `Allowed { may_block: true, .. }`, never `may_block: false`.
#[kani::proof]
#[kani::unwind(32)]
fn blocking_commands_never_classify_as_nonblocking() {
    let arg = any_arg();

    assert_eq!(
        classify(FcntlOs::Linux, linux::F_SETLKW, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Linux, linux::F_OFD_SETLKW, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(linux::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::FreeBsd, freebsd::F_SETLKW, arg),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(freebsd::FLOCK_SIZE),
            may_block: true,
        }
    );
    assert_eq!(
        classify(FcntlOs::DragonFly, dragonfly::F_SETLKW, arg),
        FcntlVerdict::Allowed {
            shape: FcntlArgShape::ReadPtr(dragonfly::FLOCK_SIZE),
            may_block: true,
        }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_SETLKW, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_OFD_SETLKW, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::ReadPtr(apple::FLOCK_SIZE), may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_FULLFSYNC, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
    );
    assert_eq!(
        classify(FcntlOs::Apple, apple::F_BARRIERFSYNC, arg),
        FcntlVerdict::Allowed { shape: FcntlArgShape::Void, may_block: true }
    );
}

/// No OS command table contains duplicate `cmd` codes.
#[kani::proof]
#[kani::unwind(32)]
fn table_entries_are_unique_per_os() {
    let os = any_os();
    let entries = entries_for(os);
    assert!(entries_unique(entries));

    if !entries.is_empty() {
        let i: usize = kani::any();
        let j: usize = kani::any();
        kani::assume(i < entries.len() && j < entries.len() && i != j);
        assert!(entries[i].cmd != entries[j].cmd);
    }
}

/// For every OS, command, argument and vetting, the submit check admits
/// exactly the calls whose command is in the table, permitted by its
/// guard, with an argument of the entry's direction and at least its
/// length, and reports the entry's `may_block`; a command outside the
/// table only when the caller vouched for it, as able to wait, and
/// otherwise `Unsupported`; anything else is `InvalidInput`.
#[kani::proof]
#[kani::unwind(32)]
fn admitted_calls_fit_the_table() {
    let os = any_os();
    let cmd: i32 = kani::any();
    let arg = any_arg();
    let vetting = if kani::any() { Vetting::Table } else { Vetting::Hazmat };
    match admit(os, cmd, arg, vetting) {
        Ok(may_block) if lookup(os, cmd).is_none() => {
            assert!(vetting == Vetting::Hazmat && may_block);
        }
        Ok(may_block) => {
            let entry = lookup(os, cmd).unwrap();
            assert!(arg_satisfies_shape(arg, entry.shape));
            assert_eq!(may_block, entry.may_block);
            assert!(matches!(classify(os, cmd, arg), FcntlVerdict::Allowed { .. }));
        }
        Err(ErrorKind::Unsupported) => {
            assert!(lookup(os, cmd).is_none() && vetting == Vetting::Table);
        }
        Err(kind) => {
            assert_eq!(kind, ErrorKind::InvalidInput);
            let entry = lookup(os, cmd).unwrap();
            assert!(
                !arg_satisfies_shape(arg, entry.shape)
                    || classify(os, cmd, arg) == FcntlVerdict::GuardedEngineState
            );
        }
    }
}

/// Pointer and scalar argument checks never accept an extent smaller
/// than the table requirement or a read-only buffer for a write shape.
#[kani::proof]
fn arg_check_enforces_direction_and_length() {
    let arg = any_arg();
    let shape_kind: u8 = kani::any();
    let need: usize = kani::any();
    let shape = match shape_kind % 5 {
        0 => FcntlArgShape::Void,
        1 => FcntlArgShape::Int,
        2 => FcntlArgShape::ReadPtr(need),
        3 => FcntlArgShape::WritePtr(need),
        _ => FcntlArgShape::ReadWritePtr(need),
    };

    let ok = arg_satisfies_shape(arg, shape);
    match shape {
        FcntlArgShape::Void => assert_eq!(ok, matches!(arg, FcntlArg::Void)),
        FcntlArgShape::Int => assert_eq!(ok, matches!(arg, FcntlArg::Int(_))),
        FcntlArgShape::ReadPtr(req) => assert_eq!(
            ok,
            matches!(arg, FcntlArg::ReadPtr(len) | FcntlArg::ReadWritePtr(len) if len >= req)
        ),
        FcntlArgShape::WritePtr(req) => assert_eq!(
            ok,
            matches!(arg, FcntlArg::WritePtr(len) | FcntlArg::ReadWritePtr(len) if len >= req)
        ),
        FcntlArgShape::ReadWritePtr(req) => {
            assert_eq!(ok, matches!(arg, FcntlArg::ReadWritePtr(len) if len >= req));
        }
    }
}
