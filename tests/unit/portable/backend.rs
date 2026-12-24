use super::*;

#[test]
fn mask_and_enum_agree() {
    let mut union = BackendMask::empty();
    for backend in Backend::ALL {
        assert_eq!(backend.mask().bits().count_ones(), 1);
        assert!(BackendMask::all().contains(backend.mask()), "{backend:?} has no flag");
        union |= backend.mask();
    }
    assert_eq!(union, BackendMask::all());
    assert_eq!(usize_from(BackendMask::all().bits().count_ones()), Backend::COUNT);
}

#[test]
fn no_row_is_empty() {
    for kind in SyscallOpKind::ALL {
        assert!(!OP_BACKEND_TABLE[kind.index()].is_empty(), "{kind:?}");
    }
}

/// Two resolution traces: `libaio` behind a seccomp filter that blocks
/// `io_uring`, and a path operation on Windows 11.
#[test]
fn documented_traces() {
    use BackendMask as B;

    let seccomp_linux = B::LINUX_EPOLL | B::LINUX_LIBAIO | B::BLOCKING_POOL;
    assert_eq!(select(SyscallOpKind::ReadDirect, seccomp_linux), Some(Backend::LinuxLibaio));
    let linux_secondary = B::LINUX_EPOLL | B::LINUX_LIBAIO | B::BLOCKING_POOL;
    assert_eq!(select(SyscallOpKind::ReadvDirect, linux_secondary), Some(Backend::BlockingPool));

    let windows_11 = B::WIN_IORING | B::WIN_RIO | B::WIN_IOCP | B::BLOCKING_POOL;
    assert_eq!(select(SyscallOpKind::OpenAt, windows_11), Some(Backend::BlockingPool));
}

#[test]
fn candidates_come_best_first() {
    use BackendMask as B;
    let active = B::LINUX_EPOLL | B::LINUX_IO_URING | B::BLOCKING_POOL;
    let order: heapless::Vec<_, { Backend::COUNT }> =
        candidates(SyscallOpKind::Read, active).collect();
    assert_eq!(order, [Backend::LinuxIoUring, Backend::LinuxEpoll, Backend::BlockingPool]);
    assert_eq!(candidates(SyscallOpKind::Read, B::empty()).count(), 0);
}

#[test]
fn implemented_backends_are_one_kind_of_primary_plus_the_auxiliaries() {
    let primaries = BackendMask::IMPLEMENTED & BackendMask::PRIMARY;
    assert!(BackendMask::IMPLEMENTED.contains(BackendMask::INLINE | BackendMask::BLOCKING_POOL));
    assert!(!BackendMask::PRIMARY.intersects(BackendMask::AUXILIARY));
    assert_eq!(BackendMask::PRIMARY | BackendMask::AUXILIARY, BackendMask::all());
    if cfg!(target_os = "linux") {
        assert_eq!(
            primaries,
            BackendMask::LINUX_IO_URING
                | BackendMask::LINUX_EPOLL
                | BackendMask::LINUX_LIBAIO
                | BackendMask::POSIX_POLL
        );
    } else if cfg!(target_os = "freebsd") {
        assert_eq!(
            primaries,
            BackendMask::BSD_KQUEUE | BackendMask::BSD_KERNEL_AIO | BackendMask::POSIX_POLL
        );
    } else if cfg!(target_os = "macos") {
        assert_eq!(
            primaries,
            BackendMask::DARWIN_KQUEUE | BackendMask::DARWIN_POSIX_AIO | BackendMask::POSIX_POLL
        );
    } else if cfg!(windows) {
        assert_eq!(
            primaries,
            BackendMask::WIN_IOCP
                | BackendMask::WIN_IORING
                | BackendMask::WIN_RIO
                | BackendMask::WIN_APC
        );
    } else {
        assert!(
            (primaries - BackendMask::POSIX_POLL - BackendMask::SOLARIS_DEVPOLL)
                .bits()
                .count_ones()
                <= 1
        );
    }
}

#[test]
fn nothing_active_selects_nothing() {
    for kind in SyscallOpKind::ALL {
        assert_eq!(select(kind, BackendMask::empty()), None);
    }
}

/// With `io_uring` active, it serves everything except DNS, file-range
/// copies, `fcntl(2)` and changing a reservation's protection, which it has no
/// opcode for, memory copies and typed socket options.
#[test]
fn io_uring_only() {
    use SyscallOpKind as K;
    for kind in SyscallOpKind::ALL {
        let other_backends = matches!(
            kind,
            K::ResolveDns
                | K::CopyFileRange
                | K::MemCopy
                | K::VmCommit
                | K::VmDecommit
                | K::MemMap
                | K::MemUnmap
                | K::RawFcntl
                | K::RawIoctl
                | K::SetOption
                | K::AeadEncrypt
                | K::AeadDecrypt
                | K::Hash
                | K::Compress
                | K::Decompress
                | K::Checksum
                | K::Mac
                | K::Kdf
                | K::Sign
                | K::Verify
                | K::KeyExchange
                | K::AsymmetricSeal
                | K::AsymmetricOpen
                | K::LockFile
                | K::UnlockFile
                | K::SerialControl
                | K::SerialDrain
                | K::SerialWait
                | K::Offload
                | K::I2cControl
                | K::PipeConnect
                | K::PipeDisconnect
                | K::Spawn
        );
        let expected = (!other_backends).then_some(Backend::LinuxIoUring);
        assert_eq!(select(kind, BackendMask::LINUX_IO_URING), expected, "{kind:?}");
    }
}

/// Windows resolves names on its port before the pool.
#[test]
fn name_lookups_prefer_the_completion_port() {
    let both = BackendMask::WIN_IOCP.union(BackendMask::BLOCKING_POOL);
    assert_eq!(select(SyscallOpKind::ResolveDns, both), Some(Backend::WinIocp));
    assert_eq!(
        select(SyscallOpKind::ResolveDns, BackendMask::BLOCKING_POOL),
        Some(Backend::BlockingPool)
    );
}

/// A large copy goes to rayon before the blocking pool, and to the
/// pool without it; nothing else is offered to `CpuBound`.
#[test]
fn copies_prefer_cpu_bound_to_the_pool() {
    use BackendMask as B;
    let both = B::CPU_BOUND | B::BLOCKING_POOL;
    let order: heapless::Vec<_, { Backend::COUNT }> =
        candidates(SyscallOpKind::MemCopy, both).collect();
    assert_eq!(order, [Backend::CpuBound, Backend::BlockingPool]);
    assert_eq!(select(SyscallOpKind::MemCopy, B::BLOCKING_POOL), Some(Backend::BlockingPool));
    for kind in SyscallOpKind::ALL {
        let expected = matches!(
            kind,
            SyscallOpKind::MemCopy
                | SyscallOpKind::Transfer
                | SyscallOpKind::AeadEncrypt
                | SyscallOpKind::AeadDecrypt
                | SyscallOpKind::Hash
                | SyscallOpKind::Compress
                | SyscallOpKind::Decompress
                | SyscallOpKind::Checksum
                | SyscallOpKind::Mac
                | SyscallOpKind::Kdf
                | SyscallOpKind::Sign
                | SyscallOpKind::Verify
                | SyscallOpKind::KeyExchange
                | SyscallOpKind::AsymmetricSeal
                | SyscallOpKind::AsymmetricOpen
                | SyscallOpKind::Offload
        );
        assert_eq!(capable(kind).contains(B::CPU_BOUND), expected, "{kind:?}");
    }
}

/// Realistic fully-built active sets: every operation that has no route
/// is listed here explicitly, so a table edit that strands one fails.
#[test]
fn unroutable_operations_are_known() {
    use BackendMask as B;
    use SyscallOpKind as K;

    let unroutable = |active: BackendMask| -> heapless::Vec<K, { K::COUNT }> {
        K::ALL.into_iter().filter(|&kind| select(kind, active).is_none()).collect()
    };

    // `Inline` is active unless the caller forbids it. `RawUringCmd`
    // is io_uring's only and `PipeConnect` the completion port's.
    assert_eq!(unroutable(B::LINUX_IO_URING | B::BLOCKING_POOL | B::INLINE), [K::PipeConnect]);
    assert_eq!(
        unroutable(B::LINUX_EPOLL | B::BLOCKING_POOL | B::INLINE),
        [K::SendMsgZeroCopy, K::PipeConnect, K::LinkTimeout, K::RawUringCmd]
    );
    assert_eq!(
        unroutable(B::WIN_IOCP | B::BLOCKING_POOL | B::INLINE),
        [K::SendMsgZeroCopy, K::LinkTimeout, K::RawUringCmd]
    );
    assert_eq!(
        unroutable(B::WIN_IORING | B::WIN_RIO | B::WIN_IOCP | B::BLOCKING_POOL | B::INLINE),
        [K::SendMsgZeroCopy, K::LinkTimeout, K::RawUringCmd]
    );
    assert_eq!(
        unroutable(B::DARWIN_KQUEUE | B::BLOCKING_POOL | B::INLINE),
        [K::SendMsgZeroCopy, K::PipeConnect, K::LinkTimeout, K::RawUringCmd]
    );
    // Without it, nothing sets up a socket on a readiness primary.
    assert_eq!(
        unroutable(B::LINUX_EPOLL | B::BLOCKING_POOL),
        [
            K::UnlockFile,
            K::SerialControl,
            K::Listen,
            K::SendMsgZeroCopy,
            K::PipeConnect,
            K::PipeDisconnect,
            K::LinkTimeout,
            K::RawUringCmd,
            K::SetOption,
        ]
    );
    // The pool alone includes opt-in peer and timer routes.
    // Multishot and primary-only mechanisms remain unroutable.
    assert_eq!(
        unroutable(B::BLOCKING_POOL),
        [
            K::UnlockFile,
            K::SerialControl,
            K::WatchVnode,
            K::AcceptMultishot,
            K::Listen,
            K::RecvMultishot,
            K::ReadMultishot,
            K::SendMsgZeroCopy,
            K::PipeConnect,
            K::PipeDisconnect,
            K::LinkTimeout,
            K::SignalWait,
            K::WaitChild,
            K::RawUringCmd,
            K::SetOption,
        ]
    );
    assert_eq!(
        unroutable(B::BSD_KQUEUE | B::BSD_KERNEL_AIO | B::BLOCKING_POOL | B::INLINE),
        [K::SendMsgZeroCopy, K::PipeConnect, K::LinkTimeout, K::RawUringCmd]
    );
    // `Inline` gives the pool zero-length timeouts and `bind` and
    // `listen` and typed socket options.
    assert_eq!(
        unroutable(B::INLINE | B::BLOCKING_POOL),
        [
            K::WatchVnode,
            K::AcceptMultishot,
            K::RecvMultishot,
            K::ReadMultishot,
            K::SendMsgZeroCopy,
            K::PipeConnect,
            K::LinkTimeout,
            K::SignalWait,
            K::WaitChild,
            K::RawUringCmd,
        ]
    );
}

/// Priority follows bit order: lower bit wins.
#[test]
fn lower_bit_wins() {
    use BackendMask as B;
    let linux = B::INLINE | B::LINUX_IO_URING | B::BLOCKING_POOL;
    assert_eq!(select(SyscallOpKind::Read, linux), Some(Backend::Inline));
    assert_eq!(select(SyscallOpKind::FsSync, linux), Some(Backend::LinuxIoUring));
    assert_eq!(select(SyscallOpKind::Send, B::WIN_RIO | B::WIN_IOCP), Some(Backend::WinRio));
    assert_eq!(
        select(SyscallOpKind::Read, B::BSD_KERNEL_AIO | B::BLOCKING_POOL),
        Some(Backend::BsdKernelAio)
    );
}
