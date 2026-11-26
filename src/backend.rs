//! Which kernel interface can serve which operation.
//!
//! [`OP_BACKEND_TABLE`] is indexed by [`SyscallOpKind`] and answers "which
//! backends are *structurally* able to run this operation". Intersecting a
//! row with the set of backends that are *active* in this process and taking
//! the lowest set bit picks the backend: one array load, one `AND`, one
//! `trailing_zeros`.
//!
//! Bit positions double as priorities (lower is better). That is only sound
//! if the active set contains nothing but backends that have a driver in this
//! build **and** passed their runtime probe; see [`select`].

use bitflags::bitflags;

use crate::num::usize_from;
use crate::op::SyscallOpKind;

flat_enum! {
    /// One execution backend. The discriminant is its bit position in
    /// [`BackendMask`] and its priority (lower wins).
    pub enum Backend {
        /// Runs during `submit`: only operations proven never to block and
        /// to finish in bounded time (small transfers on registered
        /// `/dev/null`, `/dev/zero`, `/dev/full` on Linux, zero-length
        /// timeouts).
        Inline,
        /// Linux `io_uring`: shared submission/completion rings.
        LinuxIoUring,
        /// Linux `epoll`: readiness for sockets, pipes and the special fds.
        LinuxEpoll,
        /// Linux native AIO (`io_submit`): `O_DIRECT` block I/O only.
        LinuxLibaio,
        /// Windows `IoRing` (Windows 11 / Server 2022): batched storage I/O.
        WinIoRing,
        /// Windows Registered I/O: pre-pinned, sockets only.
        WinRio,
        /// Windows I/O completion ports with `OVERLAPPED`.
        WinIocp,
        /// Windows alertable I/O (`ReadFileEx` and APCs).
        WinApc,
        /// Windows event waits (`WaitForMultipleObjects`, at most 64 handles).
        WinEventWait,
        /// Darwin `kqueue`.
        DarwinKqueue,
        /// Darwin Grand Central Dispatch I/O channels.
        DarwinDispatchIo,
        /// Darwin kernel POSIX AIO.
        DarwinPosixAio,
        /// BSD `kqueue`, including `EVFILT_AIO` on FreeBSD.
        BsdKqueue,
        /// FreeBSD kernel AIO (`vfs.aio`).
        BsdKernelAio,
        /// Solaris / illumos event ports.
        SolarisEventPorts,
        /// Solaris `/dev/poll`.
        SolarisDevPoll,
        /// POSIX AIO as provided by libc (a thread pool on glibc).
        PosixAio,
        /// `poll` / `ppoll`.
        PosixPoll,
        /// `select` / `pselect`.
        PosixSelect,
        /// Signal-driven I/O (`SIGIO`).
        PosixSigio,
        /// Rayon's global pool (`rayon` feature): parallel CPU work on
        /// memory the engine holds, which it declines to the blocking pool
        /// when it cannot split it.
        CpuBound,
        /// User-space pool of blocking worker threads.
        BlockingPool,
    }
}

// Every backend needs its own bit in `BackendMask`.
const _: () = assert!(Backend::COUNT <= 32, "a backend needs a bit in a u32");

impl Backend {
    /// This backend as a one-bit mask.
    #[must_use]
    #[expect(
        clippy::as_conversions,
        reason = "widening u8 -> u32 in a const fn, where `From` is unavailable"
    )]
    pub const fn mask(self) -> BackendMask {
        // `COUNT <= 32` (asserted above), so the shift is in range.
        match 1_u32.checked_shl(self.discriminant() as u32) {
            Some(bit) => BackendMask::from_bits_retain(bit),
            None => BackendMask::empty(),
        }
    }
}

bitflags! {
    /// A set of [`Backend`]s.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct BackendMask: u32 {
        /// See [`Backend::Inline`].
        const INLINE = Backend::Inline.mask().bits();
        /// See [`Backend::LinuxIoUring`].
        const LINUX_IO_URING = Backend::LinuxIoUring.mask().bits();
        /// See [`Backend::LinuxEpoll`].
        const LINUX_EPOLL = Backend::LinuxEpoll.mask().bits();
        /// See [`Backend::LinuxLibaio`].
        const LINUX_LIBAIO = Backend::LinuxLibaio.mask().bits();
        /// See [`Backend::WinIoRing`].
        const WIN_IORING = Backend::WinIoRing.mask().bits();
        /// See [`Backend::WinRio`].
        const WIN_RIO = Backend::WinRio.mask().bits();
        /// See [`Backend::WinIocp`].
        const WIN_IOCP = Backend::WinIocp.mask().bits();
        /// See [`Backend::WinApc`].
        const WIN_APC = Backend::WinApc.mask().bits();
        /// See [`Backend::WinEventWait`].
        const WIN_EVENT_WAIT = Backend::WinEventWait.mask().bits();
        /// See [`Backend::DarwinKqueue`].
        const DARWIN_KQUEUE = Backend::DarwinKqueue.mask().bits();
        /// See [`Backend::DarwinDispatchIo`].
        const DARWIN_DISPATCH_IO = Backend::DarwinDispatchIo.mask().bits();
        /// See [`Backend::DarwinPosixAio`].
        const DARWIN_POSIX_AIO = Backend::DarwinPosixAio.mask().bits();
        /// See [`Backend::BsdKqueue`].
        const BSD_KQUEUE = Backend::BsdKqueue.mask().bits();
        /// See [`Backend::BsdKernelAio`].
        const BSD_KERNEL_AIO = Backend::BsdKernelAio.mask().bits();
        /// See [`Backend::SolarisEventPorts`].
        const SOLARIS_EVENT_PORTS = Backend::SolarisEventPorts.mask().bits();
        /// See [`Backend::SolarisDevPoll`].
        const SOLARIS_DEVPOLL = Backend::SolarisDevPoll.mask().bits();
        /// See [`Backend::PosixAio`].
        const POSIX_AIO = Backend::PosixAio.mask().bits();
        /// See [`Backend::PosixPoll`].
        const POSIX_POLL = Backend::PosixPoll.mask().bits();
        /// See [`Backend::PosixSelect`].
        const POSIX_SELECT = Backend::PosixSelect.mask().bits();
        /// See [`Backend::PosixSigio`].
        const POSIX_SIGIO = Backend::PosixSigio.mask().bits();
        /// See [`Backend::CpuBound`].
        const CPU_BOUND = Backend::CpuBound.mask().bits();
        /// See [`Backend::BlockingPool`].
        const BLOCKING_POOL = Backend::BlockingPool.mask().bits();

        /// Readiness pollers that can drive a reactor-to-proactor adapter.
        const ALL_READINESS = Self::LINUX_EPOLL.bits()
            | Self::DARWIN_KQUEUE.bits()
            | Self::BSD_KQUEUE.bits()
            | Self::SOLARIS_EVENT_PORTS.bits()
            | Self::SOLARIS_DEVPOLL.bits()
            | Self::POSIX_POLL.bits()
            | Self::POSIX_SELECT.bits()
            | Self::POSIX_SIGIO.bits();

        /// Backends that can transfer file data without blocking the caller.
        const FILE_DATA = Self::LINUX_IO_URING.bits()
            | Self::WIN_IORING.bits()
            | Self::WIN_IOCP.bits()
            | Self::WIN_APC.bits()
            | Self::DARWIN_DISPATCH_IO.bits()
            | Self::DARWIN_POSIX_AIO.bits()
            | Self::BSD_KERNEL_AIO.bits()
            | Self::POSIX_AIO.bits()
            | Self::BLOCKING_POOL.bits();

        /// Backends that accept pre-registered, pinned buffers.
        const REGISTERED_BUF = Self::LINUX_IO_URING.bits()
            | Self::WIN_IORING.bits()
            | Self::WIN_RIO.bits();
    }
}

impl BackendMask {
    /// Backends this build of the crate has a driver for. Whether one of
    /// them actually works in this process is decided by its runtime probe.
    pub const IMPLEMENTED: Self = {
        let primary = if cfg!(target_os = "linux") {
            Self::LINUX_IO_URING.union(Self::LINUX_EPOLL)
        } else if cfg!(target_vendor = "apple") {
            Self::DARWIN_KQUEUE
        } else if cfg!(kqueue) {
            Self::BSD_KQUEUE
        } else if cfg!(windows) {
            Self::WIN_IOCP
        } else {
            Self::empty()
        };
        let cpu = if cfg!(feature = "rayon") { Self::CPU_BOUND } else { Self::empty() };
        primary.union(Self::INLINE).union(cpu).union(Self::BLOCKING_POOL)
    };

    /// Backends that run beside the primary: `Inline`, `CpuBound` and the
    /// blocking pool. None owns the engine's wait.
    pub const AUXILIARY: Self = Self::INLINE.union(Self::CPU_BOUND).union(Self::BLOCKING_POOL);

    /// Backends that own the engine's wait: at most one of them is active.
    pub const PRIMARY: Self = Self::all().difference(Self::AUXILIARY);
}

/// The kinds a [`SyscallOp::Transfer`](crate::op::SyscallOp::Transfer)
/// lowers to: it is routed as the one its endpoints pick.
pub const TRANSFER_ROUTES: [SyscallOpKind; 7] = [
    SyscallOpKind::Read,
    SyscallOpKind::Write,
    SyscallOpKind::Recv,
    SyscallOpKind::Send,
    SyscallOpKind::Splice,
    SyscallOpKind::CopyFileRange,
    SyscallOpKind::MemCopy,
];

/// The backends structurally able to execute `kind`.
///
/// "Able" means for at least some targets. A backend may still decline a
/// particular target at submission (a readiness poller declines regular
/// files, the blocking pool declines descriptors that can block
/// indefinitely), in which case the next backend in priority order is tried.
#[must_use]
#[allow(
    clippy::too_many_lines,
    clippy::match_same_arms,
    reason = "one row per operation kind, grouped by domain"
)]
pub const fn capable(kind: SyscallOpKind) -> BackendMask {
    use BackendMask as B;
    use SyscallOpKind as K;

    const NET: BackendMask = B::LINUX_IO_URING
        .union(B::WIN_IOCP)
        .union(B::WIN_APC)
        .union(B::WIN_EVENT_WAIT)
        .union(B::ALL_READINESS);
    const URING_OR_POOL: BackendMask = B::LINUX_IO_URING.union(B::BLOCKING_POOL);

    match kind {
        // File and storage data.
        // Readiness pollers serve pollable descriptors (pipes, sockets,
        // terminals) by attempting the transfer without waiting once ready.
        // `Inline` takes the proven never-blocking devices.
        K::Read | K::Write => B::FILE_DATA.union(B::ALL_READINESS).union(B::INLINE),
        K::ReadFixed | K::WriteFixed => URING_OR_POOL.union(B::WIN_IORING),
        K::Readv | K::Writev => URING_OR_POOL.union(B::ALL_READINESS),
        K::ReadvFixed | K::WritevFixed => URING_OR_POOL,
        // libaio only works for O_DIRECT, so it appears only here.
        K::ReadDirect | K::WriteDirect | K::ReadvDirect | K::WritevDirect => {
            B::FILE_DATA.union(B::LINUX_LIBAIO)
        }
        K::FsSync => B::LINUX_IO_URING
            .union(B::WIN_IORING)
            .union(B::WIN_IOCP)
            .union(B::DARWIN_POSIX_AIO)
            .union(B::BSD_KERNEL_AIO)
            .union(B::POSIX_AIO)
            .union(B::BLOCKING_POOL),
        K::Fallocate => URING_OR_POOL,
        // io_uring has no fcntl opcode. A command that cannot wait runs
        // during `submit`; one that can only on the pool, behind Q11.
        K::RawFcntl => B::INLINE.union(B::BLOCKING_POOL),
        // Unix ioctl uses the pool behind Q11. Windows uses overlapped I/O.
        K::RawIoctl => B::WIN_IOCP.union(B::BLOCKING_POOL),
        // `IORING_OP_URING_CMD`: io_uring only.
        K::RawUringCmd => B::LINUX_IO_URING,

        // Namespace and metadata: only io_uring is async, everything else
        // blocks in path resolution.
        K::OpenAt | K::Close | K::Statx | K::UnlinkAt | K::RenameAt | K::MkdirAt => URING_OR_POOL,
        K::WatchVnode => B::LINUX_IO_URING
            .union(B::LINUX_EPOLL) // inotify / fanotify fd
            .union(B::WIN_IOCP) // ReadDirectoryChangesW
            .union(B::DARWIN_KQUEUE) // EVFILT_VNODE
            .union(B::BSD_KQUEUE) // EVFILT_VNODE
            .union(B::SOLARIS_EVENT_PORTS), // PORT_SOURCE_FILE

        // Networking.
        // `Inline` creates the sockets that come with a setup.
        K::Socket => URING_OR_POOL.union(B::INLINE),
        K::Accept | K::AcceptMultishot | K::Connect => NET,
        // `bind` and `listen` on an IP or Unix-domain socket never wait,
        // so `Inline` runs them, except a bind that creates a socket file,
        // which the pool runs; `IORING_OP_BIND` and `IORING_OP_LISTEN`
        // (Linux 6.11) are planned, for the sockets `Inline` declines.
        K::Bind => B::INLINE.union(B::LINUX_IO_URING).union(B::BLOCKING_POOL),
        K::Listen => B::INLINE.union(B::LINUX_IO_URING),
        K::Send | K::Recv | K::RecvMultishot => NET.union(B::WIN_RIO),
        K::SendMsg | K::RecvMsg => NET,
        K::SendZeroCopy => URING_OR_POOL // SEND_ZC
            .union(B::WIN_RIO) // RIOSend
            .union(B::WIN_IOCP), // TransmitFile / TransmitPackets
        K::SendMsgZeroCopy => B::LINUX_IO_URING,
        K::SendHandles => B::LINUX_EPOLL.union(B::DARWIN_KQUEUE).union(B::BSD_KQUEUE),
        K::RecvHandles => B::LINUX_EPOLL.union(B::BSD_KQUEUE),
        K::RecvZeroCopy => URING_OR_POOL.union(B::WIN_RIO),
        K::Shutdown => URING_OR_POOL.union(B::WIN_IOCP),

        // Pipes and IPC.
        K::Splice | K::Tee => URING_OR_POOL.union(B::LINUX_EPOLL),
        // io_uring has no opcode for it, and it only takes regular files,
        // so it never waits on a peer.
        K::CopyFileRange => B::BLOCKING_POOL,
        // A CPU copy between two buffers: small ones during `submit`,
        // larger ones on rayon's threads, or the pool's without `rayon`,
        // so the engine's own never stalls.
        K::MemCopy => B::INLINE.union(B::CPU_BOUND).union(B::BLOCKING_POOL),
        // Lowered to one of these at submit, and routed as that one.
        K::Transfer => {
            let mut mask = B::empty();
            let mut rest = TRANSFER_ROUTES.as_slice();
            while let [route, tail @ ..] = rest {
                mask = mask.union(capable(*route));
                rest = tail;
            }
            mask
        }
        K::MsgRing => B::LINUX_IO_URING // IORING_OP_MSG_RING
            .union(B::LINUX_EPOLL) // eventfd
            .union(B::WIN_IOCP) // PostQueuedCompletionStatus
            .union(B::DARWIN_KQUEUE) // EVFILT_USER
            .union(B::BSD_KQUEUE) // EVFILT_USER
            .union(B::SOLARIS_EVENT_PORTS), // port_send

        // Timers, signals and synchronisation.
        K::Timeout => B::INLINE // zero duration only
            .union(B::LINUX_IO_URING) // IORING_OP_TIMEOUT, no fd
            .union(B::LINUX_EPOLL) // timer queue driving the wait timeout, no fd
            .union(B::WIN_IOCP) // timer queue driving the wait timeout
            .union(B::DARWIN_KQUEUE) // EVFILT_TIMER
            .union(B::BSD_KQUEUE) // EVFILT_TIMER
            .union(B::SOLARIS_EVENT_PORTS), // PORT_SOURCE_TIMER
        K::LinkTimeout => B::LINUX_IO_URING,
        // Memory: IORING_OP_MADVISE, or madvise(2) on a worker.
        K::MemAdvise => URING_OR_POOL,
        // mprotect(2) and madvise(2), or VirtualAlloc/VirtualFree, on a
        // worker: no ring has an opcode for changing protection, and the
        // calls take the address-space lock, so not `Inline`.
        K::VmCommit | K::VmDecommit => B::BLOCKING_POOL,
        // mmap(2) and mremap(2) on a worker, for the same reasons.
        K::MemMap | K::MemUnmap => B::BLOCKING_POOL,
        K::SignalWait => B::LINUX_IO_URING // read on a signalfd
            .union(B::LINUX_EPOLL) // signalfd
            .union(B::WIN_IOCP) // console handler posting to the port
            .union(B::DARWIN_KQUEUE) // EVFILT_SIGNAL
            .union(B::BSD_KQUEUE), // EVFILT_SIGNAL
        K::FutexWait | K::FutexWake => URING_OR_POOL,
        // Every backend that has a way to stop an accepted operation:
        // kernel cancellation, deregistering an unexecuted readiness
        // attempt, or withdrawing a job that no worker has started.
        K::AsyncCancel => B::LINUX_IO_URING
            .union(B::LINUX_LIBAIO)
            .union(B::WIN_IORING)
            .union(B::WIN_IOCP)
            .union(B::DARWIN_POSIX_AIO)
            .union(B::BSD_KERNEL_AIO)
            .union(B::POSIX_AIO)
            .union(B::ALL_READINESS)
            .union(B::BLOCKING_POOL),

        // Windows has an asynchronous, cancellable resolver
        // (`GetAddrInfoExW`); elsewhere only the pool resolves (Q5).
        K::ResolveDns => B::WIN_IOCP.union(B::BLOCKING_POOL),
    }
}

/// [`capable`] for every operation kind, indexed by
/// [`SyscallOpKind::index`].
#[expect(
    clippy::indexing_slicing,
    reason = "const evaluation: an out-of-bounds index is a build error"
)]
pub const OP_BACKEND_TABLE: [BackendMask; SyscallOpKind::COUNT] = {
    let mut table = [BackendMask::empty(); SyscallOpKind::COUNT];
    let mut i = 0;
    while i < SyscallOpKind::COUNT {
        table[i] = capable(SyscallOpKind::ALL[i]);
        i += 1;
    }
    table
};

// Every operation kind has at least one backend that can run it.
#[expect(
    clippy::indexing_slicing,
    reason = "const evaluation: an out-of-bounds index is a build error"
)]
const _: () = {
    let mut i = 0;
    while i < SyscallOpKind::COUNT {
        assert!(!OP_BACKEND_TABLE[i].is_empty(), "an operation kind has no backend");
        i += 1;
    }
};

/// The backends in `active` that can execute `kind`, best first.
pub const fn candidates(kind: SyscallOpKind, active: BackendMask) -> Candidates {
    Candidates(kind.pick(&OP_BACKEND_TABLE).intersection(active).bits())
}

/// Iterator returned by [`candidates`].
#[derive(Debug, Clone)]
#[must_use]
pub struct Candidates(u32);

impl Iterator for Candidates {
    type Item = Backend;

    fn next(&mut self) -> Option<Backend> {
        let index = self.0.lowest_one()?;
        self.0 ^= self.0.isolate_lowest_one();
        Backend::from_index(usize_from(index))
    }
}

/// Picks the highest-priority backend in `active` that can execute `kind`,
/// or `None` if there is none.
///
/// `active` must contain only backends that are implemented in this build
/// and passed their runtime probe. Listing a backend that is merely present
/// on the operating system would let it shadow lower-priority backends that
/// actually work.
#[must_use]
pub const fn select(kind: SyscallOpKind, active: BackendMask) -> Option<Backend> {
    let viable = kind.pick(&OP_BACKEND_TABLE).intersection(active).bits();
    match viable.lowest_one() {
        Some(index) => Backend::from_index(usize_from(index)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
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

        let seccomp_linux = B::LINUX_EPOLL | B::LINUX_LIBAIO | B::POSIX_AIO | B::BLOCKING_POOL;
        assert_eq!(select(SyscallOpKind::ReadDirect, seccomp_linux), Some(Backend::LinuxLibaio));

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
        assert!(
            BackendMask::IMPLEMENTED.contains(BackendMask::INLINE | BackendMask::BLOCKING_POOL)
        );
        assert!(!BackendMask::PRIMARY.intersects(BackendMask::AUXILIARY));
        assert_eq!(BackendMask::PRIMARY | BackendMask::AUXILIARY, BackendMask::all());
        if cfg!(target_os = "linux") {
            assert_eq!(primaries, BackendMask::LINUX_IO_URING | BackendMask::LINUX_EPOLL);
        } else {
            assert!(primaries.bits().count_ones() <= 1);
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
    /// opcode for, and copies between buffers, which the CPU makes.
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
                    | K::SendHandles
                    | K::RecvHandles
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
            let expected = matches!(kind, SyscallOpKind::MemCopy | SyscallOpKind::Transfer);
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
        // is io_uring's only.
        assert_eq!(
            unroutable(B::LINUX_IO_URING | B::BLOCKING_POOL | B::INLINE),
            [K::SendHandles, K::RecvHandles]
        );
        assert_eq!(
            unroutable(B::LINUX_EPOLL | B::BLOCKING_POOL | B::INLINE),
            [K::SendMsgZeroCopy, K::LinkTimeout, K::RawUringCmd]
        );
        assert_eq!(
            unroutable(B::WIN_IOCP | B::BLOCKING_POOL | B::INLINE),
            [K::SendMsgZeroCopy, K::SendHandles, K::RecvHandles, K::LinkTimeout, K::RawUringCmd]
        );
        assert_eq!(
            unroutable(B::WIN_IORING | B::WIN_RIO | B::WIN_IOCP | B::BLOCKING_POOL | B::INLINE),
            [K::SendMsgZeroCopy, K::SendHandles, K::RecvHandles, K::LinkTimeout, K::RawUringCmd]
        );
        assert_eq!(
            unroutable(B::DARWIN_KQUEUE | B::BLOCKING_POOL | B::INLINE),
            [K::SendMsgZeroCopy, K::RecvHandles, K::LinkTimeout, K::RawUringCmd]
        );
        // Without it, nothing sets up a socket on a readiness primary.
        assert_eq!(
            unroutable(B::LINUX_EPOLL | B::BLOCKING_POOL),
            [K::Listen, K::SendMsgZeroCopy, K::LinkTimeout, K::RawUringCmd]
        );
        // The pool alone: data transfer, metadata and DNS, but nothing that
        // needs a poller or a kernel timer.
        assert_eq!(
            unroutable(B::BLOCKING_POOL),
            [
                K::WatchVnode,
                K::Accept,
                K::AcceptMultishot,
                K::Connect,
                K::Listen,
                K::Send,
                K::SendMsg,
                K::Recv,
                K::RecvMsg,
                K::RecvMultishot,
                K::SendMsgZeroCopy,
                K::SendHandles,
                K::RecvHandles,
                K::MsgRing,
                K::Timeout,
                K::LinkTimeout,
                K::SignalWait,
                K::RawUringCmd,
            ]
        );
        assert_eq!(
            unroutable(B::BSD_KQUEUE | B::BSD_KERNEL_AIO | B::BLOCKING_POOL | B::INLINE),
            [K::SendMsgZeroCopy, K::LinkTimeout, K::RawUringCmd]
        );
        // `Inline` gives the pool zero-length timeouts and `bind` and
        // `listen`, nothing else new.
        assert_eq!(
            unroutable(B::INLINE | B::BLOCKING_POOL),
            [
                K::WatchVnode,
                K::Accept,
                K::AcceptMultishot,
                K::Connect,
                K::Send,
                K::SendMsg,
                K::Recv,
                K::RecvMsg,
                K::RecvMultishot,
                K::SendMsgZeroCopy,
                K::SendHandles,
                K::RecvHandles,
                K::MsgRing,
                K::LinkTimeout,
                K::SignalWait,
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
}
