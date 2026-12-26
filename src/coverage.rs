//! What each backend does with each operation kind: natively, behind an
//! opt-in, not yet, or not at all.
//!
//! [`COVERAGE`] is the classification `AGENTS.md` §18 asks for: one
//! [`Cell`] per operation kind and backend. Routing does not read it;
//! [`OP_BACKEND_TABLE`](crate::backend::OP_BACKEND_TABLE) still decides
//! which backends are offered an operation. The two are tied by `const`
//! assertions below, and the drivers' own `supports` answers are read from
//! [`native`], so a driver cannot take a kind this table does not list.
//! `docs/coverage.md` shows the table as a matrix, and a test keeps the
//! two in step.

use crate::backend::{Backend, TRANSFER_ROUTES, capable};
use crate::op::SyscallOpKind;

/// How far an opt-in route departs from the contract (`AGENTS.md` §18).
/// Later tiers are worse: `T1 < T2 < T3 < T4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OptInTier {
    /// Gives up a named promise other than memory safety; a `Quirks` flag.
    T1,
    /// Unsafe by construction: an `unsafe fn` whose caller keeps a stated
    /// obligation.
    T2,
    /// Hazmat: rests on a claim nothing in charon can verify;
    /// `--cfg charon_hazmat`.
    T3,
    /// Provably unsound because of an operating-system defect, kept for
    /// reporting it; `--cfg charon_unsound`.
    T4,
}

/// Whether something described here exists in code yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// In this crate and tested.
    Built,
    /// Decided, not written; until it is, the route is refused.
    Planned,
}

/// What a backend does with an operation kind when no opt-in is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    /// A driver in this crate runs it and keeps the whole contract, for
    /// the targets it accepts (it may decline others to the next backend).
    Native,
    /// The backend has a mechanism for it, but charon has not built it.
    Planned,
    /// The backend has a mechanism, but every route through it gives up a
    /// promise, so charon refuses it unless the caller takes the opt-in
    /// in [`Cell::opt_in`], which such a cell always has (the pool and
    /// sockets, a copying send for a zero-copy one).
    Refused,
    /// The backend has no mechanism for it, with or without an opt-in.
    Absent,
}

/// The worst opt-in tier that reaches past a cell's [`Route`], and whether
/// it is built. The opt-ins themselves are listed in `docs/quirks.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OptIn {
    /// The worst tier among the cell's opt-ins.
    pub tier: OptInTier,
    /// Whether that worst opt-in exists in code.
    pub status: Status,
}

/// One operation kind on one backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cell {
    /// What happens without an opt-in.
    pub route: Route,
    /// The worst opt-in that goes further, if any: other inputs on a
    /// native route, or a route where there is none by default.
    pub opt_in: Option<OptIn>,
}

/// The operating systems whose drivers differ in what they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Os {
    /// Linux.
    Linux,
    /// macOS and the other Apple systems.
    Apple,
    /// FreeBSD, NetBSD, OpenBSD and DragonFly (the `kqueue` builds that are not Apple).
    Bsd,
    /// Windows.
    Windows,
    /// illumos and Oracle Solaris (64-bit, the event-port builds).
    Solaris,
    /// Redox OS.
    Redox,
    /// Anything else: no primary driver, only `Inline` and the pool.
    Other,
}

impl Os {
    /// The system this crate is built for.
    pub const CURRENT: Self = if cfg!(target_os = "linux") {
        Self::Linux
    } else if cfg!(target_vendor = "apple") {
        Self::Apple
    } else if cfg!(kqueue) {
        Self::Bsd
    } else if cfg!(windows) {
        Self::Windows
    } else if cfg!(event_ports) {
        Self::Solaris
    } else if cfg!(target_os = "redox") {
        Self::Redox
    } else {
        Self::Other
    };

    /// Whether this is a Unix system. `Other` is decided by the build, as
    /// the pool's path operations are.
    const fn is_unix(self) -> bool {
        match self {
            Self::Linux | Self::Apple | Self::Bsd | Self::Solaris | Self::Redox => true,
            Self::Windows => false,
            Self::Other => cfg!(unix),
        }
    }
}

/// A set of operation kinds, one bit per [`SyscallOpKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KindSet(u128);

// Every kind needs its own bit.
const _: () = assert!(SyscallOpKind::COUNT <= 128, "a kind needs a bit in a u128");

impl KindSet {
    /// No kinds.
    pub const EMPTY: Self = Self(0);

    /// The set holding exactly `kinds`.
    #[must_use]
    pub const fn of(kinds: &[SyscallOpKind]) -> Self {
        let mut bits = 0_u128;
        let mut rest = kinds;
        while let [kind, tail @ ..] = rest {
            bits |= Self::bit(*kind);
            rest = tail;
        }
        Self(bits)
    }

    /// Whether `kind` is in the set.
    #[must_use]
    pub const fn contains(self, kind: SyscallOpKind) -> bool {
        self.0 & Self::bit(kind) != 0
    }

    /// Every kind in either set.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[expect(
        clippy::as_conversions,
        reason = "widening u8 -> u32 in a const fn, where `From` is unavailable"
    )]
    const fn bit(kind: SyscallOpKind) -> u128 {
        // `COUNT <= 128` (asserted above), so the shift is in range.
        match 1_u128.checked_shl(kind.discriminant() as u32) {
            Some(bit) => bit,
            None => 0,
        }
    }
}

/// The kinds `backend`'s driver runs natively when built for `os`; empty
/// for a backend with no driver there. The drivers answer `supports` from
/// this (io_uring also asks its probe), so the two cannot disagree.
///
/// [`Transfer`](SyscallOpKind::Transfer) is native wherever one of the
/// operations it lowers to is ([`TRANSFER_ROUTES`]): the drivers see only
/// that operation.
#[must_use]
pub const fn native(backend: Backend, os: Os) -> KindSet {
    let set = lowered(backend, os);
    let mut rest = TRANSFER_ROUTES.as_slice();
    while let [route, tail @ ..] = rest {
        if set.contains(*route) {
            return set.union(KindSet::of(&[SyscallOpKind::Transfer]));
        }
        rest = tail;
    }
    set
}

/// The kinds `backend`'s driver itself runs when built for `os`.
#[expect(clippy::too_many_lines, reason = "exhaustive backend/OS coverage table")]
pub(crate) const fn lowered(backend: Backend, os: Os) -> KindSet {
    use SyscallOpKind as K;
    match (backend, os) {
        (Backend::Inline, _) => {
            let set = KindSet::of(&[
                K::Read,
                K::Write,
                K::MemCopy,
                K::AeadEncrypt,
                K::AeadDecrypt,
                K::Hash,
                K::Compress,
                K::Decompress,
                K::Checksum,
                K::Mac,
                K::Kdf,
                K::Sign,
                K::Verify,
                K::KeyExchange,
                K::AsymmetricSeal,
                K::AsymmetricOpen,
                K::Timeout,
            ]);
            // A socket, `bind` and `listen` on IP sockets (and on Unix a
            // socket with a setup, Unix-domain sockets, and `fcntl(2)`
            // commands that cannot wait).
            let set = set.union(KindSet::of(&[K::Socket, K::Pipe, K::Bind, K::Listen]));
            let typed = matches!(os, Os::Linux | Os::Apple | Os::Bsd | Os::Windows);
            let set = if typed { set.union(KindSet::of(&[K::SetOption])) } else { set };
            let set = set.union(KindSet::of(&[K::FutexWake]));
            // I²C queries and selection.
            let linux = matches!(os, Os::Linux);
            let set = if linux { set.union(KindSet::of(&[K::I2cControl])) } else { set };
            // Locks and unlocks that cannot wait (`flock`, Linux OFD locks,
            // `LockFileEx` failing at once, `UnlockFileEx`) and `DisconnectNamedPipe`.
            let set = match os {
                Os::Linux | Os::Apple | Os::Bsd => {
                    set.union(KindSet::of(&[K::LockFile, K::UnlockFile]))
                }
                Os::Windows => set.union({
                    KindSet::of(&[K::LockFile, K::UnlockFile, K::PipeDisconnect, K::SerialControl])
                }),
                Os::Solaris | Os::Redox | Os::Other => set,
            };
            // `RawFcntl` and terminal controls that cannot wait.
            if os.is_unix() {
                set.union(KindSet::of(&[K::RawFcntl, K::SerialControl]))
            } else {
                set
            }
        }
        (Backend::LinuxIoUring, Os::Linux) => KindSet::of(&[
            K::Read,
            K::Write,
            K::ReadDirect,
            K::WriteDirect,
            K::Readv,
            K::Writev,
            K::ReadvDirect,
            K::WritevDirect,
            K::FsSync,
            K::Recv,
            K::RecvMsg,
            K::RecvMultishot,
            K::ReadMultishot,
            K::Send,
            K::SendMsg,
            K::SendZeroCopy,
            K::SendMsgZeroCopy,
            K::SendHandles,
            K::RecvHandles,
            K::WatchVnode,
            K::PollReady,
            K::FenceWait,
            K::Socket,
            K::Accept,
            K::AcceptMultishot,
            K::Connect,
            K::Bind,
            K::Listen,
            K::Pipe,
            K::Shutdown,
            K::OpenAt,
            K::Close,
            K::Statx,
            K::MkdirAt,
            K::Truncate,
            K::SymlinkAt,
            K::LinkAt,
            K::FileAdvise,
            K::SyncFileRange,
            K::GetXattr,
            K::SetXattr,
            K::FGetXattr,
            K::FSetXattr,
            K::WatchVnode,
            K::UnlinkAt,
            K::RenameAt,
            K::Fallocate,
            K::Splice,
            K::Tee,
            K::Timeout,
            K::LinkTimeout,
            K::MemAdvise,
            K::SignalWait,
            K::WaitChild,
            K::FutexWait,
            K::FutexWake,
            K::RawUringCmd,
        ]),
        (Backend::LinuxEpoll, Os::Linux) | (Backend::BsdKqueue, Os::Bsd) => {
            let set = READINESS.union(KindSet::of(&[
                K::Send,
                K::SendMsg,
                K::RecvMsg,
                K::SendHandles,
                K::RecvHandles,
                K::WatchVnode,
                K::SignalWait,
                K::WaitChild,
            ]));
            if matches!(os, Os::Linux) {
                set.union(KindSet::of(&[K::Splice, K::Tee, K::FenceWait]))
            } else {
                set
            }
        }
        // Pipes, terminals and other descriptors the caller made
        // non-blocking, socket receives and sends (`MSG_DONTWAIT`), and
        // accepts and connects on non-blocking sockets.
        (Backend::SolarisEventPorts | Backend::SolarisDevPoll, Os::Solaris)
        | (Backend::PosixPoll, Os::Linux | Os::Apple | Os::Bsd | Os::Solaris) => {
            let set = KindSet::of(&[
                K::Read,
                K::Write,
                K::Readv,
                K::Writev,
                K::Recv,
                K::Send,
                K::RecvMultishot,
                K::ReadMultishot,
                K::SendMsg,
                K::RecvMsg,
                K::SendHandles,
                K::Accept,
                K::AcceptMultishot,
                K::Connect,
                K::Timeout,
                K::PollReady,
            ]);
            match os {
                Os::Solaris if matches!(backend, Backend::SolarisEventPorts) => {
                    set.union(KindSet::of(&[K::WaitChild]))
                }
                Os::Linux => set.union(KindSet::of(&[K::RecvHandles, K::FenceWait])),
                Os::Bsd => set.union(KindSet::of(&[K::RecvHandles])),
                Os::Apple | Os::Solaris | Os::Windows | Os::Redox | Os::Other => set,
            }
        }
        (Backend::RedoxEvent, Os::Redox) => KindSet::of(&[
            K::PollReady,
            K::Read,
            K::Write,
            K::Readv,
            K::Writev,
            K::Recv,
            K::RecvMultishot,
            K::ReadMultishot,
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::Accept,
            K::AcceptMultishot,
            K::Timeout,
        ]),
        (Backend::LinuxLibaio, Os::Linux) => KindSet::of(&[K::ReadDirect, K::WriteDirect]),
        // FreeBSD and macOS 26+ (plus pre-26 macOS and NetBSD with a claimed
        // signal): positioned transfers, vectored direct transfers where
        // `aio_readv`/`aio_writev` are present, and `fsync` on registered
        // regular files.
        (Backend::BsdKernelAio, Os::Bsd) | (Backend::DarwinPosixAio, Os::Apple) => KindSet::of(&[
            K::Read,
            K::Write,
            K::ReadDirect,
            K::WriteDirect,
            K::ReadvDirect,
            K::WritevDirect,
            K::FsSync,
        ]),
        // Positioned transfers on overlapped disk files registered without
        // completion-port association. A flush blocks inside `SubmitIoRing`,
        // so `FsSync` stays with the pool.
        (Backend::WinIoRing, Os::Windows) => {
            KindSet::of(&[K::Read, K::Write, K::ReadDirect, K::WriteDirect])
        }
        // `Send` and `Recv` (plus UDP `SendMsg` and `RecvMsg`) from registered
        // slabs on sockets registered with `register_for_rio`, which refuse
        // ordinary transfers.
        (Backend::WinRio, Os::Windows) => KindSet::of(&[K::Send, K::Recv, K::SendMsg, K::RecvMsg]),
        (Backend::DarwinKqueue, Os::Apple) => READINESS.union(KindSet::of(&[
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::WatchVnode,
            K::WaitChild,
        ])),
        // `SignalWait` for Ctrl-Break, which is always delivered; Ctrl-C,
        // which can be disabled unseen, needs Q4, and the ending events Q3.
        // `ResolveDns` through `GetAddrInfoExW`, which can pend and discard results on cancellation.
        (Backend::WinIocp, Os::Windows) => KindSet::of(&[
            K::LockFile,
            K::UnlockFile,
            K::PipeConnect,
            K::PipeDisconnect,
            K::SerialWait,
            K::Read,
            K::Write,
            K::ReadDirect,
            K::WriteDirect,
            K::ReadvDirect,
            K::WritevDirect,
            K::WatchVnode,
            K::Recv,
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::RecvHandles,
            K::Accept,
            K::AcceptMultishot,
            K::RecvMultishot,
            K::ReadMultishot,
            K::Connect,
            K::Shutdown,
            K::Timeout,
            K::PollReady,
            K::SignalWait,
            K::WaitChild,
            K::ResolveDns,
        ]),
        // Rayon's threads exist on every system (`rayon` feature).
        (Backend::CpuBound, _) => KindSet::of(&[
            K::MemCopy,
            K::AeadEncrypt,
            K::AeadDecrypt,
            K::Hash,
            K::Compress,
            K::Decompress,
            K::Checksum,
            K::Mac,
            K::Kdf,
            K::Sign,
            K::Verify,
            K::KeyExchange,
            K::AsymmetricSeal,
            K::AsymmetricOpen,
        ]),
        (Backend::BlockingPool, _) => lowered_pool(os),
        _ => KindSet::EMPTY,
    }
}

#[expect(clippy::too_many_lines, reason = "exhaustive per-OS blocking pool coverage table")]
const fn lowered_pool(os: Os) -> KindSet {
    use SyscallOpKind as K;
    let mut set = KindSet::of(&[
        K::Read,
        K::Write,
        K::FsSync,
        K::Pipe,
        K::MemCopy,
        K::AeadEncrypt,
        K::AeadDecrypt,
        K::Hash,
        K::Compress,
        K::Decompress,
        K::Checksum,
        K::Mac,
        K::Kdf,
        K::Sign,
        K::Verify,
        K::KeyExchange,
        K::AsymmetricSeal,
        K::AsymmetricOpen,
        K::FutexWake,
    ]);
    if !matches!(os, Os::Redox) {
        set = set.union(KindSet::of(&[K::ReadDirect, K::WriteDirect]));
    }
    if !matches!(os, Os::Redox)
        && (!cfg!(target_os = "solaris") || !matches!(os, Os::Solaris | Os::Other))
    {
        set = set.union(KindSet::of(&[K::ReadvDirect, K::WritevDirect]));
    }
    if matches!(os, Os::Windows) {
        set = set.union(KindSet::of(&[
            K::Bind,
            K::Close,
            K::FGetXattr,
            K::FSetXattr,
            K::Fallocate,
            K::FileAdvise,
            K::GetXattr,
            K::LinkAt,
            K::MkdirAt,
            K::OpenAt,
            K::SymlinkAt,
            K::Readv,
            K::RenameAt,
            K::SetXattr,
            K::Shutdown,
            K::Socket,
            K::Statx,
            K::SyncFileRange,
            K::Truncate,
            K::UnlinkAt,
            K::Writev,
        ]));
    }
    if matches!(os, Os::Linux | Os::Apple | Os::Bsd | Os::Solaris | Os::Windows) {
        set = set.union(KindSet::of(&[K::Spawn]));
    }
    // Default commits and decommits on the blocking pool.
    if matches!(os, Os::Linux | Os::Windows) {
        set = set.union(KindSet::of(&[K::VmCommit, K::VmDecommit]));
    }
    // Views replace placeholders (Windows 10 1803), so a failure leaves
    // the granules reserved without an opt-in.
    if matches!(os, Os::Windows) {
        set = set.union(KindSet::of(&[K::MemMap, K::MemUnmap]));
    }
    if matches!(os, Os::Linux | Os::Apple | Os::Bsd | Os::Solaris | Os::Redox) {
        set = set.union(KindSet::of(&[K::Statx]));
    }
    if matches!(os, Os::Linux | Os::Apple | Os::Bsd | Os::Solaris | Os::Windows) {
        set = set.union(KindSet::of(&[K::MemAdvise]));
    }
    if matches!(os, Os::Solaris) {
        set = set.union(KindSet::of(&[K::GetXattr, K::SetXattr, K::FGetXattr, K::FSetXattr]));
    }
    if matches!(os, Os::Linux) {
        set = set.union(KindSet::of(&[
            K::I2cControl,
            K::Fallocate,
            K::CopyFileRange,
            K::MemMap,
            K::MemUnmap,
            K::FileAdvise,
            K::SyncFileRange,
            K::GetXattr,
            K::SetXattr,
            K::FGetXattr,
            K::FSetXattr,
        ]));
    }
    if matches!(os, Os::Apple) {
        set = set.union(KindSet::of(&[
            K::Fallocate,
            K::FileAdvise,
            K::GetXattr,
            K::SetXattr,
            K::FGetXattr,
            K::FSetXattr,
        ]));
    }
    // FreeBSD: posix_fadvise and copy_file_range(2). NetBSD: fsync_range(2).
    // Both: extended attributes.
    if matches!(os, Os::Bsd) {
        set = set.union(KindSet::of(&[
            K::CopyFileRange,
            K::FileAdvise,
            K::SyncFileRange,
            K::GetXattr,
            K::SetXattr,
            K::FGetXattr,
            K::FSetXattr,
        ]));
    }
    if os.is_unix() {
        set = set.union(KindSet::of(&[
            K::Readv,
            K::Writev,
            K::Socket,
            K::Bind,
            K::Shutdown,
            K::OpenAt,
            K::Close,
            K::MkdirAt,
            K::Truncate,
            K::SymlinkAt,
            K::LinkAt,
            K::UnlinkAt,
            K::RenameAt,
            K::RawFcntl,
        ]));
    }
    set
}

/// What the Unix readiness drivers take on every system. `Send` is added
/// where `MSG_NOSIGNAL` suppresses `SIGPIPE`. The Darwin driver checks the
/// build's deployment ABI before advertising this route.
const READINESS: KindSet = KindSet::of(&[
    SyscallOpKind::PollReady,
    SyscallOpKind::Read,
    SyscallOpKind::Write,
    SyscallOpKind::Readv,
    SyscallOpKind::Writev,
    SyscallOpKind::Recv,
    SyscallOpKind::RecvMultishot,
    SyscallOpKind::ReadMultishot,
    SyscallOpKind::Accept,
    SyscallOpKind::AcceptMultishot,
    SyscallOpKind::Connect,
    SyscallOpKind::Timeout,
]);

/// Routing-table entries whose mechanism the backend lacks: they are
/// listed so that an opt-in could use them, not because a contract-keeping
/// route exists. The pool cannot send or receive without copying; Windows
/// has no `fcntl(2)`.
const fn mechanism_absent(kind: SyscallOpKind, backend: Backend, os: Os) -> bool {
    matches!(
        (kind, backend),
        (SyscallOpKind::SendZeroCopy | SyscallOpKind::RecvZeroCopy, Backend::BlockingPool)
            | (SyscallOpKind::SendZeroCopy, Backend::WinIocp)
            | (SyscallOpKind::RecvZeroCopy, Backend::WinRio)
    ) || (matches!(
        (kind, backend),
        (SyscallOpKind::Splice | SyscallOpKind::Tee, Backend::BlockingPool)
    ) && !matches!(os, Os::Linux))
        || (matches!((kind, backend), (SyscallOpKind::CopyFileRange, Backend::BlockingPool))
            && matches!(os, Os::Apple | Os::Windows))
        || (matches!(os, Os::Redox) && redox_absent(kind, backend))
        // Only a Windows named pipe has a client to disconnect: a FIFO's
        // openers are anonymous, and a socket's peer is `Shutdown`'s.
        || (matches!((kind, backend), (SyscallOpKind::PipeDisconnect, Backend::Inline))
            && matches!(os, Os::Linux | Os::Apple | Os::Bsd | Os::Solaris))
        // illumos has no range writeback, no copy in the kernel, and a
        // `posix_fadvise(3C)` that does nothing.
        || (matches!(
            (kind, backend),
            (
                SyscallOpKind::FileAdvise
                    | SyscallOpKind::SyncFileRange
                    | SyscallOpKind::CopyFileRange,
                Backend::BlockingPool
            )
        ) && matches!(os, Os::Solaris))
        // `F_FREESP` can lengthen the file `PunchHole` promises to keep, and
        // nothing reserves space.
        || (matches!((kind, backend), (SyscallOpKind::Fallocate, Backend::BlockingPool))
            && matches!(os, Os::Solaris))
        // The controls are those of Linux's `i2c-dev`: an adapter's function
        // bits, and an address the descriptor keeps.
        || (matches!(kind, SyscallOpKind::I2cControl) && !matches!(os, Os::Linux))
        // XNU's one range writeback, `msync`, drops the write's error.
        || (matches!((kind, backend), (SyscallOpKind::SyncFileRange, Backend::BlockingPool))
            && matches!(os, Os::Apple))
        // `sync_file` is a Linux object.
        || (matches!(kind, SyscallOpKind::FenceWait) && !matches!(os, Os::Linux))
        // The BSDs, macOS, illumos and Solaris wait for no modem line. Windows waits on
        // its port.
        || (matches!((kind, backend), (SyscallOpKind::SerialWait, Backend::BlockingPool))
            && !matches!(os, Os::Linux))
        // relibc is untested.
        || (matches!(kind, SyscallOpKind::SerialDrain)
            && matches!(os, Os::Redox | Os::Other))
        || (matches!(kind, SyscallOpKind::RawFcntl) && !os.is_unix())
        || (matches!((kind, backend), (SyscallOpKind::RawIoctl, Backend::BlockingPool))
            && !os.is_unix())
        || (matches!((kind, backend), (SyscallOpKind::RawIoctl, Backend::WinIocp))
            && !matches!(os, Os::Windows))
}

/// Calls Redox lacks, or that relibc answers with success and no effect
/// (`docs/quirks.md`, "Calls Redox does not carry out").
const fn redox_absent(kind: SyscallOpKind, backend: Backend) -> bool {
    use SyscallOpKind as K;
    let everywhere = matches!(kind, K::LockFile | K::UnlockFile);
    let inline = matches!(kind, K::SetOption | K::PipeDisconnect);
    let pool = matches!(
        kind,
        K::ReadDirect
            | K::WriteDirect
            | K::ReadvDirect
            | K::WritevDirect
            | K::Fallocate
            | K::FileAdvise
            | K::SyncFileRange
            | K::GetXattr
            | K::SetXattr
            | K::FGetXattr
            | K::FSetXattr
            | K::CopyFileRange
            | K::MemAdvise
            | K::MemMap
            | K::MemUnmap
            | K::Spawn
    );
    let event = matches!(kind, K::Connect);
    (matches!(backend, Backend::Inline) && (everywhere || inline))
        || (matches!(backend, Backend::BlockingPool) && (everywhere || pool))
        || (matches!(backend, Backend::RedoxEvent) && event)
}

/// Routing-table entries whose mechanism the backend has, where every
/// route through it gives up a promise: refused unless the caller takes
/// the opt-in [`opt_in`] names. Apple's kqueue reports a signal but cannot
/// take one without the risk of blocking (Q2, `docs/quirks.md`); the pool
/// can resolve a name, but the resolver may wait without bound (Q5); the
/// pool of the kqueue systems, illumos and Redox can allow access to a reservation, but not
/// map its pages so that a shortage fails the commit (Q6); Apple's kqueue
/// and `poll`, and Solaris, can receive descriptors, but not atomically
/// close-on-exec (Q13). illumos can.
const fn refused_by_default(kind: SyscallOpKind, backend: Backend, os: Os) -> bool {
    matches!(
        (kind, backend),
        (SyscallOpKind::SignalWait | SyscallOpKind::RecvHandles, Backend::DarwinKqueue)
            | (SyscallOpKind::ResolveDns | SyscallOpKind::RawIoctl, Backend::BlockingPool)
            | (SyscallOpKind::WatchVnode, Backend::SolarisEventPorts)
            // Every wait runs the application's APCs.
            | (_, Backend::WinApc)
    ) || matches!(kind, SyscallOpKind::Offload)
        || (matches!(backend, Backend::BlockingPool) && crate::pool::waiting_kind(kind, os))
        || matches!((kind, backend, os), (SyscallOpKind::RawIoctl, Backend::WinIocp, Os::Windows))
        || (matches!(
            (kind, backend),
            (
                SyscallOpKind::RecvHandles,
                Backend::PosixPoll | Backend::SolarisEventPorts | Backend::SolarisDevPoll
            )
        ) && matches!(os, Os::Apple | Os::Solaris))
        || (matches!(
            (kind, backend),
            (SyscallOpKind::VmCommit | SyscallOpKind::VmDecommit, Backend::BlockingPool)
        ) && matches!(os, Os::Apple | Os::Bsd | Os::Solaris | Os::Redox))
        || (matches!(
            (kind, backend),
            (SyscallOpKind::MemMap | SyscallOpKind::MemUnmap, Backend::BlockingPool)
        ) && matches!(os, Os::Apple | Os::Bsd | Os::Solaris))
        || matches!((kind, backend, os), (SyscallOpKind::Fallocate, Backend::BlockingPool, Os::Bsd))
}

const fn built(tier: OptInTier) -> OptIn {
    OptIn { tier, status: Status::Built }
}

const fn planned(tier: OptInTier) -> OptIn {
    OptIn { tier, status: Status::Planned }
}

/// The worse of two opt-ins: the higher tier, and at the same tier the
/// planned one, so a cell never claims an opt-in exists that may not
/// reach the inputs it covers.
const fn worse(a: Option<OptIn>, b: Option<OptIn>) -> Option<OptIn> {
    const fn rank(opt_in: OptIn) -> u8 {
        let tier = match opt_in.tier {
            OptInTier::T1 => 0,
            OptInTier::T2 => 2,
            OptInTier::T3 => 4,
            OptInTier::T4 => 6,
        };
        match opt_in.status {
            Status::Built => tier,
            Status::Planned => tier | 1,
        }
    }
    match (a, b) {
        (Some(x), Some(y)) if rank(y) > rank(x) => b,
        (Some(_), _) => a,
        (None, _) => b,
    }
}

/// The worst opt-in for `kind` on `backend` (`docs/quirks.md`, "Opt-ins").
/// A [`Transfer`](SyscallOpKind::Transfer)'s is the worst among the
/// operations it lowers to ([`TRANSFER_ROUTES`]), as its route is.
#[expect(clippy::too_many_lines, reason = "one arm per opt-in: the whole table in one match")]
const fn opt_in(kind: SyscallOpKind, backend: Backend, os: Os) -> Option<OptIn> {
    use Backend as B;
    use SyscallOpKind as K;
    if matches!(kind, K::Transfer) {
        let mut worst = None;
        let mut rest = TRANSFER_ROUTES.as_slice();
        while let [route, tail @ ..] = rest {
            worst = worse(worst, opt_in(*route, backend, os));
            rest = tail;
        }
        return worst;
    }
    match (kind, backend) {
        // Q1: leak zero-copy buffers a stalled peer never releases. Q2:
        // take a signal with `sigpending` and `sigwait`, which can block
        // (P6). Q3: report console close, log-off and shutdown, which end
        // the process anyway (P10). Q4: wait for Ctrl-C, which may be
        // disabled unseen (P10). Q5: resolve names on the Unix pool, where
        // the resolver may wait without bound (P8); Windows resolves
        // natively on IOCP and, behind Q5, on its pool.
        // Q12: look a Unix-domain connect's path up on the engine thread
        // (P6), or on Windows connect one with a blocking `connect`. Q13: mark
        // received descriptors close-on-exec after `recvmsg` on macOS (P10).
        // Q14: Winsock transfer can temporarily create an inheritable
        // socket and strand it after an interrupted transfer (P10).
        // Copying sends on other routes additionally relax P10.
        // A futex wait holds a scoped, engine-local worker (P8). A watch on
        // event ports misses truncations (P10). An alertable wait runs the
        // application's APCs (P10). Nothing bounds a caller's closure (P8).
        (
            K::SendZeroCopy | K::SendMsgZeroCopy,
            B::LinuxIoUring
            | B::LinuxEpoll
            | B::DarwinKqueue
            | B::BsdKqueue
            | B::WinIocp
            | B::WinRio,
        )
        | (K::FutexWait, B::BlockingPool)
        | (K::Offload, B::BlockingPool | B::CpuBound)
        | (K::WatchVnode, B::SolarisEventPorts)
        | (K::Read | K::Write | K::ReadDirect | K::WriteDirect, B::WinApc)
        | (K::SignalWait, B::DarwinKqueue | B::WinIocp)
        | (K::RecvHandles, B::DarwinKqueue | B::SolarisEventPorts | B::SolarisDevPoll)
        | (K::SendHandles, B::WinIocp)
        | (
            K::Connect,
            B::LinuxIoUring
            | B::LinuxEpoll
            | B::DarwinKqueue
            | B::BsdKqueue
            | B::SolarisEventPorts
            | B::WinIocp,
        ) => Some(built(OptInTier::T1)),
        // A peer-supplied Windows handle value needs an ownership vouch,
        // on the port and on the waiting pool alike.
        (K::RecvHandles, B::WinIocp) => Some(built(OptInTier::T2)),
        (K::RecvHandles, B::PosixPoll) if matches!(os, Os::Apple | Os::Solaris) => {
            Some(built(OptInTier::T1))
        }
        (K::RecvHandles, B::BlockingPool) if matches!(os, Os::Windows) => {
            Some(built(OptInTier::T2))
        }
        // Q6: a commit that only allows access, its pages coming on first
        // touch (P10); built on the Unix pool (Linux's default populates).
        (K::ResolveDns | K::VmCommit, B::BlockingPool) if os.is_unix() => {
            Some(built(OptInTier::T1))
        }
        (K::VmDecommit, B::BlockingPool)
            if matches!(os, Os::Apple | Os::Bsd | Os::Solaris | Os::Redox) =>
        {
            Some(built(OptInTier::T1))
        }
        // Q9 and Q10: FreeBSD can modify a file before hitting a limit (P10).
        (K::OpenAt | K::Fallocate, B::BlockingPool) if matches!(os, Os::Bsd) => {
            Some(built(OptInTier::T1))
        }
        // One transfer per segment must not wait between segments.
        (K::Readv | K::Writev, B::BlockingPool) if matches!(os, Os::Redox) => None,
        // Waiting work runs only on scoped, engine-local workers (P8).
        (K::Read | K::Write | K::Readv | K::Writev | K::Timeout, B::BlockingPool) => {
            Some(built(OptInTier::T1))
        }
        (K::LockFile, B::BlockingPool) if os.is_unix() => Some(built(OptInTier::T1)),
        (
            K::Recv
            | K::Send
            | K::Accept
            | K::Connect
            | K::SendMsg
            | K::RecvMsg
            | K::SendHandles
            | K::RecvHandles
            | K::SendZeroCopy
            | K::SendMsgZeroCopy,
            B::BlockingPool,
        ) if !matches!(os, Os::Solaris | Os::Redox | Os::Other) => Some(built(OptInTier::T1)),
        (K::PollReady, B::BlockingPool) if matches!(os, Os::Linux | Os::Apple | Os::Bsd) => {
            Some(built(OptInTier::T1))
        }
        (K::SerialDrain, B::BlockingPool) if !matches!(os, Os::Redox | Os::Other) => {
            Some(built(OptInTier::T1))
        }
        // Waiting on a pipe's peer, a waker, a GPU or a modem line, as above (P8); a
        // bounded positional user-space copy after Linux EXDEV (P10).
        (K::Splice | K::Tee | K::CopyFileRange | K::FenceWait | K::SerialWait, B::BlockingPool)
            if matches!(os, Os::Linux) =>
        {
            Some(built(OptInTier::T1))
        }
        // A file the CPU loads from and stores to, which another mapping
        // may write or a truncation take away, on the caller's word
        // (`vm::Vouch`, T2): built on Linux and Windows; granules poisoned
        // at the map-count limit where the reservation cannot be named
        // (Q7: T1, P10), built. On kqueue systems the vouched view is
        // wired with `mlock(2)` (T2), built.
        (K::MemMap, B::BlockingPool) if matches!(os, Os::Apple | Os::Bsd | Os::Solaris) => {
            Some(built(OptInTier::T2))
        }
        (K::MemUnmap, B::BlockingPool) if matches!(os, Os::Apple | Os::Bsd | Os::Solaris) => {
            Some(built(OptInTier::T1))
        }
        (K::MemMap, B::BlockingPool) if matches!(os, Os::Linux | Os::Windows) => {
            Some(built(OptInTier::T2))
        }
        // An `fcntl(2)` command from the table whose argument memory the
        // caller keeps valid (`FcntlCall::pointer`, T2); on the pool, one
        // that can wait needs Q11 (T1, P8).
        (K::RawFcntl, B::Inline) if os.is_unix() => Some(built(OptInTier::T2)),
        // A command outside the table, or any `ioctl(2)` request, on the
        // caller's unverified word (`charon::hazmat`, T3); on the pool
        // only, behind Q11. Windows supports one overlapped buffered control.
        (K::RawFcntl | K::RawIoctl, B::BlockingPool) if os.is_unix() => Some(built(OptInTier::T3)),
        (K::RawIoctl, B::WinIocp) if matches!(os, Os::Windows) => Some(built(OptInTier::T3)),
        // A driver command on the caller's unverified word
        // (`charon::hazmat`, T3).
        (K::RawUringCmd, B::LinuxIoUring) => Some(built(OptInTier::T3)),
        // `DontNeed` beyond the buffer or on a pinned slab, on the
        // caller's word (`AdviseVouch`, T2); other advice beyond the
        // buffer behind `Quirks::MEM_ADVISE_ROUNDS_OUT` (T1). Windows adds
        // `DontNeed` and `Populate*` behind T1 flags, a rounded `DontNeed`
        // still on the word; kqueue pools route only `WillNeed`, so only
        // the rounding applies.
        (K::MemAdvise, B::BlockingPool) if matches!(os, Os::Apple | Os::Bsd | Os::Solaris) => {
            Some(built(OptInTier::T1))
        }
        (K::MemAdvise, B::LinuxIoUring | B::BlockingPool)
            if !matches!(os, Os::Redox | Os::Other) =>
        {
            Some(built(OptInTier::T2))
        }
        (K::ResolveDns, B::BlockingPool) if matches!(os, Os::Windows) => Some(built(OptInTier::T1)),
        (K::MemMap, B::BlockingPool) => Some(planned(OptInTier::T2)),
        _ => None,
    }
}

/// The classification of `kind` on `backend`, for a build for `os`.
#[must_use]
pub const fn cell(kind: SyscallOpKind, backend: Backend, os: Os) -> Cell {
    let opt_in = opt_in(kind, backend, os);
    let routed = capable(kind).contains(backend.mask()) && !mechanism_absent(kind, backend, os);
    let route = if routed && native(backend, os).contains(kind) {
        Route::Native
    } else if routed && !refused_by_default(kind, backend, os) {
        Route::Planned
    } else if opt_in.is_some() {
        Route::Refused
    } else {
        Route::Absent
    };
    Cell { route, opt_in }
}

/// [`cell`] for every kind and backend on the system this crate is built
/// for, indexed by [`SyscallOpKind::index`], then [`Backend::index`].
#[expect(
    clippy::indexing_slicing,
    reason = "const evaluation: an out-of-bounds index is a build error"
)]
pub const COVERAGE: [[Cell; Backend::COUNT]; SyscallOpKind::COUNT] = {
    let empty = Cell { route: Route::Absent, opt_in: None };
    let mut table = [[empty; Backend::COUNT]; SyscallOpKind::COUNT];
    let mut k = 0;
    while k < SyscallOpKind::COUNT {
        let mut b = 0;
        while b < Backend::COUNT {
            table[k][b] = cell(SyscallOpKind::ALL[k], Backend::ALL[b], Os::CURRENT);
            b += 1;
        }
        k += 1;
    }
    table
};

/// Asserts, for one system, that a native kind is one routing offers to a
/// backend with the mechanism.
const fn check_native(os: Os) {
    let mut backends: &[Backend] = &Backend::ALL;
    while let [backend, rest @ ..] = backends {
        let set = native(*backend, os);
        let mut kinds: &[SyscallOpKind] = &SyscallOpKind::ALL;
        while let [kind, rest @ ..] = kinds {
            let mask = backend.mask();
            assert!(!set.contains(*kind) || capable(*kind).contains(mask), "not routed");
            assert!(!set.contains(*kind) || !mechanism_absent(*kind, *backend, os), "no mechanism");
            assert!(!set.contains(*kind) || !refused_by_default(*kind, *backend, os), "refused");
            kinds = rest;
        }
        backends = rest;
    }
}

/// Asserts that a refused cell names its opt-in and an absent one has
/// none, for every kind and backend on `os`. `cell` makes this so today;
/// the check keeps an edit to it from breaking the meaning of the states.
const fn check_refusals(os: Os) {
    let mut backends: &[Backend] = &Backend::ALL;
    while let [backend, rest @ ..] = backends {
        let mut kinds: &[SyscallOpKind] = &SyscallOpKind::ALL;
        while let [kind, rest @ ..] = kinds {
            let cell = cell(*kind, *backend, os);
            let refused = matches!(cell.route, Route::Refused);
            let absent = matches!(cell.route, Route::Absent);
            assert!(!refused || cell.opt_in.is_some(), "a refusal with no way in");
            assert!(!absent || cell.opt_in.is_none(), "an absent route with an opt-in");
            kinds = rest;
        }
        backends = rest;
    }
}

const _: () = {
    check_refusals(Os::Linux);
    check_refusals(Os::Apple);
    check_refusals(Os::Bsd);
    check_refusals(Os::Windows);
    check_refusals(Os::Solaris);
    check_refusals(Os::Other);
    check_refusals(Os::Redox);
    check_native(Os::Linux);
    check_native(Os::Apple);
    check_native(Os::Bsd);
    check_native(Os::Windows);
    check_native(Os::Solaris);
    check_native(Os::Other);
    check_native(Os::Redox);
};

#[cfg(test)]
#[path = "../tests/unit/portable/coverage.rs"]
mod tests;

/// The inventory of io_uring opcodes against charon's operation kinds
/// (`docs/coverage.md`, "Inventory"): every opcode of the kernel headers
/// `linux-raw-sys` was generated from, and the kind that reaches it.
#[cfg(all(test, target_os = "linux"))]
#[expect(
    clippy::expect_used,
    reason = "test code; `allow-expect-in-tests` does not see this module's cfg"
)]
#[path = "../tests/unit/linux/coverage/uring_inventory.rs"]
mod uring_inventory;

#[cfg(all(test, windows))]
#[path = "../tests/unit/windows/coverage/inventory.rs"]
mod windows_inventory;

#[cfg(test)]
#[path = "../tests/unit/portable/coverage/kqueue_inventory.rs"]
mod kqueue_inventory;
