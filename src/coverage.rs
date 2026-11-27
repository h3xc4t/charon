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

use crate::backend::{Backend, BackendMask, TRANSFER_ROUTES, capable};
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
    /// FreeBSD and DragonFly (the `kqueue` builds that are not Apple).
    Bsd,
    /// Windows.
    Windows,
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
    } else {
        Self::Other
    };

    /// Whether this is a Unix system. `Other` is decided by the build, as
    /// the pool's path operations are.
    const fn is_unix(self) -> bool {
        match self {
            Self::Linux | Self::Apple | Self::Bsd => true,
            Self::Windows => false,
            Self::Other => cfg!(unix),
        }
    }
}

/// A set of operation kinds, one bit per [`SyscallOpKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KindSet(u64);

// Every kind needs its own bit.
const _: () = assert!(SyscallOpKind::COUNT <= 64, "a kind needs a bit in a u64");

impl KindSet {
    /// No kinds.
    pub const EMPTY: Self = Self(0);

    /// The set holding exactly `kinds`.
    #[must_use]
    pub const fn of(kinds: &[SyscallOpKind]) -> Self {
        let mut bits = 0_u64;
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
    const fn bit(kind: SyscallOpKind) -> u64 {
        // `COUNT <= 64` (asserted above), so the shift is in range.
        match 1_u64.checked_shl(kind.discriminant() as u32) {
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
pub(crate) const fn lowered(backend: Backend, os: Os) -> KindSet {
    use SyscallOpKind as K;
    match (backend, os) {
        (Backend::Inline, _) => {
            let set = KindSet::of(&[K::Read, K::Write, K::MemCopy, K::Timeout]);
            // A socket, `bind` and `listen` on IP sockets (and on Unix a
            // socket with a setup, Unix-domain sockets, and `fcntl(2)`
            // commands that cannot wait).
            let set = set.union(KindSet::of(&[K::Socket, K::Bind, K::Listen]));
            if os.is_unix() { set.union(KindSet::of(&[K::RawFcntl])) } else { set }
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
            K::Send,
            K::SendMsg,
            K::SendZeroCopy,
            K::SendMsgZeroCopy,
            K::SendHandles,
            K::RecvHandles,
            K::Socket,
            K::Accept,
            K::AcceptMultishot,
            K::Connect,
            K::Shutdown,
            K::OpenAt,
            K::Close,
            K::Statx,
            K::MkdirAt,
            K::UnlinkAt,
            K::RenameAt,
            K::Fallocate,
            K::Splice,
            K::Tee,
            K::Timeout,
            K::LinkTimeout,
            K::MemAdvise,
            K::SignalWait,
            K::AsyncCancel,
            K::RawUringCmd,
        ]),
        (Backend::LinuxEpoll, Os::Linux) => READINESS.union(KindSet::of(&[
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::RecvHandles,
            K::SignalWait,
        ])),
        // FreeBSD supplies the datagram and vnode routes.
        // The driver gates them on other BSD targets.
        (Backend::BsdKqueue, Os::Bsd) => READINESS.union(KindSet::of(&[
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::RecvHandles,
            K::SignalWait,
            K::WatchVnode,
        ])),
        (Backend::DarwinKqueue, Os::Apple) => READINESS.union(KindSet::of(&[
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::WatchVnode,
        ])),
        // `SignalWait` for Ctrl-Break, which is always delivered; Ctrl-C,
        // which can be disabled unseen, needs Q4, and the ending events Q3.
        // `ResolveDns` through `GetAddrInfoExW`, which can pend and discard results on cancellation.
        (Backend::WinIocp, Os::Windows) => KindSet::of(&[
            K::Read,
            K::Write,
            K::ReadDirect,
            K::WriteDirect,
            K::ReadvDirect,
            K::WritevDirect,
            K::Recv,
            K::Send,
            K::SendMsg,
            K::RecvMsg,
            K::SendHandles,
            K::RecvHandles,
            K::Accept,
            K::Connect,
            K::Shutdown,
            K::Timeout,
            K::SignalWait,
            K::ResolveDns,
            K::AsyncCancel,
        ]),
        // Rayon's threads exist on every system (`rayon` feature).
        (Backend::CpuBound, _) => KindSet::of(&[K::MemCopy]),
        (Backend::BlockingPool, _) => lowered_pool(os),
        _ => KindSet::EMPTY,
    }
}

const fn lowered_pool(os: Os) -> KindSet {
    use SyscallOpKind as K;
    let mut set = KindSet::of(&[
        K::Read,
        K::Write,
        K::ReadDirect,
        K::WriteDirect,
        K::ReadvDirect,
        K::WritevDirect,
        K::FsSync,
        K::MemCopy,
        K::AsyncCancel,
    ]);
    // Commits that fail up front: populated on Linux, charged on
    // Windows. Decommits that free the pages.
    if matches!(os, Os::Linux | Os::Windows) {
        set = set.union(KindSet::of(&[K::VmCommit, K::VmDecommit]));
    }
    if matches!(os, Os::Linux | Os::Apple | Os::Bsd) {
        set = set.union(KindSet::of(&[K::Statx, K::MemAdvise]));
    }
    if matches!(os, Os::Linux) {
        set = set.union(KindSet::of(&[K::Fallocate, K::CopyFileRange, K::MemMap, K::MemUnmap]));
    }
    if matches!(os, Os::Apple) {
        set = set.union(KindSet::of(&[K::Fallocate]));
    }
    // FreeBSD only: DragonFly has no `copy_file_range(2)` and declines it.
    if matches!(os, Os::Bsd) {
        set = set.union(KindSet::of(&[K::CopyFileRange]));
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
    SyscallOpKind::Read,
    SyscallOpKind::Write,
    SyscallOpKind::Readv,
    SyscallOpKind::Writev,
    SyscallOpKind::Recv,
    SyscallOpKind::Accept,
    SyscallOpKind::Connect,
    SyscallOpKind::Timeout,
    SyscallOpKind::AsyncCancel,
]);

/// Backends with a driver in some build of this crate. Only they can be
/// [`Route::Native`].
pub const DRIVERS: BackendMask = BackendMask::INLINE
    .union(BackendMask::LINUX_IO_URING)
    .union(BackendMask::LINUX_EPOLL)
    .union(BackendMask::WIN_IOCP)
    .union(BackendMask::DARWIN_KQUEUE)
    .union(BackendMask::BSD_KQUEUE)
    .union(BackendMask::CPU_BOUND)
    .union(BackendMask::BLOCKING_POOL);

/// Routing-table entries whose mechanism the backend lacks: they are
/// listed so that an opt-in could use them, not because a contract-keeping
/// route exists. The pool cannot send or receive without copying; Windows
/// has no `fcntl(2)`.
const fn mechanism_absent(kind: SyscallOpKind, backend: Backend, os: Os) -> bool {
    matches!(
        (kind, backend),
        (SyscallOpKind::SendZeroCopy | SyscallOpKind::RecvZeroCopy, Backend::BlockingPool)
    ) || (matches!(kind, SyscallOpKind::RawFcntl) && !os.is_unix())
        || (matches!((kind, backend), (SyscallOpKind::RawIoctl, Backend::BlockingPool))
            && !os.is_unix())
        || (matches!((kind, backend), (SyscallOpKind::RawIoctl, Backend::WinIocp))
            && !matches!(os, Os::Windows))
}

/// Routing-table entries whose mechanism the backend has, where every
/// route through it gives up a promise: refused unless the caller takes
/// the opt-in [`opt_in`] names. Apple's kqueue reports a signal but cannot
/// take one without the risk of blocking (Q2, `docs/quirks.md`); the pool
/// can resolve a name, but the resolver may wait without bound (Q5); the
/// pool of the kqueue systems can allow access to a reservation, but not
/// map its pages so that a shortage fails the commit (Q6); Apple's kqueue
/// can receive descriptors, but not atomically close-on-exec (Q13).
const fn refused_by_default(kind: SyscallOpKind, backend: Backend, os: Os) -> bool {
    matches!(
        (kind, backend),
        (SyscallOpKind::SignalWait | SyscallOpKind::RecvHandles, Backend::DarwinKqueue)
            | (SyscallOpKind::ResolveDns | SyscallOpKind::RawIoctl, Backend::BlockingPool)
    ) || matches!((kind, backend, os), (SyscallOpKind::RawIoctl, Backend::WinIocp, Os::Windows))
        || (matches!((kind, backend), (SyscallOpKind::VmCommit, Backend::BlockingPool))
            && matches!(os, Os::Apple | Os::Bsd))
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
        // the resolver may wait without bound (P8). Windows resolves
        // natively on IOCP; its pool does not resolve (planned below).
        // Q12: look a Unix-domain connect's path up on the engine thread
        // (P6); Windows connects no Unix-domain socket yet. Q13: mark
        // received descriptors close-on-exec after `recvmsg` on macOS (P10).
        (K::SendZeroCopy | K::SendMsgZeroCopy, B::LinuxIoUring)
        | (K::SignalWait, B::DarwinKqueue | B::WinIocp)
        | (K::RecvHandles, B::DarwinKqueue)
        | (K::Connect, B::LinuxIoUring | B::LinuxEpoll | B::DarwinKqueue | B::BsdKqueue) => {
            Some(built(OptInTier::T1))
        }
        // Q14: Winsock transfer can temporarily create an inheritable
        // socket and strand it after an interrupted transfer (P10).
        (K::SendHandles, B::WinIocp) => Some(built(OptInTier::T1)),
        // A peer-supplied Windows handle value needs an ownership vouch.
        (K::RecvHandles, B::WinIocp) => Some(built(OptInTier::T2)),
        // Q6: a commit that only allows access, its pages coming on first
        // touch (P10); built on the Unix pool (Linux's default populates).
        (K::ResolveDns | K::VmCommit, B::BlockingPool) if os.is_unix() => {
            Some(built(OptInTier::T1))
        }
        // Q9 and Q10: FreeBSD can modify a file before hitting a limit (P10).
        (K::OpenAt | K::Fallocate, B::BlockingPool) if matches!(os, Os::Bsd) => {
            Some(built(OptInTier::T1))
        }
        // A copying send where `SEND_ZC` is missing (P10); work that can
        // wait on another party, on the pool (P8), and lookups on Windows'
        // pool (Q5); copying across file systems through user space (P10).
        (
            K::SendZeroCopy,
            B::LinuxEpoll | B::DarwinKqueue | B::BsdKqueue | B::WinIocp | B::BlockingPool,
        )
        | (
            K::Read
            | K::Write
            | K::Readv
            | K::Writev
            | K::Recv
            | K::Send
            | K::Accept
            | K::Connect
            | K::Timeout
            | K::CopyFileRange
            | K::ResolveDns,
            B::BlockingPool,
        ) => Some(planned(OptInTier::T1)),
        // A file the CPU loads from and stores to, which another mapping
        // may write or a truncation take away, on the caller's word
        // (`vm::Vouch`, T2): built on Linux, where the pool
        // maps, planned elsewhere; granules poisoned at the map-count
        // limit where the reservation cannot be named (Q7: T1, P10), built.
        (K::MemMap, B::BlockingPool) if matches!(os, Os::Linux) => Some(built(OptInTier::T2)),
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
        // `DontNeed` beyond the buffer or on a pinned slab (T2); other
        // advice beyond the buffer, or on part of a huge page, is T1.
        (K::MemAdvise, B::LinuxIoUring | B::BlockingPool) | (K::MemMap, B::BlockingPool) => {
            Some(planned(OptInTier::T2))
        }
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
/// backend with a driver and the mechanism.
const fn check_native(os: Os) {
    let mut backends: &[Backend] = &Backend::ALL;
    while let [backend, rest @ ..] = backends {
        let set = native(*backend, os);
        let mut kinds: &[SyscallOpKind] = &SyscallOpKind::ALL;
        while let [kind, rest @ ..] = kinds {
            let mask = backend.mask();
            assert!(!set.contains(*kind) || DRIVERS.contains(mask), "no driver");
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
    check_refusals(Os::Other);
    check_native(Os::Linux);
    check_native(Os::Apple);
    check_native(Os::Bsd);
    check_native(Os::Windows);
    check_native(Os::Other);
};

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use super::*;

    /// A higher tier is worse; at one tier, a planned opt-in is worse than
    /// a built one; any opt-in is worse than none, in either order.
    #[test]
    fn worse_takes_the_tier_then_the_missing_one() {
        let t1 = built(OptInTier::T1);
        let t1_planned = planned(OptInTier::T1);
        let t2 = built(OptInTier::T2);
        for (a, b, expected) in [
            (Some(t1), Some(t1_planned), t1_planned),
            (Some(t1_planned), Some(t2), t2),
            (None, Some(t1), t1),
            (Some(t1), None, t1),
        ] {
            assert_eq!(worse(a, b), Some(expected));
            assert_eq!(worse(b, a), Some(expected));
        }
        assert_eq!(worse(None, None), None);
        // A transfer's opt-in is its routes' worst: on the pool, copying
        // reads and writes and the user-space copy are planned T1.
        let cell = cell(SyscallOpKind::Transfer, Backend::BlockingPool, Os::Linux);
        assert_eq!(cell.opt_in, Some(t1_planned));
    }

    /// The columns of the matrix: each backend with a driver, and the
    /// system it is shown for.
    const COLUMNS: [(&str, Backend, Os); 12] = [
        ("Inline (Unix)", Backend::Inline, Os::Linux),
        ("Inline (Windows)", Backend::Inline, Os::Windows),
        ("io_uring", Backend::LinuxIoUring, Os::Linux),
        ("epoll", Backend::LinuxEpoll, Os::Linux),
        ("CpuBound (all)", Backend::CpuBound, Os::Linux),
        ("pool (Linux)", Backend::BlockingPool, Os::Linux),
        ("kqueue (Apple)", Backend::DarwinKqueue, Os::Apple),
        ("kqueue (BSD)", Backend::BsdKqueue, Os::Bsd),
        ("pool (Apple)", Backend::BlockingPool, Os::Apple),
        ("pool (BSD)", Backend::BlockingPool, Os::Bsd),
        ("IOCP", Backend::WinIocp, Os::Windows),
        ("pool (Windows)", Backend::BlockingPool, Os::Windows),
    ];

    fn code(cell: Cell) -> String {
        let route = match cell.route {
            Route::Native => "N",
            Route::Planned => "P",
            Route::Refused => "R",
            Route::Absent => "–",
        };
        let Some(OptIn { tier, status }) = cell.opt_in else {
            return route.to_owned();
        };
        let mark = match status {
            Status::Built => "",
            Status::Planned => "?",
        };
        format!("{route} {tier:?}{mark}")
    }

    /// The matrix as `docs/coverage.md` shows it.
    fn render() -> String {
        let mut out = String::from("| Operation |");
        for (name, _, _) in COLUMNS {
            write!(out, " {name} |").expect("write");
        }
        out.push_str("\n|---|");
        out.push_str(&"---|".repeat(COLUMNS.len()));
        out.push('\n');
        for kind in SyscallOpKind::ALL {
            write!(out, "| `{kind:?}` |").expect("write");
            for (_, backend, os) in COLUMNS {
                write!(out, " {} |", code(cell(kind, backend, os))).expect("write");
            }
            out.push('\n');
        }
        out.push('\n');
        out.push_str(
            "Backends without a driver yet (`P` where routing lists them, `–` elsewhere):\n\n",
        );
        for backend in Backend::ALL {
            if DRIVERS.contains(backend.mask()) {
                continue;
            }
            let kinds: heapless::Vec<_, { SyscallOpKind::COUNT }> = SyscallOpKind::ALL
                .into_iter()
                .filter(|&kind| cell(kind, backend, Os::CURRENT).route == Route::Planned)
                .map(|kind| format!("`{kind:?}`"))
                .collect();
            writeln!(out, "- `{backend:?}`: {}", kinds.join(", ")).expect("write");
        }
        out
    }

    /// The text between `<!-- {name}:begin -->` and `<!-- {name}:end -->`
    /// in `docs/coverage.md`.
    pub(super) fn shown(name: &str) -> &'static str {
        let doc = include_str!("../docs/coverage.md");
        let begin = format!("<!-- {name}:begin -->\n");
        let end = format!("<!-- {name}:end -->");
        let (_, rest) = doc.split_once(&begin).expect("start marker");
        let (shown, _) = rest.split_once(&end).expect("end marker");
        shown
    }

    #[test]
    fn the_matrix_in_the_docs_is_current() {
        let rendered = render();
        assert!(
            shown("matrix") == rendered,
            "docs/coverage.md is out of date; the matrix should read:\n{rendered}"
        );
    }

    #[test]
    fn the_table_is_this_build() {
        for kind in SyscallOpKind::ALL {
            for backend in Backend::ALL {
                assert_eq!(
                    COVERAGE[kind.index()][backend.index()],
                    cell(kind, backend, Os::CURRENT),
                    "{kind:?} on {backend:?}"
                );
            }
        }
    }

    /// Spot checks of cells `docs/quirks.md`, "Opt-ins", names.
    #[test]
    fn named_opt_ins_are_classified() {
        use Backend as B;
        use SyscallOpKind as K;
        let at = |kind, backend| cell(kind, backend, Os::Linux);
        assert_eq!(
            at(K::SendZeroCopy, B::LinuxIoUring),
            Cell { route: Route::Native, opt_in: Some(built(OptInTier::T1)) }
        );
        assert_eq!(
            at(K::SendZeroCopy, B::BlockingPool),
            Cell { route: Route::Refused, opt_in: Some(planned(OptInTier::T1)) }
        );
        assert_eq!(
            at(K::Recv, B::BlockingPool),
            Cell { route: Route::Refused, opt_in: Some(planned(OptInTier::T1)) }
        );
        assert_eq!(
            at(K::MemAdvise, B::BlockingPool),
            Cell { route: Route::Native, opt_in: Some(planned(OptInTier::T2)) }
        );
        assert_eq!(
            cell(K::Fallocate, B::BlockingPool, Os::Bsd),
            Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
        );
        assert_eq!(at(K::ReadFixed, B::LinuxIoUring), Cell { route: Route::Planned, opt_in: None });
        assert_eq!(
            cell(K::SignalWait, B::DarwinKqueue, Os::Apple),
            Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
        );
        assert_eq!(
            cell(K::RecvHandles, B::DarwinKqueue, Os::Apple),
            Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
        );
        assert_eq!(
            cell(K::SignalWait, B::BsdKqueue, Os::Bsd),
            Cell { route: Route::Native, opt_in: None }
        );
        assert_eq!(
            cell(K::WatchVnode, B::BsdKqueue, Os::Bsd),
            Cell { route: Route::Native, opt_in: None }
        );
        assert_eq!(
            cell(K::WatchVnode, B::DarwinKqueue, Os::Apple),
            Cell { route: Route::Native, opt_in: None }
        );
        assert_eq!(
            cell(K::SignalWait, B::WinIocp, Os::Windows),
            Cell { route: Route::Native, opt_in: Some(built(OptInTier::T1)) }
        );
        assert_eq!(at(K::ResolveDns, B::LinuxIoUring), Cell { route: Route::Absent, opt_in: None });
        assert_eq!(
            cell(K::ResolveDns, B::WinIocp, Os::Windows),
            Cell { route: Route::Native, opt_in: None }
        );
        assert_eq!(
            at(K::ResolveDns, B::BlockingPool),
            Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
        );
    }
}

/// The inventory of io_uring opcodes against charon's operation kinds
/// (`docs/coverage.md`, "Inventory"): every opcode of the kernel headers
/// `linux-raw-sys` was generated from, and the kind that reaches it.
#[cfg(all(test, target_os = "linux"))]
#[expect(
    clippy::expect_used,
    reason = "test code; `allow-expect-in-tests` does not see this module's cfg"
)]
mod uring_inventory {
    use core::fmt::Write as _;

    use linux_raw_sys::io_uring::io_uring_op as Op;

    use super::tests::shown;
    use crate::op::SyscallOpKind as K;

    /// Each opcode, the kind charon submits it for (`None`: no kind yet),
    /// and what it does.
    const OPCODES: [(Op, Option<K>, &str); 63] = [
        (Op::IORING_OP_NOP, None, "no operation"),
        (Op::IORING_OP_READV, Some(K::Readv), "vectored read"),
        (Op::IORING_OP_WRITEV, Some(K::Writev), "vectored write"),
        (Op::IORING_OP_FSYNC, Some(K::FsSync), "flush a file"),
        (Op::IORING_OP_READ_FIXED, Some(K::ReadFixed), "read into a registered buffer"),
        (Op::IORING_OP_WRITE_FIXED, Some(K::WriteFixed), "write from a registered buffer"),
        (Op::IORING_OP_POLL_ADD, None, "readiness wait"),
        (Op::IORING_OP_POLL_REMOVE, None, "remove a readiness wait"),
        (Op::IORING_OP_SYNC_FILE_RANGE, None, "flush part of a file"),
        (Op::IORING_OP_SENDMSG, Some(K::SendMsg), "send a message (addresses, control data)"),
        (Op::IORING_OP_RECVMSG, Some(K::RecvMsg), "receive a message"),
        (Op::IORING_OP_TIMEOUT, Some(K::Timeout), "timer"),
        (Op::IORING_OP_TIMEOUT_REMOVE, None, "remove or update a timer"),
        (Op::IORING_OP_ACCEPT, Some(K::Accept), "accept a connection"),
        (Op::IORING_OP_ASYNC_CANCEL, Some(K::AsyncCancel), "cancel a request"),
        (Op::IORING_OP_LINK_TIMEOUT, Some(K::LinkTimeout), "timeout for a linked request"),
        (Op::IORING_OP_CONNECT, Some(K::Connect), "connect a socket"),
        (Op::IORING_OP_FALLOCATE, Some(K::Fallocate), "allocate file space"),
        (Op::IORING_OP_OPENAT, Some(K::OpenAt), "open a path"),
        (Op::IORING_OP_CLOSE, Some(K::Close), "close a descriptor"),
        (Op::IORING_OP_FILES_UPDATE, None, "update registered files"),
        (Op::IORING_OP_STATX, Some(K::Statx), "file metadata"),
        (Op::IORING_OP_READ, Some(K::Read), "read"),
        (Op::IORING_OP_WRITE, Some(K::Write), "write"),
        (Op::IORING_OP_FADVISE, None, "advise about file access"),
        (Op::IORING_OP_MADVISE, Some(K::MemAdvise), "advise about memory"),
        (Op::IORING_OP_SEND, Some(K::Send), "send on a socket"),
        (Op::IORING_OP_RECV, Some(K::Recv), "receive on a socket"),
        (Op::IORING_OP_OPENAT2, None, "open a path with resolve flags"),
        (Op::IORING_OP_EPOLL_CTL, None, "change an epoll set"),
        (Op::IORING_OP_SPLICE, Some(K::Splice), "move data through a pipe"),
        (Op::IORING_OP_PROVIDE_BUFFERS, None, "provide buffers for selection"),
        (Op::IORING_OP_REMOVE_BUFFERS, None, "remove provided buffers"),
        (Op::IORING_OP_TEE, Some(K::Tee), "duplicate pipe contents"),
        (Op::IORING_OP_SHUTDOWN, Some(K::Shutdown), "shut down a connection"),
        (Op::IORING_OP_RENAMEAT, Some(K::RenameAt), "rename a path"),
        (Op::IORING_OP_UNLINKAT, Some(K::UnlinkAt), "remove a path"),
        (Op::IORING_OP_MKDIRAT, Some(K::MkdirAt), "create a directory"),
        (Op::IORING_OP_SYMLINKAT, None, "create a symbolic link"),
        (Op::IORING_OP_LINKAT, None, "create a hard link"),
        (Op::IORING_OP_MSG_RING, Some(K::MsgRing), "post to another ring"),
        (Op::IORING_OP_FSETXATTR, None, "set an extended attribute (descriptor)"),
        (Op::IORING_OP_SETXATTR, None, "set an extended attribute (path)"),
        (Op::IORING_OP_FGETXATTR, None, "read an extended attribute (descriptor)"),
        (Op::IORING_OP_GETXATTR, None, "read an extended attribute (path)"),
        (Op::IORING_OP_SOCKET, Some(K::Socket), "create a socket"),
        (Op::IORING_OP_URING_CMD, Some(K::RawUringCmd), "driver-specific command (NVMe, sockets)"),
        (Op::IORING_OP_SEND_ZC, Some(K::SendZeroCopy), "zero-copy send"),
        (Op::IORING_OP_SENDMSG_ZC, Some(K::SendMsgZeroCopy), "zero-copy message send"),
        (Op::IORING_OP_READ_MULTISHOT, None, "repeated reads into provided buffers"),
        (Op::IORING_OP_WAITID, None, "wait for a child process"),
        (Op::IORING_OP_FUTEX_WAIT, Some(K::FutexWait), "wait on a futex"),
        (Op::IORING_OP_FUTEX_WAKE, Some(K::FutexWake), "wake futex waiters"),
        (Op::IORING_OP_FUTEX_WAITV, None, "wait on several futexes"),
        (Op::IORING_OP_FIXED_FD_INSTALL, None, "turn a registered file into a descriptor"),
        (Op::IORING_OP_FTRUNCATE, None, "truncate a file"),
        (Op::IORING_OP_BIND, Some(K::Bind), "bind a socket"),
        (Op::IORING_OP_LISTEN, Some(K::Listen), "listen on a socket"),
        (Op::IORING_OP_RECV_ZC, Some(K::RecvZeroCopy), "zero-copy receive"),
        (Op::IORING_OP_EPOLL_WAIT, None, "wait on an epoll set"),
        (Op::IORING_OP_READV_FIXED, Some(K::ReadvFixed), "vectored read into registered buffers"),
        (
            Op::IORING_OP_WRITEV_FIXED,
            Some(K::WritevFixed),
            "vectored write from registered buffers",
        ),
        (Op::IORING_OP_PIPE, None, "create a pipe"),
    ];

    #[expect(clippy::as_conversions, reason = "repr(u32) discriminant of a C enum")]
    const fn number(op: Op) -> u32 {
        op as u32
    }

    /// The list holds every opcode below `IORING_OP_LAST` once, in order,
    /// so a newer header fails here until its opcodes are classified.
    #[test]
    fn every_opcode_is_listed() {
        assert_eq!(OPCODES.len(), usize::try_from(number(Op::IORING_OP_LAST)).expect("small"));
        for (expected, (op, _, _)) in (0_u32..).zip(OPCODES) {
            assert_eq!(number(op), expected, "{op:?} out of order");
        }
    }

    /// A kind named here is one the io_uring column runs natively or plans.
    #[test]
    fn named_kinds_are_routed_to_io_uring() {
        for (op, kind, _) in OPCODES {
            let Some(kind) = kind else { continue };
            let cell = super::cell(kind, crate::backend::Backend::LinuxIoUring, super::Os::Linux);
            core::assert_matches!(
                cell.route,
                super::Route::Native | super::Route::Planned,
                "{op:?} names {kind:?}, which io_uring does not route"
            );
        }
    }

    fn render() -> String {
        let reached = OPCODES.iter().filter(|(_, kind, _)| kind.is_some()).count();
        let mut out = format!("{reached} of {} opcodes have a kind.\n\n", OPCODES.len());
        out.push_str("| # | Opcode | Does | Kind |\n|---|---|---|---|\n");
        for (op, kind, does) in OPCODES {
            let kind = kind.map_or_else(|| "no kind yet".to_owned(), |kind| format!("`{kind:?}`"));
            writeln!(out, "| {} | `{op:?}` | {does} | {kind} |", number(op)).expect("write");
        }
        out
    }

    #[test]
    fn the_inventory_in_the_docs_is_current() {
        let rendered = render();
        assert!(
            shown("uring") == rendered,
            "docs/coverage.md is out of date; the io_uring inventory should read:\n{rendered}"
        );
    }
}
