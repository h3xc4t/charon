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

use crate::backend::{Backend, BackendMask, capable};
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
    /// No route keeps the contract: the backend has no mechanism, or only
    /// an opt-in reaches one (see [`Cell::opt_in`]).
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
#[must_use]
pub const fn native(backend: Backend, os: Os) -> KindSet {
    use SyscallOpKind as K;
    match (backend, os) {
        (Backend::Inline, _) => KindSet::of(&[K::Read, K::Write, K::Timeout]),
        (Backend::LinuxIoUring, Os::Linux) => KindSet::of(&[
            K::Read,
            K::Write,
            K::FsSync,
            K::Recv,
            K::Send,
            K::SendZeroCopy,
            K::Socket,
            K::Accept,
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
            K::MemAdvise,
            K::AsyncCancel,
        ]),
        (Backend::LinuxEpoll, Os::Linux) | (Backend::BsdKqueue, Os::Bsd) => {
            READINESS.union(KindSet::of(&[K::Send]))
        }
        (Backend::DarwinKqueue, Os::Apple) => READINESS,
        (Backend::WinIocp, Os::Windows) => {
            KindSet::of(&[K::Read, K::Write, K::Recv, K::Send, K::Timeout, K::AsyncCancel])
        }
        (Backend::BlockingPool, _) => {
            let mut set = KindSet::of(&[K::Read, K::Write, K::FsSync, K::AsyncCancel]);
            if matches!(os, Os::Linux) {
                set = set.union(KindSet::of(&[
                    K::Statx,
                    K::Fallocate,
                    K::CopyFileRange,
                    K::MemAdvise,
                ]));
            }
            if os.is_unix() {
                set = set.union(KindSet::of(&[
                    K::Socket,
                    K::Shutdown,
                    K::OpenAt,
                    K::Close,
                    K::MkdirAt,
                    K::UnlinkAt,
                    K::RenameAt,
                ]));
            }
            set
        }
        _ => KindSet::EMPTY,
    }
}

/// What the Unix readiness drivers take on every system. `Send` is added
/// where it cannot raise `SIGPIPE` (not on Apple systems, which lack
/// `MSG_NOSIGNAL`).
const READINESS: KindSet = KindSet::of(&[
    SyscallOpKind::Read,
    SyscallOpKind::Write,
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
    .union(BackendMask::BLOCKING_POOL);

/// Routing-table entries whose mechanism the backend lacks: they are
/// listed so that an opt-in could use them, not because a contract-keeping
/// route exists. The pool cannot send or receive without copying.
const fn mechanism_absent(kind: SyscallOpKind, backend: Backend) -> bool {
    matches!(
        (kind, backend),
        (SyscallOpKind::SendZeroCopy | SyscallOpKind::RecvZeroCopy, Backend::BlockingPool)
    )
}

const fn built(tier: OptInTier) -> OptIn {
    OptIn { tier, status: Status::Built }
}

const fn planned(tier: OptInTier) -> OptIn {
    OptIn { tier, status: Status::Planned }
}

/// The worst opt-in for `kind` on `backend` (`docs/quirks.md`, "Opt-ins").
const fn opt_in(kind: SyscallOpKind, backend: Backend) -> Option<OptIn> {
    use Backend as B;
    use SyscallOpKind as K;
    match (kind, backend) {
        // Q1: leak zero-copy buffers a stalled peer never releases.
        (K::SendZeroCopy, B::LinuxIoUring) => Some(built(OptInTier::T1)),
        // A copying send where `SEND_ZC` is missing (P10); work that can
        // wait on another party, on the pool (P8); copying across file
        // systems through user space (P10).
        (
            K::SendZeroCopy,
            B::LinuxEpoll | B::DarwinKqueue | B::BsdKqueue | B::WinIocp | B::BlockingPool,
        )
        | (
            K::Read
            | K::Write
            | K::Recv
            | K::Send
            | K::Accept
            | K::Connect
            | K::Timeout
            | K::CopyFileRange,
            B::BlockingPool,
        ) => Some(planned(OptInTier::T1)),
        // `DontNeed` beyond the buffer or on a pinned slab (T2); other
        // advice beyond the buffer, or on part of a huge page, is T1.
        (K::MemAdvise, B::LinuxIoUring | B::BlockingPool) => Some(planned(OptInTier::T2)),
        _ => None,
    }
}

/// The classification of `kind` on `backend`, for a build for `os`.
#[must_use]
pub const fn cell(kind: SyscallOpKind, backend: Backend, os: Os) -> Cell {
    let route = if !capable(kind).contains(backend.mask()) || mechanism_absent(kind, backend) {
        Route::Absent
    } else if native(backend, os).contains(kind) {
        Route::Native
    } else {
        Route::Planned
    };
    Cell { route, opt_in: opt_in(kind, backend) }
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
            assert!(!set.contains(*kind) || !mechanism_absent(*kind, *backend), "no mechanism");
            kinds = rest;
        }
        backends = rest;
    }
}

const _: () = {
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

    const MATRIX_BEGIN: &str = "<!-- matrix:begin -->\n";
    const MATRIX_END: &str = "<!-- matrix:end -->";

    /// The columns of the matrix: each backend with a driver, and the
    /// system it is shown for.
    const COLUMNS: [(&str, Backend, Os); 9] = [
        ("Inline", Backend::Inline, Os::Linux),
        ("io_uring", Backend::LinuxIoUring, Os::Linux),
        ("epoll", Backend::LinuxEpoll, Os::Linux),
        ("pool (Linux)", Backend::BlockingPool, Os::Linux),
        ("kqueue (Apple)", Backend::DarwinKqueue, Os::Apple),
        ("kqueue (BSD)", Backend::BsdKqueue, Os::Bsd),
        ("pool (Apple, BSD)", Backend::BlockingPool, Os::Bsd),
        ("IOCP", Backend::WinIocp, Os::Windows),
        ("pool (Windows)", Backend::BlockingPool, Os::Windows),
    ];

    fn code(cell: Cell) -> String {
        let route = match cell.route {
            Route::Native => "N",
            Route::Planned => "P",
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
            let kinds: Vec<_> = SyscallOpKind::ALL
                .into_iter()
                .filter(|&kind| cell(kind, backend, Os::CURRENT).route == Route::Planned)
                .map(|kind| format!("`{kind:?}`"))
                .collect();
            writeln!(out, "- `{backend:?}`: {}", kinds.join(", ")).expect("write");
        }
        out
    }

    #[test]
    fn the_matrix_in_the_docs_is_current() {
        let doc = include_str!("../docs/coverage.md");
        let (_, rest) = doc.split_once(MATRIX_BEGIN).expect("matrix start marker");
        let (shown, _) = rest.split_once(MATRIX_END).expect("matrix end marker");
        let rendered = render();
        assert!(
            shown == rendered,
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
            Cell { route: Route::Absent, opt_in: Some(planned(OptInTier::T1)) }
        );
        assert_eq!(
            at(K::Recv, B::BlockingPool),
            Cell { route: Route::Absent, opt_in: Some(planned(OptInTier::T1)) }
        );
        assert_eq!(
            at(K::MemAdvise, B::BlockingPool),
            Cell { route: Route::Native, opt_in: Some(planned(OptInTier::T2)) }
        );
        assert_eq!(
            at(K::LinkTimeout, B::LinuxIoUring),
            Cell { route: Route::Planned, opt_in: None }
        );
        assert_eq!(at(K::ResolveDns, B::LinuxIoUring), Cell { route: Route::Absent, opt_in: None });
    }
}
