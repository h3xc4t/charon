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
    // reads and writes and the user-space copy have built T1 gates.
    let cell = cell(SyscallOpKind::Transfer, Backend::BlockingPool, Os::Linux);
    assert_eq!(cell.opt_in, Some(t1));
}

/// The columns of the matrix: each backend with a driver, and the
/// system it is shown for.
const COLUMNS: [(&str, Backend, Os); 17] = [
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
    ("event ports", Backend::SolarisEventPorts, Os::Solaris),
    ("pool (illumos/Solaris)", Backend::BlockingPool, Os::Solaris),
    ("Inline (Redox)", Backend::Inline, Os::Redox),
    ("event (Redox)", Backend::RedoxEvent, Os::Redox),
    ("pool (Redox)", Backend::BlockingPool, Os::Redox),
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
    let doc = include_str!("../../../docs/coverage.md");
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
        Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
    );
    assert_eq!(
        at(K::Recv, B::BlockingPool),
        Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
    );
    assert_eq!(
        at(K::MemAdvise, B::BlockingPool),
        Cell { route: Route::Native, opt_in: Some(built(OptInTier::T2)) }
    );
    assert_eq!(
        cell(K::MemAdvise, B::BlockingPool, Os::Apple),
        Cell { route: Route::Native, opt_in: Some(built(OptInTier::T1)) }
    );
    assert_eq!(cell(K::MemAdvise, B::BlockingPool, Os::Windows).opt_in, Some(built(OptInTier::T2)));
    assert_eq!(cell(K::MemAdvise, B::BlockingPool, Os::Windows).route, Route::Native);
    assert_eq!(cell(K::MemAdvise, B::WinIocp, Os::Windows).route, Route::Absent);
    assert_eq!(
        cell(K::Fallocate, B::BlockingPool, Os::Bsd),
        Cell { route: Route::Refused, opt_in: Some(built(OptInTier::T1)) }
    );
    assert_eq!(at(K::RecvZeroCopy, B::LinuxIoUring), Cell { route: Route::Planned, opt_in: None });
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
    assert_eq!(at(K::ReadDirect, B::LinuxLibaio), Cell { route: Route::Native, opt_in: None });
    assert_eq!(at(K::WriteDirect, B::LinuxLibaio), Cell { route: Route::Native, opt_in: None });
}

#[test]
fn redox_refuses_unavailable_or_unsafe_transfer_mechanisms() {
    use SyscallOpKind as K;
    let pool = native(Backend::BlockingPool, Os::Redox);
    let inline = native(Backend::Inline, Os::Redox);
    for kind in [K::Read, K::Write, K::OpenAt, K::MkdirAt, K::UnlinkAt, K::FsSync] {
        assert!(pool.contains(kind), "{kind:?}");
    }
    for kind in [
        K::Readv,
        K::Writev,
        K::ReadDirect,
        K::WriteDirect,
        K::ReadvDirect,
        K::WritevDirect,
        K::LockFile,
        K::UnlockFile,
    ] {
        assert!(!pool.contains(kind), "{kind:?}");
        assert!(!inline.contains(kind), "{kind:?}");
    }
}
