use core::fmt::Write as _;

use linux_raw_sys::io_uring::io_uring_op as Op;

use super::tests::shown;
use crate::op::SyscallOpKind as K;

#[derive(Clone, Copy)]
enum Disposition {
    Operation(K),
    PlannedOperation,
    PlannedRoute,
    Internal(Option<K>),
    Gated(K),
    Withheld(K),
}

impl Disposition {
    const fn kind(self) -> Option<K> {
        match self {
            Self::Operation(kind) | Self::Gated(kind) | Self::Withheld(kind) => Some(kind),
            Self::Internal(kind) => kind,
            Self::PlannedOperation | Self::PlannedRoute => None,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Operation(_) => "Public operation route",
            Self::PlannedOperation => "Planned operation",
            Self::PlannedRoute => "Planned route",
            Self::Internal(_) => "Internal",
            Self::Gated(_) => "Gated extension",
            Self::Withheld(_) => "Refused pending contract",
        }
    }
}

use Disposition::{Gated, Internal, Operation, PlannedOperation, PlannedRoute, Withheld};

/// Each pinned opcode has an explicit disposition and a description.
const OPCODES: [(Op, Disposition, &str); 63] = [
    (Op::IORING_OP_NOP, Internal(None), "no operation"),
    (Op::IORING_OP_READV, Operation(K::Readv), "vectored read"),
    (Op::IORING_OP_WRITEV, Operation(K::Writev), "vectored write"),
    (Op::IORING_OP_FSYNC, Operation(K::FsSync), "flush a file"),
    (Op::IORING_OP_READ_FIXED, Internal(Some(K::ReadFixed)), "read into a registered buffer"),
    (Op::IORING_OP_WRITE_FIXED, Internal(Some(K::WriteFixed)), "write from a registered buffer"),
    (Op::IORING_OP_POLL_ADD, Internal(None), "readiness wait"),
    (Op::IORING_OP_POLL_REMOVE, Internal(None), "remove a readiness wait"),
    (Op::IORING_OP_SYNC_FILE_RANGE, Operation(K::SyncFileRange), "flush part of a file"),
    (Op::IORING_OP_SENDMSG, Operation(K::SendMsg), "send a message (addresses, control data)"),
    (Op::IORING_OP_RECVMSG, Operation(K::RecvMsg), "receive a message"),
    (Op::IORING_OP_TIMEOUT, Operation(K::Timeout), "timer"),
    (Op::IORING_OP_TIMEOUT_REMOVE, Internal(None), "remove or update a timer"),
    (Op::IORING_OP_ACCEPT, Operation(K::Accept), "accept a connection"),
    (Op::IORING_OP_ASYNC_CANCEL, Internal(Some(K::AsyncCancel)), "cancel a request"),
    (Op::IORING_OP_LINK_TIMEOUT, Operation(K::LinkTimeout), "timeout for a linked request"),
    (Op::IORING_OP_CONNECT, Operation(K::Connect), "connect a socket"),
    (Op::IORING_OP_FALLOCATE, Operation(K::Fallocate), "allocate file space"),
    (Op::IORING_OP_OPENAT, Operation(K::OpenAt), "open a path"),
    (Op::IORING_OP_CLOSE, Operation(K::Close), "close a descriptor"),
    (Op::IORING_OP_FILES_UPDATE, Internal(None), "update registered files"),
    (Op::IORING_OP_STATX, Operation(K::Statx), "file metadata"),
    (Op::IORING_OP_READ, Operation(K::Read), "read"),
    (Op::IORING_OP_WRITE, Operation(K::Write), "write"),
    (Op::IORING_OP_FADVISE, Operation(K::FileAdvise), "advise about file access"),
    (Op::IORING_OP_MADVISE, Operation(K::MemAdvise), "advise about memory"),
    (Op::IORING_OP_SEND, Operation(K::Send), "send on a socket"),
    (Op::IORING_OP_RECV, Operation(K::Recv), "receive on a socket"),
    (Op::IORING_OP_OPENAT2, Operation(K::OpenAt), "open a path with resolve flags"),
    (Op::IORING_OP_EPOLL_CTL, Internal(None), "change an epoll set"),
    (Op::IORING_OP_SPLICE, Operation(K::Splice), "move data through a pipe"),
    (Op::IORING_OP_PROVIDE_BUFFERS, Internal(None), "provide buffers for selection"),
    (Op::IORING_OP_REMOVE_BUFFERS, Internal(None), "remove provided buffers"),
    (Op::IORING_OP_TEE, Operation(K::Tee), "duplicate pipe contents"),
    (Op::IORING_OP_SHUTDOWN, Operation(K::Shutdown), "shut down a connection"),
    (Op::IORING_OP_RENAMEAT, Operation(K::RenameAt), "rename a path"),
    (Op::IORING_OP_UNLINKAT, Operation(K::UnlinkAt), "remove a path"),
    (Op::IORING_OP_MKDIRAT, Operation(K::MkdirAt), "create a directory"),
    (Op::IORING_OP_SYMLINKAT, Operation(K::SymlinkAt), "create a symbolic link"),
    (Op::IORING_OP_LINKAT, Operation(K::LinkAt), "create a hard link"),
    (Op::IORING_OP_MSG_RING, Internal(Some(K::MsgRing)), "post to another ring"),
    (Op::IORING_OP_FSETXATTR, Operation(K::FSetXattr), "set an extended attribute (descriptor)"),
    (Op::IORING_OP_SETXATTR, Operation(K::SetXattr), "set an extended attribute (path)"),
    (Op::IORING_OP_FGETXATTR, Operation(K::FGetXattr), "read an extended attribute (descriptor)"),
    (Op::IORING_OP_GETXATTR, Operation(K::GetXattr), "read an extended attribute (path)"),
    (Op::IORING_OP_SOCKET, Operation(K::Socket), "create a socket"),
    (Op::IORING_OP_URING_CMD, Gated(K::RawUringCmd), "driver-specific command (NVMe, sockets)"),
    (Op::IORING_OP_SEND_ZC, Operation(K::SendZeroCopy), "zero-copy send"),
    (Op::IORING_OP_SENDMSG_ZC, Operation(K::SendMsgZeroCopy), "zero-copy message send"),
    (Op::IORING_OP_READ_MULTISHOT, PlannedRoute, "repeated reads into provided buffers"),
    (Op::IORING_OP_WAITID, PlannedOperation, "wait for a child process"),
    (Op::IORING_OP_FUTEX_WAIT, Withheld(K::FutexWait), "wait on a futex"),
    (Op::IORING_OP_FUTEX_WAKE, Withheld(K::FutexWake), "wake futex waiters"),
    (Op::IORING_OP_FUTEX_WAITV, PlannedRoute, "wait on several futexes"),
    (Op::IORING_OP_FIXED_FD_INSTALL, Internal(None), "turn a registered file into a descriptor"),
    (Op::IORING_OP_FTRUNCATE, Operation(K::Truncate), "truncate a file"),
    (Op::IORING_OP_BIND, Operation(K::Bind), "bind a socket"),
    (Op::IORING_OP_LISTEN, Operation(K::Listen), "listen on a socket"),
    (Op::IORING_OP_RECV_ZC, Operation(K::RecvZeroCopy), "zero-copy receive"),
    (Op::IORING_OP_EPOLL_WAIT, Internal(None), "wait on an epoll set"),
    (
        Op::IORING_OP_READV_FIXED,
        Internal(Some(K::ReadvFixed)),
        "vectored read into registered buffers",
    ),
    (
        Op::IORING_OP_WRITEV_FIXED,
        Internal(Some(K::WritevFixed)),
        "vectored write from registered buffers",
    ),
    (Op::IORING_OP_PIPE, PlannedOperation, "create a pipe"),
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
    for (op, disposition, _) in OPCODES {
        let Some(kind) = disposition.kind() else { continue };
        let cell = super::cell(kind, crate::backend::Backend::LinuxIoUring, super::Os::Linux);
        core::assert_matches!(
            cell.route,
            super::Route::Native | super::Route::Planned,
            "{op:?} names {kind:?}, which io_uring does not route"
        );
    }
}

fn render() -> String {
    let mut out =
        String::from("| # | Opcode | Does | Disposition | Kind |\n|---|---|---|---|---|\n");
    for (op, disposition, does) in OPCODES {
        let kind = disposition.kind().map_or_else(|| "—".to_owned(), |kind| format!("`{kind:?}`"));
        writeln!(out, "| {} | `{op:?}` | {does} | {} | {kind} |", number(op), disposition.label())
            .expect("write");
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
