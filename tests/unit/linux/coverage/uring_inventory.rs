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
    (Op::IORING_OP_WRITEV_FIXED, Some(K::WritevFixed), "vectored write from registered buffers"),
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
