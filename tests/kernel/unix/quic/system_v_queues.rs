//! System V message queue pairs. macOS and FreeBSD have room for 13 packets in
//! all queues together, so the tests take turns.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::*;
use crate::quic::SystemVQueues;

/// One test at a time may count on room in the system's queues.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn argument(ids: [i32; 2]) -> String {
    ids.map(|id| id.to_string()).join(",")
}

fn open(argument: &str) -> SystemVQueues {
    let (first, second) = argument.split_once(',').expect("two IDs");
    let ids = [first, second].map(|id| id.parse().expect("ID"));
    SystemVQueues::open(ids).expect("open")
}

#[test]
fn quic_and_limits() {
    let _turn = turn();
    let (mut a, ids) = SystemVQueues::create().expect("create");
    let mut b = SystemVQueues::open(ids).expect("open");
    exercise(&mut a, &mut b);
    drop(b);
    // Dropping one end removed the queues for both.
    assert_eq!(kind(a.send(b"x")), ErrorKind::ConnectionReset);
    assert_eq!(kind(a.send(b"x")), ErrorKind::NotConnected);
    assert_eq!(kind(read(&mut a)), ErrorKind::NotConnected);
    drop(a);
    assert_eq!(kind(SystemVQueues::open(ids)), ErrorKind::NotFound);
    SystemVQueues::remove(ids).expect_err("nothing left");
}

#[test]
fn quic_between_processes() {
    if let Some(ids) = peer_argument() {
        return serve(&mut open(&ids));
    }
    let _turn = turn();
    let (mut near, ids) = SystemVQueues::create().expect("create");
    request(&mut near, spawn_peer("system_v_queues::quic_between_processes", &argument(ids)));
}

/// A killed peer removes nothing and nothing reports it.
#[test]
fn a_killed_peer_leaves_a_full_queue() {
    if let Some(ids) = peer_argument() {
        return hang(&mut open(&ids));
    }
    let _turn = turn();
    let (mut near, ids) = SystemVQueues::create().expect("create");
    let test = "system_v_queues::a_killed_peer_leaves_a_full_queue";
    kill(&mut near, spawn_peer(test, &argument(ids)));
    while near.send(&[1; PACKET_LIMIT]).is_ok() {}
    assert_eq!(kind(near.send(&[1; PACKET_LIMIT])), ErrorKind::WouldBlock);
}

/// Losing one queue ends the path and removes the other.
#[test]
fn a_removed_queue_ends_the_path() {
    let _turn = turn();
    for lost in [0, 1] {
        let (mut near, ids) = SystemVQueues::create().expect("create");
        remove_one(*ids.get(lost).expect("two"));
        assert_eq!(kind(SystemVQueues::open(ids)), ErrorKind::NotFound);
        let error = if lost == 0 { near.send(b"x") } else { read(&mut near).map(drop) };
        assert_eq!(kind(error), ErrorKind::ConnectionReset);
        SystemVQueues::remove(ids).expect_err("both are gone");
    }
}

#[test]
fn bad_ids_are_refused() {
    let _turn = turn();
    assert_eq!(kind(SystemVQueues::open([-1, -2])), ErrorKind::NotFound);
    let (_near, [id, _]) = SystemVQueues::create().expect("create");
    assert_eq!(kind(SystemVQueues::open([id, id])), ErrorKind::InvalidInput);
}

/// A message that is too long does not block the queue.
#[test]
fn foreign_messages_are_refused_one_by_one() {
    let _turn = turn();
    let (mut near, [_, id]) = SystemVQueues::create().expect("create");
    for (what, message_kind, len) in
        [("too long", 0x4301, PACKET_LIMIT + 1), ("empty", 0x4301, 0), ("another type", 1, 4)]
    {
        put(id, message_kind, len);
        assert_eq!(kind(read(&mut near)), ErrorKind::InvalidInput, "{what}");
        put(id, 0x4301, 4);
        assert_eq!(read(&mut near), Ok(vec![0; 4]), "after {what}");
    }
}

/// Run where `kernel.msgmax` is below 1200.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires low message limits, announced by CHARON_LOW_MESSAGE_LIMITS"]
fn a_low_system_limit_is_refused_at_creation() {
    assert!(std::env::var_os("CHARON_LOW_MESSAGE_LIMITS").is_some(), "no low limits");
    let queues = || std::fs::read_to_string("/proc/sysvipc/msg").expect("list").lines().count();
    let before = queues();
    assert_eq!(kind(SystemVQueues::create()), ErrorKind::InvalidInput);
    assert_eq!(queues(), before, "nothing is left");
}

#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "sys/msg.h, which the libc crate lacks here")]
unsafe extern "C" {
    fn msgsnd(id: i32, message: *const core::ffi::c_void, len: usize, flags: i32) -> i32;
    fn msgctl(id: i32, command: i32, status: *mut core::ffi::c_void) -> i32;
}
#[cfg(not(target_os = "macos"))]
use libc::{msgctl, msgsnd};

#[expect(unsafe_code, reason = "another process's removal")]
fn remove_one(id: i32) {
    // SAFETY: `IPC_RMID` ignores the pointer.
    assert_eq!(unsafe { msgctl(id, libc::IPC_RMID, core::ptr::null_mut()) }, 0);
}

#[expect(unsafe_code, reason = "a message of another form")]
fn put(id: i32, message_kind: core::ffi::c_long, len: usize) {
    #[repr(C)]
    struct Message(core::ffi::c_long, [u8; PACKET_LIMIT + 1]);
    let message = Message(message_kind, [0; PACKET_LIMIT + 1]);
    assert!(len <= message.1.len());
    // SAFETY: the kernel reads the type and `len` bytes of the live message.
    let sent = unsafe { msgsnd(id, (&raw const message).cast(), len, libc::IPC_NOWAIT) };
    assert_eq!(sent, 0, "{}", std::io::Error::last_os_error());
}
