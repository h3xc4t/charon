//! POSIX message queue pairs.

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::*;
use crate::quic::PosixQueues;

fn pair() -> (String, [PosixQueues; 2]) {
    let name = unique();
    let a = PosixQueues::create(&name).expect("create");
    let b = PosixQueues::open(&name).expect("open");
    (name, [a, b])
}

fn ready(descriptor: std::os::fd::BorrowedFd<'_>, flags: PollFlags) -> bool {
    let now = Timespec { tv_sec: 0, tv_nsec: 0 };
    poll(&mut [PollFd::new(&descriptor, flags)], Some(&now)).expect("poll") == 1
}

#[test]
fn quic_and_limits() {
    let (name, [mut a, mut b]) = pair();
    assert_eq!(exercise(&mut a, &mut b), 8);
    drop(b);
    drop(a);
    assert_eq!(kind(PosixQueues::open(&name)), ErrorKind::NotFound);
    assert_eq!(kind(PosixQueues::remove(&name)), ErrorKind::NotFound);
}

#[test]
fn readiness_follows_the_queues() {
    let (_, [mut a, mut b]) = pair();
    assert!(!ready(b.receiver(), PollFlags::IN));
    assert!(ready(a.sender(), PollFlags::OUT));
    while a.send(b"x").is_ok() {}
    assert!(ready(b.receiver(), PollFlags::IN));
    assert!(!ready(a.sender(), PollFlags::OUT));
    read(&mut b).expect("receive");
    assert!(ready(a.sender(), PollFlags::OUT));
}

#[test]
fn quic_between_processes() {
    if let Some(name) = peer_argument() {
        return serve(&mut PosixQueues::open(&name).expect("open"));
    }
    let name = unique();
    let mut near = PosixQueues::create(&name).expect("create");
    request(&mut near, spawn_peer("posix_queues::quic_between_processes", &name));
}

/// Nothing reports a dead peer. Its queue fills up.
#[test]
fn a_killed_peer_leaves_a_full_queue() {
    if let Some(name) = peer_argument() {
        return hang(&mut PosixQueues::open(&name).expect("open"));
    }
    let name = unique();
    let mut near = PosixQueues::create(&name).expect("create");
    kill(&mut near, spawn_peer("posix_queues::a_killed_peer_leaves_a_full_queue", &name));
    for _ in 0..8 {
        near.send(b"x").expect("room");
    }
    assert_eq!(kind(near.send(b"x")), ErrorKind::WouldBlock);
}

/// A crash leaves the names. No new pair takes them over by mistake.
#[test]
fn stale_names_are_refused_until_removed() {
    let name = unique();
    let crashed = PosixQueues::create(&name).expect("create");
    assert_eq!(kind(PosixQueues::create(&name)), ErrorKind::AlreadyExists);
    PosixQueues::open(&name).expect("the refusal removed nothing");
    PosixQueues::remove(&name).expect("remove");
    assert_eq!(kind(PosixQueues::open(&name)), ErrorKind::NotFound);
    drop(crashed);
    drop(PosixQueues::create(&name).expect("the name is free"));
}

#[test]
fn bad_names_and_foreign_queues_are_refused() {
    for name in ["", "a/b", "."] {
        assert_eq!(kind(PosixQueues::create(name)), ErrorKind::InvalidInput);
        assert_eq!(kind(PosixQueues::open(name)), ErrorKind::InvalidInput);
    }
    let (name, _ends) = pair();
    // Half a pair is not one.
    remove_one(&name, '1');
    assert_eq!(kind(PosixQueues::open(&name)), ErrorKind::NotFound);
    PosixQueues::remove(&name).expect("the other half");
    // Queues of another message size.
    for side in ['0', '1'] {
        make_queue(&name, side, 64);
    }
    assert_eq!(kind(PosixQueues::open(&name)), ErrorKind::InvalidInput);
    PosixQueues::remove(&name).expect("remove");
}

fn path(name: &str, side: char) -> alloc::ffi::CString {
    alloc::ffi::CString::new(format!("/{name}.{side}")).expect("name")
}

#[expect(unsafe_code, reason = "a queue of another process")]
fn remove_one(name: &str, side: char) {
    // SAFETY: the name is NUL-terminated.
    assert_eq!(unsafe { libc::mq_unlink(path(name, side).as_ptr()) }, 0);
}

#[expect(unsafe_code, reason = "a queue with another message size")]
fn make_queue(name: &str, side: char, bytes: core::ffi::c_long) {
    // SAFETY: all-zero is a valid `mq_attr`.
    let mut attributes: libc::mq_attr = unsafe { core::mem::zeroed() };
    attributes.mq_maxmsg = 1;
    attributes.mq_msgsize = bytes;
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_RDWR;
    let mode: libc::c_uint = 0o600;
    // SAFETY: the name is NUL-terminated and the attributes are live.
    let descriptor =
        unsafe { libc::mq_open(path(name, side).as_ptr(), flags, mode, &raw const attributes) };
    // SAFETY: `descriptor` is what the call above returned.
    assert_eq!(unsafe { libc::mq_close(descriptor) }, 0, "{}", std::io::Error::last_os_error());
}

/// Run where `fs.mqueue.msgsize_max` is below 1200, such as an IPC namespace
/// that `CHARON_LOW_MESSAGE_LIMITS` announces.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires low message limits, announced by CHARON_LOW_MESSAGE_LIMITS"]
fn a_low_system_limit_is_refused_at_creation() {
    assert!(std::env::var_os("CHARON_LOW_MESSAGE_LIMITS").is_some(), "no low limits");
    let name = unique();
    assert_eq!(kind(PosixQueues::create(&name)), ErrorKind::InvalidInput);
    assert_eq!(kind(PosixQueues::open(&name)), ErrorKind::NotFound);
}

/// Without `mqueuefs` a queue call would end the process.
#[cfg(target_os = "freebsd")]
#[test]
#[ignore = "requires FreeBSD without mqueuefs"]
fn queues_are_unsupported_without_the_module() {
    assert_eq!(kind(PosixQueues::create(&unique())), ErrorKind::Unsupported);
    assert_eq!(kind(PosixQueues::open(&unique())), ErrorKind::Unsupported);
    assert_eq!(kind(PosixQueues::remove(&unique())), ErrorKind::Unsupported);
}
