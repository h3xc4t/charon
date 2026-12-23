//! Mach port pairs.
#![expect(unsafe_code, reason = "Mach calls that stand for another program")]

use alloc::ffi::CString;
use core::ffi::{CStr, c_void};

use super::*;
use crate::buf::MachSendRight;
use crate::buf::apple::task;
use crate::quic::{MachInbox, MachPorts};

unsafe extern "C" {
    static bootstrap_port: u32;
    /// Deprecated for launchd services, which these tests do not install.
    fn bootstrap_register(bootstrap: u32, name: *const i8, port: u32) -> i32;
    fn bootstrap_look_up(bootstrap: u32, name: *const i8, port: *mut u32) -> i32;
    fn mach_port_get_refs(task: u32, name: u32, right: u32, refs: *mut u32) -> i32;
    fn mach_port_allocate(task: u32, right: u32, name: *mut u32) -> i32;
    fn mach_port_mod_refs(task: u32, name: u32, right: u32, delta: i32) -> i32;
    fn mach_msg(
        message: *mut c_void,
        option: i32,
        send_size: u32,
        receive_limit: u32,
        receive_name: u32,
        timeout: u32,
        notify: u32,
    ) -> i32;
}
const SEND_RIGHTS: u32 = 0;
const RECEIVE_RIGHTS: u32 = 1;
const DEAD_NAMES: u32 = 4;

fn refs(name: u32, right: u32) -> u32 {
    let mut refs = 0;
    // SAFETY: the kernel writes one count.
    assert_eq!(unsafe { mach_port_get_refs(task(), name, right, &raw mut refs) }, 0);
    refs
}

fn pair() -> [MachPorts; 2] {
    let [a, b] = [(); 2].map(|()| MachInbox::new().expect("inbox"));
    let (to_a, to_b) = (a.send_right().expect("right"), b.send_right().expect("right"));
    [a.connect(to_b), b.connect(to_a)]
}

/// Meet the process that registers `theirs`.
fn meet(ours: &CStr, theirs: &CStr) -> MachPorts {
    let inbox = MachInbox::new().expect("inbox");
    let right = inbox.send_right().expect("right");
    // SAFETY: libSystem set the port, and the name is NUL-terminated.
    let code = unsafe { bootstrap_register(bootstrap_port, ours.as_ptr(), right.as_raw_name()) };
    assert_eq!(code, 0, "register");
    let peer = wait_for("the peer's port", || {
        let mut name = 0;
        // SAFETY: as above, and the call writes one name.
        let code = unsafe { bootstrap_look_up(bootstrap_port, theirs.as_ptr(), &raw mut name) };
        (code == 0).then_some(name)
    });
    // SAFETY: the lookup returned one send right.
    inbox.connect(unsafe { MachSendRight::from_raw(peer) }.expect("right"))
}

fn names(test: &str) -> [CString; 2] {
    // The peer gets the parent's process ID.
    let id = peer_argument().unwrap_or_else(|| std::process::id().to_string());
    ["near", "far"].map(|end| CString::new(format!("charon.{test}.{id}.{end}")).expect("name"))
}

#[test]
fn quic_and_limits() {
    let [mut a, mut b] = pair();
    assert_eq!(exercise(&mut a, &mut b), 5);
}

#[test]
fn quic_between_processes() {
    let [near, far] = names("quic");
    if peer_argument().is_some() {
        return serve(&mut meet(&far, &near));
    }
    let id = std::process::id().to_string();
    let peer = spawn_peer("mach_ports::quic_between_processes", &id);
    request(&mut meet(&near, &far), peer);
}

#[test]
fn a_killed_peer_ends_the_path() {
    let [near, far] = names("kill");
    if peer_argument().is_some() {
        return hang(&mut meet(&far, &near));
    }
    let id = std::process::id().to_string();
    let peer = spawn_peer("mach_ports::a_killed_peer_ends_the_path", &id);
    let mut channel = meet(&near, &far);
    kill(&mut channel, peer);
    let error = wait_for("the kernel's cleanup", || channel.send(b"x").err());
    assert!(matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::WouldBlock));
    wait_for("the port's end", || {
        channel.send(b"x").err().filter(|error| error.kind() == ErrorKind::NotConnected)
    });
}

/// What the peer sent before it closed is still read.
#[test]
fn a_closed_peer_ends_the_path() {
    let [mut a, mut b] = pair();
    b.send(b"last words").expect("send");
    drop(b);
    assert_eq!(kind(a.send(b"x")), ErrorKind::ConnectionReset);
    assert_eq!(kind(a.send(b"x")), ErrorKind::NotConnected);
    assert_eq!(read(&mut a), Ok(b"last words".to_vec()));
    assert_eq!(kind(read(&mut a)), ErrorKind::WouldBlock);
}

/// Neither refused nor accepted sends, nor the drop, leave references.
#[test]
fn no_right_is_leaked() {
    let [mut a, b] = pair();
    let name = b.receiver();
    assert_eq!(refs(name, SEND_RIGHTS), 1);
    while a.send(b"x").is_ok() {}
    for _ in 0..10 {
        assert_eq!(kind(a.send(b"x")), ErrorKind::WouldBlock);
    }
    assert_eq!(refs(name, SEND_RIGHTS), 1);
    drop(b);
    assert_eq!(refs(name, RECEIVE_RIGHTS), 0);
    assert_eq!(refs(name, DEAD_NAMES), 1);
    kind(a.send(b"x"));
    assert_eq!(refs(name, DEAD_NAMES), 1);
}

/// A message with one port descriptor, and an optional reply port.
#[repr(C)]
#[derive(Default)]
struct Rights {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: u32,
    count: u32,
    port: u32,
    pad: u32,
    disposition: u32,
}

/// Refused messages take the rights they carry with them.
#[test]
fn unexpected_rights_are_released() {
    let [mut a, mut b] = pair();
    let mut stray = 0;
    // SAFETY: the kernel writes one name.
    assert_eq!(unsafe { mach_port_allocate(task(), RECEIVE_RIGHTS, &raw mut stray) }, 0);
    // MAKE_SEND, for a reply port and for a descriptor, then a body too long.
    let id = 0x4301_0000 | 4;
    let reply = Rights { bits: 0x1413, size: 28, local: stray, id, ..Default::default() };
    let carried = Rights {
        bits: 0x8000_0013,
        size: 40,
        id,
        count: 1,
        port: stray,
        disposition: 20 << 16,
        ..Default::default()
    };
    let other = Rights { bits: 19, size: 28, id: 7, ..Default::default() };
    for (what, mut message) in [("reply", reply), ("descriptor", carried), ("ID", other)] {
        message.remote = a.receiver();
        let size = message.size;
        // SAFETY: the kernel reads `size` bytes of the live message. This task
        // holds a send right to `a` and the receive right of `stray`.
        let code = unsafe { mach_msg((&raw mut message).cast(), 0x11, size, 0, 0, 0, 0) };
        assert_eq!(code, 0, "{what}");
        assert_eq!(kind(read(&mut a)), ErrorKind::InvalidInput, "{what}");
        assert_eq!(refs(stray, SEND_RIGHTS), 0, "{what}");
        b.send(b"next").expect("send");
        assert_eq!(read(&mut a), Ok(b"next".to_vec()), "after {what}");
    }
    let mut long = [0_u32; 1000];
    long[..6].copy_from_slice(&[19, 4000, a.receiver(), 0, 0, id]);
    // SAFETY: as above.
    assert_eq!(unsafe { mach_msg(long.as_mut_ptr().cast(), 0x11, 4000, 0, 0, 0, 0) }, 0);
    assert_eq!(kind(read(&mut a)), ErrorKind::InvalidInput);
    assert_eq!(kind(read(&mut a)), ErrorKind::WouldBlock);
    // SAFETY: this test owns the receive right.
    assert_eq!(unsafe { mach_port_mod_refs(task(), stray, RECEIVE_RIGHTS, -1) }, 0);
}

/// A kqueue reports the inbox.
#[test]
fn readiness_follows_the_port() {
    let [mut a, b] = pair();
    // SAFETY: takes no arguments.
    let queue = unsafe { libc::kqueue() };
    assert!(queue >= 0);
    let change = libc::kevent {
        ident: usize::try_from(b.receiver()).expect("name"),
        filter: libc::EVFILT_MACHPORT,
        flags: libc::EV_ADD,
        fflags: 0,
        data: 0,
        udata: core::ptr::null_mut(),
    };
    let ready = |changes: &[libc::kevent]| {
        let mut event = change;
        let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let count = i32::try_from(changes.len()).expect("count");
        // SAFETY: both lists are live and have the lengths given.
        unsafe { libc::kevent(queue, changes.as_ptr(), count, &raw mut event, 1, &raw const now) }
    };
    assert_eq!(ready(&[change]), 0);
    a.send(b"x").expect("send");
    assert_eq!(ready(&[]), 1);
    // SAFETY: this test owns the descriptor.
    assert_eq!(unsafe { libc::close(queue) }, 0);
}
