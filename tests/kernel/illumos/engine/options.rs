//! `SetOption` on illumos and Solaris.

use super::*;
use crate::options::SocketOption;
use core::num::NonZeroU32;
use rustix::net::sockopt;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;

/// Runs `test` on every primary, with `Inline`, which sets options.
fn inline(test: impl Fn(&mut Engine<'_, Heap>)) {
    for backends in ALL {
        let config = config(backends | BackendMask::INLINE);
        Engine::scope(&PCB, &config, |engine| test(engine)).expect("engine");
    }
}

fn read_int(fd: &impl AsRawFd, level: libc::c_int, name: libc::c_int) -> libc::c_int {
    let mut value: libc::c_int = -1;
    let mut len = libc::socklen_t::try_from(size_of_val(&value)).expect("small");
    // SAFETY: `value` and `len` are live and describe each other.
    let read = unsafe {
        libc::getsockopt(fd.as_raw_fd(), level, name, (&raw mut value).cast(), &raw mut len)
    };
    assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
    value
}

fn set(engine: &mut Engine<'_, Heap>, socket: OwnedFd, option: SocketOption) -> OwnedFd {
    let kept = socket.try_clone().expect("duplicate");
    let id = engine.register(socket).expect("registered");
    let _ticket =
        engine.submit(SyscallOp::SetOption { target: id.into(), option }).expect("submitted");
    let done = only(engine);
    assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{option:?}");
    drop(engine.unregister(id).expect("unregistered"));
    kept
}

#[test]
fn typed_options_reach_the_socket() {
    inline(|engine| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let stream = TcpStream::connect(listener.local_addr().expect("address")).expect("stream");
        let fd = set(engine, stream.into(), SocketOption::TcpNoDelay(true));
        assert!(sockopt::tcp_nodelay(&fd).expect("option"));
        let fd = set(engine, fd, SocketOption::KeepAlive(true));
        assert!(sockopt::socket_keepalive(&fd).expect("option"));
        let fd = set(engine, fd, SocketOption::Ttl(9));
        assert_eq!(sockopt::ip_ttl(&fd).expect("option"), 9);
        let fd = set(engine, fd, SocketOption::Tos(0x10));
        assert_eq!(read_int(&fd, libc::IPPROTO_IP, libc::IP_TOS), 0x10);
        let size = NonZeroU32::new(100_000).expect("not zero");
        let fd = set(engine, fd, SocketOption::RecvBuffer(size));
        assert!(sockopt::socket_recv_buffer_size(&fd).expect("option") >= 100_000);

        let Ok(listener) = TcpListener::bind("[::1]:0") else { return };
        let fd = set(engine, listener.into(), SocketOption::TrafficClass(0x20));
        assert_eq!(read_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS), 0x20);
        let fd = set(engine, fd, SocketOption::HopLimit(9));
        assert_eq!(sockopt::ipv6_unicast_hops(&fd).expect("option"), 9);
    });
}

#[test]
fn other_sockets_are_refused_unchanged() {
    inline(|engine| {
        let datagram = OwnedFd::from(UdpSocket::bind("127.0.0.1:0").expect("socket"));
        let (stream, _other) = UnixStream::pair().expect("pair");
        for socket in [datagram, stream.into()] {
            let id = engine.register(socket).expect("registered");
            let option = SocketOption::KeepAlive(true);
            let refused = engine
                .submit(SyscallOp::SetOption { target: id.into(), option })
                .expect_err("not TCP");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
            let socket = engine.unregister(id).expect("unregistered");
            assert!(!sockopt::socket_keepalive(&socket).expect("option"));
        }
    });
}
