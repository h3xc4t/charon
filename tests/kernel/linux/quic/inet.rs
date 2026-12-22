use super::{LocalMode, PACKET_LIMIT, carrier_exchange};
use crate::error::ErrorKind;
use crate::quic::{RawIp, Sctp};
use core::net::SocketAddr;
use rustix::net::{self, AddressFamily, SocketFlags, SocketType, ipproto};
use std::os::fd::OwnedFd;
use std::time::Instant;

fn socket() -> OwnedFd {
    net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Some(ipproto::SCTP),
    )
    .expect("SCTP socket")
}

fn pair() -> (OwnedFd, OwnedFd) {
    let listener = socket();
    net::bind(&listener, &SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    net::listen(&listener, 1).expect("listen");
    let client = socket();
    net::connect(&client, &net::getsockname(&listener).expect("address")).expect("connect");
    (client, net::accept(&listener).expect("accept"))
}

fn next(socket: &mut Sctp, buffer: &mut [u8]) -> Result<usize, ErrorKind> {
    let start = Instant::now();
    loop {
        match socket.recv(buffer) {
            Ok(data) => return Ok(data.len()),
            Err(e) if e.kind() == ErrorKind::WouldBlock => assert!(start.elapsed().as_secs() < 3),
            Err(e) => return Err(e.kind()),
        }
    }
}

#[test]
#[ignore = "requires Linux SCTP"]
fn carrier_over_sctp() {
    let (a, b) = pair();
    let (_, a) = Sctp::new(a, u16::MAX).expect_err("stream range");
    let mut a = Sctp::new(a, 1).expect("client");
    let mut b = Sctp::new(b, 1).expect("server");
    assert_eq!(a.peer().stream, 1);
    assert!(a.send(&[]).is_err());
    assert!(a.send(&[0; PACKET_LIMIT + 1]).is_err());
    assert!(b.recv(&mut [0; 1]).is_err());
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (src, dst) = if forward { (&mut a, &mut b) } else { (&mut b, &mut a) };
        src.send(packet).expect("send");
        next(dst, buffer).expect("delivery")
    });
    drop(a);
    assert_eq!(next(&mut b, &mut [0; PACKET_LIMIT]), Err(ErrorKind::ConnectionReset));
    assert_eq!(b.send(&[1]).expect_err("retired").kind(), ErrorKind::NotConnected);
}

#[test]
#[ignore = "requires Linux SCTP"]
fn sctp_partial_and_wrong_stream_retire_path() {
    for stream in [0, 1] {
        let (a, b) = pair();
        let mut b = Sctp::new(b, stream).expect("server");
        let mut buffer = [0; PACKET_LIMIT];
        let size = if stream == 0 { PACKET_LIMIT + 1 } else { 1 };
        net::send(&a, [7; PACKET_LIMIT + 1].get(..size).expect("packet"), net::SendFlags::NOSIGNAL)
            .expect("send");
        assert_eq!(next(&mut b, &mut buffer), Err(ErrorKind::InvalidInput));
        assert_eq!(next(&mut b, &mut buffer), Err(ErrorKind::NotConnected));
    }
}

fn routes() -> (RawIp, RawIp) {
    let a = [127, 0, 0, 1].into();
    let b = [127, 0, 0, 2].into();
    (RawIp::new(a, b).expect("route"), RawIp::new(b, a).expect("reverse"))
}

#[test]
#[ignore = "run without CAP_NET_RAW"]
fn raw_ip_privilege_denied() {
    let err = routes().0.open_v4().expect_err("unprivileged");
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(err.os_code(), libc::EPERM);
}

#[test]
#[ignore = "requires CAP_NET_RAW in an isolated network namespace with loopback up"]
fn carrier_over_raw_ip() {
    let (a, b) = routes();
    let client = a.open_v4().expect("client");
    let server = b.open_v4().expect("server");
    carrier_exchange(LocalMode::Record, |forward, packet, buffer| {
        let (src, dst, route) = if forward { (&client, &server, b) } else { (&server, &client, a) };
        assert_eq!(net::send(src, packet, net::SendFlags::empty()).expect("send"), packet.len());
        let mut wire = [0; PACKET_LIMIT + 60];
        let (n, len) = net::recv(dst, &mut wire[..], net::RecvFlags::TRUNC).expect("recv");
        assert_eq!(n, len);
        let payload = route.decode(wire.get(..n).expect("size")).expect("envelope");
        buffer.get_mut(..payload.len()).expect("space").copy_from_slice(payload);
        payload.len()
    });
}
