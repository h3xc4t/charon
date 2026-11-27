use std::os::fd::AsFd as _;

use super::super::ZeroRead;
use super::zero_read;

/// Only message sockets read an empty message; a byte stream, a
/// `SOCK_SEQPACKET` socket (whose closed peer also reads zero) and a
/// pipe end at zero (negative controls).
#[test]
fn zero_read_tells_message_sockets_from_the_rest() {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (dgram, _peer) = std::os::unix::net::UnixDatagram::pair().expect("unix datagram");
    assert_eq!(zero_read(dgram.as_fd()), ZeroRead::EmptyMessage);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
    assert_eq!(zero_read(udp.as_fd()), ZeroRead::EmptyMessage);

    let (stream, _peer) = std::os::unix::net::UnixStream::pair().expect("unix stream");
    assert_eq!(zero_read(stream.as_fd()), ZeroRead::EndOfStream);
    let (seq, _peer) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)
            .expect("seqpacket");
    assert_eq!(zero_read(seq.as_fd()), ZeroRead::EndOfStream);
    let (read, _write) = rustix::pipe::pipe().expect("pipe");
    assert_eq!(zero_read(read.as_fd()), ZeroRead::EndOfStream);
}
