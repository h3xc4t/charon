use super::*;

#[test]
fn readiness_byte_estimates_do_not_shorten_datagrams() {
    use rustix::fd::AsFd as _;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    let (tx, rx) = socketpair(AddressFamily::UNIX, SocketType::DGRAM, SocketFlags::empty(), None)
        .expect("datagram pair");
    let input = b"styx";
    let mut output = [0; 4];
    let tx = tx.as_fd();
    let rx = rx.as_fd();
    let send = Request::Send {
        target: Target { descriptor: tx, registered: None },
        buf: RawBuf::new(NonNull::from_ref(input).cast(), input.len()),
    };
    let recv = Request::Recv {
        target: Target { descriptor: rx, registered: None },
        buf: RawBuf::new(NonNull::from_mut(&mut output).cast(), output.len()),
    };

    assert_eq!(perform_ready(&send, tx, Some(1)), Ok(4));
    assert_eq!(perform_ready(&recv, rx, Some(1)), Ok(4));
    assert_eq!(&output, input);
}
