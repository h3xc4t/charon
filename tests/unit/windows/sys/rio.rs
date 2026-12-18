use super::*;

#[test]
fn completion_reports_bytes_errors_and_cancellation() {
    assert_eq!(completion_result(0, 7, 8, false), Ok(7));
    assert_eq!(completion_result(0, 0, 8, false), Ok(0));
    assert_eq!(completion_result(0, 9, 8, false).map_err(|e| e.kind()), Err(ErrorKind::Other));
    let reset =
        completion_result(windows_sys::Win32::Networking::WinSock::WSAECONNRESET, 0, 8, false);
    assert_eq!(reset.map_err(|e| e.kind()), Err(ErrorKind::ConnectionReset));
    let aborted = windows_sys::Win32::Networking::WinSock::WSAECONNABORTED;
    let canceled = completion_result(aborted, 0, 8, true).unwrap_err();
    assert_eq!(canceled.kind(), ErrorKind::Canceled);
    assert_eq!(canceled.os_code(), aborted);
    // A request that finished before the close keeps its result.
    assert_eq!(completion_result(0, 3, 8, true), Ok(3));
}

#[test]
fn a_send_reserves_the_whole_registration() {
    let mut buffer = Buffer { base: 0, len: 64, id: 1, sends: 0, recvs: 0 };
    assert!(buffer.admits(Op::Send) && buffer.admits(Op::Recv));
    *buffer.count(Op::Recv) += 1;
    assert!(!buffer.admits(Op::Send), "a receive is outstanding");
    assert!(buffer.admits(Op::Recv), "receives share the registration");
    buffer.recvs = 0;
    *buffer.count(Op::Send) += 1;
    assert!(!buffer.admits(Op::Send) && !buffer.admits(Op::Recv));
}

#[test]
fn recv_msg_completion_handles_truncation_malformed_address_and_control() {
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    // Valid IPv4 source + truncated payload via WSAEMSGSIZE + MSG_TRUNC.
    let mut meta = RecvMeta::default();
    let expected_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4242);
    meta.address = super::super::windows::sockaddr(expected_addr).0;
    meta.flags = MSG_TRUNC;
    let (res, msg) = recv_msg_completion(WSAEMSGSIZE, 16, 4, false, &meta, true);
    assert_eq!(res, Ok(4));
    let msg = msg.expect("message");
    assert_eq!(msg.source, Some(expected_addr));
    assert!(msg.payload_truncated);
    assert_eq!(msg.control, ReceivedControl::Complete(None));

    // Malformed address family decodes to `source == None`.
    let mut bad_addr = RecvMeta::default();
    bad_addr.address.si_family = 0xFFFF;
    let (res, msg) = recv_msg_completion(0, 2, 8, false, &bad_addr, false);
    assert_eq!(res, Ok(2));
    let msg = msg.expect("message");
    assert_eq!(msg.source, None);
    assert_eq!(msg.control, ReceivedControl::NotRequested);

    // Malformed control prefix (total < size_of::<usize>()) reports Malformed.
    let mut bad_ctrl = RecvMeta::default();
    // SAFETY: `RioControl` is a plain byte array prefixed by `usize`.
    let ctrl_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&raw mut bad_ctrl.control).cast::<u8>(),
            message::RIO_CONTROL_SPACE,
        )
    };
    ctrl_bytes[..size_of::<usize>()].copy_from_slice(&1_usize.to_ne_bytes());
    let (res, msg) = recv_msg_completion(0, 4, 8, false, &bad_ctrl, true);
    assert_eq!(res, Ok(4));
    let msg = msg.expect("message");
    assert_eq!(msg.control, ReceivedControl::Malformed);
    assert_eq!(msg.segments, crate::net::ReceivedSegments::Unknown);

    // Control truncation (`MSG_CTRUNC`) reports Truncated.
    let trunc_ctrl = RecvMeta { flags: MSG_CTRUNC, ..Default::default() };
    let (res, msg) = recv_msg_completion(0, 4, 8, false, &trunc_ctrl, true);
    assert_eq!(res, Ok(4));
    let msg = msg.expect("message");
    assert_eq!(msg.control, ReceivedControl::Truncated(None));

    // Cancellation maps abort status to Canceled with no message.
    let aborted = windows_sys::Win32::Networking::WinSock::WSAECONNABORTED;
    let (res, msg) = recv_msg_completion(aborted, 0, 8, true, &RecvMeta::default(), true);
    assert_eq!(res.unwrap_err().kind(), ErrorKind::Canceled);
    assert!(msg.is_none());
}
