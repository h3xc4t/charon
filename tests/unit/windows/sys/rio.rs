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
