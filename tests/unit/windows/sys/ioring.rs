//! IoRing result decoding and the probe on a system without the API.

use super::*;

const ERROR_ACCESS_DENIED: u32 = windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
const ERROR_HANDLE_EOF: u32 = windows_sys::Win32::Foundation::ERROR_HANDLE_EOF;

#[test]
fn win32_hresults_keep_their_win32_code() {
    let error = hresult_error(hresult_from_win32(ERROR_ACCESS_DENIED));
    assert_eq!(error, Error::from_win32(ERROR_ACCESS_DENIED));
}

#[test]
fn other_hresults_keep_the_raw_code() {
    let code = IORING_E_SUBMISSION_QUEUE_FULL;
    assert_eq!(hresult_error(code), Error::with_os_code(ErrorKind::Other, code));
}

#[test]
fn eof_ends_only_reads() {
    let eof = hresult_from_win32(ERROR_HANDLE_EOF);
    assert_eq!(completion_result(eof, 0, 8, true), Ok(0));
    assert_eq!(completion_result(eof, 0, 8, false), Err(Error::from_win32(ERROR_HANDLE_EOF)));
}

#[test]
fn a_transfer_reports_at_most_its_length() {
    assert_eq!(completion_result(0, 8, 8, true), Ok(8));
    assert_eq!(completion_result(0, 9, 8, true), Err(Error::new(ErrorKind::Other)));
}

/// A system without IoRing fails the probe without touching anything.
#[test]
#[cfg_attr(miri, ignore = "Miri cannot load system libraries")]
fn a_missing_library_fails_the_probe() {
    let notifier = Notifier::None;
    let missing = windows_sys::w!("charon-no-such-ioring.dll");
    let error = Driver::with_library(4, &notifier, missing).expect_err("no library");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}
