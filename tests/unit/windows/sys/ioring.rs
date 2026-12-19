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

#[test]
fn registered_buffers_locate_sub_slices_and_reject_out_of_range() {
    let mut table = RegisteredBuffers::new(2).expect("table");
    assert!(!table.is_full());
    let base0: NonNull<u8> =
        NonNull::without_provenance(core::num::NonZeroUsize::new(0x1000_0000).expect("nz"));
    let base1: NonNull<u8> =
        NonNull::without_provenance(core::num::NonZeroUsize::new(0x2000_0000).expect("nz"));
    table.infos.push(IORING_BUFFER_INFO { Address: base0.as_ptr().cast(), Length: 8192 });
    assert!(table.contains(base0, 8192));
    assert!(!table.contains(base0, 4096));
    assert!(!table.is_full());

    // Exact match, interior offset, and exact tail of buffer 0.
    assert_eq!(table.locate(RawBuf::new(base0, 4096)), Some((0, 0)));
    assert_eq!(
        table.locate(RawBuf::new(base0, 4096).with_pin_policy(crate::buf::PinPolicy::NoPin)),
        None
    );
    let mid0: NonNull<u8> =
        NonNull::without_provenance(core::num::NonZeroUsize::new(0x1000_1000).expect("nz"));
    assert_eq!(table.locate(RawBuf::new(mid0, 4096)), Some((0, 4096)));

    // Crossing the end or outside any registered slab returns `None`.
    assert_eq!(table.locate(RawBuf::new(mid0, 4097)), None);
    let before0: NonNull<u8> =
        NonNull::without_provenance(core::num::NonZeroUsize::new(0x0FFF_F000).expect("nz"));
    assert_eq!(table.locate(RawBuf::new(before0, 4096)), None);
    assert_eq!(table.locate(RawBuf::new(base1, 4096)), None);

    // Appending a second slab preserves index 0 and assigns index 1.
    table.infos.push(IORING_BUFFER_INFO { Address: base1.as_ptr().cast(), Length: 4096 });
    assert!(table.is_full());
    assert_eq!(table.locate(RawBuf::new(base0, 1024)), Some((0, 0)));
    assert_eq!(table.locate(RawBuf::new(base1, 4096)), Some((1, 0)));
    let mid1: NonNull<u8> =
        NonNull::without_provenance(core::num::NonZeroUsize::new(0x2000_0800).expect("nz"));
    assert_eq!(table.locate(RawBuf::new(mid1, 2048)), Some((1, 2048)));
    assert_eq!(table.locate(RawBuf::new(mid1, 2049)), None);
}

/// A system without IoRing fails the probe without touching anything.
#[test]
#[cfg_attr(miri, ignore = "Miri cannot load system libraries")]
fn a_missing_library_fails_the_probe() {
    let port = crate::sys::iocp::notifier().expect("port");
    let missing = windows_sys::w!("charon-no-such-ioring.dll");
    let error = Driver::with_library(4, 4, 4, &port, missing).expect_err("no library");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}
