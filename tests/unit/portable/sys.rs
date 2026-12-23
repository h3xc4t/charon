use core::ptr::NonNull;

use super::{MAX_SCATTER_PAGES, RawBuf, scatter_extend};

#[test]
fn scatter_extend_takes_whole_aligned_pages_up_to_the_limit() {
    const PAGE: usize = 4096;
    assert_eq!(scatter_extend(PAGE, 0, PAGE, 2 * PAGE), Some(2));
    assert_eq!(scatter_extend(PAGE, 3, 0, PAGE), Some(4));
    assert_eq!(scatter_extend(PAGE, MAX_SCATTER_PAGES - 1, PAGE, PAGE), Some(MAX_SCATTER_PAGES));
    // Negative controls: a sector-aligned address, a partial page, the
    // limit passed, a zero page size.
    assert_eq!(scatter_extend(PAGE, 0, 512, PAGE), None);
    assert_eq!(scatter_extend(PAGE, 0, PAGE, PAGE + 512), None);
    assert_eq!(scatter_extend(PAGE, MAX_SCATTER_PAGES, PAGE, PAGE), None);
    assert_eq!(scatter_extend(PAGE, usize::MAX, PAGE, PAGE), None);
    assert_eq!(scatter_extend(0, 0, PAGE, PAGE), None);
}

#[test]
fn raw_buf_subrange_checks_bounds_and_offsets_pointer() {
    let mut bytes = [10_u8, 20, 30, 40];
    let Some(ptr) = NonNull::new(bytes.as_mut_ptr()) else {
        panic!("non-null slice");
    };
    let raw = RawBuf::new(ptr, bytes.len());
    let Some(mid) = raw.subrange(1, 2) else {
        panic!("subrange in bounds");
    };
    assert_eq!(mid.len, 2);
    // SAFETY: `mid` lies within `bytes` for 2 bytes.
    let slice =
        unsafe { core::slice::from_raw_parts(mid.ptr.as_ptr(), crate::num::usize_from(mid.len)) };
    assert_eq!(slice, &[20, 30]);

    let Some(empty_end) = raw.subrange(4, 0) else {
        panic!("empty tail subrange in bounds");
    };
    assert_eq!(empty_end.len, 0);
    assert!(raw.subrange(3, 2).is_none());
    assert!(raw.subrange(u32::MAX, 1).is_none());
}

#[test]
fn raw_buffer_subranges_preserve_pin_refusal() {
    let raw = RawBuf::new(NonNull::dangling(), 8).with_pin_policy(crate::buf::PinPolicy::NoPin);
    assert!(!raw.may_pin());
    assert!(!raw.capped(4).may_pin());
    let mut bytes = [0; 8];
    let raw = RawBuf::new(NonNull::new(bytes.as_mut_ptr()).unwrap(), 8)
        .with_pin_policy(crate::buf::PinPolicy::NoPin);
    assert!(!raw.subrange(1, 4).unwrap().may_pin());
}

/// amdgpu reports work a reset dropped as `ECANCELED`. Read as a cancelled
/// operation, it would let the rest of a graph run on.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_fence_is_never_a_cancellation() {
    use rustix::io::Errno;

    use super::{Event, Ready};
    use crate::cookie::CompletionCookie;
    use crate::error::ErrorKind;
    use crate::op::SyscallOpKind;

    let cookie =
        CompletionCookie::for_slot(SyscallOpKind::FenceWait, arbitrary_int::u24::new(0), 0);
    for errno in [Errno::CANCELED, Errno::TIME, Errno::IO] {
        let code = errno.raw_os_error();
        let event = Event::readiness(cookie, Ok(Ready::from(code.unsigned_abs())));
        let error = event.result.expect_err("failed work");
        assert_eq!((error.kind(), error.os_code()), (ErrorKind::FenceFailed, code));
    }
    assert_eq!(Event::readiness(cookie, Ok(Ready::from(0))).result, Ok(0));
}
