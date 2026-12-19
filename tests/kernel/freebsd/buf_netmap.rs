use super::*;
use crate::buf::IoBuf;

#[test]
fn netmap_refuses_empty_and_overlong_requests() {
    assert_eq!(
        NetmapPool::try_new(c"valecharon:test", 0).expect_err("empty").kind(),
        ErrorKind::InvalidInput
    );
    let name = alloc::ffi::CString::new([b'x'; 64]).expect("name");
    assert_eq!(
        NetmapPool::try_new(&name, 1).expect_err("too long").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
#[ignore = "requires /dev/netmap permission and VALE"]
fn netmap_extra_buffers_are_disjoint_and_reusable() {
    let port =
        alloc::ffi::CString::new(format!("valecharon{}:test", std::process::id())).expect("port");
    let pool = NetmapPool::try_new(&port, 2).expect("VALE registration");
    let first = pool.take().expect("first");
    let second = pool.take().expect("second");
    assert!(pool.take().is_none());
    assert_ne!(first.as_ptr(), second.as_ptr());
    assert_eq!(first.capacity(), pool.buffer_size());
    // SAFETY: this is an exclusive VALE port's extra buffer, outside every ring.
    // No other accessor exists and we claim no initialized bytes.
    let mut buffer = IoBuf::new(unsafe { first.vouch(0) }.expect("CPU access"));
    assert_eq!(buffer.initialized(), 0);
    assert_eq!(buffer.fill_from(b"netmap"), 6);
    assert_eq!(buffer.as_slice(), b"netmap");
    drop(buffer);
    let again = pool.take().expect("reuse");
    assert_ne!(again.as_ptr(), second.as_ptr());
    drop((again, second));
    drop(pool);
    let reopened = NetmapPool::try_new(&port, 2).expect("reopen and recover extra buffers");
    assert!(reopened.take().is_some());
}
