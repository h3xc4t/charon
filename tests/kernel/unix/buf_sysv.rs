use super::*;
use crate::buf::IoBuf;

#[expect(clippy::expect_used, reason = "test helper requires its selected native fixture")]
fn check_segment(kind: SystemVKind) {
    let memory = SystemVMemory::try_new(4096, kind).expect("segment");
    assert_eq!(memory.kind(), kind);
    assert_eq!(memory.cpu_view(), CpuView::Kernel);
    // SAFETY: the test created this owner-only anonymous segment, shares no identifier
    // and is the only accessor. New System V segments start zero-filled.
    let mut buffer = IoBuf::new(unsafe { memory.vouch() });
    assert!(buffer.initialized_slice().iter().all(|byte| *byte == 0));
    assert_eq!(buffer.fill_from(b"sysv"), 4);
    assert_eq!(buffer.as_slice(), b"sysv");
}

#[test]
fn conventional_system_v_segment_is_writable() {
    check_segment(SystemVKind::Normal);
}

#[test]
fn empty_system_v_segment_is_refused() {
    assert_eq!(
        SystemVMemory::try_new(0, SystemVKind::Normal).expect_err("empty").kind(),
        ErrorKind::InvalidInput
    );
}

#[cfg(any(target_os = "illumos", target_os = "solaris"))]
#[test]
#[ignore = "requires native ISM allocation and lock-memory allowance"]
fn intimate_shared_memory_is_writable() {
    check_segment(SystemVKind::Ism);
}

#[cfg(any(target_os = "illumos", target_os = "solaris"))]
#[test]
#[ignore = "requires native DISM allocation"]
fn dynamic_intimate_shared_memory_is_writable() {
    check_segment(SystemVKind::Dism);
}
