use super::*;

/// The process's own view of one word, through the mapping.
fn word(memory: &SharedMemory) -> &portable_atomic::AtomicU32 {
    // SAFETY: the page-aligned mapping outlives the borrow, and tests reach its
    // bytes through atomics only.
    unsafe { memory.as_ptr().cast().as_ref() }
}

#[test]
fn two_mappings_share_one_zeroed_object() {
    let first = SharedMemory::try_new(8192).expect("memory");
    assert_eq!(
        (first.capacity(), word(&first).load(portable_atomic::Ordering::Relaxed)),
        (8192, 0)
    );
    let object = first.as_fd().try_clone_to_owned().expect("descriptor");
    // SAFETY: nothing shrinks the object.
    let second = unsafe { SharedMemory::from_fd(object, 8192) }.expect("mapping");
    assert_ne!(first.as_ptr(), second.as_ptr());
    word(&first).store(7, portable_atomic::Ordering::Release);
    assert_eq!(word(&second).load(portable_atomic::Ordering::Acquire), 7);
    drop(first);
    assert_eq!(word(&second).load(portable_atomic::Ordering::Acquire), 7);
}

#[test]
fn refusals_return_the_descriptor() {
    assert_eq!(SharedMemory::try_new(0).expect_err("empty").kind(), ErrorKind::InvalidInput);
    let memory = SharedMemory::try_new(4096).expect("memory");
    let object = memory.as_fd().try_clone_to_owned().expect("descriptor");
    for capacity in [0, 1 << 20] {
        let object = object.try_clone().expect("descriptor");
        // SAFETY: nothing shrinks the object.
        let refused = unsafe { SharedMemory::from_fd(object, capacity) };
        let (error, object) = refused.expect_err("a longer mapping");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        rustix::fs::fstat(object).expect("still open");
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    rustix::fs::ftruncate(&object, 0).expect_err("a sealed size");
}
