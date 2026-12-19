use super::*;

#[test]
#[ignore = "requires an available 2 MiB FreeBSD large page"]
fn freebsd_largepage_slab_is_writable_and_reusable() {
    let slab = Slab::new(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge).expect("largepage");
    let mut buffer = IoBuf::new(slab.take().expect("slice"));
    assert_eq!(buffer.page_size(), PageSize::Huge);
    assert!(buffer.contiguous());
    assert_eq!(buffer.fill_from(b"freebsd"), 7);
    assert!(slab.take().is_none());
    assert_eq!(buffer.as_slice(), b"freebsd");
    drop(buffer);
    assert!(slab.take().is_some());
}

#[test]
#[ignore = "requires an available 1 GiB FreeBSD large page"]
#[expect(clippy::print_stderr, reason = "record the native giant-page refusal")]
fn freebsd_giant_page_slab_is_exact_or_refused() {
    match Slab::new(GranuleOrder::new(30).unwrap(), 1, PageSize::Giant) {
        Ok(slab) => {
            let mut buffer = IoBuf::new(slab.take().expect("slice"));
            assert_eq!(buffer.page_size(), PageSize::Giant);
            assert!(buffer.contiguous());
            assert_eq!(buffer.fill_from(b"giant"), 5);
            assert_eq!(buffer.as_slice(), b"giant");
        }
        Err(error) => {
            assert!(
                std::env::var_os("CHARON_FREEBSD_GIANT").is_none(),
                "positive fixture required: {error:?}"
            );
            eprintln!("FreeBSD giant-page allocation refused: {error:?}");
        }
    }
}

/// The shared large-page object is not mapped in a forked child.
#[test]
#[ignore = "requires an available 2 MiB FreeBSD large page"]
fn freebsd_largepage_slab_is_not_inherited() {
    let slab = Slab::new(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge).expect("largepage");
    let (base, _) = slab.range();
    let mut residency = [0_u8; 1];
    // SAFETY: the child makes only the async-signal-safe `mincore` and
    // `_exit` calls before it ends.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // SAFETY: one byte of residency suffices for the first page; an
        // unmapped range fails with ENOMEM instead of being read.
        let mapped =
            unsafe { libc::mincore(base.as_ptr().cast(), 1, residency.as_mut_ptr().cast()) } == 0;
        // SAFETY: ends the child without running the parent's handlers.
        unsafe { libc::_exit(i32::from(mapped)) };
    }
    let mut status = 0_i32;
    // SAFETY: `pid` is the child forked above; `status` is writable.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid, "waitpid");
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child status {status}");
}
