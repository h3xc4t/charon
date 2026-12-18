use super::*;

/// Pins what `reserve_again` relies on (`MAP_FIXED_NOREPLACE`): a hole is reserved again, and a range with anything
/// mapped in it, whole or in part, is refused and left as it was.
/// A reservation is named after itself where the kernel names
/// mappings, and found intact until a granule is unmapped or someone
/// else maps there; where it cannot (`CONFIG_ANON_VMA_NAME` unset),
/// reserving still works and nothing is ever found intact.
#[test]
#[cfg(not(miri))]
fn reservations_are_named_where_the_kernel_can() {
    // One attempt: false if someone else mapped into the hole first.
    let attempt = || -> bool {
        let page = page_size();
        let base = reserve(3 * page).expect("reserve");
        let tag = crate::sys::Tag::of(base);
        let at = |pages: usize| NonNull::new(base.as_ptr().wrapping_add(pages * page)).expect("in");
        let whole = RawRange { ptr: base, len: 3 * page, tag };
        let middle = RawRange { ptr: at(1), len: page, tag };
        if !names() {
            assert!(!intact(whole), "unnamed, nothing is ours");
            // SAFETY: the test's own reservation; nothing refers to it.
            unsafe { unmap(base, 3 * page) }.expect("release");
            return true;
        }
        assert!(intact(whole) && intact(middle), "named at reserve");
        let other = RawRange { ptr: base, len: 3 * page, tag: crate::sys::Tag::of(at(1)) };
        assert!(!intact(other), "another reservation's name");
        // SAFETY: as above.
        unsafe { unmap(middle.ptr, page) }.expect("hole");
        assert!(!intact(middle) && !intact(whole), "a hole");
        // SAFETY: as above.
        if unsafe { reserve_again(middle) } == Left::Unknown {
            // SAFETY: the test's own first and last pages; the middle one is
            // someone else's now.
            unsafe { unmap(base, page) }.expect("release first");
            // SAFETY: as above.
            unsafe { unmap(at(2), page) }.expect("release last");
            return false;
        }
        assert!(intact(whole), "named again when reserved again");
        // SAFETY: as above.
        unsafe { unmap(base, 3 * page) }.expect("release");
        true
    };
    // Another test's thread may map into the hole before it is reserved
    // again; that attempt proves nothing, so try a fresh reservation.
    assert!((0..8).any(|_| attempt()), "the hole was taken every time");
}

#[test]
#[cfg(not(miri))]
fn reserving_again_replaces_nothing() {
    use rustix::mm::{MapFlags, ProtFlags};
    let page = page_size();
    // Low in the address space: the kernel gives a mapping without
    // an address the highest free gap that fits, so no other test's
    // thread maps into a hole here while space above is free (and
    // 128 GiB fits a 39-bit address space).
    let low = core::ptr::without_provenance_mut::<core::ffi::c_void>(1 << 37);
    let flags = MapFlags::PRIVATE | MapFlags::FIXED_NOREPLACE;
    // SAFETY: `MAP_FIXED_NOREPLACE` replaces nothing.
    let base = unsafe { rustix::mm::mmap_anonymous(low, 3 * page, ProtFlags::empty(), flags) }
        .expect("reserve low");
    let base = NonNull::new(base.cast::<u8>()).expect("mapped");
    let at = |pages: usize| NonNull::new(base.as_ptr().wrapping_add(pages * page)).expect("in");
    let tag = crate::sys::Tag::of(base);
    let middle = RawRange { ptr: at(1), len: page, tag };
    // SAFETY: the test's own reservation; nothing refers to it.
    let intact = unsafe { reserve_again(middle) };
    assert_eq!(intact, Left::Unknown, "untagged, the reservation's own mapping is anyone's");
    // SAFETY: as above.
    unsafe { unmap(middle.ptr, page) }.expect("hole");
    // SAFETY: as above.
    assert_eq!(unsafe { reserve_again(middle) }, Left::Reserved, "a hole");

    let access = ProtFlags::READ | ProtFlags::WRITE;
    let flags = MapFlags::PRIVATE | MapFlags::FIXED;
    // SAFETY: as above; this stands for someone else's mapping.
    let foreign =
        unsafe { rustix::mm::mmap_anonymous(middle.ptr.as_ptr().cast(), page, access, flags) }
            .expect("foreign");
    // SAFETY: just mapped readable and writable, one page.
    unsafe { foreign.cast::<u8>().write(0x77) };
    // SAFETY: as above.
    assert_eq!(unsafe { reserve_again(middle) }, Left::Unknown, "mapped");
    // SAFETY: the first page, the test's own.
    unsafe { unmap(base, page) }.expect("hole");
    let both = RawRange { ptr: base, len: 2 * page, tag };
    // SAFETY: as above.
    assert_eq!(unsafe { reserve_again(both) }, Left::Unknown, "partly mapped");
    // SAFETY: still mapped readable: nothing replaced it.
    assert_eq!(unsafe { foreign.cast::<u8>().read() }, 0x77);
    // SAFETY: the test's own pages; nothing refers to them now.
    unsafe { unmap(base, 3 * page) }.expect("release");
}

/// `populates` rests on Linux checking the advice before the range: a
/// call for zero bytes still refuses an advice it does not know
/// (control: an unknown advice), and accepts a known one.
#[test]
#[cfg_attr(miri, ignore = "Miri does not run madvise")]
fn zero_length_advice_is_still_checked() {
    let address = core::ptr::without_provenance_mut::<libc::c_void>(page_size());
    // SAFETY: a range of zero bytes covers no memory.
    let unknown = unsafe { libc::madvise(address, 0, 9999) };
    let errno =
        Errno::from_raw_os_error(std::io::Error::last_os_error().raw_os_error().expect("errno"));
    assert_eq!((unknown, errno), (-1, Errno::INVAL));
    // SAFETY: as above.
    let known = unsafe { libc::madvise(address, 0, libc::MADV_POPULATE_WRITE) };
    assert_eq!(known, 0, "this kernel has MADV_POPULATE_WRITE (5.14)");
    assert!(populates());
}
