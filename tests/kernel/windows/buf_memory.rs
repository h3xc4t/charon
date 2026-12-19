use super::*;
use crate::buf::IoBuf;
use crate::slab::{GranuleOrder, Slab};

#[test]
fn base_section_maps_and_shares_bytes() {
    let section = MemorySection::try_new(4096, PageSize::Base).expect("section");
    let mapping = section.map().expect("map");
    assert_eq!(mapping.cpu_view(), CpuView::Kernel);
    // SAFETY: this test is the sole reader and writer of the section.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert!(buffer.initialized_slice().iter().all(|byte| *byte == 0));
    buffer.fill_from(b"memory");
    drop(buffer);
    let duplicate = section.descriptor().try_clone_to_owned().expect("duplicate section");
    drop(section);
    // SAFETY: this is a fresh duplicate of the pagefile-backed section created above.
    let section = unsafe { MemorySection::from_handle(duplicate, 4096, PageSize::Base) }
        .expect("adopt section");
    // SAFETY: the previous accessor has been dropped and no others exist.
    let mut buffer = IoBuf::new(unsafe { section.map().expect("second map").vouch() });
    buffer.set_len(6);
    assert_eq!(buffer.as_slice(), b"memory");
}

#[test]
fn invalid_awe_and_section_sizes_are_refused() {
    assert_eq!(AwePages::try_new(0).expect_err("empty").kind(), ErrorKind::InvalidInput);
    assert_eq!(AwePages::try_new(1).expect_err("partial page").kind(), ErrorKind::InvalidInput);
    assert_eq!(
        MemorySection::try_new(0, PageSize::Base).expect_err("empty").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn numa_preference_is_reported() {
    let slab =
        Slab::new_on_node(GranuleOrder::new(12).unwrap(), 1, PageSize::Base, 0).expect("node 0");
    let mut buffer = IoBuf::new(slab.take().expect("slice"));
    assert_eq!(buffer.numa_node(), Some(0));
    assert_eq!(buffer.fill_from(b"node"), 4);
    assert_eq!(buffer.as_slice(), b"node");
}

fn enable_lock_pages() {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut raw = ptr::null_mut();
    // SAFETY: raw points to writable token-handle storage of the current process.
    let ok =
        unsafe { OpenProcessToken(process(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw mut raw) };
    assert_ne!(ok, 0);
    // SAFETY: OpenProcessToken returned a freshly owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut luid = LUID::default();
    // SAFETY: the privilege name is a NUL-terminated constant and luid is writable.
    let ok = unsafe {
        LookupPrivilegeValueW(ptr::null(), windows_sys::w!("SeLockMemoryPrivilege"), &raw mut luid)
    };
    assert_ne!(ok, 0);
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    // SAFETY: the token is owned and privileges contains the one declared entry.
    let ok = unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &raw const privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0);
    assert_eq!(
        crate::sys::os::last_error(),
        ERROR_SUCCESS,
        "Lock Pages in Memory right must be assigned"
    );
}

#[test]
#[ignore = "requires SeLockMemoryPrivilege assigned to the test account"]
fn awe_mapping_retains_bytes_across_remap() {
    enable_lock_pages();
    let pages = AwePages::try_new(crate::sys::os::page_size()).expect("AWE allocate");
    let mut buffer = IoBuf::new(pages.map().expect("AWE map"));
    assert!(buffer.initialized_slice().iter().all(|byte| *byte == 0));
    buffer.fill_from(b"AWE");
    let pages = buffer.into_source().unmap().expect("unmap");
    let mut again = IoBuf::new(pages.map().expect("remap"));
    again.set_len(3);
    assert_eq!(again.as_slice(), b"AWE");
}

#[test]
#[ignore = "requires SeLockMemoryPrivilege and an available 2 MiB page"]
fn large_section_and_slab_use_exact_pages() {
    enable_lock_pages();
    let section = MemorySection::try_new(2 << 20, PageSize::Huge).expect("large section");
    let mapping = section.map().expect("large view");
    assert!(mapping.contiguous());
    assert_eq!(mapping.page_size(), PageSize::Huge);
    let slab = Slab::new(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge).expect("large slab");
    assert!(slab.take().expect("slice").contiguous());
}

#[test]
#[ignore = "requires SeLockMemoryPrivilege and VirtualAlloc2 nonpaged large pages"]
fn nonpaged_large_slab_is_writable() {
    enable_lock_pages();
    let slab = Slab::new_nonpaged(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge, Some(0))
        .expect("nonpaged large slab");
    let mut buffer = IoBuf::new(slab.take().expect("slice"));
    assert_eq!(buffer.page_size(), PageSize::Huge);
    assert_eq!(buffer.numa_node(), Some(0));
    assert_eq!(buffer.fill_from(b"large"), 5);
    assert_eq!(buffer.as_slice(), b"large");
}

#[test]
#[ignore = "requires SeLockMemoryPrivilege and a giant-page allocation fixture"]
#[expect(clippy::print_stderr, reason = "record the native giant-page refusal")]
fn giant_page_slab_is_exact_or_refused() {
    enable_lock_pages();
    let result = Slab::new(GranuleOrder::new(30).unwrap(), 1, PageSize::Giant);
    match result {
        Ok(slab) => {
            let slice = slab.take().expect("slice");
            assert_eq!(slice.page_size(), PageSize::Giant);
            assert!(slice.contiguous());
        }
        Err(error) => {
            assert!(
                std::env::var_os("CHARON_WINDOWS_GIANT").is_none(),
                "positive fixture required: {error:?}"
            );
            eprintln!("Windows giant-page allocation refused: {error:?}");
        }
    }
}
