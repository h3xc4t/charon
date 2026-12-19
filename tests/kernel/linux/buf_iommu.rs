use super::*;
use crate::buf::{IoBuf, MemfdRange};

#[test]
fn iova_refuses_overflow_and_partial_pages() {
    let page = crate::sys::os::page_size();
    assert_eq!(
        checked_extent(1, 0, IovaAddress::Automatic).expect_err("partial").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        checked_extent(page, 0, IovaAddress::Fixed(u64::MAX)).expect_err("overflow").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        checked_extent(page, 1, IovaAddress::Automatic).expect_err("offset").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
#[ignore = "requires /dev/iommu access and memory pin allowance"]
fn iova_maps_rejects_overlap_and_releases() {
    let space = IoAddressSpace::try_new().expect("IOMMUFD IOAS");
    let page = crate::sys::os::page_size();
    let mapping =
        space.allocate(page, IovaAddress::Automatic, IovaAccess::ReadWrite).expect("IOVA map");
    let iova = mapping.iova();
    assert!(space.allocate(page, IovaAddress::Fixed(iova), IovaAccess::ReadWrite).is_err());
    // SAFETY: this IOAS has no attached device and these fresh pages are initialized.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert_eq!(buffer.fill_from(b"iommu"), 5);
    assert_eq!(buffer.as_slice(), b"iommu");
    buffer.into_source().into_mapping().finish().expect("unmap");
    let mapping =
        space.allocate(page, IovaAddress::Fixed(iova), IovaAccess::ReadWrite).expect("reuse IOVA");
    drop(space);
    mapping.finish().expect("mapping retains IOAS");
}

#[test]
#[ignore = "requires IOMMU_IOAS_MAP_FILE on a supporting kernel"]
#[expect(clippy::print_stderr, reason = "record the native kernel's precise feature refusal")]
fn iova_file_mapping_or_precise_unsupported() {
    let space = IoAddressSpace::try_new().expect("IOAS");
    let page = crate::sys::os::page_size();
    let source = MemfdRange::try_new(page).expect("memfd");
    match space.map_file(source, IovaAddress::Automatic, IovaAccess::ReadWrite) {
        Ok(mapping) => {
            assert_eq!(mapping.capacity(), page);
            let source = mapping.finish().expect("unmap file");
            assert_eq!(source.capacity(), page);
        }
        Err((error, source)) => {
            assert!(
                std::env::var_os("CHARON_IOMMU_MAP_FILE").is_none(),
                "positive fixture required: {error:?}"
            );
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            eprintln!("IOMMU_IOAS_MAP_FILE refused: errno {}", error.os_code());
            assert_eq!(source.capacity(), page);
            assert!(rustix::fs::fcntl_get_seals(source.descriptor()).is_ok());
        }
    }
}
