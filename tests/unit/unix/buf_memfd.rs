use super::*;
use crate::error::ErrorKind;
use rustix::fs::{MemfdFlags, SealFlags};

#[test]
fn owns_a_shrink_sealed_file_range() {
    let backing = MemfdRange::try_new(4096).expect("memfd");
    let fd = backing.descriptor();
    assert!(rustix::io::fcntl_getfd(fd).expect("flags").contains(rustix::io::FdFlags::CLOEXEC));
    assert!(rustix::fs::fcntl_get_seals(fd).expect("seals").contains(SealFlags::SHRINK));
    assert!(rustix::fs::ftruncate(fd, 0).is_err());
    let mut bytes = [1_u8; 8];
    assert_eq!(rustix::io::pread(fd, &mut bytes, 128).expect("read"), 8);
    assert_eq!(bytes, [0; 8]);
    let duplicate = rustix::io::dup(fd).expect("duplicate");
    let range = MemfdRange::try_from_descriptor(duplicate, 128, 8).expect("range");
    drop(backing);
    assert_eq!(range.offset(), 128);
    assert_eq!(
        rustix::io::pwrite(range.descriptor(), b"charon", range.offset()).expect("write"),
        6
    );
    let mut buffer = IoBuf::new(range);
    buffer.set_len(8);
    assert_eq!(buffer.capacity(), 8);
    assert_eq!(buffer.initialized(), 8);
    assert_eq!(buffer.len(), 8);
    let range = buffer.into_source();
    assert_eq!(rustix::io::pread(range.descriptor(), &mut bytes, range.offset()).expect("read"), 8);
    assert_eq!(&bytes, b"charon\0\0");
}

#[test]
fn refuses_unsealed_and_invalid_extents_with_ownership() {
    let file = rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
        .expect("memfd");
    rustix::fs::ftruncate(&file, 8).expect("size");
    let (error, file) = MemfdRange::try_from_descriptor(file, 0, 8).expect_err("unsealed");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK).expect("seal");
    let (error, file) = MemfdRange::try_from_descriptor(file, 7, 2).expect_err("outside file");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let (error, file) = MemfdRange::try_from_descriptor(file, u64::MAX, 1).expect_err("overflow");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let empty = MemfdRange::try_from_descriptor(file, 8, 0).expect("empty at end");
    assert_eq!(empty.capacity(), 0);
    assert_eq!(empty.offset(), 8);
}

#[test]
fn large_memfd_rejects_non_whole_pages() {
    assert_eq!(
        MemfdRange::try_with_pages(1, PageSize::Huge).expect_err("partial page").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        MemfdRange::try_with_pages(0, PageSize::Giant).expect_err("empty").kind(),
        ErrorKind::InvalidInput
    );
}

#[cfg(target_os = "freebsd")]
#[test]
#[ignore = "requires an available 2 MiB FreeBSD large page"]
fn freebsd_large_memfd_retains_its_sealed_extent() {
    let file = MemfdRange::try_with_pages(2 << 20, PageSize::Huge).expect("large memfd");
    assert_eq!(file.allocated_page_size(), Some(PageSize::Huge));
    assert!(file.contiguous());
    assert!(rustix::fs::ftruncate(file.descriptor(), 0).is_err());
}
