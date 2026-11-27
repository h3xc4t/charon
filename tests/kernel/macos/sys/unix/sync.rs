use super::*;

#[test]
fn a_sync_refuses_when_the_drive_flush_is_unavailable() {
    use rustix::fd::AsFd as _;

    let file = std::fs::File::open("/dev/null").expect("open null device");
    // devfs accepts a host sync but cannot flush a drive cache.
    assert_eq!(rustix::fs::fsync(&file), Ok(()));
    let full_sync = rustix::fs::fcntl_fullfsync(&file);
    assert!(full_sync.is_err());
    for data_only in [false, true] {
        assert_eq!(fsync(file.as_fd(), data_only), full_sync);
    }
}
