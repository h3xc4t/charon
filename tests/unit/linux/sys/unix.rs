use rustix::fs::{Statx, StatxFlags};

use super::*;

/// A buffer holding `statx`, as if the kernel had written it.
fn written(statx: Statx) -> Result<MetadataBuf, Error> {
    let buf = MetadataBuf::try_new()?;
    // SAFETY: the buffer is fresh and only this test touches it.
    unsafe { buf.raw().write(statx) };
    Ok(buf)
}

const fn statx(mask: StatxFlags) -> Statx {
    // SAFETY: `struct statx` is all integers (and integer bit sets), so
    // all-zero bytes are a valid value.
    let mut statx: Statx = unsafe { core::mem::zeroed() };
    statx.stx_mask = mask.bits();
    statx.stx_mode = 0o100_644;
    statx.stx_size = 42;
    statx.stx_mtime.tv_sec = -1;
    statx.stx_mtime.tv_nsec = 5;
    statx
}

#[test]
fn decodes_only_fields_the_kernel_marked_valid() {
    let all = written(statx(StatxFlags::BASIC_STATS)).expect("allocate");
    // SAFETY: written in full above.
    let metadata = unsafe { decode_metadata(&all) }.expect("metadata");
    assert_eq!(metadata.kind, Some(FileKind::File));
    assert_eq!(metadata.permissions, Some(0o644));
    assert_eq!(metadata.size, Some(42));
    assert_eq!(metadata.modified, Some(Timestamp { seconds: -1, nanoseconds: 5 }));

    let some = written(statx(StatxFlags::TYPE)).expect("allocate");
    // SAFETY: as above.
    let metadata = unsafe { decode_metadata(&some) }.expect("metadata");
    assert_eq!(metadata.kind, Some(FileKind::File));
    assert_eq!((metadata.permissions, metadata.size, metadata.modified), (None, None, None));
}

#[test]
fn rejects_impossible_nanoseconds() {
    let mut bad = statx(StatxFlags::MTIME);
    bad.stx_mtime.tv_nsec = 1_000_000_000;
    let buf = written(bad).expect("allocate");
    // SAFETY: written in full above.
    let metadata = unsafe { decode_metadata(&buf) }.expect("metadata");
    assert_eq!(metadata.modified, None);
}

#[path = "../../../kernel/linux/sys/unix/reservations.rs"]
mod reservations;
