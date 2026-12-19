use super::*;
use crate::buf::IoBuf;

#[test]
fn external_host_owner_keeps_its_address_and_bytes() {
    let mut bytes = vec![0_u8; 8];
    let address = NonNull::new(bytes.as_mut_ptr()).unwrap();
    // SAFETY: the owner is a Vec that retains its allocation across moves,
    // the whole range is initialized and no other pointer is accessed.
    let host = unsafe {
        ExternalHostMemory::from_owner(
            bytes,
            address,
            8,
            8,
            Protection::ReadWrite,
            PinPolicy::MayPin,
        )
    }
    .unwrap();
    // SAFETY: the owned allocation has no external accessors and is writable.
    let mut buf = IoBuf::new(unsafe { host.vouch_write() }.unwrap());
    assert_eq!(buf.fill_from(b"external"), 8);
    assert_eq!(buf.as_slice(), b"external");
    let owner = buf.into_source().into_mapping().into_owner();
    assert_eq!(owner, b"external");
}

#[test]
fn external_read_only_owner_refuses_write_vouch() {
    let mut bytes = vec![1_u8; 4];
    let address = NonNull::new(bytes.as_mut_ptr()).unwrap();
    // SAFETY: the owned initialized allocation remains stable and is declared read-only here.
    let host = unsafe {
        ExternalHostMemory::from_owner(bytes, address, 4, 4, Protection::ReadOnly, PinPolicy::NoPin)
    }
    .unwrap();
    // SAFETY: the owned allocation has no external writers or readers.
    let (error, host) = unsafe { host.vouch_write() }.expect_err("read-only");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    // SAFETY: the initialized range remains exclusively owned.
    let mut buf = IoBuf::new(unsafe { host.vouch_read() });
    buf.set_len(4);
    assert_eq!(buf.as_slice(), [1; 4]);
    assert_eq!(buf.pin_policy(), PinPolicy::NoPin);
    assert_eq!(buf.into_source().into_mapping().into_owner(), [1; 4]);
}

#[test]
fn invalid_external_prefix_returns_the_owner() {
    let mut bytes = vec![3_u8; 4];
    let address = NonNull::new(bytes.as_mut_ptr()).unwrap();
    // SAFETY: the owner retains the given range; the deliberately invalid prefix is refused.
    let (error, owner) = unsafe {
        ExternalHostMemory::from_owner(
            bytes,
            address,
            4,
            5,
            Protection::ReadWrite,
            PinPolicy::MayPin,
        )
    }
    .expect_err("oversized prefix");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(owner, [3; 4]);
}
