use super::*;

#[test]
fn round_trips_without_copying() {
    let original = CString::new("styx/acheron").expect("no NUL");
    let address = original.as_ptr();
    let path = KernelPath::from(original);
    let raw = RawPath::new(&path);
    // Moving the owner leaves the kernel's address where it was.
    let moved = path;
    assert_eq!(moved.as_ptr().as_ptr().cast_const(), address);
    assert_eq!(raw.as_ptr(), address);
    assert_eq!(moved.as_c_str(), c"styx/acheron");
    assert_eq!(moved, KernelPath::from(CString::from(c"styx/acheron")));
    let back = moved.into_c_string();
    assert_eq!(back.as_ptr(), address);
    assert_eq!(back.as_c_str(), c"styx/acheron");
}

#[test]
fn metadata_buffers_drop_once() {
    let buf = MetadataBuf::try_new().expect("allocate");
    let raw = buf.raw();
    let moved = buf;
    assert_eq!(moved.raw().as_ptr(), raw.as_ptr());
    assert_eq!(format!("{moved:?}"), "MetadataBuf { .. }");
    drop(moved);
}

#[test]
fn addresses_past_the_capacity_are_counted_not_kept() {
    use core::net::{Ipv4Addr, SocketAddrV4};
    let address = |n: u8| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, n), 53));
    let count = u8::try_from(AddrBuf::CAPACITY).expect("small").saturating_add(3);
    let addrs = Addrs::collect((0..count).map(address));
    assert_eq!(addrs.found(), usize::from(count));
    assert_eq!(addrs.kept.len(), AddrBuf::CAPACITY);
    assert!(addrs.kept.iter().copied().eq((0..count).map(address).take(AddrBuf::CAPACITY)));
    // Control: a list that fits is kept whole.
    let few = Addrs::collect((0..2).map(address));
    assert_eq!((few.found(), few.kept.as_slice()), (2, [address(0), address(1)].as_slice()));
}

#[test]
fn address_buffers_report_and_clear() {
    use core::net::{Ipv6Addr, SocketAddrV6};
    let address = |n: u16| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, n, 0, 0));
    let count = u16::try_from(AddrBuf::CAPACITY).expect("small").saturating_add(1);
    let buf = AddrBuf::try_new().expect("allocate");
    assert!(buf.addresses().is_empty() && !buf.truncated());
    let raw = buf.raw();
    let moved = buf;
    // SAFETY: nothing else accesses the buffer; `moved` is not used
    // until the write is done.
    unsafe { raw.write(Addrs::collect((0..count).map(address))) };
    assert_eq!(moved.found(), usize::from(count));
    assert_eq!(moved.addresses().len(), AddrBuf::CAPACITY);
    assert!(moved.truncated());
    let mut buf = moved;
    buf.clear();
    assert_eq!((buf.addresses(), buf.found()), ([].as_slice(), 0));
    assert_eq!(format!("{buf:?}"), "AddrBuf { addresses: [], found: 0 }");
}

#[test]
fn drops_once() {
    // Miri reports a leak or a double free if `Drop` is wrong.
    let path = KernelPath::from(CString::from(c"lethe"));
    assert_eq!(format!("{path:?}"), "KernelPath(\"lethe\")");
    drop(path);
}
