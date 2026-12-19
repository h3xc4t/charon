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
