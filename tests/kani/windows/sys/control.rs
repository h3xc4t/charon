use super::extent;

#[kani::proof]
fn winsock_control_record_extent() {
    let bytes: [u8; 40] = kani::any();
    let available: usize = kani::any();
    let declared: usize = kani::any();
    let (header, align) = if kani::any() { (16_usize, 8_usize) } else { (12, 4) };
    kani::assume(available <= bytes.len());
    if let Some((payload, next)) = extent(&bytes[..available], header, declared, align) {
        assert!((header..=available).contains(&declared));
        assert_eq!(payload.len(), declared - header);
        assert!(next >= declared && next.is_multiple_of(align));
        assert!(next - declared < align);
    }
}
