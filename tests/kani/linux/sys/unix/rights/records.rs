use super::*;

#[kani::proof]
fn linux_rights_record_cannot_cross_control_bounds() {
    const SPACE: usize =
        (HEADER + crate::op::MAX_HANDLES * size_of::<i32>()).next_multiple_of(ALIGN);
    let storage: [u8; SPACE] = kani::any();
    let used: usize = kani::any();
    kani::assume(used <= SPACE);
    let bytes = &storage[..used];
    if let Some((_, _, data, next)) = record(bytes) {
        let len = usize::from_ne_bytes(*bytes.first_chunk().expect("validated length"));
        assert!((HEADER..=used).contains(&len));
        assert_eq!(data.len(), len - HEADER);
        assert!(next >= len && next.is_multiple_of(ALIGN));
        assert!(next - len < ALIGN);
    }
}
