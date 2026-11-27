use super::*;

/// Any accepted control record stays within the reported bytes and
/// advances the cursor, including when the last padding is omitted.
#[kani::proof]
fn control_record_progress_and_bounds() {
    let bytes: [u8; CONTROL_BYTES] = kani::any();
    let used: usize = kani::any();
    kani::assume(used <= CONTROL_BYTES);
    let input = &bytes[..used];
    if let Some((next, _)) = record(input) {
        let declared = record_size(input).expect("accepted record has a length");
        assert!((HEADER..=used).contains(&declared));
        assert!(next >= declared);
        assert!(next.is_multiple_of(CONTROL_ALIGN));
        assert!(next.saturating_sub(declared) < CONTROL_ALIGN);
    }
}
