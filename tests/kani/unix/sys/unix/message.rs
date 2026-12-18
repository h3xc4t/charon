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

/// A send record lands at an aligned space inside the buffer, with a
/// length field that covers its header and data, or the push is refused.
#[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal))]
#[kani::proof]
fn send_record_bounds() {
    let mut control = SendControl { alignment: [], bytes: [0; SEND_CONTROL_BYTES] };
    let start: usize = kani::any();
    let data = [0_u8; 20];
    let len: usize = kani::any();
    kani::assume(len <= data.len());
    kani::assume(start.is_multiple_of(CONTROL_ALIGN) && start <= SEND_CONTROL_BYTES);
    if let Ok(end) = control.push(start, kani::any(), kani::any(), &data[..len]) {
        assert!(start < end && end <= SEND_CONTROL_BYTES);
        assert!(end.is_multiple_of(CONTROL_ALIGN));
        assert!(end - start - HEADER - len < CONTROL_ALIGN);
        assert_eq!(record_size(&control.bytes[start..]), Some(HEADER + len));
    }
}
