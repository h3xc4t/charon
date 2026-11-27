use super::*;

// Each ordinary record adds one bounded value distinct from every
// already accepted value. Induction starts with the empty list in
// the parser, including when socket records separate ordinary ones.
#[kani::proof]
#[kani::unwind(17)]
fn windows_handle_frame_bounds_and_unique_ownership() {
    let before: [usize; MAX_HANDLES] = kani::any();
    let count: usize = kani::any();
    let record: [u8; HANDLE_BYTES] = kani::any();
    kani::assume(count < MAX_HANDLES);
    let mut accepted = heapless::Vec::new();
    accepted.extend_from_slice(&before[..count]).expect("bounded prefix");
    if push_value(&mut accepted, record).is_some() {
        assert_eq!(accepted.len(), count + 1);
        let value = accepted[count];
        assert!(value > 0 && value < isize::MAX.unsigned_abs());
        assert_eq!(u64::try_from(value).ok(), Some(u64::from_le_bytes(record)));

        let index: usize = kani::any();
        kani::assume(index < count);
        assert_eq!(accepted[index], before[index]);
        assert_ne!(value, accepted[index]);
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn windows_handle_frame_widths_fit_the_room() {
    let prefix: [u8; HEADER] = kani::any();
    let Some(shape) = Shape::parse(&prefix) else { return };
    assert_eq!(shape.marker, prefix[0]);
    assert!(HEADER < shape.len() && shape.len() <= WIRE_BYTES);
    let mut end = HEADER;
    let mut sockets = 0;
    for width in shape.widths() {
        assert!(end.is_multiple_of(4));
        end += width;
        assert!(end <= shape.len());
        sockets += usize::from(width == SOCKET_BYTES);
    }
    assert_eq!(end, shape.len());
    assert_eq!(shape.contains_sockets(), sockets > 0);
}
