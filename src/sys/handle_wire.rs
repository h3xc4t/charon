//! Bounds and uniqueness for Windows handle-message records.

use crate::op::MAX_HANDLES;

pub(super) const HEADER: usize = 2;
pub(super) const HANDLE_BYTES: usize = size_of::<u64>();
pub(crate) const WIRE_BYTES: usize = HEADER + MAX_HANDLES * HANDLE_BYTES;
pub(crate) type Wire = [u8; WIRE_BYTES];

pub(super) fn values(wire: &Wire) -> Option<(u8, heapless::Vec<usize, MAX_HANDLES>)> {
    let (&[marker, count], tail) = wire.as_slice().split_first_chunk::<HEADER>()?;
    let count = usize::from(count);
    if count == 0 || count > MAX_HANDLES {
        return None;
    }
    let mut values = heapless::Vec::new();
    for bytes in tail.as_chunks::<HANDLE_BYTES>().0.iter().take(count) {
        let value = usize::try_from(u64::from_le_bytes(*bytes)).ok()?;
        if value == 0 || value >= isize::MAX.unsigned_abs() || values.contains(&value) {
            return None;
        }
        values.push(value).ok()?;
    }
    Some((marker, values))
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(17)]
    fn windows_handle_frame_bounds_and_unique_ownership() {
        let wire: Wire = kani::any();
        if let Some((marker, accepted)) = values(&wire) {
            let (&[tag, count], tail) = wire.as_slice().split_first_chunk::<HEADER>().unwrap();
            assert_eq!(marker, tag);
            assert_eq!(accepted.len(), usize::from(count));
            assert!((1..=MAX_HANDLES).contains(&accepted.len()));

            let first: usize = kani::any();
            kani::assume(first < accepted.len());
            let value = accepted[first];
            assert!(value > 0 && value < isize::MAX.unsigned_abs());
            assert_eq!(
                u64::try_from(value).ok(),
                Some(u64::from_le_bytes(tail.as_chunks::<HANDLE_BYTES>().0[first]))
            );

            let second: usize = kani::any();
            kani::assume(second < accepted.len() && first != second);
            assert_ne!(value, accepted[second]);
        }
    }
}
