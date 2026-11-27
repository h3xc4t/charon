//! Bounds for Linux native ancillary records.

pub(super) const ALIGN: usize = align_of::<usize>();
pub(super) const LEVEL: usize = size_of::<usize>();
pub(super) const KIND: usize = LEVEL + size_of::<i32>();
pub(super) const HEADER: usize = KIND + size_of::<i32>();

pub(super) fn record(bytes: &[u8]) -> Option<(i32, i32, &[u8], usize)> {
    let len = usize::from_ne_bytes(*bytes.first_chunk()?);
    let level = i32::from_ne_bytes(*bytes.get(LEVEL..KIND)?.first_chunk()?);
    let kind = i32::from_ne_bytes(*bytes.get(KIND..HEADER)?.first_chunk()?);
    Some((level, kind, bytes.get(HEADER..len)?, len.checked_next_multiple_of(ALIGN)?))
}

#[cfg(kani)]
mod proofs {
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
}
