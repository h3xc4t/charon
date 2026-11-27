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
#[path = "../../../../tests/kani/linux/sys/unix/rights/records.rs"]
mod proofs;
