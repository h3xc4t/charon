//! Bounds and uniqueness for Windows handle-message records.

use crate::op::MAX_HANDLES;

pub(super) const HEADER: usize = 4;
pub(super) const HANDLE_BYTES: usize = size_of::<u64>();
/// Size of the Windows SDK's `WSAPROTOCOL_INFOW` on supported Windows ABIs.
pub(super) const SOCKET_BYTES: usize = 628;
pub(crate) const WIRE_BYTES: usize = HEADER + MAX_HANDLES * SOCKET_BYTES;
pub(crate) type Wire = [u8; WIRE_BYTES];

#[derive(Debug, Clone, Copy)]
pub(crate) struct Shape {
    pub(super) marker: u8,
    count: u8,
    socket_mask: u16,
    len: usize,
}

impl Shape {
    pub(super) fn new(marker: u8, count: u8, socket_mask: u16) -> Option<Self> {
        let slots = usize::from(count);
        if slots == 0
            || slots > MAX_HANDLES
            || u32::from(socket_mask).checked_shr(u32::from(count))? != 0
        {
            return None;
        }
        let sockets = usize::try_from(socket_mask.count_ones()).ok()?;
        let files = slots.checked_sub(sockets)?;
        let len = HEADER
            .checked_add(sockets.checked_mul(SOCKET_BYTES)?)?
            .checked_add(files.checked_mul(HANDLE_BYTES)?)?;
        Some(Self { marker, count, socket_mask, len })
    }

    pub(crate) fn parse(wire: &[u8]) -> Option<Self> {
        let (&[marker, count, socket_lo, socket_hi], _) = wire.split_first_chunk::<HEADER>()?;
        Self::new(marker, count, u16::from_le_bytes([socket_lo, socket_hi]))
    }

    #[cfg(windows)]
    pub(super) const fn header(self) -> [u8; HEADER] {
        let [lo, hi] = self.socket_mask.to_le_bytes();
        [self.marker, self.count, lo, hi]
    }

    pub(crate) const fn contains_sockets(self) -> bool {
        self.socket_mask != 0
    }

    pub(crate) const fn len(self) -> usize {
        self.len
    }

    #[cfg(windows)]
    pub(crate) const fn count(self) -> u8 {
        self.count
    }

    pub(super) fn widths(self) -> impl Iterator<Item = usize> {
        (0..self.count).map(move |index| {
            let socket = self.socket_mask.checked_shr(u32::from(index)).unwrap_or(0) & 1 != 0;
            if socket { SOCKET_BYTES } else { HANDLE_BYTES }
        })
    }
}

/// The ordinary HANDLE values in a complete frame, in wire order. Socket
/// provider records stay opaque until the caller's ownership vouch is used.
pub(super) fn values(shape: Shape, mut body: &[u8]) -> Option<heapless::Vec<usize, MAX_HANDLES>> {
    let mut values = heapless::Vec::new();
    for width in shape.widths() {
        let (bytes, rest) = body.split_at_checked(width)?;
        body = rest;
        if width == SOCKET_BYTES {
            continue;
        }
        push_value(&mut values, bytes.try_into().ok()?)?;
    }
    body.is_empty().then_some(values)
}

fn push_value(
    values: &mut heapless::Vec<usize, MAX_HANDLES>,
    bytes: [u8; HANDLE_BYTES],
) -> Option<()> {
    let value = usize::try_from(u64::from_le_bytes(bytes)).ok()?;
    if value == 0 || value >= isize::MAX.unsigned_abs() || values.contains(&value) {
        return None;
    }
    values.push(value).ok()
}

#[cfg(kani)]
mod proofs {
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
}
