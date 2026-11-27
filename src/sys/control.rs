//! Bounds and traversal for native socket control records.

use crate::net::{ReceivedControl, ReceivedPacketInfo};

pub(super) fn extent(
    bytes: &[u8],
    header: usize,
    len: usize,
    align: usize,
) -> Option<(&[u8], usize)> {
    Some((bytes.get(header..len)?, len.checked_next_multiple_of(align)?))
}

pub(super) fn decode(
    mut bytes: &[u8],
    truncated: bool,
    record: impl Fn(&[u8]) -> Option<(usize, Option<ReceivedPacketInfo>)>,
) -> ReceivedControl {
    let mut packet = None;
    while !bytes.is_empty() {
        let Some((next, info)) = record(bytes) else {
            return if truncated {
                ReceivedControl::Truncated(packet)
            } else {
                ReceivedControl::Malformed
            };
        };
        if packet.is_none() {
            packet = info;
        }
        // The kernel may omit padding on the final complete record.
        bytes = bytes.get(next..).unwrap_or_default();
    }
    if truncated { ReceivedControl::Truncated(packet) } else { ReceivedControl::Complete(packet) }
}

#[cfg(kani)]
#[path = "../../tests/kani/windows/sys/control.rs"]
mod proofs;
