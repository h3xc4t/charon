//! Bounds and traversal for native socket control records.

use core::num::NonZeroU16;
use core::time::Duration;

use crate::net::{ReceivedControl, ReceivedPacketInfo, ReceivedSegments};

/// One complete control record the receive path understands.
pub(super) enum Record {
    /// A packet-info record.
    PacketInfo(ReceivedPacketInfo),
    /// A receive-coalescing segment size.
    Segment(NonZeroU16),
    /// A software receive time since the Unix epoch.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only Linux decodes receive timestamps")
    )]
    Timestamp(Duration),
    /// A well-formed record of another kind.
    Other,
}

pub(super) fn extent(
    bytes: &[u8],
    header: usize,
    len: usize,
    align: usize,
) -> Option<(&[u8], usize)> {
    Some((bytes.get(header..len)?, len.checked_next_multiple_of(align)?))
}

/// Decodes a receive-coalescing segment size: a native-endian 32-bit
/// integer (`int` on Linux, `DWORD` on Windows) between 1 and `u16::MAX`.
#[cfg_attr(
    not(any(target_os = "linux", windows)),
    expect(dead_code, reason = "only Linux and Windows coalesce received datagrams")
)]
pub(super) fn segment(data: &[u8]) -> Option<Record> {
    let raw = u32::from_ne_bytes(data.try_into().ok()?);
    Some(Record::Segment(NonZeroU16::new(u16::try_from(raw).ok()?)?))
}

/// The control result, the datagram boundaries and the first complete
/// receive timestamp of one receive.
pub(super) type Decoded = (ReceivedControl, ReceivedSegments, Option<Duration>);

/// Walks the returned records. Packet info is the first complete record;
/// segments stay [`ReceivedSegments::Single`] only when the control data
/// was complete and well formed, since a lost record could have been the
/// segment size. `coalesces` is false where the system cannot coalesce,
/// which keeps every receive `Single`.
pub(super) fn decode(
    mut bytes: &[u8],
    truncated: bool,
    coalesces: bool,
    record: impl Fn(&[u8]) -> Option<(usize, Record)>,
) -> Decoded {
    let mut packet = None;
    let mut segment = None;
    let mut timestamp = None;
    let lost = if coalesces { ReceivedSegments::Unknown } else { ReceivedSegments::Single };
    while !bytes.is_empty() {
        let Some((next, found)) = record(bytes) else {
            let control = if truncated {
                ReceivedControl::Truncated(packet)
            } else {
                ReceivedControl::Malformed
            };
            return (control, segment.map_or(lost, ReceivedSegments::Coalesced), timestamp);
        };
        match found {
            Record::PacketInfo(info) => packet = packet.or(Some(info)),
            Record::Segment(size) => segment = segment.or(Some(size)),
            Record::Timestamp(time) => timestamp = timestamp.or(Some(time)),
            Record::Other => {}
        }
        // The kernel may omit padding on the final complete record.
        bytes = bytes.get(next..).unwrap_or_default();
    }
    let segments = segment.map_or(
        if truncated { lost } else { ReceivedSegments::Single },
        ReceivedSegments::Coalesced,
    );
    let control = if truncated {
        ReceivedControl::Truncated(packet)
    } else {
        ReceivedControl::Complete(packet)
    };
    (control, segments, timestamp)
}

#[cfg(kani)]
#[path = "../../tests/kani/windows/sys/control.rs"]
mod proofs;
