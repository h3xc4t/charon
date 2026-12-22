//! Bounds and traversal for native socket control records.

use core::num::NonZeroU16;
use core::time::Duration;

use crate::net::{ReceivedControl, ReceivedPacketInfo, ReceivedSegments, TransmitReport};

/// One complete control record the receive path understands.
pub(super) enum Record {
    /// A packet-info record.
    PacketInfo(ReceivedPacketInfo),
    /// A receive-coalescing segment size.
    Segment(NonZeroU16),
    /// A software receive time since the Unix epoch.
    #[cfg_attr(windows, expect(dead_code, reason = "Windows decodes no receive timestamps"))]
    Timestamp(Duration),
    /// The received IPv4 TTL or IPv6 hop limit.
    HopLimit(u8),
    /// The received IPv4 TOS byte or IPv6 traffic class.
    TrafficClass(u8),
    /// A transmit timestamp report from the error queue.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only Linux reads the error queue")
    )]
    Transmit(TransmitReport),
    /// A well-formed record of another kind.
    Other,
}

/// The length field of a control record header: a `size_t` on Linux and
/// Windows, a `socklen_t` on the BSDs and macOS. musl splits Linux's into a
/// `socklen_t` and padding, which the kernel still reads as one `size_t`.
type Length = core::cfg_select! {
    any(windows, target_os = "linux") => usize,
    _ => u32,
};

/// A control record header (`cmsghdr` in `sys/socket.h`, `CMSGHDR` in
/// `ws2def.h`) as the kernel lays it out.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
pub(super) struct Header {
    len: Length,
    pub(super) level: i32,
    pub(super) kind: i32,
}

#[cfg(unix)]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<Header>() == size_of::<libc::cmsghdr>());
    assert!(offset_of!(Header, level) == offset_of!(libc::cmsghdr, cmsg_level));
    assert!(offset_of!(Header, kind) == offset_of!(libc::cmsghdr, cmsg_type));
};

#[cfg(windows)]
const _: () = {
    use core::mem::offset_of;
    use windows_sys::Win32::Networking::WinSock::CMSGHDR;
    assert!(size_of::<Header>() == size_of::<CMSGHDR>());
    assert!(offset_of!(Header, len) == offset_of!(CMSGHDR, cmsg_len));
    assert!(offset_of!(Header, level) == offset_of!(CMSGHDR, cmsg_level));
    assert!(offset_of!(Header, kind) == offset_of!(CMSGHDR, cmsg_type));
};

impl Header {
    /// The header of a record of `len` bytes, its header included, or
    /// `None` when the length field cannot hold `len`.
    #[cfg_attr(
        all(target_os = "macos", not(darwin_msg_nosignal), not(test)),
        expect(dead_code, reason = "macOS before 11 sends no control records")
    )]
    pub(super) fn new(len: usize, level: i32, kind: i32) -> Option<Self> {
        Some(Self { len: Length::try_from(len).ok()?, level, kind })
    }

    /// The header at the start of `bytes`, borrowed when they are aligned.
    pub(super) fn read(bytes: &[u8]) -> Option<alloc::borrow::Cow<'_, Self>> {
        crate::abi::prefix::<Self>(bytes)
    }

    /// The record length this header declares, its header included.
    pub(super) const fn len(&self) -> usize {
        core::cfg_select! {
            any(windows, target_os = "linux") => self.len,
            _ => crate::num::usize_from(self.len),
        }
    }

    /// Writes this header at the start of `record`, or `None` when the
    /// record is shorter than a header.
    #[cfg_attr(
        all(target_os = "macos", not(darwin_msg_nosignal), not(test)),
        expect(dead_code, reason = "macOS before 11 sends no control records")
    )]
    pub(super) fn write(&self, record: &mut [u8]) -> Option<()> {
        record.get_mut(..size_of::<Self>())?.copy_from_slice(bytemuck::bytes_of(self));
        Some(())
    }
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

/// The first complete record of each per-datagram value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Values {
    pub(super) timestamp: Option<Duration>,
    pub(super) hop_limit: Option<u8>,
    pub(super) traffic_class: Option<u8>,
    pub(super) transmit: Option<TransmitReport>,
}

/// The control result, the datagram boundaries and the per-datagram values
/// of one receive.
pub(super) type Decoded = (ReceivedControl, ReceivedSegments, Values);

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
    let mut values = Values::default();
    let lost = if coalesces { ReceivedSegments::Unknown } else { ReceivedSegments::Single };
    while !bytes.is_empty() {
        let Some((next, found)) = record(bytes) else {
            let control = if truncated {
                ReceivedControl::Truncated(packet)
            } else {
                ReceivedControl::Malformed
            };
            return (control, segment.map_or(lost, ReceivedSegments::Coalesced), values);
        };
        match found {
            Record::PacketInfo(info) => packet = packet.or(Some(info)),
            Record::Segment(size) => segment = segment.or(Some(size)),
            Record::Timestamp(time) => values.timestamp = values.timestamp.or(Some(time)),
            Record::HopLimit(hops) => values.hop_limit = values.hop_limit.or(Some(hops)),
            Record::TrafficClass(class) => {
                values.traffic_class = values.traffic_class.or(Some(class));
            }
            Record::Transmit(report) => values.transmit = values.transmit.or(Some(report)),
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
    (control, segments, values)
}

/// Decodes a one-byte value carried as a native-endian 32-bit integer
/// (Linux `IP_TTL`, IPv6 hop limit and traffic class, every Winsock
/// record) or as one byte (BSD `IP_RECVTTL` and `IP_RECVTOS`, Linux
/// `IP_TOS`). A value above 255 is malformed.
pub(super) fn byte_value(data: &[u8]) -> Option<u8> {
    match *data {
        [byte] => Some(byte),
        [a, b, c, d] => u8::try_from(u32::from_ne_bytes([a, b, c, d])).ok(),
        _ => None,
    }
}

#[cfg(kani)]
#[path = "../../tests/kani/windows/sys/control.rs"]
mod proofs;

#[cfg(test)]
#[path = "../../tests/unit/portable/sys/control.rs"]
mod tests;
