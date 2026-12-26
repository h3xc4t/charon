//! What belongs to a datagram besides its bytes and its peer.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU16, NonZeroU32};
use core::time::Duration;

use charon::error::ErrorKind;
use charon::net::{
    ReceivedControl, ReceivedMessage, ReceivedSegments, SendPacketInfo, SocketName, TransmitStage,
};

use super::sockets::{EMPTY, ip, name};
use super::{bytes, charon_address, charon_completion, charon_engine, charon_error, copy};
use super::{guarded, invalid, submit};
use crate::host::{FileId, HostError, Operation, Output, SendDetails, SocketOperation};

/// `timestamp` is known.
pub const CHARON_DATAGRAM_TIMESTAMP: u32 = 1;
/// `hop_limit` is known.
pub const CHARON_DATAGRAM_HOP_LIMIT: u32 = 2;
/// `traffic_class` is known.
pub const CHARON_DATAGRAM_TRAFFIC_CLASS: u32 = 4;
/// `destination` and `network_interface` are known.
pub const CHARON_DATAGRAM_DESTINATION: u32 = 8;
/// `transmit_id` and `transmit_stage` are known.
pub const CHARON_DATAGRAM_TRANSMIT: u32 = 16;
/// The system had more details than there was room for, or invalid ones. What is known is valid.
pub const CHARON_DATAGRAM_INCOMPLETE: u32 = 32;
/// Where one datagram ends and the next one begins is lost.
pub const CHARON_DATAGRAM_UNDIVIDED: u32 = 64;

/// The time when a datagram entered the packet scheduler.
pub const CHARON_TRANSMIT_SCHEDULED: u32 = 1;
/// The time when the driver of the device got a datagram.
pub const CHARON_TRANSMIT_SENT: u32 = 2;
/// The time when the peer acknowledged the data. TCP.
pub const CHARON_TRANSMIT_ACKNOWLEDGED: u32 = 3;

/// The kernel reads the library's copy in place, as for charon_send_to_zero_copy().
pub const CHARON_SEND_ZERO_COPY: u32 = 1;

/// The details of a datagram. A socket reports those that its options turned on.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_datagram {
    /// When the system received it or sent it, in nanoseconds since 1970.
    pub timestamp: u64,
    /// CHARON_DATAGRAM_*: what is known. The rest is 0.
    pub known: u32,
    /// The TTL of IPv4 or the hop limit of IPv6.
    pub hop_limit: u32,
    /// The type of service of IPv4 or the traffic class of IPv6.
    pub traffic_class: u32,
    /// Not 0 if the data is several datagrams, each of this size but the last, which may be shorter.
    pub segment_size: u32,
    /// The index of the interface where it arrived, or 0.
    pub network_interface: u32,
    /// Which send it was, from 0 on.
    pub transmit_id: u32,
    /// One of CHARON_TRANSMIT_*.
    pub transmit_stage: u32,
    /// The address to which it was sent, without a port.
    pub destination: charon_address,
}

impl From<&ReceivedMessage> for charon_datagram {
    fn from(message: &ReceivedMessage) -> Self {
        let mut known = 0;
        let mut found = |bit, there| known |= if there { bit } else { 0 };
        let timestamp = message.timestamp.and_then(|time| u64::try_from(time.as_nanos()).ok());
        found(CHARON_DATAGRAM_TIMESTAMP, timestamp.is_some());
        found(CHARON_DATAGRAM_HOP_LIMIT, message.hop_limit.is_some());
        found(CHARON_DATAGRAM_TRAFFIC_CLASS, message.traffic_class.is_some());
        found(CHARON_DATAGRAM_TRANSMIT, message.transmit.is_some());
        let (info, whole) = match message.control {
            ReceivedControl::NotRequested => (None, true),
            ReceivedControl::Complete(info) => (info, true),
            ReceivedControl::Truncated(info) => (info, false),
            ReceivedControl::Malformed => (None, false),
        };
        found(CHARON_DATAGRAM_DESTINATION, info.is_some());
        found(CHARON_DATAGRAM_INCOMPLETE, !whole);
        let segment_size = match message.segments {
            ReceivedSegments::Single => 0,
            ReceivedSegments::Coalesced(size) => size.get().into(),
            ReceivedSegments::Unknown => {
                found(CHARON_DATAGRAM_UNDIVIDED, true);
                0
            }
        };
        let destination = info.and_then(|info| {
            charon_address::try_from(&SocketName::Ip(SocketAddr::new(info.destination, 0))).ok()
        });
        Self {
            timestamp: timestamp.unwrap_or_default(),
            known,
            hop_limit: message.hop_limit.map_or(0, u32::from),
            traffic_class: message.traffic_class.map_or(0, u32::from),
            segment_size,
            network_interface: info.and_then(|info| info.interface).map_or(0, NonZeroU32::get),
            transmit_id: message.transmit.map_or(0, |report| report.id),
            transmit_stage: message.transmit.map_or(0, |report| match report.stage {
                TransmitStage::Scheduled => CHARON_TRANSMIT_SCHEDULED,
                TransmitStage::Sent => CHARON_TRANSMIT_SENT,
                TransmitStage::Acknowledged => CHARON_TRANSMIT_ACKNOWLEDGED,
            }),
            destination: destination.unwrap_or(EMPTY),
        }
    }
}

/// Write the details of a datagram to `*details`. The error is CHARON_ERROR_NOT_FOUND if the
/// completion has no datagram.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `details` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_datagram(
    completion: *const charon_completion,
    details: *mut charon_datagram,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let completion = unsafe { completion.as_ref() }.ok_or_else(invalid)?;
        if details.is_null() {
            return Err(invalid());
        }
        // SAFETY: null, or memory that `charon_wait` made and nothing released.
        let buffer = unsafe { completion.buffer.as_ref() };
        let Some(Output::Datagram { message, .. }) = buffer.map(|buffer| &buffer.0) else {
            return Err(ErrorKind::NotFound.into());
        };
        // SAFETY: not null, and writable as the caller promises.
        unsafe { details.write(message.into()) };
        Ok(())
    })
}

/// How to send a datagram. Set what you do not use to 0.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_send_details {
    /// The time to send it, in nanoseconds of the clock that CHARON_OPTION_TRANSMIT_CLOCK chose.
    /// Linux.
    pub transmit_time: u64,
    /// 0 or CHARON_SEND_ZERO_COPY.
    pub flags: u32,
    /// The system cuts the data into datagrams of this size, up to 65535, of which the last may be
    /// shorter. Linux.
    pub segment_size: u32,
    /// The index of the interface to use. For IPv4 not on FreeBSD.
    pub network_interface: u32,
    /// The address of this machine to send from. Its port must be 0. On FreeBSD the socket must be
    /// bound to a port of the unspecified address.
    pub source: charon_address,
}

/// The source address and interface for a datagram to `to`.
pub(crate) fn packet_info(
    source: Option<IpAddr>,
    interface: u32,
    to: Option<SocketAddr>,
) -> Result<Option<SendPacketInfo>, HostError> {
    let interface = NonZeroU32::new(interface);
    let source = match (source, interface, to) {
        (Some(source), ..) => source,
        (None, None, _) => return Ok(None),
        (None, Some(_), Some(SocketAddr::V4(_))) => Ipv4Addr::UNSPECIFIED.into(),
        (None, Some(_), Some(SocketAddr::V6(_))) => Ipv6Addr::UNSPECIFIED.into(),
        // The family of the socket is not known here.
        (None, Some(_), None) => return Err(invalid()),
    };
    Ok(Some(SendPacketInfo { source, interface }))
}

/// `transmit_time`, `flags` and `segment_size` of a [`charon_send_details`].
pub(crate) fn send_details(
    time: u64,
    flags: u32,
    segment_size: u32,
    packet_info: Option<SendPacketInfo>,
) -> Result<SendDetails, HostError> {
    let zero_copy = match flags {
        0 => false,
        CHARON_SEND_ZERO_COPY => true,
        _ => return Err(invalid()),
    };
    let segment = u16::try_from(segment_size).map_err(|_| invalid())?;
    Ok(SendDetails {
        packet_info,
        segment: NonZeroU16::new(segment),
        transmit_time: (time != 0).then(|| Duration::from_nanos(time)),
        zero_copy,
    })
}

/// Start to send a copy of a datagram as charon_send_to() does, with the details in `*details`. With
/// an interface but no source, `address` is not null. A system without one of the details refuses it
/// with CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// As for charon_send_to(), and `details` is readable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_send_message(
    engine: *const charon_engine,
    socket: u64,
    data: *const u8,
    len: usize,
    address: *const charon_address,
    details: *const charon_send_details,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let details = unsafe { details.as_ref() }.ok_or_else(invalid)?;
        let source = match &details.source {
            charon_address { family: 0, .. } => None,
            source => match ip(&SocketName::try_from(source)?)? {
                source if source.port() == 0 => Some(source.ip()),
                _ => return Err(invalid()),
            },
        };
        // SAFETY: as the caller promises.
        let buf = copy(unsafe { bytes(data, len) }?)?;
        // SAFETY: as the caller promises.
        let to = if address.is_null() { None } else { Some(ip(&unsafe { name(address) }?)?) };
        let info = packet_info(source, details.network_interface, to)?;
        let &charon_send_details { transmit_time, flags, segment_size, .. } = details;
        let details = send_details(transmit_time, flags, segment_size, info)?;
        let socket = FileId(socket);
        Ok(Operation::Socket(SocketOperation::SendMessage { socket, buf, to, details }))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait for the time at which a datagram was sent, which CHARON_OPTION_TRANSMIT_REPORTS
/// turns on. charon_completion_datagram() has it. Without CHARON_DATAGRAM_TRANSMIT it was an error of
/// the socket instead. Linux.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_receive_transmit_report(
    engine: *const charon_engine,
    socket: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Socket(SocketOperation::ReceiveTransmitReport(FileId(socket))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
