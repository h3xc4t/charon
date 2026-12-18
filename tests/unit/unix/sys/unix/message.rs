use super::*;

fn set_header(bytes: &mut [u8], len: u32, level: i32, kind: i32) {
    let field = &mut bytes[LENGTH_OFFSET..LENGTH_OFFSET + LENGTH_BYTES];
    if LENGTH_BYTES == 4 {
        field.copy_from_slice(&len.to_ne_bytes());
    } else {
        field.copy_from_slice(&u64::from(len).to_ne_bytes());
    }
    bytes[LEVEL_OFFSET..LEVEL_OFFSET + 4].copy_from_slice(&level.to_ne_bytes());
    bytes[KIND_OFFSET..KIND_OFFSET + 4].copy_from_slice(&kind.to_ne_bytes());
}

#[test]
fn only_complete_packet_info_is_published() {
    let mut storage = [0_u8; CONTROL_BYTES];
    let full_len = HEADER + crate::num::usize_from(IPV4_LEN);
    let full_len_u32 = u32::try_from(full_len).expect("record length");
    set_header(&mut storage, full_len_u32, libc::IPPROTO_IP, IPV4_RECV_KIND);
    if !cfg!(bsd_dstaddr) {
        storage[HEADER..HEADER + 4].copy_from_slice(&1_u32.to_ne_bytes());
    }
    storage[full_len - 4..full_len].copy_from_slice(&[127, 0, 0, 1]);
    let info = ReceivedPacketInfo {
        destination: IpAddr::from([127, 0, 0, 1]),
        interface: if cfg!(bsd_dstaddr) { None } else { NonZeroU32::new(1) },
    };
    assert_eq!(
        decode_control(&storage[..full_len], false).0,
        ReceivedControl::Complete(Some(info))
    );
    assert_eq!(
        decode_control(&storage[..full_len], true).0,
        ReceivedControl::Truncated(Some(info))
    );

    let short_len = HEADER + 1;
    // Darwin can retain the original length even with a short record.
    assert_eq!(decode_control(&storage[..short_len], true).0, ReceivedControl::Truncated(None));
    assert_eq!(decode_control(&storage[..short_len], false).0, ReceivedControl::Malformed);
    // Linux can shorten cmsg_len to fit the supplied storage.
    set_header(
        &mut storage,
        u32::try_from(short_len).expect("short length"),
        libc::IPPROTO_IP,
        IPV4_RECV_KIND,
    );
    assert_eq!(decode_control(&storage[..short_len], true).0, ReceivedControl::Truncated(None));
    assert_eq!(decode_control(&storage[..short_len], false).0, ReceivedControl::Malformed);
    // An unknown, well-formed record is skipped.
    set_header(&mut storage, full_len_u32, i32::MAX, i32::MAX);
    assert_eq!(decode_control(&storage[..full_len], false).0, ReceivedControl::Complete(None));
}

#[cfg(target_os = "linux")]
#[test]
fn segment_size_is_decoded_beside_packet_info_and_lost_only_by_truncation() {
    use core::num::NonZeroU16;

    let mut storage = [0_u8; CONTROL_BYTES];
    let len = HEADER + 4;
    let len_u32 = u32::try_from(len).expect("record length");
    set_header(&mut storage, len_u32, libc::SOL_UDP, libc::UDP_GRO);
    storage[HEADER..len].copy_from_slice(&1200_i32.to_ne_bytes());
    let coalesced = ReceivedSegments::Coalesced(NonZeroU16::new(1200).expect("nonzero"));
    assert_eq!(
        decode_control(&storage[..len], false),
        (ReceivedControl::Complete(None), coalesced, Values::default())
    );
    assert_eq!(
        decode_control(&storage[..len], true),
        (ReceivedControl::Truncated(None), coalesced, Values::default())
    );
    // No record: one datagram, unless truncation could have dropped it.
    assert_eq!(decode_control(&[], false).1, ReceivedSegments::Single);
    assert_eq!(decode_control(&[], true).1, ReceivedSegments::Unknown);
    // Zero, oversized and short sizes are malformed.
    for raw in [0_i32, 65_536, -1] {
        storage[HEADER..len].copy_from_slice(&raw.to_ne_bytes());
        assert_eq!(
            decode_control(&storage[..len], false),
            (ReceivedControl::Malformed, ReceivedSegments::Unknown, Values::default())
        );
    }
    set_header(&mut storage, len_u32 - 2, libc::SOL_UDP, libc::UDP_GRO);
    assert_eq!(decode_control(&storage[..len - 2], false).1, ReceivedSegments::Unknown);
}

#[allow(
    clippy::useless_conversion,
    reason = "time_t and the fraction field are i64 on some targets only"
)]
fn stamp_record(storage: &mut [u8], seconds: i64, fraction: i64) -> usize {
    let len = HEADER.checked_add(size_of::<Stamp>()).expect("record length");
    set_header(
        storage,
        u32::try_from(len).expect("record length"),
        libc::SOL_SOCKET,
        TIMESTAMP_KIND,
    );
    let mut time = EMPTY_STAMP;
    time.tv_sec = seconds.try_into().expect("seconds fit time_t");
    #[cfg(target_os = "linux")]
    {
        time.tv_nsec = fraction.try_into().expect("fraction fits");
    }
    #[cfg(not(target_os = "linux"))]
    {
        time.tv_usec = fraction.try_into().expect("fraction fits");
    }
    // SAFETY: `time` is a fully initialized integer structure, read as its bytes.
    let bytes =
        unsafe { core::slice::from_raw_parts((&raw const time).cast::<u8>(), size_of::<Stamp>()) };
    storage[HEADER..len].copy_from_slice(bytes);
    len
}

#[test]
fn receive_timestamp_is_decoded_and_bad_times_are_malformed() {
    let mut storage = [0_u8; CONTROL_BYTES];
    let len = stamp_record(&mut storage, 5, 7);
    let values = Values {
        timestamp: Some(core::time::Duration::new(5, 7 * FRACTION_NANOS)),
        ..Values::default()
    };
    assert_eq!(
        decode_control(&storage[..len], false),
        (ReceivedControl::Complete(None), ReceivedSegments::Single, values)
    );
    let second = i64::from(1_000_000_000 / FRACTION_NANOS);
    for (seconds, fraction) in [(5, second), (-1, 0), (0, -1)] {
        let len = stamp_record(&mut storage, seconds, fraction);
        assert_eq!(decode_control(&storage[..len], false).0, ReceivedControl::Malformed);
    }
}

/// Writes one record at `at` and returns the next aligned offset.
fn push_record(storage: &mut [u8], at: usize, level: i32, kind: i32, data: &[u8]) -> usize {
    let len = HEADER.checked_add(data.len()).expect("record length");
    let end = at.checked_add(len).expect("record end");
    set_header(&mut storage[at..], u32::try_from(len).expect("record length"), level, kind);
    storage[at.checked_add(HEADER).expect("data start")..end].copy_from_slice(data);
    at.checked_add(len.next_multiple_of(CONTROL_ALIGN)).expect("next record")
}

/// An error-queue report: `SCM_TIMESTAMPING` with the software time first,
/// then the extended error naming the send counter and stage.
#[cfg(target_os = "linux")]
#[test]
fn transmit_reports_decode_the_counter_stage_and_software_time() {
    use crate::net::{TransmitReport, TransmitStage};

    let report = |storage: &mut [u8], (seconds, nanos): (i64, i64), origin: u8, info: u32| {
        let mut stamps = [0_u8; 48];
        let len = stamp_record(storage, seconds, nanos);
        stamps[..16].copy_from_slice(&storage[HEADER..len]);
        let end = push_record(storage, 0, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, &stamps);
        let mut error = [0_u8; 32];
        error[..4].copy_from_slice(&libc::ENOMSG.cast_unsigned().to_ne_bytes());
        error[4] = origin;
        error[8..12].copy_from_slice(&info.to_ne_bytes());
        error[12..16].copy_from_slice(&7_u32.to_ne_bytes());
        push_record(storage, end, libc::SOL_IP, libc::IP_RECVERR, &error)
    };
    let mut storage = [0_u8; CONTROL_BYTES];
    let end = report(&mut storage, (5, 9), libc::SO_EE_ORIGIN_TIMESTAMPING, 1);
    let (control, _, values) = decode_control(&storage[..end], false);
    assert_eq!(control, ReceivedControl::Complete(None));
    assert_eq!(values.transmit, Some(TransmitReport { id: 7, stage: TransmitStage::Scheduled }));
    assert_eq!(values.timestamp, Some(core::time::Duration::new(5, 9)));
    // A zero software time is absent; another origin is no report.
    let end = report(&mut storage, (0, 0), libc::SO_EE_ORIGIN_LOCAL, 0);
    let (control, _, values) = decode_control(&storage[..end], false);
    assert_eq!(control, ReceivedControl::Complete(None));
    assert_eq!((values.transmit, values.timestamp), (None, None));
    // An unknown stage is malformed.
    let end = report(&mut storage, (5, 9), libc::SO_EE_ORIGIN_TIMESTAMPING, 3);
    assert_eq!(decode_control(&storage[..end], false).0, ReceivedControl::Malformed);
}

/// A source address decodes back to the address that was encoded, IPv6
/// flow label and scope included; a length that is not the family's exact
/// size, or another family, gives no source.
#[test]
fn source_addresses_round_trip_and_bad_lengths_give_none() {
    use core::net::{Ipv6Addr, SocketAddrV6};

    let addresses = [
        SocketAddr::from(([127, 0, 0, 1], 9)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7, 0x1_2345, 3)),
    ];
    for address in addresses {
        let encoded = SocketAddrAny::from(address);
        let len = encoded.addr_len();
        // SAFETY: sockaddr_storage has only integer fields and padding.
        let mut storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
        // SAFETY: the encoded address has `len` initialized bytes, which fit
        // the storage.
        unsafe {
            core::ptr::copy_nonoverlapping(
                encoded.as_ptr().cast::<u8>(),
                (&raw mut storage).cast::<u8>(),
                crate::num::usize_from(len),
            );
        }
        assert_eq!(source(&storage, len), Some(address));
        assert_eq!(source(&storage, len.checked_sub(1).expect("nonempty")), None);
    }
    // SAFETY: sockaddr_storage has only integer fields and padding.
    let unspecified: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    assert_eq!(source(&unspecified, 16), None);
}

#[test]
fn hop_limit_and_traffic_class_take_the_first_complete_record() {
    let mut storage = [0_u8; CONTROL_BYTES];
    // A one-byte BSD TTL, then a later IPv6 hop limit that is ignored.
    let mut end = push_record(&mut storage, 0, libc::IPPROTO_IP, TTL_KIND, &[64]);
    end = push_record(&mut storage, end, libc::IPPROTO_IPV6, HOP_LIMIT_KIND, &9_i32.to_ne_bytes());
    end = push_record(
        &mut storage,
        end,
        libc::IPPROTO_IPV6,
        libc::IPV6_TCLASS,
        &46_i32.to_ne_bytes(),
    );
    let (control, _, values) = decode_control(&storage[..end], false);
    assert_eq!(control, ReceivedControl::Complete(None));
    assert_eq!((values.hop_limit, values.traffic_class), (Some(64), Some(46)));
    if let Some(tos) = TOS_KIND {
        let end = push_record(&mut storage, 0, libc::IPPROTO_IP, tos, &[0x2e]);
        assert_eq!(decode_control(&storage[..end], false).2.traffic_class, Some(0x2e));
    }
    // An `int` above 255 and a two-byte value are malformed.
    for data in [&256_i32.to_ne_bytes()[..], &[1, 2][..]] {
        let end = push_record(&mut storage, 0, libc::IPPROTO_IPV6, HOP_LIMIT_KIND, data);
        assert_eq!(decode_control(&storage[..end], false).0, ReceivedControl::Malformed);
    }
}

/// Every send record sits at its aligned space, in order, and the length
/// covers exactly those spaces.
#[cfg(target_os = "linux")]
#[test]
fn send_records_pack_in_order() {
    use core::net::Ipv6Addr;
    use core::num::NonZeroU16;

    let message = SendMsg {
        bufs: None,
        destination: None,
        packet_info: Some(SendPacketInfo {
            source: IpAddr::V6(Ipv6Addr::LOCALHOST),
            interface: None,
        }),
        segmentation: SendSegmentation::Offload(NonZeroU16::new(1200).expect("nonzero")),
        transmit_time: Some(core::time::Duration::new(1, 2)),
    };
    let (control, len) = SendControl::new(&message).expect("fits").expect("records");
    let mut offset = 0;
    let mut found = [(0, 0); 3];
    for slot in &mut found {
        let rest = &control.bytes[offset..];
        let size = record_size(rest).expect("length");
        let level = i32::from_ne_bytes(field(rest, LEVEL_OFFSET).expect("level"));
        let kind = i32::from_ne_bytes(field(rest, KIND_OFFSET).expect("kind"));
        *slot = (level, kind);
        if kind == libc::SCM_TXTIME {
            assert_eq!(size, HEADER + 8);
            assert_eq!(rest[HEADER..HEADER + 8], 1_000_000_002_u64.to_ne_bytes());
        }
        offset += size.next_multiple_of(CONTROL_ALIGN);
    }
    assert_eq!(
        found,
        [
            (libc::SOL_UDP, libc::UDP_SEGMENT),
            (libc::SOL_SOCKET, libc::SCM_TXTIME),
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
        ]
    );
    assert_eq!(crate::num::usize_from(len), offset);
    assert_eq!(len, SEND_SEGMENT_SPACE + TXTIME_SPACE + IPV6_SPACE);
    let empty = SendMsg {
        packet_info: None,
        segmentation: SendSegmentation::Socket,
        transmit_time: None,
        ..message
    };
    assert!(SendControl::new(&empty).expect("fits").is_none());
}

/// A socket whose kernel has no `UDP_SEGMENT` option refuses offload
/// with `Unsupported`; a TCP socket stands in for a pre-4.18 kernel.
#[cfg(all(target_os = "linux", not(miri)))]
#[test]
fn offload_probe_refuses_without_the_option() {
    use std::os::fd::AsFd as _;
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP socket");
    offload_available(udp.as_fd()).expect("this kernel has UDP_SEGMENT");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("TCP socket");
    let error = offload_available(tcp.as_fd()).expect_err("TCP has no UDP_SEGMENT");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert_ne!(error.os_code(), 0);
}
