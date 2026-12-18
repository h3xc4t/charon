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
        (ReceivedControl::Complete(None), coalesced, None)
    );
    assert_eq!(
        decode_control(&storage[..len], true),
        (ReceivedControl::Truncated(None), coalesced, None)
    );
    // No record: one datagram, unless truncation could have dropped it.
    assert_eq!(decode_control(&[], false).1, ReceivedSegments::Single);
    assert_eq!(decode_control(&[], true).1, ReceivedSegments::Unknown);
    // Zero, oversized and short sizes are malformed.
    for raw in [0_i32, 65_536, -1] {
        storage[HEADER..len].copy_from_slice(&raw.to_ne_bytes());
        assert_eq!(
            decode_control(&storage[..len], false),
            (ReceivedControl::Malformed, ReceivedSegments::Unknown, None)
        );
    }
    set_header(&mut storage, len_u32 - 2, libc::SOL_UDP, libc::UDP_GRO);
    assert_eq!(decode_control(&storage[..len - 2], false).1, ReceivedSegments::Unknown);
}

#[cfg(target_os = "linux")]
fn timespec_record(storage: &mut [u8], seconds: libc::time_t, nanos: libc::c_long) -> usize {
    let len = HEADER.checked_add(size_of::<libc::timespec>()).expect("record length");
    set_header(
        storage,
        u32::try_from(len).expect("record length"),
        libc::SOL_SOCKET,
        libc::SCM_TIMESTAMPNS,
    );
    // SAFETY: timespec contains only integer fields.
    let mut time: libc::timespec = unsafe { core::mem::zeroed() };
    time.tv_sec = seconds;
    time.tv_nsec = nanos;
    // SAFETY: `time` is a fully initialized timespec, read as its bytes.
    let bytes = unsafe {
        core::slice::from_raw_parts((&raw const time).cast::<u8>(), size_of::<libc::timespec>())
    };
    storage[HEADER..len].copy_from_slice(bytes);
    len
}

#[cfg(target_os = "linux")]
#[test]
fn receive_timestamp_is_decoded_and_bad_times_are_malformed() {
    let mut storage = [0_u8; CONTROL_BYTES];
    let len = timespec_record(&mut storage, 5, 7);
    assert_eq!(
        decode_control(&storage[..len], false),
        (
            ReceivedControl::Complete(None),
            ReceivedSegments::Single,
            Some(core::time::Duration::new(5, 7))
        )
    );
    for (seconds, nanos) in [(5, 1_000_000_000), (-1, 0), (0, -1)] {
        let len = timespec_record(&mut storage, seconds, nanos);
        assert_eq!(decode_control(&storage[..len], false).0, ReceivedControl::Malformed);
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
