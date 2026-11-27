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
    if !cfg!(target_os = "freebsd") {
        storage[HEADER..HEADER + 4].copy_from_slice(&1_u32.to_ne_bytes());
    }
    storage[full_len - 4..full_len].copy_from_slice(&[127, 0, 0, 1]);
    let info = ReceivedPacketInfo {
        destination: IpAddr::from([127, 0, 0, 1]),
        interface: if cfg!(target_os = "freebsd") { None } else { NonZeroU32::new(1) },
    };
    assert_eq!(decode_control(&storage[..full_len], false), ReceivedControl::Complete(Some(info)));
    assert_eq!(decode_control(&storage[..full_len], true), ReceivedControl::Truncated(Some(info)));

    let short_len = HEADER + 1;
    // Darwin can retain the original length even with a short record.
    assert_eq!(decode_control(&storage[..short_len], true), ReceivedControl::Truncated(None));
    assert_eq!(decode_control(&storage[..short_len], false), ReceivedControl::Malformed);
    // Linux can shorten cmsg_len to fit the supplied storage.
    set_header(
        &mut storage,
        u32::try_from(short_len).expect("short length"),
        libc::IPPROTO_IP,
        IPV4_RECV_KIND,
    );
    assert_eq!(decode_control(&storage[..short_len], true), ReceivedControl::Truncated(None));
    assert_eq!(decode_control(&storage[..short_len], false), ReceivedControl::Malformed);
    // An unknown, well-formed record is skipped.
    set_header(&mut storage, full_len_u32, i32::MAX, i32::MAX);
    assert_eq!(decode_control(&storage[..full_len], false), ReceivedControl::Complete(None));
}
