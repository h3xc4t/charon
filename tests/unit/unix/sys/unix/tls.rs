use super::*;

#[test]
fn tx_control_encodes_expected_cmsg_fields() {
    let ctrl = TxControl::new(TlsContentType::Handshake);
    assert_eq!(ctrl.header.cmsg_level, abi::CMSG_LEVEL);
    assert_eq!(ctrl.header.cmsg_type, abi::CMSG_SET_TYPE);
    assert_eq!(ctrl.data[0], TlsContentType::Handshake.as_byte());
}

#[test]
fn rx_control_decodes_valid_rejects_unknown_and_truncation() {
    let mut buf = RxControlBuffer::zeroed();
    let payload_len = crate::num::usize_from(abi::RX_DATA_LEN);
    let cmsg_len = HEADER + payload_len;
    let level = abi::CMSG_LEVEL.to_ne_bytes();
    let kind = abi::CMSG_GET_TYPE.to_ne_bytes();
    if LENGTH_BYTES == 4 {
        let len32 = u32::try_from(cmsg_len).expect("u32").to_ne_bytes();
        buf.bytes[LENGTH_OFFSET..LENGTH_OFFSET + 4].copy_from_slice(&len32);
    } else {
        let len64 = u64::try_from(cmsg_len).expect("u64").to_ne_bytes();
        buf.bytes[LENGTH_OFFSET..LENGTH_OFFSET + 8].copy_from_slice(&len64);
    }
    buf.bytes[LEVEL_OFFSET..LEVEL_OFFSET + 4].copy_from_slice(&level);
    buf.bytes[KIND_OFFSET..KIND_OFFSET + 4].copy_from_slice(&kind);
    buf.bytes[HEADER] = TlsContentType::Alert.as_byte();

    assert_eq!(
        decode_rx_control(&buf.bytes[..cmsg_len], false),
        DecodedTlsControl::RecordType(TlsContentType::Alert)
    );
    assert_eq!(decode_rx_control(&buf.bytes[..cmsg_len], true), DecodedTlsControl::Malformed);

    // Unknown TLS content type byte is rejected.
    buf.bytes[HEADER] = 99;
    assert_eq!(decode_rx_control(&buf.bytes[..cmsg_len], false), DecodedTlsControl::Malformed);

    // Empty control without truncation reports Absent.
    assert_eq!(decode_rx_control(&[], false), DecodedTlsControl::Absent);
    assert_eq!(decode_rx_control(&[], true), DecodedTlsControl::Malformed);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not run socket syscalls")]
fn plain_tcp_socket_probes_as_ktls_off() {
    let sock = rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("tcp socket");
    assert_eq!(probe_descriptor_tls(std::os::fd::AsFd::as_fd(&sock)), KernelTls::Off);
}
