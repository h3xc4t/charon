use super::*;

#[cfg(target_os = "linux")]
#[test]
fn packet_socket_parts_accept_raw_and_cooked_but_refuse_streams() {
    use crate::op::SocketDomain;

    for (kind, expected) in [
        (SocketType::Raw, rustix::net::SocketType::RAW),
        (SocketType::Datagram, rustix::net::SocketType::DGRAM),
    ] {
        let parts = socket_parts(SocketDomain::Packet(crate::net::PacketProtocol::All), kind)
            .expect("supported packet socket");
        assert_eq!(parts.0, rustix::net::AddressFamily::PACKET);
        assert_eq!(parts.1, expected);
    }

    let error =
        socket_parts(SocketDomain::Packet(crate::net::PacketProtocol::All), SocketType::Stream)
            .expect_err("packet streams are unsupported");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn can_socket_parts_enforce_protocol_socket_type_pairs() {
    use crate::op::SocketDomain;

    for (protocol, kind, expected) in [
        (crate::net::CanProtocol::Raw, SocketType::Raw, 1),
        (crate::net::CanProtocol::IsoTp, SocketType::Datagram, 6),
        (crate::net::CanProtocol::J1939, SocketType::Datagram, 7),
    ] {
        let parts = socket_parts(SocketDomain::Can(protocol), kind).expect("supported CAN socket");
        assert_eq!(parts.0, crate::num::can_address_family());
        assert_eq!(parts.2, expected);
    }

    let error = socket_parts(SocketDomain::Can(crate::net::CanProtocol::Raw), SocketType::Datagram)
        .expect_err("raw CAN requires SOCK_RAW");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn packet_name_decoder_checks_protocol_interface_and_hardware_length() {
    let mut bytes = [0; 20];
    let family = u16::try_from(libc::AF_PACKET).expect("family fits sa_family_t");
    bytes[..2].copy_from_slice(&family.to_ne_bytes());
    bytes[2..4].copy_from_slice(&3_u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&2_i32.to_ne_bytes());
    bytes[11] = 6;

    let name = decode_name(&bytes).expect("decoded packet address");
    assert_eq!(
        name,
        crate::net::SocketName::Packet(crate::net::PacketAddress::new(
            crate::net::InterfaceIndex::new(2),
            crate::net::PacketProtocol::All,
        ))
    );

    assert_eq!(decode_name(&bytes[..18]), Ok(name));
    assert!(decode_name(&bytes[..17]).is_err());
    bytes[11] = 0;
    assert_eq!(decode_name(&bytes[..12]), Ok(name));
    assert!(decode_name(&bytes[..11]).is_err());
    bytes[11] = 9;
    assert_eq!(
        decode_name(&bytes).expect_err("oversized hardware address"),
        Error::new(ErrorKind::InvalidInput)
    );
    bytes[11] = 6;
    bytes[4..8].copy_from_slice(&(-1_i32).to_ne_bytes());
    assert_eq!(
        decode_name(&bytes).expect_err("negative interface index"),
        Error::new(ErrorKind::InvalidInput)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn can_name_decoder_selects_raw_isotp_and_j1939_layouts() {
    use crate::net::{CanAddress, CanId, CanProtocol, J1939Pgn, SocketName};

    let interface = crate::net::InterfaceIndex::new(4);
    let mut bytes = [0; 24];
    bytes[..2].copy_from_slice(&crate::num::can_family().to_ne_bytes());
    bytes[4..8].copy_from_slice(&4_i32.to_ne_bytes());

    assert_eq!(
        decode_name_with_can_protocol(&bytes[..8], Some(CanProtocol::Raw.as_raw())),
        Ok(SocketName::Can(CanAddress::raw(interface)))
    );

    bytes[4..8].copy_from_slice(&(-1_i32).to_ne_bytes());
    assert_eq!(
        decode_name_with_can_protocol(&bytes[..8], Some(CanProtocol::Raw.as_raw()))
            .expect_err("negative interface index")
            .kind(),
        ErrorKind::InvalidInput
    );
    bytes[4..8].copy_from_slice(&4_i32.to_ne_bytes());

    let rx_id = CanId::standard(0x123).expect("valid RX id");
    let tx_id = CanId::extended(0x1_2345).expect("valid TX id");
    bytes[8..12].copy_from_slice(&rx_id.as_raw().to_ne_bytes());
    bytes[12..16].copy_from_slice(&tx_id.as_raw().to_ne_bytes());
    assert_eq!(
        decode_name_with_can_protocol(&bytes[..16], Some(CanProtocol::IsoTp.as_raw())),
        Ok(SocketName::Can(CanAddress::iso_tp(interface, rx_id, tx_id)))
    );

    assert_eq!(
        decode_name_with_can_protocol(&bytes[..15], Some(CanProtocol::IsoTp.as_raw()))
            .expect_err("truncated ISO-TP address")
            .kind(),
        ErrorKind::InvalidInput
    );
    bytes[8..16].copy_from_slice(&0x0102_0304_0506_0708_u64.to_ne_bytes());
    bytes[16..20].copy_from_slice(&0x12345_u32.to_ne_bytes());
    bytes[20] = 7;
    assert_eq!(
        decode_name_with_can_protocol(&bytes, Some(CanProtocol::J1939.as_raw())),
        Ok(SocketName::Can(CanAddress::j1939(
            interface,
            0x0102_0304_0506_0708,
            J1939Pgn::new(0x12345).expect("valid PGN"),
            7,
        )))
    );
}

#[cfg(target_os = "netbsd")]
#[test]
fn netbsd_can_is_limited_to_raw_protocol() {
    use crate::op::SocketDomain;

    let parts = socket_parts(SocketDomain::Can(crate::net::CanProtocol::Raw), SocketType::Raw)
        .expect("NetBSD raw CAN family");
    assert_eq!(parts.0, crate::num::can_address_family());
    let error = socket_parts(SocketDomain::Can(crate::net::CanProtocol::Raw), SocketType::Datagram)
        .expect_err("NetBSD CAN has no datagram protocol");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn tipc_service_and_radio_layouts() -> Result<(), Error> {
    use crate::net::{SystemAddress, TipcScope};
    use core::num::NonZeroU32;
    use rustix::net::addr::SocketAddrArg as _;
    let scope = TipcScope::Node;
    assert!(SystemAddress::service(scope, 63, 1).is_err());
    assert!(SystemAddress::service_range(scope, 64, 3, 2).is_err());
    for (address, len) in [
        (SystemAddress::service(scope, 64, 1)?, 16),
        (SystemAddress::service_range(scope, 64, 1, 2)?, 16),
        (SystemAddress::tipc_socket(NonZeroU32::MIN, 1), 16),
        (SystemAddress::radio_short(1, 42), 20),
        (SystemAddress::radio_extended(2, [3; 8]), 20),
    ] {
        assert_eq!(address.as_any().addr_len(), len);
    }
    Ok(())
}
