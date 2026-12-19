use super::*;

#[test]
fn interface_indices_are_positive_kernel_values() {
    assert_eq!(InterfaceIndex::new(0), None);
    assert_eq!(InterfaceIndex::new(-1), None);
    assert_eq!(InterfaceIndex::new(1).map(InterfaceIndex::get), Some(1));
}

#[test]
fn can_ids_reject_out_of_range_values_and_unsupported_flags() {
    assert_eq!(CanId::standard(0x7ff).map(CanId::as_raw), Some(0x7ff));
    assert_eq!(CanId::standard(0x800), None);
    assert_eq!(CanId::extended(0x1fff_ffff).map(CanId::as_raw), Some(0x9fff_ffff));
    assert_eq!(CanId::extended(0x2000_0000), None);
    assert_eq!(CanId::from_raw(0x4000_0001), None);
}

#[test]
fn classic_can_frames_round_trip_and_reject_short_or_oversized_frames() {
    let id = CanId::standard(0x321).expect("valid identifier");
    let frame = CanFrame::classic(id, &[0x11, 0x22]).expect("valid frame");
    let encoded = frame.encode();
    assert_eq!(encoded.as_bytes().len(), 16);
    let decoded = CanFrame::decode(encoded.as_bytes()).expect("decoded frame");
    assert_eq!(decoded.kind(), CanFrameKind::Classic);
    assert_eq!(decoded.id(), id);
    assert_eq!(decoded.data(), &[0x11, 0x22]);

    assert_eq!(CanFrame::decode(&[0; 15]), Err(CanFrameError::Truncated));
    let mut invalid_len = [0; 16];
    invalid_len[4] = 9;
    assert_eq!(CanFrame::decode(&invalid_len), Err(CanFrameError::InvalidLength));
    assert_eq!(CanFrame::classic(id, &[0; 9]), Err(CanFrameError::InvalidLength));
}

#[cfg(target_os = "linux")]
#[test]
fn can_fd_frames_preserve_flags_and_validate_lengths() {
    let id = CanId::extended(0x01ab_cdef).expect("valid identifier");
    let flags = CanFdFlags::BRS;
    let frame = CanFrame::fd(id, flags, &[0xaa, 0xbb]).expect("valid FD frame");
    let encoded = frame.encode();
    assert_eq!(encoded.as_bytes().len(), 72);
    let decoded = CanFrame::decode(encoded.as_bytes()).expect("decoded FD frame");
    assert_eq!(decoded.kind(), CanFrameKind::Fd);
    assert_eq!(decoded.id(), id);
    assert_eq!(decoded.flags(), flags);
    assert_eq!(decoded.data(), &[0xaa, 0xbb]);

    let mut invalid_len = [0; 72];
    invalid_len[4] = 65;
    assert_eq!(CanFrame::decode(&invalid_len), Err(CanFrameError::InvalidLength));
    let mut invalid_flags = [0; 72];
    invalid_flags[5] = 0x80;
    assert_eq!(CanFrame::decode(&invalid_flags), Err(CanFrameError::InvalidFlags));
    assert_eq!(CanFrame::fd(id, flags, &[0; 65]), Err(CanFrameError::InvalidLength));
    assert_eq!(CanFdFlags::from_bits(0x80), None);
}

#[cfg(target_os = "linux")]
#[test]
fn packet_protocols_keep_ether_type_values() {
    let address = PacketAddress::new(
        InterfaceIndex::new(3),
        PacketProtocol::EtherType(NonZeroU16::new(0x0800).expect("nonzero")),
    );
    assert_eq!(address.interface().map(InterfaceIndex::get), Some(3));
    assert_eq!(address.protocol().value(), 0x0800);
    assert_eq!(PacketProtocol::from_raw(3), PacketProtocol::All);
    assert_eq!(PacketProtocol::from_raw(0), PacketProtocol::Unspecified);
}

#[cfg(target_os = "linux")]
#[test]
fn can_addresses_select_typed_protocols_and_validate_j1939_pgns() {
    let interface = InterfaceIndex::new(2);
    let raw = CanAddress::raw(interface);
    let iso_tp = CanAddress::iso_tp(
        interface,
        CanId::standard(1).expect("valid receive id"),
        CanId::extended(0x1234).expect("valid transmit id"),
    );
    let j1939 = CanAddress::j1939(interface, 0, J1939Pgn::ANY, 0xff);
    assert_eq!(raw.protocol(), CanProtocol::Raw);
    assert_eq!(iso_tp.protocol(), CanProtocol::IsoTp);
    assert_eq!(j1939.protocol(), CanProtocol::J1939);
    assert_eq!(J1939Pgn::new(0x3ffff).map(J1939Pgn::as_raw), Some(0x3ffff));
    assert_eq!(J1939Pgn::new(0x40000), None);
}
