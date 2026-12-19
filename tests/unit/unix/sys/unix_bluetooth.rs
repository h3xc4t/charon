use super::*;

#[test]
fn bluetooth_socket_parts_enforce_protocol_type_pairs() {
    let rfcomm = socket_parts(
        SocketDomain::Bluetooth(crate::net::BluetoothProtocol::Rfcomm),
        SocketType::Stream,
    )
    .expect("RFCOMM stream");
    assert_eq!(rfcomm.0, crate::num::bluetooth_address_family());
    assert_eq!(rfcomm.1, rustix::net::SocketType::STREAM);
    #[cfg(target_os = "linux")]
    assert_eq!(rfcomm.2, 3);
    #[cfg(target_os = "freebsd")]
    assert_eq!(rfcomm.2, 136);
    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    assert_eq!(rfcomm.2, 3);

    let l2cap = socket_parts(
        SocketDomain::Bluetooth(crate::net::BluetoothProtocol::L2cap),
        SocketType::SeqPacket,
    )
    .expect("L2CAP sequenced packets");
    assert_eq!(l2cap.0, crate::num::bluetooth_address_family());
    assert_eq!(l2cap.1, rustix::net::SocketType::SEQPACKET);
    #[cfg(target_os = "linux")]
    assert_eq!(l2cap.2, 0);
    #[cfg(target_os = "freebsd")]
    assert_eq!(l2cap.2, 135);
    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    assert_eq!(l2cap.2, 2);

    for (protocol, kind) in [
        (crate::net::BluetoothProtocol::Rfcomm, SocketType::SeqPacket),
        (crate::net::BluetoothProtocol::L2cap, SocketType::Stream),
        (crate::net::BluetoothProtocol::L2cap, SocketType::Datagram),
    ] {
        let error = socket_parts(SocketDomain::Bluetooth(protocol), kind)
            .expect_err("invalid Bluetooth protocol/type pairing");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    }
}
