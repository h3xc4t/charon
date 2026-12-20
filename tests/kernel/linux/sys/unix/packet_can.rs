use super::*;

use std::os::fd::AsFd as _;

use crate::error::ErrorKind;
use crate::net::{CanAddress, PacketAddress, PacketProtocol, SocketAddress, SocketName};
use crate::op::{SocketDomain, SocketType};

fn packet_socket(kind: SocketType) -> Result<Option<std::os::fd::OwnedFd>, Error> {
    match new_socket(SocketDomain::Packet(PacketProtocol::All), kind) {
        Ok(socket) => Ok(Some(socket)),
        Err(error)
            if matches!(error.kind(), ErrorKind::PermissionDenied | ErrorKind::Unsupported) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn can_socket() -> Result<Option<std::os::fd::OwnedFd>, Error> {
    match new_socket(SocketDomain::Can(crate::net::CanProtocol::Raw), SocketType::Raw) {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if error.kind() == ErrorKind::Unsupported => Ok(None),
        Err(error) => Err(error),
    }
}

#[test]
fn raw_packet_socket_binds_and_decodes_when_privileged() {
    let Some(socket) = packet_socket(SocketType::Raw).expect("packet socket probe") else {
        return;
    };
    let address = PacketAddress::new(None, PacketProtocol::All);
    SocketAddress::Packet(address).bind(socket.as_fd()).expect("bind raw packet socket");
    assert_eq!(
        socket_name(socket.as_fd(), super::super::NameSide::Local),
        Ok(SocketName::Packet(address))
    );
}

#[test]
fn cooked_packet_socket_binds_and_decodes_when_privileged() {
    let Some(socket) = packet_socket(SocketType::Datagram).expect("packet socket probe") else {
        return;
    };
    let address = PacketAddress::new(None, PacketProtocol::All);
    SocketAddress::Packet(address).bind(socket.as_fd()).expect("bind cooked packet socket");
    assert_eq!(
        socket_name(socket.as_fd(), super::super::NameSide::Local),
        Ok(SocketName::Packet(address))
    );
}

#[test]
fn can_socket_creation_probes_kernel_support() {
    let Some(socket) = can_socket().expect("CAN socket probe") else { return };
    let address = CanAddress::raw(None);
    SocketAddress::Can(address).bind(socket.as_fd()).expect("bind raw CAN socket");
    assert_eq!(
        socket_name(socket.as_fd(), super::super::NameSide::Local),
        Ok(SocketName::Can(address))
    );
}

#[test]
fn isotp_socket_name_probes_kernel_protocol() {
    use crate::net::{CanId, CanProtocol};
    let socket = match new_socket(SocketDomain::Can(CanProtocol::IsoTp), SocketType::Datagram) {
        Ok(socket) => socket,
        Err(error) if error.kind() == ErrorKind::Unsupported => return,
        Err(error) => panic!("ISO-TP socket: {error}"),
    };
    let id = CanId::standard(0).expect("zero ID");
    assert_eq!(
        socket_name(socket.as_fd(), super::super::NameSide::Local),
        Ok(SocketName::Can(CanAddress::iso_tp(None, id, id)))
    );
}

#[test]
fn system_socket_protocols_probe_availability() -> Result<(), Error> {
    use SocketDomain::{Ieee802154, Ipv4, Tipc};
    use SocketType::{Datagram, Raw, Rdm, SeqPacket, Stream};
    for (domain, kind) in [(Ipv4, Rdm), (Tipc, Raw), (Ieee802154, Stream), (Ieee802154, Rdm)] {
        let error = new_socket(domain, kind).expect_err("invalid socket pair");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert_eq!(error.os_code(), 0);
    }
    for (domain, kind) in [
        (Tipc, Stream),
        (Tipc, Datagram),
        (Tipc, Rdm),
        (Tipc, SeqPacket),
        (Ieee802154, Datagram),
        (Ieee802154, Raw),
    ] {
        match new_socket(domain, kind) {
            Ok(fd) => {
                let actual = rustix::net::sockopt::socket_type(&fd)?;
                assert_eq!(actual, socket_parts(domain, kind)?.1);
            }
            Err(error)
                if matches!(
                    error.os_code(),
                    libc::EAFNOSUPPORT
                        | libc::EPROTONOSUPPORT
                        | libc::ESOCKTNOSUPPORT
                        | libc::EPERM
                        | libc::EACCES
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
