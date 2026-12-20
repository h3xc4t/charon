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

#[test]
fn tipc_service_and_radio_layouts() -> Result<(), Error> {
    use crate::net::{SystemAddress, TipcScope};
    use core::num::NonZeroU32;
    use rustix::net::addr::SocketAddrArg as _;
    use rustix::net::{RecvFlags, SendFlags, recv, sendto};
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
    let socket = match new_socket(SocketDomain::Tipc, SocketType::Rdm) {
        Ok(socket) => socket,
        Err(error)
            if matches!(
                error.os_code(),
                libc::EAFNOSUPPORT
                    | libc::EPROTONOSUPPORT
                    | libc::ESOCKTNOSUPPORT
                    | libc::EPERM
                    | libc::EACCES
            ) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let service = SystemAddress::service(scope, 0x4348_4152, std::process::id())?;
    rustix::net::bind(&socket, &service)?;
    let sender = new_socket(SocketDomain::Tipc, SocketType::Rdm)?;
    for packet in [b"one".as_slice(), b"second"] {
        assert_eq!(sendto(&sender, packet, SendFlags::DONTWAIT, &service)?, packet.len());
        let mut bytes = [0; 8];
        let (len, _) = recv(&socket, &mut bytes, RecvFlags::DONTWAIT)?;
        assert_eq!(bytes.get(..len), Some(packet));
    }
    Ok(())
}

#[test]
#[ignore = "requires two mac802154_hwsim nodes on PAN 0x4321 with short addresses 0x100 and 0x101"]
fn simulated_radio_datagram() -> Result<(), Error> {
    use crate::net::SystemAddress;
    use rustix::net::{RecvFlags, SendFlags, recv, sendto};
    let a = new_socket(SocketDomain::Ieee802154, SocketType::Datagram)?;
    let b = new_socket(SocketDomain::Ieee802154, SocketType::Datagram)?;
    let source = SystemAddress::radio_short(0x4321, 0x100);
    let target = SystemAddress::radio_short(0x4321, 0x101);
    rustix::net::bind(&a, &source)?;
    rustix::net::bind(&b, &target)?;
    for (sender, receiver, peer) in [(&a, &b, target), (&b, &a, source)] {
        assert_eq!(sendto(sender, b"radio", SendFlags::DONTWAIT, &peer)?, 5);
        let mut buf = [0; 8];
        let start = std::time::Instant::now();
        loop {
            match recv(receiver, &mut buf, RecvFlags::DONTWAIT) {
                Ok((len, _)) => {
                    assert_eq!(buf.get(..len), Some(b"radio".as_slice()));
                    break;
                }
                Err(Errno::AGAIN) if start.elapsed().as_secs() < 2 => {
                    std::thread::sleep(core::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires an isolated vcan interface named test118, can-isotp and can-j1939"]
fn bound_can_transport_names() -> Result<(), Error> {
    use crate::net::{CanId, CanProtocol, InterfaceIndex, J1939Pgn};
    let index = std::fs::read_to_string("/sys/class/net/test118/ifindex")?;
    let interface =
        Some(InterfaceIndex::new(index.trim().parse().expect("index")).expect("positive"));
    let rx = CanId::standard(0x321).expect("rx");
    let tx = CanId::standard(0x123).expect("tx");
    let iso = CanAddress::iso_tp(interface, rx, tx);
    let j1939 = CanAddress::j1939(interface, 0, J1939Pgn::ANY, 0x80);
    for (protocol, address) in [(CanProtocol::IsoTp, iso), (CanProtocol::J1939, j1939)] {
        let socket = new_socket(SocketDomain::Can(protocol), SocketType::Datagram)?;
        SocketAddress::Can(address).bind(socket.as_fd())?;
        assert_eq!(
            socket_name(socket.as_fd(), super::super::NameSide::Local),
            Ok(SocketName::Can(address))
        );
    }
    Ok(())
}
