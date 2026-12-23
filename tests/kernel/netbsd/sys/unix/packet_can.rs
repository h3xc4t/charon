use super::*;

use std::os::fd::AsFd as _;

use crate::error::ErrorKind;
use crate::net::{CanAddress, SocketName};
use crate::op::{SocketDomain, SocketType};

fn can_socket() -> Result<Option<std::os::fd::OwnedFd>, Error> {
    match new_socket(SocketDomain::Can(crate::net::CanProtocol::Raw), SocketType::Raw) {
        Ok(socket) => Ok(Some(socket)),
        Err(error)
            if matches!(error.kind(), ErrorKind::Unsupported | ErrorKind::PermissionDenied) =>
        {
            Ok(None)
        }
        // The kernel was built without CAN.
        Err(error) if error.os_code() == libc::EAFNOSUPPORT => Ok(None),
        Err(error) => Err(error),
    }
}

#[test]
fn raw_can_socket_creation_probes_netbsd_kernel_support() {
    let Some(socket) = can_socket().expect("NetBSD CAN probe") else { return };
    assert_eq!(
        socket_name(socket.as_fd(), super::super::NameSide::Local),
        Ok(SocketName::Can(CanAddress::raw(None)))
    );
}
