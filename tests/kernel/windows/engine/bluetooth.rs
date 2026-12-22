//! Bluetooth sockets (`AF_BTH`): creation or refusal without a radio, and
//! refusal without a peer.

use super::*;
use crate::net::BluetoothProtocol;
use crate::op::{SocketDomain, SocketType};

/// Winsock creates an RFCOMM socket only where it has a Bluetooth provider.
/// Without a peer it names none and binds no carrier. L2CAP is refused.
#[test]
fn a_bluetooth_socket_without_a_peer_is_refused() {
    each(&IOCP_INLINE, |engine| {
        let l2cap = SyscallOp::Socket {
            domain: SocketDomain::Bluetooth(BluetoothProtocol::L2cap),
            kind: SocketType::SeqPacket,
            setup: None,
        };
        let rejected = engine.submit(l2cap).expect_err("no L2CAP");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);

        let rfcomm = socket_op(SocketDomain::Bluetooth(BluetoothProtocol::Rfcomm), None);
        let _ticket = engine.submit(rfcomm).expect("submit");
        let done = only(engine);
        if let TerminalOutcome::Failed { effect, .. } = done.outcome {
            assert_eq!(effect, FailureEffect::NoEffect);
            return;
        }
        let socket = created(done);
        assert!(engine.peer_address(socket.as_handle()).is_err(), "no peer");
        #[cfg(feature = "quic")]
        refuses(&socket);
    });
}

#[cfg(feature = "quic")]
fn refuses(socket: &OwnedDescriptor) {
    use crate::net::{BluetoothAddress, BluetoothDeviceAddress};
    use crate::quic::{AddressValidation, Carrier, Local};

    let device = BluetoothDeviceAddress::new([2, 0, 0, 0, 0, 1]);
    let peer = BluetoothAddress::rfcomm(device, 3).expect("channel");
    let carrier =
        Carrier::new(peer, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("carrier");
    let back = Local::rfcomm(carrier, socket.as_handle(), device).expect_err("no peer");
    assert_eq!(*back.peer(), peer);
}
