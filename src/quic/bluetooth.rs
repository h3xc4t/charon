//! Bluetooth carriers pinned to one adapter and one remote channel or PSM.

use super::{Carrier, Local, LocalMode};
use crate::net::{BluetoothAddress, BluetoothDeviceAddress, SocketName};
use crate::op::BorrowedDescriptor;
use crate::sys::{NameSide, os::socket_name};

/// Whether `socket` is connected from `adapter` to `peer`.
fn pinned(
    socket: BorrowedDescriptor<'_>,
    adapter: BluetoothDeviceAddress,
    peer: BluetoothAddress,
) -> bool {
    let name = |side| match socket_name(socket, side) {
        Ok(SocketName::Bluetooth(name)) => Some(name),
        _ => None,
    };
    // Linux names the peer of a socket that is still connecting.
    #[cfg(target_os = "linux")]
    if crate::sys::unix::bluetooth_connected(socket, peer.protocol()).is_err() {
        return false;
    }
    adapter != BluetoothDeviceAddress::ANY
        && name(NameSide::Local).is_some_and(|local| local.device() == adapter)
        && name(NameSide::Peer).is_some_and(|name| peer.is_named_by(name))
}

impl Local<BluetoothAddress> {
    /// Pin a connected RFCOMM stream to its adapter and its peer's device
    /// and channel. Keep the same socket throughout. Drop this path when the
    /// link is lost: a new link to the same device needs a new carrier.
    ///
    /// On Windows bind the socket to `adapter` before connecting it. Winsock
    /// documents the local name only for a bound socket.
    ///
    /// # Errors
    /// Returns the intact carrier for another protocol, adapter or peer, the
    /// wildcard adapter and an unconnected socket. Leaves the socket and its
    /// blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn rfcomm(
        carrier: Carrier<BluetoothAddress>,
        socket: BorrowedDescriptor<'_>,
        adapter: BluetoothDeviceAddress,
    ) -> Result<Self, Carrier<BluetoothAddress>> {
        let peer = *carrier.peer();
        if !matches!(peer, BluetoothAddress::Rfcomm { .. }) || !pinned(socket, adapter, peer) {
            return Err(carrier);
        }
        Self::new(carrier, LocalMode::Exclusive)
    }
}

#[cfg(not(windows))]
impl super::Records<BluetoothAddress> {
    /// Pin a connected L2CAP socket to its adapter and its peer's device and
    /// PSM, and segment packets to the outgoing MTU the peer negotiated.
    /// Keep the same socket throughout and send each segment as one record.
    /// Drop this path when the link is lost.
    ///
    /// The two directions may have different MTUs. Both ends always segment,
    /// so neither has to know the other's. No segment exceeds 1200 bytes:
    /// read into at least 1201 or check for truncation.
    ///
    /// A carrier keyed by [`BluetoothAddress::l2cap`] accepts any channel
    /// identifier. One keyed by a reported address that has a
    /// [`cid`](BluetoothAddress::cid) accepts only that one. `ttl` bounds an
    /// incomplete record as in [`Records::new`](super::Records::new).
    ///
    /// # Errors
    /// Returns the intact carrier for another protocol, adapter or peer, the
    /// wildcard adapter, an unconnected or Low Energy socket, an MTU without
    /// room for a segment and a zero `ttl`. Leaves the socket and its
    /// blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn l2cap(
        carrier: Carrier<BluetoothAddress>,
        socket: BorrowedDescriptor<'_>,
        adapter: BluetoothDeviceAddress,
        ttl: core::time::Duration,
    ) -> Result<Self, Carrier<BluetoothAddress>> {
        let peer = *carrier.peer();
        if !matches!(peer, BluetoothAddress::L2cap { .. }) || !pinned(socket, adapter, peer) {
            return Err(carrier);
        }
        match crate::sys::unix::l2cap_outgoing_mtu(socket) {
            Ok(mtu) => Self::segmented(carrier, mtu, ttl),
            Err(_) => Err(carrier),
        }
    }
}
