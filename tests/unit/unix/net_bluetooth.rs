use super::*;
use crate::net::BluetoothDeviceAddress;
use rustix::net::addr::SocketAddrArg as _;

fn round_trip(address: &BluetoothAddress) -> BluetoothAddress {
    let callback = |raw: *const rustix::net::addr::SocketAddrOpaque,
                    len: rustix::net::addr::SocketAddrLen| {
        let len = usize::try_from(len).expect("sockaddr length fits usize");
        // SAFETY: the callback pointer remains valid for `len` bytes
        // until this callback returns.
        let bytes = unsafe { core::slice::from_raw_parts(raw.cast::<u8>(), len) };
        decode(bytes, address.protocol()).expect("encoded Bluetooth sockaddr decodes")
    };
    // SAFETY: this implementation invokes the callback synchronously with a
    // pointer to its initialized sockaddr, valid for the reported length.
    unsafe { address.with_sockaddr(callback) }
}

#[test]
fn bluetooth_sockaddr_round_trips_rfccomm_and_l2cap() {
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    let rfcomm = BluetoothAddress::rfcomm(device, 30).expect("valid RFCOMM channel");
    let l2cap = BluetoothAddress::l2cap(device, 0x1001).expect("valid L2CAP PSM");

    assert_eq!(round_trip(&rfcomm), rfcomm);
    assert_eq!(round_trip(&l2cap), l2cap);
}
