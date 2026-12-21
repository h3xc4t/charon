use super::*;
use crate::net::BluetoothDeviceAddress;
use alloc::borrow::Cow;
use rustix::net::addr::SocketAddrArg as _;

fn round_trip(address: &BluetoothAddress) -> BluetoothAddress {
    let callback = |raw: *const rustix::net::addr::SocketAddrOpaque,
                    len: rustix::net::addr::SocketAddrLen| {
        let len = usize::try_from(len).expect("sockaddr length fits usize");
        // SAFETY: the callback pointer remains valid for `len` bytes
        // until this callback returns.
        let bytes = unsafe { core::slice::from_raw_parts(raw.cast::<u8>(), len) };
        check_prefixes(bytes, address)
    };
    // SAFETY: this implementation invokes the callback synchronously with a
    // pointer to its initialized sockaddr, valid for the reported length.
    unsafe { address.with_sockaddr(callback) }
}

fn check_prefixes(bytes: &[u8], address: &BluetoothAddress) -> BluetoothAddress {
    let len = bytes.len();
    let mut storage = [0u16; 9];
    let offset = &mut bytemuck::cast_slice_mut::<_, u8>(&mut storage)[1..];
    offset[..len].copy_from_slice(bytes);
    for short in 0..len {
        assert_eq!(
            decode(&offset[..short], address.protocol()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(decode(offset, address.protocol()).unwrap(), *address);
    decode(&offset[..len], address.protocol()).expect("unaligned Bluetooth sockaddr decodes")
}

#[test]
fn bluetooth_sockaddr_round_trips_rfccomm_and_l2cap() {
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    let rfcomm = BluetoothAddress::rfcomm(device, 30).expect("valid RFCOMM channel");
    let l2cap = BluetoothAddress::l2cap(device, 0x1001).expect("valid L2CAP PSM");

    assert_eq!(round_trip(&rfcomm), rfcomm);
    assert_eq!(round_trip(&l2cap), l2cap);
}

#[test]
fn bluetooth_borrows_aligned_and_copies_only_unaligned_prefixes() {
    let storage = [0u16; 9];
    let bytes = bytemuck::cast_slice::<_, u8>(&storage);
    assert!(matches!(prefix::<SockAddrL2cap>(bytes), Some(Cow::Borrowed(_))));
    assert!(matches!(prefix::<SockAddrL2cap>(&bytes[1..]), Some(Cow::Owned(_))));
    assert!(prefix::<SockAddrL2cap>(&bytes[..size_of::<SockAddrL2cap>() - 1]).is_none());
}
