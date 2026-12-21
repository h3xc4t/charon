use super::*;
use crate::net::{BluetoothAddress, BluetoothDeviceAddress, SocketName};

#[test]
fn decodes_rfcomm_sockaddr_at_any_offset_and_rejects_truncation() {
    let mut record = [0_u8; size_of::<PeerBth>()];
    record[..2].copy_from_slice(&windows_sys::Win32::Devices::Bluetooth::AF_BTH.to_ne_bytes());
    record[2..10].copy_from_slice(&0x0102_0304_0506_u64.to_ne_bytes());
    record[26..].copy_from_slice(&7_u32.to_ne_bytes());
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    let expected = SocketName::Bluetooth(BluetoothAddress::rfcomm(device, 7).expect("channel"));
    let mut storage = [0_u64; 6];
    let bytes = bytemuck::cast_slice_mut::<_, u8>(&mut storage);
    for start in [0, 1] {
        let room = &mut bytes[start..];
        room[..record.len()].copy_from_slice(&record);
        room[record.len()..][..3].fill(0xa5);
        assert_eq!(decode_bth(&room[..record.len()]), Ok(expected));
        assert_eq!(decode_bth(&room[..record.len() + 3]), Ok(expected));
        for short in 0..record.len() {
            let error = decode_bth(&room[..short]).expect_err("short SOCKADDR_BTH");
            assert_eq!(error.kind(), ErrorKind::Unsupported);
        }
    }
    record[26..].copy_from_slice(&31_u32.to_ne_bytes());
    assert_eq!(decode_bth(&record).map_err(|e| e.kind()), Err(ErrorKind::Unsupported));
}
