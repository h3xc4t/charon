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

#[test]
fn hyperv_sockaddr_round_trips_at_any_offset_and_rejects_truncation() {
    use crate::net::{HyperVAddress, HyperVId};
    use windows_sys::Win32::System::Hypervisor as hv;
    for (id, guid) in [
        (HyperVId::ANY, hv::HV_GUID_ZERO),
        (HyperVId::CHILDREN, hv::HV_GUID_CHILDREN),
        (HyperVId::LOOPBACK, hv::HV_GUID_LOOPBACK),
        (HyperVId::PARENT, hv::HV_GUID_PARENT),
        (HyperVId::from_port(0), hv::HV_GUID_VSOCK_TEMPLATE),
    ] {
        let address = HyperVAddress::new(id, HyperVId::from_port(0x0102_0304));
        let raw = hyperv_sockaddr(address);
        let fields = (raw.VmId.data1, raw.VmId.data2, raw.VmId.data3, raw.VmId.data4);
        assert_eq!(fields, (guid.data1, guid.data2, guid.data3, guid.data4));
        assert_eq!(raw.ServiceId.data1, 0x0102_0304);

        let mut room = [0xa5_u8; 40];
        for start in [0, 1] {
            let record = &mut room[start..][..36];
            record[..2].copy_from_slice(&raw.Family.to_ne_bytes());
            record[2..4].fill(0);
            for (at, part) in [(4, raw.VmId), (20, raw.ServiceId)] {
                record[at..][..4].copy_from_slice(&part.data1.to_ne_bytes());
                record[at + 4..][..2].copy_from_slice(&part.data2.to_ne_bytes());
                record[at + 6..][..2].copy_from_slice(&part.data3.to_ne_bytes());
                record[at + 8..][..8].copy_from_slice(&part.data4);
            }
            assert_eq!(decode_hyperv(record), Some(address));
            for short in 0..record.len() {
                assert_eq!(decode_hyperv(&record[..short]), None);
            }
        }
    }
}
