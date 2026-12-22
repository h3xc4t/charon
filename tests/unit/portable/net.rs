use core::num::{NonZeroU8, NonZeroU16};

use super::*;

fn message(segments: ReceivedSegments) -> ReceivedMessage {
    ReceivedMessage {
        source: None,
        payload_truncated: false,
        control: ReceivedControl::NotRequested,
        segments,
        timestamp: None,
        hop_limit: None,
        traffic_class: None,
        transmit: None,
    }
}

fn ranges(segments: ReceivedSegments, bytes: u32) -> Option<Vec<(u32, u32)>> {
    Some(message(segments).datagrams(bytes)?.map(|range| (range.start, range.end)).collect())
}

#[test]
fn datagrams_split_coalesced_payloads_and_keep_empty_single_datagrams() {
    let three = ReceivedSegments::Coalesced(NonZeroU16::new(3).expect("nonzero"));
    assert_eq!(ranges(ReceivedSegments::Single, 0), Some(vec![(0, 0)]));
    assert_eq!(ranges(ReceivedSegments::Single, 5), Some(vec![(0, 5)]));
    assert_eq!(ranges(three, 0), Some(vec![]));
    assert_eq!(ranges(three, 6), Some(vec![(0, 3), (3, 6)]));
    assert_eq!(ranges(three, 7), Some(vec![(0, 3), (3, 6), (6, 7)]));
    assert_eq!(ranges(three, 2), Some(vec![(0, 2)]));
    assert_eq!(ranges(ReceivedSegments::Unknown, 7), None);
    let max = ReceivedSegments::Coalesced(NonZeroU16::MAX);
    assert_eq!(
        ranges(max, u32::MAX).map(|r| r.last().copied()),
        Some(Some((u32::MAX - 65_535, u32::MAX)))
    );
}

/// A reported `sun_path` ends at its first NUL, as OpenBSD reports the
/// whole field; nothing, or only NULs off Linux, is unnamed; a name too
/// long for this system is the caller's input.
#[test]
fn a_reported_sun_path_ends_at_its_nul() {
    assert_eq!(SocketName::from_sun_path(&[]), Ok(SocketName::Unnamed));
    let path = UnixAddress::from_path_bytes(b"/tmp/x").expect("path");
    assert_eq!(SocketName::from_sun_path(b"/tmp/x\0\0\0"), Ok(SocketName::Unix(path)));
    assert_eq!(SocketName::from_sun_path(b"/tmp/x"), Ok(SocketName::Unix(path)));
    assert_eq!(path.name(), b"/tmp/x");
    assert!(!path.is_abstract());
    let long = [b'a'; UnixAddress::CAPACITY];
    let error = SocketName::from_sun_path(&long).expect_err("too long");
    assert_eq!(error.kind(), crate::error::ErrorKind::InvalidInput);
}

/// On Linux a leading NUL marks an abstract name whose every byte counts;
/// elsewhere it is an empty path.
#[test]
fn a_leading_nul_is_abstract_only_on_linux() {
    let reported = SocketName::from_sun_path(b"\0name\0").expect("decoded");
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let SocketName::Unix(name) = reported else { panic!("{reported:?}") };
        assert!(name.is_abstract());
        assert_eq!(name.name(), b"name\0");
    } else {
        assert_eq!(reported, SocketName::Unnamed);
    }
}

#[test]
fn bluetooth_addresses_validate_channels_and_psms() {
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    assert_eq!(BluetoothDeviceAddress::ANY.octets(), [0; 6]);
    assert_eq!(BluetoothAddress::rfcomm(device, 0).expect("automatic channel").channel(), None);
    assert!(BluetoothAddress::rfcomm(device, 30).is_some());
    assert!(BluetoothAddress::rfcomm(device, 31).is_none());
    for psm in [1, 3, 0x1001, 0x1003] {
        assert!(BluetoothAddress::l2cap(device, psm).is_some(), "PSM {psm:#06x}");
    }
    for psm in [2, 4, 0x0101] {
        assert!(BluetoothAddress::l2cap(device, psm).is_none(), "PSM {psm:#06x}");
    }
    assert_eq!(BluetoothAddress::l2cap(device, 0).expect("automatic PSM").psm(), None);
}

#[test]
fn bluetooth_native_addresses_round_trip_octet_order_and_l2cap_values() {
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    assert_eq!(device.to_native(), [6, 5, 4, 3, 2, 1]);
    let rfcomm =
        BluetoothAddress::from_rfcomm_raw([6, 5, 4, 3, 2, 1], 30).expect("valid RFCOMM address");
    assert_eq!(rfcomm.device().octets(), [1, 2, 3, 4, 5, 6]);
    assert_eq!(rfcomm.channel().map(NonZeroU8::get), Some(30));

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    let (psm, cid) = (0x1001_u16.to_le(), 0x0040_u16.to_le());
    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    let (psm, cid) = (0x1001_u16, 0x0040_u16);
    #[cfg(all(
        test,
        not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))
    ))]
    let (psm, cid) = (0x1001_u16.to_le(), 0x0040_u16.to_le());
    let l2cap = BluetoothAddress::from_l2cap_raw([6, 5, 4, 3, 2, 1], psm, cid)
        .expect("valid L2CAP address");
    assert_eq!(l2cap.device().octets(), [1, 2, 3, 4, 5, 6]);
    assert_eq!(l2cap.psm().map(NonZeroU16::get), Some(0x1001));
    assert_eq!(l2cap.cid().map(NonZeroU16::get), Some(0x0040));
    assert!(
        BluetoothAddress::from_l2cap_raw([0; 6], 0x0101_u16.to_le(), 0).is_err(),
        "invalid PSM from the OS is rejected"
    );
}

#[test]
fn a_bluetooth_address_is_named_only_by_its_own_endpoint() {
    let device = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 6]);
    let other = BluetoothDeviceAddress::new([1, 2, 3, 4, 5, 7]);
    let rfcomm = |device, channel| BluetoothAddress::rfcomm(device, channel).expect("RFCOMM");
    let l2cap = |device: BluetoothDeviceAddress, psm: u16, cid: u16| {
        BluetoothAddress::from_l2cap_raw(device.to_native(), native(psm), native(cid)).expect("PSM")
    };

    assert!(rfcomm(device, 3).is_named_by(rfcomm(device, 3)));
    for name in [rfcomm(device, 4), rfcomm(other, 3), rfcomm(device, 0), l2cap(device, 3, 0)] {
        assert!(!rfcomm(device, 3).is_named_by(name), "{name:?}");
    }
    assert!(!rfcomm(device, 0).is_named_by(rfcomm(device, 0)), "an automatic channel names none");

    assert!(l2cap(device, 0x1001, 0).is_named_by(l2cap(device, 0x1001, 0x40)));
    assert!(l2cap(device, 0x1001, 0x40).is_named_by(l2cap(device, 0x1001, 0x40)));
    for name in [l2cap(device, 0x1001, 0x41), l2cap(device, 0x1001, 0), l2cap(other, 0x1001, 0x40)]
    {
        assert!(!l2cap(device, 0x1001, 0x40).is_named_by(name), "{name:?}");
    }
    assert!(!l2cap(device, 0x1001, 0).is_named_by(l2cap(device, 0x1003, 0)));
    assert!(!l2cap(device, 0, 0).is_named_by(l2cap(device, 0, 0)), "an automatic PSM names none");
}

/// An L2CAP field in the byte order of its `sockaddr`.
const fn native(value: u16) -> u16 {
    if cfg!(any(target_os = "netbsd", target_os = "dragonfly")) { value } else { value.to_le() }
}

#[test]
fn hyperv_services_map_to_ports_only_through_the_template() {
    let service = HyperVId::from_port(0x0000_1389);
    assert_eq!(service, HyperVId::new(0x0000_1389_facb_11e6_bd58_6400_6a79_86d3));
    assert_eq!(service.port(), Some(5001));
    assert_eq!(HyperVId::PARENT.port(), None);
    assert_eq!(format!("{service:?}"), "HyperVId(0x00001389facb11e6bd5864006a7986d3)");
}
