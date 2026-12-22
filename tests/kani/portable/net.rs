use core::num::{NonZeroU8, NonZeroU16};

use super::*;

/// For every received length and segment layout, the datagram ranges are
/// contiguous from zero, cover exactly the received bytes, have the segment
/// size except a shorter nonempty last one, and a single datagram is
/// exactly one range, empty included.
#[kani::proof]
#[kani::unwind(10)]
fn datagrams_partition_the_received_bytes() {
    let bytes: u32 = kani::any();
    kani::assume(bytes <= 8);
    let segments = match kani::any::<u8>() {
        0 => ReceivedSegments::Single,
        1 => ReceivedSegments::Unknown,
        _ => ReceivedSegments::Coalesced(kani::any::<NonZeroU16>()),
    };
    let message = ReceivedMessage {
        source: None,
        payload_truncated: kani::any(),
        control: ReceivedControl::NotRequested,
        segments,
        timestamp: None,
        hop_limit: None,
        traffic_class: None,
        transmit: None,
    };
    let Some(mut datagrams) = message.datagrams(bytes) else {
        assert_eq!(segments, ReceivedSegments::Unknown);
        return;
    };
    let mut cursor = 0;
    let mut count = 0_u32;
    let mut shorter = false;
    while let Some(range) = datagrams.next() {
        assert_eq!(range.start, cursor);
        assert!(range.start <= range.end && range.end <= bytes);
        assert!(!shorter, "only the last datagram is shorter");
        if let ReceivedSegments::Coalesced(size) = segments {
            let len = range.end - range.start;
            assert!(len > 0 && len <= u32::from(size.get()));
            shorter = len < u32::from(size.get());
        }

        cursor = range.end;
        count += 1;
    }
    assert_eq!(cursor, bytes);
    assert!(datagrams.next().is_none());
    if segments == ReceivedSegments::Single {
        assert_eq!(count, 1);
    }
}

#[kani::proof]
fn bluetooth_rfcomm_constructor_enforces_channel_range() {
    let channel: u8 = kani::any();
    match BluetoothAddress::rfcomm(BluetoothDeviceAddress::ANY, channel) {
        Some(address) => {
            assert!(channel <= 30);
            assert_eq!(address.channel(), NonZeroU8::new(channel));
        }
        None => assert!(channel > 30),
    }
}

#[kani::proof]
fn bluetooth_l2cap_constructor_enforces_psm_bits() {
    let psm: u16 = kani::any();
    match BluetoothAddress::l2cap(BluetoothDeviceAddress::ANY, psm) {
        Some(address) => {
            assert_eq!(address.psm(), NonZeroU16::new(psm));
            assert!(psm == 0 || psm & 0x0101 == 1);
        }
        None => {
            assert_ne!(psm, 0);
            assert_ne!(psm & 0x0101, 1);
        }
    }
}

fn any_bluetooth_address() -> BluetoothAddress {
    let device = BluetoothDeviceAddress::new(kani::any());
    if kani::any() {
        BluetoothAddress::Rfcomm { device, channel: kani::any() }
    } else {
        BluetoothAddress::L2cap { device, psm: kani::any(), cid: kani::any() }
    }
}

/// A key matches exactly the names with its device and its channel or PSM,
/// and its CID if it has one.
#[kani::proof]
fn bluetooth_keys_match_only_their_own_endpoint() {
    let (key, name) = (any_bluetooth_address(), any_bluetooth_address());
    let specific = key.channel().is_some() || key.psm().is_some();
    let same = key.protocol() == name.protocol()
        && key.device() == name.device()
        && key.channel() == name.channel()
        && key.psm() == name.psm();
    let cid = key.cid().is_none() || key.cid() == name.cid();
    assert_eq!(key.is_named_by(name), specific && same && cid);
}

/// Negative control: a match does not make the two addresses equal.
#[kani::proof]
#[kani::should_panic]
fn bluetooth_keys_do_not_match_only_equal_addresses() {
    let (key, name) = (any_bluetooth_address(), any_bluetooth_address());
    assert!(!key.is_named_by(name) || key == name);
}

/// Ports and template services correspond one to one, and no other GUID has
/// a port.
#[kani::proof]
fn hyperv_ports_are_exactly_the_template_services() {
    let port: u32 = kani::any();
    let service = HyperVId::from_port(port);
    assert_eq!(service.port(), Some(port));
    assert_eq!(service.digits() >> 96, u128::from(port));
    let id = HyperVId::new(kani::any());
    match id.port() {
        Some(port) => assert_eq!(HyperVId::from_port(port), id),
        None => assert_ne!(id.digits() << 32, HyperVId::from_port(0).digits() << 32),
    }
}

/// Negative control: some GUIDs have no port.
#[kani::proof]
#[kani::should_panic]
fn hyperv_ids_do_not_all_have_ports() {
    assert!(HyperVId::new(kani::any()).port().is_some());
}
