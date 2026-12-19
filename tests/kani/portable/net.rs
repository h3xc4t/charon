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
