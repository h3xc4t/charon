use super::*;

/// A device with two configurations. The second has interface 0 with one interrupt and two
/// bulk endpoints, an alternate setting of it, and interface 1 without endpoints.
fn device() -> Vec<u8> {
    let mut bytes = vec![0; 18];
    bytes.extend([9, 2, 9, 0, 0, 1, 0, 0x80, 50]);
    let mut body = vec![9, 4, 0, 0, 3, 8, 6, 0x50, 0];
    body.extend([7, 5, 0x83, 3, 8, 0, 10]);
    body.extend([7, 5, 0x81, 2, 0, 2, 0]);
    body.extend([7, 5, 0x02, 2, 64, 0, 0]);
    body.extend([9, 4, 0, 1, 1, 8, 6, 0x50, 0, 7, 5, 0x84, 2, 0, 2, 0]);
    body.extend([9, 4, 1, 0, 0, 8, 6, 0x50, 0]);
    let total = u8::try_from(body.len()).expect("short").strict_add(9);
    bytes.extend([9, 2, total, 0, 2, 5, 0, 0x80, 50]);
    bytes.extend(body);
    bytes
}

#[test]
fn endpoints_come_from_the_active_configuration_and_first_setting() {
    let endpoints = bulk_endpoints(&device(), 5, 0).expect("interface 0");
    let [input, output] = endpoints[..] else { panic!("{endpoints:?}") };
    assert_eq!((input.address(), input.packet_size()), (0x81, 512));
    assert_eq!(input.direction(), UsbDirection::In);
    assert_eq!((output.address(), output.packet_size()), (0x02, 64));
    assert_eq!(output.direction(), UsbDirection::Out);
    // Trailing zeros, as the reader leaves them, change nothing.
    let mut padded = device();
    padded.resize(500, 0);
    assert_eq!(bulk_endpoints(&padded, 5, 0).expect("padded"), endpoints);
}

#[test]
fn a_missing_interface_or_configuration_is_refused() {
    for (configuration, interface) in [(5, 1), (5, 2), (1, 0), (7, 0)] {
        let error = bulk_endpoints(&device(), configuration, interface).expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{configuration} {interface}");
    }
}

#[test]
fn cut_or_damaged_descriptors_never_panic() {
    let whole = device();
    for len in 0..whole.len() {
        assert!(bulk_endpoints(&whole[..len], 5, 0).is_err(), "{len}");
    }
    for index in 18..whole.len() {
        for value in [0, 1, 2, 0x7f, 0xff] {
            let mut damaged = whole.clone();
            damaged[index] = value;
            bulk_endpoints(&damaged, 5, 0).ok();
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "allocates 65535 slots")]
fn the_largest_number_of_transfers_is_busy_when_all_are_in_flight() {
    let endpoint = UsbEndpoint { address: 0x81, packet: 64 };
    let mut slots: Vec<_> = (0..u16::MAX)
        .map(|_| {
            let mut slot = Slot::new(1).expect("slot");
            slot.busy = Some(endpoint);
            slot
        })
        .collect();
    let error = free_slot(&mut slots, &[endpoint], endpoint, UsbDirection::In).expect_err("full");
    assert_eq!(error.kind(), ErrorKind::Busy);
    slots.last_mut().expect("last").busy = None;
    let (index, _) = free_slot(&mut slots, &[endpoint], endpoint, UsbDirection::In).expect("free");
    assert_eq!(index, u16::MAX - 1);
}
