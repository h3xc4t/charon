use super::*;
use crate::quic::{AddressValidation, Segment};
use std::time::Instant;

const EXT: [u8; 8] = [0x02, 1, 2, 3, 4, 5, 6, 7];

fn short(pan: u16, address: u16) -> SystemAddress {
    SystemAddress::radio_short(pan, address)
}

fn carrier(link: RadioLink) -> Carrier<RadioLink> {
    Carrier::new(link, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
        .expect("carrier")
}

#[test]
fn links_need_two_distinct_unicast_radio_addresses() {
    let good = short(0x4321, 1);
    let long = SystemAddress::radio_extended;
    let mut group = EXT;
    group[0] |= 1;
    for bad in [
        good,
        short(0xffff, 2),
        short(0x4321, 0xffff),
        short(0x4321, 0xfffe),
        long(0xffff, EXT),
        long(0x4321, [0; 8]),
        long(0x4321, [0xff; 8]),
        long(0x4321, group),
        SystemAddress::tipc_socket(core::num::NonZeroU32::MIN, 1),
    ] {
        assert!(RadioLink::new(good, bad).is_err(), "{bad:?}");
        assert!(RadioLink::new(bad, good).is_err(), "{bad:?}");
    }
    assert!(RadioLink::new(good, short(0x4322, 1)).is_ok(), "one address in two PANs");
}

/// The kernel test pins these against what the kernel accepts.
#[test]
fn payload_follows_the_address_forms() {
    let long = |last| SystemAddress::radio_extended(0x4321, [2, 0, 0, 0, 0, 0, 0, last]);
    for (local, peer, payload) in [
        (short(0x4321, 1), short(0x4321, 2), 116),
        (short(0x4321, 1), long(2), 110),
        (long(1), short(0x4321, 2), 110),
        (long(1), long(2), 104),
        (short(0x4321, 1), short(0x4322, 2), 114),
    ] {
        assert_eq!(RadioLink::new(local, peer).expect("link").payload, payload);
    }
}

#[test]
fn a_zero_lifetime_returns_the_carrier() {
    let link = RadioLink::new(short(1, 1), short(1, 2)).expect("link");
    let carrier = Records::radio(carrier(link), Duration::ZERO).expect_err("zero lifetime");
    assert_eq!(carrier.peer(), &link);
}

/// One forged record with the highest ID must not end the path: the peer's
/// own records, which start at zero, still count as new.
#[test]
fn a_forged_record_far_ahead_leaves_the_path_open() {
    let link = RadioLink::new(short(1, 1), short(1, 2)).expect("link");
    let mut records = Records::radio(carrier(link), Duration::from_secs(1)).expect("records");
    let now = Instant::now();
    for id in [u32::MAX, 0, 1] {
        let whole = Segment::new(id, 0, 3, &[1, 2, 3]).expect("segment");
        assert_eq!(records.receive(now, whole.as_bytes()), Ok(()), "{id:#x}");
    }
    let again = Segment::new(1, 0, 3, &[1, 2, 3]).expect("segment");
    let error = records.receive(now, again.as_bytes()).expect_err("duplicate");
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
}
