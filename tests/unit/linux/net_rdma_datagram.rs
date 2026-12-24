//! The sender in the network header before a datagram.

use super::*;

/// An IPv4 header from 10.0.0.1 to 10.0.0.2 with a valid checksum, after `junk`.
fn v4(junk: u8) -> [u8; HEADER] {
    let mut header = [junk; HEADER];
    let ip = [0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 17, 0x26, 0xaf, 10, 0, 0, 1, 10, 0, 0, 2];
    header[20..].copy_from_slice(&ip);
    header
}

/// An InfiniBand or IPv6 header whose sender is 1, 2, 3 to 16.
fn v6() -> [u8; HEADER] {
    let mut header = [0xfe; HEADER];
    header[0] = 0x60;
    for (byte, value) in header[8..24].iter_mut().zip(1..) {
        *byte = value;
    }
    header
}

const MAPPED: Gid = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1];

#[test]
fn an_ipv4_sender_is_found_whatever_comes_before() {
    for junk in 0..=u8::MAX {
        assert_eq!(sender_gid(&v4(junk)), Some(MAPPED), "{junk:#x}");
    }
}

#[test]
fn an_ipv6_sender_is_found() {
    let expected = Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(sender_gid(&v6()), expected);
    // Bytes that look like an IPv4 header, but for its checksum.
    let mut header = v6();
    header[20] = 0x45;
    let found = sender_gid(&header).expect("version 6");
    assert_eq!((found[11], found[12], found[13]), (12, 0x45, 14));
}

#[test]
fn an_unknown_header_has_no_sender() {
    assert_eq!(sender_gid(&[0; HEADER]), None);
    // A loopback packet can lack the checksum. The first byte decides then.
    let mut header = v4(0);
    header[30] = 0;
    assert_eq!(sender_gid(&header), Some(MAPPED));
}
