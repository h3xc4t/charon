use super::*;

fn checksum(header: &mut [u8]) {
    header[10..12].fill(0);
    let sum = header[..20].as_chunks::<2>().0.iter().fold(0_u16, |sum, &word| {
        let (low, carry) = sum.overflowing_add(u16::from_be_bytes(word));
        low.wrapping_add(u16::from(carry))
    });
    header[10..12].copy_from_slice(&(!sum).to_be_bytes());
}

#[test]
fn raw_v4_validates_header_before_delivery() {
    let a = [192, 0, 2, 1].into();
    let b = [192, 0, 2, 2].into();
    let route = RawIp::new(b, a).expect("route");
    let mut packet = [0x45, 0, 0, 21, 0, 0, 0x40, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 1];
    checksum(&mut packet);
    assert_eq!(route.decode(&packet), Ok(&[1][..]));
    assert!(RawIp::new(a, b).expect("reverse").decode(&packet).is_err());
    for end in 0..packet.len() {
        assert!(route.decode(&packet[..end]).is_err());
    }
    for (offset, value) in
        [(0, 0x46), (3, 20), (6, 0x20), (6, 0x80), (7, 1), (9, 17), (15, 3), (19, 3)]
    {
        let mut bad = packet;
        bad[offset] = value;
        checksum(&mut bad);
        assert!(route.decode(&bad).is_err());
    }
    packet[10] ^= 1;
    assert!(route.decode(&packet).is_err());
}

#[test]
fn raw_v6_requires_exact_unfragmented_payload() {
    let a = "2001:db8::1".parse::<core::net::Ipv6Addr>().expect("source");
    let b = "2001:db8::2".parse::<core::net::Ipv6Addr>().expect("destination");
    let route = RawIp::new(b.into(), a.into()).expect("route");
    let mut packet = [0; 40 + PACKET_LIMIT + 1];
    packet[0] = 0x60;
    packet[6] = 253;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&a.octets());
    packet[24..40].copy_from_slice(&b.octets());
    for len in [0_u16, 1, 1200, 1201] {
        packet[4..6].copy_from_slice(&len.to_be_bytes());
        let end = 40_usize.strict_add(usize::from(len));
        assert_eq!(route.decode(&packet[..end]).is_ok(), matches!(len, 1 | 1200));
    }
    packet[4..6].copy_from_slice(&1_u16.to_be_bytes());
    assert!(route.decode(&packet[..42]).is_err());
    for (offset, value) in [(0, 0x40), (6, 44), (6, 17), (6, 0), (23, 3), (39, 3)] {
        let mut bad = packet;
        bad[offset] = value;
        assert!(route.decode(&bad[..41]).is_err());
    }
    assert!(RawIp::new(a.into(), a.into()).is_err());
    for ip in ["::", "ff02::1", "fe80::1", "::ffff:192.0.2.1", "127.0.0.1"] {
        assert!(RawIp::new(a.into(), ip.parse().expect("address")).is_err());
    }
}

#[test]
fn encoded_packets_cross_and_survive_a_router() {
    let pairs: [(IpAddr, IpAddr); 2] = [
        ([192, 0, 2, 1].into(), [198, 51, 100, 2].into()),
        ("2001:db8::1".parse().expect("a"), "2001:db8:1::2".parse().expect("b")),
    ];
    for (local, peer) in pairs {
        let (near, far) =
            (RawIp::new(local, peer).expect("near"), RawIp::new(peer, local).expect("far"));
        assert!(near.encode(&[]).is_err() && near.encode(&[0; PACKET_LIMIT + 1]).is_err());
        for len in 1..=PACKET_LIMIT {
            let payload = vec![0x5a; len];
            let packet = near.encode(&payload).expect("packet");
            assert_eq!(packet.is_ipv4(), local.is_ipv4());
            assert_eq!(far.decode(packet.as_bytes()), Ok(&payload[..]));
            assert!(near.decode(packet.as_bytes()).is_err());
        }
        let mut routed = near.encode(b"x").expect("packet").as_bytes().to_vec();
        if local.is_ipv4() {
            routed[8] -= 1;
            assert!(far.decode(&routed).is_err(), "a stale checksum");
            checksum(&mut routed);
        } else {
            routed[7] -= 1;
        }
        assert_eq!(far.decode(&routed), Ok(&b"x"[..]));
    }
}

#[test]
fn an_encoded_header_is_what_the_kernel_would_write() {
    let route = RawIp::new([192, 0, 2, 1].into(), [192, 0, 2, 2].into()).expect("route");
    let packet = route.encode(&[1]).expect("packet");
    let mut expected =
        [0x45, 0, 0, 21, 0, 0, 0x40, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 1];
    checksum(&mut expected);
    assert_eq!(packet.as_bytes(), expected);
}
