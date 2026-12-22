use super::*;

#[test]
fn hosts_become_nul_terminated_utf16() {
    let wide = wide_host(c"styx.example").expect("fits");
    let expected: Vec<u16> = "styx.example\0".encode_utf16().collect();
    assert_eq!(wide.as_slice(), expected.as_slice());
    // Non-ASCII takes fewer units than bytes.
    let wide = wide_host(c"\xc3\xa4.example").expect("UTF-8");
    assert_eq!(wide.first(), Some(&0xe4));
    assert_eq!(wide_host(c"").expect("empty").as_slice(), &[0]);
}

#[test]
fn hosts_past_the_bound_or_not_utf8_are_refused() {
    let longest = "a".repeat(HOST_UNITS - 1);
    let host = alloc::ffi::CString::new(longest.clone()).expect("no NUL");
    assert_eq!(wide_host(&host).expect("fits").len(), HOST_UNITS);
    let host = alloc::ffi::CString::new(longest + "a").expect("no NUL");
    assert_eq!(wide_host(&host).map(|_| ()), Err(Error::new(ErrorKind::InvalidInput)));
    assert_eq!(wide_host(c"\xff").map(|_| ()), Err(Error::new(ErrorKind::InvalidInput)));
}

#[test]
fn ipv4_addresses_are_read_at_windows_offsets() {
    let mut raw = [0_u8; SOCKADDR_IN_LEN];
    raw[..2].copy_from_slice(&2_u16.to_ne_bytes());
    raw[2..4].copy_from_slice(&80_u16.to_be_bytes());
    raw[4..8].copy_from_slice(&[192, 0, 2, 7]);
    let expected = "192.0.2.7:8080".parse::<SocketAddr>().expect("literal");
    assert_eq!(address(AF_INET, &raw, Some(8080)), Some(expected), "the port given wins");
    assert_eq!(address(AF_INET, &raw[..SOCKADDR_IN_LEN - 1], Some(8080)), None, "short");
}

#[test]
fn ipv6_addresses_keep_flow_and_scope() {
    let mut raw = [0_u8; SOCKADDR_IN6_LEN];
    raw[4..8].copy_from_slice(&7_u32.to_ne_bytes());
    raw[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    raw[24..28].copy_from_slice(&3_u32.to_ne_bytes());
    let expected = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 7, 3);
    assert_eq!(address(AF_INET6, &raw, Some(443)), Some(SocketAddr::V6(expected)));
    assert_eq!(address(AF_INET6, &raw[..SOCKADDR_IN6_LEN - 1], Some(443)), None, "short");
    assert_eq!(address(10, &raw, Some(443)), None, "Linux's AF_INET6 is not Windows'");
    assert_eq!(address(0, &raw, Some(443)), None);
}

#[repr(C, align(8))]
struct Storage([u8; 40]);

/// The record's own port serves when none is given; odd offsets decode alike.
#[test]
fn addresses_decode_at_odd_offsets_with_their_own_port() {
    for offset in 0..8 {
        let mut storage = Storage([0; 40]);
        let raw = &mut storage.0[offset..][..SOCKADDR_IN6_LEN];
        raw[2..4].copy_from_slice(&443_u16.to_be_bytes());
        raw[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let expected = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0);
        assert_eq!(address(AF_INET6, raw, None), Some(SocketAddr::V6(expected)));
        raw[4..8].copy_from_slice(&[192, 0, 2, 7]);
        let expected = "192.0.2.7:443".parse::<SocketAddr>().expect("literal");
        assert_eq!(address(AF_INET, &raw[..SOCKADDR_IN_LEN], None), Some(expected));
    }
}
