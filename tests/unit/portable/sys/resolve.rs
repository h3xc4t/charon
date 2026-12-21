use super::*;

#[test]
fn resolver_errors_are_classified() {
    assert_eq!(gai_error(libc::EAI_NONAME).kind(), ErrorKind::NotFound);
    assert_eq!(gai_error(libc::EAI_AGAIN).kind(), ErrorKind::TryAgain);
    assert_eq!(gai_error(libc::EAI_FAMILY).kind(), ErrorKind::InvalidInput);
    assert_eq!(gai_error(libc::EAI_FAIL), Error::new(ErrorKind::Other));
    assert_eq!(gai_error(libc::EAI_NONAME).os_code(), 0, "not an errno");
}

/// One resolver entry of `family` whose address starts at `bytes`.
fn entry(family: c_int, bytes: &mut [u8], len: usize) -> libc::addrinfo {
    // SAFETY: addrinfo holds only integers and raw pointers; zero is valid.
    let mut entry: libc::addrinfo = unsafe { core::mem::zeroed() };
    entry.ai_family = family;
    entry.ai_addrlen = len.try_into().expect("length fits");
    entry.ai_addr = bytes.as_mut_ptr().cast();
    entry
}

/// Addresses decode from aligned and odd offsets with the caller's port;
/// a short length, a null address or another family gives none.
#[repr(C, align(8))]
struct Storage([u8; 64]);

#[test]
#[expect(clippy::arithmetic_side_effects, reason = "small constant test lengths and offsets")]
fn resolver_addresses_decode_at_any_offset_and_refuse_short_entries() {
    use core::mem::offset_of;
    let v4 = size_of::<libc::sockaddr_in>();
    let v6 = size_of::<libc::sockaddr_in6>();
    for offset in 0..8 {
        let mut storage = Storage([0; 64]);
        let bytes = &mut storage.0[offset..];
        let at = offset_of!(libc::sockaddr_in, sin_addr);
        bytes[at..at + 4].copy_from_slice(&[192, 0, 2, 7]);
        let found = address(&entry(libc::AF_INET, bytes, v4 + 1), 80);
        assert_eq!(found, Some(SocketAddr::from(([192, 0, 2, 7], 80))));
        assert_eq!(address(&entry(libc::AF_INET, bytes, v4 - 1), 80), None);
        assert_eq!(address(&entry(libc::AF_UNIX, bytes, v4), 80), None);

        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let at = offset_of!(libc::sockaddr_in6, sin6_addr);
        bytes[at..at + 16].copy_from_slice(&ip.octets());
        let at = offset_of!(libc::sockaddr_in6, sin6_flowinfo);
        bytes[at..at + 4].copy_from_slice(&0x1_2345_u32.to_ne_bytes());
        let at = offset_of!(libc::sockaddr_in6, sin6_scope_id);
        bytes[at..at + 4].copy_from_slice(&3_u32.to_ne_bytes());
        let found = address(&entry(libc::AF_INET6, bytes, v6), 443);
        assert_eq!(found, Some(SocketAddr::V6(SocketAddrV6::new(ip, 443, 0x1_2345, 3))));
        assert_eq!(address(&entry(libc::AF_INET6, bytes, v6 - 1), 443), None);
    }
    let mut none = entry(libc::AF_INET, &mut [], 16);
    none.ai_addr = ptr::null_mut();
    assert_eq!(address(&none, 80), None);
}
