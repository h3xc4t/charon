use core::mem::offset_of;

use super::*;
use crate::net::{SocketName, VsockAddress};

#[test]
fn decodes_a_vsock_sockaddr_and_rejects_truncation() {
    let mut bytes = [0_u8; size_of::<libc::sockaddr_vm>()];
    let family_at = offset_of!(libc::sockaddr, sa_family);
    #[cfg(target_vendor = "apple")]
    {
        bytes[offset_of!(libc::sockaddr_vm, svm_len)] =
            u8::try_from(size_of::<libc::sockaddr_vm>()).expect("fits");
    }
    if size_of::<libc::sa_family_t>() == 1 {
        bytes[family_at] = u8::try_from(libc::AF_VSOCK).expect("fits");
    } else {
        let raw = u16::try_from(libc::AF_VSOCK).expect("fits").to_ne_bytes();
        bytes[family_at..][..2].copy_from_slice(&raw);
    }
    let port_at = offset_of!(libc::sockaddr_vm, svm_port);
    let cid_at = offset_of!(libc::sockaddr_vm, svm_cid);
    bytes[port_at..][..4].copy_from_slice(&1024_u32.to_ne_bytes());
    bytes[cid_at..][..4].copy_from_slice(&3_u32.to_ne_bytes());

    check_offsets(&bytes, &SocketName::Vsock(VsockAddress::new(3, 1024)));
}

#[cfg(target_os = "linux")]
#[test]
fn decodes_a_netlink_sockaddr_and_rejects_truncation() {
    let mut bytes = [0_u8; size_of::<libc::sockaddr_nl>()];
    let family_at = offset_of!(libc::sockaddr, sa_family);
    let raw_family = u16::try_from(libc::AF_NETLINK).expect("fits").to_ne_bytes();
    bytes[family_at..][..2].copy_from_slice(&raw_family);
    let pid_at = offset_of!(libc::sockaddr_nl, nl_pid);
    let groups_at = offset_of!(libc::sockaddr_nl, nl_groups);
    bytes[pid_at..][..4].copy_from_slice(&4242_u32.to_ne_bytes());
    bytes[groups_at..][..4].copy_from_slice(&0x15_u32.to_ne_bytes());

    check_offsets(&bytes, &SocketName::Netlink(crate::net::NetlinkAddress::new(4242, 0x15)));
}

#[expect(clippy::indexing_slicing, clippy::expect_used, reason = "test helper over fixed fixtures")]
fn set_family(bytes: &mut [u8], family: libc::c_int) {
    let family_at = offset_of!(libc::sockaddr, sa_family);
    if size_of::<libc::sa_family_t>() == 1 {
        bytes[family_at] = u8::try_from(family).expect("fits");
    } else {
        let raw = u16::try_from(family).expect("fits").to_ne_bytes();
        bytes[family_at..][..2].copy_from_slice(&raw);
    }
}

/// Decodes `record` aligned, at an odd offset and with a suffix, and
/// refuses every shorter prefix as `Unsupported`.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    reason = "test helper over fixed fixtures"
)]
fn check_offsets(record: &[u8], expected: &SocketName) {
    let mut words = [0_u64; 8];
    let storage = bytemuck::cast_slice_mut::<_, u8>(&mut words);
    for start in [0, 1] {
        let room = &mut storage[start..];
        room[..record.len()].copy_from_slice(record);
        room[record.len()..][..3].fill(0xa5);
        assert_eq!(decode_name(&room[..record.len()]).as_ref(), Ok(expected));
        assert_eq!(decode_name(&room[..record.len() + 3]).as_ref(), Ok(expected));
        let family_end = offset_of!(libc::sockaddr, sa_family) + size_of::<libc::sa_family_t>();
        for short in family_end..record.len() {
            let error = decode_name(&room[..short]).expect_err("short sockaddr");
            assert_eq!(error.kind(), ErrorKind::Unsupported);
        }
    }
}

#[test]
fn decodes_ip_sockaddrs_at_any_offset_and_rejects_truncation() {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    let mut v4 = [0_u8; size_of::<libc::sockaddr_in>()];
    set_family(&mut v4, libc::AF_INET);
    v4[offset_of!(libc::sockaddr_in, sin_port)..][..2].copy_from_slice(&8080_u16.to_be_bytes());
    v4[offset_of!(libc::sockaddr_in, sin_addr)..][..4].copy_from_slice(&[192, 0, 2, 7]);
    let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 8080);
    check_offsets(&v4, &SocketName::Ip(expected.into()));

    let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let mut v6 = [0_u8; size_of::<libc::sockaddr_in6>()];
    set_family(&mut v6, libc::AF_INET6);
    v6[offset_of!(libc::sockaddr_in6, sin6_port)..][..2].copy_from_slice(&443_u16.to_be_bytes());
    v6[offset_of!(libc::sockaddr_in6, sin6_flowinfo)..][..4]
        .copy_from_slice(&0x12345_u32.to_ne_bytes());
    v6[offset_of!(libc::sockaddr_in6, sin6_addr)..][..16].copy_from_slice(&ip.octets());
    v6[offset_of!(libc::sockaddr_in6, sin6_scope_id)..][..4].copy_from_slice(&5_u32.to_ne_bytes());
    let expected = SocketAddrV6::new(ip, 443, 0x12345, 5);
    check_offsets(&v6, &SocketName::Ip(expected.into()));
}
