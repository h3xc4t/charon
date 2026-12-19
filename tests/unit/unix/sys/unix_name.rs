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

    assert_eq!(decode_name(&bytes), Ok(SocketName::Vsock(VsockAddress::new(3, 1024))));
    let (_, truncated_bytes) = bytes.split_last().expect("non-empty sockaddr_vm");
    let truncated = decode_name(truncated_bytes).expect_err("truncated sockaddr_vm");
    assert_eq!(truncated.kind(), ErrorKind::Unsupported);
}
