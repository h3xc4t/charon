use super::{SocketDomain, SocketType, new_socket};
use crate::net::system::{EventFilter, KernelEvent, control_id};
use std::os::fd::AsFd as _;

#[test]
fn kernel_event_filter_and_header() -> Result<(), crate::error::Error> {
    assert!(new_socket(SocketDomain::KernelEvent, SocketType::Datagram).is_err());
    let fd = new_socket(SocketDomain::KernelEvent, SocketType::Raw)?;
    let filter = EventFilter { vendor: 1, class: 1, subclass: 0 };
    assert_eq!(filter.install(fd.as_fd())?, filter);
    let bytes = [28u32, 1, 1, 0, 9, 10, 11].map(u32::to_ne_bytes);
    let record = bytes.as_flattened();
    let event = KernelEvent::decode(record)?;
    assert_eq!(event.category, filter);
    assert_eq!((event.id, event.code), (9, 10));
    assert_eq!(event.payload, 11u32.to_ne_bytes());
    for end in 0..record.len() {
        assert!(KernelEvent::decode(record.get(..end).unwrap_or_default()).is_err());
    }
    Ok(())
}

#[test]
fn kernel_control_lookup_without_attachment() -> Result<(), crate::error::Error> {
    assert!(new_socket(SocketDomain::KernelControl, SocketType::Raw).is_err());
    assert!(new_socket(SocketDomain::Ndrv, SocketType::Stream).is_err());
    for kind in [SocketType::Stream, SocketType::Datagram] {
        let fd = new_socket(SocketDomain::KernelControl, kind)?;
        assert_ne!(control_id(fd.as_fd(), b"com.apple.net.utun_control")?, 0);
        for name in [&[][..], b"bad\0name", &[1; libc::MAX_KCTL_NAME], b"charon.invalid.controller"]
        {
            assert!(control_id(fd.as_fd(), name).is_err());
        }
    }
    Ok(())
}
