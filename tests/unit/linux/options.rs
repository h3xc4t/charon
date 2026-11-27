use super::*;

#[cfg(target_os = "linux")]
#[test]
fn interface_name_validation() {
    let lo = linux::InterfaceName::new("lo").expect("valid");
    assert_eq!(lo.as_str(), "lo");
    assert_eq!(lo.opt_bytes(), b"lo\0");
    assert_eq!(linux::InterfaceName::UNBIND.as_str(), "");
    assert_eq!(linux::InterfaceName::UNBIND.opt_bytes(), b"");

    assert_eq!(linux::InterfaceName::new("").unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(
        linux::InterfaceName::new("0123456789abcdef").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(linux::InterfaceName::new("eth\x000").unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[cfg(target_os = "linux")]
#[test]
fn bpf_map_validation_rules() {
    let sockarray32 = BpfMapInfo {
        map_type: 20,
        key_size: 4,
        value_size: 4,
        max_entries: 4,
        ..BpfMapInfo::default()
    };
    assert_eq!(sockarray32.validate_sockarray(3), Ok(SockArrayValueKind::Fd32));
    assert_eq!(sockarray32.validate_sockarray(4).unwrap_err().kind(), ErrorKind::InvalidInput);

    let sockarray64 = BpfMapInfo {
        map_type: 20,
        key_size: 4,
        value_size: 8,
        max_entries: 2,
        ..BpfMapInfo::default()
    };
    assert_eq!(sockarray64.validate_sockarray(1), Ok(SockArrayValueKind::Fd64));

    let wrong_type = BpfMapInfo { map_type: 1, ..sockarray32 };
    assert_eq!(wrong_type.validate_sockarray(0).unwrap_err().kind(), ErrorKind::InvalidInput);

    let load_ok = BpfMapInfo {
        map_type: 2,
        key_size: 4,
        value_size: 4,
        max_entries: 8,
        map_flags: 1 << 10,
        ..BpfMapInfo::default()
    };
    assert_eq!(load_ok.validate_load_map(0), Ok(0));
    assert_eq!(load_ok.validate_load_map(7), Ok(56));
    assert_eq!(load_ok.validate_load_map(8).unwrap_err().kind(), ErrorKind::InvalidInput);

    let unmapped = BpfMapInfo { map_flags: 0, ..load_ok };
    assert_eq!(unmapped.validate_load_map(0).unwrap_err().kind(), ErrorKind::InvalidInput);
}
