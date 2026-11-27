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
    let sockarray32 =
        BpfMapInfo { map_type: 20, key_size: 4, value_size: 4, max_entries: 4, map_flags: 0 };
    assert_eq!(sockarray32.validate_sockarray(3), Ok(SockArrayValueKind::Fd32));
    assert_eq!(sockarray32.validate_sockarray(4).unwrap_err().kind(), ErrorKind::InvalidInput);

    let sockarray64 =
        BpfMapInfo { map_type: 20, key_size: 4, value_size: 8, max_entries: 2, map_flags: 0 };
    assert_eq!(sockarray64.validate_sockarray(1), Ok(SockArrayValueKind::Fd64));

    let wrong_type = BpfMapInfo { map_type: 1, ..sockarray32 };
    assert_eq!(wrong_type.validate_sockarray(0).unwrap_err().kind(), ErrorKind::InvalidInput);

    let load_ok =
        BpfMapInfo { map_type: 2, key_size: 4, value_size: 4, max_entries: 8, map_flags: 1 << 10 };
    assert_eq!(load_ok.validate_load_map(0), Ok(0));
    assert_eq!(load_ok.validate_load_map(7), Ok(56));
    assert_eq!(load_ok.validate_load_map(8).unwrap_err().kind(), ErrorKind::InvalidInput);

    let unmapped = BpfMapInfo { map_flags: 0, ..load_ok };
    assert_eq!(unmapped.validate_load_map(0).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn fdinfo_path_formatting() {
    let mut buf = [0_u8; 48];
    assert_eq!(format_fdinfo_path(0, &mut buf).expect("0"), c"/proc/self/fdinfo/0");
    assert_eq!(format_fdinfo_path(42, &mut buf).expect("42"), c"/proc/self/fdinfo/42");
    assert_eq!(
        format_fdinfo_path(u32::MAX, &mut buf).expect("max"),
        c"/proc/self/fdinfo/4294967295"
    );
}

#[test]
fn fdinfo_parses_sockarray_and_load_map() {
    let sockarray_fdinfo = b"\
pos:\t0\n\
flags:\t02000002\n\
mnt_id:\t14\n\
ino:\t999\n\
map_type:\t20\n\
key_size:\t4\n\
value_size:\t4\n\
max_entries:\t16\n\
map_flags:\t0x0\n\
memlock:\t4096\n\
map_id:\t7\n";
    let info = BpfMapInfo::parse(sockarray_fdinfo).expect("valid sockarray fdinfo");
    assert_eq!(
        info,
        BpfMapInfo { map_type: 20, key_size: 4, value_size: 4, max_entries: 16, map_flags: 0 }
    );

    let load_map_fdinfo = b"\
map_type:\t2\r\n\
key_size:   4\r\n\
value_size:\t4\r\n\
max_entries:\t8\r\n\
map_flags:\t0x400\r\n";
    let load = BpfMapInfo::parse(load_map_fdinfo).expect("valid load map fdinfo");
    assert_eq!(
        load,
        BpfMapInfo { map_type: 2, key_size: 4, value_size: 4, max_entries: 8, map_flags: 0x400 }
    );
}

#[test]
fn fdinfo_rejects_malformed_or_incomplete_inputs() {
    // Missing map_flags
    assert_eq!(
        BpfMapInfo::parse(b"map_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\n"),
        None
    );
    // Duplicate field
    assert_eq!(
            BpfMapInfo::parse(
                b"map_type:\t20\nmap_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
            ),
            None
        );
    // Line without colon
    assert_eq!(
            BpfMapInfo::parse(
                b"garbage\nmap_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
            ),
            None
        );
    // Bad hex
    assert_eq!(
        BpfMapInfo::parse(
            b"map_type:\t20\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0xZZ\n"
        ),
        None
    );
    // Empty value
    assert_eq!(
        BpfMapInfo::parse(
            b"map_type:\t\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t4\nmap_flags:\t0x0\n"
        ),
        None
    );
}
