use super::*;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn abstract_names_keep_trailing_nuls() {
    let short = UnixAddress::abstract_name(b"charon").expect("name");
    let padded = UnixAddress::abstract_name(b"charon\0").expect("name");
    assert_ne!(short, padded);
    assert!(!SocketAddress::from(&short).names_a_path());
    let longest = [b'a'; UnixAddress::SUN_PATH - 1];
    let unix = UnixAddress::abstract_name(&longest).expect("fits after the leading NUL");
    assert!(unix.to_rustix().is_ok());
    let long = [b'a'; UnixAddress::SUN_PATH];
    let error = UnixAddress::abstract_name(&long).expect_err("too long");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}
