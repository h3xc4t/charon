use super::*;
use crate::error::ErrorKind;

#[test]
fn a_path_must_fit_sun_path() {
    let fits = "a".repeat(100);
    assert!(UnixAddress::path(fits.as_ref()).is_ok());
    let long = "a".repeat(200);
    let error = UnixAddress::path(long.as_ref()).expect_err("too long");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let nul = UnixAddress::path("a\0b".as_ref()).expect_err("NUL");
    assert_eq!(nul.kind(), ErrorKind::InvalidInput);
}

/// The longest path that fits `sun_path` with its NUL reaches the
/// kernel's form; one byte more is refused when built.
#[test]
fn the_longest_path_fits_exactly() {
    let longest = "a".repeat(UnixAddress::SUN_PATH - 1);
    let unix = UnixAddress::path(longest.as_ref()).expect("fits");
    assert!(unix.to_rustix().is_ok());
    let over = "a".repeat(UnixAddress::SUN_PATH);
    let error = UnixAddress::path(over.as_ref()).expect_err("no room for the NUL");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn only_a_path_touches_the_filesystem() {
    let unix = UnixAddress::path("/tmp/x".as_ref()).expect("path");
    let path = SocketAddress::from(&unix);
    assert!(path.names_a_path());
    let ip = SocketAddress::from(core::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    assert!(!ip.names_a_path());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "../linux-android/net.rs"]
mod abstract_names;
