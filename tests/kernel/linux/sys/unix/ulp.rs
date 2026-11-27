use super::ulp_attaches;

/// The probe tells a protocol the kernel has from one it has not: a
/// loaded `tls` module answers `ENOTCONN`; a name no module has never
/// attaches (negative control).
#[test]
fn ulp_probe_tells_loaded_from_unknown() {
    assert!(!ulp_attaches(b"charon-no-such-ulp"));
    if std::path::Path::new("/sys/module/tls").is_dir() {
        assert!(ulp_attaches(b"tls"), "tls is loaded, so TCP_ULP must find it");
    }
}
