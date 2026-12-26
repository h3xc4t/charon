use super::{Error, ErrorKind};

#[test]
fn an_error_survives_the_way_through_std() {
    for kind in [
        ErrorKind::TimedOut,
        ErrorKind::NotFound,
        ErrorKind::InvalidInput,
        ErrorKind::Unsupported,
        ErrorKind::BrokenPipe,
        ErrorKind::ConnectionReset,
        ErrorKind::AddressInUse,
        ErrorKind::OutOfMemory,
    ] {
        assert_eq!(Error::from(std::io::Error::from(Error::new(kind))).kind(), kind);
    }
}

#[test]
fn a_cancellation_is_not_repeated() {
    let error = std::io::Error::from(Error::new(ErrorKind::Canceled));
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    let source = error.get_ref().and_then(|source| source.downcast_ref::<Error>());
    assert_eq!(source.map(Error::kind), Some(ErrorKind::Canceled));
}

#[cfg(any(unix, windows))]
#[test]
fn a_system_code_stays() {
    let error = std::io::Error::from(Error::from(std::io::Error::from_raw_os_error(5)));
    assert_eq!(error.raw_os_error(), Some(5));
}
