use super::*;

#[cfg(unix)]
#[test]
fn congestion_name_validation() {
    let cubic = unix::CongestionAlgorithm::new("cubic").expect("valid");
    assert_eq!(cubic.as_str(), "cubic");
    assert_eq!("bbr".parse::<unix::CongestionAlgorithm>().expect("valid").as_str(), "bbr");

    assert_eq!(unix::CongestionAlgorithm::new("").unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(
        unix::CongestionAlgorithm::new("0123456789abcdef").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(unix::CongestionAlgorithm::new("a\0b").unwrap_err().kind(), ErrorKind::InvalidInput);
}
