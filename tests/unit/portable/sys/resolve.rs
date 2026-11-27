use super::*;

#[test]
fn resolver_errors_are_classified() {
    assert_eq!(gai_error(libc::EAI_NONAME).kind(), ErrorKind::NotFound);
    assert_eq!(gai_error(libc::EAI_AGAIN).kind(), ErrorKind::TryAgain);
    assert_eq!(gai_error(libc::EAI_FAMILY).kind(), ErrorKind::InvalidInput);
    assert_eq!(gai_error(libc::EAI_FAIL), Error::new(ErrorKind::Other));
    assert_eq!(gai_error(libc::EAI_NONAME).os_code(), 0, "not an errno");
}
