use rustix::io::Errno;

use super::{Error, ErrorKind};

#[test]
fn a_leaked_restart_is_an_interruption() {
    assert_eq!(Error::from(Errno::from_raw_os_error(512)).kind(), ErrorKind::Interrupted);
    assert_eq!(Error::from(Errno::from_raw_os_error(512)).os_code(), 512);
    // The neighbouring internal codes stay unclassified.
    assert_eq!(Error::from(Errno::from_raw_os_error(513)).kind(), ErrorKind::Other);
}
