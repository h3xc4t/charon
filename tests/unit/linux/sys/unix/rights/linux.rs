use super::*;

/// Writes a record header at the start of `bytes`.
fn header(bytes: &mut [u8], len: usize, level: i32, kind: i32) {
    bytes[..LEVEL].copy_from_slice(&len.to_ne_bytes());
    bytes[LEVEL..KIND].copy_from_slice(&level.to_ne_bytes());
    bytes[KIND..HEADER].copy_from_slice(&kind.to_ne_bytes());
}

const SHORT: usize = HEADER - 1;
const ONE: usize = HEADER + FD;
const ONE_SHORT: usize = ONE - 1;
const RAGGED: usize = ONE + 2;
const CREDENTIALS: usize = HEADER + 12;

fn collected(bytes: &[u8]) -> (usize, bool) {
    let mut truncated = false;
    // SAFETY: the records carry no nonnegative descriptor numbers, so none
    // is adopted.
    let handles = unsafe { collect(bytes, &mut truncated) };
    (handles.len(), truncated)
}

/// Malformed lengths mark the receipt truncated and adopt nothing: a
/// length shorter than the header, one past the reported bytes, a rights
/// payload that is not whole descriptor numbers, and a negative number.
/// A well-formed record of another kind is skipped.
#[test]
fn malformed_rights_records_are_truncated() {
    let mut bytes = [0_u8; SPACE];
    bytes[HEADER..ONE].copy_from_slice(&(-1_i32).to_ne_bytes());
    header(&mut bytes, SHORT, libc::SOL_SOCKET, libc::SCM_RIGHTS);
    assert_eq!(collected(&bytes[..HEADER]), (0, true));
    header(&mut bytes, ONE, libc::SOL_SOCKET, libc::SCM_RIGHTS);
    assert_eq!(collected(&bytes[..ONE_SHORT]), (0, true));
    header(&mut bytes, RAGGED, libc::SOL_SOCKET, libc::SCM_RIGHTS);
    assert_eq!(collected(&bytes[..RAGGED]), (0, true));
    header(&mut bytes, ONE, libc::SOL_SOCKET, libc::SCM_RIGHTS);
    assert_eq!(collected(&bytes[..ONE]), (0, true));
    header(&mut bytes, CREDENTIALS, libc::SOL_SOCKET, libc::SCM_CREDENTIALS);
    assert_eq!(collected(&bytes[..CREDENTIALS]), (0, false));
}
