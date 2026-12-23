//! Message queue carriers between two processes of one system: one packet per
//! message, one queue per direction.

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};

#[cfg(target_os = "macos")]
pub(super) mod mach;
#[cfg(windows)]
pub(super) mod mailslot;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(super) mod posix;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
pub(super) mod system_v;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

const fn check_packet(packet: &[u8]) -> Result<(), Error> {
    if packet.is_empty() || packet.len() > PACKET_LIMIT { Err(invalid()) } else { Ok(()) }
}

/// Longest name of a queue pair or mailslot.
#[cfg(not(target_os = "macos"))]
const NAME_LIMIT: usize = 64;

/// Letters, digits, `-` and `_` only: a separator or a dot would let the
/// system resolve the name to another object.
#[cfg(not(target_os = "macos"))]
fn check_name(name: &str) -> Result<&[u8], Error> {
    let bytes = name.as_bytes();
    let plain = bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte));
    if plain && (1..=NAME_LIMIT).contains(&bytes.len()) { Ok(bytes) } else { Err(invalid()) }
}

#[cfg(all(test, not(target_os = "macos")))]
#[path = "../../tests/unit/portable/quic/messages.rs"]
mod tests;
