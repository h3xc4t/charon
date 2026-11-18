//! Signals as descriptors (`signalfd(2)`): what a wait reads, and the
//! descriptor it reads from.

use std::os::fd::{FromRawFd as _, OwnedFd};

use super::{Realtime, sigset};
use crate::error::{Error, ErrorKind};
use crate::op::{SignalInfo, SignalOrigin, SignalSet, SignalValue};

/// `struct signalfd_siginfo` (`include/uapi/linux/signalfd.h`): what a
/// read from a signalfd returns, one record per signal. Only the fields
/// charon reports are named; every field is an integer, so any bytes the
/// kernel writes are a valid value.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Record {
    signo: u32,
    errno: i32,
    code: i32,
    pid: u32,
    uid: u32,
    /// `ssi_fd`, `ssi_tid`, `ssi_band`, `ssi_overrun`, `ssi_trapno` and
    /// `ssi_status`.
    middle: [u32; 6],
    /// `ssi_int`: the `int` half of the `sigval`.
    int: i32,
    /// `ssi_ptr`: the whole `sigval`, as an address.
    ptr: u64,
    /// `ssi_utime` to the end of the padding.
    rest: [u8; 72],
}

/// The size the kernel writes, and the least a read must ask for.
pub(crate) const RECORD_LEN: usize = 128;
const _: () = assert!(size_of::<Record>() == RECORD_LEN);
// The payload's offsets in the kernel's header.
const _: () = assert!(core::mem::offset_of!(Record, int) == 44);
const _: () = assert!(core::mem::offset_of!(Record, ptr) == 48);

/// A non-blocking, close-on-exec signalfd for `set`.
pub(crate) fn open(set: SignalSet) -> Result<OwnedFd, Error> {
    if set.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let mask = sigset(set)?;
    // SAFETY: `mask` is an initialised `sigset_t`; -1 asks for a new
    // descriptor.
    let fd = unsafe { libc::signalfd(-1, &raw const mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `signalfd` returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What `record` says. The kernel only writes signals of the descriptor's
/// set, each of which [`Realtime::signal`] names (the round trip is
/// proven), but the bytes are not trusted.
pub(crate) fn decode(record: &Record) -> Option<SignalInfo> {
    let signo = libc::c_int::try_from(record.signo).ok()?;
    Some(SignalInfo {
        signal: Realtime::current().signal(signo)?,
        origin: Some(SignalOrigin {
            code: record.code,
            sender_pid: record.pid,
            sender_uid: record.uid,
            value: SignalValue { int: record.int, ptr: record.ptr },
        }),
    })
}
