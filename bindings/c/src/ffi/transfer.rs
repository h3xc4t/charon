//! The functions for vectored and direct I/O.

use core::ptr;

use charon::buf::IoBuf;

use super::{
    bytes, charon_completion, charon_engine, charon_error, guarded, host, invalid, position, submit,
};
use crate::host::{self, FileId, MAX_PARTS, Operation};

/// The most parts of one charon_read_vectored() or charon_write_vectored().
pub const CHARON_MAX_PARTS: usize = 16;
const _: () = assert!(CHARON_MAX_PARTS == MAX_PARTS, "the header needs a plain number");

/// Memory of yours to write.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_part {
    /// The bytes. May be null if `len` is 0.
    pub data: *const u8,
    /// Number of bytes.
    pub len: usize,
}

/// What a file that was opened with CHARON_OPEN_DIRECT needs of each read and write. The library
/// aligns the memory itself. On Windows these are the rules for vectored operations; others also
/// take whole sectors and have no limit.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct charon_alignment {
    /// Offsets are multiples of this. 0 if the file is not open for direct I/O.
    pub offset: u64,
    /// The length of each part is a multiple of this, or 0 as above.
    pub len: u64,
    /// The most bytes of one operation, or 0 for no limit.
    pub max_len: u64,
}

/// # Safety
///
/// `list` is null, or `count` values there are readable for `'a`.
pub(super) unsafe fn list<'a, T>(list: *const T, count: usize) -> Result<&'a [T], host::HostError> {
    if count == 0 || count > CHARON_MAX_PARTS || list.is_null() || !list.is_aligned() {
        return Err(invalid());
    }
    // SAFETY: aligned, not null, short, and readable as the caller promises.
    Ok(unsafe { core::slice::from_raw_parts(list, count) })
}

/// Start to read into `count` parts, filled from first to last. `lens` has the most bytes of
/// each, which is not 0. `count` is 1 to CHARON_MAX_PARTS. charon_completion_part() gives the
/// parts.
///
/// # Safety
///
/// As for charon_read(), and `lens` is readable for `count` values.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_read_vectored(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    lens: *const usize,
    count: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let lens = unsafe { list(lens, count) }?;
        Ok(host::read_vectored(FileId(file), position(offset), lens)?)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to write `count` parts, from first to last. None is empty, and `count` is 1 to
/// CHARON_MAX_PARTS. They are copied first. The completion tells how many bytes were written.
///
/// # Safety
///
/// As for charon_read(), `parts` is readable for `count` records, and each `data` for its `len`
/// bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_write_vectored(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    parts: *const charon_part,
    count: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let parts = unsafe { list(parts, count) }?;
        let mut data = [[].as_slice(); CHARON_MAX_PARTS];
        for (slot, part) in data.iter_mut().zip(parts) {
            // SAFETY: as the caller promises.
            *slot = unsafe { bytes(part.data, part.len) }?;
        }
        let data = data.get(..count).ok_or_else(invalid)?;
        Ok(host::write_vectored(FileId(file), position(offset), data.iter().copied())?)
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to copy up to `len` bytes from one file to another, or between ranges of one file that
/// do not overlap, without moving them through the process. `transferred` tells how many were
/// copied; 0 is the end of the file. An offset may be CHARON_CURRENT_POSITION. Linux and FreeBSD
/// only.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_copy_range(
    engine: *const charon_engine,
    from: u64,
    from_offset: u64,
    to: u64,
    to_offset: u64,
    len: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::CopyRange {
            from: FileId(from),
            from_offset: position(from_offset),
            to: FileId(to),
            to_offset: position(to_offset),
            len,
        })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to create a pipe. The completion's `value` is the end to read and `second` the end to
/// write. Each has a number like a file, and is closed like one. On Windows reading and writing
/// them needs CHARON_QUIRK_POOL_MAY_WAIT.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_pipe(
    engine: *const charon_engine,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, || Ok(Operation::Pipe)) }
}

/// Start to move up to `len` bytes from one file to another, one of which is a pipe, without
/// moving them through the process. The offset of a pipe is CHARON_CURRENT_POSITION. It waits
/// while the input is empty or the output is full. `transferred` tells how many were moved; 0 is
/// the end of the input. Linux only.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_splice(
    engine: *const charon_engine,
    from: u64,
    from_offset: u64,
    to: u64,
    to_offset: u64,
    len: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::Splice {
            from: FileId(from),
            from_offset: position(from_offset),
            to: FileId(to),
            to_offset: position(to_offset),
            len,
        })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to move up to `len` bytes from one file to another, by the best way that the system has.
/// Each of the two is a file, a pipe, a stream socket or a device. If the system cannot move the
/// bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a time. A file
/// needs an offset and must not be open for direct I/O. That of a pipe, a socket or a device is
/// CHARON_CURRENT_POSITION. `transferred` tells how many were moved; 0 is the end of the input. If
/// it is canceled or fails, bytes that it took from a pipe, a socket or a device can be lost.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_transfer(
    engine: *const charon_engine,
    from: u64,
    from_offset: u64,
    to: u64,
    to_offset: u64,
    len: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::Transfer {
            from: FileId(from),
            from_offset: position(from_offset),
            to: FileId(to),
            to_offset: position(to_offset),
            len,
        })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to copy up to `len` bytes from one pipe to another. They stay in the first. Otherwise it
/// is like charon_splice().
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_tee(
    engine: *const charon_engine,
    from: u64,
    to: u64,
    len: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Tee { from: FileId(from), to: FileId(to), len });
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Write to `*alignment` what direct I/O on a file needs. All of it is 0 for a file that was
/// opened without CHARON_OPEN_DIRECT.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `alignment` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_direct_alignment(
    engine: *const charon_engine,
    file: u64,
    alignment: *mut charon_alignment,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        if alignment.is_null() {
            return Err(invalid());
        }
        let [offset, len, max_len] = host.alignment(FileId(file))?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { alignment.write(charon_alignment { offset, len, max_len }) };
        Ok(())
    })
}

/// The bytes of part `index` of a vectored read, valid until the completion is released, and
/// their number in `*len`. Null and 0 for a part that is empty or does not exist.
///
/// # Safety
///
/// `completion` is null, or a record from charon_wait() that was not released. `len` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_completion_part(
    completion: *const charon_completion,
    index: usize,
    len: *mut usize,
) -> *const u8 {
    // SAFETY: as the caller promises.
    let completion = unsafe { completion.as_ref() };
    // SAFETY: null, or memory that `charon_wait` made and nothing released.
    let buffer = completion.and_then(|completion| unsafe { completion.buffer.as_ref() });
    let part = buffer
        .and_then(|buffer| buffer.0.parts().get(index))
        .map(IoBuf::as_slice)
        .filter(|part| !part.is_empty());
    if !len.is_null() {
        // SAFETY: not null, and writable as the caller promises.
        unsafe { len.write(part.map_or(0, <[u8]>::len)) };
    }
    part.map_or(ptr::null(), <[u8]>::as_ptr)
}
