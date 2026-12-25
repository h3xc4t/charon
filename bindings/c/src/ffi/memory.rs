//! The functions for reserved address space.

use core::num::NonZeroU32;

use charon::error::ErrorKind;
use charon::op::Advice;

use super::{bytes, charon_engine, charon_error, guarded, host, invalid, position, submit};
use crate::host::{
    Backing, FileId, Granule, Granules, HostError, MAX_RESERVATIONS, MemoryOperation, Operation,
    ReservationId, copy,
};

/// The most reservations of one engine.
pub const CHARON_MAX_RESERVATIONS: usize = 16;
const _: () =
    assert!(CHARON_MAX_RESERVATIONS == MAX_RESERVATIONS, "the header needs a plain number");

/// Granules get memory, by charon_commit().
pub const CHARON_RESERVE_MEMORY: u32 = 0;
/// Granules get parts of files, by charon_map(). Only the system reads and writes them, so
/// charon_write_memory() and charon_read_memory() refuse them.
pub const CHARON_RESERVE_FILES: u32 = 1;

/// The memory will be used soon.
pub const CHARON_MEMORY_WILL_NEED: u32 = 1;
/// The bytes are not needed any more. The memory reads as zero afterwards.
pub const CHARON_MEMORY_DONT_NEED: u32 = 2;
/// Take these pages first when memory is short. They keep their bytes. Linux only.
pub const CHARON_MEMORY_COLD: u32 = 3;
/// Move the pages out now. They keep their bytes. Linux only.
pub const CHARON_MEMORY_PAGE_OUT: u32 = 4;
/// Make every page ready to read now. Not on BSD, macOS, illumos and Solaris.
pub const CHARON_MEMORY_POPULATE_READ: u32 = 5;
/// Make every page ready to write now. Not on BSD, macOS, illumos and Solaris.
pub const CHARON_MEMORY_POPULATE_WRITE: u32 = 6;
/// Use huge pages if possible. Linux only.
pub const CHARON_MEMORY_HUGE_PAGE: u32 = 7;
/// Never use huge pages. Linux only.
pub const CHARON_MEMORY_NO_HUGE_PAGE: u32 = 8;

/// `CHARON_MEMORY_*`.
pub(crate) fn advice(number: u32) -> Result<Advice, HostError> {
    Ok(match number {
        CHARON_MEMORY_WILL_NEED => Advice::WillNeed,
        CHARON_MEMORY_DONT_NEED => Advice::DontNeed,
        CHARON_MEMORY_COLD => Advice::Cold,
        CHARON_MEMORY_PAGE_OUT => Advice::PageOut,
        CHARON_MEMORY_POPULATE_READ => Advice::PopulateRead,
        CHARON_MEMORY_POPULATE_WRITE => Advice::PopulateWrite,
        CHARON_MEMORY_HUGE_PAGE => Advice::HugePage,
        CHARON_MEMORY_NO_HUGE_PAGE => Advice::NoHugePage,
        _ => return Err(invalid()),
    })
}

/// `CHARON_RESERVE_*`.
///
/// # Errors
///
/// `InvalidInput` for another number.
pub fn backing(number: u32) -> Result<Backing, HostError> {
    match number {
        CHARON_RESERVE_MEMORY => Ok(Backing::Memory),
        CHARON_RESERVE_FILES => Ok(Backing::Files),
        _ => Err(invalid()),
    }
}

/// `count` granules from `first`.
pub(crate) fn granules(reservation: u64, first: u32, count: u32) -> Result<Granules, HostError> {
    let count = NonZeroU32::new(count).ok_or(ErrorKind::InvalidInput)?;
    Ok(Granules { reservation: ReservationId(reservation), first, count })
}

/// Reserve address space for `count` granules of `granule_len` bytes and write its number to
/// `*reservation`. `granule_len` is a power of two and at least a page of the system; on Windows it
/// is at least 65536 for files. `kind` is CHARON_RESERVE_MEMORY or CHARON_RESERVE_FILES. Nothing is
/// behind the granules yet, and they take no memory. The reservation stays until the engine is
/// freed. More than CHARON_MAX_RESERVATIONS are CHARON_ERROR_BUSY.
///
/// A granule is a buffer that the engine keeps: read a file into it with charon_read_to_memory() and
/// write it with charon_write_from_memory(), without a copy in between. While an operation uses a
/// granule, others get CHARON_ERROR_BUSY for it.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call. `reservation` is null or
/// writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_reserve(
    engine: *const charon_engine,
    granule_len: usize,
    count: u32,
    kind: u32,
    reservation: *mut u64,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        if reservation.is_null() {
            return Err(invalid());
        }
        let ReservationId(number) = host.reserve_memory(granule_len, count, backing(kind)?)?;
        // SAFETY: not null, and writable as the caller promises.
        unsafe { reservation.write(number) };
        Ok(())
    })
}

/// Start to put memory behind `count` granules from `first`, which have nothing behind them. It
/// reads as zero. Except on Linux and Windows this needs CHARON_QUIRK_LAZY_COMMIT.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_commit(
    engine: *const charon_engine,
    reservation: u64,
    first: u32,
    count: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start =
        || Ok(Operation::Memory(MemoryOperation::Commit(granules(reservation, first, count)?)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to take the memory of granules away. Their bytes are lost. Except on Linux and Windows this
/// needs CHARON_QUIRK_DECOMMIT_MAY_LOSE_GRANULES.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_decommit(
    engine: *const charon_engine,
    reservation: u64,
    first: u32,
    count: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start =
        || Ok(Operation::Memory(MemoryOperation::Decommit(granules(reservation, first, count)?)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to map a file from `offset` into `count` granules from `first` of a reservation for files.
/// What the system reads into them changes the file. The file is open to read and write, and
/// `offset` is a multiple of the size of a page; on Windows of 65536. Except on Linux and Windows
/// this needs CHARON_QUIRK_MAP_MAY_LOSE_GRANULES.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_map(
    engine: *const charon_engine,
    reservation: u64,
    first: u32,
    count: u32,
    file: u64,
    offset: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let granules = granules(reservation, first, count)?;
        Ok(Operation::Memory(MemoryOperation::Map(granules, FileId(file), offset)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to take a file out of granules. The quirk is that of charon_map().
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unmap(
    engine: *const charon_engine,
    reservation: u64,
    first: u32,
    count: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start =
        || Ok(Operation::Memory(MemoryOperation::Unmap(granules(reservation, first, count)?)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to tell the system how a granule will be used. `advice` is one of CHARON_MEMORY_*.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_advise_memory(
    engine: *const charon_engine,
    reservation: u64,
    granule: u32,
    advice: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let advice = self::advice(advice)?;
        Ok(Operation::Memory(MemoryOperation::Advise(ReservationId(reservation), granule, advice)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to copy `len` bytes to the start of a granule that has memory. They are copied once more
/// first, so `data` may change after the call.
///
/// # Safety
///
/// As for charon_write().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_write_memory(
    engine: *const charon_engine,
    reservation: u64,
    granule: u32,
    data: *const u8,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let data = copy(unsafe { bytes(data, len) }?)?;
        Ok(Operation::Memory(MemoryOperation::Write(ReservationId(reservation), granule, data)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to copy the first `len` bytes of a granule that has memory. The completion has them as its
/// `data`.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_read_memory(
    engine: *const charon_engine,
    reservation: u64,
    granule: u32,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let granule = Granule { reservation: ReservationId(reservation), index: granule, len };
        Ok(Operation::Memory(MemoryOperation::Read(granule)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to read from a file into a granule, at most until the end of the granule. `offset` is that
/// of charon_read(). `transferred` tells how many bytes were read; 0 is the end of the file.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_read_to_memory(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    reservation: u64,
    granule: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let (reservation, file) = (ReservationId(reservation), FileId(file));
        let read = MemoryOperation::ReadFile(reservation, granule, file, position(offset));
        Ok(Operation::Memory(read))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to write the first `len` bytes of a granule to a file. `offset` is that of charon_write().
/// `transferred` tells how many were written.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_write_from_memory(
    engine: *const charon_engine,
    file: u64,
    offset: u64,
    reservation: u64,
    granule: u32,
    len: usize,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let granule = Granule { reservation: ReservationId(reservation), index: granule, len };
        let write = MemoryOperation::WriteFile(granule, FileId(file), position(offset));
        Ok(Operation::Memory(write))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
