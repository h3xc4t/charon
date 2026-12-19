//! Reservations as placeholders, and files mapped into them.
//!
//! On Windows 10 1803 and later a reservation is one placeholder
//! (`VirtualAlloc2` with `MEM_RESERVE_PLACEHOLDER`). A placeholder can be
//! split, coalesced, and replaced by committed memory or by a view of a
//! file of exactly its size (`MEM_REPLACE_PLACEHOLDER`). Releasing either
//! with `MEM_PRESERVE_PLACEHOLDER` turns it back into one. Older systems
//! lack these calls (resolved at run time from `kernelbase.dll`): there a
//! reservation is plain `MEM_RESERVE` address space, which commits and
//! decommits but maps no file.
//!
//! Every placeholder in a reservation holds reserved granules only, so a
//! change may split or coalesce placeholders that its own granules lie
//! in without touching any other granule. Pinned by
//! `windows_placeholder_reservations_split_commit_and_map`
//! (`tests/kernel/windows/engine.rs`).

use core::ffi::c_void;
use core::ptr::{self, NonNull};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_ADDRESS, HANDLE, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MEM_COMMIT, MEM_DECOMMIT, MEM_EXTENDED_PARAMETER, MEM_MAPPED,
    MEM_PRESERVE_PLACEHOLDER, MEM_RELEASE, MEM_REPLACE_PLACEHOLDER, MEM_RESERVE,
    MEM_RESERVE_PLACEHOLDER, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, UnmapViewOfFile, VirtualAlloc, VirtualFree, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::BOOL;

use super::{check, last_error};
use crate::buf::Protection;
use crate::error::{Error, ErrorKind};
use crate::sys::{Moved, RawRange};
use crate::vm::View;

/// `MEM_COALESCE_PLACEHOLDERS` (`winnt.h`), which `windows-sys` 0.101
/// does not define.
const MEM_COALESCE_PLACEHOLDERS: u32 = 0x1;

type VirtualAlloc2Fn = unsafe extern "system" fn(
    HANDLE,
    *const c_void,
    usize,
    u32,
    u32,
    *mut MEM_EXTENDED_PARAMETER,
    u32,
) -> *mut c_void;
type MapViewOfFile3Fn = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    u64,
    usize,
    u32,
    u32,
    *mut MEM_EXTENDED_PARAMETER,
    u32,
) -> MEMORY_MAPPED_VIEW_ADDRESS;
type Found = unsafe extern "system" fn() -> isize;
type UnmapViewOfFile2Fn =
    unsafe extern "system" fn(HANDLE, MEMORY_MAPPED_VIEW_ADDRESS, u32) -> BOOL;

/// The placeholder calls of Windows 10 1803 (`memoryapi.h`).
struct Api {
    alloc: VirtualAlloc2Fn,
    map: MapViewOfFile3Fn,
    unmap: UnmapViewOfFile2Fn,
}

impl Api {
    /// The calls, from `kernelbase.dll`, which every Win32 process maps;
    /// `None` on a system without them.
    fn get() -> Option<Self> {
        // SAFETY: the name is NUL-terminated; the module, if present, stays
        // mapped for the life of the process.
        let module: HMODULE = unsafe { GetModuleHandleW(windows_sys::w!("kernelbase.dll")) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is loaded and every name is NUL-terminated.
        let alloc = unsafe { GetProcAddress(module, c"VirtualAlloc2".as_ptr().cast()) }?;
        // SAFETY: as above.
        let map = unsafe { GetProcAddress(module, c"MapViewOfFile3".as_ptr().cast()) }?;
        // SAFETY: as above.
        let unmap = unsafe { GetProcAddress(module, c"UnmapViewOfFile2".as_ptr().cast()) }?;
        // SAFETY: each export has the signature its type declares, as
        // `memoryapi.h` and the `windows-sys` bindings state.
        let alloc = unsafe { core::mem::transmute::<Found, VirtualAlloc2Fn>(alloc) };
        // SAFETY: as above.
        let map = unsafe { core::mem::transmute::<Found, MapViewOfFile3Fn>(map) };
        // SAFETY: as above.
        let unmap = unsafe { core::mem::transmute::<Found, UnmapViewOfFile2Fn>(unmap) };
        Some(Self { alloc, map, unmap })
    }
}

/// Whether reservations are placeholders, so files map into them.
pub(crate) fn placeholders() -> bool {
    Api::get().is_some()
}

/// Commits a new nonpageable allocation with the exact requested page size.
pub(crate) fn map_nonpaged(
    len: usize,
    pages: crate::slab::PageSize,
    node: Option<u32>,
) -> Result<NonNull<u8>, Error> {
    use crate::slab::PageSize;
    use windows_sys::Win32::System::Memory::{
        MEM_EXTENDED_PARAMETER_0, MEM_EXTENDED_PARAMETER_1, MEM_LARGE_PAGES,
        MemExtendedParameterAttributeFlags, MemExtendedParameterNumaNode,
    };
    use windows_sys::Win32::System::SystemServices::{
        MEM_EXTENDED_PARAMETER_NONPAGED, MEM_EXTENDED_PARAMETER_NONPAGED_HUGE,
        MEM_EXTENDED_PARAMETER_NONPAGED_LARGE,
    };
    let api = Api::get().ok_or(Error::new(ErrorKind::Unsupported))?;
    let (attribute, flags) = match pages {
        PageSize::Base => (MEM_EXTENDED_PARAMETER_NONPAGED, MEM_RESERVE | MEM_COMMIT),
        PageSize::Huge => {
            (MEM_EXTENDED_PARAMETER_NONPAGED_LARGE, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES)
        }
        PageSize::Giant => {
            (MEM_EXTENDED_PARAMETER_NONPAGED_HUGE, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES)
        }
    };
    let param = |kind, value| -> Result<MEM_EXTENDED_PARAMETER, Error> {
        Ok(MEM_EXTENDED_PARAMETER {
            Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                _bitfield: u64::try_from(kind).map_err(|_| Error::new(ErrorKind::InvalidInput))?,
            },
            Anonymous2: MEM_EXTENDED_PARAMETER_1 { ULong64: value },
        })
    };
    let mut params = [
        param(MemExtendedParameterAttributeFlags, u64::from(attribute))?,
        param(MemExtendedParameterNumaNode, u64::from(node.unwrap_or_default()))?,
    ];
    let count = if node.is_some() { 2 } else { 1 };
    // SAFETY: the initialized parameters describe a new OS-chosen mapping in this process.
    let address = unsafe {
        (api.alloc)(process(), ptr::null(), len, flags, PAGE_READWRITE, params.as_mut_ptr(), count)
    };
    NonNull::new(address.cast()).ok_or_else(win32)
}

fn process() -> HANDLE {
    // SAFETY: returns the current process's pseudo-handle.
    unsafe { GetCurrentProcess() }
}

fn win32() -> Error {
    Error::from_win32(last_error())
}

/// Reserves `len` bytes of address space with no access, for a
/// [`Reservation`](crate::vm::Reservation): one placeholder where the
/// system has them.
pub(crate) fn reserve(len: usize) -> Result<NonNull<u8>, Error> {
    let address = match Api::get() {
        // SAFETY: a new placeholder at an address the system chooses
        // replaces nothing that exists.
        Some(api) => unsafe {
            (api.alloc)(
                process(),
                ptr::null(),
                len,
                MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                PAGE_NOACCESS,
                ptr::null_mut(),
                0,
            )
        },
        // SAFETY: as above.
        None => unsafe { VirtualAlloc(ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) },
    };
    NonNull::new(address.cast()).ok_or_else(win32)
}

/// One region `VirtualQuery` reports: pages of one allocation (or
/// placeholder) in one state, from the page queried.
struct Region {
    /// The page queried, not where the region starts.
    base: *mut u8,
    size: usize,
    /// Where the allocation, view or placeholder starts.
    allocation: *mut u8,
    state: u32,
    kind: u32,
}

impl Region {
    const fn end(&self) -> *mut u8 {
        self.base.wrapping_add(self.size)
    }
}

/// The region `address` lies in, or the system's error.
fn query(address: *mut u8) -> Result<Region, u32> {
    // SAFETY: an all-zero record is a valid value of this plain C struct.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    let size = size_of::<MEMORY_BASIC_INFORMATION>();
    // SAFETY: `info` is writable for `size` bytes; querying reads no memory
    // of the process.
    let written = unsafe { VirtualQuery(address.cast(), &raw mut info, size) };
    if written == 0 {
        return Err(last_error());
    }
    Ok(Region {
        base: info.BaseAddress.cast(),
        size: info.RegionSize,
        allocation: info.AllocationBase.cast(),
        state: info.State,
        kind: info.Type,
    })
}

/// Bytes from `from` to `to`, which lies at or after it.
fn distance(from: *mut u8, to: *mut u8) -> usize {
    to.addr().saturating_sub(from.addr())
}

/// `VirtualFree` of `len` bytes at `address` with `flags`.
///
/// # Safety
///
/// The range is the reservation's own, and nothing refers to it.
unsafe fn free(address: *mut u8, len: usize, flags: u32) -> Result<(), u32> {
    // SAFETY: the caller's contract.
    check(unsafe { VirtualFree(address.cast(), len, flags) })
}

/// Makes `range` exactly one placeholder: splits off what the
/// placeholders at either end hold beyond it, then coalesces what lies in
/// it. Every step that fails leaves placeholders (reserved address space)
/// where they were; a split that succeeded stays, which changes no
/// granule.
///
/// # Safety
///
/// `range` lies inside one placeholder reservation, and its granules are
/// reserved and changing.
unsafe fn isolate(range: RawRange) -> Result<(), u32> {
    let (start, len) = (range.ptr.as_ptr(), range.len);
    let end = start.wrapping_add(len);
    let first = query(start)?;
    // Only a placeholder holds reserved granules; anything else here is
    // memory a failed change left, which is not split.
    if first.state != MEM_RESERVE {
        return Err(ERROR_INVALID_ADDRESS);
    }
    if first.allocation < start {
        // SAFETY: the bytes before `start` in this placeholder are
        // reserved granules (the reservation's invariant); splitting them
        // off changes none of them.
        unsafe {
            free(
                first.allocation,
                distance(first.allocation, start),
                MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER,
            )
        }?;
    }
    let last = query(end.wrapping_sub(1))?;
    if last.state != MEM_RESERVE {
        return Err(ERROR_INVALID_ADDRESS);
    }
    if last.end() > end {
        // SAFETY: as above, for the bytes after `end`.
        unsafe { free(end, distance(end, last.end()), MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) }?;
    }
    if query(start)?.size < len {
        // Fails, changing nothing, unless every region in the range is a
        // placeholder.
        // SAFETY: the caller's contract.
        unsafe { free(start, len, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) }?;
    }
    Ok(())
}

/// Commits `range` of a reservation, readable and writable
/// (`MEM_COMMIT`): the system charges the memory now, so a shortage fails
/// here. Either kind of commit does the same. In a placeholder reservation
/// the range becomes one placeholder, which committed memory replaces
/// (`MEM_REPLACE_PLACEHOLDER`); memory a failed decommit left there is
/// committed in place.
///
/// # Errors
///
/// The system's error, saying whether the granules are as they were.
///
/// # Safety
///
/// `range` lies inside one reservation, whose granules in it are changing
/// (no reference into them exists, and nothing else changes them).
pub(crate) unsafe fn commit(
    range: RawRange,
    _commit: crate::vm::Commit,
) -> Result<u32, (Error, Moved)> {
    let (start, len) = (range.ptr.as_ptr(), range.len);
    // SAFETY: the caller's contract: the range is the reservation's own.
    let address = unsafe { VirtualAlloc(start.cast(), len, MEM_COMMIT, PAGE_READWRITE) };
    if !address.is_null() {
        return Ok(0);
    }
    let code = last_error();
    let Some(api) = Api::get().filter(|_| code == ERROR_INVALID_ADDRESS) else {
        // Whether a failed commit committed part is not documented.
        return Err((Error::from_win32(code), Moved::Unknown));
    };
    // A placeholder refuses `MEM_COMMIT`, changing nothing.
    // SAFETY: the caller's contract.
    unsafe { isolate(range) }.map_err(|code| (Error::from_win32(code), Moved::Nothing))?;
    // SAFETY: the range is now exactly one placeholder of the reservation.
    let address = unsafe {
        (api.alloc)(
            process(),
            start.cast(),
            len,
            MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER,
            PAGE_READWRITE,
            ptr::null_mut(),
            0,
        )
    };
    // A failed replacement leaves the placeholder.
    if address.is_null() { Err((win32(), Moved::Nothing)) } else { Ok(0) }
}

/// Decommits `range` of a reservation: its pages are freed, and it reads
/// as zero when committed again. In a placeholder reservation each
/// allocation in the range is released back to a placeholder
/// (`MEM_PRESERVE_PLACEHOLDER`), one at a time, since one call takes one
/// allocation; elsewhere `MEM_DECOMMIT`.
///
/// # Errors
///
/// The system's error: as it was if the first release failed, unknown if
/// a later one did.
///
/// # Safety
///
/// As for [`commit`].
pub(crate) unsafe fn decommit(range: RawRange) -> Result<u32, (Error, Moved)> {
    let (start, len) = (range.ptr.as_ptr(), range.len);
    if Api::get().is_none() {
        // SAFETY: the caller's contract.
        return unsafe { free(start, len, MEM_DECOMMIT) }
            .map(|()| 0)
            .map_err(|code| (Error::from_win32(code), Moved::Unknown));
    }
    let end = start.wrapping_add(len);
    let mut at = start;
    while at < end {
        let moved = if at == start { Moved::Nothing } else { Moved::Unknown };
        let region = query(at).map_err(|code| (Error::from_win32(code), moved))?;
        let stop = if region.end() < end { region.end() } else { end };
        // SAFETY: the caller's contract; the piece lies in one allocation.
        unsafe { free(at, distance(at, stop), MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) }
            .map_err(|code| (Error::from_win32(code), moved))?;
        at = stop;
    }
    Ok(0)
}

/// What a failed [`map_file`] left where the granules are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// Reserved, in placeholders.
    Reserved,
    /// Not known.
    #[expect(dead_code, reason = "every failure of a Windows map leaves placeholders")]
    Unknown,
}

/// Maps `range.len` bytes of `file` from `offset`, shared, over `range`
/// of a placeholder reservation: a section of the file
/// (`CreateFileMappingW`), then a view replacing the range's placeholder
/// (`MapViewOfFile3` with `MEM_REPLACE_PLACEHOLDER`). A kernel view is
/// readable and writable, as on Linux; a view for user code has the
/// view's protection. Pages come from the file on first touch, as for
/// any view: nothing is populated.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] without placeholders; otherwise the system's
/// error (`ERROR_ACCESS_DENIED` for a file opened without the access the
/// view needs, `ERROR_ACCESS_DENIED` too for a view past the end of the
/// file). Every failure leaves placeholders.
///
/// # Safety
///
/// As for [`commit`], and the granules are reserved; `file` stays open
/// for the call.
pub(crate) unsafe fn map_file(
    range: RawRange,
    file: std::os::windows::io::BorrowedHandle<'_>,
    offset: u64,
    view: View,
) -> Result<u32, (Error, Left)> {
    use std::os::windows::io::AsRawHandle as _;

    let api = Api::get().ok_or((Error::new(ErrorKind::Unsupported), Left::Reserved))?;
    let protect = match view.protection() {
        Protection::ReadWrite => PAGE_READWRITE,
        Protection::ReadOnly => PAGE_READONLY,
    };
    // SAFETY: the handle is open for the call; a section of the whole file
    // with no name and default security changes nothing.
    let section = unsafe {
        CreateFileMappingW(file.as_raw_handle(), ptr::null(), protect, 0, 0, ptr::null())
    };
    if section.is_null() {
        return Err((win32(), Left::Reserved));
    }
    // SAFETY: the caller's contract.
    let isolated = unsafe { isolate(range) };
    let mapped = isolated.and_then(|()| {
        // SAFETY: the range is exactly one placeholder of the reservation,
        // and `section` is open.
        let address = unsafe {
            (api.map)(
                section,
                process(),
                range.ptr.as_ptr().cast(),
                offset,
                range.len,
                MEM_REPLACE_PLACEHOLDER,
                protect,
                ptr::null_mut(),
                0,
            )
        };
        if address.Value.is_null() { Err(last_error()) } else { Ok(0) }
    });
    // The view keeps the section alive.
    // SAFETY: `section` is the handle just created, closed once.
    unsafe { CloseHandle(section) };
    mapped.map_err(|code| (Error::from_win32(code), Left::Reserved))
}

/// Takes the views in `range` out, restoring their placeholders
/// (`UnmapViewOfFile2` with `MEM_PRESERVE_PLACEHOLDER`). A view is taken
/// out only whole, so every view in the range must lie wholly inside it;
/// that is checked before any is unmapped.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if a view reaches outside the range, with
/// nothing moved; otherwise the system's error, the views' state unknown.
///
/// # Safety
///
/// As for [`commit`], and the granules map files [`map_file`] mapped.
pub(crate) unsafe fn unmap_file(range: RawRange) -> Result<u32, (Error, Moved)> {
    let api = Api::get().ok_or((Error::new(ErrorKind::Unsupported), Moved::Nothing))?;
    let (start, end) = (range.ptr.as_ptr(), range.ptr.as_ptr().wrapping_add(range.len));
    let mut at = start;
    while at < end {
        let region = query(at).map_err(|code| (Error::from_win32(code), Moved::Nothing))?;
        let whole = region.kind == MEM_MAPPED
            && region.allocation == region.base
            && region.base >= start
            && region.end() <= end;
        if !whole {
            return Err((Error::new(ErrorKind::InvalidInput), Moved::Nothing));
        }
        at = region.end();
    }
    at = start;
    while at < end {
        let region = query(at).map_err(|code| (Error::from_win32(code), Moved::Unknown))?;
        let view = MEMORY_MAPPED_VIEW_ADDRESS { Value: region.base.cast() };
        // SAFETY: `region` is a whole view of this range (checked above),
        // which nothing refers to.
        check(unsafe { (api.unmap)(process(), view, MEM_PRESERVE_PLACEHOLDER) })
            .map_err(|code| (Error::from_win32(code), Moved::Unknown))?;
        at = region.end();
    }
    Ok(0)
}

/// Releases every allocation, view and placeholder lying wholly inside
/// `len` bytes at `address`. One that reaches outside stays: a plain
/// reservation is one allocation, released only whole.
///
/// # Safety
///
/// The range is whole pages of one `map_anonymous` or `reserve` call's
/// address space, not released yet, and nothing (no reference, no
/// in-flight operation) uses any of it any more.
pub(crate) unsafe fn release(address: NonNull<u8>, len: usize) -> Result<(), Error> {
    let (start, end) = (address.as_ptr(), address.as_ptr().wrapping_add(len));
    let mut at = start;
    let mut failed = None;
    while at < end {
        let region = query(at).map_err(Error::from_win32)?;
        // Where this allocation ends: regions of one allocation follow one
        // another.
        let mut stop = region.end();
        while let Ok(next) = query(stop)
            && next.allocation == region.allocation
            && next.state != windows_sys::Win32::System::Memory::MEM_FREE
        {
            stop = next.end();
        }
        let inside = region.allocation >= start && stop <= end;
        if inside && region.state != windows_sys::Win32::System::Memory::MEM_FREE {
            let released = if region.kind == MEM_MAPPED {
                let view = MEMORY_MAPPED_VIEW_ADDRESS { Value: region.allocation.cast() };
                // SAFETY: the whole view lies in the range, unused.
                check(unsafe { UnmapViewOfFile(view) })
            } else {
                // SAFETY: the whole allocation or placeholder lies in the
                // range, unused; `MEM_RELEASE` takes size zero.
                unsafe { free(region.allocation, 0, MEM_RELEASE) }
            };
            if let Err(code) = released {
                failed = Some(Error::from_win32(code));
            }
        }
        at = stop;
    }
    failed.map_or(Ok(()), Err)
}
