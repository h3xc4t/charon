//! Operations performed directly with syscalls on Unix: by blocking-pool
//! workers, and by readiness drivers once a descriptor is ready.
#![allow(
    unsafe_code,
    reason = "reads and writes in-flight memory for the pool and readiness drivers"
)]

#[cfg(event_ports)]
mod attributes;
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
mod bsd;
#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
pub(crate) mod message;
#[cfg(event_ports)]
use attributes::{fgetxattr, fsetxattr};
#[cfg(event_ports)]
pub(crate) use attributes::{getxattr, setxattr};
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
use bsd::{fgetxattr, fsetxattr};
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
pub(crate) use bsd::{getxattr, setxattr, validate_get};
#[cfg(target_os = "redox")]
pub(super) mod redox;
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) mod spawn;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) mod tls;

use core::ffi::CStr;
use core::ptr::NonNull;
use std::os::fd::BorrowedFd;

use rustix::fs::FileType;
use rustix::io::Errno;

#[cfg(any(target_os = "linux", kqueue, event_ports))]
use super::{Attempt, Ready};
use super::{Direction, Moved, RawBuf, RawBufs, RawRange, Request, Target};
use crate::error::{Error, ErrorKind};
#[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd"))]
use crate::op::Allocation;
#[cfg(target_os = "linux")]
use crate::op::SerialEvents;
use crate::op::Symlinks;
use crate::op::{Disposition, FileAccess, Metadata, SocketDomain, SocketType, UnlinkKind};
#[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports))]
use crate::op::{FileKind, Timestamp};
#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
use crate::op::{PollEvents, PollInterest};
use crate::path::MetadataBuf;
use crate::resource::ResourceKind;
use crate::slab::PageSize;

/// The protection an inaccessible reservation maps with: none, and on
/// NetBSD read and write as its `PaX` `MPROTECT` ceiling (`PROT_MPROTECT` in
/// `sys/mman.h`), without which a later commit's `mprotect` fails `EACCES`.
const fn reserved_protection() -> rustix::mm::ProtFlags {
    core::cfg_select! {
        target_os = "netbsd" => rustix::mm::ProtFlags::from_bits_retain(
            (rustix::mm::ProtFlags::READ.bits() | rustix::mm::ProtFlags::WRITE.bits()) << 3,
        ),
        _ => rustix::mm::ProtFlags::empty(),
    }
}

/// Maps `len` zeroed, private, readable and writable bytes for a slab.
pub(crate) fn map_anonymous(len: usize, pages: PageSize) -> Result<NonNull<u8>, Error> {
    use rustix::mm::{MapFlags, ProtFlags};
    #[cfg(target_os = "freebsd")]
    if pages != PageSize::Base {
        return freebsd_largepage(len, pages);
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    if pages == PageSize::Huge {
        return apple_superpage(len);
    }
    let flags = match pages {
        PageSize::Base => MapFlags::PRIVATE,
        #[cfg(target_os = "linux")]
        PageSize::Huge => MapFlags::PRIVATE | MapFlags::HUGETLB | MapFlags::HUGE_2MB,
        #[cfg(target_os = "linux")]
        PageSize::Giant => MapFlags::PRIVATE | MapFlags::HUGETLB | MapFlags::HUGE_1GB,
        // Huge pages need an explicit request on these systems that this
        // crate does not make yet.
        #[cfg(not(target_os = "linux"))]
        PageSize::Huge | PageSize::Giant => return Err(Error::new(ErrorKind::Unsupported)),
    };
    // SAFETY: a new anonymous mapping at an address the kernel chooses
    // replaces nothing that exists.
    let address = unsafe {
        rustix::mm::mmap_anonymous(
            core::ptr::null_mut(),
            len,
            ProtFlags::READ | ProtFlags::WRITE,
            flags,
        )
    }?;
    NonNull::new(address.cast()).ok_or(Error::new(ErrorKind::Other))
}

#[cfg(target_os = "freebsd")]
fn freebsd_largepage(len: usize, pages: PageSize) -> Result<NonNull<u8>, Error> {
    use rustix::mm::{MapFlags, ProtFlags};
    use std::os::fd::FromRawFd;
    // SAFETY: null with zero entries requests the supported page-size count.
    let count = unsafe { libc::getpagesizes(core::ptr::null_mut(), 0) };
    if count <= 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let capacity = usize::try_from(count).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let mut sizes = crate::fallible::boxed_slice(capacity, |_| 0_usize)?;
    // SAFETY: sizes has room for count usize entries.
    let actual = unsafe { libc::getpagesizes(sizes.as_mut_ptr(), count) };
    let actual = usize::try_from(actual).map_err(|_| Error::new(ErrorKind::Other))?;
    let index = sizes
        .iter()
        .take(actual)
        .position(|&size| size == pages.bytes())
        .and_then(|index| i32::try_from(index).ok())
        .ok_or(Error::new(ErrorKind::Unsupported))?;
    // SAFETY: SHM_ANON requests a fresh, unnamed object with an atomic close-on-exec fd.
    let raw = unsafe {
        libc::shm_create_largepage(
            libc::SHM_ANON,
            libc::O_RDWR,
            index,
            libc::SHM_LARGEPAGE_ALLOC_NOWAIT,
            0,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the successful call transfers a new descriptor.
    let file = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let size = u64::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    rustix::fs::ftruncate(&file, size)?;
    // SAFETY: a fresh unnamed file is exclusively owned and the OS chooses a new mapping.
    let address = unsafe {
        rustix::mm::mmap(
            core::ptr::null_mut(),
            len,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::SHARED,
            &file,
            0,
        )
    }?;
    // The shared object must not reach a forked child: the slab promises
    // that only its slices touch the memory.
    // SAFETY: address and len name the fresh mapping made above.
    if unsafe { libc::minherit(address, len, libc::INHERIT_NONE) } != 0 {
        let error = std::io::Error::last_os_error().into();
        // SAFETY: the unused mapping is still owned by this function.
        unsafe { rustix::mm::munmap(address, len) }.ok();
        return Err(error);
    }
    NonNull::new(address.cast()).ok_or(Error::new(ErrorKind::Other))
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[expect(deprecated, reason = "libc's XNU superpage flag matches mach/vm_statistics.h")]
fn apple_superpage(len: usize) -> Result<NonNull<u8>, Error> {
    // SAFETY: XNU accepts the superpage flags in the fd argument of an
    // anonymous mapping; the OS chooses a new exclusive address range.
    let address = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANON | libc::MAP_PRIVATE,
            libc::VM_FLAGS_SUPERPAGE_SIZE_2MB,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }
    NonNull::new(address.cast()).ok_or(Error::new(ErrorKind::Other))
}

/// Maps an anonymous slab and binds future allocation to a single NUMA node.
#[cfg(target_os = "linux")]
pub(crate) fn map_anonymous_on_node(
    len: usize,
    pages: PageSize,
    node: u32,
) -> Result<NonNull<u8>, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let bit = usize::try_from(node).map_err(|_| invalid())?;
    // The kernel's nodemask decoder subtracts one from maxnode.
    let maxnode = bit.checked_add(2).ok_or_else(invalid)?;
    // Linux limits the nodemask supplied to mbind to one page of bits.
    if maxnode > page_size().checked_mul(8).ok_or_else(invalid)? {
        return Err(invalid());
    }
    let bits = usize::try_from(libc::c_ulong::BITS).map_err(|_| invalid())?;
    let mut mask: Box<[libc::c_ulong]> =
        crate::fallible::boxed_slice(maxnode.div_ceil(bits), |_| 0)?;
    let word = bit.checked_div(bits).ok_or_else(invalid)?;
    let shift = u32::try_from(bit.checked_rem(bits).ok_or_else(invalid)?).map_err(|_| invalid())?;
    let one: libc::c_ulong = 1;
    *mask.get_mut(word).ok_or_else(invalid)? = one.checked_shl(shift).ok_or_else(invalid)?;
    // A hugetlb mapping reserves from the global pool, not the node; only
    // populating after binding turns a node shortage into an error here
    // rather than SIGBUS on first touch.
    let explicit = pages != PageSize::Base;
    if explicit && !populates() {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let address = map_anonymous(len, pages)?;
    // SAFETY: address and length name a fresh mapping; mask contains maxnode bits.
    let result = unsafe {
        libc::syscall(
            libc::SYS_mbind,
            address.as_ptr(),
            len,
            libc::MPOL_BIND,
            mask.as_ptr(),
            maxnode,
            0_u32,
        )
    };
    if result < 0 {
        let error = std::io::Error::last_os_error().into();
        // SAFETY: the unused mapping is still owned by this function.
        unsafe { unmap(address, len) }.ok();
        return Err(error);
    }
    if explicit {
        // SAFETY: the fresh mapping is owned here; populating writes no byte.
        let populated = unsafe {
            rustix::mm::madvise(
                address.as_ptr().cast(),
                len,
                rustix::mm::Advice::LinuxPopulateWrite,
            )
        };
        if let Err(errno) = populated {
            // `EFAULT` is the fault that would have been SIGBUS: no free
            // huge page on the node.
            let error = if errno == Errno::FAULT {
                Error::with_os_code(ErrorKind::OutOfMemory, errno.raw_os_error())
            } else {
                errno.into()
            };
            // SAFETY: the unused mapping is still owned by this function.
            unsafe { unmap(address, len) }.ok();
            return Err(error);
        }
    }
    Ok(address)
}

/// The system's page size.
pub(crate) fn page_size() -> usize {
    rustix::param::page_size()
}

/// Whether the kernel knows `MADV_POPULATE_WRITE` (Linux 5.14). The
/// kernel checks the advice before the range, so a call for zero bytes
/// answers without touching memory
/// (`zero_length_advice_is_still_checked`).
#[cfg(target_os = "linux")]
pub(crate) fn populates() -> bool {
    let address = core::ptr::without_provenance_mut(page_size());
    // SAFETY: a range of zero bytes covers no memory.
    unsafe { rustix::mm::madvise(address, 0, rustix::mm::Advice::LinuxPopulateWrite) }.is_ok()
}

/// Reserves `len` bytes of private address space with no access, for a
/// [`Reservation`](crate::vm::Reservation). Not `MAP_NORESERVE`: under
/// strict overcommit, making it writable then charges the memory, so a
/// commit fails up front (read from the kernel source, not tested; Q6).
pub(crate) fn reserve(len: usize) -> Result<NonNull<u8>, Error> {
    use rustix::mm::MapFlags;
    // SAFETY: a new anonymous mapping at an address the kernel chooses
    // replaces nothing that exists.
    let address = unsafe {
        rustix::mm::mmap_anonymous(
            core::ptr::null_mut(),
            len,
            reserved_protection(),
            MapFlags::PRIVATE,
        )
    }?;
    let base = NonNull::new(address.cast()).ok_or(Error::new(ErrorKind::Other))?;
    // Named after itself, so a failed map can tell its granules intact.
    // `EINVAL`: a kernel that names no mapping, where
    // the pool maps only with Q7 (`names`).
    #[cfg(target_os = "linux")]
    if let Err(errno) = name(RawRange { ptr: base, len, tag: super::Tag::of(base) })
        && errno != Errno::INVAL
    {
        // SAFETY: the mapping just made, which nothing refers to.
        unsafe { unmap(base, len) }.ok();
        return Err(errno.into());
    }
    Ok(base)
}

/// Names the mappings in `range` after its reservation
/// (`PR_SET_VMA_ANON_NAME`, Linux 5.17 with `CONFIG_ANON_VMA_NAME`;
/// `EINVAL` without), through `libc`, since `rustix` takes the range as a
/// slice, which no-access memory must never become. Names are copied when
/// a mapping splits, so commits keep them; a mapping made over the range
/// later (`MAP_FIXED`) has none until named again.
#[cfg(target_os = "linux")]
fn name(range: RawRange) -> Result<(), Errno> {
    let name = range.tag.name();
    let option = libc::c_ulong::from(libc::PR_SET_VMA_ANON_NAME.cast_unsigned());
    // SAFETY: the kernel reads the nul-terminated name, which lives
    // across the call, and changes only what the mappings in the range
    // are called: no byte, access or mapping.
    let named = unsafe {
        libc::prctl(
            libc::PR_SET_VMA,
            option,
            range.ptr.as_ptr().cast::<core::ffi::c_void>(),
            range.len,
            name.as_ptr(),
        )
    };
    if named == 0 {
        return Ok(());
    }
    let code = std::io::Error::last_os_error().raw_os_error();
    Err(Errno::from_raw_os_error(code.unwrap_or(libc::EIO)))
}

/// Whether reservations can be named and their names read back: a page
/// is reserved, named, and found intact in `/proc/self/maps`, so a
/// kernel without names, or a `/proc` that is missing or reads
/// otherwise, says no. Probed once per pool, never under Miri.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn names() -> bool {
    let page = page_size();
    let Ok(base) = reserve(page) else { return false };
    let range = RawRange { ptr: base, len: page, tag: super::Tag::of(base) };
    let named = name(range).is_ok() && intact(range);
    // SAFETY: the page just reserved, which nothing refers to.
    unsafe { unmap(base, page) }.ok();
    named
}

/// Whether `range` is still wholly reserved by its own reservation, as
/// `/proc/self/maps` shows it ([`Cover`](super::maps::Cover)). Called
/// where a limit may have refused new mappings, so it allocates nothing:
/// the file is read through a buffer on the stack, a line at a time.
/// `false` for anything it cannot read.
#[cfg(target_os = "linux")]
fn intact(range: RawRange) -> bool {
    use rustix::fs::{Mode, OFlags};
    /// Longer than any line: a path (`PATH_MAX`, 4096) and the fields.
    const ROOM: usize = 8192;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    let Ok(maps) = rustix::fs::open(c"/proc/self/maps", flags, Mode::empty()) else {
        return false;
    };
    let start = range.ptr.addr().get();
    let Some(end) = start.checked_add(range.len) else { return false };
    let mut cover = super::maps::Cover::new(start, end, range.tag);
    let mut buffer = [0_u8; ROOM];
    // Bytes of an unfinished line at the start of `buffer`.
    let mut held = 0_usize;
    loop {
        let Some(free) = buffer.get_mut(held..).filter(|free| !free.is_empty()) else {
            return false;
        };
        let read = match rustix::io::read(&maps, free) {
            Ok(0) => break,
            Ok(read) => read,
            Err(Errno::INTR) => continue,
            Err(_) => return false,
        };
        let Some(filled) = held.checked_add(read) else { return false };
        let Some(data) = buffer.get(..filled) else { return false };
        let mut done = 0_usize;
        for line in data.split_inclusive(|&byte| byte == b'\n') {
            let Some(line) = line.strip_suffix(b"\n") else { break };
            cover.line(line);
            done = done.saturating_add(line.len()).saturating_add(1);
        }
        buffer.copy_within(done..filled, 0);
        held = filled.saturating_sub(done);
    }
    if let Some(last) = buffer.get(..held).filter(|last| !last.is_empty()) {
        cover.line(last);
    }
    cover.intact()
}

/// Makes `range` of a reservation readable and writable and, for
/// [`Commit::Populate`](crate::vm::Commit::Populate), maps every page now
/// (`MADV_POPULATE_WRITE`, Linux 5.14), so a shortage fails here rather
/// than on first touch. A failed commit takes the access back and frees
/// what it mapped: [`Moved::Nothing`] if that worked, the granules as
/// they were, [`Moved::Unknown`] if not.
///
/// # Errors
///
/// The system's error; [`ErrorKind::LimitReached`] for `ENOMEM` from
/// allowing access, undone; [`ErrorKind::Unsupported`]
/// where populating is not available (before Linux 5.14, and on other
/// systems).
///
/// # Safety
///
/// `range` lies inside one reservation, whose granules in it are changing
/// (no reference into them exists, and nothing else changes them).
pub(crate) unsafe fn commit(
    range: RawRange,
    commit: crate::vm::Commit,
) -> Result<u32, (Error, Moved)> {
    use rustix::mm::MprotectFlags;
    #[cfg(not(target_os = "linux"))]
    if matches!(commit, crate::vm::Commit::Populate) {
        return Err((Error::new(ErrorKind::Unsupported), Moved::Nothing));
    }
    let (ptr, len) = (range.ptr.as_ptr().cast(), range.len);
    // SAFETY: the caller's contract: the range is the reservation's own,
    // and nothing refers to it.
    let allowed =
        unsafe { rustix::mm::mprotect(ptr, len, MprotectFlags::READ | MprotectFlags::WRITE) };
    if let Err(errno) = allowed {
        // `mprotect` changes the range's mappings one at a time, and may
        // stop at one (a split refused at the limit of mappings, the data
        // limit, `RLIMIT_DATA`) after changing others. Taking the access
        // away from the whole range again undoes them; none was touched,
        // so no page came. `ENOMEM` is a limit, or the kernel's memory:
        // the `errno` cannot say which.
        // SAFETY: as above.
        let undone = unsafe { rustix::mm::mprotect(ptr, len, MprotectFlags::empty()) };
        return Err(match undone {
            Ok(()) => (limited(errno), Moved::Nothing),
            Err(_) => (errno.into(), Moved::Unknown),
        });
    }
    #[cfg(target_os = "linux")]
    if matches!(commit, crate::vm::Commit::Populate) {
        use rustix::mm::Advice;
        // SAFETY: as above; populating writes no byte.
        let populated = unsafe { rustix::mm::madvise(ptr, len, Advice::LinuxPopulateWrite) };
        if let Err(errno) = populated {
            // SAFETY: as above.
            let moved = match unsafe { decommit(range) } {
                Ok(_) => Moved::Nothing,
                Err(_) => Moved::Unknown,
            };
            // `EINVAL` for an advice the kernel does not know.
            let error = if errno == Errno::INVAL {
                Error::with_os_code(ErrorKind::Unsupported, errno.raw_os_error())
            } else {
                errno.into()
            };
            return Err((error, moved));
        }
    }
    Ok(0)
}

/// Takes `range` of a reservation's access away, then frees its pages
/// (`MADV_DONTNEED`), so it reads as zero when committed again. Linux
/// only: elsewhere `MADV_DONTNEED` is a hint that may keep the pages.
/// A failure to take the access away gives it back, the pages untouched:
/// [`Moved::Nothing`] if that worked, [`Moved::Unknown`] if not, or once
/// the pages may be partly freed.
///
/// # Errors
///
/// The system's error; [`ErrorKind::LimitReached`] for `ENOMEM` from
/// taking the access away, undone.
///
/// # Safety
///
/// As for [`commit`].
#[cfg(target_os = "linux")]
pub(crate) unsafe fn decommit(range: RawRange) -> Result<u32, (Error, Moved)> {
    use rustix::mm::{Advice, MprotectFlags};
    let (ptr, len) = (range.ptr.as_ptr().cast(), range.len);
    // SAFETY: the caller's contract.
    let taken = unsafe { rustix::mm::mprotect(ptr, len, MprotectFlags::empty()) };
    if let Err(errno) = taken {
        // As for a commit, the other way: no page was freed yet.
        // SAFETY: the caller's contract.
        let undone =
            unsafe { rustix::mm::mprotect(ptr, len, MprotectFlags::READ | MprotectFlags::WRITE) };
        return Err(match undone {
            Ok(()) => (limited(errno), Moved::Nothing),
            Err(_) => (errno.into(), Moved::Unknown),
        });
    }
    // SAFETY: the caller's contract; nothing can read the range now.
    let freed = unsafe { rustix::mm::madvise(ptr, len, Advice::LinuxDontNeed) };
    freed.map_err(|errno| (errno.into(), Moved::Unknown))?;
    Ok(0)
}

/// Replaces committed granules with an anonymous no-access mapping.
///
/// # Errors
///
/// A failed fixed replacement may have removed the old mapping.
///
/// # Safety
///
/// The caller owns the entire range, and its granules are marked
/// changing. No references into the old mapping exist.
#[cfg(any(kqueue, target_os = "redox", event_ports))]
pub(crate) unsafe fn decommit(range: RawRange) -> Result<u32, (Error, Moved)> {
    // SAFETY: the caller owns the changing range exclusively.
    unsafe { replace_with_reservation(range) }.map_err(|error| (error, Moved::Unknown))
}

/// As for `decommit`, for a range mapped from a file. A view wired by
/// [`map_file`] is unwired first; one never wired makes `munlock` fail,
/// which changes nothing.
#[cfg(any(kqueue, event_ports))]
pub(crate) unsafe fn unmap_file(range: RawRange) -> Result<u32, Error> {
    // SAFETY: the range is the reservation's own; unwiring keeps the
    // mapping.
    unsafe { rustix::mm::munlock(range.ptr.as_ptr().cast(), range.len) }.ok();
    // SAFETY: the caller owns the changing range exclusively.
    unsafe { replace_with_reservation(range) }
}

#[cfg(any(kqueue, target_os = "redox", event_ports))]
unsafe fn replace_with_reservation(range: RawRange) -> Result<u32, Error> {
    use rustix::mm::MapFlags;

    // SAFETY: the caller owns the aligned range exclusively while it changes.
    unsafe {
        rustix::mm::mmap_anonymous(
            range.ptr.as_ptr().cast(),
            range.len,
            reserved_protection(),
            MapFlags::FIXED | MapFlags::PRIVATE,
        )
    }
    .map(|_| 0)
    .map_err(Error::from)
}

/// What a failed [`map_file`] or [`unmap_file`] left where the granules
/// are.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// Reserved again, as [`reserve`] left it: no access, nothing else
    /// mapped there.
    Reserved,
    /// Not known: a hole, part of the old mapping, or someone else's.
    Unknown,
}

/// Maps `range.len` bytes of `fd` from `offset`, shared, as `view` says,
/// over `range` of a reservation. The file is mapped where the
/// kernel chooses first, so every refusal of the file (`EACCES` for one
/// opened read-only, `ENODEV` for one that cannot be mapped) leaves the
/// range untouched; a view for user code is populated there too
/// (`MADV_POPULATE_READ`, Linux 5.14; [`ErrorKind::Unsupported`] before),
/// so a hole in the file cannot fail a later load. Never for writing:
/// that would allocate the file's holes and change its modification
/// time, which a failure could not undo. Then the mapping is
/// moved onto the range
/// (`mremap(2)` with `MREMAP_FIXED`). If the move fails, the range may
/// have been unmapped, so it is reserved again ([`reserve_again`]).
///
/// # Errors
///
/// The system's error, with what it left in the range.
///
/// # Safety
///
/// As for [`commit`]: `range` lies inside one reservation, whose granules
/// in it are reserved and changing (nothing refers to them, and nothing
/// else changes them).
#[cfg(target_os = "linux")]
pub(crate) unsafe fn map_file(
    range: RawRange,
    fd: BorrowedFd<'_>,
    offset: u64,
    view: crate::vm::View,
) -> Result<u32, (Error, Left)> {
    use rustix::mm::{MapFlags, MremapFlags, ProtFlags};
    let (target, len) = (range.ptr.as_ptr().cast(), range.len);
    let access = match view.protection() {
        crate::buf::Protection::ReadWrite => ProtFlags::READ | ProtFlags::WRITE,
        crate::buf::Protection::ReadOnly => ProtFlags::READ,
    };
    let flags = match view {
        crate::vm::View::Dax => MapFlags::SHARED_VALIDATE | MapFlags::SYNC,
        crate::vm::View::Kernel(_) | crate::vm::View::Cpu(_) => MapFlags::SHARED,
    };
    // SAFETY: a new mapping at an address the kernel chooses replaces
    // nothing that exists.
    let mapped = unsafe { rustix::mm::mmap(core::ptr::null_mut(), len, access, flags, fd, offset) };
    // Nothing moved yet. `ENOMEM` here is the limit of mappings (or of
    // address space), not memory: a shared file mapping charges none.
    let temporary = mapped.map_err(|errno| (limited(errno), Left::Reserved))?;
    if matches!(view, crate::vm::View::Cpu(_)) {
        // A view for user code promises loads that never fault for want
        // of memory: a hole in the file gets its page now, so a shortage
        // fails here, while the range is still untouched.
        // SAFETY: `temporary` is the mapping just made, which nothing
        // refers to; populating writes no byte.
        let populated =
            unsafe { rustix::mm::madvise(temporary, len, rustix::mm::Advice::LinuxPopulateRead) };
        if let Err(errno) = populated {
            // SAFETY: as above.
            unsafe { rustix::mm::munmap(temporary, len) }.ok();
            // `EINVAL` for an advice the kernel does not know (before
            // 5.14), or a mapping of device memory (`VM_IO`, `VM_PFNMAP`).
            let error = if errno == Errno::INVAL {
                Error::with_os_code(ErrorKind::Unsupported, errno.raw_os_error())
            } else {
                errno.into()
            };
            return Err((error, Left::Reserved));
        }
    }
    // SAFETY: `temporary` is the mapping just made, which nothing refers
    // to; the range is the reservation's own and nothing refers to it
    // (the caller's contract). `MREMAP_FIXED` moves the mapping exactly
    // there or fails.
    let moved =
        unsafe { rustix::mm::mremap_fixed(temporary, len, len, MremapFlags::MAYMOVE, target) };
    let Err(errno) = moved else { return Ok(0) };
    // A failed move leaves the mapping where it was. Failing to unmap it
    // leaks address space the reservation never owned, which is harmless.
    // Unmapped first, so the check below has a mapping to spare.
    // SAFETY: the temporary mapping is still ours alone.
    unsafe { rustix::mm::munmap(temporary, len) }.ok();
    // At the limit of mappings, `mremap` refuses before it unmaps the
    // range; `ENOMEM` also stands for a failure after, so the range is
    // looked at: still wholly ours, the move changed nothing.
    if errno == Errno::NOMEM && intact(range) {
        return Err((limited(errno), Left::Reserved));
    }
    // SAFETY: the caller's contract.
    Err((errno.into(), unsafe { reserve_again(range) }))
}

/// Checks the predictable refusals for a fixed shared file mapping.
#[cfg(any(kqueue, event_ports))]
pub(crate) fn fixed_file_mapping(
    fd: BorrowedFd<'_>,
    protection: crate::buf::Protection,
) -> Result<bool, Error> {
    use rustix::fs::OFlags;
    if FileType::from_raw_mode(rustix::fs::fstat(fd)?.st_mode) != FileType::RegularFile {
        return Ok(false);
    }
    let access = rustix::fs::fcntl_getfl(fd)? & OFlags::RWMODE;
    let allowed = match protection {
        crate::buf::Protection::ReadWrite => access == OFlags::RDWR,
        crate::buf::Protection::ReadOnly => access != OFlags::WRONLY,
    };
    allowed.ok_or(Errno::ACCESS)?;
    Ok(true)
}

/// Maps a regular file into a range by fixed replacement: readable and
/// writable for a kernel view; for a view user code loads from, with the
/// view's protection and every page wired (`mlock(2)`), so no load faults
/// for want of memory. `mlock` reports a shortage at the call
/// (`RLIMIT_MEMLOCK`, `vm.max_user_wired`, `EPERM` where unprivileged
/// wiring is off), and the range is reserved again.
///
/// # Errors
///
/// The system's error, with what it left: a failed replacement leaves the
/// range unknown (Q7); a refused wiring leaves it reserved, as
/// [`ErrorKind::LimitReached`] for `ENOMEM` and `EAGAIN`, unless
/// reserving it again failed too.
///
/// # Safety
///
/// The caller owns the aligned reservation span while it changes. No
/// references into the range exist. The checked offset and held
/// descriptor remain valid throughout the call.
#[cfg(any(kqueue, event_ports))]
pub(crate) unsafe fn map_file(
    range: RawRange,
    fd: BorrowedFd<'_>,
    offset: u64,
    view: crate::vm::View,
) -> Result<u32, (Error, Left)> {
    use rustix::mm::{MapFlags, ProtFlags};
    let access = match view.protection() {
        crate::buf::Protection::ReadWrite => ProtFlags::READ | ProtFlags::WRITE,
        crate::buf::Protection::ReadOnly => ProtFlags::READ,
    };
    let (target, len) = (range.ptr.as_ptr().cast(), range.len);
    // SAFETY: the caller owns the entire span and no view into it is live.
    unsafe {
        rustix::mm::mmap(target, len, access, MapFlags::FIXED | MapFlags::SHARED, fd, offset)
    }
    .map_err(|errno| (errno.into(), Left::Unknown))?;
    if matches!(view, crate::vm::View::Kernel(_)) {
        return Ok(0);
    }
    // SAFETY: the mapping just made, which nothing refers to; wiring
    // faults its pages in and writes no byte.
    let Err(errno) = (unsafe { rustix::mm::mlock(target, len) }) else { return Ok(0) };
    let error = if matches!(errno, Errno::NOMEM | Errno::AGAIN) {
        Error::with_os_code(ErrorKind::LimitReached, errno.raw_os_error())
    } else {
        errno.into()
    };
    // `mlock` may wire part before it fails; replacing the mapping drops
    // that wiring with it.
    // SAFETY: the caller's contract; the file's mapping is ours alone.
    match unsafe { replace_with_reservation(range) } {
        Ok(_) => Err((error, Left::Reserved)),
        Err(_) => Err((error, Left::Unknown)),
    }
}

/// The error of a change of mappings that changed nothing: `ENOMEM` as
/// [`ErrorKind::LimitReached`], keeping the code.
fn limited(errno: Errno) -> Error {
    if errno == Errno::NOMEM {
        Error::with_os_code(ErrorKind::LimitReached, errno.raw_os_error())
    } else {
        errno.into()
    }
}

/// Takes the file's mapping out of `range`, reserving it again: an
/// anonymous mapping with no access over it (`MAP_FIXED`), as [`reserve`]
/// makes. If that fails, the range is reserved again where nothing is
/// mapped ([`reserve_again`]); only if that fails too is its state
/// unknown.
///
/// # Errors
///
/// The system's error, when the range's state is unknown.
///
/// # Safety
///
/// As for [`map_file`], but the granules map a file that [`map_file`]
/// mapped, and nothing refers to them.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn unmap_file(range: RawRange) -> Result<u32, Error> {
    use rustix::mm::MapFlags;
    let (target, len) = (range.ptr.as_ptr().cast(), range.len);
    let flags = MapFlags::PRIVATE | MapFlags::FIXED;
    // SAFETY: the caller's contract: the range is the reservation's own,
    // nothing refers to it, and only the file's mapping is replaced.
    // `MAP_FIXED` maps exactly there or fails.
    let replaced = unsafe { rustix::mm::mmap_anonymous(target, len, reserved_protection(), flags) };
    let Err(errno) = replaced else {
        // A new mapping, so named again. Unnamed, the granules still
        // work; a later map of them failing at the limit cannot tell
        // them intact and loses them (`docs/quirks.md`, Q7).
        name(range).ok();
        return Ok(0);
    };
    // SAFETY: the caller's contract.
    match unsafe { reserve_again(range) } {
        Left::Reserved => Ok(0),
        Left::Unknown => Err(errno.into()),
    }
}

/// Reserves `range` again after a change failed, without replacing
/// anything (`MAP_FIXED_NOREPLACE`, Linux 4.17; an older kernel takes the
/// address as a hint): [`Left::Reserved`] if the whole range was free and
/// is reserved now, [`Left::Unknown`] if anything is mapped in it, which
/// stays as it is.
///
/// # Safety
///
/// `range` lies inside one reservation, whose granules in it are
/// changing, so nothing refers to them.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn reserve_again(range: RawRange) -> Left {
    use rustix::mm::MapFlags;
    let (target, len) = (range.ptr.as_ptr().cast(), range.len);
    let flags = MapFlags::PRIVATE | MapFlags::FIXED_NOREPLACE;
    // SAFETY: `MAP_FIXED_NOREPLACE` (or a hint) replaces nothing.
    let mapped = unsafe { rustix::mm::mmap_anonymous(target, len, reserved_protection(), flags) };
    let Ok(address) = mapped else { return Left::Unknown };
    if address == target {
        // As in `unmap_file`.
        name(range).ok();
        return Left::Reserved;
    }
    // A kernel without the flag mapped elsewhere: undo that.
    // SAFETY: the mapping just made, which nothing refers to.
    unsafe { rustix::mm::munmap(address, len) }.ok();
    Left::Unknown
}

/// Unmaps what [`map_anonymous`] mapped or [`reserve`] reserved.
///
/// # Safety
///
/// `address` and `len` are what one `map_anonymous` or `reserve` call
/// returned and was given, or a page-aligned range inside it (a
/// reservation releases what it can when some granules must stay), that
/// range is not unmapped yet, and nothing (no reference, no in-flight
/// operation) uses it any more.
pub(crate) unsafe fn unmap(address: NonNull<u8>, len: usize) -> Result<(), Error> {
    // SAFETY: the caller's contract.
    unsafe { rustix::mm::munmap(address.as_ptr().cast(), len) }?;
    Ok(())
}

/// Whether `fd` is a regular file, the only kind `copy_file_range(2)`
/// takes.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) fn is_regular_file(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let file_type = FileType::from_raw_mode(rustix::fs::fstat(fd)?.st_mode);
    Ok(file_type == FileType::RegularFile)
}

/// Peer-controlled descriptor types eligible for the waiting pool.
pub(crate) fn pool_wait_descriptor(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let file_type = FileType::from_raw_mode(rustix::fs::fstat(fd)?.st_mode);
    Ok(matches!(file_type, FileType::Fifo | FileType::Socket | FileType::CharacterDevice))
}

/// Checks that `fd` is a `memfd` a read-only view may map up to `end`:
/// sealed against writing and shrinking (`F_SEAL_WRITE`,
/// `F_SEAL_SHRINK`; `F_SEAL_FUTURE_WRITE` alone leaves writable mappings
/// made before it), and at least `end` bytes long. Seals are never
/// removed and a file sealed against shrinking only grows, so what this
/// checks stays true. The seals are read first, so the size read after
/// them cannot shrink in between.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `fd` is not a `memfd` (`EINVAL`), lacks
/// either seal, or is shorter than `end`; otherwise the system's error.
#[cfg(target_os = "linux")]
pub(crate) fn sealed_for_reading(fd: BorrowedFd<'_>, end: u64) -> Result<(), Error> {
    use rustix::fs::SealFlags;
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let seals = match rustix::fs::fcntl_get_seals(fd) {
        Ok(seals) => seals,
        Err(Errno::INVAL) => return Err(invalid()),
        Err(errno) => return Err(errno.into()),
    };
    seals.contains(SealFlags::WRITE | SealFlags::SHRINK).ok_or(invalid())?;
    let size = rustix::fs::fstat(fd)?.st_size;
    if u64::try_from(size).is_ok_and(|size| size >= end) { Ok(()) } else { Err(invalid()) }
}

/// Whether `fd` is a regular file that reaches `end`: the check a view
/// on the caller's word needs, whose word keeps it so. A block device
/// reports no length here, so it is refused.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if it is not, or the system's error from
/// `fstat`.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn reaches(fd: BorrowedFd<'_>, end: u64) -> Result<(), Error> {
    let stat = rustix::fs::fstat(fd)?;
    let regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
    if regular && u64::try_from(stat.st_size).is_ok_and(|size| size >= end) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidInput))
    }
}

/// See the Linux version: nothing is mapped here.
#[cfg(not(any(target_os = "linux", kqueue, event_ports)))]
pub(crate) const fn reaches(_fd: BorrowedFd<'_>, _end: u64) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// See the Linux version: nothing is mapped here.
#[cfg(not(target_os = "linux"))]
pub(crate) const fn sealed_for_reading(_fd: BorrowedFd<'_>, _end: u64) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// Whether `fd` refers to storage, where a read or write ends in bounded
/// time: a regular file or a block device. Everything else (pipes, sockets,
/// terminals) can block indefinitely.
pub(crate) fn is_disk(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let file_type = FileType::from_raw_mode(rustix::fs::fstat(fd)?.st_mode);
    Ok(matches!(file_type, FileType::RegularFile | FileType::BlockDevice))
}

#[cfg(not(no_direct_io))]
fn valid_block_size(candidate: u64) -> Option<usize> {
    let size = usize::try_from(candidate).ok()?;
    (size >= 512 && size.is_power_of_two()).then_some(size)
}

#[cfg(not(no_direct_io))]
fn fallback_direct_align(
    fd: BorrowedFd<'_>,
    stat: &rustix::fs::Stat,
) -> Result<crate::direct::DirectAlign, Error> {
    let from_vfs = rustix::fs::fstatvfs(fd)
        .ok()
        .and_then(|vfs| valid_block_size(vfs.f_frsize).or_else(|| valid_block_size(vfs.f_bsize)));
    let from_stat = u64::try_from(stat.st_blksize).ok().and_then(valid_block_size);
    let block = from_vfs.or(from_stat).unwrap_or_else(|| page_size().max(512));
    crate::direct::DirectAlign::from_usize(block, block, block).map_err(Error::new)
}

/// Probes whether `fd` is in direct I/O mode and returns its alignment rules.
///
/// On Linux, checks `O_DIRECT` via `F_GETFL` on a regular file or block
/// device (excluding Linux `O_DIRECT` packet-mode pipes) and queries
/// `STATX_DIOALIGN`, falling back to `BLKSSZGET` or filesystem block size.
#[cfg(target_os = "linux")]
pub(crate) fn probe_direct(
    fd: BorrowedFd<'_>,
) -> Result<Option<crate::direct::DirectAlign>, Error> {
    use rustix::fs::{AtFlags, OFlags, StatxFlags};
    let flags = rustix::fs::fcntl_getfl(fd)?;
    if !flags.contains(OFlags::DIRECT) {
        return Ok(None);
    }
    let stat = rustix::fs::fstat(fd)?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if !matches!(file_type, FileType::RegularFile | FileType::BlockDevice) {
        return Ok(None);
    }
    if let Ok(stx) = rustix::fs::statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN) {
        let valid = StatxFlags::from_bits_retain(stx.stx_mask);
        if valid.contains(StatxFlags::DIOALIGN)
            && stx.stx_dio_mem_align != 0
            && stx.stx_dio_offset_align != 0
        {
            let mem = crate::num::usize_from(stx.stx_dio_mem_align);
            let off = crate::num::usize_from(stx.stx_dio_offset_align);
            let align =
                crate::direct::DirectAlign::from_usize(mem, off, off).map_err(Error::new)?;
            return Ok(Some(align));
        }
    }
    if file_type == FileType::BlockDevice
        && let Ok(sector) = rustix::fs::ioctl_blksszget(fd)
    {
        let sector = crate::num::usize_from(sector);
        if let Ok(align) = crate::direct::DirectAlign::from_usize(sector, sector, sector) {
            return Ok(Some(align));
        }
    }
    fallback_direct_align(fd, &stat).map(Some)
}

/// See the other versions: OpenBSD, illumos, Solaris and Redox have no direct I/O
/// open mode.
#[cfg(no_direct_io)]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other versions")]
pub(crate) const fn probe_direct(
    _fd: BorrowedFd<'_>,
) -> Result<Option<crate::direct::DirectAlign>, Error> {
    Ok(None)
}

/// Reads the cache mode of this open file description.
#[cfg(all(kqueue, not(target_os = "openbsd")))]
pub(crate) fn probe_direct(
    fd: BorrowedFd<'_>,
) -> Result<Option<crate::direct::DirectAlign>, Error> {
    let flags = rustix::fs::fcntl_getfl(fd)?;
    let direct = core::cfg_select! {
        // XNU bsd/sys/fcntl.h: F_NOCACHE sets FNOCACHE in the file status flags.
        target_vendor = "apple" => rustix::fs::OFlags::from_bits_retain(0x0004_0000),
        _ => direct_open_flag(),
    };
    if !flags.contains(direct) {
        return Ok(None);
    }
    let stat = rustix::fs::fstat(fd)?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if !matches!(file_type, FileType::RegularFile | FileType::BlockDevice) {
        return Ok(None);
    }
    fallback_direct_align(fd, &stat).map(Some)
}

/// Whether `fd` is a character device whose transfers the kernel finishes
/// at once without waiting: Linux `/dev/null` (1:3), `/dev/zero` (1:5) and
/// `/dev/full` (1:7). Device numbers are fixed by the kernel's device list;
/// other systems assign them differently, so nothing qualifies there.
#[cfg(target_os = "linux")]
pub(crate) fn is_inline_device(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let stat = rustix::fs::fstat(fd)?;
    Ok(FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
        && rustix::fs::major(stat.st_rdev) == 1
        && matches!(rustix::fs::minor(stat.st_rdev), 3 | 5 | 7))
}

/// See the Linux version: no device is proven here, so nothing is probed.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Linux version")]
pub(crate) const fn is_inline_device(_fd: BorrowedFd<'_>) -> Result<bool, Error> {
    Ok(false)
}

/// What `fd` is, by `fstat`. Redox's network schemes do not implement it,
/// so there an answer to `SO_TYPE` says that `fd` is a socket.
fn file_type(fd: BorrowedFd<'_>) -> Result<FileType, Error> {
    match rustix::fs::fstat(fd) {
        Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode)),
        #[cfg(target_os = "redox")]
        Err(Errno::OPNOTSUPP) if rustix::net::sockopt::socket_type(fd).is_ok() => {
            Ok(FileType::Socket)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
pub(crate) use message::udp_domain;

/// What carries `fd`'s bytes, by its file type.
///
/// # Errors
///
/// If the type cannot be read.
pub(crate) fn medium(fd: BorrowedFd<'_>) -> Result<super::Medium, Error> {
    Ok(match file_type(fd)? {
        FileType::Socket => super::Medium::Socket,
        FileType::Fifo => super::Medium::Pipe,
        FileType::RegularFile
        | FileType::Directory
        | FileType::Symlink
        | FileType::CharacterDevice
        | FileType::BlockDevice
        | FileType::Unknown => super::Medium::Other,
    })
}

/// What `fd` is, for registration: its file type, then for a
/// socket `SO_TYPE` and the listener flag. macOS reads the flag through
/// `proc_pidfdinfo` because it has no `SO_ACCEPTCONN` socket option.
pub(crate) fn classify(fd: BorrowedFd<'_>) -> Result<ResourceKind, Error> {
    match file_type(fd)? {
        FileType::RegularFile | FileType::BlockDevice => Ok(ResourceKind::Seekable),
        FileType::Directory => Ok(ResourceKind::Directory),
        // `Unknown` is an anonymous inode (eventfd, epoll, timerfd,
        // signalfd, pidfd on Linux): no offset, so sequential.
        FileType::Fifo | FileType::CharacterDevice | FileType::Unknown => {
            Ok(ResourceKind::Sequential)
        }
        FileType::Socket => classify_socket(fd),
        FileType::Symlink => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

/// What a socket is: by `SO_TYPE`, and listening or not.
fn classify_socket(fd: BorrowedFd<'_>) -> Result<ResourceKind, Error> {
    use rustix::net::SocketType;
    let kind = rustix::net::sockopt::socket_type(fd)?;
    if message_socket(kind) {
        return Ok(ResourceKind::Datagram);
    }
    if listening(fd)? {
        return Ok(ResourceKind::Listener);
    }
    if kind == SocketType::SEQPACKET {
        return Ok(ResourceKind::Datagram);
    }
    Ok(ResourceKind::Sequential)
}

/// Datagram and raw socket types preserve empty messages.
fn message_socket(kind: rustix::net::SocketType) -> bool {
    use rustix::net::SocketType;
    #[cfg(not(target_os = "redox"))]
    if kind == SocketType::RDM {
        return true;
    }
    kind == SocketType::DGRAM || kind == SocketType::RAW
}

/// What a zero-byte receive on `fd` means, by `SO_TYPE`.
///
/// Anything that is not a message socket, including a descriptor that
/// is not a socket or whose type cannot be read, reads zero bytes only
/// at its end; that answer is the one that never loops.
pub(crate) fn zero_read(fd: BorrowedFd<'_>) -> super::ZeroRead {
    match rustix::net::sockopt::socket_type(fd) {
        Ok(kind) if message_socket(kind) => super::ZeroRead::EmptyMessage,
        Ok(_) | Err(_) => super::ZeroRead::EndOfStream,
    }
}

/// Whether a socket listens (`SO_ACCEPTCONN`).
#[cfg(not(any(target_vendor = "apple", target_os = "dragonfly")))]
fn listening(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    Ok(rustix::net::sockopt::socket_acceptconn(fd)?)
}

/// DragonFly answers `SO_ACCEPTCONN` with `ENOPROTOOPT`; its
/// `SO_ACCEPTFILTER` query fails with `EINVAL` unless the socket listens
/// (`sys/kern/uipc_socket.c`; native DragonFly 6.4.2 probe: TCP and
/// Unix-domain listeners succeed, unbound, bound, UDP and paired sockets
/// refuse).
#[cfg(target_os = "dragonfly")]
fn listening(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    use std::os::fd::AsRawFd as _;
    let mut arg = core::mem::MaybeUninit::<libc::accept_filter_arg>::uninit();
    let Ok(mut len) = libc::socklen_t::try_from(size_of::<libc::accept_filter_arg>()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    // SAFETY: `arg` is writable storage of `len` bytes; the kernel writes
    // at most `len` and nothing reads it back.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTFILTER,
            arg.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let code = std::io::Error::last_os_error().raw_os_error();
    match Errno::from_raw_os_error(code.unwrap_or(libc::EIO)) {
        Errno::INVAL => Ok(false),
        errno => Err(errno.into()),
    }
}

/// macOS exposes the kernel listener flag in its descriptor metadata.
#[cfg(target_os = "macos")]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other systems'")]
fn listening(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    Ok(socket_info(fd).is_ok_and(|info| {
        AppleSocketOptions::from_bits_retain(info.options).contains(AppleSocketOptions::ACCEPT_CONN)
    }))
}

/// Other Apple systems have no listener query.
#[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other systems'")]
const fn listening(_fd: BorrowedFd<'_>) -> Result<bool, Error> {
    Ok(false)
}

/// Whether `fd`, classified as `found`, may be registered as `wanted`:
/// the same kind, or on Apple systems a stream socket with no peer
/// explicitly named a listener.
#[cfg_attr(
    not(target_vendor = "apple"),
    expect(clippy::unnecessary_wraps, reason = "Apple systems ask the socket")
)]
pub(crate) fn accepts(
    fd: BorrowedFd<'_>,
    found: ResourceKind,
    wanted: ResourceKind,
) -> Result<bool, Error> {
    if found == wanted {
        return Ok(true);
    }
    #[cfg(target_vendor = "apple")]
    if found == ResourceKind::Sequential
        && wanted == ResourceKind::Listener
        && rustix::fs::fstat(fd)
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Socket)
    {
        return match rustix::net::getpeername(fd) {
            Err(Errno::NOTCONN) => Ok(true),
            Ok(_) => Ok(false),
            Err(errno) => Err(errno.into()),
        };
    }
    #[cfg(not(target_vendor = "apple"))]
    let _: BorrowedFd<'_> = fd;
    Ok(false)
}

/// Whether `fd` was opened for transfers in `direction`.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn allows(fd: BorrowedFd<'_>, direction: Direction) -> Result<bool, Error> {
    use rustix::fs::OFlags;
    let access = rustix::fs::fcntl_getfl(fd)? & OFlags::RWMODE;
    let needed = match direction {
        Direction::Read => OFlags::RDONLY,
        Direction::Write => OFlags::WRONLY,
    };
    Ok(access == OFlags::RDWR || access == needed)
}

/// Whether the pool may run a transfer with this position. Always true on
/// Unix, where every descriptor has a current position or ignores it.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Windows version")]
pub(crate) const fn pool_position_ok(
    _descriptor: BorrowedFd<'_>,
    _offset: Option<u64>,
) -> Result<(), Error> {
    Ok(())
}

/// What one thread's blocking calls reuse: nothing on Unix, where every
/// call stands alone (Windows keeps an event in its own).
#[derive(Debug, Default)]
pub(crate) struct Local;

impl Local {
    /// Nothing to make.
    pub(crate) const fn new() -> Self {
        Self
    }
}

/// Performs `request` on `fd`, blocking if it has to. Used by pool workers,
/// which only receive storage descriptors.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per request kind: exhaustive match (AGENTS.md §7)"
)]
pub(crate) fn perform_blocking(
    request: &Request<'_>,
    fd: BorrowedFd<'_>,
    _local: &Local,
) -> Result<u32, Error> {
    let transferred = match *request {
        Request::Read { buf, offset, .. } => read(fd, buf, offset)?,
        Request::Write { buf, offset, .. } => write(fd, buf, offset)?,
        Request::ReadDirect { buf, offset, .. } => read(fd, buf, Some(offset))?,
        Request::WriteDirect { buf, offset, .. } => write(fd, buf, Some(offset))?,
        Request::Readv { ref bufs, offset, .. } => readv(fd, bufs, offset)?,
        Request::Writev { ref bufs, offset, .. } => writev(fd, bufs, offset)?,
        Request::ReadvDirect { ref bufs, offset, .. } => readv(fd, bufs, Some(offset))?,
        Request::WritevDirect { ref bufs, offset, .. } => writev(fd, bufs, Some(offset))?,
        Request::FsSync { data_only, .. } => {
            fsync(fd, data_only)?;
            0
        }
        Request::RawFcntl { call, .. } => return raw_fcntl(fd, call),
        Request::RawIoctl { call, .. } => return raw_ioctl(fd, call),
        #[cfg(target_os = "linux")]
        Request::I2cControl { control, .. } => return i2c_control(fd, control),
        #[cfg(not(target_os = "linux"))]
        Request::I2cControl { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(target_os = "linux")]
        Request::Fallocate { offset, len, mode, .. } => {
            rustix::fs::fallocate(fd, allocation_flags(mode), offset, len.get())?;
            0
        }
        #[cfg(target_os = "freebsd")]
        Request::Fallocate { offset, len, mode: Allocation::Reserve, .. } => {
            rustix::fs::fallocate(fd, rustix::fs::FallocateFlags::empty(), offset, len.get())?;
            0
        }
        #[cfg(target_vendor = "apple")]
        Request::Fallocate { offset, len, mode: Allocation::PunchHole, .. } => {
            punch_hole(fd, offset, len.get())?;
            0
        }
        #[cfg(not(target_os = "linux"))]
        Request::Fallocate { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        Request::Truncate { len, .. } => {
            rustix::fs::ftruncate(fd, len)?;
            0
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd"))]
        Request::FileAdvise { offset, len, advice, .. } => {
            fadvise(fd, offset, len, advice)?;
            0
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd")))]
        Request::FileAdvise { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(target_os = "linux")]
        Request::SyncFileRange { offset, len, flags, .. } => {
            sync_file_range(fd, offset, len, flags)?;
            0
        }
        #[cfg(target_os = "netbsd")]
        Request::SyncFileRange { offset, len, .. } => {
            bsd::sync_file_range(fd, offset, len)?;
            0
        }
        #[cfg(not(any(target_os = "linux", target_os = "netbsd")))]
        Request::SyncFileRange { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(xattr)]
        Request::FGetXattr { name, buf, .. } => {
            // SAFETY: the engine holds `name` until terminal completion.
            let name = unsafe { name.as_c_str() };
            // SAFETY: the engine holds `buf` exclusively until terminal completion.
            unsafe { fgetxattr(fd, name, buf)? }
        }
        #[cfg(not(xattr))]
        Request::FGetXattr { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(xattr)]
        Request::FSetXattr { name, value, flags, .. } => {
            // SAFETY: the engine holds `name` until terminal completion.
            let name = unsafe { name.as_c_str() };
            // SAFETY: the engine holds `value` exclusively until terminal completion.
            unsafe { fsetxattr(fd, name, value, flags)? };
            0
        }
        #[cfg(not(xattr))]
        Request::FSetXattr { .. } => return Err(Error::new(ErrorKind::Unsupported)),
        // Two descriptors: the pool runs each through its own call.
        Request::Splice { .. } | Request::Tee { .. } | Request::CopyFileRange { .. } => {
            return Err(Errno::INVAL.into());
        }
        // Advice names memory, not a descriptor (`madvise`); a copy names
        // two buffers.
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Request::TlsSend { .. } | Request::TlsRecv { .. } => {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "compression")]
        Request::Compression(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => return Err(Error::new(ErrorKind::InvalidInput)),
        Request::MemAdvise { .. }
        | Request::MemCopy { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. } => {
            return Err(Errno::INVAL.into());
        }
        Request::Shutdown { how, .. } => {
            shutdown(fd, how)?;
            0
        }
        // Run by `Inline` (`bounded_socket_call`), or for a Unix-domain path by
        // the pool.
        Request::Bind { address, .. } => {
            address.bind(fd)?;
            0
        }
        Request::Listen { backlog, .. } => {
            // The system lowers a backlog past its limit to the limit.
            rustix::net::listen(fd, i32::try_from(backlog).unwrap_or(i32::MAX))?;
            0
        }
        // The pool transfers on no socket, waits for no connection, and
        // creates sockets and resolves paths without a target
        // (`create_socket`, `mkdir_at` and the rest); timeouts never reach
        // it.
        Request::Timeout { .. }
        | Request::SetOption { .. }
        | Request::RawUringCmd { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::WatchVnode { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::Recv { .. }
        | Request::Send { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. } => {
            return Err(Errno::INVAL.into());
        }
    };
    Ok(u32::try_from(transferred).unwrap_or(u32::MAX))
}

/// Copies up to `len` bytes from `from` to `to` (`copy_file_range(2)`),
/// at the given offsets or each file's position, and returns the count.
#[cfg(target_os = "linux")]
pub(crate) fn copy_file_range(
    from: BorrowedFd<'_>,
    from_offset: Option<u64>,
    to: BorrowedFd<'_>,
    to_offset: Option<u64>,
    len: u32,
    copying: bool,
) -> Result<u32, Error> {
    let (mut input, mut output) = (from_offset, to_offset);
    let copied = rustix::fs::copy_file_range(
        from,
        input.as_mut(),
        to,
        output.as_mut(),
        crate::num::usize_from(len),
    );
    if copying
        && copied == Err(Errno::XDEV)
        && let (Some(from_offset), Some(to_offset)) = (from_offset, to_offset)
    {
        return copy_across_filesystems(from, from_offset, to, to_offset, len);
    }
    // At most `len`, which is a `u32`.
    Ok(u32::try_from(copied?).unwrap_or(u32::MAX))
}

/// A `Splice` or `Tee` and the two descriptors it holds.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct PipeMove {
    from: super::HeldDescriptor,
    to: super::HeldDescriptor,
    len: u32,
    /// Where a splice reads and writes; `None` for a tee.
    offsets: Option<(Option<u64>, Option<u64>)>,
}

#[cfg(target_os = "linux")]
impl PipeMove {
    /// The move `request` asks for, its descriptors kept with `keep`, or
    /// `None` if it asks for something else.
    ///
    /// # Errors
    ///
    /// If `keep` fails.
    #[expect(clippy::wildcard_enum_match_arm, reason = "only two requests move through a pipe")]
    pub(crate) fn of<'a>(
        request: &Request<'a>,
        keep: fn(&Target<'a>) -> Result<super::HeldDescriptor, Error>,
    ) -> Result<Option<Self>, Error> {
        let (from, to, len, offsets) = match request {
            Request::Splice { from, from_offset, to, to_offset, len } => {
                (from, to, *len, Some((*from_offset, *to_offset)))
            }
            Request::Tee { from, to, len } => (from, to, *len, None),
            _ => return Ok(None),
        };
        Ok(Some(Self { from: keep(from)?, to: keep(to)?, len, offsets }))
    }

    /// The input for [`Direction::Read`], the output for
    /// [`Direction::Write`].
    pub(crate) fn end(&self, direction: Direction) -> BorrowedFd<'_> {
        match direction {
            Direction::Read => self.from.borrow(),
            Direction::Write => self.to.borrow(),
        }
    }

    /// One `splice(2)` or `tee(2)`. The flag keeps pipes from waiting, not
    /// sockets: those follow their own `O_NONBLOCK`.
    pub(crate) fn attempt(&self, flags: rustix::pipe::SpliceFlags) -> Result<u32, Errno> {
        let (from, to) = (self.from.borrow(), self.to.borrow());
        let len = crate::num::usize_from(self.len);
        let moved = rustix::io::retry_on_intr(|| match self.offsets {
            Some((mut input, mut output)) => {
                rustix::pipe::splice(from, input.as_mut(), to, output.as_mut(), len, flags)
            }
            None => rustix::pipe::tee(from, to, len, flags),
        })?;
        u32::try_from(moved).map_err(|_| Errno::IO)
    }

    /// Runs the move on a local worker, waiting as long as it takes.
    ///
    /// # Errors
    ///
    /// The system's, never `EAGAIN`.
    pub(crate) fn wait(&self) -> Result<u32, Error> {
        loop {
            match self.attempt(rustix::pipe::SpliceFlags::empty()) {
                // An end is in non-blocking mode: wait for one, then the other.
                Err(Errno::AGAIN) => {
                    self.ready(Direction::Read, None)?;
                    self.ready(Direction::Write, None)?;
                }
                result => return result.map_err(Error::from),
            }
        }
    }

    /// Whether that end is ready, waiting for it up to `timeout`.
    pub(crate) fn ready(
        &self,
        direction: Direction,
        timeout: Option<&rustix::event::Timespec>,
    ) -> Result<bool, Errno> {
        use rustix::event::{PollFd, PollFlags, poll};
        let events = match direction {
            Direction::Read => PollFlags::IN,
            Direction::Write => PollFlags::OUT,
        };
        let end = self.end(direction);
        match poll(&mut [PollFd::new(&end, events)], timeout) {
            Ok(ready) => Ok(ready > 0),
            Err(Errno::INTR) => Ok(false),
            Err(errno) => Err(errno),
        }
    }
}

/// One bounded positional read and write. A short result is valid for
/// `CopyFileRange` and preserves both open-file positions even after a
/// partial write. Never issue an ordinary write to a direct or append file.
#[cfg(target_os = "linux")]
fn copy_across_filesystems(
    from: BorrowedFd<'_>,
    from_offset: u64,
    to: BorrowedFd<'_>,
    to_offset: u64,
    len: u32,
) -> Result<u32, Error> {
    use rustix::fs::{OFlags, fcntl_getfl};
    let (from_flags, to_flags) = (fcntl_getfl(from)?, fcntl_getfl(to)?);
    if from_flags.contains(OFlags::DIRECT) || to_flags.intersects(OFlags::DIRECT | OFlags::APPEND) {
        return Err(Errno::XDEV.into());
    }
    let (source, sink) = (rustix::fs::fstat(from)?, rustix::fs::fstat(to)?);
    if source.st_dev == sink.st_dev && source.st_ino == sink.st_ino {
        return Err(Errno::XDEV.into());
    }
    let mut buffer = [0; 16 * 1024];
    let limit = crate::num::usize_from(len).min(buffer.len());
    let bytes = buffer.get_mut(..limit).ok_or(Errno::INVAL)?;
    let read = rustix::io::pread(from, &mut *bytes, from_offset)?;
    if read == 0 {
        return Ok(0);
    }
    let bytes = bytes.get(..read).ok_or(Errno::IO)?;
    let written = rustix::io::pwrite(to, bytes, to_offset)?;
    u32::try_from(written).map_err(|_| Errno::IO.into())
}

/// Copies up to `len` bytes from `from` to `to` (`copy_file_range(2)`),
/// at the given offsets or each file's position, and returns the count.
/// An offset past `off_t` is `EINVAL`, as the kernel answers a negative one.
#[cfg(target_os = "freebsd")]
pub(crate) fn copy_file_range(
    from: BorrowedFd<'_>,
    from_offset: Option<u64>,
    to: BorrowedFd<'_>,
    to_offset: Option<u64>,
    len: u32,
    _copying: bool,
) -> Result<u32, Error> {
    use std::os::fd::AsRawFd;
    let offset =
        |at: Option<u64>| at.map(libc::off_t::try_from).transpose().map_err(|_| Errno::INVAL);
    let (mut from_offset, mut to_offset) = (offset(from_offset)?, offset(to_offset)?);
    let pointer = |at: &mut Option<libc::off_t>| {
        at.as_mut().map_or(core::ptr::null_mut(), core::ptr::from_mut)
    };
    // SAFETY: both descriptors are borrowed for the call; each offset
    // pointer is null or points at a local `off_t` that outlives it.
    let copied = unsafe {
        libc::copy_file_range(
            from.as_raw_fd(),
            pointer(&mut from_offset),
            to.as_raw_fd(),
            pointer(&mut to_offset),
            crate::num::usize_from(len),
            0,
        )
    };
    let Ok(copied) = usize::try_from(copied) else {
        let code = std::io::Error::last_os_error().raw_os_error();
        return Err(Errno::from_raw_os_error(code.unwrap_or(libc::EIO)).into());
    };
    // At most `len`, which is a `u32`.
    Ok(u32::try_from(copied).unwrap_or(u32::MAX))
}

/// `madvise(2)`'s advice for `advice`.
#[cfg(target_os = "linux")]
pub(crate) const fn advice(advice: crate::op::Advice) -> rustix::mm::Advice {
    use crate::op::Advice as A;
    use rustix::mm::Advice as M;
    match advice {
        A::WillNeed => M::WillNeed,
        A::DontNeed => M::LinuxDontNeed,
        A::Cold => M::LinuxCold,
        A::PageOut => M::LinuxPageOut,
        A::PopulateRead => M::LinuxPopulateRead,
        A::PopulateWrite => M::LinuxPopulateWrite,
        A::HugePage => M::LinuxHugepage,
        A::NoHugePage => M::LinuxNoHugepage,
    }
}

/// Gives the kernel `advice` about `buf` (`madvise(2)`).
///
/// # Safety
///
/// The operation must be in flight (the engine keeps the memory alive),
/// `buf` must span whole pages, and its memory must belong to the
/// operation alone, or for a range rounded out to whole pages, the memory
/// beside the buffer must be the caller's to advise:
/// [`Advice::DontNeed`](crate::op::Advice) empties it, which needs
/// [`AdviseVouch`](crate::op::AdviseVouch).
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) unsafe fn madvise(buf: RawBuf, advice: rustix::mm::Advice) -> Result<u32, Error> {
    // SAFETY: the caller's contract; the range is the one the engine
    // admitted for the buffer.
    unsafe {
        rustix::mm::madvise(buf.ptr.as_ptr().cast(), crate::num::usize_from(buf.len), advice)
    }?;
    Ok(0)
}

/// Runs a command `fcntl::admit` accepted, returning its result as `u32`
/// (a negative one, such as a process group, reinterpreted).
#[cfg(any(target_os = "linux", kqueue))]
fn raw_fcntl(fd: BorrowedFd<'_>, call: super::fcntl::RawCall) -> Result<u32, Error> {
    use std::os::fd::AsRawFd;

    use super::fcntl::RawArg;

    let fd = fd.as_raw_fd();
    let result = match call.third {
        // SAFETY: `fd` is borrowed for the call; the table gives this
        // command no argument.
        RawArg::Void => unsafe { libc::fcntl(fd, call.cmd) },
        // SAFETY: as above; the table gives this command an integer.
        RawArg::Int(value) => unsafe { libc::fcntl(fd, call.cmd, value) },
        // SAFETY: as above; the table checked the memory's direction and
        // length against the command, and `FcntlCall::pointer`'s caller
        // keeps it valid until the terminal completion, which this call
        // precedes.
        RawArg::Ptr(ptr) => unsafe { libc::fcntl(fd, call.cmd, ptr.as_ptr()) },
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(result.cast_unsigned())
}

/// Runs a request `charon::hazmat::ioctl`'s caller vouched for, returning
/// its result as `u32`.
#[cfg(any(target_os = "linux", kqueue))]
fn raw_ioctl(fd: BorrowedFd<'_>, call: super::fcntl::RawIoctlCall) -> Result<u32, Error> {
    use std::os::fd::AsRawFd;

    use super::fcntl::RawArg;

    let fd = fd.as_raw_fd();
    let result = match call.arg {
        // SAFETY: `fd` is borrowed for the call; what the request does with
        // its argument is `charon::hazmat::ioctl`'s caller's word.
        RawArg::Void => unsafe { libc::ioctl(fd, call.request) },
        // SAFETY: as above.
        RawArg::Int(value) => unsafe { libc::ioctl(fd, call.request, value) },
        // SAFETY: as above; the caller keeps the memory valid until the
        // terminal completion, which this call precedes.
        RawArg::Ptr(ptr) => unsafe { libc::ioctl(fd, call.request, ptr.as_ptr()) },
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(result.cast_unsigned())
}

/// No `ioctl(2)` binding on this system.
#[cfg(not(any(target_os = "linux", kqueue)))]
#[expect(clippy::missing_const_for_fn, reason = "the signature of the bindings elsewhere")]
fn raw_ioctl(_fd: BorrowedFd<'_>, _call: super::fcntl::RawIoctlCall) -> Result<u32, Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// No `fcntl(2)` binding on this system; nothing reaches it, since the
/// table here is empty.
#[cfg(not(any(target_os = "linux", kqueue)))]
#[expect(clippy::missing_const_for_fn, reason = "the signature of the bindings elsewhere")]
fn raw_fcntl(_fd: BorrowedFd<'_>, _call: super::fcntl::RawCall) -> Result<u32, Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// Frees storage for a byte range without changing the file size.
#[cfg(target_vendor = "apple")]
fn punch_hole(fd: BorrowedFd<'_>, offset: u64, len: u64) -> Result<(), Error> {
    use std::os::fd::AsRawFd;

    let invalid = Error::new(ErrorKind::InvalidInput);
    let mut range = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: i64::try_from(offset).map_err(|_| invalid)?,
        fp_length: i64::try_from(len).map_err(|_| invalid)?,
    };
    // SAFETY: fd is borrowed for the call and F_PUNCHHOLE reads a live fpunchhole_t.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_PUNCHHOLE, &raw mut range) };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `fallocate(2)`'s mode for `mode`.
#[cfg(target_os = "linux")]
pub(crate) const fn allocation_flags(mode: Allocation) -> rustix::fs::FallocateFlags {
    use rustix::fs::FallocateFlags as F;
    match mode {
        Allocation::Reserve => F::empty(),
        Allocation::ReserveKeepSize => F::KEEP_SIZE,
        Allocation::PunchHole => F::PUNCH_HOLE.union(F::KEEP_SIZE),
        Allocation::ZeroRange => F::ZERO_RANGE,
    }
}

/// The directory a path operation starts from: `dir`, or the current
/// directory.
fn base(dir: Option<BorrowedFd<'_>>) -> BorrowedFd<'_> {
    dir.unwrap_or(rustix::fs::CWD)
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const fn direct_open_flag() -> rustix::fs::OFlags {
    rustix::fs::OFlags::DIRECT
}

#[cfg(target_os = "dragonfly")]
const fn direct_open_flag() -> rustix::fs::OFlags {
    rustix::fs::OFlags::from_bits_retain(libc::O_DIRECT.cast_unsigned())
}

#[cfg(target_os = "netbsd")]
const fn direct_open_flag() -> rustix::fs::OFlags {
    rustix::fs::OFlags::from_bits_retain(libc::O_DIRECT.cast_unsigned())
}

// OpenBSD, illumos, Solaris and Redox have no direct I/O open mode; `open_at`
// refuses `CacheMode::Direct` there instead.
#[cfg(any(target_vendor = "apple", no_direct_io))]
const fn direct_open_flag() -> rustix::fs::OFlags {
    rustix::fs::OFlags::empty()
}

/// The flags every `OpenAt` opens with: close-on-exec, never a
/// controlling terminal, and non-blocking, so opening never waits.
pub(crate) fn open_flags(
    access: FileAccess,
    disposition: Disposition,
    setup: crate::options::OpenSetup,
) -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    let access = match access {
        FileAccess::Read => OFlags::RDONLY,
        FileAccess::Write => OFlags::WRONLY,
        FileAccess::ReadWrite => OFlags::RDWR,
    };
    let disposition = match disposition {
        Disposition::OpenExisting => OFlags::empty(),
        Disposition::OpenOrCreate => OFlags::CREATE,
        Disposition::CreateNew => OFlags::CREATE | OFlags::EXCL,
        Disposition::TruncateExisting => OFlags::TRUNC,
        Disposition::CreateOrTruncate => OFlags::CREATE | OFlags::TRUNC,
    };
    let cache = match setup.cache {
        crate::options::CacheMode::Cached => OFlags::empty(),
        crate::options::CacheMode::Direct => direct_open_flag(),
    };
    let noctty = core::cfg_select! {
        target_os = "redox" => OFlags::from_bits_retain(libc::O_NOCTTY.cast_unsigned()),
        _ => OFlags::NOCTTY,
    };
    access | disposition | cache | OFlags::CLOEXEC | noctty | OFlags::NONBLOCK
}

/// The mode a created file gets, before the umask.
pub(crate) const fn open_mode() -> rustix::fs::Mode {
    use rustix::fs::Mode;
    Mode::RUSR
        .union(Mode::WUSR)
        .union(Mode::RGRP)
        .union(Mode::WGRP)
        .union(Mode::ROTH)
        .union(Mode::WOTH)
}

/// `openat(2)` or `openat2(2)` (Linux with non-empty [`OpenResolve`](crate::options::OpenResolve));
/// returns the new descriptor's number for the engine to adopt.
pub(crate) fn open_at(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    access: FileAccess,
    disposition: Disposition,
    setup: crate::options::OpenSetup,
) -> Result<u32, Error> {
    #[cfg(no_direct_io)]
    if matches!(setup.cache, crate::options::CacheMode::Direct) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    #[cfg(target_os = "linux")]
    if !setup.resolve.is_empty() {
        return open_at2(dir, path, access, disposition, setup);
    }
    let flags = open_flags(access, disposition, setup);
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    let flags = flags | confinement(setup.resolve)?;
    let fd = core::cfg_select! {
        target_os = "redox" => redox::open_at(base(dir), path, flags, open_mode())?,
        _ => rustix::fs::openat(base(dir), path, flags, open_mode())?,
    };
    #[cfg(target_vendor = "apple")]
    if matches!(setup.cache, crate::options::CacheMode::Direct) {
        use std::os::fd::AsFd as _;
        // Dropping `fd` on error closes it so no leaked descriptor escapes.
        rustix::fs::fcntl_nocache(fd.as_fd(), true)?;
    }
    Ok(release(fd))
}

/// The open flags that restrict how a path resolves.
///
/// `open` ignores flags it does not know, so an older kernel would follow the path anyway.
/// Opening a path that each flag must refuse proves that the flag works: an absolute path
/// leaves every directory, and `/etc` is a symbolic link on Apple systems.
///
/// macOS 15.4 to 15.x refuses with `EACCES`, later ones with `ENOTCAPABLE`. A directory
/// without permission gives `EACCES` too, so that code counts only if `/` opens without the flag.
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
fn confinement(resolve: crate::options::OpenResolve) -> Result<rustix::fs::OFlags, Error> {
    use crate::options::OpenResolve;
    use rustix::fs::{Mode, OFlags};

    let proven = |flag: libc::c_int, refused: &CStr, code: libc::c_int| {
        let flag = OFlags::from_bits_retain(flag.cast_unsigned());
        let probe = flag | OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let open = |flags| rustix::fs::openat(rustix::fs::CWD, refused, flags, Mode::empty());
        match open(probe) {
            Err(error) if error.raw_os_error() == code => Ok(flag),
            #[cfg(target_vendor = "apple")]
            Err(Errno::ACCESS) if open(probe.difference(flag)).is_ok() => Ok(flag),
            Err(error) => Err(Error::from(error)),
            Ok(_) => Err(Error::new(ErrorKind::Unsupported)),
        }
    };
    let mut flags = OFlags::empty();
    #[cfg(target_vendor = "apple")]
    if resolve.contains(OpenResolve::NO_SYMLINKS) {
        flags |= proven(libc::O_NOFOLLOW_ANY, c"/etc", libc::ELOOP)?;
    }
    if resolve.contains(OpenResolve::BENEATH) {
        // `O_RESOLVE_BENEATH` in Apple's `sys/fcntl.h`, absent from libc.
        #[cfg(target_vendor = "apple")]
        const BENEATH: libc::c_int = 0x1000;
        #[cfg(target_os = "freebsd")]
        const BENEATH: libc::c_int = libc::O_RESOLVE_BENEATH;
        flags |= proven(BENEATH, c"/", libc::ENOTCAPABLE)?;
    }
    Ok(flags)
}

/// `<linux/openat2.h>` `struct open_how` layout.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OpenHow {
    pub(crate) flags: u64,
    pub(crate) mode: u64,
    pub(crate) resolve: u64,
}

#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<OpenHow>() == 24);

/// Builds the `<linux/openat2.h>` `open_how` descriptor for `openat2(2)` and `IORING_OP_OPENAT2`.
#[cfg(target_os = "linux")]
pub(crate) fn open_how(
    access: FileAccess,
    disposition: Disposition,
    setup: crate::options::OpenSetup,
) -> OpenHow {
    let flags = open_flags(access, disposition, setup);
    let creates = matches!(
        disposition,
        Disposition::OpenOrCreate | Disposition::CreateNew | Disposition::CreateOrTruncate
    );
    let mode = if creates { u64::from(open_mode().bits()) } else { 0 };
    OpenHow { flags: u64::from(flags.bits()), mode, resolve: setup.resolve.bits() }
}

/// Linux `openat2(2)` with explicit [`OpenResolve`](crate::options::OpenResolve) flags.
#[cfg(target_os = "linux")]
fn open_at2(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    access: FileAccess,
    disposition: Disposition,
    setup: crate::options::OpenSetup,
) -> Result<u32, Error> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let dirfd = dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd());
    let how = open_how(access, disposition, setup);
    // SAFETY: `path` is NUL-terminated and `how` matches `<linux/openat2.h>`'s `open_how`.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path.as_ptr(),
            (&raw const how).cast::<libc::c_void>(),
            size_of::<OpenHow>(),
        )
    };
    if raw < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    let fd_num = i32::try_from(raw).map_err(|_| Error::new(ErrorKind::Unsupported))?;
    // SAFETY: `openat2` returned a fresh owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    Ok(release(fd))
}

/// A descriptor's number, for an operation that takes over its ownership.
pub(crate) fn raw(fd: &std::os::fd::OwnedFd) -> super::RawDescriptor {
    use std::os::fd::AsRawFd as _;
    fd.as_raw_fd()
}

/// `close(2)`, reporting its error.
///
/// # Safety
///
/// `fd` is open, and nothing uses or closes it afterwards, whatever the
/// result (the descriptor is released even when `close` fails).
pub(crate) unsafe fn close(fd: super::RawDescriptor) -> Result<(), Error> {
    // SAFETY: forwarded from the caller.
    Ok(unsafe { rustix::io::try_close(fd) }?)
}

/// The flags a `Statx` passes: an empty path names the directory itself.
#[cfg(target_os = "linux")]
pub(crate) fn statx_flags(symlinks: Symlinks) -> rustix::fs::AtFlags {
    use rustix::fs::AtFlags;
    match symlinks {
        Symlinks::Follow => AtFlags::EMPTY_PATH,
        Symlinks::DoNotFollow => AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
    }
}

/// `statx(2)` for the basic fields.
#[cfg(target_os = "linux")]
pub(crate) fn statx_at(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    symlinks: Symlinks,
) -> Result<rustix::fs::Statx, Error> {
    let mask = rustix::fs::StatxFlags::BASIC_STATS;
    Ok(rustix::fs::statx(base(dir), path, statx_flags(symlinks), mask)?)
}

/// Decodes what a successful `Statx` wrote, trusting no field the kernel
/// did not mark valid (`stx_mask`) and no out-of-range nanoseconds.
///
/// # Safety
///
/// As for [`MetadataBuf::read`].
#[cfg(target_os = "linux")]
#[expect(clippy::unnecessary_wraps, reason = "same signature as on targets without `statx`")]
pub(crate) unsafe fn decode_metadata(buf: &MetadataBuf) -> Option<Metadata> {
    use rustix::fs::StatxFlags;
    // SAFETY: forwarded from the caller.
    let statx = unsafe { buf.read() };
    let valid = StatxFlags::from_bits_retain(statx.stx_mask);
    let has = |flag| valid.contains(flag).then_some(());
    let mode = u32::from(statx.stx_mode);
    let kind = has(StatxFlags::TYPE).map(|()| file_kind(FileType::from_raw_mode(mode)));
    let mtime = statx.stx_mtime;
    Some(Metadata {
        kind,
        permissions: has(StatxFlags::MODE).map(|()| statx.stx_mode & 0o7777),
        size: has(StatxFlags::SIZE).map(|()| statx.stx_size),
        links: has(StatxFlags::NLINK).map(|()| statx.stx_nlink),
        inode: has(StatxFlags::INO).map(|()| statx.stx_ino),
        modified: has(StatxFlags::MTIME)
            .filter(|()| mtime.tv_nsec < 1_000_000_000)
            .map(|()| Timestamp { seconds: mtime.tv_sec, nanoseconds: mtime.tv_nsec }),
    })
}

#[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports))]
const fn file_kind(ty: FileType) -> FileKind {
    match ty {
        FileType::RegularFile => FileKind::File,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        FileType::Fifo => FileKind::Fifo,
        FileType::Socket => FileKind::Socket,
        FileType::CharacterDevice => FileKind::CharDevice,
        FileType::BlockDevice => FileKind::BlockDevice,
        FileType::Unknown => FileKind::Other,
    }
}

/// Reports the same basic metadata through `fstatat(2)`.
#[cfg(any(kqueue, event_ports))]
pub(crate) fn statx_at(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    symlinks: Symlinks,
) -> Result<rustix::fs::Stat, Error> {
    use rustix::fs::{AtFlags, fstat, statat};
    if path.is_empty() {
        return Ok(match dir {
            Some(fd) => fstat(fd)?,
            None => statat(rustix::fs::CWD, c".", AtFlags::empty())?,
        });
    }
    let flags = match symlinks {
        Symlinks::Follow => AtFlags::empty(),
        Symlinks::DoNotFollow => AtFlags::SYMLINK_NOFOLLOW,
    };
    Ok(statat(base(dir), path, flags)?)
}

/// Reports the same basic metadata through a path descriptor, as relibc's
/// `fstatat` does; the `libc` crate binds no `fstatat` on Redox.
#[cfg(target_os = "redox")]
pub(crate) fn statx_at(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    symlinks: Symlinks,
) -> Result<rustix::fs::Stat, Error> {
    use rustix::fs::{Mode, OFlags, fstat};
    let path = match (path.is_empty(), dir) {
        (true, Some(fd)) => return Ok(fstat(fd)?),
        (true, None) => c".",
        (false, _) => path,
    };
    let link = match symlinks {
        Symlinks::Follow => 0,
        Symlinks::DoNotFollow => libc::O_NOFOLLOW,
    };
    let flags = libc::O_PATH | libc::O_CLOEXEC | link;
    let flags = OFlags::from_bits_retain(flags.cast_unsigned());
    Ok(fstat(redox::open_at(base(dir), path, flags, Mode::empty())?)?)
}

/// # Safety
///
/// As for [`MetadataBuf::read`].
#[cfg(any(kqueue, target_os = "redox", event_ports))]
#[expect(clippy::unnecessary_wraps, reason = "shared completion decoder signature")]
pub(crate) unsafe fn decode_metadata(buf: &MetadataBuf) -> Option<Metadata> {
    // SAFETY: the worker wrote a complete stat before reporting success.
    let stat = unsafe { buf.read() };
    Some(Metadata {
        kind: Some(file_kind(FileType::from_raw_mode(stat.st_mode))),
        permissions: core::cfg_select! {
            // `mode_t` is 32 bits here.
            any(target_os = "netbsd", target_os = "openbsd", target_os = "redox", event_ports) => {
                u16::try_from(stat.st_mode & 0o7777).ok()
            }
            _ => Some(stat.st_mode & 0o7777),
        },
        size: u64::try_from(stat.st_size).ok(),
        links: core::cfg_select! {
            any(target_os = "freebsd", target_os = "redox") => u32::try_from(stat.st_nlink).ok(),
            target_vendor = "apple" => Some(u32::from(stat.st_nlink)),
            _ => Some(stat.st_nlink),
        },
        inode: Some(stat.st_ino),
        modified: u32::try_from(stat.st_mtime_nsec)
            .ok()
            .filter(|&ns| ns < 1_000_000_000)
            .map(|nanoseconds| Timestamp { seconds: stat.st_mtime, nanoseconds }),
    })
}

/// No backend fills a metadata buffer here yet.
///
/// # Safety
///
/// None needed; `unsafe` only to match Linux.
#[cfg(not(any(target_os = "linux", kqueue, target_os = "redox", event_ports)))]
pub(crate) const unsafe fn decode_metadata(_buf: &MetadataBuf) -> Option<Metadata> {
    None
}

/// `mkdirat(2)` with mode `0o777` (less the umask).
pub(crate) fn mkdir_at(dir: Option<BorrowedFd<'_>>, path: &CStr) -> Result<(), Error> {
    use rustix::fs::Mode;
    let mode = Mode::RWXU | Mode::RWXG | Mode::RWXO;
    core::cfg_select! {
        target_os = "redox" => redox::mkdir_at(base(dir), path, mode),
        _ => Ok(rustix::fs::mkdirat(base(dir), path, mode)?),
    }
}

/// `unlinkat(2)`; `AT_REMOVEDIR` for a directory.
pub(crate) fn unlink_at(
    dir: Option<BorrowedFd<'_>>,
    path: &CStr,
    kind: UnlinkKind,
) -> Result<(), Error> {
    #[cfg(target_os = "redox")]
    return redox::unlink_at(base(dir), path, kind);
    #[cfg(not(target_os = "redox"))]
    let flags = match kind {
        UnlinkKind::File => rustix::fs::AtFlags::empty(),
        UnlinkKind::Directory => rustix::fs::AtFlags::REMOVEDIR,
    };
    #[cfg(not(target_os = "redox"))]
    Ok(rustix::fs::unlinkat(base(dir), path, flags)?)
}

/// `renameat(2)`.
pub(crate) fn rename_at(
    from_dir: Option<BorrowedFd<'_>>,
    from: &CStr,
    to_dir: Option<BorrowedFd<'_>>,
    to: &CStr,
) -> Result<(), Error> {
    Ok(rustix::fs::renameat(base(from_dir), from, base(to_dir), to)?)
}

/// `symlinkat(2)`.
pub(crate) fn symlink_at(
    target: &CStr,
    dir: Option<BorrowedFd<'_>>,
    link: &CStr,
) -> Result<(), Error> {
    core::cfg_select! {
        target_os = "redox" => redox::symlink_at(target, base(dir), link),
        _ => Ok(rustix::fs::symlinkat(target, base(dir), link)?),
    }
}

/// `linkat(2)`.
pub(crate) fn link_at(
    old_dir: Option<BorrowedFd<'_>>,
    old_path: &CStr,
    new_dir: Option<BorrowedFd<'_>>,
    new_path: &CStr,
    symlinks: Symlinks,
) -> Result<(), Error> {
    #[cfg(target_os = "redox")]
    return redox::link_at(base(old_dir), old_path, base(new_dir), new_path, symlinks);
    #[cfg(not(target_os = "redox"))]
    let flags = match symlinks {
        Symlinks::Follow => rustix::fs::AtFlags::SYMLINK_FOLLOW,
        Symlinks::DoNotFollow => rustix::fs::AtFlags::empty(),
    };
    #[cfg(not(target_os = "redox"))]
    Ok(rustix::fs::linkat(base(old_dir), old_path, base(new_dir), new_path, flags)?)
}

/// Maps [`FileAdvice`](crate::op::FileAdvice) to POSIX `POSIX_FADV_*`.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) const fn fadvise_code(advice: crate::op::FileAdvice) -> libc::c_int {
    use crate::op::FileAdvice;
    match advice {
        FileAdvice::Normal => libc::POSIX_FADV_NORMAL,
        FileAdvice::Random => libc::POSIX_FADV_RANDOM,
        FileAdvice::Sequential => libc::POSIX_FADV_SEQUENTIAL,
        FileAdvice::WillNeed => libc::POSIX_FADV_WILLNEED,
        FileAdvice::DontNeed => libc::POSIX_FADV_DONTNEED,
        FileAdvice::NoReuse => libc::POSIX_FADV_NOREUSE,
    }
}

/// `posix_fadvise(2)`.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn fadvise(
    fd: BorrowedFd<'_>,
    offset: u64,
    len: u64,
    advice: crate::op::FileAdvice,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    let off = libc::off_t::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let length = libc::off_t::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `fd` is borrowed live; `posix_fadvise` returns 0 or a positive errno.
    let rc = unsafe { libc::posix_fadvise(fd.as_raw_fd(), off, length, fadvise_code(advice)) };
    if rc != 0 {
        return Err(Errno::from_raw_os_error(rc).into());
    }
    Ok(())
}

/// Reads ahead (`F_RDADVISE`), in the steps its `int` count allows. The
/// system refuses an offset past the end; there is nothing to read there.
#[cfg(target_vendor = "apple")]
fn fadvise(
    fd: BorrowedFd<'_>,
    offset: u64,
    len: u64,
    advice: crate::op::FileAdvice,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    if advice != crate::op::FileAdvice::WillNeed {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let size = u64::try_from(rustix::fs::fstat(fd)?.st_size).map_err(|_| Errno::IO)?;
    let end = if len == 0 { size } else { size.min(offset.saturating_add(len)) };
    let mut at = offset;
    while at < end {
        let count = i32::try_from(end.saturating_sub(at)).unwrap_or(i32::MAX);
        let range = libc::radvisory {
            ra_offset: libc::off_t::try_from(at).map_err(|_| Errno::INVAL)?,
            ra_count: count,
        };
        // SAFETY: `fd` is borrowed for the call, and `F_RDADVISE` reads a
        // live `radvisory`.
        let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_RDADVISE, &raw const range) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            // The file shrank since `fstat`.
            return if error.raw_os_error() == Some(libc::EFBIG) {
                Ok(())
            } else {
                Err(error.into())
            };
        }
        at = at.saturating_add(u64::from(count.unsigned_abs()));
    }
    Ok(())
}

/// Linux `sync_file_range(2)` (page-cache writeback only, not durable sync).
#[cfg(target_os = "linux")]
fn sync_file_range(
    fd: BorrowedFd<'_>,
    offset: u64,
    len: u64,
    flags: crate::op::SyncRangeFlags,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    let off = libc::off64_t::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let nbytes = libc::off64_t::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `fd` is borrowed live; flags are validated `SyncRangeFlags` bits.
    let rc = unsafe { libc::sync_file_range(fd.as_raw_fd(), off, nbytes, flags.bits()) };
    if rc < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) const fn xattr_flags_raw(flags: crate::op::XattrFlags) -> libc::c_int {
    match flags {
        crate::op::XattrFlags::ReplaceOrCreate => 0,
        crate::op::XattrFlags::Create => libc::XATTR_CREATE,
        crate::op::XattrFlags::Replace => libc::XATTR_REPLACE,
    }
}

/// Reads extended attribute `name` on `path` into `buf`.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) unsafe fn getxattr(path: &CStr, name: &CStr, buf: RawBuf) -> Result<usize, Error> {
    #[cfg(target_os = "linux")]
    // SAFETY: `path` and `name` are NUL-terminated; `buf` is writable for `buf.len` bytes.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            buf.ptr.as_ptr().cast(),
            crate::num::usize_from(buf.len),
        )
    };
    #[cfg(target_vendor = "apple")]
    // SAFETY: `path` and `name` are NUL-terminated; `buf` is writable for `buf.len` bytes.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            buf.ptr.as_ptr().cast(),
            crate::num::usize_from(buf.len),
            0,
            0,
        )
    };
    if n < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    usize::try_from(n).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Sets extended attribute `name` on `path` to `value`.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) unsafe fn setxattr(
    path: &CStr,
    name: &CStr,
    value: RawBuf,
    flags: crate::op::XattrFlags,
) -> Result<(), Error> {
    let raw_flags = xattr_flags_raw(flags);
    #[cfg(target_os = "linux")]
    // SAFETY: `path` and `name` are NUL-terminated; `value` is readable for `value.len` bytes.
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.ptr.as_ptr().cast(),
            crate::num::usize_from(value.len),
            raw_flags,
        )
    };
    #[cfg(target_vendor = "apple")]
    // SAFETY: `path` and `name` are NUL-terminated; `value` is readable for `value.len` bytes.
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.ptr.as_ptr().cast(),
            crate::num::usize_from(value.len),
            0,
            raw_flags,
        )
    };
    if rc < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    Ok(())
}

/// Reads extended attribute `name` on open `fd` into `buf`.
///
/// # Safety
///
/// `buf` must be exclusively owned and valid for `buf.len` writable bytes.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
unsafe fn fgetxattr(fd: BorrowedFd<'_>, name: &CStr, buf: RawBuf) -> Result<usize, Error> {
    use std::os::fd::AsRawFd as _;
    #[cfg(target_os = "linux")]
    // SAFETY: `fd` is live, `name` is NUL-terminated, and `buf` is writable for `buf.len` bytes.
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            buf.ptr.as_ptr().cast(),
            crate::num::usize_from(buf.len),
        )
    };
    #[cfg(target_vendor = "apple")]
    // SAFETY: `fd` is live, `name` is NUL-terminated, and `buf` is writable for `buf.len` bytes.
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            buf.ptr.as_ptr().cast(),
            crate::num::usize_from(buf.len),
            0,
            0,
        )
    };
    if n < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    usize::try_from(n).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// Sets extended attribute `name` on open `fd` to `value`.
///
/// # Safety
///
/// `value` must be exclusively owned and valid for `value.len` readable bytes.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
unsafe fn fsetxattr(
    fd: BorrowedFd<'_>,
    name: &CStr,
    value: RawBuf,
    flags: crate::op::XattrFlags,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    let raw_flags = xattr_flags_raw(flags);
    #[cfg(target_os = "linux")]
    // SAFETY: `fd` is live, `name` is NUL-terminated, and `value` is readable for `value.len` bytes.
    let rc = unsafe {
        libc::fsetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            value.ptr.as_ptr().cast(),
            crate::num::usize_from(value.len),
            raw_flags,
        )
    };
    #[cfg(target_vendor = "apple")]
    // SAFETY: `fd` is live, `name` is NUL-terminated, and `value` is readable for `value.len` bytes.
    let rc = unsafe {
        libc::fsetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            value.ptr.as_ptr().cast(),
            crate::num::usize_from(value.len),
            0,
            raw_flags,
        )
    };
    if rc < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL),
        )
        .into());
    }
    Ok(())
}

/// Takes ownership of a descriptor an operation created, which a driver
/// reported as its result.
///
/// # Safety
///
/// `raw` is the result of a successful `Socket`, `Accept` or `OpenAt`: a descriptor
/// this process opened, that nothing else owns or will close.
pub(crate) unsafe fn adopt(raw: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let raw = i32::try_from(raw).ok()?;
    // SAFETY: the caller's contract; `raw` is non-negative.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
}

/// Hands a created descriptor's ownership over to the engine, as a result
/// the engine [`adopt`]s.
pub(crate) fn release(fd: std::os::fd::OwnedFd) -> u32 {
    use std::os::fd::IntoRawFd as _;
    // Descriptors are never negative, so this never saturates.
    u32::try_from(fd.into_raw_fd()).unwrap_or(u32::MAX)
}

/// The type flags every created socket gets, where the call takes them.
#[cfg(not(target_vendor = "apple"))]
pub(crate) const fn socket_flags() -> rustix::net::SocketFlags {
    rustix::net::SocketFlags::NONBLOCK.union(rustix::net::SocketFlags::CLOEXEC)
}

/// Sets what [`socket_flags`] sets elsewhere: Apple's `socket` and
/// `accept` take no flags, nor does Redox's `accept`. Another thread may
/// `exec` before this runs and leak the descriptor into the child.
#[cfg(any(target_vendor = "apple", target_os = "redox"))]
fn set_socket_flags(fd: &std::os::fd::OwnedFd) -> Result<(), Errno> {
    #[cfg(target_vendor = "apple")]
    rustix::io::ioctl_fionbio(fd, true)?;
    #[cfg(target_os = "redox")]
    rustix::fs::fcntl_setfl(fd, rustix::fs::fcntl_getfl(fd)? | rustix::fs::OFlags::NONBLOCK)?;
    rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)
}

/// The `socket(2)` arguments `(family, type, protocol)` for a domain and type,
/// rejecting invalid `(domain, kind)` pairs with `ErrorKind::Unsupported`.
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "netbsd",
        kqueue,
        target_os = "illumos",
        target_os = "solaris"
    )),
    expect(
        clippy::unnecessary_wraps,
        reason = "Linux and AF_ROUTE targets reject invalid (domain, kind) pairs"
    )
)]
pub(crate) const fn socket_parts(
    domain: SocketDomain,
    kind: SocketType,
) -> Result<(rustix::net::AddressFamily, rustix::net::SocketType, u32), Error> {
    use rustix::net::AddressFamily;
    #[cfg(target_os = "linux")]
    if matches!(kind, SocketType::Rdm) && !matches!(domain, SocketDomain::Tipc) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let (family, protocol) = match domain {
        #[cfg(target_os = "linux")]
        SocketDomain::Tipc if !matches!(kind, SocketType::Raw) => (AddressFamily::TIPC, 0),
        #[cfg(target_os = "linux")]
        SocketDomain::Ieee802154 if matches!(kind, SocketType::Raw | SocketType::Datagram) => {
            (AddressFamily::IEEE802154, 0)
        }
        #[cfg(target_os = "linux")]
        SocketDomain::Tipc | SocketDomain::Ieee802154 => {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        #[cfg(target_os = "macos")]
        SocketDomain::KernelEvent if matches!(kind, SocketType::Raw) => {
            const _: () = assert!(libc::SYSPROTO_EVENT == 1);
            (AddressFamily::SYSTEM, 1)
        }
        #[cfg(target_os = "macos")]
        SocketDomain::KernelControl
            if matches!(kind, SocketType::Stream | SocketType::Datagram) =>
        {
            const _: () = assert!(libc::SYSPROTO_CONTROL == 2);
            (AddressFamily::SYSTEM, 2)
        }
        #[cfg(target_os = "macos")]
        SocketDomain::Ndrv if matches!(kind, SocketType::Raw) => (AddressFamily::NDRV, 0),
        #[cfg(target_os = "macos")]
        SocketDomain::KernelEvent | SocketDomain::KernelControl | SocketDomain::Ndrv => {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        SocketDomain::Ipv4 => (AddressFamily::INET, 0),
        SocketDomain::Ipv6 => (AddressFamily::INET6, 0),
        SocketDomain::Unix => (AddressFamily::UNIX, 0),
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        SocketDomain::Vsock => (AddressFamily::VSOCK, 0),
        #[cfg(target_os = "freebsd")]
        SocketDomain::HyperV if matches!(kind, SocketType::Stream) => {
            (crate::net::hyperv::FAMILY, 0)
        }
        #[cfg(target_os = "freebsd")]
        SocketDomain::HyperV => return Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(target_os = "linux")]
        SocketDomain::Netlink(protocol) => {
            if !matches!(kind, SocketType::Datagram | SocketType::Raw) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            (AddressFamily::NETLINK, protocol.as_raw())
        }
        #[cfg(target_os = "linux")]
        SocketDomain::Packet(protocol) => {
            if !matches!(kind, SocketType::Datagram | SocketType::Raw) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            (AddressFamily::PACKET, protocol.socket_raw())
        }
        #[cfg(any(target_os = "linux", target_os = "netbsd"))]
        SocketDomain::Can(protocol) => {
            let supported_kind = match protocol {
                crate::net::CanProtocol::Raw => matches!(kind, SocketType::Raw),
                #[cfg(target_os = "linux")]
                crate::net::CanProtocol::IsoTp | crate::net::CanProtocol::J1939 => {
                    matches!(kind, SocketType::Datagram)
                }
            };
            if !supported_kind {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            (crate::num::can_address_family(), protocol.as_raw())
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        SocketDomain::Bluetooth(protocol) => {
            let supported_kind = match protocol {
                crate::net::BluetoothProtocol::Rfcomm => matches!(kind, SocketType::Stream),
                crate::net::BluetoothProtocol::L2cap => matches!(kind, SocketType::SeqPacket),
            };
            if !supported_kind {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            (crate::num::bluetooth_address_family(), protocol.as_raw())
        }
        #[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
        SocketDomain::Route(protocol) => {
            if !matches!(kind, SocketType::Raw) {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            (crate::num::route_address_family(), protocol.as_raw())
        }
    };
    Ok((family, socket_type(kind), protocol))
}

const fn socket_type(kind: SocketType) -> rustix::net::SocketType {
    use rustix::net::SocketType as Type;
    match kind {
        SocketType::Stream => Type::STREAM,
        SocketType::Datagram => Type::DGRAM,
        SocketType::SeqPacket => Type::SEQPACKET,
        SocketType::Raw => Type::RAW,
        #[cfg(target_os = "linux")]
        SocketType::Rdm => Type::RDM,
    }
}

/// Creates a non-blocking, close-on-exec socket, and hands it over as a
/// result ([`adopt`]). Never blocks.
pub(crate) fn create_socket(domain: SocketDomain, kind: SocketType) -> Result<u32, Error> {
    new_socket(domain, kind).map(release)
}

/// A socket as [`create_socket`] makes it, still owned.
pub(crate) fn new_socket(
    domain: SocketDomain,
    kind: SocketType,
) -> Result<std::os::fd::OwnedFd, Error> {
    let (family, kind, proto) = socket_parts(domain, kind)?;
    let protocol = core::num::NonZeroU32::new(proto).map(rustix::net::Protocol::from_raw);
    let fd = core::cfg_select! {
        target_vendor = "apple" => {{
            let fd = rustix::net::socket(family, kind, protocol)?;
            set_socket_flags(&fd)?;
            fd
        }}
        _ => { rustix::net::socket_with(family, kind, socket_flags(), protocol)? }
    };
    Ok(fd)
}

/// Whether `request`, a `Bind` or a `Listen` on `target`, never waits: the
/// target is an [`inline_socket`], and no socket file is created. A
/// registered socket does not listen: it keeps the kind it was registered
/// as, and would be a listener typed as something else.
pub(crate) fn bounded_socket_call(request: &Request<'_>, target: Target<'_>) -> bool {
    let waits = matches!(request, Request::Bind { address, .. } if address.names_a_path());
    let mistyped = matches!(request, Request::Listen { .. }) && target.registered.is_some();
    !waits && !mistyped && inline_socket(target.descriptor)
}

/// Whether `fd` is an IP, Unix-domain, Bluetooth or VM socket (`AF_VSOCK`
/// on Linux and Apple, `AF_HYPERV` on FreeBSD), on which `listen`, and `bind` to anything but a
/// Unix-domain path, never wait: they take the socket's lock, which no
/// holder keeps across a sleep, and touch no file system. Anything that is
/// not a socket, or whose address cannot be read, is not.
fn inline_socket(fd: BorrowedFd<'_>) -> bool {
    use rustix::net::AddressFamily;
    rustix::net::getsockname(fd).is_ok_and(|address| {
        let family = address.address_family();
        let ip_or_unix = family == AddressFamily::INET
            || family == AddressFamily::INET6
            || family == AddressFamily::UNIX;
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        let ip_or_unix = ip_or_unix || family == crate::num::bluetooth_address_family();
        core::cfg_select! {
            any(target_os = "linux", target_vendor = "apple") => {
                ip_or_unix || family == AddressFamily::VSOCK
            }
            // An unbound Hyper-V socket reports no family in its name.
            target_os = "freebsd" => {
                ip_or_unix
                    || rustix::net::sockopt::socket_domain(fd)
                        .is_ok_and(|domain| domain == crate::net::hyperv::FAMILY)
            }
            _ => ip_or_unix,
        }
    })
}

/// `shutdown(2)`. Never blocks: it queues a FIN or marks the socket, and
/// lingering applies to `close`, not here.
pub(crate) fn shutdown(fd: BorrowedFd<'_>, how: std::net::Shutdown) -> Result<(), Errno> {
    use rustix::net::Shutdown as How;
    let how = match how {
        std::net::Shutdown::Read => How::Read,
        std::net::Shutdown::Write => How::Write,
        std::net::Shutdown::Both => How::Both,
    };
    rustix::net::shutdown(fd, how)
}

/// Whether a readiness driver can run an attempt, from [`ready_check`].
#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[derive(Debug)]
pub(crate) enum Readiness<'m> {
    /// It can wait for readiness. An accept or connect on a socket that a
    /// registration made non-blocking holds that mode until it ends.
    Ready(Option<Hold<'m>>),
    /// The descriptor's access mode forbids the transfer, which would
    /// never become ready: it fails as the kernel would fail it (`EBADF`).
    Forbidden,
}

/// Checks that a readiness driver can run `attempt` on `fd` without
/// blocking when `modes` is supplied by a readiness driver. An accept or
/// connect on a blocking socket is then refused
/// ([`ErrorKind::InvalidInput`]); on a socket a registration made
/// non-blocking, it counts in `modes` as one more registration until the
/// [`Hold`] is released, so letting go of the registration meanwhile
/// cannot make the socket block under it. A local waiting worker passes
/// `None` and may block without changing the socket's mode.
///
/// # Errors
///
/// If `fcntl`, `fstat` or the socket's identity fails, the socket blocks,
/// or the count would overflow; nothing is then counted.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn ready_check<'m>(
    fd: BorrowedFd<'_>,
    attempt: &Attempt,
    modes: Option<&'m super::modes::Lock>,
) -> Result<Readiness<'m>, Error> {
    match *attempt {
        Attempt::Transfer(transfer, _) => Ok(if allows(fd, transfer.direction())? {
            Readiness::Ready(None)
        } else {
            Readiness::Forbidden
        }),
        Attempt::Vectored { direction, .. } => {
            Ok(if allows(fd, direction)? { Readiness::Ready(None) } else { Readiness::Forbidden })
        }
        #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
        Attempt::SendMsg(ref msg) => {
            message::check(fd, udp_domain(fd)?, msg)?;
            Ok(Readiness::Ready(None))
        }
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        Attempt::RecvMsg(_) => {
            udp_domain(fd)?;
            Ok(Readiness::Ready(None))
        }
        #[cfg(any(
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        ))]
        Attempt::SendHandles(_) => rights::check(fd).map(|()| Readiness::Ready(None)),
        #[cfg(any(
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        ))]
        Attempt::RecvHandles(_) => rights::check_receive(fd).map(|()| Readiness::Ready(None)),
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Attempt::TlsSend { .. } => Ok(if allows(fd, Direction::Write)? {
            Readiness::Ready(None)
        } else {
            Readiness::Forbidden
        }),
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Attempt::TlsRecv { .. } => Ok(if allows(fd, Direction::Read)? {
            Readiness::Ready(None)
        } else {
            Readiness::Forbidden
        }),
        // Neither moves data, and `poll` never waits here.
        Attempt::PollReady(_) => Ok(Readiness::Ready(None)),
        #[cfg(target_os = "linux")]
        Attempt::FenceWait => Ok(Readiness::Ready(None)),
        Attempt::Accept | Attempt::Connect => match modes {
            Some(modes) => hold_nonblocking(fd, modes).map(Readiness::Ready),
            None => Ok(Readiness::Ready(None)),
        },
    }
}

/// An accept's or connect's share in charon's non-blocking mode of a
/// socket: counted like a registration, released with [`Hold::release`].
#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[derive(Debug)]
#[must_use = "a hold keeps the socket non-blocking until it is released"]
pub(crate) struct Hold<'m> {
    key: super::modes::SocketKey,
    modes: &'m super::modes::Lock,
}

#[cfg(any(target_os = "linux", kqueue, event_ports))]
impl Hold<'_> {
    /// Counts the hold out, restoring blocking mode on `fd` (the held
    /// socket or a duplicate) if it was the last.
    ///
    /// # Errors
    ///
    /// If `fcntl` fails; the hold is then counted again.
    pub(crate) fn release(self, fd: BorrowedFd<'_>) -> Result<(), Error> {
        restore_blocking(fd, self.key, self.modes)
    }
}

/// Checks that `fd` is non-blocking, under the lock of `modes`, and
/// counts a hold if a registration made it so.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(super) fn hold_nonblocking<'m>(
    fd: BorrowedFd<'_>,
    modes: &'m super::modes::Lock,
) -> Result<Option<Hold<'m>>, Error> {
    let stat = rustix::fs::fstat(fd)?;
    // A socket whose identity cannot be read (FreeBSD in capability mode)
    // can never have been listed, so it is checked like any other.
    let key = if FileType::from_raw_mode(stat.st_mode) == FileType::Socket {
        socket_key(fd, &stat).ok()
    } else {
        None
    };
    // The mode is read and counted under the lock, so a registration
    // cannot restore it between the two.
    let mut shared = modes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    is_nonblocking(fd)?.ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(key) = key.filter(|key| shared.listed(*key)) else {
        // Non-blocking by the caller's doing: theirs to keep.
        return Ok(None);
    };
    shared.join(key).ok_or(Error::new(ErrorKind::LimitReached))?;
    Ok(Some(Hold { key, modes }))
}

/// Whether `fd` is in non-blocking mode, which readiness drivers need for
/// `accept` and `connect`: those take no per-call "do not wait" flag.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, target_os = "redox")),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn is_nonblocking(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    Ok(rustix::fs::fcntl_getfl(fd)?.contains(rustix::fs::OFlags::NONBLOCK))
}

/// Sets or clears `O_NONBLOCK` on `fd`.
pub(crate) fn set_nonblocking(fd: BorrowedFd<'_>, on: bool) -> Result<(), Error> {
    use rustix::fs::OFlags;
    let flags = rustix::fs::fcntl_getfl(fd)?;
    let flags = if on { flags | OFlags::NONBLOCK } else { flags.difference(OFlags::NONBLOCK) };
    Ok(rustix::fs::fcntl_setfl(fd, flags)?)
}

#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[derive(Debug)]
struct SocketModeProbe<'fd> {
    fd: BorrowedFd<'fd>,
    key: Result<super::modes::SocketKey, Error>,
}

#[cfg(any(target_os = "linux", kqueue, event_ports))]
#[derive(Debug, Clone, Copy)]
struct SocketModeClaim<'fd> {
    fd: BorrowedFd<'fd>,
    key: super::modes::SocketKey,
    blocking: bool,
}

#[cfg(any(target_os = "linux", kqueue, event_ports))]
impl<'fd> SocketModeProbe<'fd> {
    fn socket(fd: BorrowedFd<'fd>) -> Result<Option<Self>, Error> {
        let stat = rustix::fs::fstat(fd)?;
        Ok((FileType::from_raw_mode(stat.st_mode) == FileType::Socket)
            .then(|| Self { fd, key: socket_key(fd, &stat) }))
    }

    /// Called under the mode lock. A socket with an unknown identity can
    /// only be left as it was if it is already nonblocking.
    fn claim(self, shared: &super::modes::Shared) -> Result<Option<SocketModeClaim<'fd>>, Error> {
        let blocking = !is_nonblocking(self.fd)?;
        let key = match self.key {
            Ok(key) => key,
            Err(error) if blocking => return Err(error),
            Err(_) => return Ok(None),
        };
        Ok((blocking || shared.listed(key)).then_some(SocketModeClaim {
            fd: self.fd,
            key,
            blocking,
        }))
    }
}

/// Makes a blocking socket nonblocking and counts a mode claim while
/// Charon's change stands. Other descriptors and independently
/// nonblocking sockets are left alone.
///
/// # Errors
///
/// If a probe or flag change fails, or the mode claim would overflow.
/// The mode and its count are unchanged on error.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn nonblocking_socket(
    fd: BorrowedFd<'_>,
    modes: &super::modes::Lock,
) -> Result<super::ModeChange, Error> {
    let Some(probe) = SocketModeProbe::socket(fd)? else { return Ok(super::ModeChange::Kept) };
    let mut shared = modes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(claim) = probe.claim(&shared)? else { return Ok(super::ModeChange::Kept) };
    shared.join(claim.key).ok_or(Error::new(ErrorKind::LimitReached))?;
    if claim.blocking
        && let Err(error) = set_nonblocking(fd, true)
    {
        let _: super::modes::Leave = shared.leave(claim.key);
        return Err(error);
    }
    Ok(super::ModeChange::Nonblocking(claim.key))
}

/// Takes both claims together, changing the flags of up to two sockets.
/// Two descriptors share one flag change on targets with exact socket
/// identity; Apple refuses equal keys, which may be a hash collision.
///
/// # Errors
///
/// If a probe or flag change fails, or a claim would overflow. Modes and
/// counts are unchanged on error, except when undoing the first of two flag
/// changes fails: that socket stays nonblocking and the returned modes keep
/// its claim for the caller to release later.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn nonblocking_socket_pair<'fd>(
    fds: [BorrowedFd<'fd>; 2],
    modes: &super::modes::Lock,
) -> Result<[super::ModeChange; 2], (Error, [super::ModeChange; 2])> {
    use super::ModeChange::{Kept, Nonblocking};
    let refused = |error| (error, [Kept; 2]);
    let [first, second] = fds.map(SocketModeProbe::socket);
    let mut shared = modes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let claim = |probe: Option<SocketModeProbe<'fd>>| match probe {
        Some(probe) => probe.claim(&shared),
        None => Ok(None),
    };
    let claims = [
        claim(first.map_err(refused)?).map_err(refused)?,
        claim(second.map_err(refused)?).map_err(refused)?,
    ];
    let mut blocking = claims.into_iter().flatten().filter(|claim| claim.blocking);
    let (change, mut second_change) = (blocking.next(), blocking.next());
    if let (Some(a), Some(b)) = (change, second_change)
        && a.key == b.key
    {
        // XNU's socket key is a truncated hash: equal keys may name distinct
        // sockets, which must not share one flag change.
        if cfg!(target_vendor = "apple") {
            return Err(refused(Error::new(ErrorKind::Unsupported)));
        }
        second_change = None;
    }
    let keys = claims.map(|claim| claim.map(|claim| claim.key));
    shared.join_pair(keys).ok_or(Error::new(ErrorKind::LimitReached)).map_err(refused)?;
    let leave = |shared: &mut super::modes::Shared, keys: [Option<_>; 2]| {
        for key in keys.into_iter().flatten() {
            let _: super::modes::Leave = shared.leave(key);
        }
    };
    if let Some(change) = change
        && let Err(error) = set_nonblocking(change.fd, true)
    {
        leave(&mut shared, keys);
        return Err(refused(error));
    }
    if let (Some(change), Some(second)) = (change, second_change)
        && let Err(error) = set_nonblocking(second.fd, true)
    {
        // Both claims are blocking sockets here: `change` is the first.
        if set_nonblocking(change.fd, false).is_ok() {
            leave(&mut shared, keys);
            return Err(refused(error));
        }
        leave(&mut shared, [keys[1], None]);
        return Err((error, [Nonblocking(change.key), Kept]));
    }
    Ok(keys.map(|key| key.map_or(Kept, Nonblocking)))
}

/// Counts one registration (or [`Hold`]) of the socket `key` fewer, and
/// restores blocking mode on `fd` if it was the last.
///
/// # Errors
///
/// If `fcntl` fails; the registration is then counted again.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn restore_blocking(
    fd: BorrowedFd<'_>,
    key: super::modes::SocketKey,
    modes: &super::modes::Lock,
) -> Result<(), Error> {
    let mut shared = modes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match shared.leave(key) {
        super::modes::Leave::Others | super::modes::Leave::Absent => Ok(()),
        super::modes::Leave::Last => set_nonblocking(fd, false).inspect_err(|_| {
            // Back to one, as it was: it was just unlisted.
            let _: Option<()> = shared.join(key);
        }),
    }
}

/// A socket's identity: the device and inode of its `fstat`, which Linux
/// (a `sockfs` inode per socket) and DragonFly (`so_inum`, numbered per
/// socket in `soalloc`) fill.
///
/// # Errors
///
/// None here; the signature is FreeBSD's and Apple's.
#[cfg(any(target_os = "linux", target_os = "dragonfly", event_ports))]
#[expect(
    clippy::useless_conversion,
    reason = "`u64` on Linux and illumos; `dev_t` is `u32` on DragonFly"
)]
#[expect(clippy::unnecessary_wraps, reason = "FreeBSD's and Apple's versions can fail")]
fn socket_key(
    _fd: BorrowedFd<'_>,
    stat: &rustix::fs::Stat,
) -> Result<super::modes::SocketKey, Error> {
    Ok(super::modes::SocketKey { device: u64::from(stat.st_dev), inode: u64::from(stat.st_ino) })
}

/// A socket's identity on Apple's systems, whose `fstat` reports device
/// and inode 0 for internet sockets (XNU's `soo_stat` zeroes the record;
/// only unix-domain sockets get an inode, in `uipc_sense`): the handle of
/// its `struct socket`, which `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`
/// reports as `soi_so`. XNU fills it with `VM_KERNEL_ADDRHASH(so)`, the
/// first 64 bits of a SHA-256 of the address under a salt fixed at boot
/// (`vm_kernel_addrhash_internal`), so a socket keeps its handle while it
/// is open and two open sockets share one only by a hash collision, about
/// `n² / 2⁶⁵` among `n` of them; no test can rule out collisions. Native macOS tests cover
/// duplicates and distinct IPv4 and Unix-domain sockets.
///
/// # Errors
///
/// If `proc_pidfdinfo` fails (`EPERM` where a sandbox refuses process
/// information) or reports a short record or no handle
/// ([`ErrorKind::Unsupported`]).
#[cfg(target_os = "macos")]
fn socket_key(
    fd: BorrowedFd<'_>,
    _stat: &rustix::fs::Stat,
) -> Result<super::modes::SocketKey, Error> {
    let info = socket_info(fd)?;
    (info.so != 0).ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(super::modes::SocketKey { device: 0, inode: info.so })
}

#[cfg(target_os = "macos")]
fn socket_info(fd: BorrowedFd<'_>) -> Result<SocketFdinfo, Error> {
    use std::os::fd::AsRawFd as _;
    let mut info = SocketFdinfo::new();
    // 792: fits.
    let size = libc::c_int::try_from(size_of::<SocketFdinfo>()).unwrap_or(libc::c_int::MAX);
    // SAFETY: `fd` is open for the call, and `info` is a writable
    // `struct socket_fdinfo` of `size` bytes, as `PROC_PIDFDSOCKETINFO`
    // requires.
    let written = unsafe {
        libc::proc_pidfdinfo(
            rustix::process::getpid().as_raw_pid(),
            fd.as_raw_fd(),
            PROC_PIDFDSOCKETINFO,
            (&raw mut info).cast(),
            size,
        )
    };
    if written <= 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return Err(Errno::from_raw_os_error(code.unwrap_or(libc::EIO)).into());
    }
    (written == size).ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(info)
}

/// A socket's identity on Apple's other systems (iOS, tvOS, watchOS,
/// visionOS): none, since `libc` declares `proc_pidfdinfo` for macOS only
/// and `fstat` reports 0 for internet sockets, so registering a blocking
/// socket on kqueue fails there.
///
/// # Errors
///
/// Always [`ErrorKind::Unsupported`].
#[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
const fn socket_key(
    _fd: BorrowedFd<'_>,
    _stat: &rustix::fs::Stat,
) -> Result<super::modes::SocketKey, Error> {
    Err(Error::new(ErrorKind::Unsupported))
}

/// A socket's identity on NetBSD and OpenBSD: the device and inode of its
/// `fstat`, which their `soo_stat` fills for Unix-domain sockets only
/// (`unp_ino`, numbered per socket). Internet sockets report inode 0, so
/// registering a blocking one fails. Native NetBSD 11.1 and OpenBSD 8.0
/// runs show distinct inodes per Unix-domain socket, a shared one per
/// duplicate, and 0 for IPv4 sockets.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for a socket with no inode.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
fn socket_key(
    _fd: BorrowedFd<'_>,
    stat: &rustix::fs::Stat,
) -> Result<super::modes::SocketKey, Error> {
    (stat.st_ino != 0).ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(super::modes::SocketKey {
        device: core::cfg_select! {
            target_os = "openbsd" => u64::from(stat.st_dev.cast_unsigned()),
            _ => stat.st_dev,
        },
        inode: stat.st_ino,
    })
}

/// `PROC_PIDFDSOCKETINFO` in XNU's `sys/proc_info.h`, which `libc` lacks.
#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;

#[cfg(target_os = "macos")]
bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct AppleSocketOptions: u16 {
        // XNU bsd/sys/socket.h, SO_ACCEPTCONN in the kernel's so_options.
        const ACCEPT_CONN = 0x0002;
    }
}

/// XNU's `struct socket_fdinfo` (`sys/proc_info.h`), with only the
/// fields we read named. `libc` describes neither it nor `struct socket_info`.
#[cfg(target_os = "macos")]
#[repr(C)]
struct SocketFdinfo {
    /// `pfi`, a `struct proc_fileinfo`: `fi_openflags`, `fi_status`,
    /// `fi_offset`, `fi_type`, `fi_guardflags`.
    file: [u64; 3],
    /// `psi.soi_stat`.
    stat: libc::vinfo_stat,
    /// `psi.soi_so`: the socket's handle.
    so: u64,
    pcb: u64,
    kind_protocol_family: [u32; 3],
    /// `psi.soi_options`, including the kernel's listener flag.
    options: u16,
    /// Remaining bytes up to the end of `soi_proto`.
    tail: [u16; 301],
}

#[cfg(target_os = "macos")]
const _: () = {
    // `struct vinfo_stat`, as the header lays it out.
    assert!(size_of::<libc::vinfo_stat>() == 136);
    assert!(core::mem::offset_of!(SocketFdinfo, so) == 160);
    assert!(core::mem::offset_of!(SocketFdinfo, options) == 188);
    // `PROC_PIDFDSOCKETINFO_SIZE`: the kernel refuses a smaller buffer
    // (`ENOMEM`). 24 for the file, 768 for `socket_info`: 240 to the
    // union, 528 for `un_sockinfo` (16 + 2 × 255, aligned to 8).
    assert!(size_of::<SocketFdinfo>() == 792);
};

#[cfg(target_os = "macos")]
impl SocketFdinfo {
    const fn new() -> Self {
        // SAFETY: `vinfo_stat` is integers only, for which zero is valid.
        let stat = unsafe { core::mem::zeroed::<libc::vinfo_stat>() };
        Self {
            file: [0; 3],
            stat,
            so: 0,
            pcb: 0,
            kind_protocol_family: [0; 3],
            options: 0,
            tail: [0; 301],
        }
    }
}

/// A socket's identity on FreeBSD, whose `fstat` reports device and inode
/// 0 for every socket (`soo_stat` zeroes the record): the address of its
/// protocol control block, `so_pcb`, which `fcntl(F_KINFO)` reports as
/// `kf_sock_pcb`. Every socket gets its block when it is
/// created and keeps it until it is closed, so no two open sockets share
/// one, and a key is listed only while a registration holds the socket
/// open. Every socket registration in the native FreeBSD suite goes
/// through it.
///
/// # Errors
///
/// If `fcntl` fails (`EINVAL` on a release without `F_KINFO`,
/// `ECAPMODE` in capability mode), or reports no block
/// ([`ErrorKind::Unsupported`]).
#[cfg(target_os = "freebsd")]
fn socket_key(
    fd: BorrowedFd<'_>,
    _stat: &rustix::fs::Stat,
) -> Result<super::modes::SocketKey, Error> {
    use std::os::fd::AsRawFd as _;
    let mut info = KinfoFile::new();
    // SAFETY: `fd` is open for the call, and `info` is a writable
    // `struct kinfo_file` whose first field holds its size, as `F_KINFO`
    // requires.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_KINFO, &raw mut info) };
    if result == -1 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return Err(Errno::from_raw_os_error(code.unwrap_or(libc::EIO)).into());
    }
    (info.sock_pcb != 0).ok_or(Error::new(ErrorKind::Unsupported))?;
    Ok(super::modes::SocketKey { device: 0, inode: info.sock_pcb })
}

/// FreeBSD's `struct kinfo_file` (`sys/user.h`), with only the fields
/// read named: `libc` keeps its union private.
#[cfg(target_os = "freebsd")]
#[repr(C)]
struct KinfoFile {
    /// `kf_structsize`: the record's size, read by `F_KINFO`.
    structsize: libc::c_int,
    /// `kf_type` to `kf_pad0`.
    head: [libc::c_int; 5],
    /// `kf_offset`.
    offset: i64,
    /// The union's `kf_sock` up to `kf_sock_pcb`: `kf_sock_sendq`,
    /// `kf_sock_domain0`, `kf_sock_type0`, `kf_sock_protocol0`, then two
    /// `sockaddr_storage`s.
    sock_head: [u8; 272],
    /// `kf_sock_pcb`: the address of `so_pcb`.
    sock_pcb: u64,
    /// The rest of the union, `kf_status` to `kf_path`.
    tail: [u8; KINFO_FILE_TAIL],
}

/// Bytes of `struct kinfo_file` after `kf_sock_pcb`.
#[cfg(target_os = "freebsd")]
const KINFO_FILE_TAIL: usize = size_of::<libc::kinfo_file>() - 312;

#[cfg(target_os = "freebsd")]
const _: () = {
    assert!(size_of::<KinfoFile>() == size_of::<libc::kinfo_file>());
    assert!(core::mem::offset_of!(KinfoFile, sock_pcb) == 304);
    // `KINFO_FILE_SIZE` in `sys/user.h`, fixed for amd64.
    #[cfg(target_arch = "x86_64")]
    assert!(size_of::<KinfoFile>() == 1392);
};

#[cfg(target_os = "freebsd")]
impl KinfoFile {
    fn new() -> Self {
        Self {
            // 1392 on amd64: fits. Too large a size would be refused.
            structsize: libc::c_int::try_from(size_of::<Self>()).unwrap_or(libc::c_int::MAX),
            head: [0; 5],
            offset: 0,
            sock_head: [0; 272],
            sock_pcb: 0,
            tail: [0; KINFO_FILE_TAIL],
        }
    }
}

/// Starts connecting a non-blocking socket. `Ok` means connected already;
/// [`Errno::INPROGRESS`] that the result comes with writability. An
/// interrupted connect also continues in the kernel (a retry would report
/// `EALREADY`), so `EINTR` is reported as `EINPROGRESS`.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn start_connect(
    fd: BorrowedFd<'_>,
    address: &crate::net::SocketAddress<'_>,
) -> Result<(), Errno> {
    match address.connect(fd) {
        Err(Errno::INTR) => Err(Errno::INPROGRESS),
        other => other,
    }
}

/// Runs an admitted peer attempt on a local worker. The peer can stall
/// indefinitely, including between readiness and the syscall. No descriptor
/// mode is changed. Connection setup runs once before waiting for its result.
#[cfg(any(target_os = "linux", kqueue))]
pub(crate) fn wait_peer(
    fd: BorrowedFd<'_>,
    attempt: &Attempt,
    connect: Option<crate::net::SocketAddress<'_>>,
) -> Result<Ready, Error> {
    use rustix::event::{PollFd, poll};
    if let Some(address) = connect {
        match start_connect(fd, &address) {
            Ok(()) => return Ok(Ready::from(0)),
            Err(Errno::INPROGRESS) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let events = poll_flags(attempt.interest());
    loop {
        // Try the syscall before waiting. A bad descriptor or socket state
        // must report its error even when it would never become ready.
        match attempt_ready(attempt, fd, None) {
            Err(Errno::AGAIN) => {}
            other => return other.map_err(Error::from),
        }
        let mut fds = [PollFd::new(&fd, events)];
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// The `poll(2)` events that show priority data. illumos wakes a waiter for
/// TCP out-of-band data only if it also asked for `POLLRDBAND`
/// (`docs/quirks.md`), so there that event counts as priority data.
#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
const PRIORITY: rustix::event::PollFlags = core::cfg_select! {
    event_ports => { rustix::event::PollFlags::PRI.union(rustix::event::PollFlags::RDBAND) }
    _ => { rustix::event::PollFlags::PRI }
};

/// `interest` as the events of a `poll(2)` entry.
#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
pub(crate) fn poll_flags(interest: PollInterest) -> rustix::event::PollFlags {
    use rustix::event::PollFlags;
    [
        (PollInterest::IN, PollFlags::IN),
        (PollInterest::PRI, PRIORITY),
        (PollInterest::OUT, PollFlags::OUT),
    ]
    .into_iter()
    .filter(|&(asked, _)| interest.contains(asked))
    .map(|(_, flag)| flag)
    .collect()
}

/// The [`PollEvents`] bits that `poll(2)` reports for `fd` now.
///
/// # Errors
///
/// [`Errno::AGAIN`] if there are none, [`Errno::OPNOTSUPP`] if the system
/// cannot poll this descriptor (`POLLNVAL`: some macOS devices).
#[cfg(any(target_os = "linux", kqueue, event_ports, target_os = "redox"))]
pub(crate) fn poll_now(fd: BorrowedFd<'_>, interest: PollInterest) -> Result<u32, Errno> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(&fd, poll_flags(interest))];
    let now = Timespec { tv_sec: 0, tv_nsec: 0 };
    while let Err(errno) = poll(&mut fds, Some(&now)) {
        if errno != Errno::INTR {
            return Err(errno);
        }
    }
    let [entry] = fds;
    let seen = entry.revents();
    if seen.contains(PollFlags::NVAL) {
        return Err(Errno::OPNOTSUPP);
    }
    let events: PollEvents = [
        (PollFlags::IN, PollEvents::IN),
        (PRIORITY, PollEvents::PRI),
        (PollFlags::OUT, PollEvents::OUT),
        (PollFlags::ERR, PollEvents::ERR),
        (PollFlags::HUP, PollEvents::HUP),
    ]
    .into_iter()
    .filter(|&(flag, _)| seen.intersects(flag))
    .map(|(_, event)| event)
    .collect();
    if events.is_empty() { Err(Errno::AGAIN) } else { Ok(events.bits()) }
}

/// Refuses the files `poll(2)` calls ready whatever their state: a wait for
/// one would say nothing.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for a regular file, directory or block
/// device.
pub(crate) fn validate_pollable(fd: BorrowedFd<'_>) -> Result<(), Error> {
    use rustix::fs::FileType;
    // Redox's TCP sockets have no `fstat`; no file is without it.
    let Ok(stat) = rustix::fs::fstat(fd) else { return Ok(()) };
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if matches!(file_type, FileType::RegularFile | FileType::Directory | FileType::BlockDevice) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// `struct sync_file_info` (`linux/sync_file.h`).
#[cfg(target_os = "linux")]
#[repr(C)]
struct SyncFileInfo {
    name: [u8; 32],
    /// 1 once all fences signalled, 0 before, a negative errno if one failed.
    status: i32,
    flags: u32,
    /// Zero asks for no per-fence records.
    num_fences: u32,
    pad: u32,
    sync_fence_info: u64,
}

/// `SYNC_IOC_FILE_INFO`.
#[cfg(target_os = "linux")]
const SYNC_IOC_FILE_INFO: rustix::ioctl::Opcode =
    rustix::ioctl::opcode::read_write::<SyncFileInfo>(b'>', 4);

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<SyncFileInfo>() == 56);
    assert!(core::mem::offset_of!(SyncFileInfo, status) == 32);
    assert!(core::mem::offset_of!(SyncFileInfo, sync_fence_info) == 48);
};

/// The status of the `sync_file` `fd`, as in [`SyncFileInfo::status`].
#[cfg(target_os = "linux")]
pub(crate) fn fence_status(fd: BorrowedFd<'_>) -> Result<i32, Errno> {
    let mut info = SyncFileInfo {
        name: [0; 32],
        status: 0,
        flags: 0,
        num_fences: 0,
        pad: 0,
        sync_fence_info: 0,
    };
    // SAFETY: the opcode encodes the size of `SyncFileInfo`, which the kernel
    // reads and writes back.
    let query =
        unsafe { rustix::ioctl::Updater::<SYNC_IOC_FILE_INFO, SyncFileInfo>::new(&mut info) };
    // SAFETY: as above. The kernel follows no pointer: `num_fences` is zero.
    unsafe { rustix::ioctl::ioctl(fd, query) }?;
    Ok(info.status)
}

/// Refuses anything but a `sync_file`.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`], keeping the kernel's code.
#[cfg(target_os = "linux")]
pub(crate) fn validate_fence(fd: BorrowedFd<'_>) -> Result<(), Error> {
    match fence_status(fd) {
        Ok(_) => Ok(()),
        Err(Errno::NOTTY) => {
            Err(Error::with_os_code(ErrorKind::InvalidInput, Errno::NOTTY.raw_os_error()))
        }
        Err(errno) => Err(errno.into()),
    }
}

/// Performs `attempt` on a descriptor a readiness poller reported ready.
/// Returns [`Errno::AGAIN`] if it is not ready after all. `limit` is as
/// for [`perform_ready`].
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) fn attempt_ready(
    attempt: &Attempt,
    fd: BorrowedFd<'_>,
    limit: Option<usize>,
) -> Result<Ready, Errno> {
    let transferred = match *attempt {
        Attempt::Transfer(transfer, buf) => {
            let target = Target { descriptor: fd, registered: None };
            perform_ready(&transfer.request(target, buf), fd, limit)
        }
        Attempt::Vectored { direction, ref bufs, offset } => {
            perform_ready_vectored(fd, direction, bufs, offset, limit)
        }
        #[cfg(any(target_os = "linux", bsd_dstaddr, darwin_msg_nosignal, event_ports))]
        Attempt::SendMsg(ref msg) => message::send(fd, msg),
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        Attempt::RecvMsg(ref msg) => return message::receive(fd, msg),
        #[cfg(any(
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        ))]
        Attempt::SendHandles(ref rights) => {
            // SAFETY: the engine holds the sent descriptors until this attempt ends.
            unsafe { rights.send(fd) }
        }
        #[cfg(any(
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        ))]
        Attempt::RecvHandles(buf) => {
            // SAFETY: the engine holds the output buffer through the terminal event.
            unsafe { rights::receive(fd, buf) }
        }
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Attempt::TlsSend { buf, content_type } => tls::send(fd, buf, content_type),
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Attempt::TlsRecv { buf } => return tls::receive(fd, buf),
        Attempt::PollReady(interest) => poll_now(fd, interest),
        #[cfg(target_os = "linux")]
        Attempt::FenceWait => match fence_status(fd)? {
            0 => Err(Errno::AGAIN),
            status if status < 0 => Ok(status.unsigned_abs()),
            _ => Ok(0),
        },
        Attempt::Accept => accept_nowait(fd),
        Attempt::Connect => finish_connect(fd),
    }?;
    Ok(Ready::from(transferred))
}

/// Accepts one connection on a non-blocking listener, as a result the
/// engine [`adopt`]s.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, target_os = "redox")),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn accept_nowait(fd: BorrowedFd<'_>) -> Result<u32, Errno> {
    loop {
        let accepted = core::cfg_select! {
            any(target_vendor = "apple", target_os = "redox") => {
                rustix::net::accept(fd)
                    .and_then(|accepted| set_socket_flags(&accepted).map(|()| accepted))
            }
            _ => { rustix::net::accept_with(fd, socket_flags()) }
        };
        match accepted {
            Err(Errno::INTR) => {}
            other => return other.map(release),
        }
    }
}

/// The result of a connect that reported writability. A socket can look
/// writable before the handshake ends, so "no error" counts only once the
/// socket has a peer; until then the attempt is not ready (`EAGAIN`).
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn finish_connect(fd: BorrowedFd<'_>) -> Result<u32, Errno> {
    rustix::net::sockopt::socket_error(fd)??;
    match rustix::net::getpeername(fd) {
        Ok(_) => Ok(0),
        Err(Errno::NOTCONN) => Err(Errno::AGAIN),
        Err(errno) => Err(errno),
    }
}

pub(crate) mod rights;

fn read(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    retry(|| read_once(fd, buf, offset))
}

fn write(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    retry(|| write_once(fd, buf, offset))
}

fn readv(fd: BorrowedFd<'_>, bufs: &RawBufs, offset: Option<u64>) -> Result<usize, Errno> {
    retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Read, None))
}

fn writev(fd: BorrowedFd<'_>, bufs: &RawBufs, offset: Option<u64>) -> Result<usize, Errno> {
    retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Write, None))
}

#[cfg(not(target_os = "redox"))]
fn iov_limit() -> usize {
    let compiled = core::cfg_select! {
        kqueue => { usize::try_from(libc::IOV_MAX).unwrap_or(crate::op::MAX_IOV) }
        _ => { crate::op::MAX_IOV }
    };
    // SAFETY: `_SC_IOV_MAX` queries a read-only POSIX runtime limit.
    let runtime = unsafe { libc::sysconf(libc::_SC_IOV_MAX) };
    let runtime = usize::try_from(runtime).unwrap_or(compiled).max(1);
    compiled.min(runtime).min(crate::op::MAX_IOV)
}

#[cfg(not(target_os = "redox"))]
fn build_iovecs(
    bufs: &RawBufs,
    limit: Option<usize>,
    cap_vecs: usize,
) -> ([libc::iovec; crate::op::MAX_IOV], usize) {
    let empty = libc::iovec { iov_base: core::ptr::null_mut(), iov_len: 0 };
    let mut vecs = [empty; crate::op::MAX_IOV];
    let mut remaining = limit.unwrap_or(usize::MAX);
    let mut count = 0;
    let max_vecs = cap_vecs.min(crate::op::MAX_IOV);
    for raw in bufs.iter() {
        if count >= max_vecs || remaining == 0 {
            break;
        }
        let take = crate::num::usize_from(raw.len).min(remaining);
        if take == 0 {
            continue;
        }
        if let Some(slot) = vecs.get_mut(count) {
            slot.iov_base = raw.ptr.as_ptr().cast();
            slot.iov_len = take;
            count = count.saturating_add(1);
            remaining = remaining.saturating_sub(take);
        }
    }
    (vecs, count)
}

#[cfg(not(target_os = "redox"))]
fn vectored_transfer_once(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    direction: Direction,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let (vecs, count) = build_iovecs(bufs, limit, iov_limit());
    if count == 0 {
        return Ok(0);
    }
    let iovcnt = libc::c_int::try_from(count).map_err(|_| Errno::INVAL)?;
    let ptr = vecs.as_ptr();
    let result = match (direction, offset) {
        // The Solaris baseline does not provide positioned vectored transfers.
        #[cfg(target_os = "solaris")]
        (_, Some(_)) => return Err(Errno::OPNOTSUPP),
        #[cfg(not(target_os = "solaris"))]
        (Direction::Read, Some(offset)) => {
            // SAFETY: `vecs[..count]` holds non-owning pointers into the
            // operation's in-flight buffers; only the kernel writes into them.
            unsafe { libc::preadv(fd.as_raw_fd(), ptr, iovcnt, file_offset(offset)?) }
        }
        // SAFETY: as above.
        (Direction::Read, None) => unsafe { libc::readv(fd.as_raw_fd(), ptr, iovcnt) },
        #[cfg(not(target_os = "solaris"))]
        (Direction::Write, Some(offset)) => {
            // SAFETY: `vecs[..count]` holds non-owning pointers into the
            // operation's in-flight buffers; only the kernel reads from them.
            unsafe { libc::pwritev(fd.as_raw_fd(), ptr, iovcnt, file_offset(offset)?) }
        }
        // SAFETY: as above.
        (Direction::Write, None) => unsafe { libc::writev(fd.as_raw_fd(), ptr, iovcnt) },
    };
    counted(result)
}

#[cfg(target_os = "redox")]
fn vectored_transfer_once(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    direction: Direction,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    redox::each_segment(bufs, |buf, moved| {
        let buf = buf.prefix(limit.map(|limit| limit.saturating_sub(moved)));
        let moved = crate::num::u64_from_usize(moved);
        let offset = offset.map(|base| base.checked_add(moved).ok_or(Errno::INVAL)).transpose()?;
        let count = redox::transfer(fd, buf, offset, direction)?;
        Ok((count, count == crate::num::usize_from(buf.len)))
    })
}

/// Repeats `call` while a signal interrupts it.
fn retry(mut call: impl FnMut() -> Result<usize, Errno>) -> Result<usize, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

/// The count a `libc` transfer returned, or the thread's `errno` for -1.
fn counted(result: libc::ssize_t) -> Result<usize, Errno> {
    usize::try_from(result).map_err(|_| {
        let code = std::io::Error::last_os_error().raw_os_error();
        Errno::from_raw_os_error(code.unwrap_or(libc::EIO))
    })
}

/// `offset` as the system's file offset; `EINVAL` past its range, as the
/// kernel answers for a negative one.
#[cfg(not(target_os = "redox"))]
fn file_offset(offset: u64) -> Result<libc::off_t, Errno> {
    libc::off_t::try_from(offset).map_err(|_| Errno::INVAL)
}

// The transfers below pass the buffer to the kernel as an address and a
// length and never form a Rust reference to it: a `KernelSource` may be
// memory that something outside the engine changes (a shared file
// mapping), and that only the kernel may touch. The kernel checks every
// byte it reaches and answers `EFAULT` for one it cannot.

/// One `read(2)` or `pread(2)` into `buf`.
#[cfg(not(target_os = "redox"))]
fn read_once(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let (ptr, len) = (buf.ptr.as_ptr().cast(), crate::num::usize_from(buf.len));
    let result = match offset {
        // SAFETY: the operation is in flight, so the engine keeps the range
        // owned by its source; only the kernel writes it.
        Some(offset) => unsafe { libc::pread(fd.as_raw_fd(), ptr, len, file_offset(offset)?) },
        // SAFETY: as above.
        None => unsafe { libc::read(fd.as_raw_fd(), ptr, len) },
    };
    counted(result)
}

/// One `write(2)` or `pwrite(2)` from `buf`.
#[cfg(not(target_os = "redox"))]
fn write_once(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let (ptr, len) = (buf.ptr.as_ptr().cast_const().cast(), crate::num::usize_from(buf.len));
    let result = match offset {
        // SAFETY: as in `read_once`; only the kernel reads the range.
        Some(offset) => unsafe { libc::pwrite(fd.as_raw_fd(), ptr, len, file_offset(offset)?) },
        // SAFETY: as above.
        None => unsafe { libc::write(fd.as_raw_fd(), ptr, len) },
    };
    counted(result)
}

#[cfg(target_os = "redox")]
fn read_once(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    redox::transfer(fd, buf, offset, Direction::Read)
}

#[cfg(target_os = "redox")]
fn write_once(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    redox::transfer(fd, buf, offset, Direction::Write)
}

#[cfg(target_vendor = "apple")]
fn fsync(fd: BorrowedFd<'_>, _data_only: bool) -> Result<(), Errno> {
    // XNU fsync(2) flushes the host cache. F_FULLFSYNC also flushes the drive.
    rustix::fs::fcntl_fullfsync(fd)
}

#[cfg(not(target_vendor = "apple"))]
fn fsync(fd: BorrowedFd<'_>, data_only: bool) -> Result<(), Errno> {
    #[cfg(not(any(target_os = "dragonfly", target_os = "redox")))]
    if data_only {
        return rustix::fs::fdatasync(fd);
    }
    #[cfg(any(target_os = "dragonfly", target_os = "redox"))]
    let _ = data_only;
    rustix::fs::fsync(fd)
}

#[cfg(all(test, target_os = "macos", not(miri)))]
#[path = "../../tests/kernel/macos/sys/unix/sync.rs"]
mod sync_tests;

/// Performs a read or write on a descriptor a readiness poller reported
/// ready, transferring at most `limit` bytes so that the call cannot block.
///
/// `limit` is the amount the poller reported available (kqueue), or `None`
/// when the kernel enforces non-blocking behaviour itself (epoll, using
/// `RWF_NOWAIT`). Returns [`Errno::AGAIN`] if the descriptor is not ready
/// after all.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
pub(crate) fn perform_ready(
    request: &Request<'_>,
    fd: BorrowedFd<'_>,
    limit: Option<usize>,
) -> Result<u32, Errno> {
    let transferred = match *request {
        Request::Read { buf, offset, .. } => read_nowait(fd, buf.prefix(limit), offset)?,
        Request::Write { buf, offset, .. } => write_nowait(fd, buf.prefix(limit), offset)?,
        Request::Readv { ref bufs, offset, .. } => readv_nowait(fd, bufs, offset, limit)?,
        Request::Writev { ref bufs, offset, .. } => writev_nowait(fd, bufs, offset, limit)?,
        // MSG_DONTWAIT makes the socket calls bounded. A readiness byte
        // estimate must never shorten a datagram on either side.
        Request::Recv { buf, .. } => recv_nowait(fd, buf)?,
        Request::Send { buf, .. } => send_nowait(fd, buf)?,
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        Request::TlsSend { .. } | Request::TlsRecv { .. } => return Err(Errno::INVAL),
        #[cfg(feature = "crypto")]
        Request::Crypto(_) => return Err(Errno::INVAL),
        #[cfg(feature = "compression")]
        Request::Compression(_) => return Err(Errno::INVAL),
        #[cfg(feature = "checksum")]
        Request::Checksum(_) => return Err(Errno::INVAL),
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        Request::Transform(_) => return Err(Errno::INVAL),
        Request::FsSync { .. }
        | Request::RawFcntl { .. }
        | Request::RawIoctl { .. }
        | Request::RawUringCmd { .. }
        | Request::ReadDirect { .. }
        | Request::WriteDirect { .. }
        | Request::ReadvDirect { .. }
        | Request::WritevDirect { .. }
        | Request::SendMsg { .. }
        | Request::RecvMsg { .. }
        | Request::SendZeroCopy { .. }
        | Request::SendMsgZeroCopy { .. }
        | Request::SendHandles { .. }
        | Request::RecvHandles { .. }
        | Request::Fallocate { .. }
        | Request::Splice { .. }
        | Request::Tee { .. }
        | Request::CopyFileRange { .. }
        | Request::MemCopy { .. }
        | Request::MemAdvise { .. }
        | Request::Vm { .. }
        | Request::MemMap { .. }
        | Request::Timeout { .. }
        | Request::LinkTimeout { .. }
        | Request::SignalWait { .. }
        | Request::Pipe { .. }
        | Request::WaitChild { .. }
        | Request::Spawn { .. }
        | Request::FutexWait { .. }
        | Request::FutexWake { .. }
        | Request::PipeConnect { .. }
        | Request::PipeDisconnect { .. }
        | Request::LockFile { .. }
        | Request::UnlockFile { .. }
        | Request::SerialControl { .. }
        | Request::SerialDrain { .. }
        | Request::SerialWait { .. }
        | Request::I2cControl { .. }
        | Request::ResolveDns { .. }
        | Request::PollReady { .. }
        | Request::FenceWait { .. }
        | Request::WatchVnode { .. }
        | Request::Socket { .. }
        | Request::Accept { .. }
        | Request::AcceptMultishot { .. }
        | Request::RecvMultishot { .. }
        | Request::ReadMultishot { .. }
        | Request::Connect { .. }
        | Request::Bind { .. }
        | Request::Listen { .. }
        | Request::SetOption { .. }
        | Request::Shutdown { .. }
        | Request::OpenAt { .. }
        | Request::Close { .. }
        | Request::Statx { .. }
        | Request::MkdirAt { .. }
        | Request::Truncate { .. }
        | Request::SymlinkAt { .. }
        | Request::LinkAt { .. }
        | Request::FileAdvise { .. }
        | Request::SyncFileRange { .. }
        | Request::GetXattr { .. }
        | Request::SetXattr { .. }
        | Request::FGetXattr { .. }
        | Request::FSetXattr { .. }
        | Request::UnlinkAt { .. }
        | Request::RenameAt { .. } => return Err(Errno::INVAL),
    };
    Ok(u32::try_from(transferred).unwrap_or(u32::MAX))
}

/// Creates a pipe `(read, write)` with explicit inheritance policy.
pub(crate) fn create_pipe(
    setup: crate::process::PipeSetup,
) -> Result<(crate::op::OwnedDescriptor, crate::op::OwnedDescriptor), Error> {
    #[cfg(not(target_vendor = "apple"))]
    let (read, write) = if setup.inherit {
        rustix::pipe::pipe()?
    } else {
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?
    };
    #[cfg(target_vendor = "apple")]
    let (read, write) = {
        let (r, w) = rustix::pipe::pipe()?;
        if !setup.inherit {
            rustix::io::fcntl_setfd(&r, rustix::io::FdFlags::CLOEXEC)?;
            rustix::io::fcntl_setfd(&w, rustix::io::FdFlags::CLOEXEC)?;
        }
        (r, w)
    };
    Ok((crate::op::OwnedDescriptor::from(read), crate::op::OwnedDescriptor::from(write)))
}

/// Wakes up to `max_waiters` private futex waiters on `word`.
#[cfg(target_os = "linux")]
pub(crate) fn futex_wake(word: &crate::process::FutexWord, max_waiters: u32) -> Result<u32, Error> {
    // `FUTEX_WAKE` counts a waiter before it compares, so 0 would wake one.
    if max_waiters == 0 {
        return Ok(0);
    }
    let val = i32::try_from(max_waiters).unwrap_or(i32::MAX);
    // SAFETY: `word.as_ptr()` points to a live heap-pinned `AtomicU32` and
    // `FUTEX_WAKE_PRIVATE` reads only the address, never dereferencing null
    // timeout/uaddr2 pointers.
    let woken = unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            val,
            0_usize,
            0_usize,
            0_u32,
        )
    };
    if woken < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(u32::try_from(woken).unwrap_or(u32::MAX))
}

/// Waits on `word`, for the process's own wakers, while it holds
/// `expected`; [`ErrorKind::WouldBlock`] if it holds something else.
#[cfg(target_os = "linux")]
pub(crate) fn futex_wait(word: &crate::process::FutexWord, expected: u32) -> Result<u32, Error> {
    loop {
        // SAFETY: `word.as_ptr()` points to a live heap-pinned `AtomicU32`;
        // a null timeout waits without a deadline.
        let result = unsafe {
            libc::syscall(
                libc::SYS_futex,
                word.as_ptr(),
                libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                expected,
                core::ptr::null::<libc::timespec>(),
            )
        };
        if result == 0 {
            return Ok(0);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
}

/// Non-blocking `waitid(P_PIDFD, ...)` on Linux, observing (`WNOWAIT`) or
/// reaping (`0`).
#[cfg(target_os = "linux")]
pub(crate) fn waitid_pidfd(
    pidfd: BorrowedFd<'_>,
    mode: crate::process::WaitMode,
) -> Result<crate::process::ExitStatus, Error> {
    // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
    let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
    let mut options = libc::WEXITED | libc::WNOHANG;
    if matches!(mode, crate::process::WaitMode::Observe) {
        options |= libc::WNOWAIT;
    }
    let id = u32::try_from(std::os::fd::AsRawFd::as_raw_fd(&pidfd))
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: `info` is valid writable storage and `pidfd` is a live pidfd.
    let res = unsafe { libc::waitid(libc::P_PIDFD, id, &raw mut info, options) };
    if res != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `waitid` populated `si_code` and `si_status` for the exited child.
    let si_status = unsafe { info.si_status() };
    Ok(crate::process::ExitStatus::from_siginfo(info.si_code, si_status))
}

/// Reaps `child` if it has ended, or once it ends with `block`.
///
/// # Errors
///
/// The system's, as `ECHILD` for a child already reaped elsewhere.
pub(crate) fn reap_child(
    child: &crate::process::ChildHandle,
    block: bool,
) -> Result<Option<crate::process::ExitStatus>, Error> {
    use crate::process::ExitStatus;

    let options = if block { 0 } else { libc::WNOHANG };
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        let id = u32::try_from(std::os::fd::AsRawFd::as_raw_fd(&child.pidfd()))
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let options = options | libc::WEXITED;
        rustix::io::retry_on_intr(|| {
            // SAFETY: `info` is valid writable storage and the pidfd is live.
            let res = unsafe { libc::waitid(libc::P_PIDFD, id, &raw mut info, options) };
            if res == 0 { Ok(()) } else { Err(last_errno()) }
        })?;
        // SAFETY: `waitid` succeeded, so `info` is a child's or still zero.
        let pid = unsafe { info.si_pid() };
        // SAFETY: as above.
        let status = unsafe { info.si_status() };
        Ok((pid != 0).then(|| ExitStatus::from_siginfo(info.si_code, status)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid =
            libc::pid_t::try_from(child.id()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut status = 0_i32;
        let reaped = rustix::io::retry_on_intr(|| {
            // SAFETY: `status` is valid writable storage.
            let reaped = unsafe { libc::waitpid(pid, &raw mut status, options) };
            if reaped < 0 { Err(last_errno()) } else { Ok(reaped) }
        })?;
        Ok((reaped != 0).then(|| ExitStatus::from_wait_status(status)))
    }
}

/// `errno` after a failed C library call.
pub(super) fn last_errno() -> Errno {
    Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)
}

/// Sends `signal` through the child's pidfd or process descriptor, else to
/// its PID, which the unreaped child still holds.
///
/// # Errors
///
/// The system's.
pub(crate) fn signal_child(
    child: &crate::process::ChildHandle,
    signal: libc::c_int,
) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    // SAFETY: the pidfd is live; a null `info` asks for what `kill` sends.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            std::os::fd::AsRawFd::as_raw_fd(&child.pidfd()),
            signal,
            core::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let sent = {
        let pid =
            libc::pid_t::try_from(child.id()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        #[cfg(target_os = "freebsd")]
        let sent = if let Some(descriptor) = child.descriptor() {
            // SAFETY: the process descriptor is live.
            unsafe { libc::pdkill(std::os::fd::AsRawFd::as_raw_fd(descriptor), signal) }
        } else {
            // SAFETY: takes no pointer.
            unsafe { libc::kill(pid, signal) }
        };
        #[cfg(not(target_os = "freebsd"))]
        // SAFETY: takes no pointer.
        let sent = unsafe { libc::kill(pid, signal) };
        sent
    };
    if sent < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

/// `si_status` of a `SIGCHLD` record. The accessor of `libc` 0.2.191 reads
/// past the kernel's field.
#[cfg(target_os = "openbsd")]
const fn openbsd_status(info: &libc::siginfo_t) -> i32 {
    /// `siginfo_t` in `<sys/siginfo.h>`, up to the last field read.
    #[repr(C)]
    struct Record {
        _signal_code_error: [libc::c_int; 3],
        child: Child,
    }
    #[repr(C)]
    struct Child {
        _pid: libc::pid_t,
        _uid: libc::uid_t,
        _user_time: i64,
        _system_time: i64,
        status: libc::c_int,
    }
    const _: () = {
        assert!(size_of::<Record>() <= size_of::<libc::siginfo_t>());
        assert!(align_of::<Record>() <= align_of::<libc::siginfo_t>());
        assert!(
            cfg!(target_pointer_width = "32")
                || core::mem::offset_of!(Record, child) + core::mem::offset_of!(Child, status)
                    == 40
        );
    };
    // SAFETY: the record is initialised, larger and as strictly aligned, and
    // every field is an integer.
    let record = unsafe { &*core::ptr::from_ref(info).cast::<Record>() };
    record.child.status
}

/// `waitpid` or `waitid(WNOWAIT)` for a child kqueue says has ended
/// (`NOTE_EXIT`, or `ESRCH` when the watch is registered).
///
/// The kernel reports the end shortly before it lets the parent reap the
/// child, so this waits for that step of the exit instead of missing it.
/// `None` where the system cannot observe a child without reaping it.
#[cfg(kqueue)]
pub(crate) fn wait_ended_pid(
    pid: u32,
    mode: crate::process::WaitMode,
) -> Result<Option<crate::process::ExitStatus>, Error> {
    let pid_t = libc::pid_t::try_from(pid).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    match mode {
        crate::process::WaitMode::Reap => {
            let mut status = 0_i32;
            rustix::io::retry_on_intr(|| {
                // SAFETY: `status` is valid writable storage.
                let res = unsafe { libc::waitpid(pid_t, &raw mut status, 0) };
                if res < 0 { Err(last_errno()) } else { Ok(()) }
            })?;
            Ok(Some(crate::process::ExitStatus::from_wait_status(status)))
        }
        crate::process::WaitMode::Observe => {
            #[cfg(any(
                target_vendor = "apple",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd"
            ))]
            {
                // SAFETY: `siginfo_t` is a plain C struct where all-zero is valid.
                let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
                let id = libc::id_t::from(pid);
                rustix::io::retry_on_intr(|| {
                    let options = libc::WEXITED | libc::WNOWAIT;
                    // SAFETY: `info` is valid writable storage.
                    let res = unsafe { libc::waitid(libc::P_PID, id, &raw mut info, options) };
                    (res == 0).then_some(()).ok_or_else(last_errno)
                })?;
                #[cfg(target_vendor = "apple")]
                let si_status = info.si_status;
                // SAFETY: `waitid` succeeded, so it filled in `info`.
                #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
                let si_status = unsafe { info.si_status() };
                #[cfg(target_os = "openbsd")]
                let si_status = openbsd_status(&info);
                // `CLD_EXITED`, 1 on each of them, has the exit code in
                // `si_status`. `libc` has no constant for OpenBSD.
                if info.si_code == 1 {
                    Ok(Some(crate::process::ExitStatus::Exited(si_status)))
                } else {
                    Ok(Some(crate::process::ExitStatus::Signaled(si_status)))
                }
            }
            #[cfg(not(any(
                target_vendor = "apple",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd"
            )))]
            {
                let _ = pid_t;
                Ok(None)
            }
        }
    }
}

/// Receives without waiting (`MSG_DONTWAIT`).
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
fn recv_nowait(fd: BorrowedFd<'_>, buf: RawBuf) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let (ptr, len) = (buf.ptr.as_ptr().cast(), crate::num::usize_from(buf.len));
    retry(|| {
        // SAFETY: as in `read_once`.
        counted(unsafe { libc::recv(fd.as_raw_fd(), ptr, len, libc::MSG_DONTWAIT) })
    })
}

/// Sends without waiting and without `SIGPIPE` (`MSG_NOSIGNAL`).
#[cfg(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
))]
fn send_nowait(fd: BorrowedFd<'_>, buf: RawBuf) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let (ptr, len) = (buf.ptr.as_ptr().cast_const().cast(), crate::num::usize_from(buf.len));
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    retry(|| {
        // SAFETY: as in `write_once`.
        counted(unsafe { libc::send(fd.as_raw_fd(), ptr, len, flags) })
    })
}

/// The readiness drivers decline `Send` where supported deployments can
/// ignore `MSG_NOSIGNAL`, including older Darwin kernels.
#[cfg(not(any(
    target_os = "linux",
    all(kqueue, not(target_vendor = "apple")),
    darwin_msg_nosignal,
    event_ports
)))]
const fn send_nowait(_fd: BorrowedFd<'_>, _buf: RawBuf) -> Result<usize, Errno> {
    Err(Errno::OPNOTSUPP)
}

/// One `preadv2(2)` or `pwritev2(2)` with `RWF_NOWAIT`, at `offset` or at
/// the file position (-1).
#[cfg(target_os = "linux")]
fn transfer_nowait(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    offset: Option<u64>,
    direction: Direction,
) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let position = offset.map_or(Ok(-1), file_offset)?;
    let vector =
        libc::iovec { iov_base: buf.ptr.as_ptr().cast(), iov_len: crate::num::usize_from(buf.len) };
    let result = match direction {
        // SAFETY: as in `read_once`; the vector lives across the call.
        Direction::Read => unsafe {
            libc::preadv2(fd.as_raw_fd(), &raw const vector, 1, position, libc::RWF_NOWAIT)
        },
        // SAFETY: as in `write_once`.
        Direction::Write => unsafe {
            libc::pwritev2(fd.as_raw_fd(), &raw const vector, 1, position, libc::RWF_NOWAIT)
        },
    };
    counted(result)
}

/// Linux: the kernel refuses to wait (`RWF_NOWAIT`). Where a file does not
/// support that flag, a read is still safe after readiness, and a write is
/// limited to `PIPE_BUF`, the amount a writable pipe always accepts.
#[cfg(target_os = "linux")]
fn read_nowait(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    match retry(|| transfer_nowait(fd, buf, offset, Direction::Read)) {
        Err(Errno::OPNOTSUPP) => read_once(fd, buf, offset),
        other => other,
    }
}

#[cfg(target_os = "linux")]
fn write_nowait(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    const PIPE_BUF: usize = 4096;
    match retry(|| transfer_nowait(fd, buf, offset, Direction::Write)) {
        Err(Errno::OPNOTSUPP) => write_once(fd, buf.prefix(Some(PIPE_BUF)), offset),
        other => other,
    }
}

/// Elsewhere the caller bounds the transfer by what the poller reported.
#[cfg(not(target_os = "linux"))]
fn read_nowait(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    read(fd, buf, offset)
}

#[cfg(not(target_os = "linux"))]
fn write_nowait(fd: BorrowedFd<'_>, buf: RawBuf, offset: Option<u64>) -> Result<usize, Errno> {
    write(fd, buf, offset)
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports)),
    expect(dead_code, reason = "no readiness driver on this target")
)]
fn perform_ready_vectored(
    fd: BorrowedFd<'_>,
    direction: Direction,
    bufs: &RawBufs,
    offset: Option<u64>,
    limit: Option<usize>,
) -> Result<u32, Errno> {
    let transferred = match direction {
        Direction::Read => readv_nowait(fd, bufs, offset, limit)?,
        Direction::Write => writev_nowait(fd, bufs, offset, limit)?,
    };
    Ok(u32::try_from(transferred).unwrap_or(u32::MAX))
}

#[cfg(target_os = "linux")]
fn transferv_nowait(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    direction: Direction,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    use std::os::fd::AsRawFd;
    let position = offset.map_or(Ok(-1), file_offset)?;
    let (vecs, count) = build_iovecs(bufs, limit, iov_limit());
    if count == 0 {
        return Ok(0);
    }
    let iovcnt = libc::c_int::try_from(count).map_err(|_| Errno::INVAL)?;
    let result = match direction {
        // SAFETY: `vecs[..count]` holds non-owning pointers into the
        // operation's in-flight buffers; only the kernel writes into them.
        Direction::Read => unsafe {
            libc::preadv2(fd.as_raw_fd(), vecs.as_ptr(), iovcnt, position, libc::RWF_NOWAIT)
        },
        // SAFETY: `vecs[..count]` holds non-owning pointers into the
        // operation's in-flight buffers; only the kernel reads from them.
        Direction::Write => unsafe {
            libc::pwritev2(fd.as_raw_fd(), vecs.as_ptr(), iovcnt, position, libc::RWF_NOWAIT)
        },
    };
    counted(result)
}

#[cfg(target_os = "linux")]
fn readv_nowait(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    match retry(|| transferv_nowait(fd, bufs, offset, Direction::Read, limit)) {
        Err(Errno::OPNOTSUPP) => {
            retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Read, limit))
        }
        other => other,
    }
}

#[cfg(target_os = "linux")]
fn writev_nowait(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    const PIPE_BUF: usize = 4096;
    let capped = Some(PIPE_BUF.min(limit.unwrap_or(usize::MAX)));
    match retry(|| transferv_nowait(fd, bufs, offset, Direction::Write, limit)) {
        Err(Errno::OPNOTSUPP) => {
            retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Write, capped))
        }
        other => other,
    }
}

#[cfg(not(target_os = "linux"))]
fn readv_nowait(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Read, limit))
}

#[cfg(not(target_os = "linux"))]
fn writev_nowait(
    fd: BorrowedFd<'_>,
    bufs: &RawBufs,
    offset: Option<u64>,
    limit: Option<usize>,
) -> Result<usize, Errno> {
    retry(|| vectored_transfer_once(fd, bufs, offset, Direction::Write, limit))
}

#[cfg(all(
    test,
    not(miri),
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )
))]
#[path = "../../tests/kernel/unix/sys/unix/socket_options.rs"]
mod socket_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/unit/linux/sys/unix.rs"]
mod tests;

/// Probes direction-specific kTLS state on `fd` (Linux and FreeBSD only).
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd")),
    expect(clippy::missing_const_for_fn, reason = "calls getsockopt on Linux and FreeBSD")
)]
pub(crate) fn probe_descriptor_tls(fd: BorrowedFd<'_>) -> crate::graph::KernelTls {
    core::cfg_select! {
        any(target_os = "linux", target_os = "freebsd") => {
            if cfg!(miri) {
                let _ = fd;
                crate::graph::KernelTls::Off
            } else {
                tls::probe_descriptor_tls(fd)
            }
        }
        _ => {
            let _ = fd;
            crate::graph::KernelTls::Off
        }
    }
}

/// Whether the kernel attaches the upper-layer protocol `name` to a TCP
/// socket of this process (`"tls"` for `HardwareCaps::KTLS`): `TCP_ULP` on a new,
/// unconnected socket fails with `ENOTCONN` once the module is found
/// (`tcp_set_ulp`, then `tls_init` in `net/tls/tls_main.c`), and with
/// `ENOENT` if it is not loaded and this process may not load it. Any
/// other answer, or no IPv4 TCP socket at all, is "no".
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn ulp_attaches(name: &[u8]) -> bool {
    use std::os::fd::AsRawFd as _;

    let Ok(socket) = rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    ) else {
        return false;
    };
    let Ok(len) = libc::socklen_t::try_from(name.len()) else {
        return false;
    };
    // SAFETY: `socket` is open for the call; `name` is `len` readable
    // bytes, and `TCP_ULP` reads at most `optlen` of them.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_ULP,
            name.as_ptr().cast(),
            len,
        )
    };
    result != 0 && Errno::from_io_error(&std::io::Error::last_os_error()) == Some(Errno::NOTCONN)
}

#[cfg(all(test, target_os = "linux", not(miri)))]
#[path = "../../tests/kernel/linux/sys/unix/ulp.rs"]
mod ulp_tests;

#[cfg(all(test, target_os = "linux", not(miri)))]
#[path = "../../tests/kernel/linux/sys/unix/zero_read.rs"]
mod zero_read_tests;

#[cfg(all(test, kqueue, any(not(target_vendor = "apple"), darwin_msg_nosignal), not(miri)))]
#[path = "../../tests/kernel/kqueue/sys/unix/datagrams.rs"]
mod datagrams_tests;

/// Refuses a lock range this system cannot express: a byte range outside
/// Linux, or one past `off_t`. Runs before any call, so a refusal has no
/// effect.
#[cfg_attr(
    not(target_os = "linux"),
    expect(clippy::missing_const_for_fn, reason = "Linux checks the range with `TryFrom`")
)]
pub(crate) fn check_lock_range(range: crate::op::LockRange) -> Result<(), Error> {
    match range {
        #[cfg(any(target_os = "solaris", target_os = "redox"))]
        crate::op::LockRange::WholeFile => Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(not(any(target_os = "solaris", target_os = "redox")))]
        crate::op::LockRange::WholeFile => Ok(()),
        #[cfg(target_os = "linux")]
        crate::op::LockRange::Bytes { offset, len } => {
            let start = i64::try_from(offset).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let len = i64::try_from(len.get()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            start.checked_add(len).map(|_| ()).ok_or(Error::new(ErrorKind::InvalidInput))
        }
        #[cfg(not(target_os = "linux"))]
        crate::op::LockRange::Bytes { .. } => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Takes or releases a whole-file `flock(2)` lock, or a Linux open file
/// description lock on a byte range, without waiting: a conflict fails with
/// `EWOULDBLOCK` (`flock`) or `EAGAIN` (`F_OFD_SETLK`). `mode: None` unlocks.
/// The range must have passed [`check_lock_range`].
pub(crate) fn lock_file_now(
    fd: BorrowedFd<'_>,
    mode: Option<crate::op::LockMode>,
    range: crate::op::LockRange,
) -> Result<u32, Error> {
    lock_file(fd, mode, range, false)
}

/// The waiting variant is used only by the engine's local workers.
pub(crate) fn lock_file(
    fd: BorrowedFd<'_>,
    mode: Option<crate::op::LockMode>,
    range: crate::op::LockRange,
    wait: bool,
) -> Result<u32, Error> {
    #[cfg(not(any(target_os = "solaris", target_os = "redox")))]
    use crate::op::LockMode;
    use crate::op::LockRange;
    check_lock_range(range)?;
    match range {
        #[cfg(not(any(target_os = "solaris", target_os = "redox")))]
        LockRange::WholeFile => {
            use rustix::fs::FlockOperation as F;
            let operation = match mode {
                Some(LockMode::Shared) if wait => F::LockShared,
                Some(LockMode::Exclusive) if wait => F::LockExclusive,
                Some(LockMode::Shared) => F::NonBlockingLockShared,
                Some(LockMode::Exclusive) => F::NonBlockingLockExclusive,
                // Never waits. illumos refuses `LOCK_UN | LOCK_NB` with `EINVAL`.
                None => F::Unlock,
            };
            rustix::fs::flock(fd, operation)?;
            Ok(0)
        }
        #[cfg(target_os = "linux")]
        LockRange::Bytes { offset, len } => {
            use std::os::fd::AsRawFd as _;
            let invalid = |_| Error::new(ErrorKind::InvalidInput);
            let kind = match mode {
                Some(LockMode::Shared) => libc::F_RDLCK,
                Some(LockMode::Exclusive) => libc::F_WRLCK,
                None => libc::F_UNLCK,
            };
            let narrow = |value: libc::c_int| {
                libc::c_short::try_from(value).map_err(|_| Error::new(ErrorKind::Unsupported))
            };
            // SAFETY: an all-zero `flock` is a valid value of a plain C struct.
            let mut lock: libc::flock = unsafe { core::mem::zeroed() };
            lock.l_type = narrow(kind)?;
            lock.l_whence = narrow(libc::SEEK_SET)?;
            lock.l_start = i64::try_from(offset).map_err(invalid)?;
            lock.l_len = i64::try_from(len.get()).map_err(invalid)?;
            // `l_pid` stays 0, as `F_OFD_SETLK` requires.
            let command = if wait { libc::F_OFD_SETLKW } else { libc::F_OFD_SETLK };
            // SAFETY: `fd` is open for the call and `lock` is a live, fully
            // initialised `struct flock` the kernel only reads.
            let result = unsafe { libc::fcntl(fd.as_raw_fd(), command, &raw const lock) };
            if result < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(0)
        }
        #[cfg(not(target_os = "linux"))]
        LockRange::Bytes { .. } => Err(Error::new(ErrorKind::Unsupported)),
        #[cfg(any(target_os = "solaris", target_os = "redox"))]
        LockRange::WholeFile => {
            let _ = (fd, mode, wait);
            Err(Error::new(ErrorKind::Unsupported))
        }
    }
}

/// `struct i2c_smbus_ioctl_data` (`linux/i2c-dev.h`).
#[cfg(target_os = "linux")]
#[repr(C)]
struct SmbusIoctl {
    read_write: u8,
    command: u8,
    size: u32,
    data: *mut SmbusData,
}

/// `union i2c_smbus_data` (`linux/i2c.h`): a byte, a word or a block of
/// `I2C_SMBUS_BLOCK_MAX + 2` bytes. Only the byte and word are used.
#[cfg(target_os = "linux")]
#[repr(C)]
union SmbusData {
    byte: u8,
    word: u16,
    block: [u8; 34],
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<SmbusData>() == 34);
    assert!(size_of::<SmbusIoctl>() == 8 + size_of::<usize>());
};

/// Runs an `I2cControl` on I²C adapter `fd` (`linux/i2c-dev.h`), returning
/// the function bits, the byte or word read, or zero.
#[cfg(target_os = "linux")]
fn i2c_control(fd: BorrowedFd<'_>, control: crate::op::I2cControl) -> Result<u32, Error> {
    use std::os::fd::AsRawFd;

    use crate::op::{I2cControl, Smbus, SmbusBit};

    const I2C_SLAVE: libc::Ioctl = 0x0703;
    const I2C_FUNCS: libc::Ioctl = 0x0705;
    const I2C_SMBUS: libc::Ioctl = 0x0720;
    const WRITE: u8 = 0;
    const READ: u8 = 1;
    const QUICK: u32 = 0;
    const BYTE: u32 = 1;
    const BYTE_DATA: u32 = 2;
    const WORD_DATA: u32 = 3;

    let fd = fd.as_raw_fd();
    let (read_write, command, size, data) = match control {
        I2cControl::Functions => {
            let mut funcs: libc::c_ulong = 0;
            // SAFETY: `fd` is borrowed for the call; `I2C_FUNCS` stores one
            // `unsigned long` through the pointer, which outlives the call.
            if unsafe { libc::ioctl(fd, I2C_FUNCS, &raw mut funcs) } == -1 {
                return Err(std::io::Error::last_os_error().into());
            }
            return u32::try_from(funcs).map_err(|_| Error::new(ErrorKind::Unsupported));
        }
        I2cControl::Select(address) => {
            // SAFETY: `fd` is borrowed for the call; `I2C_SLAVE` takes the
            // address as an integer and keeps no pointer.
            if unsafe { libc::ioctl(fd, I2C_SLAVE, libc::c_ulong::from(address.get())) } == -1 {
                return Err(std::io::Error::last_os_error().into());
            }
            return Ok(0);
        }
        I2cControl::Smbus(Smbus::Quick(SmbusBit::Read)) => (READ, 0, QUICK, None),
        I2cControl::Smbus(Smbus::Quick(SmbusBit::Write)) => (WRITE, 0, QUICK, None),
        I2cControl::Smbus(Smbus::ReceiveByte) => (READ, 0, BYTE, Some(SmbusData { byte: 0 })),
        I2cControl::Smbus(Smbus::SendByte(value)) => (WRITE, value, BYTE, None),
        I2cControl::Smbus(Smbus::ReadByte { command }) => {
            (READ, command, BYTE_DATA, Some(SmbusData { byte: 0 }))
        }
        I2cControl::Smbus(Smbus::WriteByte { command, value }) => {
            (WRITE, command, BYTE_DATA, Some(SmbusData { byte: value }))
        }
        I2cControl::Smbus(Smbus::ReadWord { command }) => {
            (READ, command, WORD_DATA, Some(SmbusData { word: 0 }))
        }
        I2cControl::Smbus(Smbus::WriteWord { command, value }) => {
            (WRITE, command, WORD_DATA, Some(SmbusData { word: value }))
        }
    };
    let mut data = data;
    let mut call = SmbusIoctl {
        read_write,
        command,
        size,
        data: data.as_mut().map_or(core::ptr::null_mut(), core::ptr::from_mut),
    };
    // SAFETY: `fd` is borrowed for the call; `I2C_SMBUS` reads `call` and,
    // for sizes that carry data, reads or writes the union it points to.
    // Both live on this stack frame until the call returns, and the kernel
    // keeps no pointer.
    if unsafe { libc::ioctl(fd, I2C_SMBUS, &raw mut call) } == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(match (read_write, size, data) {
        (READ, WORD_DATA, Some(data)) => {
            // SAFETY: a word read stores the word, initialised above.
            u32::from(unsafe { data.word })
        }
        (READ, _, Some(data)) => {
            // SAFETY: a byte read stores the byte, initialised above.
            u32::from(unsafe { data.byte })
        }
        _ => 0,
    })
}

/// Waits until terminal device `fd` has sent what was written to it.
#[cfg(not(target_os = "redox"))]
pub(crate) fn drain_serial(fd: BorrowedFd<'_>) -> Result<u32, Error> {
    rustix::io::retry_on_intr(|| rustix::termios::tcdrain(fd))?;
    Ok(0)
}

/// The events [`wait_modem_lines`] takes.
#[cfg(target_os = "linux")]
pub(crate) const MODEM_LINES: SerialEvents = SerialEvents::CTS
    .union(SerialEvents::DSR)
    .union(SerialEvents::CARRIER)
    .union(SerialEvents::RING);

/// Waits until one of `events` changes on serial device `fd`, and returns the bits of
/// those that did.
#[cfg(target_os = "linux")]
pub(crate) fn wait_modem_lines(fd: BorrowedFd<'_>, events: SerialEvents) -> Result<u32, Error> {
    use std::os::fd::AsRawFd as _;

    /// The start of `struct serial_icounter_struct`, whose fields are all `int`: how often
    /// CTS, DSR, RNG and DCD changed.
    const COUNTERS: usize = 20;
    let counts = || {
        let mut counts = [0; COUNTERS];
        // SAFETY: the request fills the struct, which has the size of `counts`.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGICOUNT, counts.as_mut_ptr()) } == -1 {
            return Err(Error::from(std::io::Error::last_os_error()));
        }
        let [cts, dsr, ring, carrier, ..]: [libc::c_int; COUNTERS] = counts;
        Ok([cts, dsr, ring, carrier])
    };
    let mut lines: libc::c_ulong = 0;
    for (event, line) in [
        (SerialEvents::CTS, libc::TIOCM_CTS),
        (SerialEvents::DSR, libc::TIOCM_DSR),
        (SerialEvents::RING, libc::TIOCM_RNG),
        (SerialEvents::CARRIER, libc::TIOCM_CAR),
    ] {
        if events.contains(event) {
            lines |= libc::c_ulong::from(line.cast_unsigned());
        }
    }
    let before = counts()?;
    loop {
        // SAFETY: the request takes the lines by value.
        let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCMIWAIT, lines) };
        let failed = (result == -1).then(|| Error::from(std::io::Error::last_os_error()));
        if let Some(error) = failed.filter(|error| error.os_code() != libc::EINTR) {
            return Err(error);
        }
        let mut seen = SerialEvents::empty();
        let order =
            [SerialEvents::CTS, SerialEvents::DSR, SerialEvents::RING, SerialEvents::CARRIER];
        for (event, (before, now)) in order.into_iter().zip(before.into_iter().zip(counts()?)) {
            seen.set(event, before != now);
        }
        let seen = seen.intersection(events);
        if !seen.is_empty() {
            return Ok(seen.bits());
        }
    }
}

/// Runs a `SerialControl` on terminal device `fd` at once. A configuration
/// the kernel did not apply as asked is rolled back: [`Moved::Unknown`]
/// marks the failure whose rollback also failed.
pub(crate) fn serial_control(
    fd: BorrowedFd<'_>,
    control: crate::op::SerialControl,
) -> (Result<u32, Error>, Moved) {
    use crate::op::{SerialAccess, SerialControl, SerialQueue};
    use rustix::termios::{QueueSelector, tcflush};
    #[cfg(not(target_os = "redox"))]
    use rustix::termios::{ioctl_tiocexcl, ioctl_tiocnxcl};

    let result = match control {
        SerialControl::Configure(config) => return configure_serial(fd, config),
        SerialControl::Discard(queue) => tcflush(
            fd,
            match queue {
                SerialQueue::Input => QueueSelector::IFlush,
                SerialQueue::Output => QueueSelector::OFlush,
                SerialQueue::Both => QueueSelector::IOFlush,
            },
        ),
        #[cfg(not(target_os = "redox"))]
        SerialControl::Access(SerialAccess::Exclusive) => ioctl_tiocexcl(fd),
        #[cfg(not(target_os = "redox"))]
        SerialControl::Access(SerialAccess::Shared) => ioctl_tiocnxcl(fd),
        #[cfg(target_os = "redox")]
        SerialControl::Access(SerialAccess::Exclusive | SerialAccess::Shared) => {
            Err(Errno::OPNOTSUPP)
        }
    };
    (result.map(|()| 0).map_err(Error::from), Moved::Nothing)
}

/// The `c_cflag` bits [`SerialConfig`](crate::op::SerialConfig) sets.
fn serial_control_mask() -> rustix::termios::ControlModes {
    use rustix::termios::ControlModes as C;
    let hardware = core::cfg_select! {
        target_os = "redox" => C::empty(),
        _ => C::CRTSCTS,
    };
    C::CSIZE | C::PARENB | C::PARODD | C::CSTOPB | hardware
}

/// `tcsetattr(TCSANOW)` in raw mode, then a read-back of every requested
/// setting. `tcsetattr` succeeds when any change applied, and some drivers
/// accept settings they ignore (a FreeBSD pseudoterminal keeps 115200
/// for faster rates; a Linux one keeps `CS8` without parity).
fn configure_serial(
    fd: BorrowedFd<'_>,
    config: crate::op::SerialConfig,
) -> (Result<u32, Error>, Moved) {
    use crate::op::{DataBits, FlowControl, Parity, StopBits};
    use rustix::termios::{
        ControlModes as C, InputModes as I, OptionalActions, tcgetattr, tcsetattr,
    };

    let saved = match tcgetattr(fd) {
        Ok(saved) => saved,
        Err(error) => return (Err(error.into()), Moved::Nothing),
    };
    let mut wanted = saved.clone();
    wanted.make_raw();
    if let Err(error) = wanted.set_speed(config.baud.get()) {
        return (Err(error.into()), Moved::Nothing);
    }
    let size = match config.data_bits {
        DataBits::Five => C::CS5,
        DataBits::Six => C::CS6,
        DataBits::Seven => C::CS7,
        DataBits::Eight => C::CS8,
    };
    let parity = match config.parity {
        Parity::None => C::empty(),
        Parity::Even => C::PARENB,
        Parity::Odd => C::PARENB | C::PARODD,
    };
    let stop = match config.stop_bits {
        StopBits::One => C::empty(),
        StopBits::Two => C::CSTOPB,
    };
    let (hardware, software) = match config.flow {
        FlowControl::None => (C::empty(), I::empty()),
        #[cfg(not(target_os = "redox"))]
        FlowControl::Hardware => (C::CRTSCTS, I::empty()),
        #[cfg(target_os = "redox")]
        FlowControl::Hardware => return (Err(Error::new(ErrorKind::Unsupported)), Moved::Nothing),
        FlowControl::Software => (C::empty(), I::IXON | I::IXOFF),
    };
    wanted.control_modes.remove(serial_control_mask());
    wanted.control_modes.insert(size | parity | stop | hardware | C::CREAD | C::CLOCAL);
    wanted.input_modes.remove(I::IXON | I::IXOFF);
    wanted.input_modes.insert(software);
    // A failed `tcsetattr` changed nothing.
    if let Err(error) = tcsetattr(fd, OptionalActions::Now, &wanted) {
        return (Err(error.into()), Moved::Nothing);
    }
    let applied = tcgetattr(fd).is_ok_and(|applied| {
        applied.input_speed() == wanted.input_speed()
            && applied.output_speed() == wanted.output_speed()
            && applied.control_modes & serial_control_mask()
                == wanted.control_modes & serial_control_mask()
            && applied.input_modes & (I::IXON | I::IXOFF)
                == wanted.input_modes & (I::IXON | I::IXOFF)
    });
    if applied {
        return (Ok(0), Moved::Nothing);
    }
    let restored = tcsetattr(fd, OptionalActions::Now, &saved).is_ok();
    (
        Err(Error::new(ErrorKind::Unsupported)),
        if restored { Moved::Nothing } else { Moved::Unknown },
    )
}

/// Room for any socket address the system reports, aligned for the
/// `sockaddr` structures read out of it.
#[repr(C, align(8))]
struct NameRoom([u8; size_of::<libc::sockaddr_storage>()]);

const _: () = assert!(align_of::<libc::sockaddr_storage>() <= align_of::<NameRoom>());

/// `getsockname` or `getpeername` on `fd`, decoded as integers
/// (AGENTS §10): the family first, then only as many bytes as the call
/// reported. Never waits.
///
/// # Errors
///
/// The call's error (`NotConnected` for an unconnected peer, the
/// system's code for a descriptor that is not a socket), `InvalidInput`
/// for a Unix-domain name too long for `sun_path`, and `Unsupported` for
/// another family or a length that does not fit it.
pub(crate) fn socket_name(
    fd: BorrowedFd<'_>,
    side: super::NameSide,
) -> Result<crate::net::SocketName, Error> {
    use std::os::fd::AsRawFd as _;
    let mut room = NameRoom([0; size_of::<libc::sockaddr_storage>()]);
    let mut len = libc::socklen_t::try_from(size_of::<NameRoom>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let raw = (&raw mut room).cast::<libc::sockaddr>();
    let rc = match side {
        // SAFETY: `fd` is open for the borrow; `room` is writable for
        // `len` bytes, which the call does not exceed, and `len` is
        // writable.
        super::NameSide::Local => unsafe { libc::getsockname(fd.as_raw_fd(), raw, &raw mut len) },
        // SAFETY: as for `getsockname`.
        super::NameSide::Peer => unsafe { libc::getpeername(fd.as_raw_fd(), raw, &raw mut len) },
    };
    if rc != 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return Err(Errno::from_raw_os_error(code.unwrap_or(libc::EIO)).into());
    }
    // The peer in a socket pair on illumos.
    #[cfg(event_ports)]
    if len == 0 {
        return Ok(crate::net::SocketName::Unnamed);
    }
    // A name longer than the room is reported at its full length.
    let len = crate::num::usize_from(len).min(size_of::<NameRoom>());
    let bytes = room.0.get(..len).unwrap_or_default();
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if socket_family(bytes) == Some(libc::AF_BLUETOOTH) {
        return crate::net::bluetooth::decode_unix_sockaddr(bytes, bluetooth_socket_protocol(fd)?)
            .map(crate::net::SocketName::Bluetooth);
    }
    #[cfg(target_os = "freebsd")]
    if let Some(address) = crate::net::hyperv::decode(bytes) {
        return Ok(crate::net::SocketName::HyperV(address));
    }
    #[cfg(any(target_os = "linux", target_os = "netbsd"))]
    let can_protocol = if socket_family(bytes) == Some(crate::num::can_family_number()) {
        #[cfg(target_os = "linux")]
        {
            Some(can_socket_protocol(fd)?)
        }
        #[cfg(target_os = "netbsd")]
        {
            None
        }
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "netbsd")))]
    let can_protocol = None;
    if can_protocol.is_some() {
        decode_name_with_can_protocol(bytes, can_protocol)
    } else {
        decode_name(bytes)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn bluetooth_socket_protocol(fd: BorrowedFd<'_>) -> Result<crate::net::BluetoothProtocol, Error> {
    use crate::net::BluetoothProtocol;
    use rustix::net::{SocketType, sockopt};

    let protocol = match sockopt::socket_type(fd)? {
        SocketType::STREAM => BluetoothProtocol::Rfcomm,
        SocketType::SEQPACKET => BluetoothProtocol::L2cap,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    // Linux also has L2CAP streams, and SCO uses sequenced packets.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if sockopt::socket_protocol(fd)?.map_or(0, |raw| raw.as_raw().get()) != protocol.as_raw() {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(protocol)
}

/// `struct ucred` in `include/linux/socket.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct PeerRecord {
    process: u32,
    user: u32,
    group: u32,
}

#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<PeerRecord>() == size_of::<libc::ucred>());

/// Who holds the other end of a Unix-domain socket.
#[cfg_attr(
    not(any(target_os = "linux", kqueue)),
    expect(clippy::missing_const_for_fn, reason = "reads the socket on the other systems")
)]
pub(crate) fn peer_identity(fd: BorrowedFd<'_>) -> Result<crate::net::PeerIdentity, Error> {
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    use core::num::NonZeroU32;

    core::cfg_select! {
        target_os = "linux" => {
            let peer: PeerRecord = socket_option(fd, libc::SOL_SOCKET, libc::SO_PEERCRED)?;
            let process = NonZeroU32::new(peer.process);
            // No process alone may also mean one in another PID namespace.
            if process.is_none() && peer.user == u32::MAX {
                return Err(Error::new(ErrorKind::NotConnected));
            }
            Ok(crate::net::PeerIdentity { process, user: Some(peer.user), group: Some(peer.group) })
        }
        kqueue => {
            use std::os::fd::AsRawFd as _;

            let (mut user, mut group) = (0, 0);
            // SAFETY: the descriptor is open for the borrow, and both outputs are writable.
            if unsafe { libc::getpeereid(fd.as_raw_fd(), &raw mut user, &raw mut group) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let process = core::cfg_select! {
                target_vendor = "apple" => {
                    NonZeroU32::new(socket_option(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID)?)
                }
                _ => None,
            };
            Ok(crate::net::PeerIdentity { process, user: Some(user), group: Some(group) })
        }
        _ => {
            let _ = fd;
            Err(Error::new(ErrorKind::Unsupported))
        }
    }
}

/// Reads one fixed-size option of a socket.
#[cfg(any(
    target_os = "linux",
    target_vendor = "apple",
    all(
        feature = "quic",
        any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly")
    )
))]
fn socket_option<T: bytemuck::Pod>(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
) -> Result<T, Error> {
    use std::os::fd::AsRawFd as _;

    let mut value = T::zeroed();
    let mut len = crate::num::size_u32::<T>();
    // SAFETY: the live descriptor is borrowed for this call, and both output
    // pointers name initialized, writable storage of the lengths passed. Any
    // bytes the kernel writes are a valid `T`.
    let result = unsafe {
        libc::getsockopt(fd.as_raw_fd(), level, name, (&raw mut value).cast(), &raw mut len)
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if len != crate::num::size_u32::<T>() {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(value)
}

/// `SOL_L2CAP` in `<bluetooth/bluetooth.h>`.
#[cfg(target_os = "linux")]
pub(crate) const SOL_L2CAP: libc::c_int = 6;

/// Succeeds once a Bluetooth socket is connected.
#[cfg(all(feature = "quic", target_os = "linux"))]
pub(crate) fn bluetooth_connected(
    fd: BorrowedFd<'_>,
    protocol: crate::net::BluetoothProtocol,
) -> Result<(), Error> {
    const SOL_RFCOMM: libc::c_int = 18;
    // `L2CAP_CONNINFO` and `RFCOMM_CONNINFO`: a u16 handle and three class
    // bytes, padded to six.
    const CONNINFO: libc::c_int = 2;
    let level = match protocol {
        crate::net::BluetoothProtocol::Rfcomm => SOL_RFCOMM,
        crate::net::BluetoothProtocol::L2cap => SOL_L2CAP,
    };
    socket_option::<[u16; 3]>(fd, level, CONNINFO).map(|_| ())
}

/// `struct l2cap_options` in `include/net/bluetooth/l2cap.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
pub(crate) struct L2capOptions {
    pub(crate) outgoing_mtu: u16,
    pub(crate) incoming_mtu: u16,
    flush_timeout: u16,
    mode: u8,
    fcs: u8,
    max_transmit: u8,
    pad: u8,
    window: u16,
}
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<L2capOptions>() == 12);
#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::offset_of!(L2capOptions, window) == 10);
#[cfg(target_os = "linux")]
pub(crate) const L2CAP_OPTIONS: libc::c_int = 1;

#[cfg(target_os = "linux")]
impl L2capOptions {
    /// The options of an L2CAP socket.
    pub(crate) fn of(fd: BorrowedFd<'_>) -> Result<Self, Error> {
        socket_option(fd, SOL_L2CAP, L2CAP_OPTIONS)
    }
}

/// The largest record a connected L2CAP socket's peer accepts.
#[cfg(all(feature = "quic", target_os = "linux"))]
pub(crate) fn l2cap_outgoing_mtu(fd: BorrowedFd<'_>) -> Result<u16, Error> {
    L2capOptions::of(fd).map(|options| options.outgoing_mtu)
}

/// The largest record a connected L2CAP socket's peer accepts.
#[cfg(all(
    feature = "quic",
    any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly")
))]
pub(crate) fn l2cap_outgoing_mtu(fd: BorrowedFd<'_>) -> Result<u16, Error> {
    // `SOL_L2CAP` in FreeBSD's `ng_btsocket.h`, `BTPROTO_L2CAP` elsewhere.
    const LEVEL: libc::c_int = if cfg!(target_os = "freebsd") { 0x1609 } else { 2 };
    const SO_L2CAP_OMTU: libc::c_int = 2;
    socket_option(fd, LEVEL, SO_L2CAP_OMTU)
}

/// The name in `bytes`, the reported part of a `sockaddr`.
fn decode_name(bytes: &[u8]) -> Result<crate::net::SocketName, Error> {
    decode_name_with_can_protocol(bytes, None)
}

fn socket_family(bytes: &[u8]) -> Option<libc::c_int> {
    let family_at = core::mem::offset_of!(libc::sockaddr, sa_family);
    match size_of::<libc::sa_family_t>() {
        1 => bytes.get(family_at).map(|&byte| libc::c_int::from(byte)),
        _ => bytes
            .get(family_at..)
            .and_then(<[u8]>::first_chunk::<2>)
            .map(|pair| libc::c_int::from(u16::from_ne_bytes(*pair))),
    }
}

#[cfg(target_os = "linux")]
fn can_socket_protocol(fd: BorrowedFd<'_>) -> Result<u32, Error> {
    use crate::net::CanProtocol;
    use rustix::net::{SocketType, sockopt};

    if let Some(protocol) = sockopt::socket_protocol(fd)? {
        return Ok(protocol.as_raw().get());
    }
    // CAN_RAW and CAN_ISOTP on Linux 6.8 report SO_PROTOCOL == 0.
    // RAW identifies CAN_RAW; other datagram protocols require a positive probe.
    match sockopt::socket_type(fd)? {
        SocketType::RAW => Ok(CanProtocol::Raw.as_raw()),
        SocketType::DGRAM => can_isotp_protocol(fd),
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

#[cfg(target_os = "linux")]
fn can_isotp_protocol(fd: BorrowedFd<'_>) -> Result<u32, Error> {
    can_isotp_flags(fd).map(|_| crate::net::CanProtocol::IsoTp.as_raw())
}

/// The `CAN_ISOTP_*` flags of an ISO-TP socket.
#[cfg(target_os = "linux")]
pub(crate) fn can_isotp_flags(fd: BorrowedFd<'_>) -> Result<u32, Error> {
    // `SOL_CAN_ISOTP` and `CAN_ISOTP_OPTS` in <linux/can/isotp.h>. Its
    // `struct can_isotp_options` is two u32 and four u8 fields, flags first.
    const SOL_CAN_ISOTP: libc::c_int = 106;
    const CAN_ISOTP_OPTS: libc::c_int = 1;
    let [flags, ..] = socket_option::<[u32; 3]>(fd, SOL_CAN_ISOTP, CAN_ISOTP_OPTS)?;
    Ok(flags)
}

/// Whether a J1939 socket takes messages for other addresses.
#[cfg(all(feature = "quic", target_os = "linux"))]
pub(crate) fn can_j1939_promiscuous(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    // <linux/can/j1939.h>
    const SOL_CAN_J1939: libc::c_int = 107;
    const SO_J1939_PROMISC: libc::c_int = 2;
    socket_option::<libc::c_int>(fd, SOL_CAN_J1939, SO_J1939_PROMISC).map(|on| on != 0)
}

/// A `CAN_RAW` socket option in `<linux/can/raw.h>`.
#[cfg(all(feature = "quic", target_os = "linux"))]
#[derive(Debug, Clone, Copy)]
pub(crate) enum CanRawOption {
    /// Accept only this identifier under this mask (`CAN_RAW_FILTER`).
    Filter { id: u32, mask: u32 },
    /// Send and receive FD frames (`CAN_RAW_FD_FRAMES`).
    FdFrames,
    /// Send and receive XL frames (`CAN_RAW_XL_FRAMES`, Linux 6.2).
    XlFrames,
}

/// Sets one option of a raw CAN socket.
#[cfg(all(feature = "quic", target_os = "linux"))]
pub(crate) fn set_can_raw_option(fd: BorrowedFd<'_>, option: CanRawOption) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;

    const SOL_CAN_RAW: libc::c_int = 101;
    let (name, words, len) = match option {
        CanRawOption::Filter { id, mask } => (1, [id, mask], size_of::<[u32; 2]>()),
        CanRawOption::FdFrames => (5, [1, 0], size_of::<u32>()),
        CanRawOption::XlFrames => (7, [1, 0], size_of::<u32>()),
    };
    let len = libc::socklen_t::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: the live descriptor is borrowed for this call, and `words` is
    // readable for `len` bytes, at most its size.
    let result = unsafe {
        libc::setsockopt(fd.as_raw_fd(), SOL_CAN_RAW, name, (&raw const words).cast(), len)
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// The MTU of a network interface (`SIOCGIFMTU`).
#[cfg(all(feature = "quic", target_os = "linux"))]
pub(crate) fn interface_mtu(
    fd: BorrowedFd<'_>,
    interface: crate::net::InterfaceIndex,
) -> Result<usize, Error> {
    use std::os::fd::AsRawFd as _;

    /// `struct ifreq` with its integer member; the union is 24 bytes on
    /// 64-bit and 16 on 32-bit systems.
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
    struct Request {
        name: [u8; libc::IFNAMSIZ],
        mtu: i32,
        rest: [u8; size_of::<libc::ifreq>() - libc::IFNAMSIZ - 4],
    }
    const _: () = assert!(size_of::<Request>() == size_of::<libc::ifreq>());

    let invalid = || Error::new(ErrorKind::InvalidInput);
    let index = u32::try_from(interface.get()).map_err(|_| invalid())?;
    let name = rustix::net::netdevice::index_to_name_inlined(fd, index)?;
    let mut request: Request = bytemuck::Zeroable::zeroed();
    // The name leaves room for its terminating zero.
    request
        .name
        .get_mut(..name.as_bytes().len())
        .ok_or_else(invalid)?
        .copy_from_slice(name.as_bytes());
    // SAFETY: the live descriptor is borrowed for this call, and `request` is
    // initialized, writable and as large as the kernel's `struct ifreq`.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFMTU, &raw mut request) };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    usize::try_from(request.mtu).map_err(|_| invalid())
}

// Peer address mirrors. `head` holds the family (and BSD length) bytes that
// `socket_family` already decoded; `tail` absorbs per-OS trailing fields.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
pub(super) struct PeerV4 {
    head: [u8; 2],
    port: u16,
    pub(super) ip: [u8; 4],
    tail: [u8; size_of::<libc::sockaddr_in>() - 8],
}

#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
pub(super) struct PeerV6 {
    head: [u8; 2],
    port: u16,
    pub(super) flowinfo: u32,
    pub(super) ip: [u8; 16],
    pub(super) scope_id: u32,
    tail: [u8; size_of::<libc::sockaddr_in6>() - 28],
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerVsock {
    head: [u8; 2],
    reserved: u16,
    port: u32,
    cid: u32,
    tail: [u8; size_of::<libc::sockaddr_vm>() - 12],
}

/// The fixed prefix of `sockaddr_ll` before `sll_addr`; Linux returns only
/// it and `sll_halen` address bytes.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerPacket {
    head: [u8; 2],
    protocol: u16,
    interface: i32,
    hardware: u16,
    kind: u8,
    halen: u8,
}

#[cfg(target_os = "linux")]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<PeerPacket>() == offset_of!(libc::sockaddr_ll, sll_addr));
    assert!(offset_of!(PeerPacket, protocol) == offset_of!(libc::sockaddr_ll, sll_protocol));
    assert!(offset_of!(PeerPacket, interface) == offset_of!(libc::sockaddr_ll, sll_ifindex));
    assert!(offset_of!(PeerPacket, halen) == offset_of!(libc::sockaddr_ll, sll_halen));
};

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct PeerNetlink {
    head: [u8; 2],
    pad: u16,
    pid: u32,
    groups: u32,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<PeerV4>() == size_of::<libc::sockaddr_in>());
    assert!(offset_of!(PeerV4, port) == offset_of!(libc::sockaddr_in, sin_port));
    assert!(offset_of!(PeerV4, ip) == offset_of!(libc::sockaddr_in, sin_addr));
    assert!(size_of::<PeerV6>() == size_of::<libc::sockaddr_in6>());
    assert!(offset_of!(PeerV6, port) == offset_of!(libc::sockaddr_in6, sin6_port));
    assert!(offset_of!(PeerV6, flowinfo) == offset_of!(libc::sockaddr_in6, sin6_flowinfo));
    assert!(offset_of!(PeerV6, ip) == offset_of!(libc::sockaddr_in6, sin6_addr));
    assert!(offset_of!(PeerV6, scope_id) == offset_of!(libc::sockaddr_in6, sin6_scope_id));
};

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<PeerVsock>() == size_of::<libc::sockaddr_vm>());
    assert!(offset_of!(PeerVsock, port) == offset_of!(libc::sockaddr_vm, svm_port));
    assert!(offset_of!(PeerVsock, cid) == offset_of!(libc::sockaddr_vm, svm_cid));
};

#[cfg(target_os = "linux")]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<PeerNetlink>() == size_of::<libc::sockaddr_nl>());
    assert!(offset_of!(PeerNetlink, pid) == offset_of!(libc::sockaddr_nl, nl_pid));
    assert!(offset_of!(PeerNetlink, groups) == offset_of!(libc::sockaddr_nl, nl_groups));
};

/// The source of a received message. rustix's own conversion panics on the
/// padded paths that OpenBSD reports.
#[cfg(all(feature = "quic", not(target_os = "redox")))]
pub(crate) fn source_name(
    address: &rustix::net::SocketAddrAny,
) -> Result<crate::net::SocketName, Error> {
    let len = crate::num::usize_from(address.addr_len());
    // SAFETY: rustix keeps `addr_len` initialized bytes at this pointer for as
    // long as the borrowed address lives.
    let bytes = unsafe { core::slice::from_raw_parts(address.as_ptr().cast::<u8>(), len) };
    decode_name(bytes)
}

fn decode_name_with_can_protocol(
    bytes: &[u8],
    can_protocol: Option<u32>,
) -> Result<crate::net::SocketName, Error> {
    use crate::abi::prefix;
    use crate::net::SocketName;
    use core::mem::offset_of;
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    let unsupported = || Error::new(ErrorKind::Unsupported);
    let _ = can_protocol;
    let family = socket_family(bytes);
    match family.ok_or_else(unsupported)? {
        libc::AF_INET => {
            let raw = prefix::<PeerV4>(bytes).ok_or_else(unsupported)?;
            // The address and port are in network order.
            let port = u16::from_be(raw.port);
            Ok(SocketName::Ip(SocketAddrV4::new(Ipv4Addr::from(raw.ip), port).into()))
        }
        libc::AF_INET6 => {
            let raw = prefix::<PeerV6>(bytes).ok_or_else(unsupported)?;
            let port = u16::from_be(raw.port);
            // As the standard library converts it.
            let ip = Ipv6Addr::from(raw.ip);
            let address = SocketAddrV6::new(ip, port, raw.flowinfo, raw.scope_id);
            Ok(SocketName::Ip(address.into()))
        }
        libc::AF_UNIX => {
            let path = bytes.get(offset_of!(libc::sockaddr_un, sun_path)..).unwrap_or_default();
            SocketName::from_sun_path(path)
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        libc::AF_VSOCK => {
            let raw = prefix::<PeerVsock>(bytes).ok_or_else(unsupported)?;
            Ok(SocketName::Vsock(crate::net::VsockAddress::new(raw.cid, raw.port)))
        }
        #[cfg(target_os = "linux")]
        libc::AF_NETLINK => {
            let raw = prefix::<PeerNetlink>(bytes).ok_or_else(unsupported)?;
            Ok(SocketName::Netlink(crate::net::NetlinkAddress::new(raw.pid, raw.groups)))
        }
        #[cfg(target_os = "linux")]
        libc::AF_PACKET => {
            // Linux returns only the prefix and sll_halen bytes, including
            // just the prefix for an all-interface packet socket.
            let head = prefix::<PeerPacket>(bytes).ok_or_else(unsupported)?;
            let tail = bytes.get(size_of::<PeerPacket>()..).unwrap_or_default();
            if usize::from(head.halen) > tail.len() {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            crate::net::PacketAddress::from_sockaddr(head.interface, head.protocol, head.halen)
                .map(SocketName::Packet)
        }
        #[cfg(target_os = "linux")]
        libc::AF_TIPC => crate::net::SystemAddress::from_tipc_name(bytes)
            .map(SocketName::Tipc)
            .ok_or_else(unsupported),
        #[cfg(any(target_os = "linux", target_os = "netbsd"))]
        family if family == crate::num::can_family_number() => {
            #[cfg(target_os = "linux")]
            {
                let protocol = can_protocol
                    .and_then(crate::net::CanProtocol::from_raw)
                    .ok_or_else(unsupported)?;
                crate::net::CanAddress::decode_sockaddr(bytes, protocol).map(SocketName::Can)
            }
            #[cfg(target_os = "netbsd")]
            {
                crate::net::CanAddress::decode_sockaddr(bytes).map(SocketName::Can)
            }
        }
        _ => Err(unsupported()),
    }
}

#[cfg(all(kani, target_os = "linux"))]
#[path = "../../tests/kani/linux/sys/unix/names.rs"]
mod name_proofs;

#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
#[path = "../../tests/unit/unix/sys/unix_name.rs"]
mod name_tests;

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly")
))]
#[path = "../../tests/unit/unix/sys/unix_bluetooth.rs"]
mod bluetooth_unit_tests;
#[cfg(all(test, any(target_os = "linux", target_os = "netbsd")))]
#[path = "../../tests/unit/unix/sys/unix_packet_can.rs"]
mod packet_can_unit_tests;

#[cfg(all(test, target_os = "linux", not(miri)))]
#[path = "../../tests/kernel/linux/sys/unix/packet_can.rs"]
mod packet_can_kernel_tests;

#[cfg(all(test, target_os = "netbsd", not(miri)))]
#[path = "../../tests/kernel/netbsd/sys/unix/packet_can.rs"]
mod packet_can_kernel_tests;

#[cfg(target_os = "macos")]
pub(crate) fn event_filter(socket: BorrowedFd<'_>, filter: [u32; 3]) -> Result<[u32; 3], Error> {
    use rustix::ioctl::{Getter, Setter, ioctl, opcode};
    // sys/kern_event.h: kev_request is three consecutive uint32_t fields.
    const SET: rustix::ioctl::Opcode = opcode::write::<[u32; 3]>(b'e', 2);
    const GET: rustix::ioctl::Opcode = opcode::read::<[u32; 3]>(b'e', 3);
    // SAFETY: SIOCSKEVFILT reads exactly one initialized kev_request.
    let set = unsafe { Setter::<SET, _>::new(filter) };
    // SAFETY: the setter owns the entire request for the synchronous ioctl.
    unsafe { ioctl(socket, set) }?;
    // SAFETY: SIOCGKEVFILT writes the complete integer triple on success.
    let get = unsafe { Getter::<GET, [u32; 3]>::new() };
    // SAFETY: the getter supplies writable storage for the duration of the call.
    Ok(unsafe { ioctl(socket, get) }?)
}

#[cfg(target_os = "macos")]
pub(crate) fn control_id(socket: BorrowedFd<'_>, info: &mut libc::ctl_info) -> Result<u32, Error> {
    use rustix::ioctl::{Updater, ioctl};
    // SAFETY: CTLIOCGINFO updates a named ctl_info in place.
    let query = unsafe { Updater::<{ libc::CTLIOCGINFO }, _>::new(info) };
    // SAFETY: the initialized structure is exclusively borrowed until ioctl returns.
    unsafe { ioctl(socket, query) }?;
    Ok(info.ctl_id)
}

#[cfg(all(test, target_os = "macos", not(miri)))]
#[path = "../../tests/kernel/macos/sys/unix/system.rs"]
mod system_tests;

/// Darwin net/ndrv.h uses a pointer to a synchronous array of demux descriptors.
#[cfg(target_os = "macos")]
pub(crate) fn attach_ndrv(
    address: crate::net::SystemAddress,
    family: core::num::NonZeroU32,
    ether_type: u16,
) -> Result<std::os::fd::OwnedFd, Error> {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct Demux {
        kind: u16,
        length: u16,
        data: [u8; 28],
    }
    #[repr(C)]
    struct Protocol {
        version: u32,
        family: u32,
        count: u32,
        #[cfg(target_pointer_width = "64")]
        padding: u32,
        list: *const Demux,
    }
    const _: () = assert!(size_of::<Demux>() == 32);
    const _: () =
        assert!(size_of::<Protocol>() == 3 * size_of::<usize>() || size_of::<Protocol>() == 16);
    let fd = new_socket(SocketDomain::Ndrv, SocketType::Raw)?;
    rustix::net::bind(&fd, &address)?;
    let mut demux = Demux { kind: 4, length: 2, data: [0; 28] };
    demux.data[..2].copy_from_slice(&ether_type.to_be_bytes());
    let protocol = Protocol {
        version: 1,
        family: family.get(),
        count: 1,
        #[cfg(target_pointer_width = "64")]
        padding: 0,
        list: &raw const demux,
    };
    let len = libc::socklen_t::try_from(size_of::<Protocol>())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    // SAFETY: NDRV_SETDMXSPEC copies the protocol and its one initialized
    // descriptor during this call. The private fd remains bound throughout.
    let result =
        unsafe { libc::setsockopt(fd.as_raw_fd(), 0, 4, (&raw const protocol).cast(), len) };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}
