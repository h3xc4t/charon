//! File watches of the event-port driver (`PORT_SOURCE_FILE`).
//!
//! The port watches a file by name and reports a rename or a delete only
//! under its real one, so a watch looks up the name its descriptor has now
//! and checks that it still leads to the same file.

use core::ffi::CStr;
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::fs::{AtFlags, CWD, FileType, fstat, readlinkat_raw, statat};
use rustix::io::Errno;

use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::VnodeEvents;
use crate::sys::HeldDescriptor;

/// `<port.h>`; not in `libc`.
const FILE_MODIFIED: i32 = 0x2;
const FILE_ATTRIB: i32 = 0x4;
const FILE_DELETE: i32 = 0x10;
/// Another file took the name.
const FILE_RENAME_TO: i32 = 0x20;
const FILE_RENAME_FROM: i32 = 0x40;
const UNMOUNTED: i32 = 0x2000_0000;
const MOUNTEDOVER: i32 = 0x4000_0000;

/// What a caller can ask for. The rest of [`VnodeEvents`] has no event.
const REPORTED: VnodeEvents = VnodeEvents::WRITE
    .union(VnodeEvents::ATTRIB)
    .union(VnodeEvents::DELETE)
    .union(VnodeEvents::RENAME)
    .union(VnodeEvents::REVOKE);

/// `PATH_MAX`, which counts the NUL, and one more.
const PATH: usize = 1025;

/// `struct file_obj` of `<sys/port.h>`. The port identifies a watch by its
/// address, and reads it only while associating.
#[repr(C)]
#[derive(Debug)]
struct FileObject {
    times: [libc::timespec; 3],
    pad: [usize; 3],
    name: *const libc::c_char,
}

const _: () = assert!(size_of::<FileObject>() == 80);

/// One watched file. Its address in its slot names it to the port, so it
/// must not move while associated.
#[derive(Debug)]
pub(super) struct Watch {
    descriptor: HeldDescriptor,
    events: VnodeEvents,
    object: FileObject,
}

/// Seconds and nanoseconds, as `stat(2)` gives them.
const fn time(seconds: libc::time_t, nanoseconds: libc::c_long) -> libc::timespec {
    libc::timespec { tv_sec: seconds, tv_nsec: nanoseconds }
}

impl Watch {
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] for events the port cannot report, and
    /// [`ErrorKind::InvalidInput`] for something other than a named file.
    pub(super) fn new(descriptor: HeldDescriptor, events: VnodeEvents) -> Result<Self, Error> {
        if !REPORTED.contains(events) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let object = FileObject { times: [time(0, 0); 3], pad: [0; 3], name: core::ptr::null() };
        Ok(Self { descriptor, events, object })
    }

    /// Associates the file's present name with the port, once.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if the descriptor is no file or has no
    /// name left, `EAGAIN` if the name went to another file meanwhile.
    pub(super) fn associate(
        &mut self,
        port: BorrowedFd<'_>,
        cookie: CompletionCookie,
    ) -> Result<(), Error> {
        let fd = self.descriptor.borrow();
        let file = fstat(fd)?;
        let (FileType::RegularFile | FileType::Directory | FileType::Fifo) =
            FileType::from_raw_mode(file.st_mode)
        else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        let mut proc_name = [0_u8; 32];
        let mut path = [0_u8; PATH];
        let name = name_of(fd, &mut proc_name, &mut path)?;
        let same = || {
            statat(CWD, name, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|named| (named.st_dev, named.st_ino) == (file.st_dev, file.st_ino))
        };
        if !same() {
            return Err(Errno::AGAIN.into());
        }
        // A change after these times ends the watch at once.
        self.object.times = [
            time(file.st_atime, file.st_atime_nsec),
            time(file.st_mtime, file.st_mtime_nsec),
            time(file.st_ctime, file.st_ctime_nsec),
        ];
        self.object.name = name.as_ptr();
        let mut wanted = 0;
        if self.events.contains(VnodeEvents::WRITE) {
            wanted |= FILE_MODIFIED;
        }
        if self.events.contains(VnodeEvents::ATTRIB) {
            wanted |= FILE_ATTRIB;
        }
        // SAFETY: the object and the name it points to are live for the call,
        // which copies both. The port keeps only the object's address.
        let result = unsafe {
            libc::port_associate(
                port.as_raw_fd(),
                libc::PORT_SOURCE_FILE,
                self.identity(),
                wanted,
                super::user_data(cookie),
            )
        };
        self.object.name = core::ptr::null();
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // The name may have gone to another file since the check above.
        if same() {
            return Ok(());
        }
        self.dissociate(port);
        Err(Errno::AGAIN.into())
    }

    fn identity(&self) -> libc::uintptr_t {
        (&raw const self.object).expose_provenance()
    }

    /// Ends the association, and drops an event the port has queued for it.
    pub(super) fn dissociate(&self, port: BorrowedFd<'_>) {
        // `ENOENT` means the port delivered the event already.
        // SAFETY: the address is compared, never read.
        unsafe {
            libc::port_dissociate(port.as_raw_fd(), libc::PORT_SOURCE_FILE, self.identity());
        }
    }

    /// The requested changes in a delivered event. A name removed, taken or
    /// moved ends the association whether requested or not.
    pub(super) fn seen(&self, events: i32) -> VnodeEvents {
        let table = [
            (FILE_MODIFIED, VnodeEvents::WRITE.intersection(self.events)),
            (FILE_ATTRIB, VnodeEvents::ATTRIB.intersection(self.events)),
            (FILE_DELETE | FILE_RENAME_TO, VnodeEvents::DELETE),
            (FILE_RENAME_FROM, VnodeEvents::RENAME),
            (UNMOUNTED | MOUNTEDOVER, VnodeEvents::REVOKE),
        ];
        table
            .into_iter()
            .filter(|&(bits, _)| events & bits != 0)
            .fold(VnodeEvents::empty(), |seen, (_, event)| seen.union(event))
    }
}

/// The name `fd` has now, through `/proc`.
fn name_of<'path>(
    fd: BorrowedFd<'_>,
    proc_name: &mut [u8; 32],
    path: &'path mut [u8],
) -> Result<&'path CStr, Error> {
    let nameless = || Error::new(ErrorKind::InvalidInput);
    write!(&mut proc_name[..], "/proc/self/path/{}\0", fd.as_raw_fd()).map_err(|_| nameless())?;
    let link = CStr::from_bytes_until_nul(proc_name).map_err(|_| nameless())?;
    // `readlink` ends nothing with a NUL; the last byte of `path` stays one.
    let room = path.len().saturating_sub(1);
    let room = path.get_mut(..room).ok_or_else(nameless)?;
    readlinkat_raw(CWD, link, room).map_err(|_| nameless())?;
    CStr::from_bytes_until_nul(path).map_err(|_| nameless())
}
