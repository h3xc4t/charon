//! Paired POSIX message queues on Linux and FreeBSD.
#![allow(unsafe_code, reason = "POSIX message queue calls")]

use core::ffi::{CStr, c_int, c_long};
use std::os::fd::BorrowedFd;

use super::{NAME_LIMIT, check_name, check_packet, invalid};
use crate::error::Error;
use crate::quic::PACKET_LIMIT;

/// Messages each queue holds. Linux allows 10 without privileges.
const DEPTH: c_long = 8;
const MESSAGE_SIZE: c_long = 1200;
const _: () = assert!(PACKET_LIMIT == 1200, "MESSAGE_SIZE is the packet limit");

/// `/`, the pair's name, `.`, the direction and NUL.
type Path = [u8; NAME_LIMIT + 4];

/// One open queue description.
#[derive(Debug)]
struct Queue(libc::mqd_t);

// SAFETY: FreeBSD's descriptor points to an immutable heap record that any
// thread may use and free. Linux's is an integer.
#[cfg(target_os = "freebsd")]
unsafe impl Send for Queue {}

impl Queue {
    /// Open `path` nonblocking with the access and creation `flags`.
    fn open(path: &Path, flags: c_int) -> Result<Self, Error> {
        let path = CStr::from_bytes_until_nul(path).map_err(|_| invalid())?;
        // SAFETY: all-zero is a valid `mq_attr`.
        let mut attributes: libc::mq_attr = unsafe { core::mem::zeroed() };
        attributes.mq_maxmsg = DEPTH;
        attributes.mq_msgsize = MESSAGE_SIZE;
        let mode: libc::c_uint = 0o600;
        let flags = flags | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `path` is NUL-terminated. The variadic mode and attributes
        // have their C types, outlive the call and are ignored without O_CREAT.
        let raw = unsafe { libc::mq_open(path.as_ptr(), flags, mode, &raw const attributes) };
        #[cfg(target_os = "linux")]
        let failed = raw < 0;
        #[cfg(target_os = "freebsd")]
        let failed = raw.addr() == usize::MAX;
        if failed { Err(last()) } else { Ok(Self(raw)) }
    }

    #[cfg_attr(
        target_os = "linux",
        expect(clippy::missing_const_for_fn, reason = "FreeBSD calls the library")
    )]
    fn descriptor(&self) -> BorrowedFd<'_> {
        #[cfg(target_os = "linux")]
        let raw = self.0;
        // SAFETY: `self` holds the queue open.
        #[cfg(target_os = "freebsd")]
        let raw = unsafe { libc::mq_getfd_np(self.0) };
        // SAFETY: the descriptor stays open as long as `self`.
        unsafe { BorrowedFd::borrow_raw(raw) }
    }

    fn message_size(&self) -> Result<c_long, Error> {
        // SAFETY: all-zero is a valid `mq_attr`.
        let mut attributes: libc::mq_attr = unsafe { core::mem::zeroed() };
        // SAFETY: `self` holds the queue open and `attributes` is writable.
        if unsafe { libc::mq_getattr(self.0, &raw mut attributes) } < 0 {
            return Err(last());
        }
        Ok(attributes.mq_msgsize)
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // SAFETY: this value owns the descriptor.
        unsafe { libc::mq_close(self.0) };
    }
}

/// A name this process created. Dropping it removes the name.
#[derive(Debug)]
struct Name(Path);

impl Drop for Name {
    fn drop(&mut self) {
        // A failure means that someone else removed it first.
        let _gone = unlink(&self.0);
    }
}

/// A pair of POSIX message queues between two processes. Use with
/// [`crate::quic::LocalMode::Record`].
///
/// One process creates the pair, the other opens it by name. Each queue
/// carries one direction, holds 8 packets and takes no longer message. Only
/// processes of the creator's user, or privileged ones, can open them.
/// Whoever opens the pair can take and add packets, so give each name to
/// one peer.
///
/// Dropping the creator's end removes the names, and the queues go with the last
/// descriptor. The kernel tells neither end that the other is gone: set an idle
/// timeout in [`crate::quic::TransportConfig`].
#[derive(Debug)]
pub struct PosixQueues {
    sender: Queue,
    receiver: Queue,
    _names: Option<[Name; 2]>,
}

impl PosixQueues {
    /// Create both queues. `name` is 1 to 64 letters, digits, `-` or `_`.
    ///
    /// # Errors
    /// Creates nothing. `InvalidInput` for another name, or if the system allows
    /// no messages of 1200 bytes or no 8 of them. `AlreadyExists` if either
    /// queue exists, perhaps left by a process that crashed: see
    /// [`Self::remove`]. `Unsupported` if FreeBSD's `mqueuefs` is not loaded.
    /// Otherwise the OS error.
    pub fn create(name: &str) -> Result<Self, Error> {
        let [there, back] = paths(name)?;
        let new = libc::O_CREAT | libc::O_EXCL;
        let sender = Queue::open(&there, libc::O_WRONLY | new)?;
        let there = Name(there);
        let receiver = Queue::open(&back, libc::O_RDONLY | new)?;
        Ok(Self { sender, receiver, _names: Some([there, Name(back)]) })
    }

    /// Open the pair another process created.
    ///
    /// # Errors
    /// `NotFound` if the creator has not created it or is gone. `InvalidInput`
    /// for a bad name or queues whose message size is not 1200 bytes.
    /// `Unsupported` as for [`Self::create`]. Otherwise the OS error.
    pub fn open(name: &str) -> Result<Self, Error> {
        let [there, back] = paths(name)?;
        let receiver = Queue::open(&there, libc::O_RDONLY)?;
        let sender = Queue::open(&back, libc::O_WRONLY)?;
        for queue in [&sender, &receiver] {
            if queue.message_size()? != MESSAGE_SIZE {
                return Err(invalid());
            }
        }
        Ok(Self { sender, receiver, _names: None })
    }

    /// Remove the names a crashed creator left. Ends that have the queues open
    /// keep them.
    ///
    /// # Errors
    /// `NotFound` if neither name exists. Otherwise as [`Self::open`].
    pub fn remove(name: &str) -> Result<(), Error> {
        let [there, back] = paths(name)?;
        let there = unlink(&there);
        // A crash between the two steps leaves only one.
        unlink(&back).or(there)
    }

    /// The outgoing queue. It is writable while it has room. Use only for
    /// readiness.
    #[must_use]
    pub fn sender(&self) -> BorrowedFd<'_> {
        self.sender.descriptor()
    }

    /// The incoming queue. It is readable while it has a message. Use only for
    /// readiness.
    #[must_use]
    pub fn receiver(&self) -> BorrowedFd<'_> {
        self.receiver.descriptor()
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Sends nothing. `WouldBlock` means the queue is full, perhaps because
    /// the peer is gone. `InvalidInput` for a packet that is empty or above
    /// the carrier limit. Otherwise the OS error.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        check_packet(packet)?;
        // SAFETY: the queue is open and the kernel reads `packet.len()` bytes.
        let sent = unsafe { libc::mq_send(self.sender.0, packet.as_ptr().cast(), packet.len(), 0) };
        if sent < 0 { Err(last()) } else { Ok(()) }
    }

    /// Read one packet without waiting. Retain the returned bytes if the
    /// carrier is busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or an empty message,
    /// which is gone: read on. Other errors, including `WouldBlock`, preserve
    /// the OS code.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT).ok_or_else(invalid)?;
        // SAFETY: the queue is open, its messages fit in `buffer`, and the
        // kernel writes at most `buffer.len()` bytes.
        let len = unsafe {
            libc::mq_receive(
                self.receiver.0,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                core::ptr::null_mut(),
            )
        };
        let len = usize::try_from(len).map_err(|_| last())?;
        let packet = buffer.get(..len).ok_or_else(invalid)?;
        check_packet(packet)?;
        Ok(packet)
    }
}

fn last() -> Error {
    std::io::Error::last_os_error().into()
}

fn unlink(path: &Path) -> Result<(), Error> {
    let path = CStr::from_bytes_until_nul(path).map_err(|_| invalid())?;
    // SAFETY: `path` is NUL-terminated.
    if unsafe { libc::mq_unlink(path.as_ptr()) } < 0 { Err(last()) } else { Ok(()) }
}

/// The queue from the creator, then the one to it. Every caller needs them
/// before its first queue call, so this also checks for the queues.
fn paths(name: &str) -> Result<[Path; 2], Error> {
    let name = check_name(name)?;
    available()?;
    let mut paths = [[0; NAME_LIMIT + 4]; 2];
    for (path, side) in paths.iter_mut().zip(*b"01") {
        let end = [b'.', side];
        let bytes = b"/".iter().chain(name).chain(&end);
        path.iter_mut().zip(bytes).for_each(|(to, from)| *to = *from);
    }
    Ok(paths)
}

/// Without `mqueuefs` FreeBSD ends a process that calls a queue function with
/// `SIGSYS`. `sysconf` reports the queues either way.
#[cfg(target_os = "freebsd")]
fn available() -> Result<(), Error> {
    let mut version: c_int = 0;
    let mut size = size_of::<c_int>();
    // SAFETY: the name is NUL-terminated, and the kernel writes at most `size`
    // bytes to the live integer.
    let result = unsafe {
        libc::sysctlbyname(
            c"p1003_1b.message_passing".as_ptr(),
            (&raw mut version).cast(),
            &raw mut size,
            core::ptr::null(),
            0,
        )
    };
    if result == 0 && version > 0 { Ok(()) } else { Err(rustix::io::Errno::NOSYS.into()) }
}

/// The kernel answers `ENOSYS` if it was built without queues.
#[cfg(target_os = "linux")]
#[expect(clippy::unnecessary_wraps, reason = "FreeBSD needs a check")]
const fn available() -> Result<(), Error> {
    Ok(())
}
