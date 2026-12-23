//! Berkeley Packet Filter devices on macOS and the BSDs.
#![allow(unsafe_code, reason = "BPF device control requests")]

use alloc::boxed::Box;
use core::ops::Range;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::ioctl::{self, Getter, Opcode, Setter, Updater, opcode};

use super::EthernetLink;
use super::ethernet::filter::Instruction;
use super::ethernet::invalid;
use crate::error::{Error, ErrorKind};

/// Bytes of frames the kernel hands over in one read. It holds as many more.
const BATCH: u32 = 32 * 1024;
/// `DLT_EN10MB`.
const ETHERNET: u32 = 1;

/// `struct ifreq` with only the name set.
#[repr(C)]
struct Interface {
    name: [u8; 16],
    rest: [u64; REQUEST_WORDS],
}
const REQUEST_WORDS: usize = if cfg!(target_os = "netbsd") { 16 } else { 2 };

/// `struct bpf_program`.
#[repr(C)]
struct Program {
    len: u32,
    instructions: *const Instruction,
}

/// Bytes of the timestamp that starts `struct bpf_hdr`: two `long`s or two
/// 32-bit integers.
const STAMP: usize =
    if cfg!(any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly")) {
        2 * size_of::<core::ffi::c_long>()
    } else {
        8
    };
/// `BPF_ALIGNMENT`.
const ALIGNMENT: usize = STAMP / 2;

const GET_BATCH: Opcode = opcode::read::<u32>(b'B', 102);
const SET_BATCH: Opcode = opcode::read_write::<u32>(b'B', 102);
const SET_FILTER: Opcode = opcode::write::<Program>(b'B', 103);
const GET_LINK: Opcode = opcode::read::<u32>(b'B', 106);
const SET_INTERFACE: Opcode = opcode::write::<Interface>(b'B', 108);
const SET_IMMEDIATE: Opcode = opcode::write::<u32>(b'B', 112);
const SET_COMPLETE: Opcode = opcode::write::<u32>(b'B', 117);

/// A BPF device for one [`EthernetLink`], on macOS and the BSDs. Use with [`super::LocalMode::Record`].
///
/// The kernel drops frames of other stations and protocols before they take up
/// buffer space.
#[derive(Debug)]
pub struct Bpf {
    device: OwnedFd,
    link: EthernetLink,
    batch: Box<[u8]>,
    /// The part of `batch` still to deliver.
    rest: Range<usize>,
}

/// Use only for readiness.
impl AsFd for Bpf {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

impl Bpf {
    /// Open a nonblocking device on the named interface. Needs read and write
    /// access to `/dev/bpf`, or one of `/dev/bpf0` and up on macOS.
    ///
    /// The interface must accept frames for the link's local address: its own,
    /// or any if it is promiscuous. This changes nothing about the interface.
    ///
    /// # Errors
    /// `InvalidInput` for an empty name or one over 15 bytes. `Unsupported` if
    /// the interface does not carry Ethernet frames, such as loopback and
    /// capture-only interfaces. Otherwise the OS error: `ENXIO` for an unknown
    /// name, `EACCES` without the privilege.
    pub fn open(interface: &str, link: EthernetLink) -> Result<Self, Error> {
        let mut request = Interface { name: [0; 16], rest: [0; REQUEST_WORDS] };
        let bytes = interface.as_bytes();
        if bytes.is_empty() || bytes.len() >= request.name.len() || bytes.contains(&0) {
            return Err(invalid());
        }
        request.name.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
        let device = open_device()?;
        let filter = link.filter();
        let program = Program {
            len: u32::try_from(filter.len()).map_err(|_| invalid())?,
            instructions: filter.as_ptr(),
        };
        resize(&device, BATCH)?;
        set::<SET_INTERFACE, _>(&device, request)?;
        if get::<GET_LINK>(&device)? != ETHERNET {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        // Deliver each frame when it arrives, and keep the source address of
        // those sent.
        set::<SET_IMMEDIATE, _>(&device, 1_u32)?;
        set::<SET_COMPLETE, _>(&device, 1_u32)?;
        // This also discards what arrived before it.
        set::<SET_FILTER, _>(&device, program)?;
        // A read must ask for exactly this many bytes.
        let len = get::<GET_BATCH>(&device)?;
        let batch = crate::fallible::boxed_slice(crate::num::usize_from(len), |_| 0)?;
        Ok(Self { device, link, batch, rest: 0..0 })
    }

    /// The pinned route to pass to [`super::Carrier::new`].
    #[must_use]
    pub const fn link(&self) -> EthernetLink {
        self.link
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Nothing was sent. `ENOBUFS` means the interface's queue is full. The
    /// device stays writable then, so retry on a timer. `ENETDOWN` lasts while
    /// the interface is down. `ENXIO` means it is gone: drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        let frame = self.link.encode(packet)?;
        // The device takes a frame whole.
        rustix::io::write(&self.device, frame.as_bytes())?;
        Ok(())
    }

    /// Read one packet from the peer without waiting. Retain the returned
    /// bytes if the carrier is busy.
    ///
    /// The kernel hands over several frames at once, and only an empty device
    /// waits for readiness: read until `WouldBlock` before waiting.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`EthernetLink::FRAME_LIMIT`], or a
    /// frame that [`EthernetLink::decode`] refuses. A refused frame is gone:
    /// read on. Other errors, including `WouldBlock`, preserve the OS code.
    /// `ENXIO` means the interface is gone: drop the path.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..EthernetLink::FRAME_LIMIT).ok_or_else(invalid)?;
        if self.rest.is_empty() {
            let len = rustix::io::read(&self.device, &mut *self.batch)?;
            if len == 0 {
                return Err(Errno::AGAIN.into());
            }
            self.rest = 0..len;
        }
        let records = self.batch.get(self.rest.clone()).ok_or_else(invalid)?;
        let (frame, taken) = split(records);
        self.rest.start = self.rest.start.saturating_add(taken).min(self.rest.end);
        let packet = self.link.decode(frame.ok_or_else(invalid)?)?;
        let out = buffer.get_mut(..packet.len()).ok_or_else(invalid)?;
        out.copy_from_slice(packet);
        Ok(out)
    }
}

/// Issue a request that takes a `T`.
fn set<const REQUEST: Opcode, T>(device: &OwnedFd, value: T) -> Result<(), Error> {
    // SAFETY: every caller passes the type its opcode is made from.
    let request = unsafe { Setter::<REQUEST, T>::new(value) };
    // SAFETY: the kernel copies the argument, and the live filter it points to,
    // before it returns.
    Ok(unsafe { ioctl::ioctl(device, request) }?)
}

/// Issue a request that returns a number.
fn get<const REQUEST: Opcode>(device: &OwnedFd) -> Result<u32, Error> {
    // SAFETY: every caller passes an opcode made from `u32`.
    let request = unsafe { Getter::<REQUEST, u32>::new() };
    // SAFETY: the kernel writes one `u32` before it returns.
    Ok(unsafe { ioctl::ioctl(device, request) }?)
}

/// Ask for a batch size. The kernel applies its own limits.
fn resize(device: &OwnedFd, mut len: u32) -> Result<(), Error> {
    // SAFETY: the opcode is made from `u32`.
    let request = unsafe { Updater::<SET_BATCH, u32>::new(&mut len) };
    // SAFETY: the kernel reads and writes one live `u32` before it returns.
    Ok(unsafe { ioctl::ioctl(device, request) }?)
}

/// The first frame of a batch, unless it was cut short, and the bytes its
/// record takes. A malformed record takes the whole batch.
fn split(records: &[u8]) -> (Option<&[u8]>, usize) {
    let word = |at: usize| {
        records
            .get(at..)?
            .first_chunk()
            .map(|bytes| crate::num::usize_from(u32::from_ne_bytes(*bytes)))
    };
    let record = || {
        let (kept, length) = (word(STAMP)?, word(STAMP + 4)?);
        let header = usize::from(u16::from_ne_bytes(*records.get(STAMP + 8..)?.first_chunk()?));
        let end = header.checked_add(kept)?;
        let frame = records.get(header..end)?;
        // The header is at least its fields long, so a record is never empty.
        (header >= STAMP + 10)
            .then_some(((kept == length).then_some(frame), end.next_multiple_of(ALIGNMENT)))
    };
    record().unwrap_or((None, records.len()))
}

/// Open a device nobody uses. Each open of `/dev/bpf` makes one.
#[cfg(not(target_os = "macos"))]
fn open_device() -> Result<OwnedFd, Error> {
    let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC;
    Ok(rustix::fs::open("/dev/bpf", flags, Mode::empty())?)
}

/// Open a device nobody uses. macOS adds one when the last is taken.
#[cfg(target_os = "macos")]
fn open_device() -> Result<OwnedFd, Error> {
    use std::io::Write as _;

    let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC;
    // The kernel's own limit, `BPF_MAX_DEVICES`, is 256.
    for unit in 0..=u8::MAX {
        let mut path = [0; 16];
        write!(&mut path[..], "/dev/bpf{unit}").map_err(|_| invalid())?;
        let path = core::ffi::CStr::from_bytes_until_nul(&path).map_err(|_| invalid())?;
        match rustix::fs::open(path, flags, Mode::empty()) {
            Err(Errno::BUSY) => {}
            result => return Ok(result?),
        }
    }
    Err(Errno::BUSY.into())
}

#[cfg(test)]
#[path = "../../tests/unit/unix/quic/bpf.rs"]
mod tests;
