//! relibc calls not exposed by rustix on Redox.

use core::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::sys::{Direction, RawBuf, RawBufs, Ready, RecvMsg, SendMsg};

use crate::error::{Error, ErrorKind};
use crate::net::{
    ReceiveControl, ReceivedControl, ReceivedMessage, ReceivedSegments, SendSegmentation,
};
use crate::op::{Symlinks, UnlinkKind};

pub(super) fn open_at(
    dir: BorrowedFd<'_>,
    path: &CStr,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Error> {
    // SAFETY: the directory is borrowed, the path is NUL-terminated, and
    // the mode has the type relibc reads from the variadic argument.
    let fd = unsafe {
        libc::openat(dir.as_raw_fd(), path.as_ptr(), flags.bits().cast_signed(), mode.bits())
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn status(result: libc::c_int) -> Result<(), Error> {
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(super) fn mkdir_at(dir: BorrowedFd<'_>, path: &CStr, mode: Mode) -> Result<(), Error> {
    // SAFETY: the descriptor is borrowed and the path is NUL-terminated.
    status(unsafe { libc::mkdirat(dir.as_raw_fd(), path.as_ptr(), mode.bits()) })
}

pub(super) fn unlink_at(dir: BorrowedFd<'_>, path: &CStr, kind: UnlinkKind) -> Result<(), Error> {
    let flags = match kind {
        UnlinkKind::File => 0,
        UnlinkKind::Directory => libc::AT_REMOVEDIR,
    };
    // SAFETY: the descriptor is borrowed and the path is NUL-terminated.
    status(unsafe { libc::unlinkat(dir.as_raw_fd(), path.as_ptr(), flags) })
}

pub(super) fn symlink_at(target: &CStr, dir: BorrowedFd<'_>, link: &CStr) -> Result<(), Error> {
    // SAFETY: the descriptor is borrowed and both paths are NUL-terminated.
    status(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), link.as_ptr()) })
}

pub(super) fn link_at(
    old_dir: BorrowedFd<'_>,
    old_path: &CStr,
    new_dir: BorrowedFd<'_>,
    new_path: &CStr,
    symlinks: Symlinks,
) -> Result<(), Error> {
    let flags = match symlinks {
        Symlinks::Follow => libc::AT_SYMLINK_FOLLOW,
        Symlinks::DoNotFollow => 0,
    };
    // SAFETY: both descriptors are borrowed and both paths are NUL-terminated.
    status(unsafe {
        libc::linkat(
            old_dir.as_raw_fd(),
            old_path.as_ptr(),
            new_dir.as_raw_fd(),
            new_path.as_ptr(),
            flags,
        )
    })
}

/// Scalar data goes to the kernel by address. relibc's read/write functions
/// form Rust byte references, which are invalid for arbitrary `KernelSource`
/// memory. The caller retains the buffer through the synchronous syscall.
pub(super) fn transfer(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    offset: Option<u64>,
    direction: Direction,
) -> Result<usize, Errno> {
    use syscall::{SYS_READ, SYS_READ2, SYS_WRITE, SYS_WRITE2, syscall3, syscall5};

    let fd = usize::try_from(fd.as_raw_fd()).map_err(|_| Errno::BADF)?;
    let address = buf.ptr.as_ptr().expose_provenance();
    let len = crate::num::usize_from(buf.len);
    let (sequential, positioned) = match direction {
        Direction::Read => (SYS_READ, SYS_READ2),
        Direction::Write => (SYS_WRITE, SYS_WRITE2),
    };
    let result = if let Some(offset) = offset {
        let position = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
        let position = usize::try_from(position).map_err(|_| Errno::INVAL)?;
        // SAFETY: fd is borrowed and the in-flight buffer is retained;
        // the kernel checks the byte range. !0 keeps the descriptor's flags.
        unsafe { syscall5(positioned, fd, address, len, position, usize::MAX) }
    } else {
        // SAFETY: fd is borrowed and the in-flight buffer is retained;
        // the kernel checks the byte range.
        unsafe { syscall3(sequential, fd, address, len) }
    };
    result.map_err(|error| Errno::from_raw_os_error(error.errno))
}

/// One call per segment: relibc's vectored calls read the destinations, which
/// kernel-only or uninitialized memory forbids. `transfer` gets a segment and
/// the bytes moved before it, and returns its count and whether the segment
/// is full. Ends at the first that is not; an error after some bytes moved
/// reports those bytes.
pub(in crate::sys) fn each_segment(
    bufs: &RawBufs,
    mut transfer: impl FnMut(RawBuf, usize) -> Result<(usize, bool), Errno>,
) -> Result<usize, Errno> {
    let mut total = 0_usize;
    for &buf in bufs.iter() {
        match transfer(buf, total) {
            Ok((count, full)) => {
                total = total.checked_add(count).ok_or(Errno::OVERFLOW)?;
                if !full {
                    break;
                }
            }
            Err(_) if total > 0 => break,
            Err(error) => return Err(error),
        }
    }
    Ok(total)
}

/// One nonblocking transfer without changing the open file's mode or position.
pub(in crate::sys) fn transfer_nowait(
    fd: BorrowedFd<'_>,
    buf: RawBuf,
    direction: Direction,
) -> Result<usize, Errno> {
    use syscall::{RwFlags, SYS_READ2, SYS_WRITE2, syscall5};
    let fd = usize::try_from(fd.as_raw_fd()).map_err(|_| Errno::BADF)?;
    let address = buf.ptr.as_ptr().expose_provenance();
    let len = crate::num::usize_from(buf.len);
    let op = match direction {
        Direction::Read => SYS_READ2,
        Direction::Write => SYS_WRITE2,
    };
    // SAFETY: fd is borrowed, the engine retains the buffer, and the kernel
    // checks the range. The sentinel offset leaves sequential positioning to the scheme.
    let result = unsafe {
        syscall5(op, fd, address, len, usize::MAX, crate::num::usize_from(RwFlags::NONBLOCK.bits()))
    };
    result.map_err(|error| Errno::from_raw_os_error(error.errno))
}

/// The largest IPv4 UDP payload. `netstack` panics, which ends all
/// networking, when a receive has less room than the datagram, so each one
/// offers this much.
pub(in crate::sys) const MAX_RECEIVE: usize = 65_507;

/// What fits in `netstack`'s 1486-byte packets after the IPv4 and UDP
/// headers. It accepts and loses a larger datagram, and panics on one its
/// buffer cannot hold.
const MAX_SEND: u32 = 1486 - 20 - 8;

/// Admits an IPv4 UDP socket: the scheme has no IPv6, and no other
/// datagram protocol in the family.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for any other socket, or the failed query's.
pub(in crate::sys) fn check_udp(fd: BorrowedFd<'_>) -> Result<(), Error> {
    use rustix::net::{AddressFamily, SocketType, getsockname, sockopt};
    let udp = sockopt::socket_type(fd)? == SocketType::DGRAM
        && getsockname(fd)?.address_family() == AddressFamily::INET;
    udp.ok_or(Error::new(ErrorKind::Unsupported))
}

/// Admits a datagram the scheme can send whole.
///
/// # Errors
///
/// As [`check_udp`]; [`ErrorKind::InvalidInput`] for an IPv6 destination,
/// [`ErrorKind::Unsupported`] for metadata the scheme does not take, and
/// `EMSGSIZE` above [`MAX_SEND`] bytes.
pub(in crate::sys) fn check_send(fd: BorrowedFd<'_>, message: &SendMsg) -> Result<(), Error> {
    check_udp(fd)?;
    if message.destination.is_some_and(|address| address.is_ipv6()) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    if message.packet_info.is_some()
        || message.transmit_time.is_some()
        || matches!(message.segmentation, SendSegmentation::Offload(_))
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    if message.bufs.as_ref().is_some_and(|bufs| bufs.total_bytes() > MAX_SEND) {
        return Err(Errno::MSGSIZE.into());
    }
    Ok(())
}

/// Sends one datagram through `datagram`, since relibc forms a Rust
/// reference to the bytes it is given. The socket must be nonblocking:
/// relibc refuses `MSG_DONTWAIT` together with an address. It raises
/// `SIGPIPE` for stream sockets only.
pub(in crate::sys) fn send_datagram(
    fd: BorrowedFd<'_>,
    message: &SendMsg,
    datagram: &mut [u8],
) -> Result<u32, Errno> {
    let mut len = 0_usize;
    for buf in message.bufs.iter().flat_map(RawBufs::iter) {
        let end = len.checked_add(crate::num::usize_from(buf.len)).ok_or(Errno::MSGSIZE)?;
        let room = datagram.get_mut(len..end).ok_or(Errno::MSGSIZE)?;
        // SAFETY: the slot owns `buf.len` initialized bytes, which the engine
        // checked the CPU may load; `room` is as long and the driver's own.
        unsafe {
            core::ptr::copy_nonoverlapping(buf.ptr.as_ptr(), room.as_mut_ptr(), room.len());
        }
        len = end;
    }
    let bytes = datagram.get(..len).ok_or(Errno::MSGSIZE)?;
    let address = message.destination.map(rustix::net::SocketAddrAny::from);
    let (name, name_len) = address.as_ref().map_or((core::ptr::null(), 0), |address| {
        (address.as_ptr().cast::<libc::sockaddr>(), address.addr_len())
    });
    // SAFETY: the descriptor is borrowed; the payload and the address are
    // live for their lengths, and relibc keeps neither.
    let sent = unsafe {
        libc::sendto(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0, name, name_len)
    };
    moved(sent)
}

/// Receives one datagram into `datagram`, which must be [`MAX_RECEIVE`]
/// bytes, and copies what fits to the operation's buffers.
pub(in crate::sys) fn receive_datagram(
    fd: BorrowedFd<'_>,
    message: &RecvMsg,
    datagram: &mut [u8],
) -> Result<Ready, Errno> {
    if datagram.len() < MAX_RECEIVE {
        return Err(Errno::INVAL);
    }
    let mut vector =
        libc::iovec { iov_base: datagram.as_mut_ptr().cast(), iov_len: datagram.len() };
    // SAFETY: sockaddr_in has only integer fields.
    let mut name: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    // SAFETY: msghdr has only integer and raw pointer fields.
    let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
    header.msg_name = (&raw mut name).cast();
    header.msg_namelen = NAME_LEN;
    header.msg_iov = &raw mut vector;
    header.msg_iovlen = 1;
    // SAFETY: the descriptor is borrowed. The name and the vector are
    // writable for the lengths given, and relibc keeps no pointer.
    let received =
        moved(unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut header, libc::MSG_DONTWAIT) })?;
    let mut rest = datagram.get(..crate::num::usize_from(received)).ok_or(Errno::IO)?;
    for buf in message.bufs.iter() {
        let (part, after) = rest.split_at(rest.len().min(crate::num::usize_from(buf.len)));
        // SAFETY: the slot owns `buf.len` bytes, at least `part.len()`, which
        // the engine checked the CPU may store to; `part` is the driver's own.
        unsafe { core::ptr::copy_nonoverlapping(part.as_ptr(), buf.ptr.as_ptr(), part.len()) };
        rest = after;
    }
    let source = (header.msg_namelen == NAME_LEN
        && libc::c_int::from(name.sin_family) == libc::AF_INET)
        .then(|| {
            let ip = core::net::Ipv4Addr::from_bits(u32::from_be(name.sin_addr.s_addr));
            (ip, u16::from_be(name.sin_port)).into()
        });
    Ok(Ready {
        bytes: received.min(message.bufs.total_bytes()),
        message: Some(ReceivedMessage {
            source,
            payload_truncated: !rest.is_empty(),
            control: match message.control {
                ReceiveControl::Ignore => ReceivedControl::NotRequested,
                // The scheme sends no control records.
                ReceiveControl::PacketInfo | ReceiveControl::TransmitTimestamps => {
                    ReceivedControl::Complete(None)
                }
            },
            segments: ReceivedSegments::Single,
            timestamp: None,
            hop_limit: None,
            traffic_class: None,
            transmit: None,
        }),
        tls_record_type: None,
    })
}

const NAME_LEN: libc::socklen_t = 16;
const _: () = assert!(size_of::<libc::sockaddr_in>() == 16);

fn moved(count: libc::ssize_t) -> Result<u32, Errno> {
    if count < 0 {
        return Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO));
    }
    u32::try_from(count).map_err(|_| Errno::OVERFLOW)
}
