//! Linux `AF_XDP` sockets: one queue of one interface, with frames in memory shared
//! with the kernel.
#![allow(unsafe_code, reason = "AF_XDP and BPF calls and memory shared with the kernel")]

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ops::Range;
use core::ptr::NonNull;
#[expect(clippy::disallowed_types, reason = "the kernel shares the ring indices")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use rustix::mm::{MapFlags, ProtFlags, mmap, mmap_anonymous, munmap};
use rustix::net::{self, SendFlags};

use super::packet_ring::set;
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// Bytes the memory of one frame takes. A power of two no larger than any page.
const CHUNK: u32 = 4096;

const _: () = {
    assert!(size_of::<libc::xdp_desc>() == 16);
    assert!(size_of::<libc::xdp_umem_reg>() == 32);
    assert!(size_of::<libc::xdp_mmap_offsets>() == 128);
    assert!(size_of::<libc::sockaddr_xdp>() == 16);
    assert!(size_of::<libc::xdp_statistics>() == 48);
};

/// Memory of this process's own.
#[derive(Debug)]
struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this value owns the whole mapping, and what it lent borrows it. The
        // kernel holds pages it still uses by itself.
        unsafe { munmap(self.base.as_ptr().cast(), self.len) }.ok();
    }
}

impl Mapping {
    /// The value `offset` bytes into the mapping.
    fn at<T>(&self, offset: usize) -> Result<NonNull<T>, Error> {
        let end = offset.checked_add(size_of::<T>());
        if end.is_none_or(|end| end > self.len) || !offset.is_multiple_of(align_of::<T>()) {
            return Err(invalid());
        }
        // SAFETY: the value lies inside the mapping, as just checked.
        Ok(unsafe { self.base.add(offset) }.cast())
    }
}

/// An index or flags word of a ring. It lives as long as the ring's mapping, which
/// only the ring gives out.
#[derive(Debug)]
struct Word(NonNull<u32>);

impl Word {
    #[expect(clippy::disallowed_types, reason = "the kernel shares the ring indices")]
    const fn get(&self) -> &AtomicU32 {
        // SAFETY: the word is aligned and mapped as long as the ring that owns `self`,
        // and both sides only access it atomically.
        unsafe { AtomicU32::from_ptr(self.0.as_ptr()) }
    }
}

/// One of the four rings. Its entries are frame addresses or descriptors.
#[derive(Debug)]
struct Ring<T> {
    producer: Word,
    consumer: Word,
    flags: Word,
    entries: NonNull<T>,
    /// The number of entries, a power of two, less one.
    mask: u32,
    /// This side's index: only this side changes it.
    own: u32,
    _mapping: Mapping,
}

impl<T: Copy> Ring<T> {
    /// Map a ring of `count` entries, a power of two.
    fn map(
        socket: &OwnedFd,
        count: NonZeroU32,
        page: u64,
        offsets: libc::xdp_ring_offset,
    ) -> Result<Self, Error> {
        let at = |offset: u64| usize::try_from(offset).map_err(|_| invalid());
        let first = at(offsets.desc)?;
        let entries = usize_from(count.get()).checked_mul(size_of::<T>()).ok_or_else(invalid)?;
        let len = first.checked_add(entries).ok_or_else(invalid)?;
        // SAFETY: a new mapping of the ring, at an address the kernel picks.
        let base = unsafe {
            let access = ProtFlags::READ | ProtFlags::WRITE;
            let flags = MapFlags::SHARED | MapFlags::POPULATE;
            mmap(core::ptr::null_mut(), len, access, flags, socket, page)
        }?;
        let mapping = Mapping { base: NonNull::new(base.cast()).ok_or_else(invalid)?, len };
        Ok(Self {
            producer: Word(mapping.at(at(offsets.producer)?)?),
            consumer: Word(mapping.at(at(offsets.consumer)?)?),
            flags: Word(mapping.at(at(offsets.flags)?)?),
            entries: mapping.at(first)?,
            mask: count.get().strict_sub(1),
            own: 0,
            _mapping: mapping,
        })
    }

    /// The entry for an index, which wraps.
    const fn entry(&self, index: u32) -> NonNull<T> {
        // SAFETY: the mask keeps the entry inside the ring.
        unsafe { self.entries.add(usize_from(index & self.mask)) }
    }

    /// Whether the kernel wants a call before it looks at the ring again.
    fn needs_wakeup(&self) -> bool {
        self.flags.get().load(Ordering::Relaxed) & libc::XDP_RING_NEED_WAKEUP != 0
    }

    /// Hand an entry to the kernel. The caller never has more frames than entries.
    fn push(&mut self, value: T) {
        // SAFETY: the kernel is done with this entry: a ring has an entry for each
        // frame that can be in it.
        unsafe { self.entry(self.own).write(value) };
        self.own = self.own.wrapping_add(1);
        // Release: the kernel must see the entry, and the frame, before the index.
        self.producer.get().store(self.own, Ordering::Release);
    }

    /// Take an entry from the kernel.
    fn pop(&mut self) -> Option<T> {
        if self.producer.get().load(Ordering::Acquire) == self.own {
            return None;
        }
        // SAFETY: acquiring the index made the entry visible, and the kernel does not
        // write to it until the consumer index moves.
        let value = unsafe { self.entry(self.own).read() };
        self.own = self.own.wrapping_add(1);
        self.consumer.get().store(self.own, Ordering::Release);
        Some(value)
    }
}

/// How an [`XdpSocket`] moves frames. The kernel never switches from the one asked
/// for to the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpMode {
    /// The kernel copies each frame. Works with every interface.
    Copy,
    /// The interface reads and writes the frames itself. Needs a driver with support.
    ZeroCopy,
}

/// Whether a frame can take more than one part of an [`XdpSocket`]'s memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpParts {
    /// Longer frames are dropped on receipt. The interface's MTU must fit one part:
    /// Linux refuses the program otherwise.
    One,
    /// Frames of up to [`XdpSocket::PARTS_LIMIT`] parts. Needs Linux 6.6, and in
    /// [`XdpMode::ZeroCopy`] a driver with support.
    Many,
}

/// Which queue an [`XdpSocket`] takes, and how many frames it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpConfig {
    /// The interface's queue.
    pub queue: u32,
    /// Frames for each direction: a power of two of at most 32768.
    pub frames: NonZeroU32,
    /// Whether the kernel copies.
    pub mode: XdpMode,
    /// Whether a frame can have several parts, each with memory of its own.
    pub parts: XdpParts,
}

/// What an [`XdpSocket`] lost since it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpStatistics {
    /// Received frames dropped for other reasons than a full ring.
    pub dropped: u64,
    /// Received frames dropped because the receive ring was full.
    pub ring_full: u64,
    /// How often the kernel found no free frame to receive into.
    pub no_frame: u64,
}

/// An `AF_XDP` socket with memory of its own.
///
/// While it exists, every frame that arrives on its queue comes here and does not
/// reach the host's network stack. Frames of other queues are not affected. Dropping
/// the socket ends that.
#[derive(Debug)]
pub struct XdpSocket {
    /// Dropped first: stops the frames.
    _program: OwnedFd,
    _map: OwnedFd,
    socket: OwnedFd,
    fill: Ring<u64>,
    receive: Ring<libc::xdp_desc>,
    transmit: Ring<libc::xdp_desc>,
    completion: Ring<u64>,
    /// Transmit frames that are free, by address.
    free: Vec<u64>,
    /// Whether a frame can have several parts.
    parts: XdpParts,
    /// Committed parts of a frame whose last part is not.
    open: u32,
    frames: u32,
    memory: Mapping,
}

// SAFETY: every pointer goes to memory this value owns, which any thread may use.
unsafe impl Send for XdpSocket {}

/// Use only for readiness: the socket is readable while a received frame waits.
impl AsFd for XdpSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl XdpSocket {
    /// Longest part, or frame of one part, that can be sent.
    pub const FRAME_LIMIT: usize = usize_from(CHUNK);

    /// Most parts of a frame to send. In [`XdpMode::Copy`] Linux takes at least that
    /// many (`CONFIG_MAX_SKB_FRAGS`). In [`XdpMode::ZeroCopy`] the interface sets the
    /// limit, which can be lower, and Linux drops a frame that exceeds it.
    pub const PARTS_LIMIT: u32 = 17;

    /// Take over a queue of the named interface. Needs `CAP_NET_RAW`, `CAP_NET_ADMIN`
    /// and `CAP_BPF`.
    ///
    /// # Errors
    /// `InvalidInput` for a number of frames that [`XdpConfig::frames`] excludes.
    /// Otherwise the OS error: `ENODEV` for an unknown name, `EBUSY` if the interface
    /// has an XDP program or the queue a socket, `EOPNOTSUPP` if the driver has no
    /// zero-copy support, or none for [`XdpParts::Many`] with it, and `EPERM` without
    /// the privileges. `EINVAL` can mean that the kernel does not know
    /// [`XdpParts::Many`].
    pub fn open(interface: &str, config: XdpConfig) -> Result<Self, Error> {
        let XdpConfig { queue, frames, mode, parts } = config;
        if !frames.is_power_of_two() || frames.get() > 1 << 15 {
            return Err(invalid());
        }
        // SAFETY: takes no pointers.
        let socket = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        let socket = owned(socket.into())?;
        // An `AF_XDP` socket does not look names up.
        let flags = net::SocketFlags::CLOEXEC;
        let any = net::socket_with(net::AddressFamily::UNIX, net::SocketType::DGRAM, flags, None)?;
        let index = net::netdevice::name_to_index(&any, interface)?;
        let memory = register(&socket, frames.get())?;
        for ring in [
            libc::XDP_UMEM_FILL_RING,
            libc::XDP_UMEM_COMPLETION_RING,
            libc::XDP_RX_RING,
            libc::XDP_TX_RING,
        ] {
            set(&socket, libc::SOL_XDP, ring, &frames.get())?;
        }
        let offsets = offsets(&socket)?;
        let page = |page: i64| u64::try_from(page).map_err(|_| invalid());
        let mut fill = Ring::map(&socket, frames, libc::XDP_UMEM_PGOFF_FILL_RING, offsets.fr)?;
        let completion =
            Ring::map(&socket, frames, libc::XDP_UMEM_PGOFF_COMPLETION_RING, offsets.cr)?;
        let receive = Ring::map(&socket, frames, page(libc::XDP_PGOFF_RX_RING)?, offsets.rx)?;
        let transmit = Ring::map(&socket, frames, page(libc::XDP_PGOFF_TX_RING)?, offsets.tx)?;
        // The first half of the memory is for receiving.
        let mut free = crate::fallible::vec(usize_from(frames.get()))?;
        for chunk in 0..frames.get() {
            fill.push(address(chunk));
            free.push(address(chunk.strict_add(frames.get())));
        }
        let mode = match mode {
            XdpMode::Copy => libc::XDP_COPY,
            XdpMode::ZeroCopy => libc::XDP_ZEROCOPY,
        };
        let several = match parts {
            XdpParts::One => 0,
            XdpParts::Many => libc::XDP_USE_SG,
        };
        bind(&socket, mode | several | libc::XDP_USE_NEED_WAKEUP, index, queue)?;
        let map = bpf::socket_map(queue, &socket)?;
        let program = bpf::redirect(&map, index, parts)?;
        let frames = frames.get();
        Ok(Self {
            _program: program,
            _map: map,
            socket,
            fill,
            receive,
            transmit,
            completion,
            free,
            parts,
            open: 0,
            frames,
            memory,
        })
    }

    /// Take the next received frame without waiting. Dropping it frees its memory.
    ///
    /// With [`XdpParts::Many`] this is the frame's next part: the frame goes on in the
    /// following one while [`XdpReceived::continues`] says so. Linux shows a frame's
    /// parts at once, so the rest is already there.
    ///
    /// # Errors
    /// `None` means no frame waits: wait for readable readiness. `InvalidInput` for a
    /// descriptor outside the receive memory: drop the socket. Otherwise the OS error.
    pub fn next_received(&mut self) -> Result<Option<XdpReceived<'_>>, Error> {
        let Some(descriptor) = self.receive.pop() else {
            if self.fill.needs_wakeup() {
                self.wake_receiver()?;
            }
            return Ok(None);
        };
        let range = place(descriptor.addr, descriptor.len, self.frames).ok_or_else(invalid)?;
        // SAFETY: the range lies inside one received frame. The kernel does not write to
        // it until the fill ring has it again, which waits for the borrow to end.
        let bytes = unsafe {
            let first = self.memory.at::<u8>(range.start)?;
            core::slice::from_raw_parts(first.as_ptr(), range.len())
        };
        let continues = descriptor.options & libc::XDP_PKT_CONTD != 0;
        Ok(Some(XdpReceived { bytes, continues, address: descriptor.addr, fill: &mut self.fill }))
    }

    /// Ask the driver to look at the fill ring.
    fn wake_receiver(&self) -> Result<(), Error> {
        let result = net::recv(&self.socket, &mut [0_u8; 0], net::RecvFlags::DONTWAIT);
        match result {
            Ok(_) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::BUSY) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Take a free frame to write to. `None` means the kernel has them all: call
    /// [`Self::send`], then retry on a timer.
    #[must_use]
    pub fn next_frame(&mut self) -> Option<XdpTransmit<'_>> {
        // Room for every transmit frame, so nothing allocates.
        while let Some(address) = self.completion.pop() {
            self.free.push(address);
        }
        let address = self.free.pop()?;
        Some(XdpTransmit { address, socket: self, _bytes: PhantomData })
    }

    /// Have the kernel send every committed frame, without waiting.
    ///
    /// # Errors
    /// Frames that were not sent stay in the ring, and the next call sends them.
    /// `WouldBlock`, `EBUSY` and `ENOBUFS` mean a full queue: call again on a timer.
    /// `ENETDOWN` lasts while the interface is down. `ENXIO` means it is gone: drop
    /// the socket.
    pub fn send(&mut self) -> Result<(), Error> {
        /// Frames the kernel copies per call, `TX_BATCH_SIZE`. It says that more are
        /// left with the same error as for a full queue.
        const BATCH: u32 = 32;
        if !self.transmit.needs_wakeup() {
            return Ok(());
        }
        // The kernel may move this index late, so this can count sent frames.
        let taken = self.transmit.consumer.get().load(Ordering::Acquire);
        let mut calls = self.transmit.own.wrapping_sub(taken).div_ceil(BATCH);
        while let Some(left) = calls.checked_sub(1) {
            calls = left;
            match net::send(&self.socket, &[], SendFlags::DONTWAIT) {
                Ok(_) => break,
                Err(rustix::io::Errno::AGAIN) if left > 0 => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Read the counters.
    ///
    /// # Errors
    /// The OS error.
    pub fn statistics(&self) -> Result<XdpStatistics, Error> {
        let zero = libc::xdp_statistics {
            rx_dropped: 0,
            rx_invalid_descs: 0,
            tx_invalid_descs: 0,
            rx_ring_full: 0,
            rx_fill_ring_empty_descs: 0,
            tx_ring_empty_descs: 0,
        };
        let all = get(&self.socket, libc::XDP_STATISTICS, zero)?;
        Ok(XdpStatistics {
            dropped: all.rx_dropped,
            ring_full: all.rx_ring_full,
            no_frame: all.rx_fill_ring_empty_descs,
        })
    }
}

/// A received frame, from its link-layer header on, or one part of it.
#[derive(Debug)]
pub struct XdpReceived<'socket> {
    bytes: &'socket [u8],
    continues: bool,
    address: u64,
    fill: &'socket mut Ring<u64>,
}

impl XdpReceived<'_> {
    /// The frame, or this part of it.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Whether the next received part belongs to the same frame. Never with
    /// [`XdpParts::One`].
    #[must_use]
    pub const fn continues(&self) -> bool {
        self.continues
    }
}

impl Drop for XdpReceived<'_> {
    fn drop(&mut self) {
        // The kernel rounds the address down to its chunk.
        self.fill.push(self.address);
    }
}

/// A free frame to send. Write it, then commit it. Dropping it leaves it free.
#[derive(Debug)]
pub struct XdpTransmit<'socket> {
    address: u64,
    socket: &'socket mut XdpSocket,
    _bytes: PhantomData<&'socket mut [u8]>,
}

impl XdpTransmit<'_> {
    /// The whole frame, from the link-layer header on. It holds old bytes.
    ///
    /// # Errors
    /// `InvalidInput` for an address the kernel returned that is no transmit frame:
    /// drop the socket.
    pub fn bytes_mut(&mut self) -> Result<&mut [u8], Error> {
        let start = usize::try_from(self.address).map_err(|_| invalid())?;
        let first = self.socket.memory.at::<[u8; XdpSocket::FRAME_LIMIT]>(start)?;
        // SAFETY: the frame lies inside the memory, as `at` checked. It is free, so the
        // kernel does not use it, and `self` borrows it exclusively.
        Ok(unsafe { &mut *first.as_ptr() })
    }

    /// Queue the first `len` bytes for [`XdpSocket::send`], as the whole frame or the
    /// last part of one.
    ///
    /// # Errors
    /// `InvalidInput` for no bytes or more than [`XdpSocket::FRAME_LIMIT`]. The frame
    /// stays free.
    pub fn commit(self, len: usize) -> Result<(), Error> {
        self.push(len, 0)
    }

    /// Queue the first `len` bytes as a part of a frame that goes on in the next one
    /// committed. Linux sends nothing of the frame before its last part, which
    /// [`commit`](Self::commit) queues.
    ///
    /// # Errors
    /// As [`commit`](Self::commit). `Unsupported` with [`XdpParts::One`]. `LimitReached`
    /// if only the last of [`XdpSocket::PARTS_LIMIT`] parts is left. The parts
    /// committed before stay queued.
    pub fn commit_part(self, len: usize) -> Result<(), Error> {
        if self.socket.parts == XdpParts::One {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let open = self.socket.open.strict_add(1);
        if open >= XdpSocket::PARTS_LIMIT {
            return Err(Error::new(ErrorKind::LimitReached));
        }
        self.push(len, open)
    }

    /// Hand the kernel a part, after which `open` parts wait for their last one.
    fn push(self, len: usize, open: u32) -> Result<(), Error> {
        let len = u32::try_from(len).ok().filter(|len| (1..=CHUNK).contains(len));
        let len = len.ok_or_else(invalid)?;
        let options = if open == 0 { 0 } else { libc::XDP_PKT_CONTD };
        self.socket.open = open;
        self.socket.transmit.push(libc::xdp_desc { addr: self.address, len, options });
        // The kernel has the frame now.
        let _sent = core::mem::ManuallyDrop::new(self);
        Ok(())
    }
}

impl Drop for XdpTransmit<'_> {
    fn drop(&mut self) {
        self.socket.free.push(self.address);
    }
}

/// Where chunk `index` starts.
fn address(index: u32) -> u64 {
    u64::from(index).strict_mul(u64::from(CHUNK))
}

/// The bytes a receive descriptor names, if they lie inside one of the first `frames`
/// chunks.
fn place(address: u64, len: u32, frames: u32) -> Option<Range<usize>> {
    let (start, frames) = (usize::try_from(address).ok()?, usize_from(frames));
    let (chunk, room) = (usize_from(CHUNK), start.checked_rem(usize_from(CHUNK))?);
    let end = start.checked_add(usize_from(len))?;
    let inside = room.checked_add(usize_from(len))? <= chunk;
    (inside && start.checked_div(chunk)? < frames).then_some(start..end)
}

/// A descriptor from a call that returned one, or its error.
fn owned(result: libc::c_long) -> Result<OwnedFd, Error> {
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd = i32::try_from(result).map_err(|_| invalid())?;
    // SAFETY: the call succeeded and returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Give the socket memory for `frames` frames in each direction.
fn register(socket: &OwnedFd, frames: u32) -> Result<Mapping, Error> {
    let len = address(frames.strict_mul(2));
    let size = usize::try_from(len).map_err(|_| invalid())?;
    let access = ProtFlags::READ | ProtFlags::WRITE;
    // Shared, so a fork does not leave this process with a copy.
    // SAFETY: a new mapping at an address the kernel picks.
    let base = unsafe { mmap_anonymous(core::ptr::null_mut(), size, access, MapFlags::SHARED) }?;
    let base = NonNull::new(base.cast::<u8>()).ok_or_else(invalid)?;
    let memory = Mapping { base, len: size };
    let request = libc::xdp_umem_reg {
        addr: u64::try_from(base.as_ptr().expose_provenance()).map_err(|_| invalid())?,
        len,
        chunk_size: CHUNK,
        headroom: 0,
        flags: 0,
        tx_metadata_len: 0,
    };
    set(socket, libc::SOL_XDP, libc::XDP_UMEM_REG, &request)?;
    Ok(memory)
}

fn offsets(socket: &OwnedFd) -> Result<libc::xdp_mmap_offsets, Error> {
    let zero = || libc::xdp_ring_offset { producer: 0, consumer: 0, desc: 0, flags: 0 };
    let zero = libc::xdp_mmap_offsets { rx: zero(), tx: zero(), fr: zero(), cr: zero() };
    get(socket, libc::XDP_MMAP_OFFSETS, zero)
}

/// Read a `SOL_XDP` option of integers, which must fill `value`.
fn get<T: Copy>(socket: &OwnedFd, name: i32, mut value: T) -> Result<T, Error> {
    let wanted = libc::socklen_t::try_from(size_of::<T>()).map_err(|_| invalid())?;
    let mut len = wanted;
    let out = (&raw mut value).cast();
    // SAFETY: the kernel writes at most `len` bytes of integers to the live value.
    let result =
        unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_XDP, name, out, &raw mut len) };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Kernels before 5.4 have shorter layouts.
    if len == wanted { Ok(value) } else { Err(Error::new(ErrorKind::Unsupported)) }
}

fn bind(socket: &OwnedFd, flags: u16, interface: u32, queue: u32) -> Result<(), Error> {
    let address = libc::sockaddr_xdp {
        sxdp_family: u16::try_from(libc::AF_XDP).map_err(|_| invalid())?,
        sxdp_flags: flags,
        sxdp_ifindex: interface,
        sxdp_queue_id: queue,
        sxdp_shared_umem_fd: 0,
    };
    let len = libc::socklen_t::try_from(size_of_val(&address)).map_err(|_| invalid())?;
    // SAFETY: the kernel reads `len` bytes of the live address before it returns.
    let result = unsafe { libc::bind(socket.as_raw_fd(), (&raw const address).cast(), len) };
    if result < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

/// The program that sends a queue's frames to its socket.
mod bpf {
    use super::{Error, OwnedFd, XdpParts, invalid, owned};
    use std::os::fd::AsRawFd as _;

    const MAP_CREATE: libc::c_long = 0;
    const MAP_UPDATE: libc::c_long = 2;
    const PROGRAM_LOAD: libc::c_long = 5;
    const LINK_CREATE: libc::c_long = 28;
    /// `BPF_MAP_TYPE_XSKMAP`.
    const SOCKET_MAP: u32 = 17;
    /// `BPF_PROG_TYPE_XDP` and the attach type `BPF_XDP`.
    const XDP_PROGRAM: u32 = 6;
    const XDP_ATTACH: u32 = 37;
    /// `BPF_FUNC_redirect_map`.
    const REDIRECT_MAP: i32 = 51;
    const XDP_PASS: i32 = 2;
    /// `BPF_F_XDP_HAS_FRAGS`: the program takes frames of several parts.
    const HAS_FRAGS: u32 = 1 << 5;
    /// `offsetof(struct xdp_md, rx_queue_index)`.
    const QUEUE: i16 = 16;

    #[repr(C)]
    struct Map {
        kind: u32,
        key_size: u32,
        value_size: u32,
        entries: u32,
    }
    #[repr(C)]
    struct Update {
        map: u32,
        padding: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    #[repr(C)]
    struct Program {
        kind: u32,
        count: u32,
        instructions: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log: u64,
        kernel_version: u32,
        flags: u32,
    }
    #[repr(C)]
    struct Link {
        program: u32,
        interface: u32,
        attach: u32,
        flags: u32,
    }
    #[repr(C)]
    struct Instruction {
        code: u8,
        registers: u8,
        offset: i16,
        immediate: i32,
    }
    const _: () = {
        assert!(size_of::<Map>() == 16 && size_of::<Update>() == 32);
        assert!(size_of::<Program>() == 48 && size_of::<Link>() == 16);
        assert!(size_of::<Instruction>() == 8);
    };

    /// # Safety
    /// `attributes` must be what `command` reads, and its addresses must be live.
    unsafe fn call<T>(command: libc::c_long, attributes: &T) -> libc::c_long {
        let at = core::ptr::from_ref(attributes);
        // SAFETY: the kernel reads `size_of::<T>()` bytes of the live attributes, takes
        // the rest as zero, and follows the addresses the caller vouches for.
        unsafe { libc::syscall(libc::SYS_bpf, command, at, size_of::<T>()) }
    }

    fn number(fd: &OwnedFd) -> Result<u32, Error> {
        u32::try_from(fd.as_raw_fd()).map_err(|_| invalid())
    }

    fn pointer<T>(value: &T) -> Result<u64, Error> {
        u64::try_from(core::ptr::from_ref(value).expose_provenance()).map_err(|_| invalid())
    }

    /// A map from the queue to its socket.
    pub(super) fn socket_map(queue: u32, socket: &OwnedFd) -> Result<OwnedFd, Error> {
        let entries = queue.checked_add(1).ok_or_else(invalid)?;
        let request = Map { kind: SOCKET_MAP, key_size: 4, value_size: 4, entries };
        // SAFETY: `Map` is what the command reads, and it holds no address.
        let map = owned(unsafe { call(MAP_CREATE, &request) })?;
        let value = number(socket)?;
        let request = Update {
            map: number(&map)?,
            padding: 0,
            key: pointer(&queue)?,
            value: pointer(&value)?,
            flags: 0,
        };
        // SAFETY: `Update` is what the command reads. The key and value have the sizes
        // the map was made with, and outlive the call.
        if unsafe { call(MAP_UPDATE, &request) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(map)
    }

    /// Attach a program that redirects frames of the queues in `map` and passes all
    /// others on. It is attached until the returned link is closed.
    pub(super) fn redirect(
        map: &OwnedFd,
        interface: u32,
        parts: XdpParts,
    ) -> Result<OwnedFd, Error> {
        const fn op(code: u8, to: u8, from: u8, offset: i16, immediate: i32) -> Instruction {
            let registers =
                if cfg!(target_endian = "little") { from << 4 | to } else { to << 4 | from };
            Instruction { code, registers, offset, immediate }
        }
        let instructions = [
            // r2 = context->rx_queue_index
            op(0x61, 2, 1, QUEUE, 0),
            // r1 = map, in two parts
            op(0x18, 1, 1, 0, map.as_raw_fd()),
            op(0, 0, 0, 0, 0),
            // r3 = what to do for a queue that is not in the map
            op(0xb7, 3, 0, 0, XDP_PASS),
            // return redirect_map(r1, r2, r3)
            op(0x85, 0, 0, 0, REDIRECT_MAP),
            op(0x95, 0, 0, 0, 0),
        ];
        let request = Program {
            kind: XDP_PROGRAM,
            count: u32::try_from(instructions.len()).map_err(|_| invalid())?,
            instructions: pointer(&instructions)?,
            license: pointer(
                c"MIT OR Apache-2.0".to_bytes_with_nul().first().ok_or_else(invalid)?,
            )?,
            log_level: 0,
            log_size: 0,
            log: 0,
            kernel_version: 0,
            flags: match parts {
                XdpParts::One => 0,
                XdpParts::Many => HAS_FRAGS,
            },
        };
        // SAFETY: `Program` is what the command reads. The instructions and the license,
        // which ends in NUL, outlive the call.
        let program = owned(unsafe { call(PROGRAM_LOAD, &request) })?;
        let program = number(&program).map(|number| (program, number))?;
        let request = Link { program: program.1, interface, attach: XDP_ATTACH, flags: 0 };
        // SAFETY: `Link` is what the command reads, and it holds no address.
        owned(unsafe { call(LINK_CREATE, &request) })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/linux/net_xdp.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../../tests/kernel/linux/xdp.rs"]
mod kernel_tests;

#[cfg(kani)]
#[path = "../../tests/kani/linux/net_xdp.rs"]
mod proofs;
