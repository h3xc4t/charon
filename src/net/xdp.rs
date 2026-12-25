//! Linux `AF_XDP` sockets: one queue of one interface, with frames in memory shared
//! with the kernel.
#![allow(unsafe_code, reason = "AF_XDP and BPF calls and memory shared with the kernel")]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::CStr;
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

// SAFETY: a mapping is an address and a length, and any thread may unmap it. Whoever
// uses the memory behind it says why no other thread does.
unsafe impl Send for Mapping {}
// SAFETY: as above. Through a shared reference it only computes addresses.
unsafe impl Sync for Mapping {}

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

/// One instruction of an [`XdpProgram`], as `struct bpf_insn` has it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpInstruction {
    code: u8,
    registers: u8,
    offset: i16,
    immediate: i32,
}

impl XdpInstruction {
    /// An instruction that writes to register `to` and reads register `from`.
    #[must_use]
    pub const fn new(code: u8, to: u8, from: u8, offset: i16, immediate: i32) -> Self {
        let (to, from) = (to & 0xf, from & 0xf);
        let registers =
            if cfg!(target_endian = "little") { from << 4 | to } else { to << 4 | from };
        Self { code, registers, offset, immediate }
    }

    /// Load the map of [`XdpProgram`] to register `to`. It takes two places.
    #[must_use]
    pub const fn load_map(to: u8) -> [Self; 2] {
        [Self::new(LOAD_WIDE, to, MAP, 0, 0), Self::new(0, 0, 0, 0, 0)]
    }

    /// Call the kernel function `bpf_xdp_metadata_rx_timestamp`.
    #[must_use]
    pub const fn call_timestamp() -> Self {
        Self::new(CALL, 0, KERNEL_FUNCTION, 0, 0)
    }

    const fn source(self) -> u8 {
        if cfg!(target_endian = "little") { self.registers >> 4 } else { self.registers & 0xf }
    }
}

/// `BPF_LD | BPF_IMM | BPF_DW` and, as its source, `BPF_PSEUDO_MAP_FD`.
const LOAD_WIDE: u8 = 0x18;
const MAP: u8 = 1;
/// `BPF_JMP | BPF_CALL` and, as its source, `BPF_PSEUDO_KFUNC_CALL`.
const CALL: u8 = 0x85;
const KERNEL_FUNCTION: u8 = 2;

/// An XDP program that stamps frames, for [`XdpSocket::open_stamped`].
///
/// Its map is a `BPF_MAP_TYPE_XSKMAP` that holds the socket under the number of its queue.
/// It must redirect the queue's frames to that map with 8 bytes of metadata right before
/// each: when the interface received the frame, in the host's byte order, or 0 if it does
/// not know. It must pass on a frame for which it finds no room for them. Of another
/// program [`XdpReceived::timestamp`] returns meaningless numbers.
///
/// Linux lets only programs under a licence compatible with the GPL ask an interface for
/// its time stamps, so charon holds none. The crate `charon-xdp-timestamps` in charon's
/// repository does, under the GPL.
#[derive(Debug, Clone, Copy)]
pub struct XdpProgram<'program> {
    /// The instructions. The kernel verifies them.
    pub instructions: &'program [XdpInstruction],
    /// The licence, in the words that Linux knows (`license_is_gpl_compatible`).
    pub license: &'program CStr,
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

/// An `AF_XDP` socket. Its frame memory is its own, or shared with the sockets that
/// [`open_shared`](Self::open_shared) opened with it.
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
    /// Transmit frames that are free, by the address of their chunk.
    free: Vec<u64>,
    /// Whether a frame can have several parts.
    parts: XdpParts,
    /// Committed parts of a frame whose last part is not.
    open: u32,
    /// Whether the program puts a time stamp before each frame.
    stamped: bool,
    /// Whether the next received part belongs to the frame of the last one.
    within: bool,
    /// Chunks in the whole memory.
    chunks: u32,
    memory: Arc<Mapping>,
}

// SAFETY: every pointer goes to a ring this value owns or to the frame memory. Each
// chunk of that belongs to one socket at a time, and only `XdpReceived::forward`, which
// borrows both sockets exclusively, exchanges two.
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
        let [socket] = Self::open_shared([(interface, config.queue)], config)?;
        Ok(socket)
    }

    /// Take over the queue of each named interface, with one memory for all of them, so
    /// that [`XdpReceived::forward`] can pass a frame on without a copy. Each socket gets
    /// the frames, mode and parts that `config` names. Its `queue` is not used.
    ///
    /// Each interface can appear once, or the second is refused with `EINVAL`. The sockets are independent otherwise: each can
    /// go to a thread of its own, and the memory lasts until the last one is dropped.
    /// More than one needs Linux 5.10.
    ///
    /// # Errors
    /// As [`open`](Self::open). If one socket fails, the others are closed.
    pub fn open_shared<const N: usize>(
        queues: [(&str, u32); N],
        config: XdpConfig,
    ) -> Result<[Self; N], Error> {
        Self::open_all(queues, config, None)
    }

    /// As [`open`](Self::open), with a program that tells when the interface received each
    /// frame: see [`XdpReceived::timestamp`].
    ///
    /// Needs Linux 6.3 with BTF (`CONFIG_DEBUG_INFO_BTF`) and a driver that runs XDP
    /// programs itself.
    ///
    /// # Errors
    /// As [`open`](Self::open). `Unsupported` if the program asks for time stamps that this
    /// kernel does not have. `EINVAL` or `EACCES` also for a program that the kernel does
    /// not accept, and `EINVAL` or `EOPNOTSUPP` for a driver without support.
    pub fn open_stamped(
        interface: &str,
        config: XdpConfig,
        program: XdpProgram<'_>,
    ) -> Result<Self, Error> {
        let [socket] = Self::open_all([(interface, config.queue)], config, Some(program))?;
        Ok(socket)
    }

    fn open_all<const N: usize>(
        queues: [(&str, u32); N],
        config: XdpConfig,
        program: Option<XdpProgram<'_>>,
    ) -> Result<[Self; N], Error> {
        const { assert!(N > 0, "no socket to open") };
        let XdpConfig { frames, mode, parts, .. } = config;
        if !frames.is_power_of_two() || frames.get() > 1 << 15 {
            return Err(invalid());
        }
        let chunks = u32::try_from(N).ok().and_then(|sockets| sockets.checked_mul(2));
        let chunks = chunks.and_then(|halves| halves.checked_mul(frames.get()));
        let memory = Arc::new(map_frames(chunks.ok_or_else(invalid)?)?);
        let mode = match mode {
            XdpMode::Copy => libc::XDP_COPY,
            XdpMode::ZeroCopy => libc::XDP_ZEROCOPY,
        };
        let several = match parts {
            XdpParts::One => 0,
            XdpParts::Many => libc::XDP_USE_SG,
        };
        let flags = mode | several | libc::XDP_USE_NEED_WAKEUP;
        let mut sockets: Vec<Self> = crate::fallible::vec(N)?;
        let mut chunk = 0;
        for (interface, queue) in queues {
            let bound = sockets.first().map_or(Umem::New(flags), |first| Umem::Of(&first.socket));
            let socket =
                Self::open_one((interface, queue), bound, &memory, chunk, (config, program))?;
            sockets.push(socket);
            chunk = chunk.strict_add(frames.get().strict_mul(2));
        }
        // One was pushed for each queue.
        sockets.try_into().map_err(|_| invalid())
    }

    /// Open a socket whose frames start at chunk `first` of `memory`.
    fn open_one(
        (interface, queue): (&str, u32),
        umem: Umem<'_>,
        memory: &Arc<Mapping>,
        first: u32,
        (XdpConfig { frames, parts, .. }, stamps): (XdpConfig, Option<XdpProgram<'_>>),
    ) -> Result<Self, Error> {
        // SAFETY: takes no pointers.
        let socket = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        let socket = owned(socket.into())?;
        // An `AF_XDP` socket does not look names up.
        let flags = net::SocketFlags::CLOEXEC;
        let any = net::socket_with(net::AddressFamily::UNIX, net::SocketType::DGRAM, flags, None)?;
        let index = net::netdevice::name_to_index(&any, interface)?;
        if let Umem::New(_) = umem {
            register(&socket, memory)?;
        }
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
        // The first half of the socket's frames is for receiving.
        let mut free = crate::fallible::vec(usize_from(frames.get()))?;
        for chunk in first..first.strict_add(frames.get()) {
            fill.push(address(chunk));
            free.push(address(chunk.strict_add(frames.get())));
        }
        bind(&socket, umem, index, queue)?;
        let map = bpf::socket_map(queue, &socket)?;
        let program = match stamps {
            None => bpf::redirect(&map, index, parts)?,
            Some(program) => bpf::stamp(&map, index, parts, program)?,
        };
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
            stamped: stamps.is_some(),
            within: false,
            chunks: u32::try_from(memory.len.strict_div(usize_from(CHUNK)))
                .map_err(|_| invalid())?,
            memory: Arc::clone(memory),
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
        let range = place(descriptor.addr, descriptor.len, self.chunks).ok_or_else(invalid)?;
        // SAFETY: the range lies inside one frame, which the kernel received into and so
        // had from this socket's fill ring. Nothing else uses it until a ring has it
        // again, which waits for the borrow to end.
        let bytes = unsafe {
            let first = self.memory.at::<u8>(range.start)?;
            core::slice::from_raw_parts_mut(first.as_ptr(), range.len())
        };
        let continues = descriptor.options & libc::XDP_PKT_CONTD != 0;
        let is_first = !core::mem::replace(&mut self.within, continues);
        let stamp = if self.stamped && is_first { self.stamp_before(range.start)? } else { None };
        let (fill, memory) = (&mut self.fill, &self.memory);
        Ok(Some(XdpReceived { bytes, continues, stamp, address: descriptor.addr, fill, memory }))
    }

    /// The time stamp before the frame that starts at `start`, unless its chunk has no room
    /// for one.
    fn stamp_before(&self, start: usize) -> Result<Option<u64>, Error> {
        const LEN: usize = size_of::<u64>();
        if start.checked_rem(usize_from(CHUNK)).is_none_or(|room| room < LEN) {
            return Ok(None);
        }
        let first = self.memory.at::<[u8; LEN]>(start.strict_sub(LEN))?;
        // SAFETY: the bytes lie inside the memory, as `at` checked, in the chunk of a frame
        // that the kernel gave to this socket. Nothing writes to it until a ring has it.
        let stamp = u64::from_ne_bytes(unsafe { first.read() });
        Ok((stamp != 0).then_some(stamp))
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
        let address = self.take_free()?;
        Some(XdpTransmit { address, socket: self, _bytes: PhantomData })
    }

    /// Take the chunk of a free transmit frame.
    fn take_free(&mut self) -> Option<u64> {
        // Room for every transmit frame, so nothing allocates.
        while let Some(address) = self.completion.pop() {
            self.free.push(chunk_of(address));
        }
        self.free.pop()
    }

    /// How many parts wait for the last one once another is committed that `continues`.
    fn open_after(&self, continues: bool) -> Result<u32, Error> {
        if !continues {
            return Ok(0);
        }
        if self.parts == XdpParts::One {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let open = self.open.strict_add(1);
        if open >= Self::PARTS_LIMIT {
            return Err(Error::new(ErrorKind::LimitReached));
        }
        Ok(open)
    }

    /// Hand the kernel a part, after which `open` parts wait for their last one.
    fn transmit(&mut self, address: u64, len: u32, open: u32) {
        let options = if open == 0 { 0 } else { libc::XDP_PKT_CONTD };
        self.open = open;
        self.transmit.push(libc::xdp_desc { addr: address, len, options });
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

    /// Set how many frames the kernel copies out in one [`send`](Self::send), from 32 to the
    /// frames of a direction (`XDP_MAX_TX_SKB_BUDGET`, Linux 6.17). It has no effect in
    /// zero-copy mode.
    ///
    /// # Errors
    ///
    /// The kernel's error for another number, and for an older kernel.
    pub fn set_transmit_budget(&self, frames: NonZeroU32) -> Result<(), Error> {
        // `include/uapi/linux/if_xdp.h`; libc lacks it.
        const XDP_MAX_TX_SKB_BUDGET: libc::c_int = 9;
        set(&self.socket, libc::SOL_XDP, XDP_MAX_TX_SKB_BUDGET, &frames.get())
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
    bytes: &'socket mut [u8],
    continues: bool,
    stamp: Option<u64>,
    /// Where `bytes` starts. The fill ring gets its chunk.
    address: u64,
    fill: &'socket mut Ring<u64>,
    memory: &'socket Arc<Mapping>,
}

/// A frame that [`XdpReceived::forward`] did not take, and why.
#[derive(Debug)]
pub struct XdpNotForwarded<'socket> {
    /// Why.
    pub error: Error,
    /// The frame, as it was.
    pub frame: XdpReceived<'socket>,
}

impl<'socket> XdpReceived<'socket> {
    /// The frame, or this part of it.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.bytes
    }

    /// The same bytes, for a change before [`forward`](Self::forward).
    #[must_use]
    pub const fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes
    }

    /// Whether the next received part belongs to the same frame. Never with
    /// [`XdpParts::One`].
    #[must_use]
    pub const fn continues(&self) -> bool {
        self.continues
    }

    /// When the interface received the frame, in nanoseconds of its own clock. `None` if it
    /// does not say, for a later part of a frame, and for a socket that
    /// [`XdpSocket::open_stamped`] did not open.
    #[must_use]
    pub const fn timestamp(&self) -> Option<u64> {
        self.stamp
    }

    /// Queue the frame on another socket for [`XdpSocket::send`], without a copy. The two
    /// sockets come from one [`XdpSocket::open_shared`]. A free transmit frame of `to`
    /// takes its place here, so neither socket ever has fewer.
    ///
    /// A part that [`continues`](Self::continues) goes on there as well: forward the rest
    /// of the frame next.
    ///
    /// # Errors
    /// The frame comes back. `InvalidInput` if `to` has other memory, or for no bytes.
    /// `Busy` if `to` has no free frame: call [`XdpSocket::send`], then retry on a timer.
    /// `LimitReached` as for [`XdpTransmit::commit_part`].
    pub fn forward(mut self, to: &mut XdpSocket) -> Result<(), XdpNotForwarded<'socket>> {
        let (free, len, open) = match self.admit(to) {
            Ok(admitted) => admitted,
            Err(error) => return Err(XdpNotForwarded { error, frame: self }),
        };
        to.transmit(self.address, len, open);
        // Dropping `self` gives this chunk to the kernel to receive into.
        self.address = free;
        Ok(())
    }

    /// The chunk that `to` gives for this frame, the frame's length and the parts that
    /// are open there after it.
    fn admit(&self, to: &mut XdpSocket) -> Result<(u64, u32, u32), Error> {
        if !Arc::ptr_eq(self.memory, &to.memory) || self.bytes.is_empty() {
            return Err(invalid());
        }
        let len = u32::try_from(self.bytes.len()).map_err(|_| invalid())?;
        let open = to.open_after(self.continues)?;
        // Last: it changes `to`.
        let free = to.take_free().ok_or(Error::new(ErrorKind::Busy))?;
        Ok((free, len, open))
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
        let open = self.socket.open_after(true)?;
        self.push(len, open)
    }

    /// Hand the kernel a part, after which `open` parts wait for their last one.
    fn push(self, len: usize, open: u32) -> Result<(), Error> {
        let len = u32::try_from(len).ok().filter(|len| (1..=CHUNK).contains(len));
        let len = len.ok_or_else(invalid)?;
        self.socket.transmit(self.address, len, open);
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

/// The start of the chunk that holds `address`.
fn chunk_of(address: u64) -> u64 {
    // A power of two, so this clears the offset.
    address & !u64::from(CHUNK.strict_sub(1))
}

/// The bytes a receive descriptor names, if they lie inside one of the memory's `frames`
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

/// Memory for `chunks` frames.
fn map_frames(chunks: u32) -> Result<Mapping, Error> {
    let len = usize::try_from(address(chunks)).map_err(|_| invalid())?;
    let access = ProtFlags::READ | ProtFlags::WRITE;
    // Shared, so a fork does not leave this process with a copy.
    // SAFETY: a new mapping at an address the kernel picks.
    let base = unsafe { mmap_anonymous(core::ptr::null_mut(), len, access, MapFlags::SHARED) }?;
    Ok(Mapping { base: NonNull::new(base.cast()).ok_or_else(invalid)?, len })
}

/// Make `memory` the socket's frame memory.
fn register(socket: &OwnedFd, memory: &Mapping) -> Result<(), Error> {
    let number = |value: usize| u64::try_from(value).map_err(|_| invalid());
    let request = libc::xdp_umem_reg {
        addr: number(memory.base.as_ptr().expose_provenance())?,
        len: number(memory.len)?,
        chunk_size: CHUNK,
        headroom: 0,
        flags: 0,
        tx_metadata_len: 0,
    };
    set(socket, libc::SOL_XDP, libc::XDP_UMEM_REG, &request)
}

/// The frame memory a socket binds with.
#[derive(Debug, Clone, Copy)]
enum Umem<'first> {
    /// What it registered, with these bind flags.
    New(u16),
    /// That of a bound socket, whose flags hold here too.
    Of(&'first OwnedFd),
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

fn bind(socket: &OwnedFd, umem: Umem<'_>, interface: u32, queue: u32) -> Result<(), Error> {
    let (flags, shared) = match umem {
        Umem::New(flags) => (flags, 0),
        Umem::Of(first) => {
            (libc::XDP_SHARED_UMEM, u32::try_from(first.as_raw_fd()).map_err(|_| invalid())?)
        }
    };
    let address = libc::sockaddr_xdp {
        sxdp_family: u16::try_from(libc::AF_XDP).map_err(|_| invalid())?,
        sxdp_flags: flags,
        sxdp_ifindex: interface,
        sxdp_queue_id: queue,
        sxdp_shared_umem_fd: shared,
    };
    let len = libc::socklen_t::try_from(size_of_val(&address)).map_err(|_| invalid())?;
    // SAFETY: the kernel reads `len` bytes of the live address before it returns.
    let result = unsafe { libc::bind(socket.as_raw_fd(), (&raw const address).cast(), len) };
    if result < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

mod btf;

/// The program that sends a queue's frames to its socket.
mod bpf {
    use super::{CALL, KERNEL_FUNCTION, LOAD_WIDE, MAP};
    use super::{CStr, Error, OwnedFd, XdpInstruction, XdpParts, XdpProgram, btf, invalid, owned};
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
    /// `BPF_F_XDP_DEV_BOUND_ONLY`: the program may ask the driver of its one interface.
    const DEVICE_BOUND: u32 = 1 << 6;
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
        name: [u8; 16],
        /// Zero for a program of no particular interface.
        interface: u32,
        attach: u32,
    }
    #[repr(C)]
    struct Link {
        program: u32,
        interface: u32,
        attach: u32,
        flags: u32,
    }
    const _: () = {
        assert!(size_of::<Map>() == 16 && size_of::<Update>() == 32);
        assert!(size_of::<Program>() == 72 && size_of::<Link>() == 16);
        assert!(size_of::<XdpInstruction>() == 8);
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
        const fn op(code: u8, to: u8, from: u8, offset: i16, immediate: i32) -> XdpInstruction {
            XdpInstruction::new(code, to, from, offset, immediate)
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
        attach(&instructions, c"MIT OR Apache-2.0", interface, flags(parts), 0)
    }

    /// Attach the caller's program with its map and kernel function filled in, as
    /// [`redirect`] does.
    pub(super) fn stamp(
        map: &OwnedFd,
        interface: u32,
        parts: XdpParts,
        program: XdpProgram<'_>,
    ) -> Result<OwnedFd, Error> {
        let mut instructions = crate::fallible::vec(program.instructions.len())?;
        instructions.extend_from_slice(program.instructions);
        let mut second = false;
        for instruction in &mut instructions {
            // The second place of a wide load is no instruction.
            if core::mem::take(&mut second) {
                continue;
            }
            second = instruction.code == LOAD_WIDE;
            match (instruction.code, instruction.source()) {
                (LOAD_WIDE, MAP) => instruction.immediate = map.as_raw_fd(),
                (CALL, KERNEL_FUNCTION) => {
                    instruction.immediate = btf::function("bpf_xdp_metadata_rx_timestamp")?;
                }
                _ => {}
            }
        }
        attach(&instructions, program.license, interface, flags(parts) | DEVICE_BOUND, interface)
    }

    const fn flags(parts: XdpParts) -> u32 {
        match parts {
            XdpParts::One => 0,
            XdpParts::Many => HAS_FRAGS,
        }
    }

    /// Load a program for the interface `bound`, or any with 0, and attach it.
    fn attach(
        instructions: &[XdpInstruction],
        license: &CStr,
        interface: u32,
        flags: u32,
        bound: u32,
    ) -> Result<OwnedFd, Error> {
        let request = Program {
            kind: XDP_PROGRAM,
            count: u32::try_from(instructions.len()).map_err(|_| invalid())?,
            instructions: pointer(instructions.first().ok_or_else(invalid)?)?,
            license: pointer(license.to_bytes_with_nul().first().ok_or_else(invalid)?)?,
            log_level: 0,
            log_size: 0,
            log: 0,
            kernel_version: 0,
            flags,
            name: [0; 16],
            interface: bound,
            attach: XDP_ATTACH,
        };
        // SAFETY: `Program` is what the command reads. The instructions and the license,
        // which ends in NUL, outlive the call.
        let program = owned(unsafe { call(PROGRAM_LOAD, &request) })?;
        let request = Link { program: number(&program)?, interface, attach: XDP_ATTACH, flags: 0 };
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
