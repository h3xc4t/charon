//! Linux `PACKET_MMAP` rings with `TPACKET_V3` headers.
#![allow(unsafe_code, reason = "packet ring options and memory shared with the kernel")]

use core::marker::PhantomData;
use core::mem::offset_of;
use core::num::NonZeroU32;
use core::ops::Range;
use core::ptr::NonNull;
#[expect(clippy::disallowed_types, reason = "the kernel shares the status words")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};

use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
use rustix::net::{self, AddressFamily, SendFlags, SocketFlags, SocketType};

use super::{InterfaceIndex, PacketAddress, PacketProtocol};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// `TPACKET_ALIGN(sizeof(struct tpacket3_hdr))`: where a received frame's address
/// and a sent frame's bytes start.
const HEADER: usize = 48;
/// `offsetof(struct sockaddr_ll, sll_pkttype)`.
const PACKET_TYPE: usize = 10;
/// `V3_ALIGNMENT`: of the headers in a block.
const ALIGNMENT: usize = 8;
const STATUS: usize = offset_of!(libc::tpacket3_hdr, tp_status);
/// `PACKET_TIMESTAMP` and `TP_STATUS_TS_RAW_HARDWARE` of `linux/if_packet.h`.
const PACKET_TIMESTAMP: i32 = 17;
const HARDWARE_TIME: u32 = 1 << 31;
/// Where a block's `struct tpacket_hdr_v1` starts. Its first field is the status.
const BLOCK_HEADER: usize = 8;
const _: () = {
    assert!(size_of::<libc::tpacket3_hdr>() == HEADER);
    assert!(align_of::<libc::tpacket3_hdr>() <= ALIGNMENT);
    assert!(STATUS == 20);
    assert!(size_of::<libc::tpacket_hdr_v1>() == 40);
    assert!(offset_of!(libc::tpacket_hdr_v1, block_status) == 0);
    assert!(size_of::<libc::tpacket_req3>() == 28);
    assert!(offset_of!(libc::sockaddr_ll, sll_pkttype) == PACKET_TYPE);
};

/// A socket and the ring it shares with the kernel.
#[derive(Debug)]
struct Ring {
    base: NonNull<u8>,
    len: usize,
    /// Size and number of the blocks or frames.
    size: usize,
    count: u32,
    /// The next block or frame to take.
    next: u32,
    socket: OwnedFd,
}

// SAFETY: the mapping belongs to this value alone, and any thread may use it.
unsafe impl Send for Ring {}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: this value owns the whole mapping, and what it lent borrows it.
        unsafe { munmap(self.base.as_ptr().cast(), self.len) }.ok();
    }
}

impl Ring {
    /// Open a socket, give it the ring `request` describes, `prepare` it and bind it.
    fn open(
        interface: &str,
        protocol: PacketProtocol,
        option: i32,
        request: &libc::tpacket_req3,
        (size, count): (u32, u32),
        skip: bool,
        prepare: impl FnOnce(&OwnedFd) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        // Without a protocol, nothing arrives before the ring is in place.
        let socket = net::socket_with(AddressFamily::PACKET, SocketType::RAW, flags, None)?;
        let index = net::netdevice::name_to_index(&socket, interface)?;
        let index = InterfaceIndex::new(index.cast_signed()).ok_or_else(invalid)?;
        let len = usize_from(request.tp_block_size)
            .checked_mul(usize_from(request.tp_block_nr))
            .ok_or_else(invalid)?;
        set(&socket, libc::SOL_PACKET, libc::PACKET_VERSION, &libc::tpacket_versions::TPACKET_V3)?;
        if skip {
            // Refused once the ring exists.
            set(&socket, libc::SOL_PACKET, libc::PACKET_LOSS, &1_i32)?;
        }
        set(&socket, libc::SOL_PACKET, option, request)?;
        // SAFETY: a new mapping of the whole ring, at an address the kernel picks.
        let base = unsafe {
            let access = ProtFlags::READ | ProtFlags::WRITE;
            mmap(core::ptr::null_mut(), len, access, MapFlags::SHARED, &socket, 0)
        }?;
        let base = NonNull::new(base.cast()).ok_or_else(invalid)?;
        let ring = Self { base, len, size: usize_from(size), count, next: 0, socket };
        prepare(&ring.socket)?;
        net::bind(&ring.socket, &PacketAddress::new(Some(index), protocol))?;
        Ok(ring)
    }

    /// What lies `offset` bytes into the next block or frame. Inside the mapping.
    fn at<T>(&self, offset: usize) -> NonNull<T> {
        let start = usize_from(self.next).strict_mul(self.size).strict_add(offset);
        assert!(fits(start, size_of::<T>(), self.len), "`next` stays below `count`");
        // SAFETY: the assertion keeps the value inside the mapping.
        unsafe { self.base.add(start) }.cast()
    }

    /// The status word `offset` bytes into the next block or frame, a multiple of
    /// four.
    #[expect(clippy::disallowed_types, reason = "the kernel shares the status words")]
    fn status(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: blocks and frames are aligned to 16 bytes at least. The word is
        // mapped as long as `self`, and this process and the kernel only access it
        // atomically.
        unsafe { AtomicU32::from_ptr(self.at::<u32>(offset).as_ptr()) }
    }

    const fn advance(&mut self) {
        let next = self.next.strict_add(1);
        self.next = if next == self.count { 0 } else { next };
    }

    /// An error the interface reported, such as `ENETDOWN`. Reading it clears it.
    fn error(&self) -> Result<(), Error> {
        Ok(net::sockopt::socket_error(&self.socket)??)
    }
}

/// Set an option whose value has the layout that `level` and `name` require.
pub(super) fn set<T>(socket: &OwnedFd, level: i32, name: i32, value: &T) -> Result<(), Error> {
    let len = libc::socklen_t::try_from(size_of::<T>()).map_err(|_| invalid())?;
    let value = core::ptr::from_ref(value).cast();
    // SAFETY: the kernel reads `len` bytes of the live value before it returns.
    let result = unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, value, len) };
    if result < 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

/// Size of a [`PacketReceiveRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketReceiveConfig {
    /// Bytes in a block: a multiple of the page size. A frame that does not fit in
    /// one is cut.
    pub block_size: NonZeroU32,
    /// Number of blocks.
    pub blocks: NonZeroU32,
    /// How long the kernel may hold back a block that is not full, in whole
    /// milliseconds from 1.
    pub retire: Duration,
}

/// How a fanout group picks the ring that gets a frame
/// ([`PacketReceiveRing::join_fanout`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketFanout {
    /// By a hash of the flow, so the frames of one flow stay together
    /// (`PACKET_FANOUT_HASH`). Later fragments of an IP packet carry no ports and
    /// can go elsewhere.
    Hash,
    /// Each ring in turn (`PACKET_FANOUT_LB`).
    RoundRobin,
    /// By the CPU that received the frame (`PACKET_FANOUT_CPU`).
    Cpu,
    /// One ring until it is full, then the next (`PACKET_FANOUT_ROLLOVER`).
    Rollover,
    /// At random (`PACKET_FANOUT_RND`).
    Random,
    /// By the device queue that received the frame (`PACKET_FANOUT_QM`).
    Queue,
}

impl PacketFanout {
    const fn kind(self) -> libc::c_uint {
        match self {
            Self::Hash => libc::PACKET_FANOUT_HASH,
            Self::RoundRobin => libc::PACKET_FANOUT_LB,
            Self::Cpu => libc::PACKET_FANOUT_CPU,
            Self::Rollover => libc::PACKET_FANOUT_ROLLOVER,
            Self::Random => libc::PACKET_FANOUT_RND,
            Self::Queue => libc::PACKET_FANOUT_QM,
        }
    }
}

/// What a [`PacketReceiveRing`] did since the last query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketRingStatistics {
    /// Frames that arrived, with the dropped ones.
    pub packets: u32,
    /// Frames dropped because every block was full.
    pub dropped: u32,
    /// How often the kernel ran out of blocks.
    pub freezes: u32,
}

/// Frames of one interface in memory shared with the kernel (`PACKET_RX_RING`,
/// `TPACKET_V3`).
///
/// The kernel copies each frame into the ring, and reading it takes no system
/// call. It fills a block with frames, then hands the whole block over. When every
/// block is full it drops frames and counts them. It never falls back to the
/// socket's own queue.
#[derive(Debug)]
pub struct PacketReceiveRing(Ring);

/// Use only for readiness: the socket is readable while a block is ready.
impl AsFd for PacketReceiveRing {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.socket.as_fd()
    }
}

impl PacketReceiveRing {
    /// Receive every frame of `protocol` on the named interface. Needs
    /// `CAP_NET_RAW`.
    ///
    /// # Errors
    /// `InvalidInput` for a size the kernel refuses. Otherwise the OS error:
    /// `ENODEV` for an unknown name, `EPERM` without the privilege, `ENOMEM` for a
    /// ring that is too large.
    pub fn open(
        interface: &str,
        protocol: PacketProtocol,
        config: PacketReceiveConfig,
    ) -> Result<Self, Error> {
        Self::open_with(interface, protocol, config, |_| Ok(()))
    }

    /// [`Self::open`], with `prepare` run on the socket before frames arrive.
    pub(crate) fn open_with(
        interface: &str,
        protocol: PacketProtocol,
        config: PacketReceiveConfig,
        prepare: impl FnOnce(&OwnedFd) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        /// The kernel only uses it to check the other sizes.
        const FRAME: u32 = 2048;
        let PacketReceiveConfig { block_size, blocks, retire } = config;
        let millis = u32::try_from(retire.as_millis()).map_err(|_| invalid())?;
        if millis == 0 || Duration::from_millis(millis.into()) != retire {
            return Err(invalid());
        }
        let frames = (block_size.get() / FRAME).checked_mul(blocks.get()).ok_or_else(invalid)?;
        let request = libc::tpacket_req3 {
            tp_block_size: block_size.get(),
            tp_block_nr: blocks.get(),
            tp_frame_size: FRAME,
            tp_frame_nr: frames,
            tp_retire_blk_tov: millis,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        let size = (block_size.get(), blocks.get());
        Ring::open(interface, protocol, libc::PACKET_RX_RING, &request, size, false, prepare)
            .map(Self)
    }

    /// Share the interface's frames with the other rings of `group`: each frame
    /// goes to one of them (`PACKET_FANOUT`). The first ring creates the group in
    /// its network namespace, and dropping a ring leaves it.
    ///
    /// Until it joins, a ring gets every frame. Join all of them before the frames
    /// matter, and expect copies from before in the ring.
    ///
    /// # Errors
    /// The OS error: `EINVAL` when the group has another mode, interface or
    /// protocol, `EALREADY` when this ring is in a group, `ENOSPC` when the group
    /// is full. The ring still works as before.
    pub fn join_fanout(&self, group: u16, mode: PacketFanout) -> Result<(), Error> {
        let value = libc::c_uint::from(group) | (mode.kind() << 16);
        set(&self.0.socket, libc::SOL_PACKET, libc::PACKET_FANOUT, &value)
    }

    /// Take each frame's time from the interface's clock where it has one. Frames without
    /// keep the host's time: [`RingPacket::hardware_time`] tells which it is.
    ///
    /// The interface must stamp the frames it receives. That is a setting of the interface
    /// for all of its users, for instance with `hwstamp_ctl -i eth0 -r 1`, and this does not
    /// change it.
    ///
    /// # Errors
    /// The OS error. An interface that stamps nothing is none.
    pub fn prefer_hardware_time(&self) -> Result<(), Error> {
        let clock = libc::SOF_TIMESTAMPING_RAW_HARDWARE;
        set(&self.0.socket, libc::SOL_PACKET, PACKET_TIMESTAMP, &clock)
    }

    /// Take the next block without waiting. Dropping it gives it back.
    ///
    /// # Errors
    /// `None` means no block is ready: wait for readable readiness. `ENETDOWN` is
    /// reported once when the interface goes down.
    pub fn next_block(&mut self) -> Result<Option<PacketBlock<'_>>, Error> {
        if self.0.status(BLOCK_HEADER).load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
            return self.0.error().map(|()| None);
        }
        // SAFETY: the block's header is mapped and aligned. Its status, read with
        // acquire ordering, says that the kernel no longer writes to the block.
        let header = unsafe { self.0.at::<libc::tpacket_hdr_v1>(BLOCK_HEADER).read() };
        let (left, offset) = (header.num_pkts, header.offset_to_first_pkt);
        Ok(Some(PacketBlock { ring: &mut self.0, left, offset }))
    }

    /// [`Self::next_block`], from where [`PacketBlock::pause`] left it.
    #[cfg(feature = "quic")]
    pub(crate) fn resume(
        &mut self,
        paused: Option<PausedBlock>,
    ) -> Result<Option<PacketBlock<'_>>, Error> {
        let mut block = self.next_block()?;
        if let (Some(block), Some(paused)) = (&mut block, paused) {
            block.left = paused.left;
            block.offset = paused.offset;
        }
        Ok(block)
    }

    /// Read and clear the counters.
    ///
    /// # Errors
    /// The OS error.
    pub fn statistics(&self) -> Result<PacketRingStatistics, Error> {
        let mut out = libc::tpacket_stats_v3 { tp_packets: 0, tp_drops: 0, tp_freeze_q_cnt: 0 };
        let mut len = libc::socklen_t::try_from(size_of_val(&out)).map_err(|_| invalid())?;
        // SAFETY: the kernel writes at most `len` bytes of integers to the live value.
        let result = unsafe {
            libc::getsockopt(
                self.0.socket.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&raw mut out).cast(),
                &raw mut len,
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(PacketRingStatistics {
            packets: out.tp_packets,
            dropped: out.tp_drops,
            freezes: out.tp_freeze_q_cnt,
        })
    }
}

/// A block of received frames, borrowed from its ring. Iterate over it. Dropping it
/// gives it back to the kernel. A block that is leaked comes again.
#[derive(Debug)]
pub struct PacketBlock<'ring> {
    ring: &'ring mut Ring,
    left: u32,
    offset: u32,
}

/// A frame in a [`PacketBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RingPacket<'block> {
    /// The frame from its link-layer header on, without a VLAN tag the kernel took
    /// off.
    pub bytes: &'block [u8],
    /// Length of the frame on the wire. More than `bytes` holds if it was cut.
    pub wire_len: u32,
    /// Arrival: from the Unix epoch, or with [`hardware_time`](Self::hardware_time) by the
    /// interface's clock.
    pub time: Duration,
    /// Whether the interface's own clock gave [`time`](Self::time), after
    /// [`PacketReceiveRing::prefer_hardware_time`]. That clock can count from any moment.
    pub hardware_time: bool,
    /// The VLAN tag the kernel took off: its protocol and its control field.
    pub vlan: Option<(u16, u16)>,
    /// Whether this host sent the frame.
    pub outgoing: bool,
}

/// Where to go on in a block that is still this process's.
#[cfg(feature = "quic")]
#[derive(Debug)]
pub(crate) struct PausedBlock {
    left: u32,
    offset: u32,
}

impl PacketBlock<'_> {
    /// Keep the block for [`PacketReceiveRing::resume`], or give it back if no frame
    /// is left.
    #[cfg(feature = "quic")]
    pub(crate) fn pause(self) -> Option<PausedBlock> {
        let (left, offset) = (self.left, self.offset);
        if left == 0 {
            return None;
        }
        let _kept = core::mem::ManuallyDrop::new(self);
        Some(PausedBlock { left, offset })
    }

    /// Frames not read yet.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        self.left
    }

    /// The next frame of the block.
    ///
    /// # Errors
    /// `InvalidInput` if the kernel's headers do not describe a frame inside the
    /// block. That ends the block.
    pub fn next_packet(&mut self) -> Result<Option<RingPacket<'_>>, Error> {
        let Some(left) = self.left.checked_sub(1) else { return Ok(None) };
        self.left = 0;
        let start = usize_from(self.offset);
        let block = self.ring.size;
        if !start.is_multiple_of(ALIGNMENT) || !fits(start, HEADER.strict_add(PACKET_TYPE), block) {
            return Err(invalid());
        }
        // SAFETY: the header lies inside the block and is aligned, as just checked.
        // The kernel does not write to a block it has handed over.
        let header = unsafe { self.ring.at::<libc::tpacket3_hdr>(start).read() };
        let address = start.strict_add(HEADER);
        // SAFETY: as above. The frame's address follows its header.
        let kind = unsafe { self.ring.at::<u8>(address.strict_add(PACKET_TYPE)).read() };
        let range = place(start, header.tp_mac, header.tp_snaplen, block).ok_or_else(invalid)?;
        if left > 0 {
            self.offset = follow(self.offset, header.tp_next_offset).ok_or_else(invalid)?;
        }
        self.left = left;
        // SAFETY: the range lies inside the block, whose bytes nobody writes to while
        // `self` holds it.
        let bytes = unsafe {
            core::slice::from_raw_parts(self.ring.at::<u8>(range.start).as_ptr(), range.len())
        };
        let tagged = header.tp_status & libc::TP_STATUS_VLAN_VALID != 0;
        let control = u16::try_from(header.hv1.tp_vlan_tci).map_err(|_| invalid())?;
        Ok(Some(RingPacket {
            bytes,
            wire_len: header.tp_len,
            time: Duration::new(header.tp_sec.into(), header.tp_nsec),
            hardware_time: header.tp_status & HARDWARE_TIME != 0,
            vlan: tagged.then_some((header.hv1.tp_vlan_tpid, control)),
            outgoing: kind == libc::PACKET_OUTGOING,
        }))
    }
}

impl Drop for PacketBlock<'_> {
    fn drop(&mut self) {
        // Release: the kernel must not reuse the block before the reads of it.
        self.ring.status(BLOCK_HEADER).store(libc::TP_STATUS_KERNEL, Ordering::Release);
        self.ring.advance();
    }
}

const fn fits(start: usize, len: usize, limit: usize) -> bool {
    matches!(start.checked_add(len), Some(end) if end <= limit)
}

/// Where the bytes of the frame whose header is at `start` lie in its block.
fn place(start: usize, link: u16, len: u32, block: usize) -> Option<Range<usize>> {
    let first = start.checked_add(usize::from(link))?;
    let end = first.checked_add(usize_from(len))?;
    (usize::from(link) >= HEADER && end <= block).then_some(first..end)
}

/// The header after the one at `offset`. It must lie further on.
const fn follow(offset: u32, step: u32) -> Option<u32> {
    if step == 0 { None } else { offset.checked_add(step) }
}

/// Frames to send on one interface, written in memory shared with the kernel
/// (`PACKET_TX_RING`, `TPACKET_V3`).
///
/// The interface reads the frame from the ring, without a copy unless its driver
/// needs one. [`Self::send`] sends any number of frames with one system call.
///
/// The socket has no useful readiness: the kernel reports it writable while the
/// ring is full. When no frame is free, call [`Self::send`] and retry on a timer.
#[derive(Debug)]
pub struct PacketTransmitRing(Ring);

impl PacketTransmitRing {
    /// Largest frame of the ring: an Ethernet jumbo frame fits.
    pub const FRAME_LIMIT: usize = 16384 - HEADER;

    /// Make a ring of at least `frames` frames of up to `capacity` bytes for the
    /// named interface. Needs `CAP_NET_RAW`.
    ///
    /// # Errors
    /// `InvalidInput` for no capacity or one above [`Self::FRAME_LIMIT`]. Otherwise
    /// as [`PacketReceiveRing::open`].
    pub fn open(interface: &str, frames: NonZeroU32, capacity: NonZeroU32) -> Result<Self, Error> {
        Self::create(interface, frames, capacity, false)
    }

    /// As [`Self::open`], but the kernel drops a frame it cannot send, such as one above
    /// the interface's limit, without an error, and goes on with the next (`PACKET_LOSS`).
    ///
    /// # Errors
    /// As for [`Self::open`].
    pub fn open_skipping(
        interface: &str,
        frames: NonZeroU32,
        capacity: NonZeroU32,
    ) -> Result<Self, Error> {
        Self::create(interface, frames, capacity, true)
    }

    fn create(
        interface: &str,
        frames: NonZeroU32,
        capacity: NonZeroU32,
        skip: bool,
    ) -> Result<Self, Error> {
        /// A multiple of every page size up to 64 KiB, and of every frame size.
        const BLOCK: u32 = 65536;
        if usize_from(capacity.get()) > Self::FRAME_LIMIT {
            return Err(invalid());
        }
        let header = u32::try_from(HEADER).map_err(|_| invalid())?;
        let size = capacity.get().strict_add(header).next_power_of_two();
        let per_block = BLOCK.checked_div(size).and_then(NonZeroU32::new).ok_or_else(invalid)?;
        let blocks = frames.get().div_ceil(per_block.get());
        let count = blocks.checked_mul(per_block.get()).ok_or_else(invalid)?;
        let request = libc::tpacket_req3 {
            tp_block_size: BLOCK,
            tp_block_nr: blocks,
            tp_frame_size: size,
            tp_frame_nr: count,
            tp_retire_blk_tov: 0,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        // A protocol would make the socket receive.
        let none = PacketProtocol::Unspecified;
        let size = (size, count);
        Ring::open(interface, none, libc::PACKET_TX_RING, &request, size, skip, |_| Ok(()))
            .map(Self)
    }

    /// Number of frames in the ring.
    #[must_use]
    pub const fn frames(&self) -> u32 {
        self.0.count
    }

    /// Take the next free frame to write to. `None` means the kernel still has
    /// it: call [`Self::send`], then retry on a timer.
    #[must_use]
    pub fn next_frame(&mut self) -> Option<TransmitFrame<'_>> {
        let status = self.0.status(STATUS).load(Ordering::Acquire);
        // The kernel may leave a time stamp's flags in the free frame.
        let busy =
            libc::TP_STATUS_SEND_REQUEST | libc::TP_STATUS_SENDING | libc::TP_STATUS_WRONG_FORMAT;
        (status & busy == 0).then_some(TransmitFrame { ring: &mut self.0, _bytes: PhantomData })
    }

    /// Have the kernel send every committed frame, without waiting.
    ///
    /// # Errors
    /// Frames that were not sent stay in the ring, and the next call sends them.
    /// `WouldBlock` and `ENOBUFS` mean a full queue: call again on a timer.
    /// `ENETDOWN` lasts while the interface is down. After any other error a frame
    /// blocks the ring, such as `EMSGSIZE` for one above the interface's limit:
    /// drop the ring, or open it with [`Self::open_skipping`].
    pub fn send(&mut self) -> Result<(), Error> {
        net::send(&self.0.socket, &[], SendFlags::DONTWAIT)?;
        Ok(())
    }
}

#[cfg(feature = "quic")]
impl PacketTransmitRing {
    /// Send one frame, or take it back. For a ring that sends in no other way, so that
    /// the kernel has taken every earlier frame.
    pub(crate) fn send_one(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let first = self.0.next;
        let mut frame = self.next_frame().ok_or(Error::new(ErrorKind::WouldBlock))?;
        frame.bytes_mut().get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
        frame.commit(bytes.len())?;
        self.send().inspect_err(|_| {
            // The kernel looks at the ring only during the call, and an error leaves it
            // at the frame that failed, which is this one.
            self.0.next = first;
            self.0.status(STATUS).store(libc::TP_STATUS_AVAILABLE, Ordering::Release);
        })
    }
}

/// A free frame of a [`PacketTransmitRing`]. Write the frame, then commit it.
/// Dropping it leaves it free.
#[derive(Debug)]
pub struct TransmitFrame<'ring> {
    ring: &'ring mut Ring,
    _bytes: PhantomData<&'ring mut [u8]>,
}

impl TransmitFrame<'_> {
    /// The whole frame, from the link-layer header on. It holds old bytes.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let len = self.ring.size.strict_sub(HEADER);
        // SAFETY: the frame's bytes follow its header and are mapped. The kernel does
        // not write to a transmit frame, and `self` borrows the ring exclusively.
        unsafe { core::slice::from_raw_parts_mut(self.ring.at::<u8>(HEADER).as_ptr(), len) }
    }

    /// Queue the first `len` bytes for [`PacketTransmitRing::send`].
    ///
    /// # Errors
    /// `InvalidInput` for no bytes or more than the frame holds. The frame stays
    /// free.
    pub fn commit(self, len: usize) -> Result<(), Error> {
        let Some(len) = u32::try_from(len)
            .ok()
            .filter(|&len| len > 0 && usize_from(len) <= self.ring.size.strict_sub(HEADER))
        else {
            return Err(invalid());
        };
        // SAFETY: the header is mapped and aligned, and the frame is this process's.
        unsafe { self.ring.at::<u32>(offset_of!(libc::tpacket3_hdr, tp_next_offset)).write(0) };
        // SAFETY: as above.
        unsafe { self.ring.at::<u32>(offset_of!(libc::tpacket3_hdr, tp_len)).write(len) };
        // Release: the kernel must see the bytes and the length before the request.
        self.ring.status(STATUS).store(libc::TP_STATUS_SEND_REQUEST, Ordering::Release);
        self.ring.advance();
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/linux/net_packet_ring.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../../tests/kernel/linux/packet_ring.rs"]
mod kernel_tests;

#[cfg(kani)]
#[path = "../../tests/kani/linux/net_packet_ring.rs"]
mod proofs;
