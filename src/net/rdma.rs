//! RDMA connections and datagrams over `libibverbs`, with messages in registered memory.
#![allow(unsafe_code, reason = "libibverbs calls and memory shared with the device")]

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use std::os::fd::{AsFd, BorrowedFd};

use portable_atomic::{AtomicU8, Ordering};
use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};

use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

mod datagram;
mod verbs;
pub use datagram::{
    RdmaDatagram, RdmaDatagramAddress, RdmaDatagramConfig, RdmaDatagramMessage, RdmaDatagramSocket,
    RdmaPeer,
};
use verbs::{Raw, Service, Verbs};

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// An RDMA device's port, and the memory a connection gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaConfig {
    /// The device's port, from 1.
    pub port: u8,
    /// Which of the port's addresses to use. `rdma` and `ibv_devinfo -v` list them.
    pub gid_index: u8,
    /// Messages each direction can hold, at most 16384.
    pub messages: NonZeroU32,
    /// Longest message, at most 1 MiB.
    pub message_size: NonZeroU32,
}

/// What a peer must know to connect. Both ends exchange theirs by other means, such as
/// TCP, and must trust that way: nothing here proves who the peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaAddress {
    /// The port's global identifier.
    pub gid: [u8; 16],
    /// The port's local identifier. Zero on Ethernet.
    pub lid: u16,
    /// The queue pair's number, 24 bits.
    pub queue: u32,
    /// The first packet's sequence number, 24 bits.
    pub sequence: u32,
    /// The port's MTU as `enum ibv_mtu`, from 1 for 256 bytes to 5 for 4096.
    pub mtu: u8,
    /// The longest message this end receives.
    pub message_size: u32,
    /// How many messages this end offers to receive into.
    pub messages: u32,
}

/// What a peer may do with an [`RdmaWindow`] by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdmaAccess {
    /// Read it.
    Read,
    /// Write it.
    Write,
    /// Read and write it.
    ReadWrite,
}

impl RdmaAccess {
    const fn bits(self) -> u8 {
        match self {
            Self::Read => verbs::ACCESS_REMOTE_READ,
            Self::Write => verbs::ACCESS_REMOTE_WRITE,
            Self::ReadWrite => verbs::ACCESS_REMOTE_READ | verbs::ACCESS_REMOTE_WRITE,
        }
    }

    const fn allows(self, other: Self) -> bool {
        self.bits() & other.bits() == other.bits()
    }
}

/// Memory of one end that its connected peer reaches by itself. Send it to the peer, for
/// instance in a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaWindow {
    /// Where the memory starts in its owner's address space.
    pub address: u64,
    /// The device's key for the memory. It works on this connection only.
    pub key: u32,
    /// The memory's length in bytes.
    pub len: u32,
    /// What the peer may do. The device enforces what the owner chose, whatever this says.
    pub access: RdmaAccess,
}

impl RdmaWindow {
    /// The address of `len` bytes at `offset`, for a peer that wants `access`.
    fn at(&self, offset: u32, len: u32, access: RdmaAccess) -> Result<u64, Error> {
        let inside = offset.checked_add(len).is_some_and(|end| end <= self.len);
        (inside && len > 0 && self.access.allows(access)).ok_or_else(invalid)?;
        self.address.checked_add(offset.into()).ok_or_else(invalid)
    }
}

/// Memory of this process's own.
#[derive(Debug)]
struct Memory {
    base: NonNull<u8>,
    len: usize,
}

impl Memory {
    fn new(len: usize) -> Result<Self, Error> {
        let access = ProtFlags::READ | ProtFlags::WRITE;
        // Shared, so a fork does not leave this process with a copy.
        // SAFETY: a new mapping at an address the kernel picks.
        let base = unsafe { mmap_anonymous(core::ptr::null_mut(), len, access, MapFlags::SHARED) }?;
        Ok(Self { base: NonNull::new(base.cast()).ok_or_else(invalid)?, len })
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: this value owns the whole mapping, and what it lent borrows it.
        unsafe { munmap(self.base.as_ptr().cast(), self.len) }.ok();
    }
}

/// The library's objects of one connection and the memory they use.
#[derive(Debug)]
struct Queue {
    raw: Raw,
    memory: Memory,
    /// The memory of an [`RdmaWindow`]. `raw` goes first and ends the peer's access.
    window: Option<Memory>,
    size: u32,
    count: u32,
    /// Messages to send that are free. The device has the others.
    free: Vec<u32>,
    /// Length of the read that message `count + n` waits for.
    reads: Vec<u32>,
    /// Finished reads that nobody took yet: message and length.
    read: VecDeque<(u32, u32)>,
    /// Set by the first failure. The connection is over then.
    failed: Option<Error>,
}

// SAFETY: the library allows any thread to use its objects, and this value alone holds
// these.
unsafe impl Send for Queue {}

impl Queue {
    /// Where message `index` starts. The first `count` are for receiving.
    const fn at(&self, index: u32) -> Result<NonNull<u8>, Error> {
        let start = usize_from(index).strict_mul(usize_from(self.size));
        if start >= self.memory.len {
            return Err(invalid());
        }
        // SAFETY: the message starts inside the mapping, as just checked.
        Ok(unsafe { self.memory.base.add(start) })
    }

    fn check(&self) -> Result<(), Error> {
        self.failed.map_or(Ok(()), Err)
    }

    /// Remember the first error.
    fn fail(&mut self, error: Error) -> Error {
        *self.failed.get_or_insert(error)
    }

    /// Give message `index` to the device to receive into.
    fn receive(&mut self, index: u32) -> Result<(), Error> {
        let address = self.at(index)?;
        self.raw.post_receive(index, address, self.size).map_err(|error| self.fail(error))
    }

    /// Have the descriptor become readable when the next message arrives.
    fn arm(&mut self) -> Result<(), Error> {
        self.check()?;
        while self.raw.take_event()? {
            // Destroying the queue waits for this.
            self.raw.acknowledge();
        }
        self.raw.arm()
    }

    /// Sort every message that the device is done with into free ones and finished reads.
    fn collect(&mut self) -> Result<(), Error> {
        self.check()?;
        while let Some(done) = self.raw.poll_send().map_err(|error| self.fail(error))? {
            // A read's number is `count` above its message's.
            let read = done.index.checked_sub(self.count).filter(|index| *index >= self.count);
            let index = read.unwrap_or(done.index);
            let slot = index.checked_sub(self.count).map(usize_from);
            let len = slot.and_then(|slot| self.reads.get(slot)).copied();
            let (Some(len), true) = (len, self.free.len() < usize_from(self.count)) else {
                return Err(self.fail(Error::new(ErrorKind::InvalidData)));
            };
            if read.is_some() {
                self.read.push_back((index, len));
            } else {
                self.free.push(index);
            }
        }
        Ok(())
    }

    fn address(&self, (gid, lid, mtu, sequence): (verbs::Gid, u16, u8, u32)) -> RdmaAddress {
        let (queue, message_size) = (self.raw.number(), self.size);
        RdmaAddress { gid, lid, queue, sequence, mtu, message_size, messages: self.count }
    }
}

/// A connection that waits for its peer's address.
#[derive(Debug)]
#[must_use]
pub struct RdmaEndpoint {
    queue: Queue,
    config: RdmaConfig,
    address: RdmaAddress,
    /// What the peer may do with this end's window.
    access: u8,
}

impl RdmaEndpoint {
    /// Prepare a connection on the named device. Without [`Self::share`] the peer gets no
    /// right to reach memory by itself: it can only send messages into the ones this end
    /// offers.
    ///
    /// The memory is pinned and counts against `RLIMIT_MEMLOCK`.
    ///
    /// # Errors
    /// `InvalidInput` for a size that [`RdmaConfig`] excludes or the port refuses.
    /// `Unsupported` without `libibverbs.so.1`. `NotFound` for an unknown device.
    /// `NotConnected` if the port is not active. Otherwise the OS error.
    pub fn open(device: &CStr, config: RdmaConfig) -> Result<Self, Error> {
        let (count, size) = (config.messages.get(), config.message_size.get());
        if count > 1 << 14 || size > 1 << 20 {
            return Err(invalid());
        }
        let len =
            usize_from(count.strict_mul(2)).checked_mul(usize_from(size)).ok_or_else(invalid)?;
        let library = Verbs::load()?;
        let memory = Memory::new(len)?;
        let (raw, port) =
            Raw::open(library, device, config, Service::Connection, (memory.base, len))?;
        let mut free = crate::fallible::vec(usize_from(count))?;
        free.extend(count..count.strict_mul(2));
        let mut reads = crate::fallible::vec(usize_from(count))?;
        reads.resize(usize_from(count), 0);
        let read = crate::fallible::deque(usize_from(count))?;
        let window = None;
        let mut queue = Queue { raw, memory, window, size, count, free, reads, read, failed: None };
        for index in 0..count {
            queue.receive(index)?;
        }
        let address = queue.address((port.gid, port.lid, port.mtu, verbs::sequence()));
        Ok(Self { queue, config, address, access: 0 })
    }

    /// Give the peer `access` to `len` new, zeroed bytes. An end has one window at most.
    ///
    /// Once connected, the peer reaches them at any time, without a word to this process:
    /// use [`RdmaConnection::window_read`] and [`RdmaConnection::window_write`]. The access
    /// ends with the connection. The memory is pinned like that of messages.
    ///
    /// # Errors
    /// `InvalidInput` for a second window. Otherwise the OS error.
    pub fn share(&mut self, len: NonZeroU32, access: RdmaAccess) -> Result<RdmaWindow, Error> {
        if self.queue.window.is_some() {
            return Err(invalid());
        }
        let memory = Memory::new(usize_from(len.get()))?;
        let (address, key) = self.queue.raw.share((memory.base, memory.len), access.bits())?;
        self.queue.window = Some(memory);
        self.access = access.bits();
        Ok(RdmaWindow { address, key, len: len.get(), access })
    }

    /// What the peer needs to connect to this end.
    #[must_use]
    pub const fn address(&self) -> RdmaAddress {
        self.address
    }

    /// Connect to `peer`, which must connect to this end too. This does not wait for it:
    /// a peer that never connects shows when a message to it fails.
    ///
    /// # Errors
    /// Returns this end with `InvalidInput` for an address outside its limits, or the
    /// OS error. Another try may work with another address.
    #[expect(clippy::result_large_err, reason = "a refusal returns this end intact")]
    pub fn connect(self, peer: RdmaAddress) -> Result<RdmaConnection, (Error, Self)> {
        let limit = 1 << 24;
        if peer.queue >= limit
            || peer.sequence >= limit
            || !(1..=5).contains(&peer.mtu)
            || peer.message_size == 0
            || peer.messages == 0
        {
            return Err((invalid(), self));
        }
        if let Err(error) = self.queue.raw.connect(self.config, self.access, self.address, peer) {
            return Err((error, self));
        }
        let limit = self.queue.size.min(peer.message_size);
        Ok(RdmaConnection {
            queue: self.queue,
            limit,
            #[cfg(feature = "quic")]
            peer_messages: peer.messages,
        })
    }
}

/// A reliable, ordered connection for messages between two queue pairs.
///
/// Messages are encrypted only if the network does that: carry nothing secret in the
/// clear.
///
/// The device reads and writes messages in place, without a copy by the kernel. The
/// peer must have a free message for each one that arrives. If it stays without one,
/// the connection fails, so both ends need a protocol that limits what is under way.
#[derive(Debug)]
pub struct RdmaConnection {
    queue: Queue,
    /// Longest message both ends can hold.
    limit: u32,
    #[cfg(feature = "quic")]
    peer_messages: u32,
}

/// Use only for readiness, after [`RdmaConnection::arm`].
impl AsFd for RdmaConnection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.queue.raw.channel()
    }
}

impl RdmaConnection {
    /// Longest message that can be sent: the shorter limit of both ends.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// How many messages this end and the peer offer to receive into.
    #[cfg(feature = "quic")]
    pub(crate) const fn offered(&self) -> (u32, u32) {
        (self.queue.count, self.peer_messages)
    }

    /// Have the descriptor become readable when the next message arrives.
    ///
    /// Then call [`Self::next_received`] until it returns `None` before waiting: a
    /// message that was there already does not count.
    ///
    /// # Errors
    /// The connection's first error, or the OS error.
    pub fn arm(&mut self) -> Result<(), Error> {
        self.queue.arm()
    }

    /// Take the next message without waiting. Dropping it frees its memory for another.
    ///
    /// # Errors
    /// `None` means no message waits. The first error ends the connection and comes
    /// again from every call. A peer that is gone does not show here, only when
    /// sending.
    pub fn next_received(&mut self) -> Result<Option<RdmaReceived<'_>>, Error> {
        self.queue.check()?;
        let done = self.queue.raw.poll_receive().map_err(|error| self.queue.fail(error))?;
        let Some(done) = done else { return Ok(None) };
        if done.index >= self.queue.count || done.len > self.queue.size {
            return Err(self.queue.fail(Error::new(ErrorKind::InvalidData)));
        }
        let first = self.queue.at(done.index)?;
        // SAFETY: the device wrote these bytes of the message and is done with it until
        // it is posted again, which waits for the borrow to end.
        let bytes = unsafe { core::slice::from_raw_parts(first.as_ptr(), usize_from(done.len)) };
        Ok(Some(RdmaReceived { bytes, index: done.index, queue: &mut self.queue }))
    }

    /// Take a free message to write to. `None` means the device has them all: retry on a
    /// timer.
    ///
    /// # Errors
    /// The connection's first error: `TimedOut` if the peer did not answer, `Busy` if it
    /// had no free message for too long, `PermissionDenied` if it does not allow a read or
    /// write of its memory, `BrokenPipe` for any other failure.
    pub fn next_message(&mut self) -> Result<Option<RdmaMessage<'_>>, Error> {
        self.queue.collect()?;
        let Some(index) = self.queue.free.pop() else { return Ok(None) };
        let limit = self.limit;
        Ok(Some(RdmaMessage { index, limit, queue: &mut self.queue, _bytes: PhantomData }))
    }

    /// Take the next finished [`RdmaMessage::read_remote`], in the order they started.
    /// Dropping it frees its message. Nothing signals a finished read: retry on a timer.
    ///
    /// # Errors
    /// As for [`Self::next_message`].
    pub fn next_read(&mut self) -> Result<Option<RdmaReceived<'_>>, Error> {
        self.queue.collect()?;
        let Some((index, len)) = self.queue.read.pop_front() else { return Ok(None) };
        let first = self.queue.at(index)?;
        // SAFETY: the device wrote these bytes of the message and is done with it, and it
        // is not free before the borrow ends.
        let bytes = unsafe { core::slice::from_raw_parts(first.as_ptr(), usize_from(len)) };
        Ok(Some(RdmaReceived { bytes, index, queue: &mut self.queue }))
    }

    /// Copy bytes at `offset` out of this end's window.
    ///
    /// The peer can write at the same time, so the copy can mix old and new bytes. A write
    /// is whole here once a message that the peer sent after it has arrived.
    ///
    /// # Errors
    /// `InvalidInput` without a window, or outside it.
    pub fn window_read(&self, offset: u32, out: &mut [u8]) -> Result<(), Error> {
        for (from, to) in self.window(offset, out.len())?.zip(out) {
            *to = from.load(Ordering::Relaxed);
        }
        Ok(())
    }

    /// Copy `bytes` into this end's window at `offset`. The peer can read a mix of old and
    /// new bytes until a message that tells it about them has arrived.
    ///
    /// # Errors
    /// As for [`Self::window_read`].
    pub fn window_write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        for (to, from) in self.window(offset, bytes.len())?.zip(bytes) {
            to.store(*from, Ordering::Relaxed);
        }
        Ok(())
    }

    fn window(&self, offset: u32, len: usize) -> Result<impl Iterator<Item = &AtomicU8>, Error> {
        let window = self.queue.window.as_ref().ok_or_else(invalid)?;
        let start = usize_from(offset);
        let end = start.checked_add(len).filter(|end| *end <= window.len).ok_or_else(invalid)?;
        Ok((start..end).map(|at| {
            // SAFETY: `at` lies inside the mapping, which lives as long as `self`.
            let byte = unsafe { window.base.add(at) };
            // SAFETY: as above. This process reaches the window with atomics only.
            unsafe { AtomicU8::from_ptr(byte.as_ptr()) }
        }))
    }
}

/// A received message, or the bytes of a finished read.
#[derive(Debug)]
pub struct RdmaReceived<'connection> {
    bytes: &'connection [u8],
    index: u32,
    queue: &'connection mut Queue,
}

impl RdmaReceived<'_> {
    /// The bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.bytes
    }
}

impl Drop for RdmaReceived<'_> {
    fn drop(&mut self) {
        if self.index >= self.queue.count {
            self.queue.free.push(self.index);
            return;
        }
        // A failure ends the connection, and the next call reports it.
        self.queue.receive(self.index).ok();
    }
}

/// A free message. Write it, then send it. Dropping it leaves it free.
#[derive(Debug)]
pub struct RdmaMessage<'connection> {
    index: u32,
    limit: u32,
    queue: &'connection mut Queue,
    _bytes: PhantomData<&'connection mut [u8]>,
}

impl RdmaMessage<'_> {
    /// The whole message, [`RdmaConnection::limit`] bytes. It holds old bytes.
    ///
    /// # Errors
    /// Never for a message of this connection.
    pub fn bytes_mut(&mut self) -> Result<&mut [u8], Error> {
        let first = self.queue.at(self.index)?;
        // SAFETY: the message lies inside the memory and is free, so the device does not
        // use it, and `self` borrows it exclusively.
        Ok(unsafe { core::slice::from_raw_parts_mut(first.as_ptr(), usize_from(self.limit)) })
    }

    /// Send the first `len` bytes. Success means the device has the message. Failure to
    /// deliver it shows in [`RdmaConnection::next_message`].
    ///
    /// # Errors
    /// `InvalidInput` for more than [`RdmaConnection::limit`] bytes: the message stays
    /// free. Any other error ends the connection.
    pub fn send(self, len: usize) -> Result<(), Error> {
        let len = self.checked(len)?;
        let id = self.index;
        self.post(id, verbs::Action::Send, len)
    }

    /// Write the first `len` bytes to the peer's `window` at `offset`. The peer learns
    /// nothing of it. Send a message afterwards: once the peer has that, the bytes are there.
    ///
    /// # Errors
    /// `InvalidInput` for zero bytes, more than [`RdmaConnection::limit`], bytes outside the
    /// window, or a window that the peer may not write: the message stays free. Any
    /// other error ends the connection.
    pub fn write_remote(self, window: &RdmaWindow, offset: u32, len: usize) -> Result<(), Error> {
        let len = self.checked(len)?;
        let address = window.at(offset, len, RdmaAccess::Write)?;
        let id = self.index;
        self.post(id, verbs::Action::Write(address, window.key), len)
    }

    /// Read `len` bytes at `offset` of the peer's `window` into this message.
    /// [`RdmaConnection::next_read`] returns them.
    ///
    /// # Errors
    /// As for [`Self::write_remote`], for a window that the peer may read.
    pub fn read_remote(self, window: &RdmaWindow, offset: u32, len: usize) -> Result<(), Error> {
        let len = self.checked(len)?;
        let address = window.at(offset, len, RdmaAccess::Read)?;
        let count = self.queue.count;
        let slot = self.index.checked_sub(count).map(usize_from);
        *slot.and_then(|slot| self.queue.reads.get_mut(slot)).ok_or_else(invalid)? = len;
        let id = self.index.strict_add(count);
        self.post(id, verbs::Action::Read(address, window.key), len)
    }

    fn checked(&self, len: usize) -> Result<u32, Error> {
        u32::try_from(len).ok().filter(|len| *len <= self.limit).ok_or_else(invalid)
    }

    fn post(self, id: u32, action: verbs::Action, len: u32) -> Result<(), Error> {
        let address = self.queue.at(self.index)?;
        // Whatever happens, the message is not free again: the device has it, or the
        // connection is over.
        let this = &mut *core::mem::ManuallyDrop::new(self);
        let posted = this.queue.raw.post_send(id, action, address, len);
        posted.map_err(|error| this.queue.fail(error))
    }
}

impl Drop for RdmaMessage<'_> {
    fn drop(&mut self) {
        self.queue.free.push(self.index);
    }
}

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../../tests/kernel/linux/rdma.rs"]
mod kernel_tests;
