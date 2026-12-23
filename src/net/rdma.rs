//! Reliable RDMA connections over `libibverbs`, with messages in registered memory.
#![allow(unsafe_code, reason = "libibverbs calls and memory shared with the device")]

use alloc::vec::Vec;
use core::ffi::CStr;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};

use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

mod verbs;
use verbs::{Raw, Verbs};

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
    size: u32,
    count: u32,
    /// Messages to send that are free. The device has the others.
    free: Vec<u32>,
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

    fn address(&self, (gid, lid, mtu, sequence): (verbs::Gid, u16, u8, u32)) -> RdmaAddress {
        let (queue, message_size) = (self.raw.number(), self.size);
        RdmaAddress { gid, lid, queue, sequence, mtu, message_size }
    }
}

/// A connection that waits for its peer's address.
#[derive(Debug)]
#[must_use]
pub struct RdmaEndpoint {
    queue: Queue,
    config: RdmaConfig,
    address: RdmaAddress,
}

impl RdmaEndpoint {
    /// Prepare a connection on the named device. It gets no right to reach memory by
    /// itself: the peer can only send messages into the ones this end offers.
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
        let (raw, port) = Raw::open(library, device, config, (memory.base, len))?;
        let mut free = crate::fallible::vec(usize_from(count))?;
        free.extend(count..count.strict_mul(2));
        let mut queue = Queue { raw, memory, size, count, free, failed: None };
        for index in 0..count {
            queue.receive(index)?;
        }
        let address = queue.address((port.gid, port.lid, port.mtu, verbs::sequence()));
        Ok(Self { queue, config, address })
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
        {
            return Err((invalid(), self));
        }
        if let Err(error) = self.queue.raw.connect(self.config, self.address, peer) {
            return Err((error, self));
        }
        let limit = self.queue.size.min(peer.message_size);
        Ok(RdmaConnection { queue: self.queue, limit })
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

    /// Have the descriptor become readable when the next message arrives.
    ///
    /// Then call [`Self::next_received`] until it returns `None` before waiting: a
    /// message that was there already does not count.
    ///
    /// # Errors
    /// The connection's first error, or the OS error.
    pub fn arm(&mut self) -> Result<(), Error> {
        self.queue.check()?;
        while self.queue.raw.take_event()? {
            // Dropping the connection waits for this.
            self.queue.raw.acknowledge();
        }
        self.queue.raw.arm()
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
    /// had no free message for too long, `BrokenPipe` for any other failure.
    pub fn next_message(&mut self) -> Result<Option<RdmaMessage<'_>>, Error> {
        self.queue.check()?;
        while let Some(done) = self.queue.raw.poll_send().map_err(|error| self.queue.fail(error))? {
            let own = self.queue.count..self.queue.count.strict_mul(2);
            if !own.contains(&done.index) || self.queue.free.len() >= usize_from(self.queue.count) {
                return Err(self.queue.fail(Error::new(ErrorKind::InvalidData)));
            }
            self.queue.free.push(done.index);
        }
        let Some(index) = self.queue.free.pop() else { return Ok(None) };
        let limit = self.limit;
        Ok(Some(RdmaMessage { index, limit, queue: &mut self.queue, _bytes: PhantomData }))
    }
}

/// A received message.
#[derive(Debug)]
pub struct RdmaReceived<'connection> {
    bytes: &'connection [u8],
    index: u32,
    queue: &'connection mut Queue,
}

impl RdmaReceived<'_> {
    /// The message.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.bytes
    }
}

impl Drop for RdmaReceived<'_> {
    fn drop(&mut self) {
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
        let len = u32::try_from(len).ok().filter(|len| *len <= self.limit).ok_or_else(invalid)?;
        let address = self.queue.at(self.index)?;
        // Whatever happens, the message is not free again: the device has it, or the
        // connection is over.
        let this = &mut *core::mem::ManuallyDrop::new(self);
        this.queue.raw.post_send(this.index, address, len).map_err(|error| this.queue.fail(error))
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
