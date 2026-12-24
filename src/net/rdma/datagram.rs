//! Unreliable datagrams between queue pairs.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};

use super::verbs::{Action, Gid, Raw, Service, Verbs};
use super::{Memory, Queue, RdmaConfig, RdmaReceived, invalid};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

/// The device puts the packet's network header before each received datagram.
const HEADER: usize = 40;
/// Room for that and the largest MTU, 4096 bytes, in whole cache lines.
const SLOT: NonZeroU32 = NonZeroU32::new(4160).unwrap();

/// An RDMA device's port, and what a datagram socket gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaDatagramConfig {
    /// The device's port, from 1.
    pub port: u8,
    /// Which of the port's addresses to use. `rdma` and `ibv_devinfo -v` list them.
    pub gid_index: u8,
    /// Datagrams each direction can hold, at most 16384.
    pub messages: NonZeroU32,
    /// The device drops datagrams that carry another key. Sockets that answer each other
    /// must use the same one. It crosses the network in the clear, so it proves nothing.
    /// At most 31 bits: Linux reserves the rest for privileged processes.
    pub key: u32,
}

/// Where a datagram socket receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaDatagramAddress {
    /// The port's global identifier. Zero for a sender on InfiniBand that gave none.
    pub gid: [u8; 16],
    /// The port's local identifier. Zero on Ethernet.
    pub lid: u16,
    /// The queue pair's number, 24 bits.
    pub queue: u32,
    /// The socket's [`RdmaDatagramConfig::key`].
    pub key: u32,
}

/// A destination of one socket, from [`RdmaDatagramSocket::add_peer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaPeer {
    socket: u32,
    slot: usize,
    generation: u32,
}

#[derive(Debug)]
struct Peer {
    address: RdmaDatagramAddress,
    generation: u32,
    /// Datagrams to this peer that the device still has.
    under_way: u32,
    live: bool,
}

/// A socket for datagrams between any number of RDMA devices.
///
/// Datagrams can get lost, come twice or in another order. One that finds no free message
/// at its receiver is lost without a word to either end. They are encrypted only if the
/// network does that.
#[derive(Debug)]
pub struct RdmaDatagramSocket {
    queue: Queue,
    config: RdmaDatagramConfig,
    address: RdmaDatagramAddress,
    limit: u32,
    peers: Vec<Peer>,
    /// The peer slot that each message to send went to last.
    targets: Vec<usize>,
}

/// Use only for readiness, after [`RdmaDatagramSocket::arm`].
impl AsFd for RdmaDatagramSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.queue.raw.channel()
    }
}

impl RdmaDatagramSocket {
    /// Open a socket on the named device. It receives from now on.
    ///
    /// The memory is pinned and counts against `RLIMIT_MEMLOCK`.
    ///
    /// # Errors
    /// `InvalidInput` for a value that [`RdmaDatagramConfig`] excludes. Otherwise as for
    /// [`RdmaEndpoint::open`](super::RdmaEndpoint::open).
    pub fn open(device: &CStr, config: RdmaDatagramConfig) -> Result<Self, Error> {
        let RdmaDatagramConfig { port, gid_index, messages, key } = config;
        let count = messages.get();
        if count > 1 << 14 || key >= 1 << 31 {
            return Err(invalid());
        }
        let library = Verbs::load()?;
        let len = usize_from(count.strict_mul(2)).checked_mul(usize_from(SLOT.get()));
        let memory = Memory::new(len.ok_or_else(invalid)?)?;
        let raw = RdmaConfig { port, gid_index, messages, message_size: SLOT };
        let place = (memory.base, memory.len);
        let (raw, port) = Raw::open(library, device, raw, Service::Datagrams(key), place)?;
        // `enum ibv_mtu`: 1 for 256 bytes to 5 for 4096.
        let limit = match port.mtu {
            mtu @ 1..=5 => 128 << mtu,
            _ => return Err(invalid()),
        };
        let mut free = crate::fallible::vec(usize_from(count))?;
        free.extend(count..count.strict_mul(2));
        let mut targets = crate::fallible::vec(usize_from(count))?;
        targets.resize(usize_from(count), 0);
        let address =
            RdmaDatagramAddress { gid: port.gid, lid: port.lid, queue: raw.number(), key };
        let mut queue = Queue {
            raw,
            memory,
            window: None,
            size: SLOT.get(),
            count,
            free,
            reads: Vec::new(),
            read: VecDeque::new(),
            failed: None,
        };
        for index in 0..count {
            queue.receive(index)?;
        }
        Ok(Self { queue, config, address, limit, peers: Vec::new(), targets })
    }

    /// Where others reach this socket.
    #[must_use]
    pub const fn address(&self) -> RdmaDatagramAddress {
        self.address
    }

    /// Longest datagram that this socket sends: its port's MTU, 256 to 4096 bytes. A way
    /// with a smaller one loses longer datagrams.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Prepare to send to `address`. On Ethernet Linux looks up the peer's hardware address
    /// here, which can take seconds if nobody answers.
    ///
    /// # Errors
    /// `InvalidInput` for a queue or key outside its limits. `OutOfMemory`. Otherwise the OS
    /// error.
    pub fn add_peer(&mut self, address: RdmaDatagramAddress) -> Result<RdmaPeer, Error> {
        if address.queue >= 1 << 24 || address.key >= 1 << 31 {
            return Err(invalid());
        }
        self.peers.try_reserve(1)?;
        let own = (self.config.port, self.config.gid_index);
        let slot = self.queue.raw.add_handle(own, (address.gid, address.lid))?;
        let peer = Peer { address, generation: 0, under_way: 0, live: true };
        let generation = if let Some(old) = self.peers.get_mut(slot) {
            let generation = old.generation.wrapping_add(1);
            *old = Peer { generation, ..peer };
            generation
        } else {
            self.peers.push(peer);
            0
        };
        Ok(RdmaPeer { socket: self.address.queue, slot, generation })
    }

    /// Forget a peer.
    ///
    /// # Errors
    /// `Busy` while the device still sends to it: retry on a timer. `InvalidInput` for a peer
    /// that is gone already or another socket's. Otherwise as for [`Self::next_message`].
    pub fn remove_peer(&mut self, peer: RdmaPeer) -> Result<(), Error> {
        self.collect()?;
        let found = find(&mut self.peers, self.address.queue, peer)?;
        if found.under_way > 0 {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.queue.raw.remove_handle(peer.slot)?;
        found.live = false;
        Ok(())
    }

    /// Have the descriptor become readable when the next datagram arrives.
    ///
    /// Then call [`Self::next_received`] until it returns `None` before waiting: a datagram
    /// that was there already does not count.
    ///
    /// # Errors
    /// The socket's first error, or the OS error.
    pub fn arm(&mut self) -> Result<(), Error> {
        self.queue.arm()
    }

    /// Take the next datagram without waiting. Dropping it frees its memory for another.
    ///
    /// # Errors
    /// `None` means no datagram waits. The first error ends the socket and comes again from
    /// every call. The network and other sockets cannot cause one.
    pub fn next_received(&mut self) -> Result<Option<RdmaDatagram<'_>>, Error> {
        self.queue.check()?;
        let done = self.queue.raw.poll_receive().map_err(|error| self.queue.fail(error))?;
        let Some(done) = done else { return Ok(None) };
        if done.index >= self.queue.count || done.len > self.queue.size {
            return Err(self.queue.fail(Error::new(ErrorKind::InvalidData)));
        }
        let first = self.queue.at(done.index)?;
        // SAFETY: the device wrote these bytes of the message and is done with it until it is
        // posted again, which waits for the borrow to end.
        let bytes = unsafe { core::slice::from_raw_parts(first.as_ptr(), usize_from(done.len)) };
        let Some((header, bytes)) = bytes.split_first_chunk() else {
            return Err(self.queue.fail(Error::new(ErrorKind::InvalidData)));
        };
        let (queue, lid) = done.source;
        let gid = done.has_header.then(|| sender_gid(header));
        let gid = gid.unwrap_or_else(|| Some(Gid::default()));
        let key = self.address.key;
        let sender = gid.map(|gid| RdmaDatagramAddress { gid, lid, queue, key });
        let received = RdmaReceived { bytes, index: done.index, queue: &mut self.queue };
        Ok(Some(RdmaDatagram { received, sender }))
    }

    /// Take a free message to write to. `None` means the device has them all: retry on a
    /// timer.
    ///
    /// # Errors
    /// The first error ends the socket and comes again from every call. A datagram that does
    /// not arrive is no error.
    pub fn next_message(&mut self) -> Result<Option<RdmaDatagramMessage<'_>>, Error> {
        self.collect()?;
        let Some(index) = self.queue.free.pop() else { return Ok(None) };
        Ok(Some(RdmaDatagramMessage { index, socket: self }))
    }

    /// Free every message that the device has sent.
    fn collect(&mut self) -> Result<(), Error> {
        self.queue.check()?;
        while let Some(done) = self.queue.raw.poll_send().map_err(|error| self.queue.fail(error))? {
            let slot = done.index.checked_sub(self.queue.count).map(usize_from);
            let target = slot.and_then(|slot| self.targets.get(slot)).copied();
            let peer = target.and_then(|target| self.peers.get_mut(target));
            let left = peer.and_then(|peer| {
                peer.under_way = peer.under_way.checked_sub(1)?;
                Some(())
            });
            if left.is_none() {
                return Err(self.queue.fail(Error::new(ErrorKind::InvalidData)));
            }
            self.queue.free.push(done.index);
        }
        Ok(())
    }
}

fn find(peers: &mut [Peer], socket: u32, peer: RdmaPeer) -> Result<&mut Peer, Error> {
    peers
        .get_mut(peer.slot)
        .filter(|found| found.live && found.generation == peer.generation && socket == peer.socket)
        .ok_or_else(invalid)
}

/// The sender's global identifier in the network header before a datagram.
///
/// That is an InfiniBand or IPv6 header, or 20 bytes without meaning and an IPv4 header.
/// Those bytes can look like the start of the other kind. This tells them apart as Linux
/// does (`ib_get_rdma_header_version`).
fn sender_gid(header: &[u8; HEADER]) -> Option<Gid> {
    let (rest, v4) = header.split_last_chunk::<20>()?;
    let v4_source = || {
        let [.., a, b, c, d, _, _, _, _] = *v4;
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
    };
    let ([first, ..], [start, ..]) = (header, v4);
    if first >> 4 != 6 {
        return (start >> 4 == 4).then(v4_source);
    }
    // A sum over a whole IPv4 header, its checksum included, has all bits set.
    let sum: u32 = v4.as_chunks().0.iter().map(|pair| u32::from(u16::from_be_bytes(*pair))).sum();
    if *start == 0x45 && (sum & 0xffff).strict_add(sum >> 16) == 0xffff {
        return Some(v4_source());
    }
    let (_, source) = rest.split_first_chunk::<8>()?;
    let mut gid = Gid::default();
    let (high, low) = gid.split_at_mut(source.len());
    high.copy_from_slice(source);
    low.copy_from_slice(v4.first_chunk::<4>()?);
    Some(gid)
}

/// A received datagram.
#[derive(Debug)]
pub struct RdmaDatagram<'socket> {
    received: RdmaReceived<'socket>,
    sender: Option<RdmaDatagramAddress>,
}

impl RdmaDatagram<'_> {
    /// The bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.received.bytes()
    }

    /// Who sent it, for [`RdmaDatagramSocket::add_peer`], if it uses this socket's key. The
    /// sender can lie. `None` if the network header is of no known kind.
    #[must_use]
    pub const fn sender(&self) -> Option<RdmaDatagramAddress> {
        self.sender
    }
}

/// A free message. Write it, then send it. Dropping it leaves it free.
#[derive(Debug)]
pub struct RdmaDatagramMessage<'socket> {
    index: u32,
    socket: &'socket mut RdmaDatagramSocket,
}

impl RdmaDatagramMessage<'_> {
    /// The whole message, [`RdmaDatagramSocket::limit`] bytes. It holds old bytes.
    ///
    /// # Errors
    /// Never for a message of this socket.
    pub fn bytes_mut(&mut self) -> Result<&mut [u8], Error> {
        let first = self.socket.queue.at(self.index)?;
        let len = usize_from(self.socket.limit);
        // SAFETY: the message lies inside the memory, a slot is longer than any limit, and it
        // is free, so the device does not use it. `self` borrows it exclusively.
        Ok(unsafe { core::slice::from_raw_parts_mut(first.as_ptr(), len) })
    }

    /// Send the first `len` bytes to `peer`. Success means that the device has them.
    ///
    /// # Errors
    /// `InvalidInput` for more than [`RdmaDatagramSocket::limit`] bytes, or a peer that is
    /// gone or another socket's: the message stays free. Any other error ends the socket.
    pub fn send(self, peer: RdmaPeer, len: usize) -> Result<(), Error> {
        let limit = self.socket.limit;
        let len = u32::try_from(len).ok().filter(|len| *len <= limit).ok_or_else(invalid)?;
        let address = self.socket.queue.at(self.index)?;
        let slot = self.index.checked_sub(self.socket.queue.count).map(usize_from);
        let slot = slot.ok_or_else(invalid)?;
        let found = find(&mut self.socket.peers, self.socket.address.queue, peer)?;
        *self.socket.targets.get_mut(slot).ok_or_else(invalid)? = peer.slot;
        found.under_way = found.under_way.strict_add(1);
        let RdmaDatagramAddress { queue, key, .. } = found.address;
        // Whatever happens, the message is not free again: the device has it, or the socket
        // is over.
        let this = &mut *core::mem::ManuallyDrop::new(self);
        let queues = &mut this.socket.queue;
        let action = Action::Datagram { slot: peer.slot, queue, key };
        let posted = queues.raw.post_send(this.index, action, address, len);
        posted.map_err(|error| queues.fail(error))
    }
}

impl Drop for RdmaDatagramMessage<'_> {
    fn drop(&mut self) {
        self.socket.queue.free.push(self.index);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/linux/net_rdma_datagram.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../../../tests/kernel/linux/rdma_datagram.rs"]
mod kernel_tests;
