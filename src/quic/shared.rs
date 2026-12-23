//! QUIC packets through memory two processes share.
#![allow(unsafe_code, reason = "shared memory is viewed as atomic words")]

use core::ops::Deref;
use core::ptr::NonNull;

use portable_atomic::AtomicU32;

use super::PACKET_LIMIT;
use crate::buf::KernelSource;
use crate::error::{Error, ErrorKind};
use crate::shared_queue::{End, Queues};

pub use crate::shared_queue::Wake;

/// Words of a slot: a length and a packet, to a multiple of 64 bytes.
const SLOT: usize = (4 + PACKET_LIMIT).next_multiple_of(64) / 4;
const _: () = assert!(size_of::<AtomicU32>() == 4 && align_of::<AtomicU32>() == 4);

/// Mapped memory as atomic words.
#[derive(Debug)]
struct Words<S>(S);

impl<S: KernelSource> Deref for Words<S> {
    type Target = [AtomicU32];
    fn deref(&self) -> &[AtomicU32] {
        let words: NonNull<AtomicU32> = self.0.as_ptr().cast();
        // SAFETY: `SharedQueue`'s constructors checked the alignment, and their
        // contract makes the source's bytes mapped, readable and writable while it
        // exists, and accessed by atomic words only.
        unsafe { core::slice::from_raw_parts(words.as_ptr(), self.0.capacity() / 4) }
    }
}

/// One end of two bounded packet queues in shared memory, one per direction.
/// Use with [`super::LocalMode::Record`].
///
/// The queues do not wake anyone. Give each end a doorbell the other can ring,
/// such as an `eventfd`, a pipe or a Windows event. Its closing also tells of a
/// peer that died, which the memory cannot.
///
/// Dropping an end closes it. Ring the doorbell after that: the peer reads what is
/// queued and then gets `BrokenPipe`.
#[derive(Debug)]
pub struct SharedQueue<S: KernelSource> {
    queues: Queues<Words<S>, SLOT>,
}

impl<S: KernelSource> SharedQueue<S> {
    /// Bytes of memory for `slots` packets in each direction, for a power of two.
    #[must_use]
    pub const fn size_for(slots: usize) -> Option<usize> {
        if !slots.is_power_of_two() {
            return None;
        }
        match slots.checked_mul(2 * 4 * SLOT) {
            Some(size) => size.checked_add(320),
            None => None,
        }
    }

    /// Lay the queues out in fresh memory, before the peer gets it.
    ///
    /// # Safety
    /// For as long as the value exists, `memory` is readable and writable ordinary
    /// memory, no other code in this process touches it except through another
    /// `SharedQueue`, and no process shrinks the object behind it. What other
    /// processes write there does not matter.
    ///
    /// # Errors
    /// Returns the memory with `InvalidInput` if it is misaligned or has no room for
    /// a slot, or `Busy` if it is not zeroed or was used before.
    pub unsafe fn create(memory: S) -> Result<Self, (Error, S)> {
        Self::open(memory, End::First)
    }

    /// Join the queues a peer laid out with [`Self::create`].
    ///
    /// A region serves one pair of ends. Neither end can be replaced, so packets of
    /// an earlier peer are never taken for a later one's.
    ///
    /// # Safety
    /// As [`Self::create`].
    ///
    /// # Errors
    /// Returns the memory with `InvalidInput` if it is misaligned, or its layout has
    /// another version or size, or `Busy` if another end joined before.
    pub unsafe fn join(memory: S) -> Result<Self, (Error, S)> {
        Self::open(memory, End::Second)
    }

    fn open(memory: S, end: End) -> Result<Self, (Error, S)> {
        if !memory.as_ptr().cast::<AtomicU32>().is_aligned() {
            return Err((Error::new(ErrorKind::InvalidInput), memory));
        }
        match Queues::new(Words(memory), end) {
            Ok(queues) => Ok(Self { queues }),
            Err((error, Words(memory))) => Err((error, memory)),
        }
    }

    /// Packets each direction holds.
    #[must_use]
    pub const fn slots(&self) -> u32 {
        self.queues.slots()
    }

    /// Queue one packet. Advance the carrier only on success.
    ///
    /// # Errors
    /// Nothing was queued. `WouldBlock` means the queue is full, and the peer rings
    /// this end's doorbell when it is not. `BrokenPipe` means the peer closed.
    /// `InvalidInput` means an empty or oversized packet, or that the peer broke the
    /// protocol, after which every call fails: drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<Wake, Error> {
        if packet.len() > PACKET_LIMIT {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.queues.send(packet)
    }

    /// Take the oldest packet. Retain the returned bytes if the carrier is busy.
    ///
    /// Read until this fails. Only `WouldBlock` arms this end's doorbell, and it can
    /// ring without a packet.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or as in
    /// [`Self::send`]. `BrokenPipe` means the peer closed and nothing is left.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<(&'a [u8], Wake), Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT);
        self.queues.recv(buffer.ok_or(Error::new(ErrorKind::InvalidInput))?)
    }
}

impl<S: KernelSource> Drop for SharedQueue<S> {
    fn drop(&mut self) {
        self.queues.close();
    }
}
