//! Two bounded packet queues, one per direction, in memory shared with a peer
//! that is not trusted.
//!
//! All shared state is atomic words, so whatever the peer writes and when, this
//! end reads some value and no data race exists. Everything read is checked. The
//! words are in native byte order, because both ends share one machine.
//!
//! ```text
//! 0      magic, slots, state of end A, state of end B
//! 16     queue A to B: tail, writer waits    (written by A)
//! 32                   head, reader waits    (written by B)
//! 48     queue B to A, likewise
//! 80     slots of A to B, then of B to A: length, packet
//! ```

use core::ops::Deref;

use crate::error::{Error, ErrorKind};
use crate::sync::{AtomicU32, Ordering, fence};

/// `CHQ` and the layout's version.
const MAGIC: u32 = u32::from_be_bytes(*b"CHQ\x01");
const SLOTS: usize = 1;
const HEADER: usize = 80;
/// An end's life in one region. A region serves one pair of ends once.
const OPEN: u32 = 1;
const CLOSED: u32 = 2;

/// Which end of the queues this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Lays the queues out in zeroed memory.
    First,
    /// Finds them laid out.
    Second,
}

/// Whether the other end sleeps until its doorbell rings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a peer that waits sleeps on until its doorbell rings"]
#[cfg_attr(
    not(feature = "quic"),
    expect(unreachable_pub, reason = "only the QUIC carrier re-exports it")
)]
pub enum Wake {
    /// Ring the peer's doorbell.
    Needed,
    /// The peer is awake, or waits for something else.
    NotNeeded,
}

/// One end. `SLOT` counts the words of a slot, the first of which is the length.
#[derive(Debug)]
pub(crate) struct Queues<W, const SLOT: usize> {
    words: W,
    end: End,
    slots: u32,
    /// This end's own positions. The shared copies are for the peer only.
    tail: u32,
    head: u32,
    /// The peer broke the protocol.
    broken: bool,
}

const fn error(kind: ErrorKind) -> Error {
    Error::new(kind)
}

impl<W: Deref<Target = [AtomicU32]>, const SLOT: usize> Queues<W, SLOT> {
    /// Slots per direction that `words` words have room for: a power of two, so
    /// that positions may wrap.
    pub(crate) fn capacity(words: usize) -> Option<u32> {
        const { assert!(SLOT >= 2) };
        let slots = words.checked_sub(HEADER)?.checked_div(SLOT.checked_mul(2)?)?;
        let slots = u32::try_from(slots).unwrap_or(1 << 31).min(1 << 31);
        Some(1 << slots.checked_ilog2()?)
    }

    pub(crate) fn new(words: W, end: End) -> Result<Self, (Error, W)> {
        let Some(slots) = Self::capacity(words.len()) else {
            return Err((error(ErrorKind::InvalidInput), words));
        };
        let this = Self { words, end, slots, tail: 0, head: 0, broken: false };
        match this.claim() {
            Ok(()) => Ok(this),
            Err(error) => Err((error, this.words)),
        }
    }

    fn claim(&self) -> Result<(), Error> {
        let laid_out = self.word(0)?.load(Ordering::Acquire);
        // Pairs with the release below: the layout is visible with the magic.
        if self.end == End::Second
            && (laid_out != MAGIC || self.word(SLOTS)?.load(Ordering::Relaxed) != self.slots)
        {
            return Err(error(ErrorKind::InvalidInput));
        }
        // Fresh memory: positions start at zero.
        let control = self.words.get(..HEADER).unwrap_or_default();
        if self.end == End::First && control.iter().any(|w| w.load(Ordering::Relaxed) != 0) {
            return Err(error(ErrorKind::Busy));
        }
        self.word(state(self.end))?
            .compare_exchange(0, OPEN, Ordering::AcqRel, Ordering::Relaxed)
            .map_err(|_| error(ErrorKind::Busy))?;
        if self.end == End::First {
            self.word(SLOTS)?.store(self.slots, Ordering::Relaxed);
            self.word(0)?.store(MAGIC, Ordering::Release);
        }
        Ok(())
    }

    #[cfg_attr(not(feature = "quic"), expect(dead_code, reason = "only the QUIC carrier asks"))]
    pub(crate) const fn slots(&self) -> u32 {
        self.slots
    }

    fn word(&self, index: usize) -> Result<&AtomicU32, Error> {
        self.words.get(index).ok_or(error(ErrorKind::InvalidInput))
    }

    /// The words of a slot of the queue that `from` writes.
    fn slot(&self, from: End, position: u32) -> Result<&[AtomicU32], Error> {
        let queue = if from == End::First { 0 } else { self.slots };
        // Slots are a power of two, so the mask is the remainder.
        let index = u64::from(queue).strict_add(u64::from(position & self.slots.strict_sub(1)));
        let start = usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(SLOT)?.checked_add(HEADER));
        start
            .and_then(|start| self.words.get(start..start.checked_add(SLOT)?))
            .ok_or(error(ErrorKind::InvalidInput))
    }

    const fn check(&self) -> Result<(), Error> {
        if self.broken { Err(error(ErrorKind::InvalidInput)) } else { Ok(()) }
    }

    fn peer_closed(&self) -> Result<bool, Error> {
        // Pairs with `close`: every packet sent before it is visible.
        Ok(self.word(state(other(self.end)))?.load(Ordering::Acquire) == CLOSED)
    }

    /// The distance between a position the peer published and one of ours.
    fn distance(&mut self, tail: u32, head: u32) -> Result<u32, Error> {
        let used = tail.wrapping_sub(head);
        if used > self.slots {
            self.broken = true;
        }
        self.check()?;
        Ok(used)
    }

    /// Queue one packet of 1 to `4 * (SLOT - 1)` bytes.
    pub(crate) fn send(&mut self, packet: &[u8]) -> Result<Wake, Error> {
        self.check()?;
        let len = u32::try_from(packet.len()).map_err(|_| error(ErrorKind::InvalidInput))?;
        if packet.is_empty() || packet.len().div_ceil(4) >= SLOT {
            return Err(error(ErrorKind::InvalidInput));
        }
        if self.peer_closed()? {
            return Err(error(ErrorKind::BrokenPipe));
        }
        let queue = queue(self.end);
        self.ready(queue.writer_waits, |this| {
            // Acquire pairs with the reader's release: it is done with the slot.
            let head = this.word(queue.head)?.load(Ordering::Acquire);
            Ok(this.distance(this.tail, head)? != this.slots)
        })?;
        let slot = self.slot(self.end, self.tail)?;
        let (length, words) = slot.split_first().ok_or(error(ErrorKind::InvalidInput))?;
        length.store(len, Ordering::Relaxed);
        store(words, packet);
        self.tail = self.tail.wrapping_add(1);
        // Publishes the slot to the reader's acquire.
        self.word(queue.tail)?.store(self.tail, Ordering::Release);
        self.wake(queue.reader_waits)
    }

    /// Take the oldest packet. An error of kind `BrokenPipe` is the end. A packet
    /// longer than `buffer` breaks the protocol.
    pub(crate) fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<(&'a [u8], Wake), Error> {
        self.check()?;
        let limit = SLOT.strict_sub(1).strict_mul(4).min(buffer.len());
        let from = other(self.end);
        let queue = queue(from);
        self.ready(queue.reader_waits, |this| {
            // Acquire pairs with the writer's release of the slot.
            let tail = this.word(queue.tail)?.load(Ordering::Acquire);
            Ok(this.distance(tail, this.head)? != 0)
        })?;
        let slot = self.slot(from, self.head)?;
        let (length, words) = slot.split_first().ok_or(error(ErrorKind::InvalidInput))?;
        // One load: the peer may change it at any time.
        let len = usize::try_from(length.load(Ordering::Relaxed)).unwrap_or(usize::MAX);
        if !(1..=limit).contains(&len) {
            self.broken = true;
            return self.check().map(|()| (&[][..], Wake::NotNeeded));
        }
        let packet = buffer.get_mut(..len).ok_or(error(ErrorKind::InvalidInput))?;
        load(words, packet);
        self.head = self.head.wrapping_add(1);
        // Gives the slot back to the writer's acquire.
        self.word(queue.head)?.store(self.head, Ordering::Release);
        Ok((packet, self.wake(queue.writer_waits)?))
    }

    /// Fail unless this end has a slot to use. On `WouldBlock` the peer knows that
    /// this end sleeps.
    fn ready(
        &mut self,
        waits: usize,
        mut slot: impl FnMut(&mut Self) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        if slot(self)? {
            return Ok(());
        }
        self.word(waits)?.store(1, Ordering::Relaxed);
        // Pairs with the fence in `wake`: either this end sees the position the
        // peer published, or the peer sees the flag.
        fence(Ordering::SeqCst);
        // Before the position, so that no packet sent ahead of the close is missed.
        let gone = self.peer_closed()?;
        if !slot(self)? {
            let kind = if gone { ErrorKind::BrokenPipe } else { ErrorKind::WouldBlock };
            return Err(error(kind));
        }
        self.word(waits)?.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// After publishing a position: whether the peer announced that it sleeps.
    fn wake(&self, flag: usize) -> Result<Wake, Error> {
        fence(Ordering::SeqCst);
        let flag = self.word(flag)?;
        // Reading first keeps the line shared while nobody waits.
        let waits = flag.load(Ordering::Relaxed) != 0 && flag.swap(0, Ordering::Relaxed) != 0;
        Ok(if waits { Wake::Needed } else { Wake::NotNeeded })
    }

    /// Leave. Always ring the doorbell after this.
    pub(crate) fn close(&self) {
        if let Ok(state) = self.word(state(self.end)) {
            state.store(CLOSED, Ordering::Release);
        }
    }
}

const fn other(end: End) -> End {
    match end {
        End::First => End::Second,
        End::Second => End::First,
    }
}

const fn state(end: End) -> usize {
    match end {
        End::First => 2,
        End::Second => 3,
    }
}

/// Where the control words of one queue are.
struct Queue {
    tail: usize,
    writer_waits: usize,
    head: usize,
    reader_waits: usize,
}

/// The queue that `from` writes.
const fn queue(from: End) -> Queue {
    match from {
        End::First => Queue { tail: 16, writer_waits: 17, head: 32, reader_waits: 33 },
        End::Second => Queue { tail: 48, writer_waits: 49, head: 64, reader_waits: 65 },
    }
}

/// Copy into words the peer may be reading, or writing against the protocol.
fn store(words: &[AtomicU32], packet: &[u8]) {
    for (word, bytes) in words.iter().zip(packet.chunks(4)) {
        let mut value = [0; 4];
        value.iter_mut().zip(bytes).for_each(|(to, from)| *to = *from);
        word.store(u32::from_ne_bytes(value), Ordering::Relaxed);
    }
}

/// Copy out of words the peer may be writing against the protocol.
fn load(words: &[AtomicU32], packet: &mut [u8]) {
    for (word, bytes) in words.iter().zip(packet.chunks_mut(4)) {
        let value = word.load(Ordering::Relaxed).to_ne_bytes();
        bytes.iter_mut().zip(value).for_each(|(to, from)| *to = from);
    }
}

#[cfg(test)]
#[cfg(not(loom))]
#[path = "../tests/unit/portable/shared_queue.rs"]
mod tests;

/// `cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib shared_queue::model`.
#[cfg(all(test, loom))]
#[path = "../tests/loom/portable/shared_queue.rs"]
mod model;
