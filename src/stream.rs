//! Multishot stream tickets, events, leased buffers, and buffer-ring bookkeeping.
//!
//! Multishot submissions (`AcceptMultishot`, `RecvMultishot`) differ from
//! single-shot operations in `crate::op`: one submission stays live in the
//! engine across *N* non-terminal events (`more == true`) until a single
//! terminal event arrives (`more == false`, carrying a [`TerminalOutcome`]).
//!
//! * [`StreamTicket`]: linear, engine-branded handle proving an active
//!   multishot stream in phase [`StreamRunning`] or [`StreamCanceling`].
//! * [`StreamEvent`] and [`StreamItem`]: each stream completion emitted while
//!   running and at termination.
//! * [`StreamBuf`]: lifetime-branded read-only view of one leased receive
//!   buffer that automatically recycles its `buf_id` back into the owning ring
//!   or software pool on [`Drop`].
//! * [`PbufBook`]: pure state machine tracking per-buffer leases, software
//!   free-queue ordering, and the monotonic `u16` ring tail for power-of-two
//!   provided buffer rings (`1..=32768`).
//! * [`stream_cq_headroom`]: overflow-safe completion-queue headroom check
//!   pairing `SendZeroCopy` single-shot budgets (`3` CQEs per slot + `2`
//!   wakeup entries) with active multishot stream reserves.
//!
//! External crates cannot implement [`StreamPhase`] or [`ActiveStream`]:
//!
#![doc = include_str!("../tests/doctest/compile-fail/portable/stream/overview.md")]

use core::fmt;
use core::marker::PhantomData;

use arbitrary_int::u24;

use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::{OwnedDescriptor, SyscallOpKind, TerminalOutcome};
use crate::sys::pbuf::LeasedBuf;

mod sealed {
    // `pub` on purpose: prevents `private_bounds` on `StreamPhase`, while the
    // `sealed` module itself remains private.
    pub trait Sealed {}
}

/// Lifecycle phase of an in-flight [`StreamTicket`]. Sealed.
pub trait StreamPhase: sealed::Sealed {}

/// A [`StreamPhase`] in which cancellation has not yet been requested.
///
/// Only [`StreamRunning`] implements `ActiveStream`; once cancelled into
/// [`StreamCanceling`], the stream cannot be cancelled a second time:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/stream/active_stream.md")]
pub trait ActiveStream: StreamPhase {}

/// The multishot stream is active and may emit further events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StreamRunning {}

/// Cancellation was requested; waiting for the stream's terminal `!more` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StreamCanceling {}

impl sealed::Sealed for StreamRunning {}
impl sealed::Sealed for StreamCanceling {}
impl StreamPhase for StreamRunning {}
impl StreamPhase for StreamCanceling {}
impl ActiveStream for StreamRunning {}

// Keep the full tag-type trait contract (`AGENTS.md` §2).
const _: () = {
    const fn assert_marker<T: fmt::Debug + Copy + Ord + core::hash::Hash + Send + Sync>() {}
    assert_marker::<StreamRunning>();
    assert_marker::<StreamCanceling>();
};

flat_enum! {
    /// Which kind of multishot stream a [`StreamTicket`] tracks.
    #[derive(PartialOrd, Ord)]
    pub enum StreamKind {
        /// Multishot connection accept on a registered listener.
        Accept,
        /// Multishot stream receive backed by a provided buffer ring.
        Recv,
        /// Multishot stream read on a pollable descriptor backed by a provided buffer ring.
        Read,
    }
}

/// Matchable token identifying one active multishot stream inside its engine.
///
/// [`StreamTicket::id`] equals [`StreamEvent::id`] for every event emitted by
/// that stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    slot: u24,
    generation: u16,
    kind: StreamKind,
}

impl StreamId {
    pub(crate) const fn new(slot: u24, generation: u16, kind: StreamKind) -> Self {
        Self { slot, generation, kind }
    }

    pub(crate) const fn slot(self) -> u32 {
        self.slot.value()
    }

    pub(crate) const fn generation(self) -> u16 {
        self.generation
    }

    /// Which kind of multishot stream this identifier names.
    #[must_use]
    pub const fn kind(self) -> StreamKind {
        self.kind
    }

    /// A cookie that no operation or other stream in flight has: they share
    /// the engine's slots.
    #[must_use]
    pub const fn cookie(self) -> CompletionCookie {
        let kind = match self.kind {
            StreamKind::Accept => SyscallOpKind::AcceptMultishot,
            StreamKind::Recv => SyscallOpKind::RecvMultishot,
            StreamKind::Read => SyscallOpKind::ReadMultishot,
        };
        CompletionCookie::for_slot(kind, self.slot, self.generation)
    }
}

/// Proof that a multishot stream is running on the engine branded `'e`, in
/// phase `P`.
///
/// A ticket is linear (neither `Clone` nor `Copy`), so cancellation or phase
/// transitions consume ownership and cannot run twice:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/stream/stream_ticket.md")]
///
/// Its engine lifetime brand `'e` is invariant, so a ticket from one engine
/// scope cannot be coerced to another:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/stream/stream_ticket_2.md")]
#[derive(Debug)]
#[must_use = "the stream ticket identifies the multishot stream and authorizes cancellation"]
pub struct StreamTicket<'e, P: StreamPhase> {
    id: StreamId,
    phase: PhantomData<fn() -> P>,
    /// Invariant lifetime brand tying the ticket to its `Engine<'e, _>`.
    brand: PhantomData<fn(&'e ()) -> &'e ()>,
}

impl<P: StreamPhase> StreamTicket<'_, P> {
    /// Identifier matching every [`StreamEvent`] emitted by this stream.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Whether this stream yields accepted sockets or received buffers.
    #[must_use]
    pub const fn kind(&self) -> StreamKind {
        self.id.kind()
    }

    pub(crate) const fn slot(&self) -> u32 {
        self.id.slot()
    }

    pub(crate) const fn generation(&self) -> u16 {
        self.id.generation()
    }
}

impl<'e, P: StreamPhase> StreamTicket<'e, P> {
    pub(crate) const fn phase_transition<To: StreamPhase>(self) -> StreamTicket<'e, To> {
        StreamTicket { id: self.id, phase: PhantomData, brand: PhantomData }
    }
}

impl<'e> StreamTicket<'e, StreamRunning> {
    pub(crate) const fn new(slot: u24, generation: u16, kind: StreamKind) -> Self {
        Self { id: StreamId::new(slot, generation, kind), phase: PhantomData, brand: PhantomData }
    }

    pub(crate) const fn into_canceling(self) -> StreamTicket<'e, StreamCanceling> {
        self.phase_transition()
    }
}

/// Lifetime-branded view of one buffer leased from a multishot receive stream.
///
/// Dropping a `StreamBuf` automatically recycles its buffer ID (`buf_id`) back
/// to the owning [`PbufBook`], software pool, or kernel provided buffer ring.
///
/// A `StreamBuf` cannot outlive its pool/poll borrow `'b`:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/stream/stream_buf.md")]
///
/// Nor can its invariant engine brand `'e` be coerced to another scope:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/stream/stream_buf_2.md")]
pub struct StreamBuf<'b, 'e> {
    inner: LeasedBuf<'b>,
    brand: PhantomData<fn(&'e ()) -> &'e ()>,
}

impl<'b> StreamBuf<'b, '_> {
    /// Wraps an internally leased receive buffer.
    #[must_use]
    pub(crate) const fn from_leased(inner: LeasedBuf<'b>) -> Self {
        Self { inner, brand: PhantomData }
    }

    pub(crate) fn into_graph(self) -> crate::sys::pbuf::GraphLease {
        self.inner.into_graph()
    }

    /// An empty message, which holds no buffer.
    #[must_use]
    pub(crate) const fn empty() -> Self {
        Self::from_leased(LeasedBuf::empty())
    }
}

impl StreamBuf<'_, '_> {
    /// Read-only view of the received payload bytes.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Number of valid bytes received into this buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the received payload is zero bytes long.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.len() == 0
    }

    /// Provided-buffer ring identifier returned to the owning pool/ring on
    /// drop, or `None` for an empty message, which holds no buffer.
    #[must_use]
    pub const fn buf_id(&self) -> Option<u16> {
        self.inner.buf_id()
    }
}

impl AsRef<[u8]> for StreamBuf<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for StreamBuf<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamBuf")
            .field("buf_id", &self.buf_id())
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// Payload delivered by one event of a multishot stream.
#[derive(Debug)]
pub enum StreamItem<'b, 'e> {
    /// A connection accepted by a multishot accept stream.
    Accept(OwnedDescriptor),
    /// A received or read data chunk backed by a leased provided buffer.
    ///
    /// On a message socket (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_RDM`) each item
    /// is one message, and an empty message is an empty buffer
    /// ([`StreamBuf::is_empty`]) holding no buffer
    /// ([`StreamBuf::buf_id`] is `None`); the stream goes on. On any other
    /// descriptor zero bytes end the stream instead.
    Recv(StreamBuf<'b, 'e>),
    /// Stream termination with no additional descriptor or buffer (for example
    /// EOF, cancellation, `ENOBUFS` ring exhaustion, or a fatal error).
    Ended,
}

/// One completion emitted by a multishot stream ([`StreamTicket`]).
///
/// While [`more`](Self::more) is `true`, [`terminal`](Self::terminal) is `None`
/// and the stream slot remains active. The final completion carries
/// `more == false` and `terminal == Some(outcome)`.
#[derive(Debug)]
pub struct StreamEvent<'b, 'e> {
    /// Identifies the stream; equal to [`StreamTicket::id`].
    pub id: StreamId,
    /// Accepted descriptor, leased buffer, or end-of-stream marker.
    pub item: StreamItem<'b, 'e>,
    /// Whether the stream remains armed for subsequent events (`IORING_CQE_F_MORE`).
    pub more: bool,
    /// Terminal outcome once `more` becomes `false`; `None` while `more` is `true`.
    pub terminal: Option<TerminalOutcome>,
}

impl<'b, 'e> StreamEvent<'b, 'e> {
    /// Constructs an intermediate (`more == true`) stream event.
    #[must_use]
    pub(crate) const fn next(id: StreamId, item: StreamItem<'b, 'e>) -> Self {
        Self { id, item, more: true, terminal: None }
    }

    /// Constructs a terminal (`more == false`) event that also carries a final
    /// item (for instance, the last accepted descriptor or buffer before `F_MORE`
    /// dropped).
    #[must_use]
    pub(crate) const fn finish(
        id: StreamId,
        item: StreamItem<'b, 'e>,
        outcome: TerminalOutcome,
    ) -> Self {
        Self { id, item, more: false, terminal: Some(outcome) }
    }

    /// Constructs a pure terminal (`more == false`, [`StreamItem::Ended`]) event.
    #[must_use]
    pub(crate) const fn ended(id: StreamId, outcome: TerminalOutcome) -> Self {
        Self { id, item: StreamItem::Ended, more: false, terminal: Some(outcome) }
    }

    /// Whether this event marks the end of the multishot stream (`!more`).
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        !self.more
    }
}

/// Errors reported by [`PbufBook`] ring-bookkeeping operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PbufError {
    /// Requested ring capacity was zero, exceeded [`PbufBook::MAX_CAPACITY`], or
    /// was not a power of two.
    InvalidCapacity,
    /// Buffer ID is outside `0..capacity`.
    OutOfRange,
    /// Attempted to acquire a buffer that is already leased.
    AlreadyLeased,
    /// Attempted to release a buffer that is not currently leased.
    NotLeased,
    /// The bookkeeping tables could not be allocated.
    OutOfMemory,
}

impl fmt::Display for PbufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => {
                write!(f, "pbuf capacity must be a power of two in 1..={}", PbufBook::MAX_CAPACITY)
            }
            Self::OutOfRange => f.write_str("pbuf buffer ID out of range"),
            Self::AlreadyLeased => f.write_str("pbuf buffer is already leased"),
            Self::NotLeased => f.write_str("pbuf buffer is not currently leased"),
            Self::OutOfMemory => f.write_str("pbuf bookkeeping could not be allocated"),
        }
    }
}

impl core::error::Error for PbufError {}

impl From<PbufError> for Error {
    fn from(err: PbufError) -> Self {
        match err {
            PbufError::InvalidCapacity
            | PbufError::OutOfRange
            | PbufError::AlreadyLeased
            | PbufError::NotLeased => Self::new(ErrorKind::InvalidInput),
            PbufError::OutOfMemory => Self::new(ErrorKind::OutOfMemory),
        }
    }
}

const _: () = {
    const fn assert_pbuf_error<T: core::error::Error + Copy + Send + Sync + 'static>() {}
    assert_pbuf_error::<PbufError>();
};

/// Pure state machine tracking provided buffer ring leases and tail advances.
///
/// Supports power-of-two capacities in `1..=32768`:
/// * `acquire(buf_id)` checks bounds and `!leased`, marking `buf_id` in use by
///   a caller/driver and removing it from the software free queue in O(1).
/// * `acquire_next()` pops the oldest unleased buffer for software fallback
///   drivers (`epoll`, `kqueue`, IOCP, blocking pool).
/// * `release(buf_id)` verifies `buf_id` is currently leased, clears the lease,
///   pushes `buf_id` back onto the free queue, increments the wrapping `u16`
///   `ring_tail`, and returns the updated `ring_tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbufBook {
    capacity: u16,
    mask: u16,
    leased_count: u16,
    ring_tail: u16,
    leased: Box<[bool]>,
    free_queue: Box<[u16]>,
    free_pos: Box<[u16]>,
    free_head: u16,
    free_len: u16,
}

impl PbufBook {
    /// Maximum supported ring capacity (`32768`, matching `io_uring` `PBUF_RING`).
    pub const MAX_CAPACITY: u16 = 32_768;

    /// Sentinel stored in `free_pos` for buffers currently leased out.
    const NOT_IN_FREE: u16 = u16::MAX;

    /// Creates a new book with `capacity` unleased buffers (`0..capacity`) and
    /// initial `ring_tail == capacity`.
    ///
    /// # Errors
    ///
    /// Returns [`PbufError::InvalidCapacity`] if `capacity == 0`,
    /// `capacity > MAX_CAPACITY`, or `!capacity.is_power_of_two()`;
    /// [`PbufError::OutOfMemory`] if the tables cannot be allocated.
    pub fn new(capacity: u16) -> Result<Self, PbufError> {
        (capacity <= Self::MAX_CAPACITY && capacity.is_power_of_two())
            .ok_or(PbufError::InvalidCapacity)?;
        let mask = capacity.saturating_sub(1);
        let cap_usize = usize::from(capacity);
        let oom = |_| PbufError::OutOfMemory;
        let leased = crate::fallible::boxed_slice(cap_usize, |_| false).map_err(oom)?;
        let ids =
            || crate::fallible::boxed_slice(cap_usize, |id| u16::try_from(id).unwrap_or(u16::MAX));
        let free_queue = ids().map_err(oom)?;
        let free_pos = ids().map_err(oom)?;
        Ok(Self {
            capacity,
            mask,
            leased_count: 0,
            ring_tail: capacity,
            leased,
            free_queue,
            free_pos,
            free_head: 0,
            free_len: capacity,
        })
    }

    /// Ring capacity (a power of two in `1..=32768`).
    #[must_use]
    pub const fn capacity(&self) -> u16 {
        self.capacity
    }

    /// Bitmask `capacity - 1` for indexing ring entries by `tail & mask`.
    #[must_use]
    pub const fn mask(&self) -> u16 {
        self.mask
    }

    /// Number of buffers currently leased out.
    #[must_use]
    pub const fn leased_count(&self) -> u16 {
        self.leased_count
    }

    /// Number of unleased buffers available.
    #[must_use]
    pub const fn available_count(&self) -> u16 {
        self.capacity.saturating_sub(self.leased_count)
    }

    /// Monotonic wrapping `u16` ring tail counter.
    #[must_use]
    pub const fn ring_tail(&self) -> u16 {
        self.ring_tail
    }

    /// Ring entry index `tail & mask` corresponding to `tail`.
    #[must_use]
    pub const fn ring_slot(&self, tail: u16) -> u16 {
        tail & self.mask
    }

    /// Whether `buf_id` is in bounds and currently leased.
    #[must_use]
    pub fn is_leased(&self, buf_id: u16) -> bool {
        self.leased.get(usize::from(buf_id)).copied().unwrap_or(false)
    }

    /// Marks `buf_id` as leased (for example after `io_uring` selected it in a CQE).
    ///
    /// # Errors
    ///
    /// * [`PbufError::OutOfRange`] if `buf_id >= capacity`.
    /// * [`PbufError::AlreadyLeased`] if `buf_id` is already leased.
    pub fn acquire(&mut self, buf_id: u16) -> Result<(), PbufError> {
        let id_idx = usize::from(buf_id);
        let &already_leased = self.leased.get(id_idx).ok_or(PbufError::OutOfRange)?;
        (!already_leased).ok_or(PbufError::AlreadyLeased)?;
        self.detach_free(buf_id)?;
        if let Some(slot) = self.leased.get_mut(id_idx) {
            *slot = true;
        }
        self.leased_count = self.leased_count.saturating_add(1);
        Ok(())
    }

    /// Acquires the next available unleased buffer from the software free queue,
    /// or returns `None` if every buffer is currently leased.
    #[must_use]
    pub fn acquire_next(&mut self) -> Option<u16> {
        if self.free_len == 0 {
            return None;
        }
        let head = self.free_head;
        let buf_id = *self.free_queue.get(usize::from(head))?;
        let id_idx = usize::from(buf_id);
        if *self.leased.get(id_idx)? {
            return None;
        }
        if let Some(pos) = self.free_pos.get_mut(id_idx) {
            *pos = Self::NOT_IN_FREE;
        }
        if let Some(slot) = self.leased.get_mut(id_idx) {
            *slot = true;
        }
        self.free_head = head.wrapping_add(1) & self.mask;
        self.free_len = self.free_len.saturating_sub(1);
        self.leased_count = self.leased_count.saturating_add(1);
        Some(buf_id)
    }

    /// Releases `buf_id`, returning the updated monotonic `ring_tail`.
    ///
    /// The ring entry slot where `buf_id` should be published before storing
    /// `new_tail` is `ring_slot(new_tail.wrapping_sub(1))` (or see
    /// [`release_slot`](Self::release_slot)).
    ///
    /// # Errors
    ///
    /// * [`PbufError::OutOfRange`] if `buf_id >= capacity`.
    /// * [`PbufError::NotLeased`] if `buf_id` is not currently leased (prevents
    ///   double-free).
    pub fn release(&mut self, buf_id: u16) -> Result<u16, PbufError> {
        let (_, new_tail) = self.release_slot(buf_id)?;
        Ok(new_tail)
    }

    /// Releases `buf_id`, returning `(slot, new_tail)` where `slot` is the
    /// `io_uring_buf_ring` index (`prev_tail & mask`) and `new_tail` is the
    /// incremented wrapping `u16` tail.
    ///
    /// # Errors
    ///
    /// * [`PbufError::OutOfRange`] if `buf_id >= capacity`.
    /// * [`PbufError::NotLeased`] if `buf_id` is not currently leased.
    pub fn release_slot(&mut self, buf_id: u16) -> Result<(u16, u16), PbufError> {
        let id_idx = usize::from(buf_id);
        let Some(&currently_leased) = self.leased.get(id_idx) else {
            return Err(PbufError::OutOfRange);
        };
        currently_leased.ok_or(PbufError::NotLeased)?;
        let write_idx = self.free_head.wrapping_add(self.free_len) & self.mask;
        if let Some(slot) = self.free_queue.get_mut(usize::from(write_idx)) {
            *slot = buf_id;
        }
        if let Some(pos) = self.free_pos.get_mut(id_idx) {
            *pos = write_idx;
        }
        if let Some(slot) = self.leased.get_mut(id_idx) {
            *slot = false;
        }
        self.free_len = self.free_len.saturating_add(1);
        self.leased_count = self.leased_count.saturating_sub(1);

        let slot = self.ring_slot(self.ring_tail);
        let new_tail = self.ring_tail.wrapping_add(1);
        self.ring_tail = new_tail;
        Ok((slot, new_tail))
    }

    fn detach_free(&mut self, buf_id: u16) -> Result<(), PbufError> {
        let id_idx = usize::from(buf_id);
        let pos = *self.free_pos.get(id_idx).ok_or(PbufError::OutOfRange)?;
        (pos < self.capacity && self.free_len != 0).ok_or(PbufError::AlreadyLeased)?;
        let head = self.free_head;
        if pos != head {
            let head_id = *self.free_queue.get(usize::from(head)).ok_or(PbufError::OutOfRange)?;
            if let Some(slot) = self.free_queue.get_mut(usize::from(pos)) {
                *slot = head_id;
            }
            if let Some(head_pos) = self.free_pos.get_mut(usize::from(head_id)) {
                *head_pos = pos;
            }
        }
        if let Some(entry) = self.free_pos.get_mut(id_idx) {
            *entry = Self::NOT_IN_FREE;
        }
        self.free_head = head.wrapping_add(1) & self.mask;
        self.free_len = self.free_len.saturating_sub(1);
        Ok(())
    }
}

/// Completion-queue entries reserved for the driver's eventfd wakeup poll.
pub const CQ_WAKEUP_HEADROOM: u32 = 2;

/// Maximum completion-queue entries a single-shot operation can emit
/// (its own completion, a `SendZeroCopy` notification, and a cancel completion).
pub const CQ_ENTRIES_PER_SINGLE_SHOT: u32 = 3;

/// Computes the remaining completion-queue headroom when `single_shot`
/// single-shot slots (at 3 CQEs each per `SendZeroCopy` budget),
/// `stream_cq_reserve` multishot stream reserve entries, and 2 wakeup-poll
/// entries share a completion queue of `cq_entries`.
///
/// Returns `Some(remaining)` if `single_shot * 3 + stream_cq_reserve + 2 <= cq_entries`,
/// or `None` if the budget overflows `u32` or exceeds `cq_entries`.
#[must_use]
pub const fn stream_cq_headroom(
    single_shot: u32,
    stream_cq_reserve: u32,
    cq_entries: u32,
) -> Option<u32> {
    let Some(single_shot_budget) = single_shot.checked_mul(CQ_ENTRIES_PER_SINGLE_SHOT) else {
        return None;
    };
    let Some(with_streams) = single_shot_budget.checked_add(stream_cq_reserve) else {
        return None;
    };
    let Some(total_required) = with_streams.checked_add(CQ_WAKEUP_HEADROOM) else {
        return None;
    };
    cq_entries.checked_sub(total_required)
}

/// Largest single-shot in-flight count that fits in `cq_entries` alongside
/// `stream_cq_reserve` multishot entries and the 2-entry wakeup reserve.
#[must_use]
pub const fn max_single_shot_with_reserve(cq_entries: u32, stream_cq_reserve: u32) -> u32 {
    cq_entries.saturating_sub(CQ_WAKEUP_HEADROOM).saturating_sub(stream_cq_reserve)
        / CQ_ENTRIES_PER_SINGLE_SHOT
}

#[cfg(test)]
#[path = "../tests/unit/portable/stream.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/stream.rs"]
mod proofs;
