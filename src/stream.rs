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
//! ```compile_fail,E0277
//! enum CustomPhase {}
//! impl charon::stream::StreamPhase for CustomPhase {}
//! ```
//!
//! ```compile_fail,E0277
//! enum CustomPhase {}
//! impl charon::stream::ActiveStream for CustomPhase {}
//! ```
//!
//! ```compile_fail,E0603
//! enum CustomPhase {}
//! impl charon::stream::sealed::Sealed for CustomPhase {}
//! ```

use core::fmt;
use core::marker::PhantomData;

use crate::error::{Error, ErrorKind};
use crate::op::{OwnedDescriptor, TerminalOutcome};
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
/// ```compile_fail,E0277
/// use charon::stream::{ActiveStream, StreamCanceling};
///
/// fn requires_active<P: ActiveStream>() {}
/// requires_active::<StreamCanceling>();
/// ```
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
    }
}

/// Matchable token identifying one active multishot stream inside its engine.
///
/// [`StreamTicket::id`] equals [`StreamEvent::id`] for every event emitted by
/// that stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    slot: u32,
    generation: u16,
    kind: StreamKind,
}

impl StreamId {
    pub(crate) const fn new(slot: u32, generation: u16, kind: StreamKind) -> Self {
        Self { slot, generation, kind }
    }

    pub(crate) const fn slot(self) -> u32 {
        self.slot
    }

    pub(crate) const fn generation(self) -> u16 {
        self.generation
    }

    /// Which kind of multishot stream this identifier names.
    #[must_use]
    pub const fn kind(self) -> StreamKind {
        self.kind
    }
}

/// Proof that a multishot stream is running on the engine branded `'e`, in
/// phase `P`.
///
/// A ticket is linear (neither `Clone` nor `Copy`), so cancellation or phase
/// transitions consume ownership and cannot run twice:
///
/// ```compile_fail,E0277
/// use charon::stream::{StreamRunning, StreamTicket};
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<StreamTicket<'_, StreamRunning>>();
/// ```
///
/// ```compile_fail,E0277
/// use charon::stream::{StreamRunning, StreamTicket};
///
/// fn assert_copy<T: Copy>() {}
/// assert_copy::<StreamTicket<'_, StreamRunning>>();
/// ```
///
/// Its engine lifetime brand `'e` is invariant, so a ticket from one engine
/// scope cannot be coerced to another:
///
/// ```compile_fail
/// use charon::stream::{StreamRunning, StreamTicket};
///
/// fn rebrand<'a, 'b>(ticket: StreamTicket<'a, StreamRunning>) -> StreamTicket<'b, StreamRunning> {
///     ticket
/// }
/// ```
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
    pub(crate) const fn new(slot: u32, generation: u16, kind: StreamKind) -> Self {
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
/// ```compile_fail,E0597
/// use charon::stream::StreamBuf;
///
/// fn borrow<'b, 'e>(_guard: &'b str) -> StreamBuf<'b, 'e> {
///     loop {}
/// }
///
/// let mut escaped: Option<StreamBuf<'_, '_>> = None;
/// {
///     let local = String::from("pool");
///     escaped = Some(borrow(&local));
/// }
/// drop(escaped);
/// ```
///
/// Nor can its invariant engine brand `'e` be coerced to another scope:
///
/// ```compile_fail
/// use charon::stream::StreamBuf;
///
/// fn rebrand<'b, 'e1, 'e2>(buf: StreamBuf<'b, 'e1>) -> StreamBuf<'b, 'e2> {
///     buf
/// }
/// ```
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
    /// A received data chunk backed by a leased provided buffer.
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
    /// `capacity > MAX_CAPACITY`, or `!capacity.is_power_of_two()`.
    pub fn new(capacity: u16) -> Result<Self, PbufError> {
        if capacity == 0 || capacity > Self::MAX_CAPACITY || !capacity.is_power_of_two() {
            return Err(PbufError::InvalidCapacity);
        }
        let mask = capacity.saturating_sub(1);
        let cap_usize = usize::from(capacity);
        let leased = vec![false; cap_usize].into_boxed_slice();
        let mut free_queue = Vec::with_capacity(cap_usize);
        let mut free_pos = Vec::with_capacity(cap_usize);
        for id in 0..capacity {
            free_queue.push(id);
            free_pos.push(id);
        }
        Ok(Self {
            capacity,
            mask,
            leased_count: 0,
            ring_tail: capacity,
            leased,
            free_queue: free_queue.into_boxed_slice(),
            free_pos: free_pos.into_boxed_slice(),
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
        let Some(&already_leased) = self.leased.get(id_idx) else {
            return Err(PbufError::OutOfRange);
        };
        if already_leased {
            return Err(PbufError::AlreadyLeased);
        }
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
        if !currently_leased {
            return Err(PbufError::NotLeased);
        }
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
        if pos >= self.capacity || self.free_len == 0 {
            return Err(PbufError::AlreadyLeased);
        }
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
mod tests {
    use super::*;
    use crate::sys::pbuf::StreamBufPool;

    #[test]
    fn pbuf_book_validates_capacity() {
        for bad in [0, 3, 5, 6, 7, 1000, 32_769, u16::MAX] {
            assert_eq!(PbufBook::new(bad).unwrap_err(), PbufError::InvalidCapacity);
        }
        for good in [1, 2, 4, 8, 256, 32_768] {
            let book = PbufBook::new(good).expect("power of two capacity");
            assert_eq!(book.capacity(), good);
            assert_eq!(book.mask(), good.saturating_sub(1));
            assert_eq!(book.leased_count(), 0);
            assert_eq!(book.available_count(), good);
            assert_eq!(book.ring_tail(), good);
        }
    }

    #[test]
    fn pbuf_book_acquire_release_and_reject_double_ops() {
        let mut book = PbufBook::new(4).expect("book");
        assert_eq!(book.acquire(4).unwrap_err(), PbufError::OutOfRange);
        assert_eq!(book.release(4).unwrap_err(), PbufError::OutOfRange);
        assert!(!book.is_leased(4));
        assert_eq!(book.release(0).unwrap_err(), PbufError::NotLeased);

        // Out-of-order acquire keeps state consistent with `acquire_next`.
        book.acquire(2).expect("acquire 2");
        assert!(book.is_leased(2));
        assert_eq!(book.leased_count(), 1);
        assert_eq!(book.available_count(), 3);
        assert_eq!(book.acquire(2).unwrap_err(), PbufError::AlreadyLeased);

        let a = book.acquire_next().expect("a");
        let b = book.acquire_next().expect("b");
        let c = book.acquire_next().expect("c");
        assert_ne!(a, 2);
        assert_ne!(b, 2);
        assert_ne!(c, 2);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
        assert_eq!(book.acquire_next(), None);
        assert_eq!(book.leased_count(), 4);
        assert_eq!(book.available_count(), 0);

        // Release 2, ensure double-release fails without bumping `ring_tail`.
        let tail_before = book.ring_tail();
        assert_eq!(book.release(2).expect("release 2"), tail_before.wrapping_add(1));
        assert!(!book.is_leased(2));
        assert_eq!(book.release(2).unwrap_err(), PbufError::NotLeased);
        assert_eq!(book.ring_tail(), tail_before.wrapping_add(1));

        // Re-acquiring via `acquire_next` yields 2.
        assert_eq!(book.acquire_next(), Some(2));
        for id in [a, b, c, 2] {
            book.release(id).expect("release");
        }
        assert_eq!(book.leased_count(), 0);
        assert_eq!(book.available_count(), 4);
    }

    #[test]
    fn pbuf_book_ring_tail_wraps_u16_max_to_zero() {
        let mut book = PbufBook::new(4).expect("book");
        // Initial ring_tail == 4; outside Miri run all 65_531 cycles to reach
        // u16::MAX, and under Miri fast-forward the tail counter after cycling.
        #[cfg(not(miri))]
        for _ in 0..65_531 {
            let id = book.acquire_next().expect("free");
            book.release(id).expect("release");
        }
        #[cfg(miri)]
        {
            for _ in 0..8 {
                let id = book.acquire_next().expect("free");
                book.release(id).expect("release");
            }
            book.ring_tail = u16::MAX;
        }
        assert_eq!(book.ring_tail(), u16::MAX);

        let id = book.acquire_next().expect("free at max");
        let (slot, new_tail) = book.release_slot(id).expect("wrap release");
        assert_eq!(slot, 3);
        assert_eq!(new_tail, 0);
        assert_eq!(book.ring_tail(), 0);

        let id2 = book.acquire_next().expect("free after wrap");
        let (slot2, new_tail2) = book.release_slot(id2).expect("post-wrap release");
        assert_eq!(slot2, 0);
        assert_eq!(new_tail2, 1);
        assert_eq!(book.ring_tail(), 1);
    }

    #[test]
    fn stream_ticket_and_event_semantics() {
        let ticket = StreamTicket::<'_, StreamRunning>::new(7, 42, StreamKind::Recv);
        assert_eq!(ticket.kind(), StreamKind::Recv);
        assert_eq!(ticket.slot(), 7);
        assert_eq!(ticket.generation(), 42);

        let pool = StreamBufPool::new(2, 32).expect("pool");
        let (bid, _raw) = pool.stage_recv().expect("stage");
        let leased = pool.commit_test_bytes(bid, b"ping").expect("commit");
        let sbuf = StreamBuf::from_leased(leased);
        assert_eq!(sbuf.as_ref(), b"ping");

        let mid = StreamEvent::next(ticket.id(), StreamItem::Recv(sbuf));
        assert_eq!(mid.id, ticket.id());
        assert!(mid.more);
        assert!(!mid.is_terminal());
        assert_eq!(mid.terminal, None);
        // Dropping `mid` drops `StreamBuf`, recycling `bid` back into `pool`.
        assert_eq!(pool.leased_count(), 1);
        drop(mid);
        assert_eq!(pool.leased_count(), 0);

        let canceling = ticket.into_canceling();
        let end: StreamEvent<'_, '_> =
            StreamEvent::ended(canceling.id(), TerminalOutcome::Completed(0));
        assert_eq!(end.id, canceling.id());
        assert!(!end.more);
        assert!(end.is_terminal());
        assert_eq!(end.terminal, Some(TerminalOutcome::Completed(0)));
        assert!(matches!(end.item, StreamItem::Ended));

        // Also cover `StreamEvent::finish` delivering a final buffer when `!more`.
        let (bid2, _raw2) = pool.stage_recv().expect("stage 2");
        let leased2 = pool.commit_test_bytes(bid2, b"last").expect("commit 2");
        let final_event = StreamEvent::finish(
            canceling.id(),
            StreamItem::Recv(StreamBuf::from_leased(leased2)),
            TerminalOutcome::Completed(4),
        );
        assert!(final_event.is_terminal());
        assert_eq!(final_event.terminal, Some(TerminalOutcome::Completed(4)));
        assert_eq!(pool.leased_count(), 1);
        drop(final_event);
        assert_eq!(pool.leased_count(), 0);
    }

    #[test]
    fn stream_cq_headroom_edge_cases() {
        assert_eq!(stream_cq_headroom(0, 0, 0), None);
        assert_eq!(stream_cq_headroom(0, 0, 1), None);
        assert_eq!(stream_cq_headroom(0, 0, 2), Some(0));
        assert_eq!(stream_cq_headroom(1, 0, 4), None);
        assert_eq!(stream_cq_headroom(1, 0, 5), Some(0));
        assert_eq!(stream_cq_headroom(10, 16, 100), Some(52));
        assert_eq!(stream_cq_headroom(10, 68, 100), Some(0));
        assert_eq!(stream_cq_headroom(10, 69, 100), None);

        // Overflow safety around `u32::MAX`.
        assert_eq!(stream_cq_headroom(u32::MAX, 0, u32::MAX), None);
        assert_eq!(stream_cq_headroom(u32::MAX / 3, u32::MAX, u32::MAX), None);
        assert_eq!(stream_cq_headroom(0, u32::MAX, u32::MAX), None);
        assert_eq!(stream_cq_headroom(0, u32::MAX - 2, u32::MAX), Some(0));

        assert_eq!(max_single_shot_with_reserve(100, 16), 27);
        assert!(stream_cq_headroom(27, 16, 100).is_some());
        assert_eq!(stream_cq_headroom(28, 16, 100), None);
    }
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use super::*;

    const KANI_CAP: u16 = 4;
    const KANI_STEPS: usize = 6;

    fn check_book_invariants(
        book: &PbufBook,
        ghost_leased: &[bool; 4],
        ghost_leased_count: u16,
        ghost_tail: u16,
    ) {
        assert_eq!(book.capacity(), KANI_CAP);
        assert_eq!(book.leased_count(), ghost_leased_count);
        assert_eq!(book.available_count(), KANI_CAP - ghost_leased_count);
        assert_eq!(book.ring_tail(), ghost_tail);
        assert_eq!(book.free_len, KANI_CAP - ghost_leased_count);

        for (i, &expected) in ghost_leased.iter().enumerate() {
            let id = u16::try_from(i).unwrap_or(u16::MAX);
            assert_eq!(book.is_leased(id), expected);
            if expected {
                assert_eq!(book.free_pos[i], PbufBook::NOT_IN_FREE);
            } else {
                let pos = book.free_pos[i];
                assert!(pos < KANI_CAP);
                assert_eq!(book.free_queue[usize::from(pos)], id);
            }
        }

        // Every active slot in the circular free queue holds a distinct unleased ID.
        let mut seen = [false; 4];
        for offset in 0..usize::from(book.free_len) {
            let q_idx = usize::from(
                book.free_head.wrapping_add(u16::try_from(offset).unwrap_or(0)) & book.mask,
            );
            let id = book.free_queue[q_idx];
            assert!(id < KANI_CAP);
            let id_usize = usize::from(id);
            assert!(!ghost_leased[id_usize]);
            assert!(!seen[id_usize]);
            seen[id_usize] = true;
            assert_eq!(usize::from(book.free_pos[id_usize]), q_idx);
        }
    }

    /// Any sequence of `acquire`, `acquire_next`, and `release` over a ring of
    /// 4 buffers never double-leases a live buffer, never double-frees an
    /// unleased buffer, keeps the software free queue consistent, and wraps
    /// `ring_tail` / `ring_slot` cleanly across `u16::MAX -> 0`.
    ///
    /// Bounded to `KANI_CAP = 4` and `KANI_STEPS = 6` to keep CBMC unrolling
    /// tractable while covering saturation, wraparound, and out-of-order
    /// release.
    #[kani::proof]
    #[kani::unwind(8)]
    fn pbuf_book_never_double_leases_or_overwrites() {
        let mut book = PbufBook::new(KANI_CAP).unwrap_or_else(|_| unreachable!());
        // Seed any starting `u16` tail so wraparound (`u16::MAX -> 0`) is explored.
        let mut ghost_tail: u16 = kani::any();
        book.ring_tail = ghost_tail;

        let mut ghost_leased = [false; 4];
        let mut ghost_count: u16 = 0;

        for _ in 0..KANI_STEPS {
            let op: u8 = kani::any();
            kani::assume(op < 3);

            if op == 0 {
                let id: u16 = kani::any();
                // Includes `id == KANI_CAP` to prove out-of-range rejection.
                kani::assume(id <= KANI_CAP);
                let res = book.acquire(id);
                if id >= KANI_CAP {
                    assert_eq!(res, Err(PbufError::OutOfRange));
                } else if ghost_leased[usize::from(id)] {
                    assert_eq!(res, Err(PbufError::AlreadyLeased));
                } else {
                    assert_eq!(res, Ok(()));
                    ghost_leased[usize::from(id)] = true;
                    ghost_count += 1;
                }
            } else if op == 1 {
                let res = book.acquire_next();
                if ghost_count == KANI_CAP {
                    assert_eq!(res, None);
                } else {
                    let Some(id) = res else {
                        panic!("free buffer must exist");
                    };
                    assert!(id < KANI_CAP);
                    assert!(!ghost_leased[usize::from(id)]);
                    ghost_leased[usize::from(id)] = true;
                    ghost_count += 1;
                }
            } else {
                let id: u16 = kani::any();
                kani::assume(id <= KANI_CAP);
                let res = book.release_slot(id);
                if id >= KANI_CAP {
                    assert_eq!(res, Err(PbufError::OutOfRange));
                } else if !ghost_leased[usize::from(id)] {
                    assert_eq!(res, Err(PbufError::NotLeased));
                } else {
                    let expected_slot = ghost_tail & (KANI_CAP - 1);
                    let expected_tail = ghost_tail.wrapping_add(1);
                    assert_eq!(res, Ok((expected_slot, expected_tail)));
                    ghost_tail = expected_tail;
                    ghost_leased[usize::from(id)] = false;
                    ghost_count -= 1;
                }
            }

            check_book_invariants(&book, &ghost_leased, ghost_count, ghost_tail);
        }
    }

    /// For every `(single_shot, reserve, cq_entries)` triple in `u32`,
    /// `stream_cq_headroom` succeeds if and only if the exact `u64` sum
    /// `single_shot * 3 + reserve + 2` fits within `cq_entries`, preserving
    /// the 3-CQE-per-op `SendZeroCopy` budget plus 2 wakeup entries.
    #[kani::proof]
    fn stream_cq_headroom_preserves_single_shot_budget() {
        let single_shot: u32 = kani::any();
        let reserve: u32 = kani::any();
        let cq_entries: u32 = kani::any();

        let exact_needed = u64::from(single_shot) * 3 + u64::from(reserve) + 2;
        match stream_cq_headroom(single_shot, reserve, cq_entries) {
            Some(rem) => {
                assert!(exact_needed <= u64::from(cq_entries));
                assert_eq!(exact_needed + u64::from(rem), u64::from(cq_entries));
                assert!(u64::from(single_shot) * 3 + 2 <= u64::from(cq_entries));
            }
            None => {
                assert!(exact_needed > u64::from(cq_entries));
            }
        }

        if cq_entries >= CQ_WAKEUP_HEADROOM && reserve <= cq_entries - CQ_WAKEUP_HEADROOM {
            let cap = max_single_shot_with_reserve(cq_entries, reserve);
            assert!(stream_cq_headroom(cap, reserve, cq_entries).is_some());
            if let Some(next) = cap.checked_add(1) {
                assert!(stream_cq_headroom(next, reserve, cq_entries).is_none());
            }
        }
    }
}
