//! Versioned segmentation and bounded per-peer reassembly for carrier
//! links whose frames are smaller than one QUIC packet.

use core::num::NonZeroU16;
use core::time::Duration;
use std::time::Instant;

use zerocopy::byteorder::network_endian::{U16, U32};

use crate::error::{Error, ErrorKind};

use super::endpoint::{Carrier, PACKET_LIMIT};
use super::{ClientConfig, Connection, ConnectionId, TransportConfig};

/// Versioned carrier segment header bytes.
pub const SEGMENT_HEADER_LEN: usize = 16;
/// Maximum payload bytes in one versioned carrier segment.
pub const SEGMENT_PAYLOAD_LIMIT: usize = PACKET_LIMIT - SEGMENT_HEADER_LEN;
/// Maximum in-flight records in a peer's bounded reassembler.
pub const REASSEMBLER_RECORD_LIMIT: usize = 4;

const MAGIC: u8 = 0x43;
const VERSION: u8 = 1;
/// Delivered record IDs remembered behind the highest delivered ID.
const REPLAY_WINDOW: u32 = 64;
/// Largest frame: a CAN XL header and one packet.
const FRAME_LIMIT: usize = PACKET_LIMIT + 12;
const COVERAGE_WORDS: usize = PACKET_LIMIT.div_ceil(64);

const _: () = assert!(SEGMENT_HEADER_LEN + SEGMENT_PAYLOAD_LIMIT == PACKET_LIMIT);
const _: () = assert!(REPLAY_WINDOW == u64::BITS);

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// The segment header as it travels, in network byte order.
#[derive(
    Clone,
    Copy,
    zerocopy::FromBytes,
    zerocopy::IntoBytes,
    zerocopy::Immutable,
    zerocopy::KnownLayout,
    zerocopy::Unaligned,
)]
#[repr(C)]
struct SegmentHeader {
    magic: u8,
    version: u8,
    flags: u8,
    reserved: u8,
    id: U32,
    offset: U16,
    total: U16,
    payload_len: U16,
    tail: [u8; 2],
}

const _: () = assert!(size_of::<SegmentHeader>() == SEGMENT_HEADER_LEN);

/// Validate a segment's range against its record.
fn check_range(offset: u16, total: u16, payload: usize) -> Result<(), Error> {
    let total = usize::from(total);
    if !(1..=PACKET_LIMIT).contains(&total)
        || !(1..=SEGMENT_PAYLOAD_LIMIT).contains(&payload)
        || usize::from(offset).checked_add(payload).is_none_or(|end| end > total)
    {
        return Err(invalid());
    }
    Ok(())
}

/// One record fragment decoded from a versioned carrier segment.
#[derive(Debug, PartialEq, Eq)]
pub struct DecodedSegment<'a> {
    /// Sender-selected record identifier.
    pub id: u32,
    /// Byte offset of this segment in the record.
    pub offset: u16,
    /// Complete record length.
    pub total: u16,
    /// Segment payload.
    pub payload: &'a [u8],
}

/// Explicit versioned segmentation for carrier links below QUIC.
#[derive(Debug)]
pub struct Segment {
    bytes: [u8; PACKET_LIMIT],
    len: usize,
}

impl Segment {
    /// Encode one record fragment.
    ///
    /// # Errors
    /// Rejects an empty record or payload, an oversized record or segment,
    /// and ranges outside the record.
    pub fn new(id: u32, offset: u16, total: u16, payload: &[u8]) -> Result<Self, Error> {
        check_range(offset, total, payload.len())?;
        let payload_len = u16::try_from(payload.len()).map_err(|_| invalid())?;
        let end = SEGMENT_HEADER_LEN.checked_add(payload.len()).ok_or_else(invalid)?;
        let mut bytes = [0; PACKET_LIMIT];
        let (header, body) =
            bytes.split_first_chunk_mut::<SEGMENT_HEADER_LEN>().ok_or_else(invalid)?;
        *header = zerocopy::transmute!(SegmentHeader {
            magic: MAGIC,
            version: VERSION,
            flags: 0,
            reserved: 0,
            id: U32::new(id),
            offset: U16::new(offset),
            total: U16::new(total),
            payload_len: U16::new(payload_len),
            tail: [0; 2],
        });
        body.get_mut(..payload.len()).ok_or_else(invalid)?.copy_from_slice(payload);
        Ok(Self { bytes, len: end })
    }

    /// Complete encoded segment.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    /// Decode and validate one complete segment.
    ///
    /// # Errors
    /// Rejects unknown magic or versions, nonzero flags or reserved bytes,
    /// truncation, trailing bytes and ranges outside the record.
    pub fn decode(input: &[u8]) -> Result<DecodedSegment<'_>, Error> {
        let (header, payload) =
            input.split_first_chunk::<SEGMENT_HEADER_LEN>().ok_or_else(invalid)?;
        let header: &SegmentHeader = zerocopy::transmute_ref!(header);
        if header.magic != MAGIC
            || header.version != VERSION
            || header.flags != 0
            || header.reserved != 0
            || header.tail != [0; 2]
            || usize::from(header.payload_len.get()) != payload.len()
        {
            return Err(invalid());
        }
        let (offset, total) = (header.offset.get(), header.total.get());
        check_range(offset, total, payload.len())?;
        Ok(DecodedSegment { id: header.id.get(), offset, total, payload })
    }
}

/// A complete record produced by [`Reassembler`].
#[derive(Debug)]
pub struct Reassembled {
    bytes: [u8; PACKET_LIMIT],
    len: u16,
}

impl Reassembled {
    /// Complete record bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(usize::from(self.len)).0
    }
}

#[derive(Debug)]
struct RecordSlot {
    id: u32,
    total: u16,
    received: u16,
    expires: Instant,
    bytes: [u8; PACKET_LIMIT],
    coverage: [u64; COVERAGE_WORDS],
}

impl RecordSlot {
    fn covered(&self, index: usize) -> bool {
        self.coverage.get(index / 64).is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    /// Check every byte against earlier fragments without changing state.
    fn conflicts(&self, offset: usize, payload: &[u8]) -> bool {
        payload.iter().enumerate().any(|(step, byte)| {
            let index = offset.saturating_add(step);
            self.covered(index) && self.bytes.get(index) != Some(byte)
        })
    }

    /// Commit a validated fragment.
    fn merge(&mut self, offset: usize, payload: &[u8]) {
        for (step, &byte) in payload.iter().enumerate() {
            let index = offset.saturating_add(step);
            if self.covered(index) {
                continue;
            }
            if let (Some(slot), Some(word)) =
                (self.bytes.get_mut(index), self.coverage.get_mut(index / 64))
            {
                *slot = byte;
                *word |= 1 << (index % 64);
                self.received = self.received.saturating_add(1);
            }
        }
    }
}

/// Delivered record IDs: the highest one and a bitmap of the 63 before it.
#[derive(Debug, Default)]
struct ReplayWindow {
    highest: Option<u32>,
    seen: u64,
}

impl ReplayWindow {
    /// The ID whose low bits are `low`, taken from the `mask + 1` IDs that
    /// start with the oldest one the window can still tell. IDs ahead of the
    /// highest delivered one get all the room, so a sender whose records
    /// were lost is not mistaken for an old one.
    #[cfg(any(test, kani, target_os = "linux"))]
    const fn widen(&self, low: u32, mask: u32) -> Option<u32> {
        let base = match self.highest {
            Some(highest) => highest.saturating_sub(REPLAY_WINDOW - 1),
            None => 0,
        };
        base.checked_add(low.wrapping_sub(base) & mask)
    }

    /// True if `id` was delivered or is too old to tell.
    const fn rejects(&self, id: u32) -> bool {
        let Some(highest) = self.highest else { return false };
        let Some(behind) = highest.checked_sub(id) else { return false };
        behind >= REPLAY_WINDOW || self.seen & (1 << behind) != 0
    }

    fn mark(&mut self, id: u32) {
        let Some(highest) = self.highest else {
            self.highest = Some(id);
            self.seen = 1;
            return;
        };
        if let Some(behind) = highest.checked_sub(id) {
            self.seen |= 1_u64.checked_shl(behind).unwrap_or(0);
        } else {
            let ahead = id.wrapping_sub(highest);
            self.seen = self.seen.checked_shl(ahead).unwrap_or(0) | 1;
            self.highest = Some(id);
        }
    }
}

/// Bounded reassembly state for one peer incarnation.
///
/// Holds four record slots of 1200 bytes plus a coverage bitmap each, and
/// a 64-record replay window. Record IDs must increase per incarnation;
/// bind a fresh reassembler to each peer incarnation.
#[derive(Debug)]
pub struct Reassembler {
    ttl: Duration,
    slots: [Option<RecordSlot>; REASSEMBLER_RECORD_LIMIT],
    delivered: ReplayWindow,
}

impl Reassembler {
    /// Reserve fixed state for four records.
    ///
    /// # Errors
    /// Rejects a zero expiry duration.
    pub fn try_new(ttl: Duration) -> Result<Self, Error> {
        if ttl.is_zero() {
            return Err(invalid());
        }
        Ok(Self {
            ttl,
            slots: [const { None }; REASSEMBLER_RECORD_LIMIT],
            delivered: ReplayWindow::default(),
        })
    }

    /// Discard incomplete records whose expiry is at or before `now`.
    pub fn expire(&mut self, now: Instant) {
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|record| now >= record.expires) {
                *slot = None;
            }
        }
    }

    /// Earliest expiry of an incomplete record.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.slots.iter().flatten().map(|record| record.expires).min()
    }

    /// Number of incomplete records held.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Add one validated segment and return its record once complete.
    /// Each record ID is delivered at most once. A rejected segment leaves
    /// the reassembler unchanged apart from expiry at `now`.
    ///
    /// # Errors
    /// `AlreadyExists` for a delivered ID or one more than 63 IDs behind the
    /// highest delivered ID. `InvalidInput` for a range outside the record,
    /// a total that differs from earlier fragments or conflicting overlap.
    /// `Busy` when all four slots hold other incomplete records; retry after
    /// [`Self::deadline`] or drop the segment.
    pub fn push(
        &mut self,
        now: Instant,
        segment: &DecodedSegment<'_>,
    ) -> Result<Option<Reassembled>, Error> {
        self.expire(now);
        check_range(segment.offset, segment.total, segment.payload.len())?;
        if self.delivered.rejects(segment.id) {
            return Err(Error::new(ErrorKind::AlreadyExists));
        }
        let offset = usize::from(segment.offset);
        let existing =
            self.slots.iter().position(|slot| slot.as_ref().is_some_and(|r| r.id == segment.id));
        let index = if let Some(index) = existing {
            let record = self.slots.get(index).and_then(Option::as_ref).ok_or_else(invalid)?;
            if record.total != segment.total || record.conflicts(offset, segment.payload) {
                return Err(invalid());
            }
            index
        } else {
            let index = self
                .slots
                .iter()
                .position(Option::is_none)
                .ok_or_else(|| Error::new(ErrorKind::Busy))?;
            let expires = now.checked_add(self.ttl).ok_or_else(invalid)?;
            *self.slots.get_mut(index).ok_or_else(invalid)? = Some(RecordSlot {
                id: segment.id,
                total: segment.total,
                received: 0,
                expires,
                bytes: [0; PACKET_LIMIT],
                coverage: [0; COVERAGE_WORDS],
            });
            index
        };
        let slot = self.slots.get_mut(index).ok_or_else(invalid)?;
        let record = slot.as_mut().ok_or_else(invalid)?;
        record.merge(offset, segment.payload);
        if record.received != record.total {
            return Ok(None);
        }
        let done = Reassembled { bytes: record.bytes, len: record.total };
        *slot = None;
        self.delivered.mark(segment.id);
        // Drop incomplete records that the window can no longer accept.
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|r| self.delivered.rejects(r.id)) {
                *slot = None;
            }
        }
        Ok(Some(done))
    }
}

/// The packet being segmented and the next fragment to send.
#[derive(Debug)]
struct Outgoing {
    id: u32,
    packet: [u8; PACKET_LIMIT],
    total: u16,
    offset: u16,
    /// Packet bytes in `frame`.
    payload: u16,
    frame: [u8; FRAME_LIMIT],
    len: usize,
}

/// How the link carries one fragment.
#[derive(Debug, Clone, Copy)]
pub(super) enum Framing {
    /// [`Segment`]s.
    Segments,
    /// [`Segment`]s on a medium where any node can send as the peer. Only the
    /// low bits of a record ID count, so a forged one far ahead cannot make
    /// the replay window refuse every later record.
    #[cfg(target_os = "linux")]
    OpenSegments,
    /// Native CAN frames.
    #[cfg(target_os = "linux")]
    Can(super::CanLink),
}

/// Write `fragment` as a [`Segment`] and return its length.
fn write_segment(fragment: &DecodedSegment<'_>, out: &mut [u8]) -> Result<usize, Error> {
    let segment = Segment::new(fragment.id, fragment.offset, fragment.total, fragment.payload)?;
    let bytes = segment.as_bytes();
    out.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
    Ok(bytes.len())
}

/// A fixed-peer QUIC carrier over a link whose frames are smaller than one
/// QUIC packet.
///
/// Splits each outgoing packet into versioned segments that fit `frame`
/// bytes and reassembles incoming segments with a [`Reassembler`]. One
/// value owns one peer incarnation's receive slots, one finished record
/// awaiting the carrier, one transmit slot and its timers. Bind a fresh value to each peer incarnation; segments
/// from a previous incarnation fail [`Self::receive_from`] before
/// reassembly. Outgoing record IDs start at zero and never repeat.
///
/// The value copies every frame, so it owns no kernel-visible buffers. The
/// caller owns link I/O. Cancel and reap outstanding operations on the
/// link before dropping or replacing it.
#[derive(Debug)]
pub struct Records<P> {
    carrier: Carrier<P>,
    framing: Framing,
    reassembler: Reassembler,
    /// Payload bytes per segment.
    budget: usize,
    next_id: Option<u32>,
    outgoing: Option<Outgoing>,
    /// A finished record the carrier refused while it held a stateless reply.
    held: Option<Reassembled>,
}

impl<P> Records<P> {
    /// Wrap a fresh carrier. `frame` is the largest link payload, including
    /// the 16-byte segment header; values above 1200 send at most 1200.
    ///
    /// # Errors
    /// Rejects a frame of 16 bytes or fewer and a zero expiry duration.
    pub fn new(carrier: Carrier<P>, frame: NonZeroU16, ttl: Duration) -> Result<Self, Error> {
        Self::segmented(carrier, frame.get(), ttl).map_err(|_| invalid())
    }

    /// [`Self::new`], returning the carrier if `frame` or `ttl` is refused.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub(super) fn segmented(
        carrier: Carrier<P>,
        frame: u16,
        ttl: Duration,
    ) -> Result<Self, Carrier<P>> {
        let budget = usize::from(frame).min(PACKET_LIMIT).saturating_sub(SEGMENT_HEADER_LEN);
        Self::framed(carrier, Framing::Segments, budget, ttl)
    }

    /// Bind a carrier to `framing` with `budget` packet bytes per frame.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub(super) fn framed(
        carrier: Carrier<P>,
        framing: Framing,
        budget: usize,
        ttl: Duration,
    ) -> Result<Self, Carrier<P>> {
        match Reassembler::try_new(ttl) {
            Ok(reassembler) if budget > 0 => Ok(Self {
                carrier,
                framing,
                reassembler,
                budget,
                next_id: Some(0),
                outgoing: None,
                held: None,
            }),
            _ => Err(carrier),
        }
    }

    /// The caller's actual route, including any peer incarnation.
    pub const fn peer(&self) -> &P {
        self.carrier.peer()
    }

    /// Start a TLS handshake. See [`Carrier::connect`].
    ///
    /// # Errors
    /// Returns the protocol's configuration or admission error.
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        transport: TransportConfig,
        name: &str,
    ) -> Result<ConnectionId<'static>, quinn_proto::ConnectError> {
        self.carrier.connect(now, config, transport, name)
    }

    /// Receive a segment from an addressed link.
    ///
    /// # Errors
    /// Rejects a different source before reassembly. Otherwise has the
    /// same errors as [`Self::receive`].
    pub fn receive_from(&mut self, now: Instant, source: &P, segment: &[u8]) -> Result<(), Error>
    where
        P: Eq,
    {
        if source != self.carrier.peer() {
            return Err(invalid());
        }
        self.receive(now, segment)
    }

    /// Accept one complete segment from the bound peer and hand a finished
    /// record to QUIC.
    ///
    /// # Errors
    /// Has the errors of [`Segment::decode`] and [`Reassembler::push`].
    /// Also `Busy` while a finished record waits for the carrier to release
    /// a queued reply: keep the segment, drain [`Self::poll`], then retry.
    /// No error consumes the segment. Drop it unless the error is `Busy`.
    pub fn receive(&mut self, now: Instant, segment: &[u8]) -> Result<(), Error> {
        self.deliver_held(now)?;
        let segment = match &self.framing {
            Framing::Segments => Segment::decode(segment)?,
            #[cfg(target_os = "linux")]
            Framing::OpenSegments => {
                let fragment = Segment::decode(segment)?;
                DecodedSegment { id: self.widened(fragment.id)?, ..fragment }
            }
            #[cfg(target_os = "linux")]
            Framing::Can(link) => match link.decode(segment)? {
                super::can::Received::Packet(packet) => return self.carrier.receive(now, packet),
                super::can::Received::Fragment(fragment) => {
                    DecodedSegment { id: self.widened(fragment.id)?, ..fragment }
                }
            },
        };
        if let Some(record) = self.reassembler.push(now, &segment)? {
            self.held = Some(record);
            // A stateless reply queued while handling the previous record
            // refuses this one with Busy; poll releases it.
            self.retry_held(now)?;
        }
        Ok(())
    }

    /// The full record ID that the low bits of `id` stand for.
    #[cfg(target_os = "linux")]
    fn widened(&self, id: u32) -> Result<u32, Error> {
        self.reassembler.delivered.widen(id, super::can::ID_MASK).ok_or_else(invalid)
    }

    /// Hand the held record to QUIC.
    fn deliver_held(&mut self, now: Instant) -> Result<(), Error> {
        let Some(record) = self.held.take() else { return Ok(()) };
        self.carrier.receive(now, record.as_bytes()).inspect_err(|_| self.held = Some(record))
    }

    /// Hand the held record to QUIC unless the carrier is still busy.
    fn retry_held(&mut self, now: Instant) -> Result<(), Error> {
        match self.deliver_held(now) {
            Err(error) if error.kind() == ErrorKind::Busy => Ok(()),
            result => result,
        }
    }

    /// Drive timers and return the next segment to send. Repeat until
    /// empty. The segment stays queued until [`Self::advance`].
    ///
    /// # Errors
    /// `LimitReached` once all 2^32 record IDs are used; replace the
    /// carrier. Otherwise has the errors of [`Carrier::poll`].
    pub fn poll(&mut self, now: Instant) -> Result<Option<&[u8]>, Error> {
        self.reassembler.expire(now);
        if self.outgoing.is_none() {
            self.retry_held(now)?;
            let id = self.next_id.ok_or_else(|| Error::new(ErrorKind::LimitReached))?;
            let Some(bytes) = self.carrier.poll(now)? else { return Ok(None) };
            let total = u16::try_from(bytes.len()).map_err(|_| invalid())?;
            let mut packet = [0; PACKET_LIMIT];
            packet.get_mut(..bytes.len()).ok_or_else(invalid)?.copy_from_slice(bytes);
            self.carrier.advance();
            self.retry_held(now)?;
            self.next_id = id.checked_add(1);
            let frame = [0; FRAME_LIMIT];
            let first = Outgoing { id, packet, total, offset: 0, payload: 0, frame, len: 0 };
            self.outgoing = Some(self.frame(first)?);
        }
        Ok(self.outgoing.as_ref().and_then(|out| out.frame.get(..out.len)))
    }

    /// Release the queued segment after sending, copying or deliberate loss.
    ///
    /// # Errors
    /// Cannot fail for a segment produced by [`Self::poll`].
    pub fn advance(&mut self) -> Result<(), Error> {
        let Some(out) = self.outgoing.take() else { return Ok(()) };
        let offset = out.offset.saturating_add(out.payload);
        if offset < out.total {
            self.outgoing = Some(self.frame(Outgoing { offset, ..out })?);
        }
        Ok(())
    }

    /// Encode the fragment at `out.offset`.
    fn frame(&self, mut out: Outgoing) -> Result<Outgoing, Error> {
        let start = usize::from(out.offset);
        let end = start.saturating_add(self.budget).min(usize::from(out.total));
        let payload = out.packet.get(start..end).ok_or_else(invalid)?;
        out.payload = u16::try_from(payload.len()).map_err(|_| invalid())?;
        let fragment = DecodedSegment { id: out.id, offset: out.offset, total: out.total, payload };
        out.len = match &self.framing {
            Framing::Segments => write_segment(&fragment, &mut out.frame)?,
            #[cfg(target_os = "linux")]
            Framing::OpenSegments => write_segment(&fragment, &mut out.frame)?,
            #[cfg(target_os = "linux")]
            Framing::Can(link) => link.encode(&fragment, &mut out.frame)?,
        };
        Ok(out)
    }

    /// Next wakeup: the QUIC timer or the earliest reassembly expiry.
    /// Poll again after any input or application action.
    pub fn deadline(&mut self) -> Option<Instant> {
        match (self.carrier.deadline(), self.reassembler.deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Incomplete incoming records held.
    #[must_use]
    pub fn pending_records(&self) -> usize {
        self.reassembler.pending()
    }

    /// All live and drained connection IDs.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId<'static>> + '_ {
        self.carrier.connections()
    }

    /// Access application events, streams and QUIC datagrams.
    pub fn connection(&mut self, id: ConnectionId<'static>) -> Option<&mut Connection> {
        self.carrier.connection(id)
    }

    /// Release a drained connection's slot.
    pub fn take_drained(&mut self, id: ConnectionId<'static>) -> Option<Connection> {
        self.carrier.take_drained(id)
    }

    /// Stop new admission and close all connections. Keep polling to drain.
    pub fn close_all(&mut self, now: Instant, code: super::VarInt, reason: &bytes::Bytes) {
        self.carrier.close_all(now, code, reason);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/quic/records.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/quic/records.rs"]
mod proofs;
