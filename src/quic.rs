//! QUIC version 1 over registered UDP sockets or a caller-driven fixed peer.
//!
//! The application runs the endpoint on the engine thread and forwards
//! completions to it. Stream operations use the re-exported protocol types.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use std::time::Instant;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

mod crypto;
mod endpoint;

pub use crypto::HandshakeData;
pub use endpoint::{AddressValidation, Carrier, ConnectionId, Endpoint, PACKET_LIMIT, SendMode};
pub use quinn_proto::{ClientConfig, Connection, Event, ServerConfig, TransportConfig, VarInt};

/// Configure a TLS 1.3 QUIC client using the OS trust store.
#[must_use = "the configuration is required to connect"]
///
/// # Errors
/// Returns an error if the trust store or QUIC TLS configuration is unavailable.
pub fn client_config(alpn: Vec<Vec<u8>>) -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(crypto::tls_provider());
    let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    finish_client(tls, alpn)
}

/// Configure a client that trusts the supplied roots instead of the OS store.
///
/// # Errors
/// Returns an error if TLS 1.3 or QUIC packet protection is unavailable.
pub fn client_config_with_roots(
    alpn: Vec<Vec<u8>>,
    roots: rustls::RootCertStore,
) -> Result<ClientConfig, rustls::Error> {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(crypto::tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    finish_client(tls, alpn)
}

fn finish_client(
    mut tls: rustls::ClientConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, rustls::Error> {
    tls.alpn_protocols = alpn;
    crypto::ClientConfig::new(Arc::new(tls))
        .map(|config| ClientConfig::new(Arc::new(config)))
        .ok_or_else(|| rustls::Error::General("QUIC client encryption unavailable".into()))
}

/// Configure a TLS 1.3 QUIC server and generate its address-token key.
///
/// # Errors
/// Returns an error if the key, certificate chain, provider or OS
/// random number generator is unavailable or rejects the configuration.
pub fn server_config(
    alpn: Vec<Vec<u8>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(crypto::tls_provider());
    let mut secret = zeroize::Zeroizing::new([0; 32]);
    provider.secure_random.fill(&mut *secret).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
    let tokens = crypto::TokenKey::new(&provider, &secret).map_err(|err| {
        rustls::Error::General(alloc::format!("QUIC address token encryption: {err}"))
    })?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = alpn;
    crypto::ServerConfig::new(Arc::new(tls))
        .map(|config| ServerConfig::new(Arc::new(config), Arc::new(tokens)))
        .ok_or_else(|| rustls::Error::General("QUIC server encryption unavailable".into()))
}

#[cfg(all(test, not(miri)))]
#[path = "../tests/unit/portable/quic/provider.rs"]
mod provider_tests;

/// One packet and the unconsumed channel bytes.
pub type DecodedFrame<'a> = (&'a [u8], &'a [u8]);

/// Maximum payload bytes in one versioned carrier segment.
pub const SEGMENT_PAYLOAD_LIMIT: usize = 1184;
/// Versioned carrier segment header bytes.
pub const SEGMENT_HEADER_LEN: usize = 16;

/// One complete record decoded from a versioned carrier segment.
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
    /// Rejects an empty record, an oversized record or segment, and ranges
    /// outside the record.
    pub fn new(
        id: u32,
        offset: u16,
        total: u16,
        payload: &[u8],
    ) -> Result<Self, crate::error::Error> {
        let invalid = || crate::error::Error::new(crate::error::ErrorKind::InvalidInput);
        let total_usize = usize::from(total);
        let offset_usize = usize::from(offset);
        if !(1..=PACKET_LIMIT).contains(&total_usize)
            || payload.is_empty()
            || payload.len() > SEGMENT_PAYLOAD_LIMIT
            || offset_usize.checked_add(payload.len()).is_none_or(|end| end > total_usize)
        {
            return Err(invalid());
        }
        let mut bytes = [0; PACKET_LIMIT];
        *bytes.first_mut().ok_or_else(invalid)? = 0x43;
        *bytes.get_mut(1).ok_or_else(invalid)? = 1;
        bytes.get_mut(4..8).ok_or_else(invalid)?.copy_from_slice(&id.to_be_bytes());
        bytes.get_mut(8..10).ok_or_else(invalid)?.copy_from_slice(&offset.to_be_bytes());
        bytes.get_mut(10..12).ok_or_else(invalid)?.copy_from_slice(&total.to_be_bytes());
        let payload_len = u16::try_from(payload.len()).map_err(|_| invalid())?;
        bytes.get_mut(12..14).ok_or_else(invalid)?.copy_from_slice(&payload_len.to_be_bytes());
        let end = SEGMENT_HEADER_LEN.checked_add(payload.len()).ok_or_else(invalid)?;
        bytes.get_mut(SEGMENT_HEADER_LEN..end).ok_or_else(invalid)?.copy_from_slice(payload);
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
    /// Rejects unknown versions, invalid lengths and ranges outside the record.
    pub fn decode(input: &[u8]) -> Result<DecodedSegment<'_>, crate::error::Error> {
        let invalid = || crate::error::Error::new(crate::error::ErrorKind::InvalidInput);
        if input.len() < SEGMENT_HEADER_LEN
            || input.first() != Some(&0x43)
            || input.get(1) != Some(&1)
            || input.get(2) != Some(&0)
            || input.get(3) != Some(&0)
            || input.len() > PACKET_LIMIT
            || input.get(14..16) != Some(&[0, 0])
        {
            return Err(invalid());
        }
        let id = u32::from_be_bytes(
            input.get(4..8).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?,
        );
        let offset = u16::from_be_bytes(
            input.get(8..10).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?,
        );
        let total = u16::from_be_bytes(
            input.get(10..12).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?,
        );
        let payload_len = u16::from_be_bytes(
            input.get(12..14).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?,
        );
        let payload_len_usize = usize::from(payload_len);
        if payload_len_usize == 0
            || payload_len_usize > SEGMENT_PAYLOAD_LIMIT
            || input.len() != SEGMENT_HEADER_LEN + payload_len_usize
        {
            return Err(invalid());
        }
        let offset_usize = usize::from(offset);
        let total_usize = usize::from(total);
        if !(1..=PACKET_LIMIT).contains(&total_usize)
            || offset_usize.checked_add(payload_len_usize).is_none_or(|end| end > total_usize)
        {
            return Err(invalid());
        }
        Ok(DecodedSegment {
            id,
            offset,
            total,
            payload: input.get(SEGMENT_HEADER_LEN..).ok_or_else(invalid)?,
        })
    }
}

/// Maximum in-flight records in a peer's bounded reassembler.
pub const REASSEMBLER_RECORD_LIMIT: usize = 4;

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
    id: Option<u32>,
    total: u16,
    received: usize,
    expires: Option<Instant>,
    bytes: [u8; PACKET_LIMIT],
    coverage: [bool; PACKET_LIMIT],
}

impl RecordSlot {
    const fn clear(&mut self) {
        *self = Self {
            id: None,
            total: 0,
            received: 0,
            expires: None,
            bytes: [0; PACKET_LIMIT],
            coverage: [false; PACKET_LIMIT],
        };
    }

    fn merge(&mut self, record_index: usize, byte: u8) -> Result<(), crate::error::Error> {
        let covered = self.coverage.get(record_index).copied().unwrap_or(false);
        if covered {
            if self.bytes.get(record_index).copied() != Some(byte) {
                return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
            }
            return Ok(());
        }
        *self
            .bytes
            .get_mut(record_index)
            .ok_or_else(|| crate::error::Error::new(crate::error::ErrorKind::InvalidInput))? = byte;
        *self
            .coverage
            .get_mut(record_index)
            .ok_or_else(|| crate::error::Error::new(crate::error::ErrorKind::InvalidInput))? = true;
        self.received = self.received.saturating_add(1);
        Ok(())
    }
}

impl Default for RecordSlot {
    fn default() -> Self {
        Self {
            id: None,
            total: 0,
            received: 0,
            expires: None,
            bytes: [0; PACKET_LIMIT],
            coverage: [false; PACKET_LIMIT],
        }
    }
}

/// Bounded per-peer reassembly state for versioned carrier segments.
#[derive(Debug)]
pub struct Reassembler {
    ttl: Duration,
    slots: [RecordSlot; REASSEMBLER_RECORD_LIMIT],
}

impl Reassembler {
    /// Reserve fixed state for four records.
    ///
    /// # Errors
    /// Rejects a zero expiry duration.
    pub fn try_new(ttl: Duration) -> Result<Self, crate::error::Error> {
        if ttl.is_zero() {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        }
        Ok(Self { ttl, slots: core::array::from_fn(|_| RecordSlot::default()) })
    }

    /// Add one validated segment and return a record once complete.
    ///
    /// # Errors
    /// Rejects conflicting overlap or total length, and reports `Busy`
    /// when all four record slots are occupied.
    pub fn push(
        &mut self,
        now: Instant,
        segment: &DecodedSegment<'_>,
    ) -> Result<Option<Reassembled>, crate::error::Error> {
        for slot in &mut self.slots {
            if let Some(expires) = slot.expires
                && now.checked_duration_since(expires).is_some_and(|elapsed| elapsed >= self.ttl)
            {
                slot.clear();
            }
        }

        let offset = usize::from(segment.offset);
        let end = offset
            .checked_add(segment.payload.len())
            .ok_or_else(|| crate::error::Error::new(crate::error::ErrorKind::InvalidInput))?;
        let total = usize::from(segment.total);
        if !(1..=PACKET_LIMIT).contains(&total) || end > total {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        }
        let slot_index = self
            .slots
            .iter()
            .position(|slot| slot.id == Some(segment.id))
            .or_else(|| self.slots.iter().position(|slot| slot.id.is_none()));
        let Some(slot_index) = slot_index else {
            return Err(crate::error::Error::new(crate::error::ErrorKind::Busy));
        };
        let slot = self
            .slots
            .get_mut(slot_index)
            .ok_or_else(|| crate::error::Error::new(crate::error::ErrorKind::InvalidInput))?;

        if let Some(id) = slot.id {
            if id == segment.id && usize::from(slot.total) != total {
                return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
            }
        } else {
            slot.id = Some(segment.id);
            slot.total = segment.total;
            slot.expires =
                Some(now.checked_add(self.ttl).ok_or_else(|| {
                    crate::error::Error::new(crate::error::ErrorKind::InvalidInput)
                })?);
        }

        for (index, byte) in segment.payload.iter().copied().enumerate() {
            let record_index = offset
                .checked_add(index)
                .ok_or_else(|| crate::error::Error::new(crate::error::ErrorKind::InvalidInput))?;
            if record_index >= total {
                return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
            }
            slot.merge(record_index, byte)?;
        }

        if slot.received != total {
            return Ok(None);
        }
        let reassembled = Reassembled { bytes: slot.bytes, len: segment.total };
        slot.clear();
        Ok(Some(reassembled))
    }
}

/// A length-prefixed QUIC packet for ordered byte channels such as pipes.
/// Keep the frame and a write offset until all bytes have been accepted.
/// A partial write followed by permanent failure requires closing the path.
#[derive(Debug)]
pub struct Frame {
    bytes: [u8; PACKET_LIMIT + 2],
    len: usize,
}

impl Frame {
    /// Copy an outbound packet, including its two-byte network-order length.
    ///
    /// # Errors
    /// Rejects empty packets and packets above the carrier limit.
    pub fn new(packet: &[u8]) -> Result<Self, crate::error::Error> {
        let invalid = || crate::error::Error::new(crate::error::ErrorKind::InvalidInput);
        let len = u16::try_from(packet.len()).map_err(|_| invalid())?;
        if len == 0 || packet.len() > PACKET_LIMIT {
            return Err(invalid());
        }
        let mut bytes = [0; PACKET_LIMIT + 2];
        let (header, payload) = bytes.split_at_mut(2);
        header.copy_from_slice(&len.to_be_bytes());
        payload.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
        Ok(Self { bytes, len: packet.len().checked_add(2).ok_or_else(invalid)? })
    }

    /// The complete wire frame.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    /// Parse one packet and return the remaining stream bytes.
    /// On incomplete input retain all bytes and append the next read.
    /// EOF with buffered bytes means the channel truncated a packet.
    ///
    /// # Errors
    /// Close the path on an invalid length. Resynchronization is ambiguous.
    pub fn decode(input: &[u8]) -> Result<Option<DecodedFrame<'_>>, crate::error::Error> {
        let [a, b, body @ ..] = input else { return Ok(None) };
        let len = usize::from(u16::from_be_bytes([*a, *b]));
        if !(1..=PACKET_LIMIT).contains(&len) {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        }
        Ok(body.split_at_checked(len))
    }
}

#[cfg(all(test, not(miri)))]
mod reassembly_tests {
    #![expect(
        clippy::expect_used,
        reason = "fixed reassembly fixtures use only valid inputs and assert expected outcomes"
    )]

    use super::*;

    fn reassemble_fixture(len: usize, fragment_len: usize) -> Reassembled {
        let mut reassembler = Reassembler::try_new(Duration::from_secs(1)).expect("valid expiry");
        let now = Instant::now();
        let record = vec![0x5a; len];
        let mut result = None;
        for (offset, payload) in record.chunks(fragment_len).enumerate() {
            let offset =
                u16::try_from(offset.saturating_mul(fragment_len)).expect("fixture offset");
            let total = u16::try_from(len).expect("fixture length");
            let segment = Segment::new(42, offset, total, payload).expect("valid segment");
            let decoded = Segment::decode(segment.as_bytes()).expect("valid segment");
            result = reassembler.push(now, &decoded).expect("bounded reassembly");
        }
        result.expect("complete record")
    }

    #[test]
    fn segment_round_trips_versioned_payload() {
        let encoded = Segment::new(7, 64, 128, &[0xa5; 64]).expect("valid segment");
        let decoded = Segment::decode(encoded.as_bytes()).expect("valid encoded segment");
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.offset, 64);
        assert_eq!(decoded.total, 128);
        assert_eq!(decoded.payload, &[0xa5; 64]);
    }

    #[test]
    fn reassembles_sizes_8_64_and_1200() {
        for (len, fragment_len) in [(8_usize, 8_usize), (64, 64), (1200, 1184)] {
            let result = reassemble_fixture(len, fragment_len);
            assert_eq!(result.as_bytes(), vec![0x5a; len]);
        }
    }

    #[test]
    fn duplicates_are_once_and_conflicts_are_refused() {
        let mut reassembler = Reassembler::try_new(Duration::from_secs(1)).expect("valid expiry");
        let now = Instant::now();
        let first = Segment::new(12, 0, 8, &[1; 4]).expect("valid segment");
        let first = Segment::decode(first.as_bytes()).expect("valid segment");
        assert!(reassembler.push(now, &first).expect("partial").is_none());
        assert!(reassembler.push(now, &first).expect("duplicate").is_none());
        let overlap = Segment::new(12, 2, 8, &[2; 4]).expect("valid segment");
        let overlap = Segment::decode(overlap.as_bytes()).expect("valid segment");
        assert_eq!(
            reassembler.push(now, &overlap).expect_err("conflict").kind(),
            crate::error::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn expired_slots_reuse_and_full_slots_report_busy() {
        let mut reassembler = Reassembler::try_new(Duration::from_secs(1)).expect("valid expiry");
        let now = Instant::now();
        for id in 1..=REASSEMBLER_RECORD_LIMIT {
            let id = u32::try_from(id).expect("fixture id");
            let segment = Segment::new(id, 0, 8, &[1; 4]).expect("valid segment");
            let decoded = Segment::decode(segment.as_bytes()).expect("valid segment");
            assert!(reassembler.push(now, &decoded).expect("slot").is_none());
        }
        let segment = Segment::new(99, 0, 8, &[1; 8]).expect("valid segment");
        let decoded = Segment::decode(segment.as_bytes()).expect("valid segment");
        assert_eq!(
            reassembler.push(now, &decoded).expect_err("full").kind(),
            crate::error::ErrorKind::Busy
        );

        let later = now.checked_add(Duration::from_secs(2)).expect("test deadline");
        assert!(reassembler.push(later, &decoded).expect("expired slot").is_some());
    }
}
