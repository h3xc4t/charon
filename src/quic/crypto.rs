//! `quinn_proto::crypto` over `rustls::quic`.
//!
//! quinn-proto ships this glue only with `ring` or `aws-lc-rs`. Here every
//! primitive comes from the rustls `CryptoProvider` that the caller's TLS
//! configuration carries (system OpenSSL through `rustls-openssl` on Linux
//! and FreeBSD). Endpoint Retry integrity, stateless reset and address
//! validation use shared Charon crypto. Only QUIC version 1 (RFC 9000) is accepted.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use bytes::BytesMut;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, KeyPair, Keys, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::quic::{self as tls, KeyChange, Secrets, Suite, Version};
use rustls::{CipherSuite, Tls13CipherSuite};
use subtle::ConstantTimeEq as _;

use crate::crypto::{
    AEAD_MAX_PLAINTEXT_LEN, AeadAlgorithm, AeadKey, KdfAlgorithm, KdfKey, KdfParams, MacAlgorithm,
    MacKey, aead_open_in_place, aead_seal, aead_seal_in_place, kdf_derive, mac_into, mac_verify,
};
use crate::error::{Error, ErrorKind};

/// QUIC version 1, the only version accepted.
const QUIC_V1: u32 = 1;

/// RFC 9001 §5.8 Retry integrity key for QUIC version 1.
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
/// RFC 9001 §5.8 Retry integrity nonce for QUIC version 1.
const RETRY_NONCE: [u8; 12] =
    [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
/// AES-GCM tag bytes.
const TAG_LEN: usize = 16;
/// HMAC-SHA256 output bytes.
const HMAC_LEN: usize = 32;

/// quinn-proto's crypto traits return no errors for these steps, and each
/// input was checked when its configuration or key was built.
#[cold]
#[expect(clippy::panic, reason = "quinn-proto gives these crypto steps no error path")]
fn crypto_step_failed(step: &str) -> ! {
    panic!("QUIC {step} failed after its inputs were validated")
}

/// The operating system's crypto library as a rustls provider: the system
/// OpenSSL through `rustls-openssl` on Linux and FreeBSD, Charon's own
/// assembly over the OS primitives elsewhere.
pub(crate) fn os_provider() -> CryptoProvider {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    return rustls_openssl::default_provider();
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    return super::provider::provider();
}

fn accept_version(version: u32) -> Result<Version, UnsupportedVersion> {
    (version == QUIC_V1).then_some(Version::V1).ok_or(UnsupportedVersion)
}

const fn tls_side(side: Side) -> rustls::Side {
    match side {
        Side::Client => rustls::Side::Client,
        Side::Server => rustls::Side::Server,
    }
}

/// The provider's TLS 1.3 suites that QUIC needs whatever the peer
/// negotiates.
#[derive(Clone, Copy)]
struct Suites {
    /// AES-128-GCM-SHA256: Initial packet keys and their HKDF.
    initial: Suite,
}

impl Suites {
    fn find(provider: &CryptoProvider, id: CipherSuite) -> Option<&'static Tls13CipherSuite> {
        provider.cipher_suites.iter().find_map(|suite| {
            suite.tls13().filter(|tls13| tls13.common.suite == id && tls13.quic.is_some())
        })
    }

    fn from_provider(provider: &CryptoProvider) -> Option<Self> {
        Self::find(provider, CipherSuite::TLS13_AES_256_GCM_SHA384)?;
        Some(Self {
            initial: Self::find(provider, CipherSuite::TLS13_AES_128_GCM_SHA256)?.quic_suite()?,
        })
    }
}

/// RFC 9001 §5.8: AES-128-GCM over the Retry pseudo-packet with the fixed
/// key and nonce and an empty plaintext.
fn retry_tag(orig_dst_cid: &ConnectionId, parts: &[&[u8]]) -> Option<[u8; TAG_LEN]> {
    let len = parts
        .iter()
        .try_fold(orig_dst_cid.len().checked_add(1)?, |len, part| len.checked_add(part.len()))?;
    let mut aad = crate::fallible::vec(len).ok()?;
    aad.push(u8::try_from(orig_dst_cid.len()).ok()?);
    aad.extend_from_slice(orig_dst_cid);
    for part in parts {
        aad.extend_from_slice(part);
    }
    let key = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &RETRY_KEY).ok()?;
    let mut tag = [0; TAG_LEN];
    aead_seal(&key, &RETRY_NONCE, &aad, &[], &mut tag).ok()?;
    Some(tag)
}

struct HeaderKey(Box<dyn tls::HeaderProtectionKey>);

struct PacketKey(Box<dyn tls::PacketKey>);

#[expect(
    clippy::disallowed_methods,
    reason = "quinn-proto's `Keys` holds boxes and its callers give no error channel"
)]
fn keys(keys: tls::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(HeaderKey(keys.local.header)),
            remote: Box::new(HeaderKey(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(PacketKey(keys.local.packet)),
            remote: Box::new(PacketKey(keys.remote.packet)),
        },
    }
}

impl HeaderKey {
    /// quinn-proto passes the packet with a four-byte packet number field at
    /// `pn_offset`, followed by at least one sample.
    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let sample_len = self.0.sample_len();
        let Some(sample_at) = pn_offset.checked_add(4) else { crypto_step_failed("header layout") };
        let Some((header, rest)) = packet.split_at_mut_checked(sample_at) else {
            crypto_step_failed("header layout")
        };
        let Some(sample) = rest.get(..sample_len) else { crypto_step_failed("header layout") };
        let Some((first, number)) = header.split_first_mut() else {
            crypto_step_failed("header layout")
        };
        // The first byte's low bits say how many packet number bytes follow;
        // the key masks at most four of them.
        let Some(number) = pn_offset.checked_sub(1).and_then(|start| number.get_mut(start..))
        else {
            crypto_step_failed("header layout")
        };
        let result = if encrypt {
            self.0.encrypt_in_place(sample, first, number)
        } else {
            self.0.decrypt_in_place(sample, first, number)
        };
        if result.is_err() {
            crypto_step_failed("header protection");
        }
    }
}

impl crypto::HeaderKey for HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

impl crypto::PacketKey for PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let Some((header, rest)) = buf.split_at_mut_checked(header_len) else {
            crypto_step_failed("packet layout")
        };
        let Some(payload_len) = rest.len().checked_sub(self.0.tag_len()) else {
            crypto_step_failed("packet layout")
        };
        let (payload, tag) = rest.split_at_mut(payload_len);
        let Ok(sealed) = self.0.encrypt_in_place(packet, header, payload) else {
            crypto_step_failed("packet protection")
        };
        tag.copy_from_slice(sealed.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let Ok(plain) = self.0.decrypt_in_place(packet, header, payload) else {
            zeroize::Zeroize::zeroize(&mut payload[..]);
            return Err(CryptoError);
        };
        let len = plain.len();
        payload.truncate(len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// ALPN and SNI once the first handshake flight is read, as the
/// `Box<dyn Any>` from `Connection::handshake_data`.
#[derive(Debug)]
pub struct HandshakeData {
    /// The negotiated application protocol.
    pub protocol: Option<Vec<u8>>,
    /// The server name the client sent; always `None` on the client.
    pub server_name: Option<String>,
}

struct Session {
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: tls::Connection,
    suites: Suites,
}

impl Session {
    const fn side(&self) -> Side {
        match self.inner {
            tls::Connection::Client(_) => Side::Client,
            tls::Connection::Server(_) => Side::Server,
        }
    }

    fn server_name(&self) -> Option<&str> {
        match &self.inner {
            tls::Connection::Client(_) => None,
            tls::Connection::Server(server) => server.server_name(),
        }
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys(self.suites.initial.keys(dst_cid, tls_side(side), Version::V1))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.got_handshake_data.then(|| -> Box<dyn Any> {
            Box::new(HandshakeData {
                protocol: self.inner.alpn_protocol().map(<[u8]>::to_vec),
                server_name: self.server_name().map(str::to_string),
            })
        })
    }

    /// The peer's chain as `Vec<CertificateDer<'static>>`.
    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|chain| -> Box<dyn Any> {
            Box::new(
                chain
                    .iter()
                    .map(|cert| cert.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((Box::new(HeaderKey(keys.header)), Box::new(PacketKey(keys.packet))))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.inner {
            tls::Connection::Client(client) => Some(client.is_early_data_accepted()),
            tls::Connection::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    #[expect(
        deprecated,
        reason = "quinn-proto passes CRYPTO frames without their packet number space"
    )]
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if let Err(error) = self.inner.read_hs(buf) {
            let code = self.inner.alert().map_or(TransportErrorCode::PROTOCOL_VIOLATION, |alert| {
                TransportErrorCode::crypto(alert.into())
            });
            return Err(TransportError {
                code,
                frame: None,
                reason: format!("TLS error: {error}"),
            });
        }
        if self.got_handshake_data {
            return Ok(false);
        }
        // rustls has no event for a ClientHello arriving or ALPN completing.
        self.got_handshake_data = self.inner.alpn_protocol().is_some()
            || self.server_name().is_some()
            || !self.inner.is_handshaking();
        Ok(self.got_handshake_data)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(mut bytes) = self.inner.quic_transport_parameters() else {
            return Ok(None);
        };
        Ok(Some(TransportParameters::read(self.side(), &mut bytes)?))
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let current = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(keys(current))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(KeyPair {
            local: Box::new(PacketKey(keys.local)),
            remote: Box::new(PacketKey(keys.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(split) = payload.len().checked_sub(TAG_LEN) else {
            return false;
        };
        let (body, tag) = payload.split_at(split);
        retry_tag(orig_dst_cid, &[header, body]).is_some_and(|expected| expected.ct_eq(tag).into())
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map(drop)
            .map_err(|_| ExportKeyingMaterialError)
    }
}

fn encode(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

/// A QUIC client's TLS configuration.
pub(crate) struct ClientConfig {
    inner: Arc<rustls::ClientConfig>,
    suites: Suites,
}

impl core::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConfig").finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// `None` when the configuration's provider lacks QUIC keys for
    /// TLS 1.3 AES-128-GCM or AES-256-GCM.
    pub(crate) fn new(inner: Arc<rustls::ClientConfig>) -> Option<Self> {
        let suites = Suites::from_provider(inner.crypto_provider())?;
        Some(Self { inner, suites })
    }
}

impl crypto::ClientConfig for ClientConfig {
    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `ConnectError` has no out-of-memory variant"
    )]
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let version = accept_version(version)?;
        let invalid = || ConnectError::InvalidServerName(server_name.to_string());
        let name = ServerName::try_from(server_name).map_err(|_| invalid())?.to_owned();
        // rustls refuses only a configuration without TLS 1.3.
        let client =
            tls::ClientConnection::new(Arc::clone(&self.inner), version, name, encode(params))
                .map_err(|_| invalid())?;
        Ok(Box::new(Session {
            got_handshake_data: false,
            next_secrets: None,
            inner: tls::Connection::Client(client),
            suites: self.suites,
        }))
    }
}

/// A QUIC server's TLS configuration.
pub(crate) struct ServerConfig {
    inner: Arc<rustls::ServerConfig>,
    suites: Suites,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig").finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// `None` when the provider lacks the QUIC suites, TLS 1.3 is off, or
    /// the early-data limit is one QUIC forbids (only 0 or `u32::MAX`).
    pub(crate) fn new(inner: Arc<rustls::ServerConfig>) -> Option<Self> {
        if !matches!(inner.max_early_data_size, 0 | u32::MAX) {
            return None;
        }
        let suites = Suites::from_provider(inner.crypto_provider())?;
        // Built once so `start_session`, which cannot fail, never refuses.
        tls::ServerConnection::new(Arc::clone(&inner), Version::V1, Vec::new()).ok()?;
        Some(Self { inner, suites })
    }
}

impl crypto::ServerConfig for ServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        accept_version(version)?;
        Ok(keys(self.suites.initial.keys(dst_cid, rustls::Side::Server, Version::V1)))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        retry_tag(orig_dst_cid, &[packet]).unwrap_or_else(|| crypto_step_failed("Retry tag"))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // quinn-proto starts a session only after `initial_keys` accepted
        // the version.
        let Ok(server) =
            tls::ServerConnection::new(Arc::clone(&self.inner), Version::V1, encode(params))
        else {
            crypto_step_failed("server session")
        };
        Box::new(Session {
            got_handshake_data: false,
            next_secrets: None,
            inner: tls::Connection::Server(server),
            suites: self.suites,
        })
    }
}

/// HMAC-SHA256 through Charon crypto, for stateless reset tokens.
pub(crate) struct HmacKey {
    key: MacKey,
}

impl core::fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacKey").finish_non_exhaustive()
    }
}

impl HmacKey {
    /// `secret` is 32 random bytes the endpoint keeps private.
    pub(crate) fn new(provider: &CryptoProvider, secret: &[u8; HMAC_LEN]) -> Result<Self, Error> {
        Suites::find(provider, CipherSuite::TLS13_AES_128_GCM_SHA256)
            .ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok(Self { key: MacKey::from_slice(MacAlgorithm::HmacSha256, secret)? })
    }
}

impl crypto::HmacKey for HmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        if mac_into(&self.key, data, signature_out).is_err() {
            crypto_step_failed("HMAC layout");
        }
    }

    fn signature_len(&self) -> usize {
        HMAC_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        mac_verify(&self.key, data, signature).map_err(|_| CryptoError)
    }
}

/// Address-validation token keys: HKDF-SHA256 from a master secret, then
/// AES-256-GCM with a zero nonce. Each token's random bytes give it its
/// own key, so the nonce never repeats under one key.
pub(crate) struct TokenKey {
    secret: KdfKey,
}

impl core::fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenKey").finish_non_exhaustive()
    }
}

impl TokenKey {
    /// `secret` is 32 random bytes the server keeps private.
    pub(crate) fn new(provider: &CryptoProvider, secret: &[u8; 32]) -> Result<Self, Error> {
        Suites::from_provider(provider).ok_or(Error::new(ErrorKind::Unsupported))?;
        Ok(Self { secret: KdfKey::from_slice(KdfAlgorithm::HkdfSha256, secret)? })
    }
}

impl crypto::HandshakeTokenKey for TokenKey {
    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's `crypto` trait returns `Box<dyn …>` with no error channel"
    )]
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn crypto::AeadKey> {
        let Ok(params) = KdfParams::new(&[], random_bytes, 32) else {
            crypto_step_failed("token key parameters")
        };
        let mut key = zeroize::Zeroizing::new([0_u8; 32]);
        if kdf_derive(&self.secret, &params, &mut *key).is_err() {
            crypto_step_failed("token key derivation");
        }
        let Ok(key) = AeadKey::from_slice(AeadAlgorithm::Aes256Gcm, &*key) else {
            crypto_step_failed("token key")
        };
        Box::new(TokenAead(key))
    }
}

/// AES-256-GCM with a zero nonce. Each token has its own derived key.
struct TokenAead(AeadKey);

impl crypto::AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        if data.len() > AEAD_MAX_PLAINTEXT_LEN {
            return Err(CryptoError);
        }
        data.try_reserve_exact(TAG_LEN).map_err(|_| CryptoError)?;
        let tag = aead_seal_in_place(&self.0, &[0; 12], additional_data, data)
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let len = data.len().checked_sub(TAG_LEN).ok_or(CryptoError)?;
        if len > AEAD_MAX_PLAINTEXT_LEN {
            return Err(CryptoError);
        }
        let (body, tag) = data.split_at_mut(len);
        let tag = (&*tag).try_into().map_err(|_| CryptoError)?;
        aead_open_in_place(&self.0, &[0; 12], additional_data, body, tag)
            .map_err(|_| CryptoError)?;
        Ok(body)
    }
}

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../../tests/unit/portable/quic/crypto.rs"]
mod tests;
