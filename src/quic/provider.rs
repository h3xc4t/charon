//! A rustls [`CryptoProvider`] assembled from the operating system's crypto
//! primitives on targets without a maintained provider crate (Windows CNG,
//! macOS CryptoKit, `CommonCrypto` and `Security.framework`).
//!
//! This module holds every piece that is not an OS call: suites, QUIC
//! packet and header keys, key-exchange groups, signature tables and the
//! key loader. The OS module behind `os` supplies hash, HMAC, AES-GCM, one
//! AES block, ECDH, signature checks, signing and randomness, and nothing
//! else. HKDF is rustls's [`HkdfUsingHmac`] over the OS HMAC.
//!
//! TLS 1.3 only, for QUIC version 1: QUIC carries no TLS records, so the
//! record encrypter and decrypter refuse every call.

use alloc::sync::Arc;
use core::fmt;

use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm,
    UnsupportedOperationError,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider,
    SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac,
};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, alg_id};
use rustls::sign::{Signer, SigningKey};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, Error, NamedGroup, SignatureAlgorithm, SignatureScheme,
    SupportedCipherSuite, Tls13CipherSuite, quic,
};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use crate::sys::unix::apple_crypto as os;
#[cfg(windows)]
use crate::sys::windows::cng as os;

/// A failed OS crypto call: the step and the raw status, when one exists.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OsFailure {
    pub(crate) step: &'static str,
    pub(crate) code: i32,
}

impl OsFailure {
    /// The failure for a refused allocation; `code` is 0, as no OS call ran.
    pub(crate) const OUT_OF_MEMORY: Self = Self { step: "buffer allocation", code: 0 };
}

/// `len` zero bytes, allocated fallibly.
pub(crate) fn zeroed(len: usize) -> Result<Vec<u8>, OsFailure> {
    let mut out = crate::fallible::vec(len).map_err(|_| OsFailure::OUT_OF_MEMORY)?;
    out.resize(len, 0);
    Ok(out)
}

/// A copy of `src`, allocated fallibly.
pub(crate) fn copy<T: Clone>(src: &[T]) -> Result<Vec<T>, OsFailure> {
    crate::fallible::to_vec(src).map_err(|_| OsFailure::OUT_OF_MEMORY)
}

impl fmt::Display for OsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed (status {:#010x})", self.step, self.code)
    }
}

impl From<OsFailure> for Error {
    fn from(failure: OsFailure) -> Self {
        Self::General(failure.to_string())
    }
}

/// rustls gives these calls no error path; their inputs (key lengths, digest
/// sizes) are fixed by the suite.
#[cold]
#[expect(clippy::panic, reason = "rustls gives these OS calls no error path")]
fn os_call_failed(failure: OsFailure) -> ! {
    panic!("OS crypto call failed on suite-sized input: {failure}")
}

/// SHA-2 digests the provider uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// NIST curves for key exchange and ECDSA.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Curve {
    P256,
    P384,
}

/// Key-exchange groups.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Group {
    P256,
    P384,
    X25519,
}

/// A signature check the OS performs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VerifyKind {
    Ecdsa(Curve, Digest),
    RsaPss(Digest),
    RsaPkcs1(Digest),
}

/// A signature the OS makes with a loaded private key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SignKind {
    Ecdsa(Digest),
    RsaPss(Digest),
}

// Hashes.

struct Hash(Digest);

static SHA256: Hash = Hash(Digest::Sha256);
static SHA384: Hash = Hash(Digest::Sha384);

impl hash::Hash for Hash {
    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn start(&self) -> Box<dyn hash::Context> {
        let state = os::HashState::new(self.0).unwrap_or_else(|failure| os_call_failed(failure));
        Box::new(HashContext { digest: self.0, state })
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        let mut out = [0_u8; 64];
        let out = out.get_mut(..self.0.len()).unwrap_or_default();
        os::digest(self.0, data, out).unwrap_or_else(|failure| os_call_failed(failure));
        hash::Output::new(out)
    }

    fn output_len(&self) -> usize {
        self.0.len()
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        match self.0 {
            Digest::Sha256 => hash::HashAlgorithm::SHA256,
            Digest::Sha384 => hash::HashAlgorithm::SHA384,
            Digest::Sha512 => hash::HashAlgorithm::SHA512,
        }
    }
}

struct HashContext {
    digest: Digest,
    state: os::HashState,
}

impl HashContext {
    fn finish_state(digest: Digest, state: os::HashState) -> hash::Output {
        let mut out = [0_u8; 64];
        let out = out.get_mut(..digest.len()).unwrap_or_default();
        state.finish(out).unwrap_or_else(|failure| os_call_failed(failure));
        hash::Output::new(out)
    }
}

impl hash::Context for HashContext {
    fn fork_finish(&self) -> hash::Output {
        let copy = self.state.fork().unwrap_or_else(|failure| os_call_failed(failure));
        Self::finish_state(self.digest, copy)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn fork(&self) -> Box<dyn hash::Context> {
        let state = self.state.fork().unwrap_or_else(|failure| os_call_failed(failure));
        Box::new(Self { digest: self.digest, state })
    }

    fn finish(self: Box<Self>) -> hash::Output {
        Self::finish_state(self.digest, self.state)
    }

    fn update(&mut self, data: &[u8]) {
        self.state.update(data).unwrap_or_else(|failure| os_call_failed(failure));
    }
}

// HMAC and HKDF.

struct Hmac(Digest);

static HMAC_SHA256: Hmac = Hmac(Digest::Sha256);
static HMAC_SHA384: Hmac = Hmac(Digest::Sha384);

impl hmac::Hmac for Hmac {
    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        Box::new(HmacKey { digest: self.0, key: Zeroizing::new(key.to_vec()) })
    }

    fn hash_output_len(&self) -> usize {
        self.0.len()
    }
}

struct HmacKey {
    digest: Digest,
    key: Zeroizing<Vec<u8>>,
}

impl hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut parts: Vec<&[u8]> = crate::fallible::vec(middle.len().saturating_add(2))
            .unwrap_or_else(|_| os_call_failed(OsFailure::OUT_OF_MEMORY));
        parts.push(first);
        parts.extend(middle.iter().copied());
        parts.push(last);
        let mut out = Zeroizing::new([0_u8; 64]);
        let out = out.get_mut(..self.digest.len()).unwrap_or_default();
        os::hmac(self.digest, &self.key, &parts, out)
            .unwrap_or_else(|failure| os_call_failed(failure));
        hmac::Tag::new(out)
    }

    fn tag_len(&self) -> usize {
        self.digest.len()
    }
}

static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256);
static HKDF_SHA384: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA384);

// AEAD.

const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// AES-GCM with a 128- or 256-bit key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Aead {
    Aes128Gcm,
    Aes256Gcm,
}

impl Aead {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }
}

/// QUIC carries no TLS records, so the record path refuses every call.
struct NoRecords;

impl MessageEncrypter for NoRecords {
    fn encrypt(
        &mut self,
        _msg: OutboundPlainMessage<'_>,
        _seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        Err(Error::General("TLS records are not used over QUIC".into()))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len.saturating_add(1 + TAG_LEN)
    }
}

impl MessageDecrypter for NoRecords {
    fn decrypt<'a>(
        &mut self,
        _msg: InboundOpaqueMessage<'a>,
        _seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        Err(Error::General("TLS records are not used over QUIC".into()))
    }
}

impl Tls13AeadAlgorithm for Aead {
    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn encrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(NoRecords)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn decrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(NoRecords)
    }

    fn key_len(&self) -> usize {
        Aead::key_len(*self)
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self {
            Self::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            Self::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
        })
    }
}

// QUIC keys.

/// RFC 9001 §5.4.2: header protection samples 16 bytes.
const SAMPLE_LEN: usize = 16;

struct QuicAlgorithm {
    aead: Aead,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl quic::Algorithm for QuicAlgorithm {
    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let gcm = os::GcmKey::new(key.as_ref()).unwrap_or_else(|failure| os_call_failed(failure));
        Box::new(PacketKey {
            gcm,
            iv,
            confidentiality_limit: self.confidentiality_limit,
            integrity_limit: self.integrity_limit,
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let block =
            os::BlockKey::new(key.as_ref()).unwrap_or_else(|failure| os_call_failed(failure));
        Box::new(HeaderKey(block))
    }

    fn aead_key_len(&self) -> usize {
        self.aead.key_len()
    }
}

struct PacketKey {
    gcm: os::GcmKey,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let nonce = Nonce::new(&self.iv, packet_number).0;
        let mut tag = [0_u8; TAG_LEN];
        self.gcm.seal(&nonce, header, payload, &mut tag)?;
        Ok(quic::Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let Some(body_len) = payload.len().checked_sub(TAG_LEN) else {
            return Err(Error::DecryptError);
        };
        let (body, tag) = payload.split_at_mut(body_len);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::DecryptError)?;
        let nonce = Nonce::new(&self.iv, packet_number).0;
        self.gcm.open(&nonce, header, body, tag).map_err(|_| Error::DecryptError)?;
        payload.get(..body_len).ok_or(Error::DecryptError)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

struct HeaderKey(os::BlockKey);

impl HeaderKey {
    /// RFC 9001 §5.4.3: the mask is AES-ECB of the sample.
    fn mask(&self, sample: &[u8]) -> Result<[u8; SAMPLE_LEN], Error> {
        let block: &[u8; SAMPLE_LEN] = sample
            .try_into()
            .map_err(|_| Error::General("QUIC header sample must be 16 bytes".into()))?;
        Ok(self.0.encrypt(block)?)
    }

    /// RFC 9001 §5.4.1: XOR the low bits of the first byte and up to four
    /// packet-number bytes. `pn_len_from` reads the packet-number length
    /// from the first byte before (encrypt) or after (decrypt) unmasking.
    fn apply(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        unmasked_len: bool,
    ) -> Result<(), Error> {
        let mask = self.mask(sample)?;
        let [first_mask, pn_mask @ ..] = mask;
        if packet_number.len() > 4 {
            return Err(Error::General("QUIC packet number exceeds 4 bytes".into()));
        }
        let bits = if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
        let before = *first;
        *first ^= first_mask & bits;
        // The low two bits hold the packet-number length minus one.
        let last = usize::from(if unmasked_len { *first } else { before } & 0x03);
        for (index, (byte, mask)) in packet_number.iter_mut().zip(pn_mask).enumerate() {
            if index > last {
                break;
            }
            *byte ^= mask;
        }
        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.apply(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.apply(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// AES-128-GCM tag over `aad` with an empty plaintext (the RFC 9001 §5.8
/// Retry integrity tag).
pub(crate) fn aes128_gcm_tag(
    key: &[u8; 16],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Option<[u8; TAG_LEN]> {
    let gcm = os::GcmKey::new(key).ok()?;
    let mut tag = [0_u8; TAG_LEN];
    gcm.seal(nonce, aad, &mut [], &mut tag).ok()?;
    Some(tag)
}

// Suites. Limits: RFC 9001 §6.6 and Appendix B.

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &Aead::Aes128Gcm,
    quic: Some(&QuicAlgorithm {
        aead: Aead::Aes128Gcm,
        confidentiality_limit: 1 << 23,
        integrity_limit: 1 << 52,
    }),
};

static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &SHA384,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HKDF_SHA384,
    aead_alg: &Aead::Aes256Gcm,
    quic: Some(&QuicAlgorithm {
        aead: Aead::Aes256Gcm,
        confidentiality_limit: 1 << 23,
        integrity_limit: 1 << 52,
    }),
};

// Key exchange.

#[derive(Debug)]
struct KxGroup(Group);

static X25519: KxGroup = KxGroup(Group::X25519);
static SECP256R1: KxGroup = KxGroup(Group::P256);
static SECP384R1: KxGroup = KxGroup(Group::P384);

const fn group_name(group: Group) -> NamedGroup {
    match group {
        Group::P256 => NamedGroup::secp256r1,
        Group::P384 => NamedGroup::secp384r1,
        Group::X25519 => NamedGroup::X25519,
    }
}

impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (key, public) = os::EcdhKey::generate(self.0)?;
        let active = crate::fallible::boxed(ActiveKx { group: self.0, key, public })
            .map_err(|_| OsFailure::OUT_OF_MEMORY)?;
        Ok(active)
    }

    fn name(&self) -> NamedGroup {
        group_name(self.0)
    }
}

struct ActiveKx {
    group: Group,
    key: os::EcdhKey,
    public: Vec<u8>,
}

impl ActiveKeyExchange for ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        // The OS import checks the point lies on the curve.
        let secret = Zeroizing::new(
            self.key
                .agree(peer_pub_key)
                .map_err(|_| Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?,
        );
        // RFC 8446 §7.4.2: an all-zero X25519 secret means a low-order peer key.
        if self.group == Group::X25519 && secret.iter().all(|&byte| byte == 0) {
            return Err(Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare));
        }
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        group_name(self.group)
    }
}

// Signature verification.

struct Verify {
    kind: VerifyKind,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
}

impl fmt::Debug for Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Verify").field(&self.kind).finish()
    }
}

impl SignatureVerificationAlgorithm for Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        os::verify(self.kind, public_key, message, signature).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

static ECDSA_P256_SHA256: Verify = Verify {
    kind: VerifyKind::Ecdsa(Curve::P256, Digest::Sha256),
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA256,
};
static ECDSA_P256_SHA384: Verify = Verify {
    kind: VerifyKind::Ecdsa(Curve::P256, Digest::Sha384),
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA384,
};
static ECDSA_P384_SHA256: Verify = Verify {
    kind: VerifyKind::Ecdsa(Curve::P384, Digest::Sha256),
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA256,
};
static ECDSA_P384_SHA384: Verify = Verify {
    kind: VerifyKind::Ecdsa(Curve::P384, Digest::Sha384),
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA384,
};
static RSA_PSS_SHA256: Verify = Verify {
    kind: VerifyKind::RsaPss(Digest::Sha256),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA256,
};
static RSA_PSS_SHA384: Verify = Verify {
    kind: VerifyKind::RsaPss(Digest::Sha384),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA384,
};
static RSA_PSS_SHA512: Verify = Verify {
    kind: VerifyKind::RsaPss(Digest::Sha512),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA512,
};
static RSA_PKCS1_SHA256: Verify = Verify {
    kind: VerifyKind::RsaPkcs1(Digest::Sha256),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA256,
};
static RSA_PKCS1_SHA384: Verify = Verify {
    kind: VerifyKind::RsaPkcs1(Digest::Sha384),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA384,
};
static RSA_PKCS1_SHA512: Verify = Verify {
    kind: VerifyKind::RsaPkcs1(Digest::Sha512),
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA512,
};

/// Certificate chains may use every listed algorithm. A TLS 1.3 handshake
/// signature is checked only against the first algorithm mapped to its
/// scheme (rustls `verify_tls13_signature`), which binds the curve as RFC
/// 8446 §4.2.3 requires; the later entries serve certificate signatures.
/// rustls refuses PKCS#1 schemes in a TLS 1.3 `CertificateVerify`, but they
/// stay advertised for certificate signatures.
static VERIFY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
    ],
    mapping: &[
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
    ],
};

// Signing.

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let PrivateKeyDer::Pkcs8(der) = key_der else {
            return Err(Error::General("only PKCS#8 private keys are supported".into()));
        };
        let (key, family) = os::SignKey::from_pkcs8(der.secret_pkcs8_der())?;
        Ok(Arc::new(LoadedKey { key: Arc::new(key), family }))
    }
}

struct LoadedKey {
    key: Arc<os::SignKey>,
    family: os::KeyFamily,
}

impl fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedKey").field("family", &self.family).finish_non_exhaustive()
    }
}

impl SigningKey for LoadedKey {
    #[expect(
        clippy::disallowed_methods,
        reason = "rustls's provider trait returns `Box<dyn …>` with no error channel"
    )]
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let candidates: &[(SignatureScheme, SignKind)] = match self.family {
            os::KeyFamily::Ecdsa(Curve::P256) => {
                &[(SignatureScheme::ECDSA_NISTP256_SHA256, SignKind::Ecdsa(Digest::Sha256))]
            }
            os::KeyFamily::Ecdsa(Curve::P384) => {
                &[(SignatureScheme::ECDSA_NISTP384_SHA384, SignKind::Ecdsa(Digest::Sha384))]
            }
            os::KeyFamily::Rsa => &[
                (SignatureScheme::RSA_PSS_SHA512, SignKind::RsaPss(Digest::Sha512)),
                (SignatureScheme::RSA_PSS_SHA384, SignKind::RsaPss(Digest::Sha384)),
                (SignatureScheme::RSA_PSS_SHA256, SignKind::RsaPss(Digest::Sha256)),
            ],
        };
        let &(scheme, kind) = candidates.iter().find(|(scheme, _)| offered.contains(scheme))?;
        Some(Box::new(KeySigner { key: Arc::clone(&self.key), scheme, kind }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.family {
            os::KeyFamily::Ecdsa(_) => SignatureAlgorithm::ECDSA,
            os::KeyFamily::Rsa => SignatureAlgorithm::RSA,
        }
    }
}

struct KeySigner {
    key: Arc<os::SignKey>,
    scheme: SignatureScheme,
    kind: SignKind,
}

impl fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySigner").field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

impl Signer for KeySigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(self.kind, message)?)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

// Randomness and assembly.

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        os::fill_random(buf).map_err(|_| GetRandomFailed)
    }
}

/// The provider: TLS 1.3 AES-GCM suites; X25519, P-256 and P-384 key
/// exchange.
#[expect(
    clippy::disallowed_macros,
    reason = "rustls's `CryptoProvider` holds `Vec`s, built once per configuration"
)]
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
        ],
        kx_groups: vec![&X25519, &SECP256R1, &SECP384R1],
        signature_verification_algorithms: VERIFY,
        secure_random: &Random,
        key_provider: &Keys,
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../tests/unit/portable/quic/provider.rs"]
mod tests;
