//! Audited software AEAD, SHA-2 hashing and TLS 1.3 record protection.
//!
//! Enabled by the additive `crypto` Cargo feature (off by default). All
//! cryptographic primitives come from audited pure-Rust dependencies
//! (`aes-gcm`, `chacha20poly1305`, `sha2`, `zeroize`; AGENTS §12).
//!
//! # Key ownership
//!
//! Operations submitted to an [`Engine`](crate::engine::Engine) or
//! [`OpGraph`](crate::graph::OpGraph) may execute on worker or Rayon threads
//! after `submit` returns and outlive caller stack frames. Secret material is
//! therefore owned by value in [`AeadKey`] and [`TlsTrafficKey`], shared
//! across graph nodes via `Arc`, redacted in [`fmt::Debug`], never `Copy` or
//! `Clone`, and wiped with `zeroize` on drop.
//!
//! # Buffering on authentication failure
//!
//! Unauthenticated plaintext is never exposed to callers or downstream graph
//! nodes. [`aead_open`] wipes the destination range with `zeroize` if tag
//! verification fails; [`TlsRecordCipher::open_record`] decrypts and verifies
//! in a private buffer (or the engine's private handoff buffer) and copies to
//! the caller's output only after tag verification and inner content-type
//! parsing succeed, wiping the scratch buffer in every outcome.
//!
//! # Record and nonce limits
//!
//! TLS 1.3 record framing follows RFC 8446 §5.1–§5.5: plaintext is bounded by
//! [`TLS_MAX_PLAINTEXT_LEN`] (16 KiB), wire ciphertext by
//! [`TLS_MAX_CIPHERTEXT_LEN`] (16 640 bytes), and per-key sequence numbers
//! never wrap `u64::MAX` or exceed the configured record limit (defaulting to
//! [`TLS_AES_GCM_RECORD_LIMIT`] for AES-GCM and [`TLS_CHACHA20_RECORD_LIMIT`]
//! for ChaCha20-Poly1305). Exceeding the limit fails with
//! [`ErrorKind::LimitReached`] before mutating buffers or sequence state.

use core::fmt;
use core::mem::MaybeUninit;
use std::sync::Mutex;

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut as _, KeyInit as _};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use aes_gcm_siv::{Aes128GcmSiv, Aes256GcmSiv};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Blake2s256};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use shake::{Shake128, Shake256};
use zeroize::Zeroize as _;

use crate::caps::HardwareCaps;
use crate::error::{Error, ErrorKind};
pub use crate::net::{TlsContentType, TlsDirection};

#[path = "crypto/asymmetric.rs"]
mod asymmetric;
#[path = "crypto/mac_kdf.rs"]
mod mac_kdf;

pub use asymmetric::*;
pub use mac_kdf::*;

/// Fixed 96-bit AEAD nonce length in bytes (AES-GCM, AES-GCM-SIV, and ChaCha20-Poly1305).
pub const AEAD_NONCE_LEN: usize = 12;

/// Fixed 192-bit AEAD nonce length in bytes (`XChaCha20Poly1305`).
pub const AEAD_XNONCE_LEN: usize = 24;

/// Maximum standalone extendable-output hash squeeze length in bytes (`4 KiB`).
pub const HASH_MAX_XOF_LEN: usize = 4096;

/// Fixed 128-bit AEAD authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum inline associated data length for [`AeadAad`].
pub const AEAD_MAX_AAD_LEN: usize = 64;

/// Maximum plaintext length for a single standalone [`aead_seal`] /
/// [`aead_open`] operation (16 MiB).
pub const AEAD_MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;

/// Length of the 5-byte TLS record layer header.
pub const TLS_HEADER_LEN: usize = 5;

/// Maximum plaintext fragment length in one TLS 1.3 record (RFC 8446 §5.1).
pub const TLS_MAX_PLAINTEXT_LEN: usize = 16_384;

/// Maximum ciphertext payload length (inner plaintext + padding + tag) in one
/// TLS 1.3 record (RFC 8446 §5.2).
pub const TLS_MAX_CIPHERTEXT_LEN: usize = TLS_MAX_PLAINTEXT_LEN + 256;

/// Wire overhead added to an unpadded TLS 1.3 record: 5-byte outer header,
/// 1-byte inner content type, and 16-byte AEAD tag.
pub const TLS_RECORD_OVERHEAD: usize = TLS_HEADER_LEN + 1 + AEAD_TAG_LEN;

/// Maximum wire length of one TLS 1.3 record (`TLS_HEADER_LEN + TLS_MAX_CIPHERTEXT_LEN`).
pub const TLS_MAX_WIRE_LEN: usize = TLS_HEADER_LEN + TLS_MAX_CIPHERTEXT_LEN;

/// Default per-key record limit for AES-GCM (`2^23` records, below RFC 8446
/// §5.5's `2^24.5` full-record confidentiality/integrity bound).
pub const TLS_AES_GCM_RECORD_LIMIT: u64 = 1_u64 << 23;

/// Default per-key record limit for ChaCha20-Poly1305 (RFC 8446 §5.3 forbids
/// wrapping a 64-bit sequence number).
pub const TLS_CHACHA20_RECORD_LIMIT: u64 = u64::MAX - 1;

/// TLS 1.3 outer record legacy protocol version (`0x0303`, TLS 1.2).
const TLS_LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// Minimum ciphertext body length of a valid TLS 1.3 record: 1 inner content
/// type byte plus the 16-byte AEAD tag.
const TLS_MIN_CIPHERTEXT_LEN: usize = 1 + AEAD_TAG_LEN;

const _: () = {
    assert!(AEAD_NONCE_LEN == 12);
    assert!(AEAD_TAG_LEN == 16);
    assert!(TLS_HEADER_LEN == 5);
    assert!(TLS_RECORD_OVERHEAD == 22);
    assert!(TLS_MAX_WIRE_LEN == 16_645);
    assert!(TLS_AES_GCM_RECORD_LIMIT > 0 && TLS_AES_GCM_RECORD_LIMIT <= TLS_CHACHA20_RECORD_LIMIT);
};

/// Supported AEAD algorithms for standalone operations (and TLS 1.3 records
/// for AES-GCM and ChaCha20-Poly1305).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AeadAlgorithm {
    /// AES-128-GCM (16-byte key, 12-byte nonce, 16-byte tag).
    Aes128Gcm,
    /// AES-256-GCM (32-byte key, 12-byte nonce, 16-byte tag).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (32-byte key, 12-byte nonce, 16-byte tag).
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305 (32-byte key, 24-byte nonce, 16-byte tag).
    XChaCha20Poly1305,
    /// AES-128-GCM-SIV (16-byte key, 12-byte nonce, 16-byte tag; nonce-misuse resistant).
    Aes128GcmSiv,
    /// AES-256-GCM-SIV (32-byte key, 12-byte nonce, 16-byte tag; nonce-misuse resistant).
    Aes256GcmSiv,
}

impl AeadAlgorithm {
    /// Required secret key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128GcmSiv => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::XChaCha20Poly1305
            | Self::Aes256GcmSiv => 32,
        }
    }

    /// Required nonce length in bytes (`12` or `24` for [`Self::XChaCha20Poly1305`]).
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm
            | Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Aes128GcmSiv
            | Self::Aes256GcmSiv => AEAD_NONCE_LEN,
            Self::XChaCha20Poly1305 => AEAD_XNONCE_LEN,
        }
    }

    /// Whether this AEAD suite is valid for TLS 1.3 record framing.
    #[must_use]
    pub const fn supports_tls13(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305)
    }

    /// Default safe per-key record limit for TLS 1.3.
    #[must_use]
    pub const fn default_record_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::Aes128GcmSiv | Self::Aes256GcmSiv => {
                TLS_AES_GCM_RECORD_LIMIT
            }
            Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => TLS_CHACHA20_RECORD_LIMIT,
        }
    }

    /// Selects AES-256-GCM when hardware AES + PCLMUL instructions are probed,
    /// or ChaCha20-Poly1305 otherwise.
    #[must_use]
    pub const fn preferred(caps: HardwareCaps) -> Self {
        if caps.prefers_aes_gcm() { Self::Aes256Gcm } else { Self::ChaCha20Poly1305 }
    }
}

/// Inline AEAD nonce covering both 96-bit (`12`-byte) and 192-bit
/// (`24`-byte, for `XChaCha20Poly1305`) nonces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AeadNonce {
    bytes: [u8; AEAD_XNONCE_LEN],
    len: u8,
}

impl AeadNonce {
    /// Creates a 12-byte nonce (`Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`,
    /// `Aes128GcmSiv`, `Aes256GcmSiv`).
    #[must_use]
    pub const fn from_12(nonce: [u8; AEAD_NONCE_LEN]) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] = nonce;
        let bytes =
            [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        Self { bytes, len: 12 }
    }

    /// Creates a 24-byte nonce (`XChaCha20Poly1305`).
    #[must_use]
    pub const fn from_24(nonce: [u8; AEAD_XNONCE_LEN]) -> Self {
        Self { bytes: nonce, len: 24 }
    }

    /// Copies a 12-byte or 24-byte nonce slice.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `slice.len()` is neither `12` nor
    /// `24`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, Error> {
        if let Ok(n12) = <[u8; AEAD_NONCE_LEN]>::try_from(slice) {
            return Ok(Self::from_12(n12));
        }
        if let Ok(n24) = <[u8; AEAD_XNONCE_LEN]>::try_from(slice) {
            return Ok(Self::from_24(n24));
        }
        Err(Error::new(ErrorKind::InvalidInput))
    }

    /// Nonce length in bytes (`12` or `24`).
    #[must_use]
    pub const fn len(&self) -> usize {
        crate::num::usize_from(crate::num::u32_from_u8(self.len))
    }

    /// Always `false`: every nonce is 12 or 24 bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Active nonce bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len()).unwrap_or(&[])
    }
}

impl From<[u8; AEAD_NONCE_LEN]> for AeadNonce {
    fn from(nonce: [u8; AEAD_NONCE_LEN]) -> Self {
        Self::from_12(nonce)
    }
}

impl From<[u8; AEAD_XNONCE_LEN]> for AeadNonce {
    fn from(nonce: [u8; AEAD_XNONCE_LEN]) -> Self {
        Self::from_24(nonce)
    }
}

/// Supported cryptographic hash and bounded extendable-output (XOF) algorithms.
///
/// Includes SHA-2 alongside audited pure-Rust algorithms absent from OS crypto
/// libraries such as Apple CommonCrypto/CryptoKit and Windows CNG (`BLAKE3`,
/// `BLAKE2b`, `BLAKE2s`, `SHA-3`, `SHAKE128`, `SHAKE256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// SHA-256 (32-byte digest).
    Sha256,
    /// SHA-384 (48-byte digest).
    Sha384,
    /// SHA-512 (64-byte digest).
    Sha512,
    /// BLAKE3 standard 32-byte digest (pure Rust).
    Blake3,
    /// BLAKE3 extendable-output hash emitting `output_len` bytes (`1..=64` for
    /// [`try_hash`]/[`SyscallOp::Hash`](crate::op::SyscallOp::Hash), or
    /// `1..=HASH_MAX_XOF_LEN` for [`xof_squeeze`]).
    Blake3Xof {
        /// Requested output length in bytes.
        output_len: u16,
    },
    /// BLAKE2b-512 (64-byte digest; RFC 7693).
    Blake2b512,
    /// BLAKE2b-256 (32-byte digest; RFC 7693).
    Blake2b256,
    /// BLAKE2s-256 (32-byte digest; RFC 7693).
    Blake2s256,
    /// SHA3-256 (32-byte digest; FIPS 202).
    Sha3_256,
    /// SHA3-384 (48-byte digest; FIPS 202).
    Sha3_384,
    /// SHA3-512 (64-byte digest; FIPS 202).
    Sha3_512,
    /// SHAKE128 extendable-output function (FIPS 202) emitting `output_len`
    /// bytes (`1..=64` for [`try_hash`]/[`SyscallOp::Hash`](crate::op::SyscallOp::Hash),
    /// or `1..=HASH_MAX_XOF_LEN` for [`xof_squeeze`]).
    Shake128 {
        /// Requested output length in bytes.
        output_len: u16,
    },
    /// SHAKE256 extendable-output function (FIPS 202) emitting `output_len`
    /// bytes (`1..=64` for [`try_hash`]/[`SyscallOp::Hash`](crate::op::SyscallOp::Hash),
    /// or `1..=HASH_MAX_XOF_LEN` for [`xof_squeeze`]).
    Shake256 {
        /// Requested output length in bytes.
        output_len: u16,
    },
}

impl HashAlgorithm {
    /// Digest output length in bytes (`<= 64` for fixed digests; saturated to
    /// `64` for [`Digest`] storage on valid [`try_hash`] calls).
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Blake3 | Self::Blake2b256 | Self::Blake2s256 | Self::Sha3_256 => {
                32
            }
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Blake2b512 | Self::Sha3_512 => 64,
            Self::Blake3Xof { output_len }
            | Self::Shake128 { output_len }
            | Self::Shake256 { output_len } => {
                let len = crate::num::usize_from_u16(output_len);
                if len > 64 { 64 } else { len }
            }
        }
    }

    /// Validates that the algorithm fits inside a fixed 64-byte [`Digest`]
    /// (XOF output length in `1..=64`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if an XOF `output_len` is `0` or
    /// exceeds `64`.
    pub const fn validate_digest(self) -> Result<(), Error> {
        match self {
            Self::Blake3Xof { output_len }
            | Self::Shake128 { output_len }
            | Self::Shake256 { output_len } => {
                if output_len == 0 || output_len > 64 {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                Ok(())
            }
            Self::Sha256
            | Self::Sha384
            | Self::Sha512
            | Self::Blake3
            | Self::Blake2b512
            | Self::Blake2b256
            | Self::Blake2s256
            | Self::Sha3_256
            | Self::Sha3_384
            | Self::Sha3_512 => Ok(()),
        }
    }

    /// Validates an XOF or fixed digest output length up to [`HASH_MAX_XOF_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if an XOF `output_len` is `0` or
    /// exceeds [`HASH_MAX_XOF_LEN`].
    pub const fn validate_xof(self) -> Result<usize, Error> {
        match self {
            Self::Blake3Xof { output_len }
            | Self::Shake128 { output_len }
            | Self::Shake256 { output_len } => {
                let len = crate::num::usize_from_u16(output_len);
                if len == 0 || len > HASH_MAX_XOF_LEN {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                Ok(len)
            }
            Self::Sha256
            | Self::Sha384
            | Self::Sha512
            | Self::Blake3
            | Self::Blake2b512
            | Self::Blake2b256
            | Self::Blake2s256
            | Self::Sha3_256
            | Self::Sha3_384
            | Self::Sha3_512 => Ok(self.digest_len()),
        }
    }
}

/// Fixed-capacity cryptographic digest returned by [`hash`] and
/// [`SyscallOp::Hash`](crate::op::SyscallOp::Hash).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest {
    algorithm: HashAlgorithm,
    bytes: [u8; 64],
}

impl Digest {
    /// The algorithm that produced this digest.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Digest length in bytes (`32`, `48`, or `64`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.algorithm.digest_len()
    }

    /// Always `false`: every supported hash outputs at least 32 bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Active digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len()).unwrap_or(&[])
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Digest")
            .field("algorithm", &self.algorithm)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// Inline associated data for standalone AEAD operations (up to
/// [`AEAD_MAX_AAD_LEN`] bytes, no per-operation heap allocation).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AeadAad {
    bytes: heapless::Vec<u8, AEAD_MAX_AAD_LEN>,
}

impl AeadAad {
    /// Empty associated data.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: heapless::Vec::new() }
    }

    /// Copies `slice` into inline associated data storage.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `slice.len()` exceeds
    /// [`AEAD_MAX_AAD_LEN`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, Error> {
        let mut bytes = heapless::Vec::new();
        bytes.extend_from_slice(slice).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        Ok(Self { bytes })
    }

    /// The associated data bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Owned symmetric AEAD key, wiped with `zeroize` on drop and redacted in
/// [`fmt::Debug`]. Neither `Copy` nor `Clone`: share across operations via
/// `Arc`.
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/crypto/key_not_clone.md")]
pub struct AeadKey {
    algorithm: AeadAlgorithm,
    bytes: [u8; 32],
}

impl AeadKey {
    /// Validates the key length for `algorithm` and copies the key bytes into
    /// owned storage.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key.len()` does not equal
    /// `algorithm.key_len()`.
    pub fn from_slice(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, Error> {
        let expected = algorithm.key_len();
        (key.len() == expected).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut bytes = [0_u8; 32];
        if let Some(dst) = bytes.get_mut(..expected) {
            dst.copy_from_slice(key);
        }
        Ok(Self { algorithm, bytes })
    }

    /// Algorithm this key is bound to.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Raw key bytes of length `self.algorithm().key_len()`.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.algorithm.key_len()).unwrap_or(&[])
    }
}

impl Drop for AeadKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Owned directional TLS 1.3 traffic key material (key, 12-byte static IV,
/// initial record sequence number, and per-key record limit).
///
/// Used both to configure kernel TLS via
/// [`Engine::enable_ktls`](crate::engine::Engine::enable_ktls) and to build a
/// software [`TlsRecordCipher`] for fallback. Secret bytes are redacted in
/// [`fmt::Debug`] and zeroized on drop.
pub struct TlsTrafficKey {
    key: AeadKey,
    iv: [u8; AEAD_NONCE_LEN],
    initial_seq: u64,
    record_limit: u64,
}

impl TlsTrafficKey {
    /// Creates TLS 1.3 directional key material with the algorithm's default
    /// record limit.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key.algorithm()` does not
    /// support TLS 1.3 (`Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`) or
    /// `initial_seq == u64::MAX` (no usable non-wrapping sequence number remains).
    pub fn new(key: AeadKey, iv: [u8; AEAD_NONCE_LEN], initial_seq: u64) -> Result<Self, Error> {
        (key.algorithm().supports_tls13() && initial_seq < u64::MAX)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let record_limit = key.algorithm().default_record_limit();
        Ok(Self { key, iv, initial_seq, record_limit })
    }

    /// Tightens the per-key record limit (`1..=algorithm.default_record_limit()`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `limit` is zero or exceeds the
    /// algorithm's safe default limit.
    pub fn with_record_limit(mut self, limit: u64) -> Result<Self, Error> {
        (limit > 0 && limit <= self.key.algorithm().default_record_limit())
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        self.record_limit = limit;
        Ok(self)
    }

    /// Cipher suite algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.key.algorithm()
    }

    /// Initial 64-bit record sequence number.
    #[must_use]
    pub const fn initial_seq(&self) -> u64 {
        self.initial_seq
    }

    /// Maximum records permitted under this key before refusing with
    /// [`ErrorKind::LimitReached`].
    #[must_use]
    pub const fn record_limit(&self) -> u64 {
        self.record_limit
    }

    /// Raw key bytes (crate-internal, for kTLS `setsockopt` and software AEAD).
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd")),
        expect(dead_code, reason = "only Linux and FreeBSD kTLS setsockopt read raw key bytes")
    )]
    pub(crate) fn key_bytes(&self) -> &[u8] {
        self.key.as_bytes()
    }

    /// Raw 12-byte static IV (crate-internal, for kTLS `setsockopt`).
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd")),
        expect(dead_code, reason = "only Linux and FreeBSD kTLS setsockopt read raw IV bytes")
    )]
    pub(crate) const fn iv(&self) -> &[u8; AEAD_NONCE_LEN] {
        &self.iv
    }
}

impl Drop for TlsTrafficKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl fmt::Debug for TlsTrafficKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTrafficKey")
            .field("algorithm", &self.key.algorithm())
            .field("initial_seq", &self.initial_seq)
            .field("record_limit", &self.record_limit)
            .field("iv", &"[redacted]")
            .finish()
    }
}

/// Mutable state of one TLS 1.3 record direction.
struct TlsDirectionState {
    key: TlsTrafficKey,
    next_seq: u64,
    records_used: u64,
}

/// Stateful single-direction TLS 1.3 record cipher used by the graph-level TLS
/// record route whenever kernel TLS is inactive for that direction.
///
/// Enforces RFC 8446 record length limits, non-wrapping sequence numbers, and
/// authentication-failure wiping. Safe to share across graph nodes via `Arc`.
pub struct TlsRecordCipher {
    algorithm: AeadAlgorithm,
    state: Mutex<TlsDirectionState>,
}

impl TlsRecordCipher {
    /// Creates a software TLS 1.3 record protector from owned directional key
    /// material.
    #[must_use]
    pub const fn new(key: TlsTrafficKey) -> Self {
        let algorithm = key.algorithm();
        let initial_seq = key.initial_seq;
        Self {
            algorithm,
            state: Mutex::new(TlsDirectionState { key, next_seq: initial_seq, records_used: 0 }),
        }
    }

    /// Cipher suite algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Next record sequence number to be used.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        let guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.next_seq
    }

    /// Number of records remaining before [`ErrorKind::LimitReached`].
    #[must_use]
    pub fn remaining_records(&self) -> u64 {
        let guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        remaining_records(guard.next_seq, guard.records_used, guard.key.record_limit)
    }

    /// Seals one TLS 1.3 record (`5-byte header || ciphertext || 16-byte tag`)
    /// into `out`, returning the wire length written.
    ///
    /// Advances the sequence number only on success.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `plaintext.len() > TLS_MAX_PLAINTEXT_LEN`
    ///   or `out.len()` is smaller than `plaintext.len() + TLS_RECORD_OVERHEAD`.
    /// * [`ErrorKind::LimitReached`] if the sequence number or record limit is
    ///   exhausted.
    pub fn seal_record(
        &self,
        content_type: TlsContentType,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let wire_len = tls13_wire_len(plaintext.len())?;
        (out.len() >= wire_len).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (seq, next_seq, next_used) =
            tls13_next_sequence(guard.next_seq, guard.records_used, guard.key.record_limit)?;
        let header = tls13_record_header(plaintext.len())?;
        let nonce = tls13_nonce(&guard.key.iv, seq);
        let Some(record) = out.get_mut(..wire_len) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        let Some((hdr_dst, body_dst)) = record.split_at_mut_checked(TLS_HEADER_LEN) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        hdr_dst.copy_from_slice(&header);
        let inner_len =
            plaintext.len().checked_add(1).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let Some((ct_dst, tag_dst)) = body_dst.split_at_mut_checked(inner_len) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        if let Some((pt_dst, type_slot)) = ct_dst.split_at_mut_checked(plaintext.len()) {
            pt_dst.copy_from_slice(plaintext);
            if let Some(byte) = type_slot.first_mut() {
                *byte = content_type.as_byte();
            }
        }
        let tag = aead_seal_in_place(&guard.key.key, &nonce, &header, ct_dst)?;
        tag_dst.copy_from_slice(&tag);
        guard.next_seq = next_seq;
        guard.records_used = next_used;
        Ok(wire_len)
    }

    /// Seals a pre-populated TLS 1.3 inner plaintext (`plaintext || content_type`)
    /// in place into uninitialised header and tag slices, returning the wire
    /// length written.
    ///
    /// On error (such as sequence exhaustion), `ct_in_place` is wiped with
    /// `zeroize` and the sequence number is not incremented.
    pub(crate) fn seal_record_parts(
        &self,
        plaintext_len: usize,
        hdr_dst: &mut [MaybeUninit<u8>],
        ct_in_place: &mut [u8],
        tag_dst: &mut [MaybeUninit<u8>],
    ) -> Result<usize, Error> {
        let result = self.seal_record_parts_inner(plaintext_len, hdr_dst, ct_in_place, tag_dst);
        if result.is_err() {
            ct_in_place.zeroize();
        }
        result
    }

    fn seal_record_parts_inner(
        &self,
        plaintext_len: usize,
        hdr_dst: &mut [MaybeUninit<u8>],
        ct_in_place: &mut [u8],
        tag_dst: &mut [MaybeUninit<u8>],
    ) -> Result<usize, Error> {
        let wire_len = tls13_wire_len(plaintext_len)?;
        let inner_len = plaintext_len.checked_add(1).ok_or(Error::new(ErrorKind::InvalidInput))?;
        (hdr_dst.len() == TLS_HEADER_LEN
            && ct_in_place.len() == inner_len
            && tag_dst.len() == AEAD_TAG_LEN)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (seq, next_seq, next_used) =
            tls13_next_sequence(guard.next_seq, guard.records_used, guard.key.record_limit)?;
        let header = tls13_record_header(plaintext_len)?;
        let nonce = tls13_nonce(&guard.key.iv, seq);
        hdr_dst.write_copy_of_slice(&header);
        let tag = aead_seal_in_place(&guard.key.key, &nonce, &header, ct_in_place)?;
        tag_dst.write_copy_of_slice(&tag);
        guard.next_seq = next_seq;
        guard.records_used = next_used;
        Ok(wire_len)
    }

    /// Authenticates and decrypts one TLS 1.3 wire record in place inside
    /// `wire_record`, then copies verified plaintext into `out`.
    ///
    /// On any authentication or framing failure, `wire_record` is zeroized,
    /// `out` is left untouched, and the sequence number is not incremented.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if the wire record is truncated, has
    ///   trailing bytes, exceeds [`TLS_MAX_WIRE_LEN`], or `out` is too small
    ///   for the decrypted plaintext.
    /// * [`ErrorKind::InvalidData`] if the outer header is not a valid TLS 1.3
    ///   application-data record, AEAD tag verification fails, or the inner
    ///   content type is missing/unknown.
    /// * [`ErrorKind::LimitReached`] if the sequence number or record limit is
    ///   exhausted.
    pub fn open_record_from_scratch(
        &self,
        wire_record: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, TlsContentType), Error> {
        let result = self.open_record_verify(wire_record, out.len(), |verified| {
            if let Some(dst) = out.get_mut(..verified.len()) {
                dst.copy_from_slice(verified);
            }
        });
        // Always wipe the engine's private scratch buffer after touching
        // plaintext/ciphertext.
        wire_record.zeroize();
        result
    }

    /// Like [`Self::open_record_from_scratch`], writing verified plaintext into
    /// an uninitialised destination slice without forming `&mut [u8]` over
    /// uninitialised bytes.
    pub(crate) fn open_record_from_scratch_uninit(
        &self,
        wire_record: &mut [u8],
        out: &mut [MaybeUninit<u8>],
    ) -> Result<(usize, TlsContentType), Error> {
        let result = self.open_record_verify(wire_record, out.len(), |verified| {
            if let Some(dst) = out.get_mut(..verified.len()) {
                dst.write_copy_of_slice(verified);
            }
        });
        wire_record.zeroize();
        result
    }

    fn open_record_verify(
        &self,
        wire_record: &mut [u8],
        out_len: usize,
        write_out: impl FnOnce(&[u8]),
    ) -> Result<(usize, TlsContentType), Error> {
        let body_len = tls13_parse_header(wire_record)?;
        let expected_wire =
            TLS_HEADER_LEN.checked_add(body_len).ok_or(Error::new(ErrorKind::InvalidInput))?;
        (wire_record.len() == expected_wire).ok_or(Error::new(ErrorKind::InvalidInput))?;

        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (seq, next_seq, next_used) =
            tls13_next_sequence(guard.next_seq, guard.records_used, guard.key.record_limit)?;
        let nonce = tls13_nonce(&guard.key.iv, seq);

        let mut header = [0_u8; TLS_HEADER_LEN];
        let Some((hdr_slice, body)) = wire_record.split_at_mut_checked(TLS_HEADER_LEN) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        header.copy_from_slice(hdr_slice);
        let inner_len =
            body_len.checked_sub(AEAD_TAG_LEN).ok_or(Error::new(ErrorKind::InvalidData))?;
        let Some((ct_mut, tag_slice)) = body.split_at_mut_checked(inner_len) else {
            return Err(Error::new(ErrorKind::InvalidData));
        };
        let tag: [u8; AEAD_TAG_LEN] =
            tag_slice.try_into().map_err(|_| Error::new(ErrorKind::InvalidData))?;

        aead_open_in_place(&guard.key.key, &nonce, &header, ct_mut, &tag)?;
        let (plaintext_len, content_type) = tls13_strip_inner_plaintext(ct_mut)?;
        (plaintext_len <= TLS_MAX_PLAINTEXT_LEN && plaintext_len <= out_len)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        let Some(verified) = ct_mut.get(..plaintext_len) else {
            return Err(Error::new(ErrorKind::InvalidData));
        };
        write_out(verified);
        guard.next_seq = next_seq;
        guard.records_used = next_used;
        Ok((plaintext_len, content_type))
    }

    /// Authenticates and decrypts one TLS 1.3 wire record from an immutable
    /// slice into `out`.
    ///
    /// Decrypts through a private buffer first so `out` is untouched on
    /// authentication failure.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open_record_from_scratch`], or
    /// [`ErrorKind::OutOfMemory`] if the private buffer cannot be allocated.
    pub fn open_record(
        &self,
        wire_record: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, TlsContentType), Error> {
        let body_len = tls13_parse_header(wire_record)?;
        let expected_wire =
            TLS_HEADER_LEN.checked_add(body_len).ok_or(Error::new(ErrorKind::InvalidInput))?;
        (wire_record.len() == expected_wire).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let mut scratch = crate::fallible::to_vec(wire_record)?;
        self.open_record_from_scratch(&mut scratch, out)
    }
}

impl fmt::Debug for TlsRecordCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsRecordCipher")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Computes the wire length of an unpadded TLS 1.3 record carrying
/// `plaintext_len` bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `plaintext_len > TLS_MAX_PLAINTEXT_LEN`.
pub const fn tls13_wire_len(plaintext_len: usize) -> Result<usize, Error> {
    if plaintext_len > TLS_MAX_PLAINTEXT_LEN {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    match plaintext_len.checked_add(TLS_RECORD_OVERHEAD) {
        Some(len) => Ok(len),
        None => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

/// The TLS 1.3 outer record header as it travels, in network byte order.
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
struct TlsRecordHeader {
    content_type: u8,
    legacy_version: [u8; 2],
    length: zerocopy::byteorder::network_endian::U16,
}

const _: () = assert!(size_of::<TlsRecordHeader>() == TLS_HEADER_LEN);

/// Computes the 5-byte TLS 1.3 outer record header (also the AEAD associated
/// data) for an unpadded record of `plaintext_len` bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `plaintext_len > TLS_MAX_PLAINTEXT_LEN`.
pub const fn tls13_record_header(plaintext_len: usize) -> Result<[u8; TLS_HEADER_LEN], Error> {
    if plaintext_len > TLS_MAX_PLAINTEXT_LEN {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let Some(body_len) = plaintext_len.checked_add(1 + AEAD_TAG_LEN) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if body_len > crate::num::usize_from_u16(u16::MAX) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::as_conversions,
        reason = "checked body_len <= u16::MAX immediately above in const fn"
    )]
    let length = zerocopy::byteorder::network_endian::U16::new(body_len as u16);
    Ok(zerocopy::transmute!(TlsRecordHeader {
        content_type: TlsContentType::ApplicationData.as_byte(),
        legacy_version: TLS_LEGACY_VERSION,
        length,
    }))
}

/// Validates a 5-byte TLS 1.3 outer record header and returns its body length
/// (ciphertext + inner content type + padding + 16-byte tag).
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `record.len() < TLS_HEADER_LEN` (truncated
///   header).
/// * [`ErrorKind::InvalidData`] if the outer type is not `ApplicationData`
///   (`23`), the legacy version is not `0x0303`, or the body length falls
///   outside `17..=TLS_MAX_CIPHERTEXT_LEN`.
pub const fn tls13_parse_header(record: &[u8]) -> Result<usize, Error> {
    let Some(bytes) = record.first_chunk::<TLS_HEADER_LEN>() else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let header: &TlsRecordHeader = zerocopy::transmute_ref!(bytes);
    if header.content_type != TlsContentType::ApplicationData.as_byte()
        || header.legacy_version[0] != TLS_LEGACY_VERSION[0]
        || header.legacy_version[1] != TLS_LEGACY_VERSION[1]
    {
        return Err(Error::new(ErrorKind::InvalidData));
    }
    let body_len = crate::num::usize_from_u16(header.length.get());
    if body_len < TLS_MIN_CIPHERTEXT_LEN || body_len > TLS_MAX_CIPHERTEXT_LEN {
        return Err(Error::new(ErrorKind::InvalidData));
    }
    Ok(body_len)
}

/// Strips trailing zero padding from decrypted TLS 1.3 inner plaintext and
/// decodes the trailing content-type byte (RFC 8446 §5.4).
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`] if the buffer is empty, all-zero, or its
/// last non-zero byte is not a valid [`TlsContentType`].
pub fn tls13_strip_inner_plaintext(inner: &[u8]) -> Result<(usize, TlsContentType), Error> {
    let pos = inner.iter().rposition(|&b| b != 0).ok_or(Error::new(ErrorKind::InvalidData))?;
    let byte = inner.get(pos).copied().ok_or(Error::new(ErrorKind::InvalidData))?;
    let content_type = TlsContentType::from_byte(byte).ok_or(Error::new(ErrorKind::InvalidData))?;
    Ok((pos, content_type))
}

/// Computes the RFC 8446 §5.3 per-record 96-bit nonce by bitwise XOR of the
/// big-endian 64-bit `seq` into the low 8 bytes of `static_iv`.
#[must_use]
pub const fn tls13_nonce(static_iv: &[u8; AEAD_NONCE_LEN], seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let seq_bytes = seq.to_be_bytes();
    let mut nonce = *static_iv;
    nonce[4] ^= seq_bytes[0];
    nonce[5] ^= seq_bytes[1];
    nonce[6] ^= seq_bytes[2];
    nonce[7] ^= seq_bytes[3];
    nonce[8] ^= seq_bytes[4];
    nonce[9] ^= seq_bytes[5];
    nonce[10] ^= seq_bytes[6];
    nonce[11] ^= seq_bytes[7];
    nonce
}

/// Returns how many records remain before hitting `record_limit` or wrapping
/// `u64::MAX`.
#[must_use]
pub const fn remaining_records(next_seq: u64, records_used: u64, record_limit: u64) -> u64 {
    let by_limit = record_limit.saturating_sub(records_used);
    let by_seq = u64::MAX.saturating_sub(next_seq);
    if by_limit < by_seq { by_limit } else { by_seq }
}

/// Checks and advances `(next_seq, records_used)` by one record without
/// wrapping `u64::MAX` or exceeding `record_limit`.
///
/// Returns `(seq_to_use, new_next_seq, new_records_used)`.
///
/// # Errors
///
/// Returns [`ErrorKind::LimitReached`] if `records_used >= record_limit` or
/// `next_seq == u64::MAX`.
pub const fn tls13_next_sequence(
    next_seq: u64,
    records_used: u64,
    record_limit: u64,
) -> Result<(u64, u64, u64), Error> {
    if records_used >= record_limit || next_seq == u64::MAX {
        return Err(Error::new(ErrorKind::LimitReached));
    }
    let (Some(next), Some(used)) = (next_seq.checked_add(1), records_used.checked_add(1)) else {
        return Err(Error::new(ErrorKind::LimitReached));
    };
    Ok((next_seq, next, used))
}

/// Encrypts `plaintext` with `key`, `nonce` (`12` bytes for AES-GCM,
/// AES-GCM-SIV, and ChaCha20-Poly1305; `24` bytes for `XChaCha20Poly1305`) and
/// `aad`, writing `ciphertext || tag` (`plaintext.len() + AEAD_TAG_LEN` bytes)
/// to `out`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `nonce.len() != key.algorithm().nonce_len()`,
/// `plaintext.len() > AEAD_MAX_PLAINTEXT_LEN`, or `out.len() < plaintext.len() + AEAD_TAG_LEN`.
pub fn aead_seal(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let (ct_dst, tag_dst, total) = seal_parts(plaintext, out)?;
    let buf = InOutBuf::new(plaintext, ct_dst).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let tag = seal_inout(key, nonce, aad, buf)?;
    tag_dst.copy_from_slice(&tag);
    Ok(total)
}

/// Like [`aead_seal`], writing `ciphertext || tag` into an uninitialised
/// destination slice without forming `&mut [u8]` over uninitialised bytes.
pub(crate) fn aead_seal_uninit(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let (ct_dst, tag_dst, total) = seal_parts(plaintext, out)?;
    let ct_init = ct_dst.write_copy_of_slice(plaintext);
    let tag = aead_seal_in_place(key, nonce, aad, ct_init)?;
    tag_dst.write_copy_of_slice(&tag);
    Ok(total)
}

/// Authenticates and decrypts `ciphertext_and_tag` (`ciphertext || 16-byte tag`)
/// into `out`, returning the plaintext length.
///
/// If authentication fails, the touched prefix of `out` is wiped with
/// `zeroize` before returning [`ErrorKind::InvalidData`].
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `nonce.len() != key.algorithm().nonce_len()`,
///   `ciphertext_and_tag.len() < AEAD_TAG_LEN`, the plaintext exceeds
///   [`AEAD_MAX_PLAINTEXT_LEN`], or `out` is too short.
/// * [`ErrorKind::InvalidData`] if authentication fails.
pub fn aead_open(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let (ct, tag, dst) = open_parts(ciphertext_and_tag, out)?;
    let pt_len = ct.len();
    let buf = InOutBuf::new(ct, dst).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    if let Err(err) = open_inout(key, nonce, aad, buf, &tag) {
        dst.zeroize();
        return Err(err);
    }
    Ok(pt_len)
}

/// Like [`aead_open`], writing verified plaintext into an uninitialised
/// destination slice without forming `&mut [u8]` over uninitialised bytes.
///
/// If authentication fails, the touched prefix of `out` is wiped with
/// `zeroize` before returning [`ErrorKind::InvalidData`].
pub(crate) fn aead_open_uninit(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
    out: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    (nonce.len() == key.algorithm().nonce_len()).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let (ct, tag, dst) = open_parts(ciphertext_and_tag, out)?;
    let pt_len = ct.len();
    let dst_init = dst.write_copy_of_slice(ct);
    aead_open_in_place(key, nonce, aad, dst_init, &tag)?;
    Ok(pt_len)
}

/// Checks the lengths for sealing `plaintext` into `out` and splits
/// `out` into the ciphertext and tag destinations, returning the total.
fn seal_parts<'o, T>(
    plaintext: &[u8],
    out: &'o mut [T],
) -> Result<(&'o mut [T], &'o mut [T], usize), Error> {
    (plaintext.len() <= AEAD_MAX_PLAINTEXT_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let total =
        plaintext.len().checked_add(AEAD_TAG_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(dst) = out.get_mut(..total) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((ct_dst, tag_dst)) = dst.split_at_mut_checked(plaintext.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    Ok((ct_dst, tag_dst, total))
}

/// Ciphertext, tag and plaintext destination of an AEAD open.
type OpenParts<'c, 'o, T> = (&'c [u8], [u8; AEAD_TAG_LEN], &'o mut [T]);

/// Checks the lengths for opening `ciphertext_and_tag` into `out`,
/// returning the ciphertext, the tag and the plaintext destination.
fn open_parts<'c, 'o, T>(
    ciphertext_and_tag: &'c [u8],
    out: &'o mut [T],
) -> Result<OpenParts<'c, 'o, T>, Error> {
    let pt_len = ciphertext_and_tag
        .len()
        .checked_sub(AEAD_TAG_LEN)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    (pt_len <= AEAD_MAX_PLAINTEXT_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some((ct, tag_slice)) = ciphertext_and_tag.split_at_checked(pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let tag: [u8; AEAD_TAG_LEN] =
        tag_slice.try_into().map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let Some(dst) = out.get_mut(..pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    Ok((ct, tag, dst))
}

pub(crate) fn aead_seal_in_place(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], Error> {
    seal_inout(key, nonce, aad, InOutBuf::from(buf))
}

pub(crate) fn aead_open_in_place(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; AEAD_TAG_LEN],
) -> Result<(), Error> {
    if let Err(err) = open_inout(key, nonce, aad, InOutBuf::from(&mut *buf), tag) {
        buf.zeroize();
        return Err(err);
    }
    Ok(())
}

fn seal_inout(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    buf: InOutBuf<'_, '_, u8>,
) -> Result<[u8; AEAD_TAG_LEN], Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    match key.algorithm() {
        AeadAlgorithm::Aes128Gcm => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes128Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
        AeadAlgorithm::Aes256Gcm => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let n: &[u8; AEAD_XNONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher =
                XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
        AeadAlgorithm::Aes128GcmSiv => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes128GcmSiv::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
        AeadAlgorithm::Aes256GcmSiv => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes256GcmSiv::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            Ok(cipher.encrypt_inout_detached(n.into(), aad, buf).map_err(|_| invalid())?.into())
        }
    }
}

fn open_inout(
    key: &AeadKey,
    nonce: &[u8],
    aad: &[u8],
    buf: InOutBuf<'_, '_, u8>,
    tag: &[u8; AEAD_TAG_LEN],
) -> Result<(), Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let auth_err = |_| Error::new(ErrorKind::InvalidData);
    match key.algorithm() {
        AeadAlgorithm::Aes128Gcm => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes128Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
        AeadAlgorithm::Aes256Gcm => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let n: &[u8; AEAD_XNONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher =
                XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
        AeadAlgorithm::Aes128GcmSiv => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes128GcmSiv::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
        AeadAlgorithm::Aes256GcmSiv => {
            let n: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
            let cipher = Aes256GcmSiv::new_from_slice(key.as_bytes()).map_err(|_| invalid())?;
            cipher.decrypt_inout_detached(n.into(), aad, buf, tag.into()).map_err(auth_err)
        }
    }
}

/// Computes a cryptographic digest over `data` into a fixed-capacity [`Digest`].
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if an XOF `output_len` is `0` or
/// exceeds `64` (use [`xof_squeeze`] for longer bounded outputs up to
/// [`HASH_MAX_XOF_LEN`]).
pub fn try_hash(algorithm: HashAlgorithm, data: &[u8]) -> Result<Digest, Error> {
    algorithm.validate_digest()?;
    let mut bytes = [0_u8; 64];
    let len = algorithm.digest_len();
    if let Some(dst) = bytes.get_mut(..len) {
        let _ = xof_squeeze(algorithm, data, dst)?;
    }
    Ok(Digest { algorithm, bytes })
}

/// Computes a cryptographic hash digest over `data`.
///
/// For fixed digests this always returns the exact digest; for invalid XOF
/// bounds (`output_len == 0` or `> 64`), prefer [`try_hash`] or [`xof_squeeze`].
#[must_use]
pub fn hash(algorithm: HashAlgorithm, data: &[u8]) -> Digest {
    try_hash(algorithm, data).unwrap_or(Digest { algorithm, bytes: [0_u8; 64] })
}

/// Computes a cryptographic hash or extendable output (`Blake3Xof`, `Shake128`,
/// `Shake256`) over `data` into `dst`, returning the bytes written.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if an XOF `output_len` is `0`, exceeds
/// [`HASH_MAX_XOF_LEN`], or `dst.len()` is smaller than the requested output
/// length.
pub fn xof_squeeze(algorithm: HashAlgorithm, data: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let out_len = algorithm.validate_xof()?;
    let Some(target) = dst.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    match algorithm {
        HashAlgorithm::Sha256 => target.copy_from_slice(&Sha256::digest(data)),
        HashAlgorithm::Sha384 => target.copy_from_slice(&Sha384::digest(data)),
        HashAlgorithm::Sha512 => target.copy_from_slice(&Sha512::digest(data)),
        HashAlgorithm::Blake3 => target.copy_from_slice(blake3::hash(data).as_bytes()),
        HashAlgorithm::Blake3Xof { .. } => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(data);
            hasher.finalize_xof().fill(target);
        }
        HashAlgorithm::Blake2b512 => target.copy_from_slice(&Blake2b512::digest(data)),
        HashAlgorithm::Blake2b256 => target.copy_from_slice(&Blake2b::<U32>::digest(data)),
        HashAlgorithm::Blake2s256 => target.copy_from_slice(&Blake2s256::digest(data)),
        HashAlgorithm::Sha3_256 => target.copy_from_slice(&Sha3_256::digest(data)),
        HashAlgorithm::Sha3_384 => target.copy_from_slice(&Sha3_384::digest(data)),
        HashAlgorithm::Sha3_512 => target.copy_from_slice(&Sha3_512::digest(data)),
        HashAlgorithm::Shake128 { .. } => {
            let mut hasher = Shake128::default();
            hasher.update(data);
            hasher.finalize_xof().read(target);
        }
        HashAlgorithm::Shake256 { .. } => {
            let mut hasher = Shake256::default();
            hasher.update(data);
            hasher.finalize_xof().read(target);
        }
    }
    Ok(out_len)
}

#[cfg(test)]
#[path = "../tests/unit/portable/crypto.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/crypto.rs"]
mod proofs;
