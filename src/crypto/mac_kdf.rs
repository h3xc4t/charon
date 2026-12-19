//! Cryptographic MAC and KDF operations (`crypto` feature).

use alloc::vec::Vec;
use core::fmt;
use core::mem::MaybeUninit;

use blake2::{Blake2bMac512, Blake2sMac256};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _, SimpleHmac};
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use crate::error::{Error, ErrorKind};

/// Maximum accepted MAC key length in bytes (4 KiB; accommodates long RFC 4231
/// HMAC keys without unbounded allocation).
pub const MAC_MAX_KEY_LEN: usize = 4096;

/// Maximum accepted KDF salt length in bytes for inline [`KdfParams`].
pub const KDF_MAX_SALT_LEN: usize = 64;

/// Maximum accepted KDF info/context length in bytes for inline [`KdfParams`].
pub const KDF_MAX_INFO_LEN: usize = 128;

/// Maximum accepted KDF input keying material length in bytes (4 KiB).
pub const KDF_MAX_KEY_LEN: usize = 4096;

/// Maximum per-operation KDF derived output length in bytes (1 KiB).
pub const KDF_MAX_OUTPUT_LEN: usize = 1024;

/// Supported cryptographic message authentication code algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacAlgorithm {
    /// HMAC-SHA-256 (32-byte tag).
    HmacSha256,
    /// HMAC-SHA-384 (48-byte tag).
    HmacSha384,
    /// HMAC-SHA-512 (64-byte tag).
    HmacSha512,
    /// HMAC-SHA3-256 (32-byte tag).
    HmacSha3_256,
    /// HMAC-SHA3-512 (64-byte tag).
    HmacSha3_512,
    /// Keyed BLAKE3 (32-byte key required, 32-byte tag).
    Blake3Keyed,
    /// Keyed `BLAKE2b` MAC (1..=64-byte key, 64-byte tag).
    Blake2bMac,
    /// Keyed `BLAKE2s` MAC (1..=32-byte key, 32-byte tag).
    Blake2sMac,
}

impl MacAlgorithm {
    /// Output tag length in bytes.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::HmacSha256 | Self::HmacSha3_256 | Self::Blake3Keyed | Self::Blake2sMac => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 | Self::HmacSha3_512 | Self::Blake2bMac => 64,
        }
    }

    /// Valid `(min, max)` secret key length range in bytes.
    #[must_use]
    pub const fn key_len_range(self) -> (usize, usize) {
        match self {
            Self::HmacSha256
            | Self::HmacSha384
            | Self::HmacSha512
            | Self::HmacSha3_256
            | Self::HmacSha3_512 => (1, MAC_MAX_KEY_LEN),
            Self::Blake3Keyed => (32, 32),
            Self::Blake2bMac => (1, 64),
            Self::Blake2sMac => (1, 32),
        }
    }
}

/// Owned MAC key wiped with `zeroize` on drop and redacted in [`fmt::Debug`].
/// Neither `Copy` nor `Clone`: share across operations via `Arc`.
///
#[doc = include_str!("../../tests/doctest/compile-fail/portable/crypto/mac_key_not_clone.md")]
pub struct MacKey {
    algorithm: MacAlgorithm,
    bytes: Vec<u8>,
}

impl MacKey {
    /// Copies `key` into fallibly allocated owned storage after validating its
    /// length for `algorithm`.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `key.len()` lies outside
    ///   `algorithm.key_len_range()`.
    /// * [`ErrorKind::OutOfMemory`] if key storage fails to allocate.
    pub fn from_slice(algorithm: MacAlgorithm, key: &[u8]) -> Result<Self, Error> {
        let (min, max) = algorithm.key_len_range();
        if key.len() < min || key.len() > max {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let bytes = crate::fallible::to_vec(key)?;
        Ok(Self { algorithm, bytes })
    }

    /// Bound MAC algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> MacAlgorithm {
        self.algorithm
    }
}

impl Drop for MacKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Fixed-capacity MAC tag with constant-time [`PartialEq`] equality
/// (`subtle::ConstantTimeEq`).
#[derive(Clone, Copy)]
pub struct MacTag {
    algorithm: MacAlgorithm,
    bytes: [u8; 64],
}

impl MacTag {
    /// Algorithm that produced this tag.
    #[must_use]
    pub const fn algorithm(&self) -> MacAlgorithm {
        self.algorithm
    }

    /// Tag length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.algorithm.tag_len()
    }

    /// Always `false`: every supported MAC produces at least 32 bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Active tag bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len()).unwrap_or(&[])
    }
}

impl PartialEq for MacTag {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }
}

impl Eq for MacTag {}

impl fmt::Debug for MacTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacTag")
            .field("algorithm", &self.algorithm)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// Computes a [`MacTag`] over `data` using `key`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if internal key setup rejects `key`.
pub fn mac(key: &MacKey, data: &[u8]) -> Result<MacTag, Error> {
    let mut bytes = [0_u8; 64];
    let invalid = || Error::new(ErrorKind::InvalidInput);
    match key.algorithm {
        MacAlgorithm::HmacSha256 => {
            let mut m = Hmac::<Sha256>::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            let out = m.finalize().into_bytes();
            if let Some(dst) = bytes.get_mut(..32) {
                dst.copy_from_slice(&out);
            }
        }
        MacAlgorithm::HmacSha384 => {
            let mut m = Hmac::<Sha384>::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            let out = m.finalize().into_bytes();
            if let Some(dst) = bytes.get_mut(..48) {
                dst.copy_from_slice(&out);
            }
        }
        MacAlgorithm::HmacSha512 => {
            let mut m = Hmac::<Sha512>::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            bytes.copy_from_slice(&m.finalize().into_bytes());
        }
        MacAlgorithm::HmacSha3_256 => {
            let mut m =
                SimpleHmac::<Sha3_256>::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            let out = m.finalize().into_bytes();
            if let Some(dst) = bytes.get_mut(..32) {
                dst.copy_from_slice(&out);
            }
        }
        MacAlgorithm::HmacSha3_512 => {
            let mut m =
                SimpleHmac::<Sha3_512>::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            bytes.copy_from_slice(&m.finalize().into_bytes());
        }
        MacAlgorithm::Blake3Keyed => {
            let raw: &[u8; 32] = key.bytes.as_slice().try_into().map_err(|_| invalid())?;
            let out = blake3::keyed_hash(raw, data);
            if let Some(dst) = bytes.get_mut(..32) {
                dst.copy_from_slice(out.as_bytes());
            }
        }
        MacAlgorithm::Blake2bMac => {
            let mut m = Blake2bMac512::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            bytes.copy_from_slice(&m.finalize().into_bytes());
        }
        MacAlgorithm::Blake2sMac => {
            let mut m = Blake2sMac256::new_from_slice(&key.bytes).map_err(|_| invalid())?;
            m.update(data);
            let out = m.finalize().into_bytes();
            if let Some(dst) = bytes.get_mut(..32) {
                dst.copy_from_slice(&out);
            }
        }
    }
    Ok(MacTag { algorithm: key.algorithm, bytes })
}

/// Computes a MAC tag over `data` into `dst`, returning the tag byte length.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `dst.len() < key.algorithm().tag_len()`.
pub fn mac_into(key: &MacKey, data: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let tag_len = key.algorithm.tag_len();
    let Some(target) = dst.get_mut(..tag_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let tag = mac(key, data)?;
    target.copy_from_slice(tag.as_bytes());
    Ok(tag_len)
}

/// Like [`mac_into`], writing into an uninitialised destination slice.
pub(crate) fn mac_uninit(
    key: &MacKey,
    data: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    let tag_len = key.algorithm.tag_len();
    let Some(target) = dst.get_mut(..tag_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let tag = mac(key, data)?;
    target.write_copy_of_slice(tag.as_bytes());
    Ok(tag_len)
}

/// Verifies `tag` over `data` against `key` in constant time (`subtle`).
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `tag.len() != key.algorithm().tag_len()`.
/// * [`ErrorKind::InvalidData`] if the tag does not match.
pub fn mac_verify(key: &MacKey, data: &[u8], tag: &[u8]) -> Result<(), Error> {
    let expected_len = key.algorithm.tag_len();
    if tag.len() != expected_len {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let computed = mac(key, data)?;
    if bool::from(computed.as_bytes().ct_eq(tag)) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidData))
    }
}

/// Supported key derivation algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfAlgorithm {
    /// HKDF-SHA-256 extract + expand (RFC 5869).
    HkdfSha256,
    /// HKDF-SHA-384 extract + expand (RFC 5869).
    HkdfSha384,
    /// HKDF-SHA-512 extract + expand (RFC 5869).
    HkdfSha512,
    /// BLAKE3 `derive_key` mode with a UTF-8 context string in `info`.
    Blake3DeriveKey,
}

impl KdfAlgorithm {
    /// Maximum derived byte length supported per operation ([`KDF_MAX_OUTPUT_LEN`]).
    #[must_use]
    pub const fn max_output_len(self) -> usize {
        KDF_MAX_OUTPUT_LEN
    }
}

/// Owned input keying material for KDF operations, wiped with `zeroize` on drop
/// and redacted in [`fmt::Debug`]. Neither `Copy` nor `Clone`: share across
/// operations via `Arc`.
///
#[doc = include_str!("../../tests/doctest/compile-fail/portable/crypto/kdf_key_not_clone.md")]
pub struct KdfKey {
    algorithm: KdfAlgorithm,
    bytes: Vec<u8>,
}

impl KdfKey {
    /// Copies non-empty input keying material (up to [`KDF_MAX_KEY_LEN`] bytes)
    /// into fallibly allocated owned storage.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `ikm` is empty or exceeds [`KDF_MAX_KEY_LEN`].
    /// * [`ErrorKind::OutOfMemory`] if key storage fails to allocate.
    pub fn from_slice(algorithm: KdfAlgorithm, ikm: &[u8]) -> Result<Self, Error> {
        if ikm.is_empty() || ikm.len() > KDF_MAX_KEY_LEN {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let bytes = crate::fallible::to_vec(ikm)?;
        Ok(Self { algorithm, bytes })
    }

    /// Bound KDF algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> KdfAlgorithm {
        self.algorithm
    }
}

impl Drop for KdfKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for KdfKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdfKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Inline salt, info/context, and output length parameters for
/// [`kdf_derive`] and [`SyscallOp::Kdf`](crate::op::SyscallOp::Kdf).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfParams {
    salt: heapless::Vec<u8, KDF_MAX_SALT_LEN>,
    info: heapless::Vec<u8, KDF_MAX_INFO_LEN>,
    output_len: u16,
}

impl KdfParams {
    /// Builds checked KDF parameters with `output_len` in `1..=KDF_MAX_OUTPUT_LEN`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `salt.len() > KDF_MAX_SALT_LEN`,
    /// `info.len() > KDF_MAX_INFO_LEN`, or `output_len` lies outside
    /// `1..=KDF_MAX_OUTPUT_LEN`.
    pub fn new(salt: &[u8], info: &[u8], output_len: u16) -> Result<Self, Error> {
        let len = usize::from(output_len);
        if len == 0 || len > KDF_MAX_OUTPUT_LEN {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let mut salt_vec = heapless::Vec::new();
        salt_vec.extend_from_slice(salt).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let mut info_vec = heapless::Vec::new();
        info_vec.extend_from_slice(info).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        Ok(Self { salt: salt_vec, info: info_vec, output_len })
    }

    /// Salt bytes (`salt` is unused/must be empty for [`KdfAlgorithm::Blake3DeriveKey`]).
    #[must_use]
    pub fn salt(&self) -> &[u8] {
        self.salt.as_slice()
    }

    /// Info / context bytes.
    #[must_use]
    pub fn info(&self) -> &[u8] {
        self.info.as_slice()
    }

    /// Requested output byte count (`1..=KDF_MAX_OUTPUT_LEN`).
    #[must_use]
    pub const fn output_len(&self) -> usize {
        crate::num::usize_from_u16(self.output_len)
    }

    /// Validates parameter combinations for `algorithm` at submit or entry.
    pub(crate) fn validate_for(&self, algorithm: KdfAlgorithm) -> Result<(), Error> {
        let out_len = self.output_len();
        if out_len == 0 || out_len > KDF_MAX_OUTPUT_LEN {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if algorithm == KdfAlgorithm::Blake3DeriveKey
            && (!self.salt.is_empty() || core::str::from_utf8(self.info.as_slice()).is_err())
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(())
    }
}

/// Derives `params.output_len()` bytes from `key` and `params` into `dst`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `params` is invalid for `key.algorithm()`
/// or `dst.len() < params.output_len()`.
pub fn kdf_derive(key: &KdfKey, params: &KdfParams, dst: &mut [u8]) -> Result<usize, Error> {
    params.validate_for(key.algorithm)?;
    let out_len = params.output_len();
    let Some(target) = dst.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if let Err(err) = kdf_fill(key, params, target) {
        target.zeroize();
        return Err(err);
    }
    Ok(out_len)
}

/// Like [`kdf_derive`], writing into an uninitialised destination slice and
/// wiping on failure.
pub(crate) fn kdf_derive_uninit(
    key: &KdfKey,
    params: &KdfParams,
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    params.validate_for(key.algorithm)?;
    let out_len = params.output_len();
    let Some(target) = dst.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let mut tmp = [0_u8; KDF_MAX_OUTPUT_LEN];
    let Some(slice) = tmp.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let res = kdf_fill(key, params, slice);
    if res.is_ok() {
        target.write_copy_of_slice(slice);
    }
    tmp.zeroize();
    res?;
    Ok(out_len)
}

fn kdf_fill(key: &KdfKey, params: &KdfParams, out: &mut [u8]) -> Result<(), Error> {
    let salt = if params.salt.is_empty() { None } else { Some(params.salt.as_slice()) };
    let info = params.info.as_slice();
    match key.algorithm {
        KdfAlgorithm::HkdfSha256 => {
            let kdf = Hkdf::<Sha256>::new(salt, &key.bytes);
            kdf.expand(info, out).map_err(|_| Error::new(ErrorKind::InvalidInput))
        }
        KdfAlgorithm::HkdfSha384 => {
            let kdf = Hkdf::<Sha384>::new(salt, &key.bytes);
            kdf.expand(info, out).map_err(|_| Error::new(ErrorKind::InvalidInput))
        }
        KdfAlgorithm::HkdfSha512 => {
            let kdf = Hkdf::<Sha512>::new(salt, &key.bytes);
            kdf.expand(info, out).map_err(|_| Error::new(ErrorKind::InvalidInput))
        }
        KdfAlgorithm::Blake3DeriveKey => {
            let ctx =
                core::str::from_utf8(info).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let mut hasher = blake3::Hasher::new_derive_key(ctx);
            hasher.update(&key.bytes);
            let mut reader = hasher.finalize_xof();
            reader.fill(out);
            Ok(())
        }
    }
}
