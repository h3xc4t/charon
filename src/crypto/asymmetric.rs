//! Audited asymmetric cryptography: signatures, key agreement / ML-KEM, and
//! HPKE (RFC 9180) buffer encryption (`crypto` feature).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::mem::MaybeUninit;

use ed25519_dalek as _;
use hpke::aead::{AesGcm128, AesGcm256, ChaCha20Poly1305 as HpkeChaCha20};
use hpke::kdf::{HkdfSha256, HkdfSha384};
use hpke::kem::{DhP256HkdfSha256, DhP384HkdfSha384, MlKem768 as HpkeMlKem768, X25519HkdfSha256};
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use ml_kem::{
    Decapsulate as _, DecapsulationKey, Encapsulate as _, EncapsulationKey, KeyExport as _,
    MlKem768, Seed,
};
use p256::ecdsa::signature::{Signer as _, Verifier as _, hazmat::PrehashVerifier as _};
use pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use zeroize::Zeroize as _;

use crate::error::{Error, ErrorKind};

/// Minimum accepted RSA modulus size in bytes (2048 bits).
pub const RSA_MIN_MODULUS_BYTES: usize = 256;

/// Maximum accepted asymmetric signature buffer length in bytes (1 KiB).
pub const SIGNATURE_MAX_LEN: usize = 1024;

/// Maximum accepted peer public key / encapsulation / ciphertext input length
/// in bytes for [`SyscallOp::KeyExchange`](crate::op::SyscallOp::KeyExchange).
pub const KEY_EXCHANGE_MAX_INPUT_LEN: usize = 2048;

/// Maximum inline `info` length for [`HpkeInfo`].
pub const HPKE_MAX_INFO_LEN: usize = 128;

/// Supported signing algorithms (for [`SigningKey`] and [`sign`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignAlgorithm {
    /// Pure Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 (DER-encoded signature).
    EcdsaP256Sha256,
    /// ECDSA over NIST P-384 with SHA-384 (DER-encoded signature).
    EcdsaP384Sha384,
    /// RSA-PSS with SHA-256 (minimum 2048-bit modulus).
    RsaPssSha256,
    /// RSA-PSS with SHA-384 (minimum 2048-bit modulus).
    RsaPssSha384,
    /// RSA-PSS with SHA-512 (minimum 2048-bit modulus).
    RsaPssSha512,
}

impl SignAlgorithm {
    /// Maximum signature byte length produced for this algorithm (for RSA, equal
    /// to the key modulus size, bounded by [`SIGNATURE_MAX_LEN`]).
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::EcdsaP256Sha256 => 72,
            Self::EcdsaP384Sha384 => 104,
            Self::RsaPssSha256 | Self::RsaPssSha384 | Self::RsaPssSha512 => SIGNATURE_MAX_LEN,
        }
    }

    /// Corresponding verification algorithm.
    #[must_use]
    pub const fn verify_algorithm(self) -> VerifyAlgorithm {
        match self {
            Self::Ed25519 => VerifyAlgorithm::Ed25519,
            Self::EcdsaP256Sha256 => VerifyAlgorithm::EcdsaP256Sha256,
            Self::EcdsaP384Sha384 => VerifyAlgorithm::EcdsaP384Sha384,
            Self::RsaPssSha256 => VerifyAlgorithm::RsaPssSha256,
            Self::RsaPssSha384 => VerifyAlgorithm::RsaPssSha384,
            Self::RsaPssSha512 => VerifyAlgorithm::RsaPssSha512,
        }
    }
}

/// Supported signature verification algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifyAlgorithm {
    /// Pure Ed25519 strict verification (RFC 8032).
    Ed25519,
    /// ECDSA P-256 with SHA-256 (DER-encoded signature).
    EcdsaP256Sha256,
    /// ECDSA P-256 with SHA-384 (DER-encoded signature).
    EcdsaP256Sha384,
    /// ECDSA P-384 with SHA-256 (DER-encoded signature).
    EcdsaP384Sha256,
    /// ECDSA P-384 with SHA-384 (DER-encoded signature).
    EcdsaP384Sha384,
    /// RSA-PSS with SHA-256.
    RsaPssSha256,
    /// RSA-PSS with SHA-384.
    RsaPssSha384,
    /// RSA-PSS with SHA-512.
    RsaPssSha512,
    /// RSA PKCS#1 v1.5 verification with SHA-256.
    RsaPkcs1v15Sha256,
    /// RSA PKCS#1 v1.5 verification with SHA-384.
    RsaPkcs1v15Sha384,
    /// RSA PKCS#1 v1.5 verification with SHA-512.
    RsaPkcs1v15Sha512,
}

enum SigningKeyInner {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Rsa(Box<RsaPrivateKey>),
}

/// Owned asymmetric signing key, wiped on drop and redacted in [`fmt::Debug`].
/// Neither `Copy` nor `Clone`: share across operations via `Arc`.
///
#[doc = include_str!("../../tests/doctest/compile-fail/portable/crypto/signing_key_not_clone.md")]
pub struct SigningKey {
    algorithm: SignAlgorithm,
    inner: SigningKeyInner,
}

impl SigningKey {
    /// Creates an Ed25519 signing key from a 32-byte RFC 8032 seed.
    #[must_use]
    pub fn ed25519_from_seed(seed: &[u8; 32]) -> Self {
        Self {
            algorithm: SignAlgorithm::Ed25519,
            inner: SigningKeyInner::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)),
        }
    }

    /// Creates a signing key from raw key bytes (`32` for Ed25519/P-256,
    /// `48` for P-384). RSA keys must use [`Self::from_pkcs8_der`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `algorithm` requires PKCS#8 or
    /// `bytes` has invalid length or scalar range.
    pub fn from_raw_bytes(algorithm: SignAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let inner = match algorithm {
            SignAlgorithm::Ed25519 => {
                let raw: &[u8; 32] = bytes.try_into().map_err(|_| invalid())?;
                SigningKeyInner::Ed25519(ed25519_dalek::SigningKey::from_bytes(raw))
            }
            SignAlgorithm::EcdsaP256Sha256 => {
                let sk = p256::ecdsa::SigningKey::from_slice(bytes).map_err(|_| invalid())?;
                SigningKeyInner::P256(sk)
            }
            SignAlgorithm::EcdsaP384Sha384 => {
                let sk = p384::ecdsa::SigningKey::from_slice(bytes).map_err(|_| invalid())?;
                SigningKeyInner::P384(sk)
            }
            SignAlgorithm::RsaPssSha256
            | SignAlgorithm::RsaPssSha384
            | SignAlgorithm::RsaPssSha512 => return Err(invalid()),
        };
        Ok(Self { algorithm, inner })
    }

    /// Decodes an unencrypted PKCS#8 DER private key for `algorithm`.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `der` fails to parse or an RSA key has
    ///   modulus shorter than 2048 bits (`RSA_MIN_MODULUS_BYTES`) or larger than
    ///   `SIGNATURE_MAX_LEN`.
    /// * [`ErrorKind::OutOfMemory`] if heap storage for an RSA key fails to
    ///   allocate.
    pub fn from_pkcs8_der(algorithm: SignAlgorithm, der: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let inner = match algorithm {
            SignAlgorithm::Ed25519 => {
                let sk = ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| invalid())?;
                SigningKeyInner::Ed25519(sk)
            }
            SignAlgorithm::EcdsaP256Sha256 => {
                let sk = p256::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| invalid())?;
                SigningKeyInner::P256(sk)
            }
            SignAlgorithm::EcdsaP384Sha384 => {
                let sk = p384::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| invalid())?;
                SigningKeyInner::P384(sk)
            }
            SignAlgorithm::RsaPssSha256
            | SignAlgorithm::RsaPssSha384
            | SignAlgorithm::RsaPssSha512 => {
                let sk = RsaPrivateKey::from_pkcs8_der(der).map_err(|_| invalid())?;
                let modulus_len = sk.size();
                if !(RSA_MIN_MODULUS_BYTES..=SIGNATURE_MAX_LEN).contains(&modulus_len) {
                    return Err(invalid());
                }
                SigningKeyInner::Rsa(crate::fallible::boxed(sk)?)
            }
        };
        Ok(Self { algorithm, inner })
    }

    /// Bound signing algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SignAlgorithm {
        self.algorithm
    }

    /// Maximum signature byte length produced by this key.
    #[must_use]
    pub fn max_signature_len(&self) -> usize {
        match &self.inner {
            SigningKeyInner::Ed25519(_) => 64,
            SigningKeyInner::P256(_) => 72,
            SigningKeyInner::P384(_) => 104,
            SigningKeyInner::Rsa(sk) => sk.size(),
        }
    }

    /// Derives the matching [`VerifyingKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::OutOfMemory`] if allocating an RSA public key fails.
    pub fn verifying_key(&self) -> Result<VerifyingKey, Error> {
        let alg = self.algorithm.verify_algorithm();
        let inner = match &self.inner {
            SigningKeyInner::Ed25519(sk) => VerifyingKeyInner::Ed25519(sk.verifying_key()),
            SigningKeyInner::P256(sk) => VerifyingKeyInner::P256(*sk.verifying_key()),
            SigningKeyInner::P384(sk) => VerifyingKeyInner::P384(*sk.verifying_key()),
            SigningKeyInner::Rsa(sk) => {
                let pk = sk.to_public_key();
                VerifyingKeyInner::Rsa(alloc::sync::Arc::new(pk))
            }
        };
        Ok(VerifyingKey { algorithm: alg, inner })
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        // `PrivateKey` / `SigningKey` variants already wipe secret material on drop.
        let _ = &self.inner;
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .field("inner", &"[redacted]")
            .finish()
    }
}

#[derive(Clone)]
enum VerifyingKeyInner {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Rsa(alloc::sync::Arc<RsaPublicKey>),
}

/// Public verification key for [`verify`] and
/// [`SyscallOp::Verify`](crate::op::SyscallOp::Verify).
#[derive(Clone)]
pub struct VerifyingKey {
    algorithm: VerifyAlgorithm,
    inner: VerifyingKeyInner,
}

impl VerifyingKey {
    /// Decodes a public key from raw encoding:
    /// * `Ed25519`: 32-byte compressed point.
    /// * `EcdsaP256*` / `EcdsaP384*`: SEC1 compressed or uncompressed point.
    /// * `Rsa*`: PKCS#1 DER public key (`RSAPublicKey`, >= 2048 bits).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if decoding fails or an RSA modulus
    /// is below 2048 bits.
    pub fn from_raw(algorithm: VerifyAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let inner = match algorithm {
            VerifyAlgorithm::Ed25519 => {
                let raw: &[u8; 32] = bytes.try_into().map_err(|_| invalid())?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(raw).map_err(|_| invalid())?;
                VerifyingKeyInner::Ed25519(vk)
            }
            VerifyAlgorithm::EcdsaP256Sha256 | VerifyAlgorithm::EcdsaP256Sha384 => {
                let vk =
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| invalid())?;
                VerifyingKeyInner::P256(vk)
            }
            VerifyAlgorithm::EcdsaP384Sha256 | VerifyAlgorithm::EcdsaP384Sha384 => {
                let vk =
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| invalid())?;
                VerifyingKeyInner::P384(vk)
            }
            VerifyAlgorithm::RsaPssSha256
            | VerifyAlgorithm::RsaPssSha384
            | VerifyAlgorithm::RsaPssSha512
            | VerifyAlgorithm::RsaPkcs1v15Sha256
            | VerifyAlgorithm::RsaPkcs1v15Sha384
            | VerifyAlgorithm::RsaPkcs1v15Sha512 => {
                let pk = RsaPublicKey::from_pkcs1_der(bytes).map_err(|_| invalid())?;
                if pk.size() < RSA_MIN_MODULUS_BYTES || pk.size() > SIGNATURE_MAX_LEN {
                    return Err(invalid());
                }
                VerifyingKeyInner::Rsa(alloc::sync::Arc::new(pk))
            }
        };
        Ok(Self { algorithm, inner })
    }

    /// Decodes a public key from `SubjectPublicKeyInfo` (SPKI) DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if SPKI decoding fails or an RSA
    /// modulus is below 2048 bits.
    pub fn from_spki_der(algorithm: VerifyAlgorithm, der: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let inner = match algorithm {
            VerifyAlgorithm::Ed25519 => {
                let vk =
                    ed25519_dalek::VerifyingKey::from_public_key_der(der).map_err(|_| invalid())?;
                VerifyingKeyInner::Ed25519(vk)
            }
            VerifyAlgorithm::EcdsaP256Sha256 | VerifyAlgorithm::EcdsaP256Sha384 => {
                let vk =
                    p256::ecdsa::VerifyingKey::from_public_key_der(der).map_err(|_| invalid())?;
                VerifyingKeyInner::P256(vk)
            }
            VerifyAlgorithm::EcdsaP384Sha256 | VerifyAlgorithm::EcdsaP384Sha384 => {
                let vk =
                    p384::ecdsa::VerifyingKey::from_public_key_der(der).map_err(|_| invalid())?;
                VerifyingKeyInner::P384(vk)
            }
            VerifyAlgorithm::RsaPssSha256
            | VerifyAlgorithm::RsaPssSha384
            | VerifyAlgorithm::RsaPssSha512
            | VerifyAlgorithm::RsaPkcs1v15Sha256
            | VerifyAlgorithm::RsaPkcs1v15Sha384
            | VerifyAlgorithm::RsaPkcs1v15Sha512 => {
                let pk = RsaPublicKey::from_public_key_der(der).map_err(|_| invalid())?;
                if pk.size() < RSA_MIN_MODULUS_BYTES || pk.size() > SIGNATURE_MAX_LEN {
                    return Err(invalid());
                }
                VerifyingKeyInner::Rsa(alloc::sync::Arc::new(pk))
            }
        };
        Ok(Self { algorithm, inner })
    }

    /// Bound verification algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> VerifyAlgorithm {
        self.algorithm
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

/// Signs `message` with `key` and writes the signature into `dst`, returning
/// the signature byte length.
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `dst.len()` is smaller than the produced
///   signature or key signing fails.
pub fn sign(key: &SigningKey, message: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let sig_len = key.max_signature_len();
    if dst.len() < sig_len {
        // Check exact actual signature length below for variable-size DER ECDSA,
        // so only fail upfront if even minimum DER/fixed length cannot fit.
    }
    match (&key.algorithm, &key.inner) {
        (SignAlgorithm::Ed25519, SigningKeyInner::Ed25519(sk)) => {
            let sig = sk.sign(message);
            let bytes = sig.to_bytes();
            let Some(target) = dst.get_mut(..bytes.len()) else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            target.copy_from_slice(&bytes);
            Ok(bytes.len())
        }
        (SignAlgorithm::EcdsaP256Sha256, SigningKeyInner::P256(sk)) => {
            let sig: p256::ecdsa::DerSignature = sk.sign(message);
            let bytes = sig.as_bytes();
            let Some(target) = dst.get_mut(..bytes.len()) else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            target.copy_from_slice(bytes);
            Ok(bytes.len())
        }
        (SignAlgorithm::EcdsaP384Sha384, SigningKeyInner::P384(sk)) => {
            let sig: p384::ecdsa::DerSignature = sk.sign(message);
            let bytes = sig.as_bytes();
            let Some(target) = dst.get_mut(..bytes.len()) else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            target.copy_from_slice(bytes);
            Ok(bytes.len())
        }
        (SignAlgorithm::RsaPssSha256, SigningKeyInner::Rsa(sk)) => {
            sign_rsa_pss::<Sha256>(sk, message, dst)
        }
        (SignAlgorithm::RsaPssSha384, SigningKeyInner::Rsa(sk)) => {
            sign_rsa_pss::<Sha384>(sk, message, dst)
        }
        (SignAlgorithm::RsaPssSha512, SigningKeyInner::Rsa(sk)) => {
            sign_rsa_pss::<Sha512>(sk, message, dst)
        }
        (
            SignAlgorithm::Ed25519
            | SignAlgorithm::EcdsaP256Sha256
            | SignAlgorithm::EcdsaP384Sha384
            | SignAlgorithm::RsaPssSha256
            | SignAlgorithm::RsaPssSha384
            | SignAlgorithm::RsaPssSha512,
            _,
        ) => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

/// Like [`sign`], writing into an uninitialised destination slice.
pub(crate) fn sign_uninit(
    key: &SigningKey,
    message: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    let mut tmp = [0_u8; SIGNATURE_MAX_LEN];
    let len = sign(key, message, &mut tmp)?;
    let Some(bytes) = tmp.get(..len) else {
        tmp.zeroize();
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some(target) = dst.get_mut(..len) else {
        tmp.zeroize();
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.write_copy_of_slice(bytes);
    tmp.zeroize();
    Ok(len)
}

fn sign_rsa_pss<D>(sk: &RsaPrivateKey, message: &[u8], dst: &mut [u8]) -> Result<usize, Error>
where
    D: sha2::Digest + rsa::signature::digest::FixedOutputReset + Clone + pkcs8::AssociatedOid,
{
    use rsa::signature::SignatureEncoding as _;
    let signer = rsa::pss::SigningKey::<D>::new(sk.clone());
    let sig = signer.try_sign(message).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let bytes = sig.to_bytes();
    let Some(target) = dst.get_mut(..bytes.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.copy_from_slice(&bytes);
    Ok(bytes.len())
}

/// Verifies `signature` over `message` under `key`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`] if signature decoding or verification fails.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let invalid = || Error::new(ErrorKind::InvalidData);
    match (&key.algorithm, &key.inner) {
        (VerifyAlgorithm::Ed25519, VerifyingKeyInner::Ed25519(vk)) => {
            let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| invalid())?;
            vk.verify_strict(message, &sig).map_err(|_| invalid())
        }
        (VerifyAlgorithm::EcdsaP256Sha256, VerifyingKeyInner::P256(vk)) => {
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            vk.verify(message, &sig).map_err(|_| invalid())
        }
        (VerifyAlgorithm::EcdsaP256Sha384, VerifyingKeyInner::P256(vk)) => {
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            let digest = Sha384::digest(message);
            vk.verify_prehash(&digest, &sig).map_err(|_| invalid())
        }
        (VerifyAlgorithm::EcdsaP384Sha256, VerifyingKeyInner::P384(vk)) => {
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            let digest = Sha256::digest(message);
            vk.verify_prehash(&digest, &sig).map_err(|_| invalid())
        }
        (VerifyAlgorithm::EcdsaP384Sha384, VerifyingKeyInner::P384(vk)) => {
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            vk.verify(message, &sig).map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPssSha256, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pss::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pss::VerifyingKey::<Sha256>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPssSha384, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pss::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pss::VerifyingKey::<Sha384>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPssSha512, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pss::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pss::VerifyingKey::<Sha512>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPkcs1v15Sha256, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPkcs1v15Sha384, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pkcs1v15::VerifyingKey::<Sha384>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        (VerifyAlgorithm::RsaPkcs1v15Sha512, VerifyingKeyInner::Rsa(pk)) => {
            let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| invalid())?;
            rsa::pkcs1v15::VerifyingKey::<Sha512>::new((**pk).clone())
                .verify(message, &sig)
                .map_err(|_| invalid())
        }
        _ => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

/// Supported Diffie-Hellman key agreement and KEM decapsulation algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyExchangeAlgorithm {
    /// X25519 (RFC 7748, 32-byte key/peer/shared secret).
    X25519,
    /// NIST P-256 ECDH (32-byte scalar, uncompressed X9.63 65-byte peer key, 32-byte secret).
    EcdhP256,
    /// NIST P-384 ECDH (48-byte scalar, uncompressed X9.63 97-byte peer key, 48-byte secret).
    EcdhP384,
    /// FIPS 203 ML-KEM-768 decapsulation (64-byte FIPS seed, 1088-byte ciphertext peer input,
    /// 32-byte shared secret).
    MlKem768,
}

impl KeyExchangeAlgorithm {
    /// Required secret key input length in bytes.
    #[must_use]
    pub const fn secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::EcdhP256 => 32,
            Self::EcdhP384 => 48,
            Self::MlKem768 => 64,
        }
    }

    /// Public / encapsulation key length in bytes.
    #[must_use]
    pub const fn public_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::EcdhP256 => 65,
            Self::EcdhP384 => 97,
            Self::MlKem768 => 1184,
        }
    }

    /// Expected peer input length (public key for DH, ciphertext for ML-KEM-768).
    #[must_use]
    pub const fn peer_input_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::EcdhP256 => 65,
            Self::EcdhP384 => 97,
            Self::MlKem768 => 1088,
        }
    }

    /// Derived raw shared secret length in bytes.
    #[must_use]
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::EcdhP256 | Self::MlKem768 => 32,
            Self::EcdhP384 => 48,
        }
    }
}

enum KxSecretInner {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    MlKem768(Box<DecapsulationKey<MlKem768>>),
}

/// Owned key-exchange or KEM decapsulation secret, wiped with `zeroize` on
/// drop and redacted in [`fmt::Debug`]. Neither `Copy` nor `Clone`: share
/// across operations via `Arc`.
///
#[doc = include_str!("../../tests/doctest/compile-fail/portable/crypto/kx_secret_not_clone.md")]
pub struct KeyExchangeSecret {
    algorithm: KeyExchangeAlgorithm,
    inner: KxSecretInner,
}

impl KeyExchangeSecret {
    /// Parses a secret key (or 64-byte FIPS 203 seed for [`KeyExchangeAlgorithm::MlKem768`]).
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `bytes` has invalid length or scalar range.
    /// * [`ErrorKind::OutOfMemory`] if heap storage for ML-KEM-768 fails to allocate.
    pub fn from_bytes(algorithm: KeyExchangeAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let inner = match algorithm {
            KeyExchangeAlgorithm::X25519 => {
                let raw: [u8; 32] = bytes.try_into().map_err(|_| invalid())?;
                KxSecretInner::X25519(x25519_dalek::StaticSecret::from(raw))
            }
            KeyExchangeAlgorithm::EcdhP256 => {
                let sk = p256::SecretKey::from_slice(bytes).map_err(|_| invalid())?;
                KxSecretInner::P256(sk)
            }
            KeyExchangeAlgorithm::EcdhP384 => {
                let sk = p384::SecretKey::from_slice(bytes).map_err(|_| invalid())?;
                KxSecretInner::P384(sk)
            }
            KeyExchangeAlgorithm::MlKem768 => {
                let raw: [u8; 64] = bytes.try_into().map_err(|_| invalid())?;
                let seed = Seed::from(raw);
                let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
                KxSecretInner::MlKem768(crate::fallible::boxed(dk)?)
            }
        };
        Ok(Self { algorithm, inner })
    }

    /// Bound key-exchange algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> KeyExchangeAlgorithm {
        self.algorithm
    }

    /// Writes the corresponding public / encapsulation key into `dst`,
    /// returning the bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `dst.len() < self.algorithm().public_len()`.
    pub fn public_bytes(&self, dst: &mut [u8]) -> Result<usize, Error> {
        let needed = self.algorithm.public_len();
        let Some(target) = dst.get_mut(..needed) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        match &self.inner {
            KxSecretInner::X25519(sk) => {
                let pk = x25519_dalek::PublicKey::from(sk);
                target.copy_from_slice(pk.as_bytes());
            }
            KxSecretInner::P256(sk) => {
                let sec1 =
                    p256::elliptic_curve::sec1::Sec1Point::<p256::NistP256>::from(sk.public_key());
                if sec1.as_bytes().len() != needed {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                target.copy_from_slice(sec1.as_bytes());
            }
            KxSecretInner::P384(sk) => {
                let sec1 =
                    p384::elliptic_curve::sec1::Sec1Point::<p384::NistP384>::from(sk.public_key());
                if sec1.as_bytes().len() != needed {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                target.copy_from_slice(sec1.as_bytes());
            }
            KxSecretInner::MlKem768(dk) => {
                let ek = dk.encapsulation_key().to_bytes();
                if ek.as_slice().len() != needed {
                    return Err(Error::new(ErrorKind::InvalidInput));
                }
                target.copy_from_slice(ek.as_slice());
            }
        }
        Ok(needed)
    }
}

impl Drop for KeyExchangeSecret {
    fn drop(&mut self) {
        if let KxSecretInner::MlKem768(dk) = &mut self.inner {
            // `DecapsulationKey` implements `Drop` to zeroize; explicit zeroize not needed.
            let _ = dk;
        }
    }
}

impl fmt::Debug for KeyExchangeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyExchangeSecret")
            .field("algorithm", &self.algorithm)
            .field("inner", &"[redacted]")
            .finish()
    }
}

/// Performs ECDH key agreement or ML-KEM-768 decapsulation against
/// `peer_input` and writes the raw shared secret into `dst`.
///
/// Rejects non-contributory (all-zero) X25519 shared secrets per RFC 7748
/// with [`ErrorKind::InvalidData`], wiping `dst` on failure.
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `peer_input.len()` or `dst.len()` mismatches.
/// * [`ErrorKind::InvalidData`] if `peer_input` is invalid or non-contributory.
pub fn key_exchange(
    secret: &KeyExchangeSecret,
    peer_input: &[u8],
    dst: &mut [u8],
) -> Result<usize, Error> {
    if peer_input.len() != secret.algorithm.peer_input_len() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let out_len = secret.algorithm.shared_secret_len();
    let Some(target) = dst.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if let Err(err) = key_exchange_fill(&secret.inner, peer_input, target) {
        target.zeroize();
        return Err(err);
    }
    Ok(out_len)
}

/// Like [`key_exchange`], writing into an uninitialised destination slice and
/// wiping on failure.
pub(crate) fn key_exchange_uninit(
    secret: &KeyExchangeSecret,
    peer_input: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    if peer_input.len() != secret.algorithm.peer_input_len() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let out_len = secret.algorithm.shared_secret_len();
    let Some(target) = dst.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let mut tmp = [0_u8; 64];
    let Some(slice) = tmp.get_mut(..out_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let res = key_exchange_fill(&secret.inner, peer_input, slice);
    if res.is_ok() {
        target.write_copy_of_slice(slice);
    }
    tmp.zeroize();
    res?;
    Ok(out_len)
}

fn key_exchange_fill(
    inner: &KxSecretInner,
    peer_input: &[u8],
    target: &mut [u8],
) -> Result<(), Error> {
    match inner {
        KxSecretInner::X25519(sk) => {
            let raw: [u8; 32] =
                peer_input.try_into().map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let pk = x25519_dalek::PublicKey::from(raw);
            let ss = sk.diffie_hellman(&pk);
            if !ss.was_contributory() {
                return Err(Error::new(ErrorKind::InvalidData));
            }
            target.copy_from_slice(ss.as_bytes());
            Ok(())
        }
        KxSecretInner::P256(sk) => {
            let pk = p256::PublicKey::from_sec1_bytes(peer_input)
                .map_err(|_| Error::new(ErrorKind::InvalidData))?;
            let ss = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            target.copy_from_slice(ss.raw_secret_bytes().as_slice());
            Ok(())
        }
        KxSecretInner::P384(sk) => {
            let pk = p384::PublicKey::from_sec1_bytes(peer_input)
                .map_err(|_| Error::new(ErrorKind::InvalidData))?;
            let ss = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            target.copy_from_slice(ss.raw_secret_bytes().as_slice());
            Ok(())
        }
        KxSecretInner::MlKem768(dk) => {
            let ct: [u8; 1088] =
                peer_input.try_into().map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let ct_arr = ml_kem::array::Array::from(ct);
            let mut ss = dk.decapsulate(&ct_arr);
            target.copy_from_slice(ss.as_slice());
            ss.zeroize();
            Ok(())
        }
    }
}

/// Encapsulates a fresh shared secret under an ML-KEM-768 encapsulation key,
/// writing the 1088-byte ciphertext into `ct_dst` and 32-byte shared secret
/// into `ss_dst`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `ek_bytes` fails FIPS 203 validation
/// or either output slice is too short.
pub fn ml_kem768_encapsulate(
    ek_bytes: &[u8],
    ct_dst: &mut [u8],
    ss_dst: &mut [u8],
) -> Result<usize, Error> {
    let raw: [u8; 1184] = ek_bytes.try_into().map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let ek_arr = ml_kem::array::Array::from(raw);
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let Some(ct_target) = ct_dst.get_mut(..1088) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some(ss_target) = ss_dst.get_mut(..32) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let (ct, mut ss) = ek.encapsulate();
    ct_target.copy_from_slice(ct.as_slice());
    ss_target.copy_from_slice(ss.as_slice());
    ss.zeroize();
    Ok(1088)
}

/// Supported RFC 9180 HPKE ciphersuites (Base mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HpkeSuite {
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
    X25519HkdfSha256Aes128Gcm,
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, `ChaCha20Poly1305`.
    X25519HkdfSha256ChaCha20Poly1305,
    /// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
    P256HkdfSha256Aes128Gcm,
    /// DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM.
    P384HkdfSha384Aes256Gcm,
    /// ML-KEM-768 KEM, HKDF-SHA256, AES-128-GCM.
    MlKem768HkdfSha256Aes128Gcm,
}

impl HpkeSuite {
    /// Encapsulated key (`enc`) wire prefix length in bytes.
    #[must_use]
    pub const fn encapped_len(self) -> usize {
        match self {
            Self::X25519HkdfSha256Aes128Gcm | Self::X25519HkdfSha256ChaCha20Poly1305 => 32,
            Self::P256HkdfSha256Aes128Gcm => 65,
            Self::P384HkdfSha384Aes256Gcm => 97,
            Self::MlKem768HkdfSha256Aes128Gcm => 1088,
        }
    }

    /// Authentication tag length in bytes (`16`).
    #[must_use]
    pub const fn tag_len(self) -> usize {
        16
    }

    /// Wire overhead (`enc || tag`) added to ciphertext length.
    #[must_use]
    pub const fn wire_overhead(self) -> usize {
        self.encapped_len().saturating_add(self.tag_len())
    }

    /// Public key length in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519HkdfSha256Aes128Gcm | Self::X25519HkdfSha256ChaCha20Poly1305 => 32,
            Self::P256HkdfSha256Aes128Gcm => 65,
            Self::P384HkdfSha384Aes256Gcm => 97,
            Self::MlKem768HkdfSha256Aes128Gcm => 1184,
        }
    }
}

/// Inline HPKE `info` parameter (up to [`HPKE_MAX_INFO_LEN`] bytes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HpkeInfo {
    bytes: heapless::Vec<u8, HPKE_MAX_INFO_LEN>,
}

impl HpkeInfo {
    /// Empty HPKE `info`.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: heapless::Vec::new() }
    }

    /// Copies `slice` into inline HPKE `info` storage.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `slice.len() > HPKE_MAX_INFO_LEN`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, Error> {
        let mut bytes = heapless::Vec::new();
        bytes.extend_from_slice(slice).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        Ok(Self { bytes })
    }

    /// The `info` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Recipient public key for [`hpke_seal`] and
/// [`SyscallOp::AsymmetricSeal`](crate::op::SyscallOp::AsymmetricSeal).
#[derive(Clone, PartialEq, Eq)]
pub struct HpkePublicKey {
    suite: HpkeSuite,
    bytes: Vec<u8>,
}

impl HpkePublicKey {
    /// Validates and copies a serialized RFC 9180 recipient public key for `suite`.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `bytes` fails KEM validation.
    /// * [`ErrorKind::OutOfMemory`] if key storage fails to allocate.
    pub fn from_bytes(suite: HpkeSuite, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        match suite {
            HpkeSuite::X25519HkdfSha256Aes128Gcm | HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
                let _ = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::P256HkdfSha256Aes128Gcm => {
                let _ = <DhP256HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::P384HkdfSha384Aes256Gcm => {
                let _ = <DhP384HkdfSha384 as hpke::Kem>::PublicKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
                let _ = <HpkeMlKem768 as hpke::Kem>::PublicKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
        }
        let owned = crate::fallible::to_vec(bytes)?;
        Ok(Self { suite, bytes: owned })
    }

    /// Bound HPKE ciphersuite.
    #[must_use]
    pub const fn suite(&self) -> HpkeSuite {
        self.suite
    }

    /// Serialized public key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for HpkePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkePublicKey")
            .field("suite", &self.suite)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Owned recipient HPKE private key, wiped with `zeroize` on drop and redacted
/// in [`fmt::Debug`]. Neither `Copy` nor `Clone`: share via `Arc`.
///
#[doc = include_str!("../../tests/doctest/compile-fail/portable/crypto/hpke_private_key_not_clone.md")]
pub struct HpkePrivateKey {
    suite: HpkeSuite,
    bytes: Vec<u8>,
}

impl HpkePrivateKey {
    /// Validates and copies a serialized RFC 9180 private key for `suite`.
    ///
    /// # Errors
    ///
    /// * [`ErrorKind::InvalidInput`] if `bytes` fails KEM validation.
    /// * [`ErrorKind::OutOfMemory`] if key storage fails to allocate.
    pub fn from_bytes(suite: HpkeSuite, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        match suite {
            HpkeSuite::X25519HkdfSha256Aes128Gcm | HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
                let _ = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::P256HkdfSha256Aes128Gcm => {
                let _ = <DhP256HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::P384HkdfSha384Aes256Gcm => {
                let _ = <DhP384HkdfSha384 as hpke::Kem>::PrivateKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
            HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
                let _ = <HpkeMlKem768 as hpke::Kem>::PrivateKey::from_bytes(bytes)
                    .map_err(|_| invalid())?;
            }
        }
        let owned = crate::fallible::to_vec(bytes)?;
        Ok(Self { suite, bytes: owned })
    }

    /// Generates an RFC 9180 HPKE keypair for `suite` from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::OutOfMemory`] if key storage fails to allocate.
    pub fn generate(suite: HpkeSuite) -> Result<(Self, HpkePublicKey), Error> {
        match suite {
            HpkeSuite::X25519HkdfSha256Aes128Gcm | HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
                let (mut sk, pk) = X25519HkdfSha256::gen_keypair();
                let sk_bytes = sk.to_bytes();
                let out = (
                    crate::fallible::to_vec(sk_bytes.as_slice()),
                    crate::fallible::to_vec(pk.to_bytes().as_slice()),
                );
                sk = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&[1_u8; 32])
                    .unwrap_or(sk);
                drop(sk);
                Ok((Self { suite, bytes: out.0? }, HpkePublicKey { suite, bytes: out.1? }))
            }
            HpkeSuite::P256HkdfSha256Aes128Gcm => {
                let (sk, pk) = DhP256HkdfSha256::gen_keypair();
                let sk_bytes = sk.to_bytes();
                Ok((
                    Self { suite, bytes: crate::fallible::to_vec(sk_bytes.as_slice())? },
                    HpkePublicKey {
                        suite,
                        bytes: crate::fallible::to_vec(pk.to_bytes().as_slice())?,
                    },
                ))
            }
            HpkeSuite::P384HkdfSha384Aes256Gcm => {
                let (sk, pk) = DhP384HkdfSha384::gen_keypair();
                let sk_bytes = sk.to_bytes();
                Ok((
                    Self { suite, bytes: crate::fallible::to_vec(sk_bytes.as_slice())? },
                    HpkePublicKey {
                        suite,
                        bytes: crate::fallible::to_vec(pk.to_bytes().as_slice())?,
                    },
                ))
            }
            HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
                let (sk, pk) = HpkeMlKem768::gen_keypair();
                let sk_bytes = sk.to_bytes();
                Ok((
                    Self { suite, bytes: crate::fallible::to_vec(sk_bytes.as_slice())? },
                    HpkePublicKey {
                        suite,
                        bytes: crate::fallible::to_vec(pk.to_bytes().as_slice())?,
                    },
                ))
            }
        }
    }

    /// Derives the serialized [`HpkePublicKey`] matching this private key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] or [`ErrorKind::OutOfMemory`].
    pub fn public_key(&self) -> Result<HpkePublicKey, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let pk_bytes = match self.suite {
            HpkeSuite::X25519HkdfSha256Aes128Gcm | HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
                let sk = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&self.bytes)
                    .map_err(|_| invalid())?;
                crate::fallible::to_vec(X25519HkdfSha256::sk_to_pk(&sk).to_bytes().as_slice())?
            }
            HpkeSuite::P256HkdfSha256Aes128Gcm => {
                let sk = <DhP256HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&self.bytes)
                    .map_err(|_| invalid())?;
                crate::fallible::to_vec(DhP256HkdfSha256::sk_to_pk(&sk).to_bytes().as_slice())?
            }
            HpkeSuite::P384HkdfSha384Aes256Gcm => {
                let sk = <DhP384HkdfSha384 as hpke::Kem>::PrivateKey::from_bytes(&self.bytes)
                    .map_err(|_| invalid())?;
                crate::fallible::to_vec(DhP384HkdfSha384::sk_to_pk(&sk).to_bytes().as_slice())?
            }
            HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
                let sk = <HpkeMlKem768 as hpke::Kem>::PrivateKey::from_bytes(&self.bytes)
                    .map_err(|_| invalid())?;
                crate::fallible::to_vec(HpkeMlKem768::sk_to_pk(&sk).to_bytes().as_slice())?
            }
        };
        Ok(HpkePublicKey { suite: self.suite, bytes: pk_bytes })
    }

    /// Bound HPKE ciphersuite.
    #[must_use]
    pub const fn suite(&self) -> HpkeSuite {
        self.suite
    }
}

impl Drop for HpkePrivateKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for HpkePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkePrivateKey")
            .field("suite", &self.suite)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Seals `plaintext` using RFC 9180 Base-mode HPKE for `recipient`, writing
/// `enc || ciphertext || tag` (`plaintext.len() + recipient.suite().wire_overhead()`)
/// into `dst`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `plaintext` exceeds
/// `AEAD_MAX_PLAINTEXT_LEN` or `dst` is too small.
pub fn hpke_seal(
    recipient: &HpkePublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    dst: &mut [u8],
) -> Result<usize, Error> {
    (plaintext.len() <= super::AEAD_MAX_PLAINTEXT_LEN)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let enc_len = recipient.suite.encapped_len();
    let tag_len = recipient.suite.tag_len();
    let total = plaintext
        .len()
        .checked_add(recipient.suite.wire_overhead())
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(target) = dst.get_mut(..total) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((enc_dst, rest)) = target.split_at_mut_checked(enc_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((ct_dst, tag_dst)) = rest.split_at_mut_checked(plaintext.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let buf = hpke::inout::InOutBuf::new(plaintext, ct_dst)
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    hpke_seal_dispatch(recipient, info, aad, enc_dst, buf, tag_dst, tag_len)?;
    Ok(total)
}

/// Like [`hpke_seal`], writing into an uninitialised destination slice.
pub(crate) fn hpke_seal_uninit(
    recipient: &HpkePublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    (plaintext.len() <= super::AEAD_MAX_PLAINTEXT_LEN)
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let enc_len = recipient.suite.encapped_len();
    let tag_len = recipient.suite.tag_len();
    let total = plaintext
        .len()
        .checked_add(recipient.suite.wire_overhead())
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(target) = dst.get_mut(..total) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((enc_dst, rest)) = target.split_at_mut_checked(enc_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((ct_dst, tag_dst)) = rest.split_at_mut_checked(plaintext.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let mut enc_tmp = [0_u8; 1088];
    let Some(enc_buf) = enc_tmp.get_mut(..enc_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let mut tag_tmp = [0_u8; 16];
    let ct_init = ct_dst.write_copy_of_slice(plaintext);
    let res = hpke_seal_dispatch(
        recipient,
        info,
        aad,
        enc_buf,
        hpke::inout::InOutBuf::from(&mut *ct_init),
        &mut tag_tmp,
        tag_len,
    );
    if res.is_err() {
        ct_init.zeroize();
        enc_tmp.zeroize();
        tag_tmp.zeroize();
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    enc_dst.write_copy_of_slice(enc_buf);
    tag_dst.write_copy_of_slice(&tag_tmp);
    enc_tmp.zeroize();
    tag_tmp.zeroize();
    Ok(total)
}

fn hpke_seal_dispatch(
    recipient: &HpkePublicKey,
    info: &[u8],
    aad: &[u8],
    enc_dst: &mut [u8],
    buf: hpke::inout::InOutBuf<'_, '_, u8>,
    tag_dst: &mut [u8],
    tag_len: usize,
) -> Result<(), Error> {
    let seal_err = || Error::new(ErrorKind::InvalidInput);
    match recipient.suite {
        HpkeSuite::X25519HkdfSha256Aes128Gcm => {
            seal_typed::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_dst,
                buf,
                tag_dst,
                tag_len,
            )
        }
        HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
            seal_typed::<HpkeChaCha20, HkdfSha256, X25519HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_dst,
                buf,
                tag_dst,
                tag_len,
            )
        }
        HpkeSuite::P256HkdfSha256Aes128Gcm => {
            seal_typed::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_dst,
                buf,
                tag_dst,
                tag_len,
            )
        }
        HpkeSuite::P384HkdfSha384Aes256Gcm => {
            seal_typed::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(
                &recipient.bytes,
                info,
                aad,
                enc_dst,
                buf,
                tag_dst,
                tag_len,
            )
        }
        HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
            seal_typed::<AesGcm128, HkdfSha256, HpkeMlKem768>(
                &recipient.bytes,
                info,
                aad,
                enc_dst,
                buf,
                tag_dst,
                tag_len,
            )
        }
    }
    .map_err(|_| seal_err())
}

fn seal_typed<A, Kdf, Kem>(
    pk_bytes: &[u8],
    info: &[u8],
    aad: &[u8],
    enc_dst: &mut [u8],
    buf: hpke::inout::InOutBuf<'_, '_, u8>,
    tag_dst: &mut [u8],
    tag_len: usize,
) -> Result<(), hpke::HpkeError>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    Kem: hpke::Kem,
{
    let pk = Kem::PublicKey::from_bytes(pk_bytes)?;
    let (enc, tag) =
        hpke::single_shot_seal_inout_detached::<A, Kdf, Kem>(&OpModeS::Base, &pk, info, buf, aad)?;
    let enc_bytes = enc.to_bytes();
    let tag_bytes = tag.to_bytes();
    if enc_dst.len() != enc_bytes.len() || tag_dst.len() != tag_len || tag_bytes.len() != tag_len {
        return Err(hpke::HpkeError::SealError);
    }
    enc_dst.copy_from_slice(enc_bytes.as_slice());
    tag_dst.copy_from_slice(tag_bytes.as_slice());
    Ok(())
}

/// Authenticates and opens an RFC 9180 Base-mode HPKE wire message
/// (`enc || ciphertext || tag`) into `dst`, returning the plaintext byte length.
///
/// On authentication failure, `dst` is wiped with `zeroize` and
/// [`ErrorKind::InvalidData`] is returned.
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `sealed` is shorter than
///   `recipient.suite().wire_overhead()`, plaintext exceeds
///   `AEAD_MAX_PLAINTEXT_LEN`, or `dst` is too small.
/// * [`ErrorKind::InvalidData`] if KEM decapsulation or AEAD authentication fails.
pub fn hpke_open(
    recipient: &HpkePrivateKey,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
    dst: &mut [u8],
) -> Result<usize, Error> {
    let enc_len = recipient.suite.encapped_len();
    let tag_len = recipient.suite.tag_len();
    let pt_len = sealed
        .len()
        .checked_sub(recipient.suite.wire_overhead())
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    (pt_len <= super::AEAD_MAX_PLAINTEXT_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(target) = dst.get_mut(..pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((enc_bytes, rest)) = sealed.split_at_checked(enc_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((ct, tag_bytes)) = rest.split_at_checked(pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let buf =
        hpke::inout::InOutBuf::new(ct, target).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    if let Err(err) = hpke_open_dispatch(recipient, info, aad, enc_bytes, buf, tag_bytes, tag_len) {
        target.zeroize();
        return Err(err);
    }
    Ok(pt_len)
}

/// Like [`hpke_open`], writing verified plaintext into an uninitialised slice
/// and wiping on failure.
pub(crate) fn hpke_open_uninit(
    recipient: &HpkePrivateKey,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    let enc_len = recipient.suite.encapped_len();
    let tag_len = recipient.suite.tag_len();
    let pt_len = sealed
        .len()
        .checked_sub(recipient.suite.wire_overhead())
        .ok_or(Error::new(ErrorKind::InvalidInput))?;
    (pt_len <= super::AEAD_MAX_PLAINTEXT_LEN).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let Some(target) = dst.get_mut(..pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((enc_bytes, rest)) = sealed.split_at_checked(enc_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some((ct, tag_bytes)) = rest.split_at_checked(pt_len) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let out_init = target.write_copy_of_slice(ct);
    let buf = hpke::inout::InOutBuf::from(&mut *out_init);
    if let Err(err) = hpke_open_dispatch(recipient, info, aad, enc_bytes, buf, tag_bytes, tag_len) {
        out_init.zeroize();
        return Err(err);
    }
    Ok(pt_len)
}

fn hpke_open_dispatch(
    recipient: &HpkePrivateKey,
    info: &[u8],
    aad: &[u8],
    enc_bytes: &[u8],
    buf: hpke::inout::InOutBuf<'_, '_, u8>,
    tag_bytes: &[u8],
    tag_len: usize,
) -> Result<(), Error> {
    match recipient.suite {
        HpkeSuite::X25519HkdfSha256Aes128Gcm => {
            open_typed::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_bytes,
                buf,
                tag_bytes,
                tag_len,
            )
        }
        HpkeSuite::X25519HkdfSha256ChaCha20Poly1305 => {
            open_typed::<HpkeChaCha20, HkdfSha256, X25519HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_bytes,
                buf,
                tag_bytes,
                tag_len,
            )
        }
        HpkeSuite::P256HkdfSha256Aes128Gcm => {
            open_typed::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(
                &recipient.bytes,
                info,
                aad,
                enc_bytes,
                buf,
                tag_bytes,
                tag_len,
            )
        }
        HpkeSuite::P384HkdfSha384Aes256Gcm => {
            open_typed::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(
                &recipient.bytes,
                info,
                aad,
                enc_bytes,
                buf,
                tag_bytes,
                tag_len,
            )
        }
        HpkeSuite::MlKem768HkdfSha256Aes128Gcm => {
            open_typed::<AesGcm128, HkdfSha256, HpkeMlKem768>(
                &recipient.bytes,
                info,
                aad,
                enc_bytes,
                buf,
                tag_bytes,
                tag_len,
            )
        }
    }
    .map_err(|_| Error::new(ErrorKind::InvalidData))
}

fn open_typed<A, Kdf, Kem>(
    sk_bytes: &[u8],
    info: &[u8],
    aad: &[u8],
    enc_bytes: &[u8],
    buf: hpke::inout::InOutBuf<'_, '_, u8>,
    tag_bytes: &[u8],
    tag_len: usize,
) -> Result<(), hpke::HpkeError>
where
    A: hpke::aead::Aead,
    Kdf: hpke::kdf::Kdf,
    Kem: hpke::Kem,
{
    let sk = Kem::PrivateKey::from_bytes(sk_bytes)?;
    let enc = Kem::EncappedKey::from_bytes(enc_bytes)?;
    let tag_arr = hpke::aead::AeadTag::<A>::from_bytes(tag_bytes)?;
    let _ = tag_len;
    hpke::single_shot_open_inout_detached::<A, Kdf, Kem>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        buf,
        aad,
        &tag_arr,
    )
}
