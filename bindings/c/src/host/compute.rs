//! Cryptography, compression and checksums.
//!
//! The buffers of cryptography are wiped when they are dropped, wherever that happens. The keys of
//! charon wipe themselves.

use alloc::sync::Arc;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{Done, SyscallOp};
use charon::state::{Completed, Unsubmitted};
use zeroize::Zeroize;

use super::algorithms;
use super::memory::Buffers;
use super::{HostError, Operation, OperationId, Output, Owner, Pending};

/// Which function of the C API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compute {
    /// Encrypt with a key and a nonce.
    Encrypt,
    /// Decrypt again.
    Decrypt,
    /// Compute a digest.
    Hash,
    /// Compute a tag with a key.
    Mac,
    /// Derive a key from another.
    DeriveKey,
    /// Sign with a secret key.
    Sign,
    /// Verify a signature.
    Verify,
    /// Agree on a secret.
    ExchangeKey,
    /// Encrypt for the owner of a public key.
    Seal,
    /// Decrypt with the secret key.
    Unseal,
    /// Compress.
    Compress,
    /// Decompress.
    Decompress,
    /// Compute a checksum.
    Checksum,
}

impl Compute {
    /// By the name of the C function without `charon_`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for another name.
    pub fn named(name: &str) -> Result<Self, HostError> {
        Ok(match name {
            "encrypt" => Self::Encrypt,
            "decrypt" => Self::Decrypt,
            "hash" => Self::Hash,
            "mac" => Self::Mac,
            "derive_key" => Self::DeriveKey,
            "sign" => Self::Sign,
            "verify" => Self::Verify,
            "exchange_key" => Self::ExchangeKey,
            "seal" => Self::Seal,
            "unseal" => Self::Unseal,
            "compress" => Self::Compress,
            "decompress" => Self::Decompress,
            "checksum" => Self::Checksum,
            _ => return Err(ErrorKind::InvalidInput.into()),
        })
    }
}

/// What to compute with. Each function of the C API says what it uses.
#[derive(Default, Clone, Copy)]
pub struct Input<'a> {
    /// The number of the algorithm.
    pub algorithm: u32,
    /// The key is a DER record.
    pub der: bool,
    /// The length of the output, a seed, a level or a limit.
    pub number: u64,
    /// The input.
    pub data: &'a [u8],
    /// The key.
    pub key: &'a [u8],
    /// The nonce or the salt.
    pub nonce: &'a [u8],
    /// Bytes that are only protected.
    pub associated: &'a [u8],
    /// What the result is for.
    pub info: &'a [u8],
    /// The signature to verify.
    pub signature: &'a [u8],
}

impl core::fmt::Debug for Input<'_> {
    /// Without the bytes, which can be secret.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Input").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

/// A buffer that is wiped when it is dropped.
pub struct Secret(Option<IoBuf<Heap, Unsubmitted>>);

impl Secret {
    fn room(len: usize) -> Result<Self, Error> {
        Ok(Self(Some(IoBuf::try_heap(len)?)))
    }

    fn copy(data: &[u8]) -> Result<Self, Error> {
        let mut secret = Self::room(data.len())?;
        if let Some(buf) = &mut secret.0 {
            buf.fill_from(data);
        }
        Ok(secret)
    }

    fn completed(buf: IoBuf<Buffers<'_>, Completed>) -> Self {
        Self(buf.narrow::<Heap, _>().ok().map(IoBuf::reset))
    }

    fn take<'r>(mut self) -> Result<IoBuf<Buffers<'r>, Unsubmitted>, Error> {
        self.0.take().map(IoBuf::widen).ok_or(Error::new(ErrorKind::InvalidInput))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], IoBuf::as_slice)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Some(buf) = &mut self.0 {
            buf.capacity_mut().zeroize();
        }
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret")
    }
}

/// A computation with its input, keys and room for its output.
#[derive(Debug)]
pub enum ComputeOperation {
    /// Encrypt or decrypt.
    Aead {
        /// Decrypt.
        open: bool,
        /// The key.
        key: Arc<charon::crypto::AeadKey>,
        /// The nonce.
        nonce: charon::crypto::AeadNonce,
        /// Bytes that are only protected.
        aad: charon::crypto::AeadAad,
        /// The input.
        src: Secret,
        /// The output.
        dst: Secret,
    },
    /// Compute a digest.
    Hash(charon::crypto::HashAlgorithm, Secret),
    /// Compute a tag.
    Mac(Arc<charon::crypto::MacKey>, Secret, Secret),
    /// Derive a key.
    Kdf(Arc<charon::crypto::KdfKey>, charon::crypto::KdfParams, Secret),
    /// Sign.
    Sign(Arc<charon::crypto::SigningKey>, Secret, Secret),
    /// Verify the second buffer as a signature of the first.
    Verify(Arc<charon::crypto::VerifyingKey>, Secret, Secret),
    /// Agree on a secret.
    Exchange(Arc<charon::crypto::KeyExchangeSecret>, Secret, Secret),
    /// Encrypt for a public key.
    Seal {
        /// Whose.
        recipient: Arc<charon::crypto::HpkePublicKey>,
        /// What it is for.
        info: charon::crypto::HpkeInfo,
        /// Bytes that are only protected.
        aad: charon::crypto::AeadAad,
        /// The input.
        src: Secret,
        /// The output.
        dst: Secret,
    },
    /// Decrypt with a secret key.
    Unseal {
        /// The secret key.
        recipient: Arc<charon::crypto::HpkePrivateKey>,
        /// What it is for.
        info: charon::crypto::HpkeInfo,
        /// Bytes that are only protected.
        aad: charon::crypto::AeadAad,
        /// The input.
        src: Secret,
        /// The output.
        dst: Secret,
    },
    /// Compress the first buffer into the second.
    Compress(
        charon::compression::CompressionConfig,
        IoBuf<Heap, Unsubmitted>,
        IoBuf<Heap, Unsubmitted>,
    ),
    /// Decompress the first buffer into the second.
    Decompress(
        charon::compression::DecompressionConfig,
        IoBuf<Heap, Unsubmitted>,
        IoBuf<Heap, Unsubmitted>,
    ),
    /// Compute a checksum.
    Checksum(charon::checksum::ChecksumAlgorithm, IoBuf<Heap, Unsubmitted>),
}

const INVALID: Error = Error::new(ErrorKind::InvalidInput);

impl Input<'_> {
    /// Copy the input, and check it and the key.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an algorithm that is not one of the function, a wrong key or length;
    /// `Unsupported` if this library was built without the feature; `OutOfMemory`.
    pub fn operation(&self, compute: Compute) -> Result<Operation, HostError> {
        let operation = match compute {
            Compute::Compress | Compute::Decompress => self.compression(compute)?,
            Compute::Checksum => self.checksum()?,
            Compute::Encrypt
            | Compute::Decrypt
            | Compute::Hash
            | Compute::Mac
            | Compute::DeriveKey
            | Compute::Sign
            | Compute::Verify
            | Compute::ExchangeKey
            | Compute::Seal
            | Compute::Unseal => self.crypto(compute)?,
        };
        Ok(Operation::Compute(Box::write(crate::fallible::room()?, operation)))
    }

    fn crypto(&self, compute: Compute) -> Result<ComputeOperation, Error> {
        use charon::crypto::{
            AEAD_TAG_LEN, AeadAad, AeadKey, AeadNonce, HpkeInfo, HpkePrivateKey, HpkePublicKey,
            KdfKey, KdfParams, KeyExchangeSecret, MacKey, SigningKey, VerifyingKey,
        };
        let &Self { algorithm, der, number, data, key, nonce, associated, info, signature } = self;
        Ok(match compute {
            Compute::Encrypt | Compute::Decrypt => {
                let open = compute == Compute::Decrypt;
                let key = AeadKey::from_slice(algorithms::aead(algorithm).ok_or(INVALID)?, key)?;
                let len = if open {
                    data.len().checked_sub(AEAD_TAG_LEN)
                } else {
                    data.len().checked_add(AEAD_TAG_LEN)
                };
                ComputeOperation::Aead {
                    open,
                    key: Arc::new(key),
                    nonce: AeadNonce::from_slice(nonce)?,
                    aad: AeadAad::from_slice(associated)?,
                    dst: Secret::room(len.ok_or(INVALID)?)?,
                    src: Secret::copy(data)?,
                }
            }
            Compute::Hash => {
                let len = u16::try_from(number).map_err(|_| INVALID)?;
                let algorithm = algorithms::hash(algorithm, len).ok_or(INVALID)?;
                ComputeOperation::Hash(algorithm, Secret::copy(data)?)
            }
            Compute::Mac => {
                let algorithm = algorithms::mac(algorithm).ok_or(INVALID)?;
                let key = Arc::new(MacKey::from_slice(algorithm, key)?);
                let tag = Secret::room(algorithm.tag_len())?;
                ComputeOperation::Mac(key, Secret::copy(data)?, tag)
            }
            Compute::DeriveKey => {
                let algorithm = algorithms::kdf(algorithm).ok_or(INVALID)?;
                let len = u16::try_from(number).map_err(|_| INVALID)?;
                let params = KdfParams::new(nonce, info, len)?;
                let key = Arc::new(KdfKey::from_slice(algorithm, key)?);
                ComputeOperation::Kdf(key, params, Secret::room(usize::from(len))?)
            }
            Compute::Sign => {
                let algorithm = algorithms::signing(algorithm).ok_or(INVALID)?;
                let key = if der {
                    SigningKey::from_pkcs8_der(algorithm, key)?
                } else {
                    SigningKey::from_raw_bytes(algorithm, key)?
                };
                let room = Secret::room(key.max_signature_len())?;
                ComputeOperation::Sign(Arc::new(key), Secret::copy(data)?, room)
            }
            Compute::Verify => {
                let algorithm = algorithms::verifying(algorithm).ok_or(INVALID)?;
                let key = if der {
                    VerifyingKey::from_spki_der(algorithm, key)?
                } else {
                    VerifyingKey::from_raw(algorithm, key)?
                };
                let signature = Secret::copy(signature)?;
                ComputeOperation::Verify(Arc::new(key), Secret::copy(data)?, signature)
            }
            Compute::ExchangeKey => {
                let algorithm = algorithms::exchange(algorithm).ok_or(INVALID)?;
                let key = Arc::new(KeyExchangeSecret::from_bytes(algorithm, key)?);
                let room = Secret::room(algorithm.shared_secret_len())?;
                ComputeOperation::Exchange(key, Secret::copy(data)?, room)
            }
            Compute::Seal => {
                let suite = algorithms::suite(algorithm).ok_or(INVALID)?;
                let len = data.len().checked_add(suite.wire_overhead()).ok_or(INVALID)?;
                ComputeOperation::Seal {
                    recipient: Arc::new(HpkePublicKey::from_bytes(suite, key)?),
                    info: HpkeInfo::from_slice(info)?,
                    aad: AeadAad::from_slice(associated)?,
                    dst: Secret::room(len)?,
                    src: Secret::copy(data)?,
                }
            }
            Compute::Unseal => {
                let suite = algorithms::suite(algorithm).ok_or(INVALID)?;
                let len = data.len().checked_sub(suite.wire_overhead()).ok_or(INVALID)?;
                ComputeOperation::Unseal {
                    recipient: Arc::new(HpkePrivateKey::from_bytes(suite, key)?),
                    info: HpkeInfo::from_slice(info)?,
                    aad: AeadAad::from_slice(associated)?,
                    dst: Secret::room(len)?,
                    src: Secret::copy(data)?,
                }
            }
            Compute::Compress | Compute::Decompress | Compute::Checksum => return Err(INVALID),
        })
    }

    fn compression(&self, compute: Compute) -> Result<ComputeOperation, Error> {
        use charon::compression::{CompressionConfig, DecompressionConfig};
        let algorithm = algorithms::compression(self.algorithm).ok_or(INVALID)?;
        let len = self.data.len();
        if compute == Compute::Compress {
            let mut config = CompressionConfig::new(algorithm);
            if self.number != 0 {
                config = config.with_level(u8::try_from(self.number).map_err(|_| INVALID)?)?;
            }
            // Every format stores what it cannot compress, in blocks with a few bytes each.
            let room = (len / 128).checked_add(1024).and_then(|more| more.checked_add(len));
            let dst = IoBuf::try_heap(room.ok_or(INVALID)?)?;
            return Ok(ComputeOperation::Compress(config, super::copy(self.data)?, dst));
        }
        let mut config = DecompressionConfig::new(algorithm);
        if self.number != 0 {
            let limit = usize::try_from(self.number).map_err(|_| INVALID)?;
            config = config.with_max_output_len(limit)?.with_max_expansion_ratio(0);
        }
        let dst = IoBuf::try_heap(config.max_output_len())?;
        Ok(ComputeOperation::Decompress(config, super::copy(self.data)?, dst))
    }

    fn checksum(&self) -> Result<ComputeOperation, Error> {
        let algorithm = algorithms::checksum(self.algorithm, self.number).ok_or(INVALID)?;
        Ok(ComputeOperation::Checksum(algorithm, super::copy(self.data)?))
    }
}

impl<'r> Owner<'_, '_, 'r> {
    pub(super) fn submit_compute(
        &mut self,
        operation: ComputeOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let op: SyscallOp<'_, '_, Buffers<'r>> = match operation {
            ComputeOperation::Aead { open: false, key, nonce, aad, src, dst } => {
                SyscallOp::AeadSeal { key, nonce, aad, src: src.take()?, dst: dst.take()? }
            }
            ComputeOperation::Aead { open: true, key, nonce, aad, src, dst } => {
                SyscallOp::AeadOpen { key, nonce, aad, src: src.take()?, dst: dst.take()? }
            }
            ComputeOperation::Hash(algorithm, buf) => {
                SyscallOp::Hash { algorithm, buf: buf.take()? }
            }
            ComputeOperation::Mac(key, buf, dst) => {
                SyscallOp::Mac { key, buf: buf.take()?, dst: dst.take()? }
            }
            ComputeOperation::Kdf(key, params, dst) => {
                SyscallOp::Kdf { key, params, dst: dst.take()? }
            }
            ComputeOperation::Sign(key, src, dst) => {
                SyscallOp::Sign { key, src: src.take()?, dst: dst.take()? }
            }
            ComputeOperation::Verify(key, message, signature) => {
                let (message, signature) = (message.take()?, signature.take()?);
                SyscallOp::Verify { key, message, signature }
            }
            ComputeOperation::Exchange(secret, peer, dst) => {
                SyscallOp::KeyExchange { secret, peer: peer.take()?, dst: dst.take()? }
            }
            ComputeOperation::Seal { recipient, info, aad, src, dst } => {
                let (src, dst) = (src.take()?, dst.take()?);
                SyscallOp::AsymmetricSeal { recipient, info, aad, src, dst }
            }
            ComputeOperation::Unseal { recipient, info, aad, src, dst } => {
                let (src, dst) = (src.take()?, dst.take()?);
                SyscallOp::AsymmetricOpen { recipient, info, aad, src, dst }
            }
            ComputeOperation::Compress(config, src, dst) => {
                SyscallOp::Compress { config, src: src.widen(), dst: dst.widen() }
            }
            ComputeOperation::Decompress(config, src, dst) => {
                SyscallOp::Decompress { config, src: src.widen(), dst: dst.widen() }
            }
            ComputeOperation::Checksum(algorithm, buf) => {
                SyscallOp::Checksum { algorithm, buf: buf.widen() }
            }
        };
        match self.engine.submit(op) {
            Ok(ticket) => Ok(self.admitted(tag, Pending::Running(ticket), None)),
            Err(rejected) => {
                wipe(rejected.op);
                Err(rejected.error)
            }
        }
    }
}

/// Wipe what the engine did not take.
fn wipe(op: SyscallOp<'_, '_, Buffers<'_>>) {
    let secret = |buf: IoBuf<Buffers<'_>, Unsubmitted>| {
        drop(Secret(buf.narrow::<Heap, _>().ok()));
    };
    #[expect(clippy::wildcard_enum_match_arm, reason = "the rest has no secrets")]
    match op {
        SyscallOp::AeadSeal { src, dst, .. }
        | SyscallOp::AeadOpen { src, dst, .. }
        | SyscallOp::Mac { buf: src, dst, .. }
        | SyscallOp::Sign { src, dst, .. }
        | SyscallOp::Verify { message: src, signature: dst, .. }
        | SyscallOp::KeyExchange { peer: src, dst, .. }
        | SyscallOp::AsymmetricSeal { src, dst, .. }
        | SyscallOp::AsymmetricOpen { src, dst, .. } => {
            secret(src);
            secret(dst);
        }
        SyscallOp::Hash { buf, .. } | SyscallOp::Kdf { dst: buf, .. } => secret(buf),
        _ => {}
    }
}

/// The output of a computation. Other operations give nothing.
pub(super) fn computed(done: Done<Buffers<'_>>) -> Output {
    // Not in the match of `finish`, where an arm of one system would hide a lint.
    #[cfg(all(windows, charon_hazmat))]
    if let Done::DeviceIoControl(bytes) = done {
        return super::own_bytes(bytes);
    }
    let secret = |src, dst| {
        drop(Secret::completed(src));
        Output::Secret(Secret::completed(dst))
    };
    #[expect(clippy::wildcard_enum_match_arm, reason = "the rest is not computed")]
    match done {
        Done::Aead { src, dst } | Done::CryptoPair { src, dst } => secret(src, dst),
        Done::Kdf { dst } => Output::Secret(Secret::completed(dst)),
        Done::Hash { buf, digest } => {
            drop(Secret::completed(buf));
            digest.map_or(Output::None, Output::Digest)
        }
        Done::Verify { message, signature } => {
            drop((Secret::completed(message), Secret::completed(signature)));
            Output::None
        }
        Done::Transform { dst, .. } => super::own_bytes(dst),
        Done::Checksum { checksum, .. } => {
            checksum.map_or(Output::None, |sum| Output::Value(sum.as_u64()))
        }
        _ => Output::None,
    }
}
