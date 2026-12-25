//! The functions that compute: cryptography, compression and checksums.

use super::{bytes, charon_engine, charon_error, charon_part, invalid, submit};
use crate::host::{Compute, HostError, Input};

/// AES-128-GCM.
pub const CHARON_AES_128_GCM: u32 = 0x101;
/// AES-256-GCM.
pub const CHARON_AES_256_GCM: u32 = 0x102;
/// ChaCha20-Poly1305.
pub const CHARON_CHACHA20_POLY1305: u32 = 0x103;
/// XChaCha20-Poly1305, whose nonce has 24 bytes.
pub const CHARON_XCHACHA20_POLY1305: u32 = 0x104;
/// AES-128-GCM-SIV.
pub const CHARON_AES_128_GCM_SIV: u32 = 0x105;
/// AES-256-GCM-SIV.
pub const CHARON_AES_256_GCM_SIV: u32 = 0x106;
/// SHA-256.
pub const CHARON_SHA_256: u32 = 0x201;
/// SHA-384.
pub const CHARON_SHA_384: u32 = 0x202;
/// SHA-512.
pub const CHARON_SHA_512: u32 = 0x203;
/// SHA3-256.
pub const CHARON_SHA3_256: u32 = 0x204;
/// SHA3-384.
pub const CHARON_SHA3_384: u32 = 0x205;
/// SHA3-512.
pub const CHARON_SHA3_512: u32 = 0x206;
/// BLAKE2b with 32 bytes.
pub const CHARON_BLAKE2B_256: u32 = 0x207;
/// BLAKE2b with 64 bytes.
pub const CHARON_BLAKE2B_512: u32 = 0x208;
/// BLAKE2s with 32 bytes.
pub const CHARON_BLAKE2S_256: u32 = 0x209;
/// BLAKE3 with 32 bytes.
pub const CHARON_BLAKE3: u32 = 0x20a;
/// BLAKE3 with 1 to 64 bytes, which `number` tells.
pub const CHARON_BLAKE3_XOF: u32 = 0x20b;
/// SHAKE128 with 1 to 64 bytes, which `number` tells.
pub const CHARON_SHAKE128: u32 = 0x20c;
/// SHAKE256 with 1 to 64 bytes, which `number` tells.
pub const CHARON_SHAKE256: u32 = 0x20d;
/// HMAC with SHA-256.
pub const CHARON_HMAC_SHA_256: u32 = 0x301;
/// HMAC with SHA-384.
pub const CHARON_HMAC_SHA_384: u32 = 0x302;
/// HMAC with SHA-512.
pub const CHARON_HMAC_SHA_512: u32 = 0x303;
/// HMAC with SHA3-256.
pub const CHARON_HMAC_SHA3_256: u32 = 0x304;
/// HMAC with SHA3-512.
pub const CHARON_HMAC_SHA3_512: u32 = 0x305;
/// BLAKE2b with a key of 1 to 64 bytes.
pub const CHARON_BLAKE2B_MAC: u32 = 0x306;
/// BLAKE2s with a key of 1 to 32 bytes.
pub const CHARON_BLAKE2S_MAC: u32 = 0x307;
/// BLAKE3 with a key of 32 bytes.
pub const CHARON_BLAKE3_KEYED: u32 = 0x308;
/// HKDF with SHA-256.
pub const CHARON_HKDF_SHA_256: u32 = 0x401;
/// HKDF with SHA-384.
pub const CHARON_HKDF_SHA_384: u32 = 0x402;
/// HKDF with SHA-512.
pub const CHARON_HKDF_SHA_512: u32 = 0x403;
/// BLAKE3 with a context in UTF-8 as `info`.
pub const CHARON_BLAKE3_DERIVE_KEY: u32 = 0x404;
/// Ed25519.
pub const CHARON_ED25519: u32 = 0x501;
/// ECDSA on P-256 with SHA-256.
pub const CHARON_ECDSA_P256_SHA_256: u32 = 0x502;
/// ECDSA on P-256 with SHA-384, only to verify.
pub const CHARON_ECDSA_P256_SHA_384: u32 = 0x503;
/// ECDSA on P-384 with SHA-256, only to verify.
pub const CHARON_ECDSA_P384_SHA_256: u32 = 0x504;
/// ECDSA on P-384 with SHA-384.
pub const CHARON_ECDSA_P384_SHA_384: u32 = 0x505;
/// RSA-PSS with SHA-256.
pub const CHARON_RSA_PSS_SHA_256: u32 = 0x506;
/// RSA-PSS with SHA-384.
pub const CHARON_RSA_PSS_SHA_384: u32 = 0x507;
/// RSA-PSS with SHA-512.
pub const CHARON_RSA_PSS_SHA_512: u32 = 0x508;
/// RSA of PKCS #1 1.5 with SHA-256, only to verify.
pub const CHARON_RSA_PKCS1_SHA_256: u32 = 0x509;
/// RSA of PKCS #1 1.5 with SHA-384, only to verify.
pub const CHARON_RSA_PKCS1_SHA_384: u32 = 0x50a;
/// RSA of PKCS #1 1.5 with SHA-512, only to verify.
pub const CHARON_RSA_PKCS1_SHA_512: u32 = 0x50b;
/// X25519.
pub const CHARON_X25519: u32 = 0x601;
/// ECDH on P-256. The key of the other side is an uncompressed point.
pub const CHARON_ECDH_P256: u32 = 0x602;
/// ECDH on P-384. The key of the other side is an uncompressed point.
pub const CHARON_ECDH_P384: u32 = 0x603;
/// ML-KEM-768. The key is the seed of 64 bytes, and `data` the encapsulated secret.
pub const CHARON_ML_KEM_768: u32 = 0x604;
/// HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
pub const CHARON_HPKE_X25519_AES_128_GCM: u32 = 0x701;
/// HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
pub const CHARON_HPKE_X25519_CHACHA20_POLY1305: u32 = 0x702;
/// HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
pub const CHARON_HPKE_P256_AES_128_GCM: u32 = 0x703;
/// HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
pub const CHARON_HPKE_P384_AES_256_GCM: u32 = 0x704;
/// HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.
pub const CHARON_HPKE_ML_KEM_768_AES_128_GCM: u32 = 0x705;
/// Zstandard.
pub const CHARON_ZSTD: u32 = 0x801;
/// LZ4 without a frame.
pub const CHARON_LZ4_BLOCK: u32 = 0x802;
/// LZ4 with a frame.
pub const CHARON_LZ4_FRAME: u32 = 0x803;
/// DEFLATE without a header.
pub const CHARON_DEFLATE: u32 = 0x804;
/// gzip.
pub const CHARON_GZIP: u32 = 0x805;
/// zlib.
pub const CHARON_ZLIB: u32 = 0x806;
/// Brotli.
pub const CHARON_BROTLI: u32 = 0x807;
/// CRC-32 of IEEE 802.3.
pub const CHARON_CRC32: u32 = 0x901;
/// CRC-32C.
pub const CHARON_CRC32C: u32 = 0x902;
/// Adler-32.
pub const CHARON_ADLER32: u32 = 0x903;
/// xxHash64. `number` is the seed.
pub const CHARON_XXHASH64: u32 = 0x904;
/// XXH3 with 64 bits. `number` is the seed.
pub const CHARON_XXH3_64: u32 = 0x905;

/// The key is a DER record: PKCS #8 for a secret key, SPKI for a public one.
pub const CHARON_KEY_DER: u32 = 1;

/// What the functions below take. Set what you do not use to 0. The library copies all of it before
/// the function returns, and wipes its copies of keys, input and output of cryptography.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_input {
    /// What to compute, one of the constants that go with the function.
    pub algorithm: u32,
    /// 0 for a key as the algorithm has it, or CHARON_KEY_DER.
    pub key_format: u32,
    /// What the function or the algorithm says, or 0.
    pub number: u64,
    /// The input.
    pub data: charon_part,
    /// The key.
    pub key: charon_part,
    /// The nonce, or the salt of charon_derive_key().
    pub nonce: charon_part,
    /// Bytes that are protected but not encrypted.
    pub associated: charon_part,
    /// What the result is for.
    pub info: charon_part,
    /// The signature to verify.
    pub signature: charon_part,
}

/// # Safety
///
/// As for charon_hash().
unsafe fn input<'a>(input: *const charon_input) -> Result<Input<'a>, HostError> {
    // SAFETY: null or readable as the caller promises.
    let raw = unsafe { input.as_ref() }.ok_or_else(invalid)?;
    // SAFETY: as the caller promises.
    let part = |part: charon_part| unsafe { bytes(part.data, part.len) };
    let der = match raw.key_format {
        0 => false,
        CHARON_KEY_DER => true,
        _ => return Err(invalid()),
    };
    Ok(Input {
        algorithm: raw.algorithm,
        der,
        number: raw.number,
        data: part(raw.data)?,
        key: part(raw.key)?,
        nonce: part(raw.nonce)?,
        associated: part(raw.associated)?,
        info: part(raw.info)?,
        signature: part(raw.signature)?,
    })
}

/// # Safety
///
/// As for charon_hash().
unsafe fn start(
    engine: *const charon_engine,
    raw: *const charon_input,
    tag: u64,
    operation: *mut u64,
    compute: Compute,
) -> charon_error {
    // SAFETY: as the caller promises.
    let input = || unsafe { input(raw) }?.operation(compute);
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, input) }
}

/// Start to encrypt `data` with `key`, `nonce` and `associated`, at most 64 bytes that are only
/// protected. The completion has the result, which is 16 bytes longer. Never use a nonce twice with
/// one key.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_encrypt(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Encrypt) }
}

/// Start to decrypt what charon_encrypt() gave, with the same key, nonce and associated bytes. If any
/// is wrong, it fails with CHARON_ERROR_INVALID_DATA and gives nothing.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_decrypt(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Decrypt) }
}

/// Start to hash `data`. The completion has the digest.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_hash(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Hash) }
}

/// Start to authenticate `data` with `key`. The completion has the tag. Compare tags in constant time.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_mac(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Mac) }
}

/// Start to derive `number` bytes from `key`, with `nonce` as the salt, at most 64 bytes, and `info`,
/// at most 128. The completion has them.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_derive_key(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::DeriveKey) }
}

/// Start to sign `data`. `key` is as the algorithm has it, or PKCS #8 with CHARON_KEY_DER, which RSA
/// always needs. The completion has the signature. ECDSA gives it in DER.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_sign(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Sign) }
}

/// Start to verify `signature` of `data`. `key` is the public key as the algorithm has it, or an SPKI
/// record with CHARON_KEY_DER. It completes if the signature is right, and else fails.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_verify(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Verify) }
}

/// Start to agree on a secret from `key`, the own secret, and `data`, the public key of the other
/// side. The completion has the shared secret. Derive keys from it.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_exchange_key(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::ExchangeKey) }
}

/// Start to encrypt `data` for the owner of a public key, `key`, with HPKE. `info`, at most 128 bytes,
/// and `associated`, at most 64, are only bound to it. The completion has the result.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_seal(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Seal) }
}

/// Start to decrypt what charon_seal() gave, with the secret key and the same `info` and
/// `associated`. If any is wrong, it fails and gives nothing.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_unseal(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Unseal) }
}

/// Start to compress `data`. `number` is the level, or 0 for the usual one.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_compress(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Compress) }
}

/// Start to decompress `data` to at most `number` bytes, up to 64 MiB. With 0 it is at most 16 MiB and
/// 100 times the input. More fails with CHARON_ERROR_LIMIT_REACHED.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_decompress(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Decompress) }
}

/// Start to compute a checksum of `data`, which is the `value` of the completion. It protects from
/// accidents, not from attackers.
///
/// # Safety
///
/// `input` is null or readable, and so is each of its parts for its length. The rest is as for
/// charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_checksum(
    engine: *const charon_engine,
    input: *const charon_input,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    // SAFETY: as the caller promises.
    unsafe { start(engine, input, tag, operation, Compute::Checksum) }
}
