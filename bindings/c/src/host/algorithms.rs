//! The algorithms by their numbers in the C API.

#[cfg_attr(not(test), expect(clippy::wildcard_imports, reason = "it uses all of them"))]
use crate::ffi::compute::*;

pub(crate) const fn aead(number: u32) -> Option<charon::crypto::AeadAlgorithm> {
    use charon::crypto::AeadAlgorithm as A;
    Some(match number {
        CHARON_AES_128_GCM => A::Aes128Gcm,
        CHARON_AES_256_GCM => A::Aes256Gcm,
        CHARON_CHACHA20_POLY1305 => A::ChaCha20Poly1305,
        CHARON_XCHACHA20_POLY1305 => A::XChaCha20Poly1305,
        CHARON_AES_128_GCM_SIV => A::Aes128GcmSiv,
        CHARON_AES_256_GCM_SIV => A::Aes256GcmSiv,
        _ => return None,
    })
}

pub(crate) const fn hash(number: u32, output_len: u16) -> Option<charon::crypto::HashAlgorithm> {
    use charon::crypto::HashAlgorithm as A;
    Some(match number {
        CHARON_SHA_256 => A::Sha256,
        CHARON_SHA_384 => A::Sha384,
        CHARON_SHA_512 => A::Sha512,
        CHARON_SHA3_256 => A::Sha3_256,
        CHARON_SHA3_384 => A::Sha3_384,
        CHARON_SHA3_512 => A::Sha3_512,
        CHARON_BLAKE2B_256 => A::Blake2b256,
        CHARON_BLAKE2B_512 => A::Blake2b512,
        CHARON_BLAKE2S_256 => A::Blake2s256,
        CHARON_BLAKE3 => A::Blake3,
        CHARON_BLAKE3_XOF => A::Blake3Xof { output_len },
        CHARON_SHAKE128 => A::Shake128 { output_len },
        CHARON_SHAKE256 => A::Shake256 { output_len },
        _ => return None,
    })
}

pub(crate) const fn mac(number: u32) -> Option<charon::crypto::MacAlgorithm> {
    use charon::crypto::MacAlgorithm as A;
    Some(match number {
        CHARON_HMAC_SHA_256 => A::HmacSha256,
        CHARON_HMAC_SHA_384 => A::HmacSha384,
        CHARON_HMAC_SHA_512 => A::HmacSha512,
        CHARON_HMAC_SHA3_256 => A::HmacSha3_256,
        CHARON_HMAC_SHA3_512 => A::HmacSha3_512,
        CHARON_BLAKE2B_MAC => A::Blake2bMac,
        CHARON_BLAKE2S_MAC => A::Blake2sMac,
        CHARON_BLAKE3_KEYED => A::Blake3Keyed,
        _ => return None,
    })
}

pub(crate) const fn kdf(number: u32) -> Option<charon::crypto::KdfAlgorithm> {
    use charon::crypto::KdfAlgorithm as A;
    Some(match number {
        CHARON_HKDF_SHA_256 => A::HkdfSha256,
        CHARON_HKDF_SHA_384 => A::HkdfSha384,
        CHARON_HKDF_SHA_512 => A::HkdfSha512,
        CHARON_BLAKE3_DERIVE_KEY => A::Blake3DeriveKey,
        _ => return None,
    })
}

pub(crate) const fn signing(number: u32) -> Option<charon::crypto::SignAlgorithm> {
    use charon::crypto::SignAlgorithm as A;
    Some(match number {
        CHARON_ED25519 => A::Ed25519,
        CHARON_ECDSA_P256_SHA_256 => A::EcdsaP256Sha256,
        CHARON_ECDSA_P384_SHA_384 => A::EcdsaP384Sha384,
        CHARON_RSA_PSS_SHA_256 => A::RsaPssSha256,
        CHARON_RSA_PSS_SHA_384 => A::RsaPssSha384,
        CHARON_RSA_PSS_SHA_512 => A::RsaPssSha512,
        _ => return None,
    })
}

pub(crate) const fn verifying(number: u32) -> Option<charon::crypto::VerifyAlgorithm> {
    use charon::crypto::VerifyAlgorithm as A;
    Some(match number {
        CHARON_ED25519 => A::Ed25519,
        CHARON_ECDSA_P256_SHA_256 => A::EcdsaP256Sha256,
        CHARON_ECDSA_P256_SHA_384 => A::EcdsaP256Sha384,
        CHARON_ECDSA_P384_SHA_256 => A::EcdsaP384Sha256,
        CHARON_ECDSA_P384_SHA_384 => A::EcdsaP384Sha384,
        CHARON_RSA_PSS_SHA_256 => A::RsaPssSha256,
        CHARON_RSA_PSS_SHA_384 => A::RsaPssSha384,
        CHARON_RSA_PSS_SHA_512 => A::RsaPssSha512,
        CHARON_RSA_PKCS1_SHA_256 => A::RsaPkcs1v15Sha256,
        CHARON_RSA_PKCS1_SHA_384 => A::RsaPkcs1v15Sha384,
        CHARON_RSA_PKCS1_SHA_512 => A::RsaPkcs1v15Sha512,
        _ => return None,
    })
}

pub(crate) const fn exchange(number: u32) -> Option<charon::crypto::KeyExchangeAlgorithm> {
    use charon::crypto::KeyExchangeAlgorithm as A;
    Some(match number {
        CHARON_X25519 => A::X25519,
        CHARON_ECDH_P256 => A::EcdhP256,
        CHARON_ECDH_P384 => A::EcdhP384,
        CHARON_ML_KEM_768 => A::MlKem768,
        _ => return None,
    })
}

pub(crate) const fn suite(number: u32) -> Option<charon::crypto::HpkeSuite> {
    use charon::crypto::HpkeSuite as A;
    Some(match number {
        CHARON_HPKE_X25519_AES_128_GCM => A::X25519HkdfSha256Aes128Gcm,
        CHARON_HPKE_X25519_CHACHA20_POLY1305 => A::X25519HkdfSha256ChaCha20Poly1305,
        CHARON_HPKE_P256_AES_128_GCM => A::P256HkdfSha256Aes128Gcm,
        CHARON_HPKE_P384_AES_256_GCM => A::P384HkdfSha384Aes256Gcm,
        CHARON_HPKE_ML_KEM_768_AES_128_GCM => A::MlKem768HkdfSha256Aes128Gcm,
        _ => return None,
    })
}

pub(crate) const fn compression(number: u32) -> Option<charon::compression::CompressionAlgorithm> {
    use charon::compression::CompressionAlgorithm as A;
    Some(match number {
        CHARON_ZSTD => A::Zstd,
        CHARON_LZ4_BLOCK => A::Lz4Block,
        CHARON_LZ4_FRAME => A::Lz4Frame,
        CHARON_DEFLATE => A::Deflate,
        CHARON_GZIP => A::Gzip,
        CHARON_ZLIB => A::Zlib,
        CHARON_BROTLI => A::Brotli,
        _ => return None,
    })
}

pub(crate) const fn checksum(
    number: u32,
    seed: u64,
) -> Option<charon::checksum::ChecksumAlgorithm> {
    use charon::checksum::ChecksumAlgorithm as A;
    Some(match number {
        CHARON_CRC32 => A::Crc32,
        CHARON_CRC32C => A::Crc32c,
        CHARON_ADLER32 => A::Adler32,
        CHARON_XXHASH64 => A::XxHash64 { seed },
        CHARON_XXH3_64 => A::Xxh3_64 { seed },
        _ => return None,
    })
}
