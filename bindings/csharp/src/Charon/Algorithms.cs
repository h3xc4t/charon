namespace Charon;

/// <summary>A cipher that encrypts and authenticates.</summary>
public enum Cipher
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>AES-128-GCM.</summary>
    Aes128Gcm = 0x101,

    /// <summary>AES-256-GCM.</summary>
    Aes256Gcm = 0x102,

    /// <summary>ChaCha20-Poly1305.</summary>
    ChaCha20Poly1305 = 0x103,

    /// <summary>XChaCha20-Poly1305, whose nonce has 24 bytes.</summary>
    XChaCha20Poly1305 = 0x104,

    /// <summary>AES-128-GCM-SIV.</summary>
    Aes128GcmSiv = 0x105,

    /// <summary>AES-256-GCM-SIV.</summary>
    Aes256GcmSiv = 0x106,
}

/// <summary>A hash function.</summary>
public enum Hash
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>SHA-256.</summary>
    Sha256 = 0x201,

    /// <summary>SHA-384.</summary>
    Sha384 = 0x202,

    /// <summary>SHA-512.</summary>
    Sha512 = 0x203,

    /// <summary>SHA3-256.</summary>
    Sha3Bits256 = 0x204,

    /// <summary>SHA3-384.</summary>
    Sha3Bits384 = 0x205,

    /// <summary>SHA3-512.</summary>
    Sha3Bits512 = 0x206,

    /// <summary>BLAKE2b with 32 bytes.</summary>
    Blake2b256 = 0x207,

    /// <summary>BLAKE2b with 64 bytes.</summary>
    Blake2b512 = 0x208,

    /// <summary>BLAKE2s with 32 bytes.</summary>
    Blake2s256 = 0x209,

    /// <summary>BLAKE3 with 32 bytes.</summary>
    Blake3 = 0x20a,

    /// <summary>BLAKE3 with 1 to 64 bytes, which <c>length</c> tells.</summary>
    Blake3Xof = 0x20b,

    /// <summary>SHAKE128 with 1 to 64 bytes, which <c>length</c> tells.</summary>
    Shake128 = 0x20c,

    /// <summary>SHAKE256 with 1 to 64 bytes, which <c>length</c> tells.</summary>
    Shake256 = 0x20d,
}

/// <summary>A message authentication code.</summary>
public enum Mac
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>HMAC with SHA-256.</summary>
    HmacSha256 = 0x301,

    /// <summary>HMAC with SHA-384.</summary>
    HmacSha384 = 0x302,

    /// <summary>HMAC with SHA-512.</summary>
    HmacSha512 = 0x303,

    /// <summary>HMAC with SHA3-256.</summary>
    HmacSha3Bits256 = 0x304,

    /// <summary>HMAC with SHA3-512.</summary>
    HmacSha3Bits512 = 0x305,

    /// <summary>BLAKE2b with a key of 1 to 64 bytes.</summary>
    Blake2bMac = 0x306,

    /// <summary>BLAKE2s with a key of 1 to 32 bytes.</summary>
    Blake2sMac = 0x307,

    /// <summary>BLAKE3 with a key of 32 bytes.</summary>
    Blake3Keyed = 0x308,
}

/// <summary>A function that derives keys.</summary>
public enum KeyDerivation
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>HKDF with SHA-256.</summary>
    HkdfSha256 = 0x401,

    /// <summary>HKDF with SHA-384.</summary>
    HkdfSha384 = 0x402,

    /// <summary>HKDF with SHA-512.</summary>
    HkdfSha512 = 0x403,

    /// <summary>BLAKE3 with a context in UTF-8 as <c>info</c>.</summary>
    Blake3DeriveKey = 0x404,
}

/// <summary>A signature scheme.</summary>
public enum SignatureScheme
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>Ed25519.</summary>
    Ed25519 = 0x501,

    /// <summary>ECDSA on P-256 with SHA-256.</summary>
    EcdsaP256Sha256 = 0x502,

    /// <summary>ECDSA on P-256 with SHA-384, only to verify.</summary>
    EcdsaP256Sha384 = 0x503,

    /// <summary>ECDSA on P-384 with SHA-256, only to verify.</summary>
    EcdsaP384Sha256 = 0x504,

    /// <summary>ECDSA on P-384 with SHA-384.</summary>
    EcdsaP384Sha384 = 0x505,

    /// <summary>RSA-PSS with SHA-256.</summary>
    RsaPssSha256 = 0x506,

    /// <summary>RSA-PSS with SHA-384.</summary>
    RsaPssSha384 = 0x507,

    /// <summary>RSA-PSS with SHA-512.</summary>
    RsaPssSha512 = 0x508,

    /// <summary>RSA of PKCS #1 1.5 with SHA-256, only to verify.</summary>
    RsaPkcs1Sha256 = 0x509,

    /// <summary>RSA of PKCS #1 1.5 with SHA-384, only to verify.</summary>
    RsaPkcs1Sha384 = 0x50a,

    /// <summary>RSA of PKCS #1 1.5 with SHA-512, only to verify.</summary>
    RsaPkcs1Sha512 = 0x50b,
}

/// <summary>A way to agree on a secret.</summary>
public enum KeyExchange
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>X25519.</summary>
    X25519 = 0x601,

    /// <summary>ECDH on P-256. The key of the other side is an uncompressed point.</summary>
    EcdhP256 = 0x602,

    /// <summary>ECDH on P-384. The key of the other side is an uncompressed point.</summary>
    EcdhP384 = 0x603,

    /// <summary>ML-KEM-768. The key is the seed of 64 bytes, and <c>data</c> the encapsulated secret.</summary>
    MlKem768 = 0x604,
}

/// <summary>What seals data for the owner of a key: HPKE with a key exchange and a cipher.</summary>
public enum SealSuite
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>HPKE with X25519, HKDF-SHA256 and AES-128-GCM.</summary>
    X25519Aes128Gcm = 0x701,

    /// <summary>HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.</summary>
    X25519ChaCha20Poly1305 = 0x702,

    /// <summary>HPKE with P-256, HKDF-SHA256 and AES-128-GCM.</summary>
    P256Aes128Gcm = 0x703,

    /// <summary>HPKE with P-384, HKDF-SHA384 and AES-256-GCM.</summary>
    P384Aes256Gcm = 0x704,

    /// <summary>HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.</summary>
    MlKem768Aes128Gcm = 0x705,
}

/// <summary>A compressed format.</summary>
public enum CompressionFormat
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>Zstandard.</summary>
    Zstd = 0x801,

    /// <summary>LZ4 without a frame.</summary>
    Lz4Block = 0x802,

    /// <summary>LZ4 with a frame.</summary>
    Lz4Frame = 0x803,

    /// <summary>DEFLATE without a header.</summary>
    Deflate = 0x804,

    /// <summary>gzip.</summary>
    Gzip = 0x805,

    /// <summary>zlib.</summary>
    Zlib = 0x806,

    /// <summary>Brotli.</summary>
    Brotli = 0x807,
}

/// <summary>A checksum.</summary>
public enum Checksum
{
    /// <summary>No algorithm, which is refused.</summary>
    None = 0,

    /// <summary>CRC-32 of IEEE 802.3.</summary>
    Crc32 = 0x901,

    /// <summary>CRC-32C.</summary>
    Crc32C = 0x902,

    /// <summary>Adler-32.</summary>
    Adler32 = 0x903,

    /// <summary>xxHash64. It takes a seed.</summary>
    XxHash64 = 0x904,

    /// <summary>XXH3 with 64 bits. It takes a seed.</summary>
    Xxh3 = 0x905,
}
