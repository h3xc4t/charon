import CCharon

/// A cipher that encrypts and authenticates.
public enum Cipher: UInt32, Sendable {
    /// AES-128-GCM.
    case aes128Gcm = 0x101
    /// AES-256-GCM.
    case aes256Gcm = 0x102
    /// ChaCha20-Poly1305.
    case chaCha20Poly1305 = 0x103
    /// XChaCha20-Poly1305, whose nonce has 24 bytes.
    case xChaCha20Poly1305 = 0x104
    /// AES-128-GCM-SIV.
    case aes128GcmSiv = 0x105
    /// AES-256-GCM-SIV.
    case aes256GcmSiv = 0x106
}

/// A hash function.
public enum Hash: UInt32, Sendable {
    /// SHA-256.
    case sha256 = 0x201
    /// SHA-384.
    case sha384 = 0x202
    /// SHA-512.
    case sha512 = 0x203
    /// SHA3-256.
    case sha3Bits256 = 0x204
    /// SHA3-384.
    case sha3Bits384 = 0x205
    /// SHA3-512.
    case sha3Bits512 = 0x206
    /// BLAKE2b with 32 bytes.
    case blake2b256 = 0x207
    /// BLAKE2b with 64 bytes.
    case blake2b512 = 0x208
    /// BLAKE2s with 32 bytes.
    case blake2s256 = 0x209
    /// BLAKE3 with 32 bytes.
    case blake3 = 0x20a
    /// BLAKE3 with 1 to 64 bytes, which `length` tells.
    case blake3Xof = 0x20b
    /// SHAKE128 with 1 to 64 bytes, which `length` tells.
    case shake128 = 0x20c
    /// SHAKE256 with 1 to 64 bytes, which `length` tells.
    case shake256 = 0x20d
}

/// A message authentication code.
public enum Mac: UInt32, Sendable {
    /// HMAC with SHA-256.
    case hmacSha256 = 0x301
    /// HMAC with SHA-384.
    case hmacSha384 = 0x302
    /// HMAC with SHA-512.
    case hmacSha512 = 0x303
    /// HMAC with SHA3-256.
    case hmacSha3Bits256 = 0x304
    /// HMAC with SHA3-512.
    case hmacSha3Bits512 = 0x305
    /// BLAKE2b with a key of 1 to 64 bytes.
    case blake2bMac = 0x306
    /// BLAKE2s with a key of 1 to 32 bytes.
    case blake2sMac = 0x307
    /// BLAKE3 with a key of 32 bytes.
    case blake3Keyed = 0x308
}

/// A function that derives keys.
public enum KeyDerivation: UInt32, Sendable {
    /// HKDF with SHA-256.
    case hkdfSha256 = 0x401
    /// HKDF with SHA-384.
    case hkdfSha384 = 0x402
    /// HKDF with SHA-512.
    case hkdfSha512 = 0x403
    /// BLAKE3 with a context in UTF-8 as `info`.
    case blake3DeriveKey = 0x404
}

/// A signature scheme.
public enum SignatureScheme: UInt32, Sendable {
    /// Ed25519.
    case ed25519 = 0x501
    /// ECDSA on P-256 with SHA-256.
    case ecdsaP256Sha256 = 0x502
    /// ECDSA on P-256 with SHA-384, only to verify.
    case ecdsaP256Sha384 = 0x503
    /// ECDSA on P-384 with SHA-256, only to verify.
    case ecdsaP384Sha256 = 0x504
    /// ECDSA on P-384 with SHA-384.
    case ecdsaP384Sha384 = 0x505
    /// RSA-PSS with SHA-256.
    case rsaPssSha256 = 0x506
    /// RSA-PSS with SHA-384.
    case rsaPssSha384 = 0x507
    /// RSA-PSS with SHA-512.
    case rsaPssSha512 = 0x508
    /// RSA of PKCS #1 1.5 with SHA-256, only to verify.
    case rsaPkcs1Sha256 = 0x509
    /// RSA of PKCS #1 1.5 with SHA-384, only to verify.
    case rsaPkcs1Sha384 = 0x50a
    /// RSA of PKCS #1 1.5 with SHA-512, only to verify.
    case rsaPkcs1Sha512 = 0x50b
}

/// A way to agree on a secret.
public enum KeyExchange: UInt32, Sendable {
    /// X25519.
    case x25519 = 0x601
    /// ECDH on P-256. The key of the other side is an uncompressed point.
    case ecdhP256 = 0x602
    /// ECDH on P-384. The key of the other side is an uncompressed point.
    case ecdhP384 = 0x603
    /// ML-KEM-768. The key is the seed of 64 bytes, and `data` the encapsulated secret.
    case mlKem768 = 0x604
}

/// What seals data for the owner of a key: HPKE with a key exchange and a cipher.
public enum SealSuite: UInt32, Sendable {
    /// HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
    case x25519Aes128Gcm = 0x701
    /// HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
    case x25519ChaCha20Poly1305 = 0x702
    /// HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
    case p256Aes128Gcm = 0x703
    /// HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
    case p384Aes256Gcm = 0x704
    /// HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.
    case mlKem768Aes128Gcm = 0x705
}

/// A compressed format.
public enum Compression: UInt32, Sendable {
    /// Zstandard.
    case zstd = 0x801
    /// LZ4 without a frame.
    case lz4Block = 0x802
    /// LZ4 with a frame.
    case lz4Frame = 0x803
    /// DEFLATE without a header.
    case deflate = 0x804
    /// gzip.
    case gzip = 0x805
    /// zlib.
    case zlib = 0x806
    /// Brotli.
    case brotli = 0x807
}

/// A checksum.
public enum Checksum: UInt32, Sendable {
    /// CRC-32 of IEEE 802.3.
    case crc32 = 0x901
    /// CRC-32C.
    case crc32C = 0x902
    /// Adler-32.
    case adler32 = 0x903
    /// xxHash64. It takes a seed.
    case xxHash64 = 0x904
    /// XXH3 with 64 bits. It takes a seed.
    case xxh3 = 0x905
}

/// A key for signatures.
public enum SignatureKey: Sendable {
    /// As the scheme has it.
    case raw([UInt8])
    /// A DER record: PKCS #8 for a secret key, SPKI for a public one. RSA needs one.
    case der([UInt8])
}

/// What `Native.compute` takes. A part that is not named is empty.
struct ComputeInput: Sendable {
    let algorithm: UInt32
    var der = false
    var number: UInt64 = 0
    var data: [UInt8] = []
    var key: [UInt8] = []
    var nonce: [UInt8] = []
    var associated: [UInt8] = []
    var info: [UInt8] = []
    var signature: [UInt8] = []
}

/// What an engine computes on its workers. The library copies the input at once, and wipes its copies
/// of keys, input and results of cryptography. It cannot wipe the arrays of Swift.
extension Engine {
    @discardableResult
    private func compute(
        _ function: @escaping ComputeFunction, _ input: ComputeInput
    ) async throws(CharonError) -> Completion {
        try await run { [native] tag throws(CharonError) in
            try unsafe native.compute(function, input, tag: tag)
        }
    }

    private func whole(_ value: Int) throws(CharonError) -> UInt64 {
        guard let number = UInt64(exactly: value) else { throw CharonError(.invalidInput) }
        return number
    }

    /// Encrypts data. The result is 16 bytes longer. Never use a nonce twice with one key. It has
    /// 12 bytes, and 24 for `Cipher.xChaCha20Poly1305`. The associated bytes, at most 64, are only
    /// protected.
    public func encrypt(
        _ data: [UInt8], with cipher: Cipher, key: [UInt8], nonce: [UInt8], associated: [UInt8] = []
    ) async throws(CharonError) -> [UInt8] {
        return try unsafe await compute(
            charon_encrypt,
            ComputeInput(
                algorithm: cipher.rawValue, data: data, key: key, nonce: nonce,
                associated: associated)
        ).data
    }

    /// Decrypts what `encrypt` gave. If anything was changed, it throws `invalidData`.
    public func decrypt(
        _ data: [UInt8], with cipher: Cipher, key: [UInt8], nonce: [UInt8], associated: [UInt8] = []
    ) async throws(CharonError) -> [UInt8] {
        return try unsafe await compute(
            charon_decrypt,
            ComputeInput(
                algorithm: cipher.rawValue, data: data, key: key, nonce: nonce,
                associated: associated)
        ).data
    }

    /// Computes a digest. The length, 1 to 64, is only for `Hash.blake3Xof`, `Hash.shake128` and
    /// `Hash.shake256`.
    public func hash(_ data: [UInt8], with hash: Hash, length: Int = 0) async throws(CharonError)
        -> [UInt8]
    {
        return try unsafe await compute(
            charon_hash,
            ComputeInput(algorithm: hash.rawValue, number: try whole(length), data: data)
        ).data
    }

    /// Computes a tag. Compare tags in constant time.
    public func mac(_ data: [UInt8], with mac: Mac, key: [UInt8]) async throws(CharonError)
        -> [UInt8]
    {
        return try unsafe await compute(
            charon_mac, ComputeInput(algorithm: mac.rawValue, data: data, key: key)
        ).data
    }

    /// Derives a key of `length` bytes, at most 1024. The salt has at most 64 bytes and `info` 128.
    public func deriveKey(
        from key: [UInt8], with derivation: KeyDerivation, salt: [UInt8] = [], info: [UInt8] = [],
        length: Int
    ) async throws(CharonError) -> [UInt8] {
        return try unsafe await compute(
            charon_derive_key,
            ComputeInput(
                algorithm: derivation.rawValue, number: try whole(length), key: key, nonce: salt,
                info: info)
        ).data
    }

    /// Signs data with a secret key. ECDSA signatures are in DER.
    public func sign(_ data: [UInt8], with scheme: SignatureScheme, key: SignatureKey)
        async throws(CharonError) -> [UInt8]
    {
        let (bytes, der) =
            switch key {
            case .raw(let bytes): (bytes, false)
            case .der(let bytes): (bytes, true)
            }
        return try unsafe await compute(
            charon_sign, ComputeInput(algorithm: scheme.rawValue, der: der, data: data, key: bytes)
        ).data
    }

    /// Verifies a signature with a public key. It throws if the signature is wrong.
    public func verify(
        _ signature: [UInt8], of data: [UInt8], with scheme: SignatureScheme, key: SignatureKey
    ) async throws(CharonError) {
        let (bytes, der) =
            switch key {
            case .raw(let bytes): (bytes, false)
            case .der(let bytes): (bytes, true)
            }
        try unsafe await compute(
            charon_verify,
            ComputeInput(
                algorithm: scheme.rawValue, der: der, data: data, key: bytes, signature: signature))
    }

    /// Agrees on a secret from the own secret key and the public key of the other side. Derive keys
    /// from it. For `KeyExchange.mlKem768`, `peer` is what the other side encapsulated.
    public func exchangeKey(_ secret: [UInt8], peer: [UInt8], with exchange: KeyExchange)
        async throws(CharonError) -> [UInt8]
    {
        return try unsafe await compute(
            charon_exchange_key, ComputeInput(algorithm: exchange.rawValue, data: peer, key: secret)
        ).data
    }

    /// Encrypts data for the owner of a public key. `info`, at most 128 bytes, and the associated
    /// bytes, at most 64, are only bound to it.
    public func seal(
        _ data: [UInt8], with suite: SealSuite, publicKey: [UInt8], info: [UInt8] = [],
        associated: [UInt8] = []
    ) async throws(CharonError) -> [UInt8] {
        return try unsafe await compute(
            charon_seal,
            ComputeInput(
                algorithm: suite.rawValue, data: data, key: publicKey, associated: associated,
                info: info)
        ).data
    }

    /// Decrypts what `seal` gave, with the same `info` and associated bytes. If anything was
    /// changed, it throws.
    public func unseal(
        _ data: [UInt8], with suite: SealSuite, secretKey: [UInt8], info: [UInt8] = [],
        associated: [UInt8] = []
    ) async throws(CharonError) -> [UInt8] {
        return try unsafe await compute(
            charon_unseal,
            ComputeInput(
                algorithm: suite.rawValue, data: data, key: secretKey, associated: associated,
                info: info)
        ).data
    }

    /// Compresses data. The level 0 is the usual one.
    public func compress(_ data: [UInt8], as format: Compression, level: UInt8 = 0)
        async throws(CharonError) -> [UInt8]
    {
        return try unsafe await compute(
            charon_compress,
            ComputeInput(algorithm: format.rawValue, number: UInt64(level), data: data)
        ).data
    }

    /// Decompresses data. It throws if the result is longer than `most`, which is at most 64 MiB. 0
    /// means 16 MiB and 100 times the input.
    public func decompress(_ data: [UInt8], as format: Compression, most: Int = 0)
        async throws(CharonError) -> [UInt8]
    {
        return try unsafe await compute(
            charon_decompress,
            ComputeInput(algorithm: format.rawValue, number: try whole(most), data: data)
        ).data
    }

    /// Computes a checksum. It protects from accidents, not from attackers. The seed is for
    /// `Checksum.xxHash64` and `Checksum.xxh3`.
    public func checksum(_ data: [UInt8], with checksum: Checksum, seed: UInt64 = 0)
        async throws(CharonError) -> UInt64
    {
        return try unsafe await compute(
            charon_checksum, ComputeInput(algorithm: checksum.rawValue, number: seed, data: data)
        ).value
    }
}
