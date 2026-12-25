import Charon
import Foundation
import Testing

private let ciphers: [String: Cipher] = [
    "AES_128_GCM": .aes128Gcm,
    "AES_256_GCM": .aes256Gcm,
    "CHACHA20_POLY1305": .chaCha20Poly1305,
    "XCHACHA20_POLY1305": .xChaCha20Poly1305,
    "AES_128_GCM_SIV": .aes128GcmSiv,
    "AES_256_GCM_SIV": .aes256GcmSiv,
]
private let hashes: [String: Hash] = [
    "SHA_256": .sha256,
    "SHA_384": .sha384,
    "SHA_512": .sha512,
    "SHA3_256": .sha3Bits256,
    "SHA3_384": .sha3Bits384,
    "SHA3_512": .sha3Bits512,
    "BLAKE2B_256": .blake2b256,
    "BLAKE2B_512": .blake2b512,
    "BLAKE2S_256": .blake2s256,
    "BLAKE3": .blake3,
    "BLAKE3_XOF": .blake3Xof,
    "SHAKE128": .shake128,
    "SHAKE256": .shake256,
]
private let macs: [String: Mac] = [
    "HMAC_SHA_256": .hmacSha256,
    "HMAC_SHA_384": .hmacSha384,
    "HMAC_SHA_512": .hmacSha512,
    "HMAC_SHA3_256": .hmacSha3Bits256,
    "HMAC_SHA3_512": .hmacSha3Bits512,
    "BLAKE2B_MAC": .blake2bMac,
    "BLAKE2S_MAC": .blake2sMac,
    "BLAKE3_KEYED": .blake3Keyed,
]
private let derivations: [String: KeyDerivation] = [
    "HKDF_SHA_256": .hkdfSha256,
    "HKDF_SHA_384": .hkdfSha384,
    "HKDF_SHA_512": .hkdfSha512,
    "BLAKE3_DERIVE_KEY": .blake3DeriveKey,
]
private let schemes: [String: SignatureScheme] = [
    "ED25519": .ed25519,
    "ECDSA_P256_SHA_256": .ecdsaP256Sha256,
    "ECDSA_P256_SHA_384": .ecdsaP256Sha384,
    "ECDSA_P384_SHA_256": .ecdsaP384Sha256,
    "ECDSA_P384_SHA_384": .ecdsaP384Sha384,
    "RSA_PSS_SHA_256": .rsaPssSha256,
    "RSA_PSS_SHA_384": .rsaPssSha384,
    "RSA_PSS_SHA_512": .rsaPssSha512,
    "RSA_PKCS1_SHA_256": .rsaPkcs1Sha256,
    "RSA_PKCS1_SHA_384": .rsaPkcs1Sha384,
    "RSA_PKCS1_SHA_512": .rsaPkcs1Sha512,
]
private let exchanges: [String: KeyExchange] = [
    "X25519": .x25519,
    "ECDH_P256": .ecdhP256,
    "ECDH_P384": .ecdhP384,
    "ML_KEM_768": .mlKem768,
]
private let suites: [String: SealSuite] = [
    "HPKE_X25519_AES_128_GCM": .x25519Aes128Gcm,
    "HPKE_X25519_CHACHA20_POLY1305": .x25519ChaCha20Poly1305,
    "HPKE_P256_AES_128_GCM": .p256Aes128Gcm,
    "HPKE_P384_AES_256_GCM": .p384Aes256Gcm,
    "HPKE_ML_KEM_768_AES_128_GCM": .mlKem768Aes128Gcm,
]
private let formats: [String: Compression] = [
    "ZSTD": .zstd,
    "LZ4_BLOCK": .lz4Block,
    "LZ4_FRAME": .lz4Frame,
    "DEFLATE": .deflate,
    "GZIP": .gzip,
    "ZLIB": .zlib,
    "BROTLI": .brotli,
]
private let checksums: [String: Checksum] = [
    "CRC32": .crc32,
    "CRC32C": .crc32C,
    "ADLER32": .adler32,
    "XXHASH64": .xxHash64,
    "XXH3_64": .xxh3,
]

private func bytes(_ text: String) -> [UInt8] {
    guard text != "-" else { return [] }
    let digits = Array(text)
    return stride(from: 0, to: digits.count, by: 2).compactMap {
        UInt8(String(digits[$0...($0 + 1)]), radix: 16)
    }
}

/// A checksum gives its bytes, the highest first.
private func compute(_ engine: Engine, _ words: [String]) async throws -> [UInt8] {
    let name = words[1]
    let number = try #require(UInt64(words[3]))
    let parts = words[4...9].map(bytes)
    let (data, key, nonce) = (parts[0], parts[1], parts[2])
    let (associated, info, signature) = (parts[3], parts[4], parts[5])
    let full: SignatureKey = words[2] == "1" ? .der(key) : .raw(key)
    switch words[0] {
    case "encrypt":
        return try await engine.encrypt(
            data, with: #require(ciphers[name]), key: key, nonce: nonce, associated: associated)
    case "decrypt":
        return try await engine.decrypt(
            data, with: #require(ciphers[name]), key: key, nonce: nonce, associated: associated)
    case "hash":
        return try await engine.hash(data, with: #require(hashes[name]), length: Int(number))
    case "mac": return try await engine.mac(data, with: #require(macs[name]), key: key)
    case "derive_key":
        return try await engine.deriveKey(
            from: key, with: #require(derivations[name]), salt: nonce, info: info,
            length: Int(number))
    case "sign": return try await engine.sign(data, with: #require(schemes[name]), key: full)
    case "verify":
        try await engine.verify(signature, of: data, with: #require(schemes[name]), key: full)
        return []
    case "exchange_key":
        return try await engine.exchangeKey(key, peer: data, with: #require(exchanges[name]))
    case "seal":
        return try await engine.seal(
            data, with: #require(suites[name]), publicKey: key, info: info, associated: associated)
    case "unseal":
        return try await engine.unseal(
            data, with: #require(suites[name]), secretKey: key, info: info, associated: associated)
    case "compress":
        return try await engine.compress(
            data, as: #require(formats[name]), level: UInt8(number))
    case "decompress":
        return try await engine.decompress(
            data, as: #require(formats[name]), most: Int(number))
    default:
        #expect(words[0] == "checksum")
        let sum = try await engine.checksum(
            data, with: #require(checksums[name]), seed: number)
        return stride(from: 56, through: 0, by: -8).map { UInt8(truncatingIfNeeded: sum >> $0) }
    }
}

@Test(.timeLimit(.minutes(1)))
func computationsGiveTheResultsOfOtherImplementations() async throws {
    let list = URL(filePath: #filePath).appending(path: "../../../../c/tests/vectors.txt")
    let lines = try String(contentsOf: list.standardized, encoding: .utf8)
        .split(separator: "\n").filter { !$0.hasPrefix("#") }
    #expect(lines.count > 100)
    let engine = try Engine()
    for line in lines {
        let words = line.split(separator: " ").map(String.init)
        let wanted = try #require(words.last)
        let label = Comment(rawValue: "\(words[0]) \(words[1])")
        if wanted == "!" {
            await #expect(throws: CharonError.self, label) { try await compute(engine, words) }
        } else if wanted == "?" {
            #expect(try await !compute(engine, words).isEmpty, label)
        } else {
            #expect(try await compute(engine, words) == bytes(wanted), label)
        }
    }
}
