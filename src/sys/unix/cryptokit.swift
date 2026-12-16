// CryptoKit primitives for the macOS QUIC rustls provider (`quic` feature).
//
// build.rs compiles this file into a static library on a macOS host; the
// Rust declarations and their contracts are in `apple_crypto.rs`. Every
// function takes caller-owned buffers with their lengths, never keeps a
// pointer past its return, and reports failure as a nonzero status instead
// of trapping: shares, keys and signatures from the peer are untrusted.
// Only macOS 10.15 APIs are used: raw, X9.63 and DER representations.
//
// Codes shared with Rust: digest 0 SHA-256, 1 SHA-384, 2 SHA-512; curve
// 0 P-256, 1 P-384; group 0 P-256, 1 P-384, 2 X25519.

import CryptoKit
import Foundation

private let success: Int32 = 0
private let failure: Int32 = 1

private func bytes(_ start: UnsafePointer<UInt8>, _ count: Int) -> UnsafeRawBufferPointer {
    UnsafeRawBufferPointer(start: start, count: count)
}

/// Copies `data` to `out` if it is exactly `count` bytes long.
private func put(_ data: some ContiguousBytes, _ out: UnsafeMutablePointer<UInt8>, _ count: Int)
    -> Int32
{
    data.withUnsafeBytes { source in
        guard source.count == count else { return failure }
        UnsafeMutableRawBufferPointer(start: out, count: count).copyMemory(from: source)
        return success
    }
}

// Hashes. A handle owns one running digest; exactly one of the fields is set.

private final class HashBox {
    var sha256: SHA256?
    var sha384: SHA384?
    var sha512: SHA512?
}

private func box(_ handle: UnsafeMutableRawPointer) -> HashBox {
    Unmanaged<HashBox>.fromOpaque(handle).takeUnretainedValue()
}

/// A new digest handle, or null for an unknown digest code. Free it with
/// `charon_hash_free`.
@_cdecl("charon_hash_new")
public func charonHashNew(_ digest: Int32) -> UnsafeMutableRawPointer? {
    let state = HashBox()
    switch digest {
    case 0: state.sha256 = SHA256()
    case 1: state.sha384 = SHA384()
    case 2: state.sha512 = SHA512()
    default: return nil
    }
    return Unmanaged.passRetained(state).toOpaque()
}

@_cdecl("charon_hash_update")
public func charonHashUpdate(
    _ handle: UnsafeMutableRawPointer, _ data: UnsafePointer<UInt8>, _ count: Int
) {
    let state = box(handle)
    let input = bytes(data, count)
    state.sha256?.update(bufferPointer: input)
    state.sha384?.update(bufferPointer: input)
    state.sha512?.update(bufferPointer: input)
}

/// An independent handle holding a copy of the running digest.
@_cdecl("charon_hash_copy")
public func charonHashCopy(_ handle: UnsafeMutableRawPointer) -> UnsafeMutableRawPointer {
    let state = box(handle)
    let copy = HashBox()
    copy.sha256 = state.sha256
    copy.sha384 = state.sha384
    copy.sha512 = state.sha512
    return Unmanaged.passRetained(copy).toOpaque()
}

/// Writes the digest to `out`, which must be its exact length. The handle
/// stays allocated.
@_cdecl("charon_hash_finish")
public func charonHashFinish(
    _ handle: UnsafeMutableRawPointer, _ out: UnsafeMutablePointer<UInt8>, _ count: Int
) -> Int32 {
    let state = box(handle)
    if let digest = state.sha256 { return put(digest.finalize(), out, count) }
    if let digest = state.sha384 { return put(digest.finalize(), out, count) }
    if let digest = state.sha512 { return put(digest.finalize(), out, count) }
    return failure
}

@_cdecl("charon_hash_free")
public func charonHashFree(_ handle: UnsafeMutableRawPointer) {
    Unmanaged<HashBox>.fromOpaque(handle).release()
}

// HMAC over the concatenation of `count` parts.

private func mac<H: HashFunction>(
    _: H.Type, _ key: SymmetricKey, _ parts: UnsafePointer<UnsafePointer<UInt8>>,
    _ lengths: UnsafePointer<Int>, _ count: Int, _ out: UnsafeMutablePointer<UInt8>, _ outCount: Int
) -> Int32 {
    var state = HMAC<H>(key: key)
    for index in 0..<count {
        state.update(data: bytes(parts[index], lengths[index]))
    }
    return put(state.finalize(), out, outCount)
}

@_cdecl("charon_hmac")
public func charonHmac(
    _ digest: Int32, _ key: UnsafePointer<UInt8>, _ keyCount: Int,
    _ parts: UnsafePointer<UnsafePointer<UInt8>>, _ lengths: UnsafePointer<Int>, _ count: Int,
    _ out: UnsafeMutablePointer<UInt8>, _ outCount: Int
) -> Int32 {
    let key = SymmetricKey(data: bytes(key, keyCount))
    switch digest {
    case 0: return mac(SHA256.self, key, parts, lengths, count, out, outCount)
    case 1: return mac(SHA384.self, key, parts, lengths, count, out, outCount)
    case 2: return mac(SHA512.self, key, parts, lengths, count, out, outCount)
    default: return failure
    }
}

// AES-GCM with a 12-byte nonce and a 16-byte tag, in place over `buf`.

@_cdecl("charon_gcm_seal")
public func charonGcmSeal(
    _ key: UnsafePointer<UInt8>, _ keyCount: Int, _ nonce: UnsafePointer<UInt8>,
    _ aad: UnsafePointer<UInt8>, _ aadCount: Int, _ buf: UnsafeMutablePointer<UInt8>,
    _ count: Int, _ tag: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard let nonce = try? AES.GCM.Nonce(data: bytes(nonce, 12)),
        let sealed = try? AES.GCM.seal(
            bytes(buf, count), using: SymmetricKey(data: bytes(key, keyCount)), nonce: nonce,
            authenticating: bytes(aad, aadCount))
    else {
        return failure
    }
    guard put(sealed.ciphertext, buf, count) == success else { return failure }
    return put(sealed.tag, tag, 16)
}

/// Leaves `buf` unchanged on failure; the caller clears it.
@_cdecl("charon_gcm_open")
public func charonGcmOpen(
    _ key: UnsafePointer<UInt8>, _ keyCount: Int, _ nonce: UnsafePointer<UInt8>,
    _ aad: UnsafePointer<UInt8>, _ aadCount: Int, _ buf: UnsafeMutablePointer<UInt8>,
    _ count: Int, _ tag: UnsafePointer<UInt8>
) -> Int32 {
    guard let nonce = try? AES.GCM.Nonce(data: bytes(nonce, 12)),
        let sealed = try? AES.GCM.SealedBox(
            nonce: nonce, ciphertext: bytes(buf, count), tag: bytes(tag, 16)),
        let plain = try? AES.GCM.open(
            sealed, using: SymmetricKey(data: bytes(key, keyCount)),
            authenticating: bytes(aad, aadCount))
    else {
        return failure
    }
    return put(plain, buf, count)
}

// Key agreement. Scalars are raw big-endian (NIST) or RFC 7748 bytes;
// NIST shares are uncompressed X9.63 points, X25519 shares are raw.

/// Generates a key pair, writing its scalar and public share.
@_cdecl("charon_ecdh_generate")
public func charonEcdhGenerate(
    _ group: Int32, _ scalar: UnsafeMutablePointer<UInt8>, _ scalarCount: Int,
    _ share: UnsafeMutablePointer<UInt8>, _ shareCount: Int
) -> Int32 {
    let pair: (Data, Data)
    switch group {
    case 0:
        let key = P256.KeyAgreement.PrivateKey()
        pair = (key.rawRepresentation, key.publicKey.x963Representation)
    case 1:
        let key = P384.KeyAgreement.PrivateKey()
        pair = (key.rawRepresentation, key.publicKey.x963Representation)
    case 2:
        let key = Curve25519.KeyAgreement.PrivateKey()
        pair = (key.rawRepresentation, key.publicKey.rawRepresentation)
    default:
        return failure
    }
    guard put(pair.0, scalar, scalarCount) == success else { return failure }
    return put(pair.1, share, shareCount)
}

/// Writes the raw shared secret of `scalar` and the peer's share: the
/// x-coordinate on a NIST curve, the RFC 7748 output for X25519.
@_cdecl("charon_ecdh_agree")
public func charonEcdhAgree(
    _ group: Int32, _ scalar: UnsafePointer<UInt8>, _ scalarCount: Int,
    _ peer: UnsafePointer<UInt8>, _ peerCount: Int, _ secret: UnsafeMutablePointer<UInt8>,
    _ secretCount: Int
) -> Int32 {
    let own = bytes(scalar, scalarCount)
    let share = bytes(peer, peerCount)
    let shared: SharedSecret?
    switch group {
    case 0:
        shared = try? P256.KeyAgreement.PrivateKey(rawRepresentation: own)
            .sharedSecretFromKeyAgreement(
                with: P256.KeyAgreement.PublicKey(x963Representation: share))
    case 1:
        shared = try? P384.KeyAgreement.PrivateKey(rawRepresentation: own)
            .sharedSecretFromKeyAgreement(
                with: P384.KeyAgreement.PublicKey(x963Representation: share))
    case 2:
        shared = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: own)
            .sharedSecretFromKeyAgreement(
                with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: share))
    default:
        shared = nil
    }
    guard let shared else { return failure }
    return put(shared, secret, secretCount)
}

// ECDSA. The message is hashed here with the named digest, which may differ
// in size from the curve; signatures are DER.

private func isValid<D: Digest>(
    _ curve: Int32, _ digest: D, _ point: UnsafeRawBufferPointer,
    _ signature: UnsafeRawBufferPointer
) -> Bool {
    switch curve {
    case 0:
        guard let key = try? P256.Signing.PublicKey(x963Representation: point),
            let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature)
        else { return false }
        return key.isValidSignature(signature, for: digest)
    case 1:
        guard let key = try? P384.Signing.PublicKey(x963Representation: point),
            let signature = try? P384.Signing.ECDSASignature(derRepresentation: signature)
        else { return false }
        return key.isValidSignature(signature, for: digest)
    default:
        return false
    }
}

/// Returns 0 only for a valid signature.
@_cdecl("charon_ecdsa_verify")
public func charonEcdsaVerify(
    _ curve: Int32, _ digest: Int32, _ point: UnsafePointer<UInt8>, _ pointCount: Int,
    _ message: UnsafePointer<UInt8>, _ messageCount: Int, _ signature: UnsafePointer<UInt8>,
    _ signatureCount: Int
) -> Int32 {
    let key = bytes(point, pointCount)
    let input = bytes(message, messageCount)
    let der = bytes(signature, signatureCount)
    let valid: Bool
    switch digest {
    case 0: valid = isValid(curve, SHA256.hash(data: input), key, der)
    case 1: valid = isValid(curve, SHA384.hash(data: input), key, der)
    case 2: valid = isValid(curve, SHA512.hash(data: input), key, der)
    default: valid = false
    }
    return valid ? success : failure
}

private func sign<D: Digest>(_ curve: Int32, _ digest: D, _ scalar: UnsafeRawBufferPointer)
    -> Data?
{
    switch curve {
    case 0:
        return try? P256.Signing.PrivateKey(rawRepresentation: scalar)
            .signature(for: digest).derRepresentation
    case 1:
        return try? P384.Signing.PrivateKey(rawRepresentation: scalar)
            .signature(for: digest).derRepresentation
    default:
        return nil
    }
}

/// Returns 0 if `scalar` is a valid private key on the curve.
@_cdecl("charon_ecdsa_check")
public func charonEcdsaCheck(_ curve: Int32, _ scalar: UnsafePointer<UInt8>, _ scalarCount: Int)
    -> Int32
{
    let key = bytes(scalar, scalarCount)
    switch curve {
    case 0: return (try? P256.Signing.PrivateKey(rawRepresentation: key)) == nil ? failure : success
    case 1: return (try? P384.Signing.PrivateKey(rawRepresentation: key)) == nil ? failure : success
    default: return failure
    }
}

/// Writes a DER signature of at most `capacity` bytes and its length.
@_cdecl("charon_ecdsa_sign")
public func charonEcdsaSign(
    _ curve: Int32, _ digest: Int32, _ scalar: UnsafePointer<UInt8>, _ scalarCount: Int,
    _ message: UnsafePointer<UInt8>, _ messageCount: Int,
    _ signature: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ written: UnsafeMutablePointer<Int>
) -> Int32 {
    let key = bytes(scalar, scalarCount)
    let input = bytes(message, messageCount)
    let der: Data?
    switch digest {
    case 0: der = sign(curve, SHA256.hash(data: input), key)
    case 1: der = sign(curve, SHA384.hash(data: input), key)
    case 2: der = sign(curve, SHA512.hash(data: input), key)
    default: der = nil
    }
    guard let der, der.count <= capacity else { return failure }
    der.copyBytes(to: signature, count: der.count)
    written.pointee = der.count
    return success
}
