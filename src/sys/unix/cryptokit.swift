// CryptoKit primitives for the macOS QUIC rustls provider (`quic` feature).
//
// build.rs compiles this file into a static library on a macOS host; the
// Rust declarations and their contracts are in `apple_crypto.rs`. Every
// function takes caller-owned buffers of the documented sizes, never keeps
// a pointer past its return, and reports failure as a nonzero status
// instead of trapping: the peer share is untrusted.

import CryptoKit
import Foundation

private let success: Int32 = 0
private let failure: Int32 = 1

/// Writes the X25519 public key of the 32-byte scalar `scalar` to the
/// 32 bytes at `share`.
@_cdecl("charon_x25519_public")
public func charonX25519Public(
    _ scalar: UnsafePointer<UInt8>,
    _ share: UnsafeMutablePointer<UInt8>
) -> Int32 {
    let raw = UnsafeRawBufferPointer(start: scalar, count: 32)
    guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else {
        return failure
    }
    return copy(key.publicKey.rawRepresentation, to: share)
}

/// Writes the X25519 shared secret of the 32-byte scalar `scalar` and the
/// 32-byte peer share `peer` to the 32 bytes at `secret`.
@_cdecl("charon_x25519_agree")
public func charonX25519Agree(
    _ scalar: UnsafePointer<UInt8>,
    _ peer: UnsafePointer<UInt8>,
    _ secret: UnsafeMutablePointer<UInt8>
) -> Int32 {
    let raw = UnsafeRawBufferPointer(start: scalar, count: 32)
    let share = UnsafeRawBufferPointer(start: peer, count: 32)
    guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw),
        let peerKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: share),
        let shared = try? key.sharedSecretFromKeyAgreement(with: peerKey)
    else {
        return failure
    }
    return copy(shared, to: secret)
}

/// Copies exactly 32 bytes of `bytes` to `out`.
private func copy(_ bytes: some ContiguousBytes, to out: UnsafeMutablePointer<UInt8>) -> Int32 {
    bytes.withUnsafeBytes { source in
        guard source.count == 32 else { return failure }
        UnsafeMutableRawBufferPointer(start: out, count: 32).copyMemory(from: source)
        return success
    }
}
