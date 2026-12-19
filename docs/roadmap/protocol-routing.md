# Extend TLS and QUIC protocol routing

## Implementation and acceptance

- [ ] Inventory caller-visible gaps beyond the current TLS 1.3 record and QUIC routes. Define provider capabilities and fallback semantics per direction.
- [ ] Verify kTLS, software AEAD and QUIC endpoint behavior before adding routes. Preserve explicit provider and feature gates.
- [ ] Check mixed capability directions, authentication failure, partial records, cancellation, shutdown and native interoperability on each advertised provider.
- [ ] Rework QUIC onto public `charon::crypto` APIs: retire the macOS
  CryptoKit/Security/CommonCrypto shims, Windows CNG shims and Linux/FreeBSD
  `rustls-openssl` primitive shims.
- [ ] Replace `src/quic/provider.rs` and `src/quic/crypto.rs` primitive
  dispatch with the public hash, MAC, HKDF, AEAD, key exchange and signing
  APIs. Keep `rustls-platform-verifier` and the existing WebPKI trust-store
  adapter.
- [ ] Retire OS-specific primitive dependencies from `Cargo.toml` where no
  public API or trust-store path still needs them. Keep QUIC additive and
  off by default.
- [ ] Implement and verify TLS 1.3 header-protection masks for
  `TLS13_CHACHA20_POLY1305_SHA256` across targets. A pure-Rust or
  public-crypto fallback must produce the same QUIC mask bytes as the suite
  key.
- [ ] Preserve explicit per-direction kTLS capability and fallback:
  advertise kTLS only when probing succeeds; keep `Send`/`Receive` independent,
  and fall back to software AEAD without changing descriptor ownership or
  completion semantics.
- [ ] Replace provider-specific unit fixtures and native evidence with public
  crypto vectors plus QUIC packet/header-protection vectors. Record the
  exact provider, target, software fallback and kTLS result for both
  directions in the native checklist.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
