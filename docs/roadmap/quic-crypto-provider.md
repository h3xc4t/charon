# Complete the shared QUIC TLS provider and protocol routing

Endpoint Retry, stateless reset and address-token crypto already use shared
Charon primitives. TLS handshake and QUIC packet/header crypto still depend
on the providers documented in [QUIC](../quic.md).

- [ ] Inventory each currently advertised rustls suite, key-exchange group,
  WebPKI verification algorithm and signing format. Preserve the supported
  TLS 1.3, ALPN, SNI and trust-store behavior for existing callers.
- [ ] Build shared provider adapters for incremental/forkable SHA-2 and
  HMAC/HKDF extract/expand (`rustls::crypto::Hash`, `Context`, `Hkdf`),
  software in-place AEAD, generated ephemeral ECDH/X25519 public keys,
  certificate signature/key formats and cryptographically secure randomness.
  Expand `charon::crypto` only where current one-shot or bounded interfaces
  cannot express these contracts. Use existing audited libraries; never
  implement primitives. Keep synchronous rustls trait calls bounded and
  allocation fallible where its interfaces permit.
- [ ] Use independent AES and ChaCha20 header-protection keys (RFC 9001
  section 5.4); parse the ChaCha counter in little-endian order and keep
  the sample nonce and key independent of the packet nonce. Preserve exact
  suite packet limits and authentication-failure wiping. Pin RFC 9001
  Appendix A.5 ChaCha20-Poly1305 and AES vectors and repeated masks.
- [ ] Verify signature DER/raw public-key formats, PKCS#8 private keys,
  cross-hash ECDSA verification, RSA-PSS and legacy RSA PKCS#1 verification
  against independent providers. Test malformed inputs and shared-secret
  rejection. Maintain trust verification through `rustls-platform-verifier`
  and explicit caller roots; check interoperability against OpenSSL.
- [ ] Retire platform primitive shims and unused dependencies after parity:
  Linux/FreeBSD rustls-openssl, Windows CNG and macOS CryptoKit/Security/
  CommonCrypto and Swift build. Extend software QUIC to hosted targets with
  usable RustCrypto, entropy and trust support; require caller roots where
  no platform verifier is available. Preserve the existing additive feature.
- [ ] Audit TLS and kTLS operation coverage independently of QUIC. Preserve
  per-descriptor, per-direction kTLS capability probes and software fallback,
  descriptor ownership, partial-record and cancellation semantics. QUIC
  packet protection must never be routed through TCP kTLS. Test asymmetrical
  directions and native interoperability wherever advertised.
- [ ] Native debug/release and cross-target checks, provider vectors and
  cross-provider QUIC handshakes, Retry, resets, token replay/tampering,
  loss/retransmission, key update and shutdown. Record target, provider and
  kTLS direction in #42 and the native checklist. Keep current provider
  available until those checks establish parity.
