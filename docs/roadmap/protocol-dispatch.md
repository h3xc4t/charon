# TCP, UDP and QUIC protocol dispatch

Define result-oriented NetOp lowering over typed sockets and graph execution. Stage TCP and UDP before an optional QUIC adapter. RDMA transport has a separate plan.

## Implementation and acceptance

- [ ] Describe TCP and UDP operation contracts and distinguish requested mechanisms from result-oriented fallbacks. Probe UDP segmentation/coalescing per target and preserve datagram and truncation boundaries.
- [ ] Design a QUIC adapter around an audited protocol library, UDP, timers and owned per-connection state. Keep batching bounded and make retries and cancellation explicit.
- [ ] Test TCP and UDP loopback, mixed capability routing, short and empty datagrams, and QUIC loss and timer behavior on deterministic fixtures. Compare kernel and software routes by their documented guarantees.

## QUIC adapter design (planned)

The adapter is an optional `quic` feature, off by default and additive.
Charon drives a `quinn-proto` state machine over its own UDP operations
and timers. The adapter takes no sockets or threads of its own.

### Crypto and trust

TLS 1.3 runs in `rustls`, with no default features. Every primitive comes
from the operating system's crypto library through a rustls
`CryptoProvider`:

| Target | Provider | QUIC suites | Status |
|---|---|---|---|
| Linux, FreeBSD | system OpenSSL through `rustls-openssl` (default features off, not vendored) | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | TLS glue shipped, adapter planned |
| Windows | CNG (`BCrypt*`, `NCrypt*`, crypt32 codecs) through a Charon provider over `windows-sys` | AES-128-GCM, AES-256-GCM | TLS glue shipped and run natively, adapter planned |
| macOS | CryptoKit through a Swift shim, Security.framework for RSA and CommonCrypto for one AES block, through a Charon provider | AES-128-GCM, AES-256-GCM | TLS glue shipped and run natively, adapter planned |

`rustls-platform-verifier` will check peer certificates against the OS
trust store, using the same provider; it joins with the adapter's API. On Linux and FreeBSD it reads the system
store and webpki validates the chain. No `ring` or `aws-lc-rs` is built
for any driver target.

`quinn-proto` ships its rustls glue only with `ring` or `aws-lc-rs`, so
`src/quic/crypto.rs` implements the `quinn_proto::crypto` traits over
`rustls::quic` for QUIC version 1. It is not wired to the engine yet. Each
glue primitive comes from the provider:

| quinn-proto need | Source |
|---|---|
| packet and header protection | the suite's `rustls::quic` keys |
| Retry integrity tag (AES-128-GCM, fixed key and nonce) | the provider's library directly (`openssl::symm` on Linux and FreeBSD, the OS AES-GCM primitive below elsewhere); rustls 0.23 builds no 16-byte `AeadKey` outside the crate |
| address-validation token key (HKDF-SHA256, then AES-256-GCM with a zero nonce) | the suite's `hkdf_provider`, then the AES-256 suite's QUIC packet key |
| stateless-reset HMAC-SHA256 | `Hkdf::hmac_sign`; verified with a constant-time comparison from `subtle` |

### Windows and macOS providers

No maintained crate fits. `rustls-cng-crypto` 0.1.2 derives QUIC header
masks with AES-CBC on a reused CNG key, which carries the chaining value
into the next call, so every mask after the first is wrong; a resent
Initial fails to authenticate. The CoreCrypto provider crates build
AWS-LC on macOS. Charon therefore assembles its own provider from OS
primitives and implements no primitive itself.

**Shared assembly** (`src/quic/provider.rs`, one copy for both targets):
the TLS 1.3 cipher suites, `Tls13AeadAlgorithm` (whose record encrypter
and decrypter refuse every call: QUIC carries no TLS records),
`rustls::quic::Algorithm` with packet and header keys, key-exchange groups, the `WebPkiSupportedAlgorithms` table, the
`KeyProvider` and the `CryptoProvider` value. HKDF is rustls's
`HkdfUsingHmac` over the OS HMAC; nonces are `cipher::Nonce`. Key bytes
held on the Rust side are wiped on drop with `zeroize`.

**Per-OS primitives** (`src/sys/windows/cng.rs`,
`src/sys/unix/apple_crypto.rs` and its Swift shim
`src/sys/unix/cryptokit.swift`): FFI only, no protocol logic. `build.rs`
compiles the shim with `xcrun swiftc` into a static library when a macOS
host builds `quic` for macOS, and refuses a `MACOSX_DEPLOYMENT_TARGET`
below 10.15, the first release with CryptoKit.

| Primitive | Windows | macOS |
|---|---|---|
| SHA-256, SHA-384 (incremental, forkable) | `BCryptCreateHash`, `BCryptDuplicateHash` | CryptoKit `SHA256`, `SHA384` in a shim handle; the value is copied to fork |
| HMAC | `BCryptHash` with a key, `BCRYPT_HMAC_*` pseudo-handles | CryptoKit `HMAC` over the parts in one call |
| AES-128/256-GCM seal and open | `BCryptEncrypt`/`BCryptDecrypt` with `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`, nonce copied per call | CryptoKit `AES.GCM.seal`/`open` with the key bytes per call; CryptoKit allocates the output, which the shim copies back; the Rust side zeroes the buffer when open fails |
| one AES block (header protection) | `BCryptEncrypt` on an ECB key, no IV | `CCCrypt` with `kCCOptionECBMode`, no padding |
| key exchange | `BCryptSecretAgreement` + `BCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)`, whose output is byte-reversed for every group and is reversed back; X25519 through an `ECDH` handle opened with `BCRYPT_ECC_CURVE_25519`, whose blobs hold the RFC 7748 little-endian u-coordinate and accept only a clamped scalar | CryptoKit `P256`, `P384` and `Curve25519` `KeyAgreement` (raw secret, no KDF); CryptoKit generates the key, and the Rust side holds its raw scalar and checks the point form or masks the X25519 top bit first |
| signature verify | `BCryptVerifySignature`; RSA keys through `CryptDecodeObjectEx(CNG_RSA_PUBLIC_KEY_BLOB)`, ECDSA DER signatures through `CryptDecodeObjectEx(X509_ECC_SIGNATURE)` | ECDSA through CryptoKit `isValidSignature` with X9.63 keys and DER signatures, hashing in the shim; RSA through `SecKeyVerifySignature` with PKCS#1 keys as rustls supplies them |
| signing (server key) | `NCryptImportKey(NCRYPT_PKCS8_PRIVATE_KEY_BLOB)`, `NCryptSignHash`, ECDSA re-encoded to DER with `CryptEncodeObjectEx` | PKCS#8 unwrapped with the `pkcs8` and `sec1` crates; ECDSA through CryptoKit from the raw SEC1 scalar, returned as DER; RSA through `SecKeyCreateWithData` and `SecKeyCreateSignature` |
| random | `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)` | `SecRandomCopyBytes` |

Surface: TLS 1.3 only, QUIC version 1.

| | Windows | macOS |
|---|---|---|
| suites | `TLS13_AES_128_GCM_SHA256`, `TLS13_AES_256_GCM_SHA384` | same |
| key exchange | X25519, secp256r1, secp384r1 | same |
| verify | ECDSA P-256 and P-384, each with SHA-256 or SHA-384; RSA-PSS SHA-256/384/512, RSA PKCS#1 SHA-256/384/512 | same |
| sign | ECDSA P-256, P-384; RSA-PSS | same |

ChaCha20-Poly1305 is left out: QUIC header protection needs the raw
ChaCha20 stream cipher, which neither CNG nor the macOS libraries expose.

**Concurrency:** rustls requires `Send + Sync` QUIC keys. Microsoft
documents no concurrency guarantee for one CNG key handle, so each
handle sits behind a `std::sync::Mutex`, as does a macOS RSA `SecKey`.
With one engine per thread they are uncontended. The macOS GCM, ECB,
ECDH and ECDSA calls take raw key bytes and keep no handle.

Private keys load from unencrypted PKCS#8 only.

**Evidence:** two endpoints on one provider hide symmetric bugs, so
`tests/unit/portable/quic/provider.rs` pins each primitive against an
independent implementation: FIPS 180-4 hashes, RFC 4231 HMAC, RFC 5869
HKDF, McGrew–Viega GCM cases for AES-128 and AES-256, FIPS-197 AES
blocks, OpenSSL-made ECDH secrets (which pin the CNG byte order), RFC
7748 X25519 vectors, and ECDSA signatures, including P-256 with SHA-384
and P-384 with SHA-256, and RSA signatures
(`fixtures/provider_kat.py`). The RFC 9001 A.3
vector covers QUIC keys and masks.
Windows and the macOS CI runners run them natively. The `macos-15-intel`
job runs them again with `MACOSX_DEPLOYMENT_TARGET=10.15`, so the shim
compiles against the oldest macOS it supports.

### Engine integration

- **Ownership:** one adapter per engine owns the `quinn_proto::Endpoint`,
  its connections, and the send and receive buffers. Their sizes are fixed
  when the adapter starts. `quinn-proto` allocates per connection and
  keeps hash maps internally. That is protocol-library state, not
  Charon operation state, and it stays inside the optional adapter.
- **Send:** each `Transmit` becomes one `SendMsg`.
  `Transmit::segment_size` maps to `SendSegmentation::Offload` when the
  socket's probe passes. Otherwise the adapter asks for one datagram per
  transmit. `src_ip` maps to `SendPacketInfo`.
- **Receive:** `RecvMsg` with receive coalescing. A
  `ReceivedSegments::Coalesced(size)` batch is split into datagrams for
  `Endpoint::handle`. A truncated payload is dropped and counted, never
  handed to the endpoint.
- **Timers:** one `Timeout` per engine, armed for the earliest
  `Connection::poll_timeout`. On expiry the adapter calls `handle_timeout`
  on every connection due by then.
- **Bounds:** `poll_transmit` gets a `max_datagrams` that fits `MAX_IOV`
  and the configured segment limit. The adapter keeps at most one send and
  one receive in flight per socket, and admission control reserves them.
- **Retries and cancellation:** Retry tokens and address validation are
  `ServerConfig` settings. Cancelling a stream or connection is an explicit
  call that queues the QUIC frame. Teardown closes every connection,
  drains the in-flight UDP operations, then drops the endpoint.

### Tests

Deterministic fixtures in `tests/unit/portable/quic/crypto.rs` run two
endpoints in memory with a synthetic `Instant`. They cover the handshake,
a lost first flight resent after the PTO, Retry with address validation,
the RFC 9001 Retry tag vector, the RFC 9001 A.3 protected server
Initial, reset HMACs, token sealing, and refused configurations. They
load a fixed P-256 certificate chain from DER fixtures and call the OS
crypto library through FFI, so Miri skips them. Planned: reordered
datagrams, idle timers and stateless reset in the fixtures, and kernel
tests that run the exchange over loopback through the engine on each
primary backend.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Options](../options.md)
