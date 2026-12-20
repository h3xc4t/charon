# TCP, UDP and QUIC protocol dispatch

TCP stream and UDP datagram requests lower through `NetOp` to the same
engine operations used for immediate submissions and graph nodes. See
[socket I/O](sockets.md) for descriptor, completion and segmentation
contracts.

## QUIC adapter

The optional `quic` feature drives a `quinn-proto` endpoint over Charon
UDP operations and timers. It is off by default. The application
registers a UDP socket and drives the endpoint on the engine thread.

The [portable provider draft](https://github.com/h3xc4t/charon/pull/119)
tracks the remaining TLS and packet-key migration. The
[datagram transport draft](https://github.com/h3xc4t/charon/pull/120)
tracks typed non-IP carriers, starting with connected and addressed
Unix-domain datagrams. Current endpoints require IP UDP sockets.

### Crypto and trust

TLS 1.3 runs in `rustls`, with no default features. The TLS provider
uses the operating system's crypto library. The `quic` feature also
activates `crypto` for shared endpoint authentication and encryption:

| Target | Provider | QUIC suites | Status |
|---|---|---|---|
| Linux, FreeBSD | system OpenSSL through `rustls-openssl` (default features off, not vendored) | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | Native provider |
| Windows | CNG (`BCrypt*`, `NCrypt*`, crypt32 codecs) through a Charon provider over `windows-sys` | AES-128-GCM, AES-256-GCM | Native provider |
| macOS | CryptoKit through a Swift shim, Security.framework for RSA and CommonCrypto for one AES block, through a Charon provider | AES-128-GCM, AES-256-GCM | Native provider |

`quic::client_config` uses `rustls-platform-verifier` and the OS trust
store. On Linux and FreeBSD it loads the system roots for WebPKI.
`quic::client_config_with_roots` accepts a caller-supplied root store.
The provided constructors use the native provider.

`quinn-proto` ships its rustls glue only with `ring` or `aws-lc-rs`, so
`src/quic/crypto.rs` implements the `quinn_proto::crypto` traits over
`rustls::quic` for QUIC version 1. Endpoint crypto uses Charon's shared
primitives and packet/header protection uses the selected TLS suite:

| quinn-proto need | Source |
|---|---|
| packet and header protection | the suite's `rustls::quic` keys |
| Retry integrity tag (AES-128-GCM, fixed key and nonce) | `charon::crypto::aead_seal` over the pseudo-packet |
| address-validation token key (HKDF-SHA256, then AES-256-GCM with a zero nonce) | `KdfKey` and `kdf_derive`, then shared in-place AEAD with `AeadKey`; each token uses a distinct derived key |
| stateless-reset HMAC-SHA256 | `MacKey`, `mac_into` and constant-time `mac_verify` |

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
Native verification covers macOS arm64, Windows Server x64 and Windows 11
arm64. On Intel macOS 15 the provider suite passed natively with
`MACOSX_DEPLOYMENT_TARGET=10.15`
([run 49692022084](https://github.com/h3xc4t/charon/actions/runs/49692022084)).

### Engine integration

- **Ownership:** `quic::Endpoint` owns its protocol endpoint, bounded
  connection table and preallocated send and receive buffers (`IoBuf::try_heap`).
  The caller owns the engine and socket registration. Quinn allocates its own
  protocol state, including connection state and received datagrams.
- **Send:** the adapter lowers a transmit to `NetOp::SendDatagram`.
  `SendMode::Single` requests one datagram per transmit. With
  `PreferOffload`, the adapter requests up to `MAX_IOV` datagrams.
  If offload admission returns `Unsupported`, the adapter sends the
  queued datagrams individually and disables batching. It preserves
  `Busy` for the caller to handle and treats accepted send failures as
  packet loss. Use a socket without configured default send segmentation.
- **Receive:** the adapter splits coalesced batches at the reported
  boundaries. It drops a receive with payload truncation, missing peer
  metadata or unknown boundaries and increments `discarded_receives`.
  Enable packet information on sockets that need explicit source address
  selection. ECN is left to Quinn's unmarked path.
- **Drive:** forward completions through `Endpoint::complete`. It
  returns unrelated completions intact. Call `Endpoint::drive` after
  completions and application changes. It services bounded receive batches
  and arms one engine timer for the earliest connection timeout.
- **Lifecycle:** `AddressValidation::Retry` validates the source before
  allocating the connection. `close_all` starts a graceful close and
  `take_drained` returns the connection and pending application events.
  `cancel_io` stops submissions and cancels outstanding operations.
  Keep forwarding completions until `is_quiescent` before unregistering
  the UDP socket.
- **macOS:** the TLS provider builds with an Intel 10.15 deployment target.
  The adapter requires the existing `SendMsg` route, which on macOS
  requires a deployment target of 11.0 or later.

### Tests

Deterministic fixtures in `tests/unit/portable/quic/crypto.rs` run two
endpoints in memory with a synthetic `Instant`. They cover the handshake,
a lost first flight resent after the PTO, Retry with address validation,
the RFC 9001 Retry tag vector, the RFC 9001 A.3 protected server
Initial, reordered datagrams, idle timeout, reset after an endpoint restart,
reset HMACs, token sealing and refused configurations. They
load a fixed P-256 certificate chain from DER fixtures and call the OS
crypto library through FFI, so Miri skips them. The kernel loopback
fixture in `tests/kernel/portable/quic.rs` exercises Retry, application
datagrams and cancellation through each applicable engine primary.

[Architecture](architecture.md) · [Sockets](sockets.md) · [Options](options.md)
