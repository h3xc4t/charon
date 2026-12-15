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
| Windows | CNG (`BCrypt*`) through a Charon provider over `windows-sys` | AES-GCM | planned |
| macOS | CommonCrypto and Security.framework through a Charon provider; AES-GCM uses the exported but private `CCCryptorGCM*` functions (`CommonCryptorSPI.h`), which Apple does not promise to keep | AES-GCM | planned |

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
| Retry integrity tag (AES-128-GCM, fixed key and nonce) | the provider's library directly (`openssl::symm` on Linux and FreeBSD); rustls 0.23 builds no 16-byte `AeadKey` outside the crate |
| address-validation token key (HKDF-SHA256, then AES-256-GCM with a zero nonce) | the suite's `hkdf_provider`, then the AES-256 suite's QUIC packet key |
| stateless-reset HMAC-SHA256 | `Hkdf::hmac_sign`; verified with a constant-time comparison from `subtle` |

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
the RFC 9001 Retry tag vector, reset HMACs, token sealing, and refused
configurations. They call OpenSSL, so Miri skips them. Planned: reordered
datagrams, idle timers and stateless reset in the fixtures, and kernel
tests that run the exchange over loopback through the engine on each
primary backend.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Options](../options.md)
