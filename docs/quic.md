# TCP, UDP and QUIC protocol dispatch

TCP stream and UDP datagram requests lower through `NetOp` to the same
engine operations used for immediate submissions and graph nodes. See
[socket I/O](sockets.md) for descriptor, completion and segmentation
contracts.

## QUIC adapter

The optional `quic` feature drives a `quinn-proto` endpoint over Charon
UDP operations and timers. It is off by default. The application
registers a UDP socket and drives the endpoint on the engine thread.

The [datagram transport draft](https://github.com/h3xc4t/charon/pull/120)
tracks typed non-IP carriers, starting with connected and addressed
Unix-domain datagrams. Current endpoints require IP UDP sockets.

### Crypto and trust

Linux, macOS, FreeBSD and Windows use the same per-configuration
[rustls AWS-LC provider](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/).
The constructors enable TLS 1.3 with AES-128-GCM, AES-256-GCM and
ChaCha20-Poly1305. They leave the process default untouched. The provider
owns key exchange, signature parsing, incremental transcript hashes,
randomness and QUIC packet/header keys. Charon supplies endpoint operations
through the `crypto` feature enabled by `quic`. Packet authentication
failure wipes the attempted plaintext before returning an error.

A native C toolchain builds AWS-LC. Windows ARM64 requires `clang-cl`
in the Visual Studio build environment. Set `CC_aarch64_pc_windows_msvc`
to its path if discovery fails.

`quic::client_config` uses `rustls-platform-verifier` and the OS trust
store. On Linux and FreeBSD it loads the system roots for WebPKI.
`quic::client_config_with_roots` accepts a caller-supplied root store.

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
- **macOS:** The adapter requires the existing `SendMsg` route, which on macOS
  requires a deployment target of 11.0 or later.

### Tests

Deterministic fixtures in `tests/unit/portable/quic/crypto.rs` run two
endpoints in memory with a synthetic `Instant`. They cover the handshake,
a lost first flight resent after the PTO, Retry with address validation,
the RFC 9001 Retry tag vector, the RFC 9001 A.3 AES Initial and A.5 ChaCha20 packet with repeated masks, reordered datagrams, idle timeout, reset after an endpoint restart,
reset HMACs, token sealing and refused configurations. They
load a fixed P-256 certificate chain from DER fixtures and call AWS-LC through FFI, so Miri skips them. The kernel loopback
fixture in `tests/kernel/portable/quic.rs` exercises Retry, application
datagrams and cancellation through each applicable engine primary.

[Architecture](architecture.md) · [Sockets](sockets.md) · [Options](options.md)
