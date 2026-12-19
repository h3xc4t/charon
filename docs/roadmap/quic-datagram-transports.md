# Run QUIC over typed datagram transports

The shared [QUIC crypto](../quic.md) authenticates protocol bytes independently
of their carrier. RFC 9000 specifies QUIC over UDP/IP; a native Unix-domain
or other non-IP datagram adapter is a Charon-to-Charon transport profile.
Preserve interoperable UDP unchanged. The non-IP profile can carry the same
QUIC packets, multiplexed streams, unreliable datagrams and TLS handshake;
its addressing, path handling and deployment are transport-specific.

## Design

- Separate `quic::Endpoint` protocol driving from message I/O. Preserve
  the existing UDP constructor, `SocketAddr` connect path and UDP offloads.
  Add a typed datagram transport interface over engine-owned registered
  descriptors; expose the actual typed endpoint and peer identity (e.g.
  `UnixAddress`, a connected peer, or another family-specific address).
  Keep crypto, timers, scheduling, completion, buffer ownership and stream
  APIs common. No socket-family switch in TLS or crypto operations.
- Establish a bounded bidirectional message contract: an atomic complete
  datagram, observable truncation, stable reply identity or a single
  kernel-connected peer, a known maximum payload of at least 1200 bytes,
  explicit backpressure and terminal completions. Refuse families or
  devices that cannot honor it. Never silently fragment or combine messages,
  emulate datagrams over streams, or treat a receive-only event source as
  a transport. An explicit framed adaptation can be evaluated separately.
- `quinn-proto` currently accepts `SocketAddr` and optional local IP/ECN.
  Retain real addresses on UDP. For non-IP use an endpoint-local bounded
  table with opaque, collision-free synthetic IPv6 identities, distinct
  at the IP level for each full peer/path key. Map incoming native names
  to identities and every outgoing transmit back to the exact native
  peer. Never send a synthetic address to the OS, expose it as the actual
  peer, or let callers supply it. Prefer an upstream generic address API
  if available when implementing.
- Include endpoint namespace and peer incarnation in identity allocation;
  never recycle an identity while an old connection, token, queued transmit
  or completion can name it. Use a fresh random namespace on startup, with
  fail-closed exhaustion and no alias reuse. Bound admission for unknown
  peers before handing them to the protocol; retain/release entries through
  pending Initial, Retry, live connection, migration and terminal teardown.
  Discard an unknown source when capacity is exhausted. Validate native
  source-address bytes once, including exact Unix abstract-name bytes.
- Retry and NEW_TOKEN bind to canonical native peer/path identity via the
  one-to-one projection, with separate endpoint namespaces and token keys.
  Derive an endpoint-specific key through the shared HKDF or generate one
  at startup; a shared `ServerConfig` must not share non-IP token authority.
  Quinn validates Retry by the full address but NEW_TOKEN by IP, so distinct native peers
  must never share a synthetic IP. Preserve TLS certificate identity,
  address validation and anti-amplification accounting. For reusable Unix
  pathname or abstract names where replacement cannot be detected, disable
  reusable address-validation tokens, Retry and migration initially. Require
  a fresh authenticated path. If native addressing cannot keep an active
  peer's reply target stable for the connection, use a kernel-connected
  per-peer transport or refuse the addressable route. A path-only lookup or
  credentials alone cannot prove continuity across name reuse.
- Use the common `charon::crypto` AEAD, MAC, HKDF and provider work for
  every carrier. Keep packet key/nonces, header protection and TLS trust
  unchanged. Do not equate transport credentials with TLS authentication;
  a caller may add local credential policy independently. Keep UDP
  interoperability and existing TLS/kTLS routes unchanged.
- Non-IP transports initially use single messages, no UDP GSO/GRO,
  no IP ECN or source-address ancillary data, and fixed safe MTU unless
  a transport exposes verified equivalents. Configure the protocol's
  migration and MTU discovery accordingly. Refuse IP-specific preferred
  addresses on non-IP endpoints so synthetic identities cannot enter wire
  transport parameters. Respect real transport limits for packet pacing,
  amplification and congestion control.

## Delivery order

- [ ] Generalize engine message I/O to typed addressed datagrams, starting
  with `AF_UNIX`: return owned `SocketName` and message/truncation status;
  retain typed destination until completion. Keep UDP-only controls
  capability-gated. A Unix path lookup may block; use a proven bounded
  route or the explicit path/wait opt-in. Exclude ancillary rights from
  ordinary receive, or prove that unexpected descriptors are closed and
  never leaked. Keep `RecvHandles` as explicit handle adoption.
- [ ] First non-IP QUIC fixture: connected Unix datagram `socketpair`, with
  a fixed peer identity and `recvmsg`-style observable truncation. Then
  addressable filesystem Unix datagrams and Linux abstract addresses,
  allowing multiple peers on one endpoint. Use native io_uring/epoll,
  kqueue and other applicable primary routes. Refuse unsupported Windows
  Unix datagram sockets rather than falling back to streams.
- [ ] Keep IPv4 and IPv6 UDP behavior and public API working. Prove an
  independent UDP peer interoperation and run the same streams, datagrams,
  TLS trust, Retry, reset and backpressure scenarios over Unix datagrams.
- [ ] Evaluate other bidirectional record carriers individually: TIPC,
  packet/link-layer datagrams, VM datagrams where actually provided,
  Bluetooth L2CAP/other message sockets, and application/datagram tunnels.
  Classical CAN, CAN FD, IEEE 802.15.4 and any carrier below 1200 bytes
  require an explicit reviewed framing layer before QUIC. A CAN XL or
  another larger record mechanism still needs verified bidirectional peer
  addressing and message semantics. Kernel-control/event and AF_ALG
  sockets lack an arbitrary peer transport contract. Require real native
  fixtures and typed capability probes before advertising a route.
- [ ] Test malformed/truncated and oversized datagrams, unknown/unnamed
  peers, cross-peer token and address collisions, namespace restart,
  pathname replacement, spoofing, table exhaustion/stale identity,
  cancellation, partial failure, queue pressure, loss/reorder, peer shutdown,
  and teardown while every ticket and peer mapping is live. Prove bounded
  table lifetime and no identity reuse; exercise native profiles and record
  verification in #42. Update socket, QUIC, coverage and architecture docs.

References: [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html),
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html),
[`quinn_proto::Endpoint`](https://docs.rs/quinn-proto/latest/quinn_proto/struct.Endpoint.html),
[`quinn_proto::Transmit`](https://docs.rs/quinn-proto/latest/quinn_proto/struct.Transmit.html).
