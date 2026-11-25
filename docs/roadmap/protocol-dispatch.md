# TCP, UDP and QUIC protocol dispatch

Define result-oriented NetOp lowering over typed sockets and graph execution. Stage TCP and UDP before an optional QUIC adapter. RDMA transport has a separate plan.

## Implementation and acceptance

- [ ] Describe TCP and UDP operation contracts and distinguish requested mechanisms from result-oriented fallbacks. Probe UDP segmentation/coalescing per target and preserve datagram and truncation boundaries.
- [ ] Design a QUIC adapter around an audited protocol library, UDP, timers and owned per-connection state. Keep batching bounded and make retries and cancellation explicit.
- [ ] Test TCP and UDP loopback, mixed capability routing, short and empty datagrams, and QUIC loss and timer behavior on deterministic fixtures. Compare kernel and software routes by their documented guarantees.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Options](../options.md)
