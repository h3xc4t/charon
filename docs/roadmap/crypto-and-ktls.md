# Crypto operations and direction-specific kTLS

Build one graph-level TLS record route using audited crypto dependencies and the existing per-descriptor planning model.

## Implementation and acceptance

- [ ] Define owned or borrowed key material, record and nonce limits, Aead and Hash contracts, and buffering on authentication failure. Keep crypto integration additive and feature gated.
- [ ] Establish software reference vectors, then add independent TX/RX kTLS capability checks on Linux and FreeBSD. Use typed ancillary records for the control data required by the chosen record route.
- [ ] Test independent directional fallback, authentication failure, partial I/O, close/cancel ordering and graph outcomes. Measure candidate CpuBound thresholds on representative workloads before adjusting dispatch.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Verification](../verification.md)
