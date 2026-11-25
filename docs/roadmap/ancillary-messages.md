# Typed socket messages and ancillary data

Land ordinary typed datagram SendMsg and RecvMsg first. Reserve the cross-process handle lifecycle for its own plan.

## Implementation and acceptance

- [ ] Define typed address and control records, checked aligned lengths, bounded scatter/gather buffers and explicit payload and ancillary truncation. Select initial controls with native fixtures and keep unknown records inside the decode boundary.
- [ ] Stage Linux io_uring and Unix readiness routes with stable per-slot descriptors and control storage. Extend to Apple/BSD and Windows after their native contracts are pinned. Add SendMsgZeroCopy as a separate slice using terminal release notifications.
- [ ] Verify empty datagrams, short buffers, truncated/malformed control data, cancellation, delayed zero-copy release and resource cleanup. Compare ordinary and zero-copy semantics on capable and declining routes.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
