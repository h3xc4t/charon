# InfiniBand and RDMA verbs backend

Start with a feature-gated loopback send/receive route over explicitly registered memory. Coordinate the public protocol and portable memory contracts with their corresponding plans.

## Implementation and acceptance

- [ ] Probe device and verbs capabilities by attempt. Define protection domain, queue, memory region and pinning ownership. Begin with a software RDMA fixture and record hardware coverage separately.
- [ ] Specify completion and error mapping, request IDs, saturation and receive-buffer publication. Define how a disconnect or forced drain releases outstanding memory and descriptors.
- [ ] Verify stale handles and keys, bounds, ordering, completion races, remote disconnect and teardown. Add one-sided operations only after their memory permissions and remote completion semantics are pinned.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Verification](../verification.md)
