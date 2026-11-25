# Portable reservations and registered memory

Extend the reservation and slab contracts by platform while keeping per-driver memory registration in the corresponding driver plan.

## Implementation and acceptance

- [ ] Audit decommit on Apple/BSD, file map and unmap beyond Linux, and Windows commit and advice. Pin failure effects, access, pinning and checked alignment before enabling a route.
- [ ] Specify sparse binding, flush and invalidate as distinct phases with host-side metadata. Start with a pure transition model and leave unsupported device mechanisms unavailable until a target can verify them.
- [ ] Test granule limits, stale IDs, overlapping changes, partial platform failures, cancellation and teardown. Prove pure transitions and keep CPU access conditional on mapping, initialization and exclusive access.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Options](../options.md) · [Quirks](../quirks.md) · [Verification](../verification.md)
