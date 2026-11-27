# Portable reservations and registered memory

Extend the reservation and slab contracts by platform while keeping per-driver memory registration in the corresponding driver plan.

## Implementation and acceptance

- [x] Route Windows `MemAdvise(WillNeed)` through `PrefetchVirtualMemory`
  on the pool. Use whole accessible pages and preserve the caller's bytes.
  Native Windows verification is tracked in
  [PR #42](https://github.com/h3xc4t/charon/pull/42).
- [x] Add a Windows reservation fixture for commit, refused decommit with
  a live slice, successful decommit, and recommit. Native runs are tracked
  in PR #42.
- [ ] Audit decommit on Apple/BSD, file map and unmap beyond Linux, and
  Windows commit and additional advice modes. Pin failure effects, access,
  pinning and checked alignment before enabling a route.
- [ ] Specify sparse binding, flush and invalidate as distinct phases with host-side metadata. Start with a pure transition model and leave unsupported device mechanisms unavailable until a target can verify them.
- [ ] Test granule limits, stale IDs, overlapping changes, partial platform failures, cancellation and teardown. Prove pure transitions and keep CPU access conditional on mapping, initialization and exclusive access.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Options](../options.md) · [Quirks](../quirks.md) · [Verification](../verification.md)
