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
- [x] Implement fixed-replacement decommit on kqueue systems under
  `DECOMMIT_MAY_LOSE_GRANULES`. Refuse by default and poison the affected
  span on an ambiguous native error.
- [x] Map and unmap regular files in `KernelOnly` reservations on kqueue
  systems under `MAP_MAY_LOSE_GRANULES`. Check access before replacement,
  preserve live slices, and poison granules on an ambiguous native error.
- [ ] Audit CPU-visible file mappings on kqueue systems, Windows file map
  and unmap, and additional Windows advice modes. Verify page population,
  failure effects, access, pinning and alignment for each candidate.
- [x] Model sparse binding, flush and invalidate as separate operations
  with metadata outside the managed memory. Binding leaves bytes
  uninitialized. Flush makes host writes available to the device.
  Invalidate makes device writes available to the host. Admission holds
  the range exclusively until a matching terminal completion.
- [ ] Connect the model to a driver once its native bindings and visibility
  guarantees can be verified. Protect the grant through cancellation
  and teardown, including failed or partial native updates.
- [ ] Test granule limits, stale IDs, overlapping changes, partial platform failures, cancellation and teardown. Prove pure transitions and keep CPU access conditional on mapping, initialization and exclusive access.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Options](../options.md) · [Quirks](../quirks.md) · [Verification](../verification.md)
