# Typed offsets, descriptor handoff and graph ports

Complete descriptor-facing engine contracts before expanding drivers that depend on them.

## Implementation and acceptance

- [x] Separate buffered explicit offsets from cursor and sequential
  positions. Validate legacy offsets before immediate, staged, linked
  and graph admission.
- [x] Use checked offsets in typed direct I/O and Transfer constructors.
  Direct I/O still validates each descriptor's alignment at submission.
- [x] Move a portable unsubmitted operation with one unique registered
  descriptor, including operands that reuse it. Preserve the source operation
  on detach refusal and the whole bundle on adoption refusal.
- [ ] Define transactional detach and adoption for bundles with distinct
  registrations, including rollback after a backend failure.
- [ ] Add graph-owned descriptor outputs for one producer and consumer first. Test dependent admission, successful handoff, failure/cancel cleanup and exactly-once descriptor adoption. Extend portable chaining with bounded engine scheduling where its contract can be met.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Verification](../verification.md)
