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
- [x] Move two distinct registrations as a transaction when source detach
  needs at most one kernel update and the destination uses ordinary
  descriptors with at most one new mode claim. Check both table slots before
  changing modes. io_uring adopts pairs using ordinary file descriptors.
- [ ] Extend pair admission to detaching two io_uring fixed files, to IOCP
  association and dissociation, and to readiness adoption requiring two
  new mode claims. Establish rollback after a partially successful update
  before admitting any of these routes.
- [x] Hand a graph-owned descriptor from one read-only open to one positional
  read. Preserve the open's path and the read's buffer in their completions.
  Reject fan-out before submission. Close once after the consumer ends
  or when a successful open has no remaining consumer.
- [x] Schedule portable linear chains through the bounded graph engine.
  Return the entire operand array on admission refusal. Keep link deadlines
  on the native route that can enforce them.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Verification](../verification.md)
