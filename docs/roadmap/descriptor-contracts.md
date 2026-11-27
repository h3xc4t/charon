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
- [x] Move two distinct registrations as a transaction. Check both destination
  slots first. Readiness adoption can count both claims and change the flags
  of one socket. Duplicate descriptors can share that change when the kernel
  exposes an exact socket identity. io_uring adopts both as ordinary
  descriptors and can detach two fixed files. On detach failure, preserve
  both IDs and use ordinary descriptors for fixed entries already cleared.
- [x] Move a pair through IOCP when at most one handle needs association
  or dissociation. Check both slots and both handle modes before association.
- [x] Extend readiness pair adoption to flag changes on two distinct
  sockets. Undo the first change if the second fails; if the undo fails,
  the refused parcel keeps the first claim.
- [x] Extend IOCP pair admission to two associations or dissociations.
  Undo the first update when the second fails and record the handle's
  state when the undo fails too. Windows 11 arm64 debug and release
  passed the port-move test and the second-association rollback test.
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
