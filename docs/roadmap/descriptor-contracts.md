# Typed offsets, descriptor handoff and graph ports

Complete descriptor-facing engine contracts before expanding drivers that depend on them.

## Implementation and acceptance

- [ ] Separate explicit seekable offsets from sequential positions. Audit legacy operations, Transfer lowering, direct I/O alignment and compatibility at submission. Define staged and linked offset semantics.
- [ ] Extend the parcel model for an operation bundled with its registered descriptors. Define admission and rollback across engines, protect brands and mode restoration, and prove rejection returns the complete parcel.
- [ ] Add graph-owned descriptor outputs for one producer and consumer first. Test dependent admission, successful handoff, failure/cancel cleanup and exactly-once descriptor adoption. Extend portable chaining with bounded engine scheduling where its contract can be met.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Verification](../verification.md)
