# Engine readiness and executor adapters

Expose a minimal wait/readiness contract and stage adapters over the existing eager task layer.

## Implementation and acceptance

- [ ] Specify readiness lifetime and poll/drain/rearm sequencing for each implemented primary and pool-only mode. Keep the engine on its owner thread and preserve cancellation authority and explicit waiting.
- [ ] Exercise the interface with a local fixture before adding feature-gated Tokio and async-io/smol adapters. Use audited runtime APIs and avoid taking ownership of in-flight engine buffers in adapter futures.
- [ ] Test completion before first poll, wake racing registration, external wake, dropped futures, multiple sources, and teardown. Verify feature combinations and document native event sources per platform.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Verification](../verification.md)
