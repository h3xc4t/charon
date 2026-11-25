# Backend completion and registration integration

Choose how an optional backend owns the wait or signals the existing primary. Native AIO can start as a primary-only probe while this work proceeds.

## Implementation and acceptance

- [ ] Specify backend identity, registration namespaces, capability loss and resource holds in the existing operation registry. Preserve rejection, priority, and queue-full behavior when several mechanisms are enabled.
- [ ] Prototype one secondary drain with a bounded notification protocol. Evaluate Windows IOCP integration for IoRing and RIO separately and pin reset/drain/rearm order before enabling coexistence.
- [ ] Test duplicate and stale completions, no lost wakeup, queue pressure, failed probe, cross-driver cancellation, and scope teardown. Use a deterministic scheduler model for pure queue and notification transitions.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
