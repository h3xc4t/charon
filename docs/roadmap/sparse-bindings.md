# Wire sparse memory to a native driver

## Implementation and acceptance

- [ ] Choose a native fixture for vm::sparse and document granularity, visibility, bind, flush and invalidate ordering.
- [ ] Reserve spans before admission and retain them through cancellation. Track partial native updates and loss explicitly.
- [ ] Verify sparse holes, overlap, stale bindings, failed flush, partial replacement and teardown. Prove range and ownership invariants.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
