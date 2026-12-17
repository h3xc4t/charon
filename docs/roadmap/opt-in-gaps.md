# Complete planned fallback and resource-limit opt-ins

## Implementation and acceptance

- [ ] Audit the remaining quirks for copying sends and packet paths, cross-filesystem copying, oversized ring clamping and waits on the blocking pool.
- [ ] Name the promise relaxed by each gate. Keep defaults strict. Preserve exact capacity and ownership errors and reject any fallback that cannot bound the promised behavior.
- [ ] Test both settings, partial counts, stalled peers, worker teardown and effective ring sizes. Link memory and handle gates to their owning plans.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
