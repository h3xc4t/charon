# Complete mapping and memory advice routes

## Implementation and acceptance

- [ ] Implement Windows placeholder splitting and restoration. Verify vouched, wired CPU-visible mappings on kqueue systems with explicit wiring limits.
- [ ] Specify partial-page and huge-page advice, Windows discard and prefetch semantics, and pinned-slab DontNeed exclusions. Track DragonFly replacement ENOMEM and partial loss.
- [ ] Prove reservation transitions. Test failed split, replacement, unwire and unmap, including resource exhaustion and concurrent registration.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
