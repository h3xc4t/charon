# Define fixed I/O and registered buffer ownership

## Implementation and acceptance

- [ ] Define single-shot and vectored registration, initialization bounds, aliases, generations, in-flight release and deregistration. Keep metadata outside the registered bytes.
- [ ] Implement Linux fixed read and write variants by probe. Reconcile slab registration with fixed capability reporting and reuse the contract for IoRing, RIO and receive recycling.
- [ ] Prove range and generation invariants. Test overlap, deregistration races, short reads, cancellation, exhaustion and teardown on each supported route.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
