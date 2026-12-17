# Extend descriptor-producing graph edges

## Implementation and acceptance

- [ ] Generalize open_seekable and read_opened to write-capable opens, accepts and other descriptor producers. Specify transfer and close responsibility at each edge.
- [ ] Reserve consumer capacity before submission. Propagate producer failure and close late descriptors when their consumer has ended.
- [ ] Test partial graph admission, cancellation at every edge, stale IDs, teardown and exactly-once close. Prove the ownership transitions.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
