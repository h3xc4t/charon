# Complete filesystem watches and notifications

## Implementation and acceptance

- [ ] Map inotify and ReadDirectoryChangesW or ExW to WatchVnode where identity and event semantics agree. Extend vnode coverage to the remaining BSDs. Classify EVFILT_FS separately.
- [ ] Specify overflow, rearm, rename pairs, duplicate targets and descriptor reuse. Reserve all event storage before arming.
- [ ] Test competing watches, cancellation isolation, queue overflow, stale events, deletion and teardown on each primary.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
