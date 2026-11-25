# Cross-process handles and handle-backed buffers

Define SendHandles and RecvHandles on the typed message and descriptor ownership contracts. Begin with local Unix SCM_RIGHTS.

## Implementation and acceptance

- [ ] Keep descriptors alive through send completion. Define borrow versus move-on-success, rejection ownership, atomic close-on-exec where available, and cleanup for truncated delivery or failed adoption.
- [ ] Give Windows socket duplication and general handle adoption separate protocol and identity checks. Specify the target process, transport and rollback before offering either route.
- [ ] Use typed HandleSource for peer-visible ranges. Keep peer-writable bytes outside safe CPU views. Test two-process round trips, multiple handles, peer exit, truncation, cancellation, stale registration and no descriptor leaks.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Architecture](../architecture.md) · [Quirks](../quirks.md)
