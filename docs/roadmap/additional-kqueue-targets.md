# OpenBSD and NetBSD kqueue

Bring up each target independently using the existing readiness contract and the BSD fixture approach in PR #18.

## Implementation and acceptance

- [ ] Compare supported filters, socket identity and signal semantics, and select a native notifier or a self-pipe where required. Establish what keeps readiness operations bounded under competing consumers.
- [ ] Stage build and probe, then pipes and IP sockets, timers and signals. Advertise target-specific cells only once each route is verified.
- [ ] Pin each target's UDP packet-info, source selection and truncation controls natively, then route ordinary `SendMsg` and `RecvMsg` as on FreeBSD kqueue.
- [ ] Run native smoke tests for startup, remote wake, EOF, cancel, descriptor reuse and teardown. Test notifier saturation and missed-wake races before admitting mixed worker/primary traffic.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md)

[OpenBSD kqueue](https://man.openbsd.org/kqueue.2) · [NetBSD kqueue](https://man.netbsd.org/kqueue.2)
