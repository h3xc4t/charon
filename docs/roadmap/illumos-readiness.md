# Solaris and illumos readiness backends

Scope event ports as the first target backend. Evaluate /dev/poll as a separate lowering using the same verified readiness contract.

## Implementation and acceptance

- [x] Establish a native build: #53 makes the pool-only engine build, lint clean and pass its library tests on OmniOS r151060 at the MSRV. Oracle Solaris has no guest yet.
- [ ] Add capability probes for both mechanisms. Document registration and rearming, hangup and error reporting, wait and notifier behavior.
- [ ] Wire a narrow nonblocking pipe and socket slice with explicit retention, cancel/withdraw semantics and slot generation checks. Quantify a separate benefit before broadening /dev/poll routes.
- [ ] Test capacity, rearm races, stale events, EOF, wakeup and teardown on each supported native system. Record unavailable mechanisms in coverage.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md)

[illumos event ports](https://illumos.org/man/3C/port_create)
