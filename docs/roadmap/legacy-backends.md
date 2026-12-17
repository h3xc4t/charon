# Evaluate remaining compatibility backends

## Implementation and acceptance

- [ ] Start with portable poll and select where needed. Verify descriptor limits and readiness scans. Evaluate Linux SIGIO reservations, overflow sweeps and shared open-file effects.
- [ ] Assess glibc POSIX AIO worker lifetime, Darwin Dispatch I/O callback shutdown, Windows APC alertable waits and event-wait limits. Prefer native notification into the primary where possible.
- [ ] Record a tested route, explicit refusal or absence per target. Require cancellation, saturation and teardown evidence before enabling a mechanism.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
