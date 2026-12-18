# Complete typed setup and backend configuration

## Implementation and acceptance

- [x] Post-creation keep-alive: `SocketOption::KeepAlive(bool)` through `SetOption` on registered TCP streams ([options](../options.md#after-creation)).
- [ ] Fill missing connect, accept and post-creation fields from the option catalogue. Validate before socket creation or peer mutation. Add non-IP options alongside each family.
- [ ] Measure SQPOLL, COOP_TASKRUN, DEFER_TASKRUN and SINGLE_ISSUER independently. Probe flags required by a route at startup and keep general tuning conditional on evidence.
- [ ] Check family and protocol mismatch, unsupported fields, side effects on failure, and default configuration on every primary.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
