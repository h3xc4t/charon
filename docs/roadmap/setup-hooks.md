# Complete typed setup and backend configuration

## Implementation and acceptance

- [ ] Fill the remaining connect, accept and post-creation fields from the option catalogue (`SetOption` covers every single-call TCP option in `SharedCommon`). Validate before socket creation or peer mutation. Add non-IP options alongside each family.
- [ ] Measure SQPOLL, COOP_TASKRUN, DEFER_TASKRUN and SINGLE_ISSUER independently. Probe flags required by a route at startup and keep general tuning conditional on evidence. Measure on bare metal; a virtual machine's timing does not represent the hardware.
- [ ] Check family and protocol mismatch, unsupported fields, side effects on failure, and default configuration on every primary.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
