# Add typed VM socket families

## Implementation and acceptance

- [ ] Compare VSOCK addresses on Linux, macOS and FreeBSD guests with Hyper-V service identifiers on Windows. Use distinct types for incompatible addressing.
- [ ] Probe creation, bind, accept and connect on each transport. Check non-IP extension availability and blocking bounds.
- [ ] Verify guest and host round trips, unavailable peers, malformed addresses, refused combinations and duplicate-descriptor behavior.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
