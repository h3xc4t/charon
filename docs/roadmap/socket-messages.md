# Complete socket addresses and message controls

## Implementation and acceptance

- [ ] Add explicit move-on-success ownership for `SendHandles`: close the originals when the transfer succeeds.
- [ ] Route Windows addressed datagrams through SendMsg and RecvMsg. Add timestamps, transmit time and family-specific controls. Keep descriptor rights under SendHandles and RecvHandles.
- [ ] Test truncated and unexpected rights cleanup, malformed control lengths, address round trips, refusal before mutation and duplicated socket mode restoration.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
