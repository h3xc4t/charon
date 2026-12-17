# Complete socket addresses and message controls

## Implementation and acceptance

- [ ] Complete Windows Unix-domain stream creation, accept and connect. Add local and peer queries, accept peer addresses and explicit move-on-success ownership.
- [ ] Route Windows addressed datagrams through SendMsg and RecvMsg. Add timestamps, transmit time and family-specific controls. Keep descriptor rights under SendHandles and RecvHandles.
- [ ] Test truncated and unexpected rights cleanup, malformed control lengths, address round trips, refusal before mutation and duplicated socket mode restoration.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
