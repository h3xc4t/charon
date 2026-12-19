# Add typed netlink and routing sockets

## Implementation and acceptance

- [ ] Define typed Linux AF_NETLINK and BSD, Apple and supported System V AF_ROUTE addresses and valid protocols.
- [ ] Bound variable records and distinguish solicited replies from route notifications. Track sequence, truncation and multipart completion.
- [ ] Use unprivileged queries where possible. Test malformed lengths, permission refusals, overflow, cancellation and teardown.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
