# Complete socket addresses and message controls

## Implementation and acceptance

- [ ] Add hardware and transmit timestamps (`SO_TIMESTAMPING` through the error queue), BSD `SO_TIMESTAMP` and Windows `SIO_TIMESTAMPING`, and family-specific receive controls such as TTL, hop limit and traffic class. Keep descriptor rights under SendHandles and RecvHandles.
- [ ] Test truncated and unexpected rights cleanup, malformed control lengths, address round trips, refusal before mutation and duplicated socket mode restoration.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
