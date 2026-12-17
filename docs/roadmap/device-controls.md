# Classify device, provider and platform event operations

## Implementation and acceptance

- [ ] Specify file locking, named pipe connect and transact, disconnect and reuse, and provider or namespace changes. Map DNS aliases and convenience calls to existing routes where possible.
- [ ] Classify EXCEPT, EMPTY, VM and MACHPORT filters and the remaining Windows overlapped subsystems. Require a caller contract for each platform extension. Keep arbitrary WSAIoctl behind the raw-control gate.
- [ ] Test ownership on refused controls, pending cancellation, short output, stale handles and device disappearance. Record unsupported APIs explicitly.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.

Device-specific configuration, transfers and events are tracked in [serial](https://github.com/h3xc4t/charon/pull/84), [SPI](https://github.com/h3xc4t/charon/pull/85) and [I²C](https://github.com/h3xc4t/charon/pull/86).
