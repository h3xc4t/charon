# Add typed Bluetooth socket families

## Implementation and acceptance

- [ ] Resolve address and channel portability across Linux and BSD Bluetooth sockets and Windows AF_BTH. Seal valid protocol and type pairs.
- [ ] Probe RFCOMM and L2CAP independently, including IOCP capabilities and bounded readiness behavior.
- [ ] Test address conversion, absent adapters, permission refusal, peer loss and cancellation on native fixtures.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
