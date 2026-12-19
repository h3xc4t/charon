# Add typed packet and CAN sockets

## Implementation and acceptance

- [ ] Add Linux AF_PACKET and AF_CAN addresses, protocols and interface selection. Cover raw and cooked packet sockets, CAN frame variants, ISO-TP and J1939. Probe NetBSD CAN separately.
- [ ] Define typed device and queue selection for AF_XDP. Keep packet ring ownership in its dedicated plans.
- [ ] Use isolated interfaces and virtual CAN where available. Check missing privileges, unsupported modes, short frames, link loss and cancellation.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
